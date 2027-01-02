#!/usr/bin/env python3
"""Actual packaged, non-root HA-only systemd replica on disposable Linux CI.
One real systemd replica and separate direct native HA peers, three real
etcd members, exact persistent UID/RV, safe standby restart and former-active
fence. The UNIX socket is an isolation sentinel only: never a fake CRI or
runtime readiness signal, and never any runtime host operation.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import runpy
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
Cluster,Instance,rbac=H['Cluster'],H['Instance'],H['rbac']
PREFIX=H['PREFIX']; E=H['E']
UNIT='bloodk8s-ha-api.service'; USER='bloodk8s-ha'
STATE=Path('/var/lib/bloodk8s-ha'); INSTALL=Path('/var/lib/bloodk8s-ha-release')
ENVFILE=Path('/etc/bloodk8s/ha-api.env'); UNITFILE=Path('/etc/systemd/system')/UNIT
RUNTIME=Path('/run/bloodk8s'); SENTINEL=RUNTIME/'containerd.sock'
CANARY=Path('/var/lib/bloodk8s-ha-isolation-canary')


class FixtureRefusal(RuntimeError):
    pass


def require(condition,reason):
    if not condition:
        raise FixtureRefusal(reason)


def run(*args,timeout=90,ok=True):
    result=subprocess.run([str(a) for a in args],capture_output=True,timeout=timeout)
    # No raw child stderr/stdout on failures: could contain disposable
    # credentials. Store/probe tests only print fixed outcomes.
    require((result.returncode==0)==ok,'unexpected command outcome: '+Path(str(args[0])).name)
    return result.stdout.decode(errors='strict').strip()


def absent(path):
    return not os.path.lexists(path)


def directory(path,mode,uid=0,gid=0):
    path.mkdir(mode=mode)
    os.chmod(path,mode);os.chown(path,uid,gid)


def publish_private(path,data,uid,gid):
    # Test owns newly created path; never replace or chown an existing host file.
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:
        out.write(data);out.flush();os.fsync(out.fileno());os.fchown(out.fileno(),uid,gid)


def fixture_guard(archive):
    require(os.geteuid()==0 and sys.platform=='linux' and os.uname().machine=='x86_64' and
            os.environ.get('BLOODK8S_HA_SYSTEMD_DISPOSABLE')=='1' and os.environ.get('GITHUB_ACTIONS')=='true' and
            os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and Path('/proc/1/comm').read_text().strip()=='systemd',
            'Requires explicitly authorized fresh GitHub-hosted rootful Linux systemd runner')
    require('ID=ubuntu' in Path('/etc/os-release').read_text() and 'VERSION_ID="24.04"' in Path('/etc/os-release').read_text(),'Ubuntu 24.04 required')
    for path in (STATE,INSTALL,ENVFILE.parent,UNITFILE,RUNTIME,CANARY):
        require(absent(path),'refusing existing dedicated host path')
    try:pwd.getpwnam(USER)
    except KeyError:pass
    else:raise AssertionError('refusing existing dedicated account')
    run('systemctl','cat',UNIT,ok=False)
    for port in (8080,6443):
        with socket.socket() as probe:probe.bind(('127.0.0.1',port))
    require(archive.is_file() and not archive.is_symlink(),'candidate archive required')


def install_package(archive,work):
    run(sys.executable,ROOT/'scripts/verify-release.py',archive,timeout=160)
    stage=work/'extract';directory(stage,0o700)
    run('tar','--no-same-owner','--same-permissions','-xzf',archive,'-C',stage,timeout=120)
    extracted=stage/archive.name.removesuffix('.tar.gz')
    meta=json.loads((extracted/'build-info.json').read_bytes())
    revision=os.environ.get('GITHUB_SHA','')
    require(meta['source_commit']==revision and meta['target']=='linux/amd64','archive commit mismatch')
    directory(INSTALL,0o755);directory(INSTALL/'releases',0o755)
    release=INSTALL/'releases'/revision
    shutil.move(str(extracted),release)
    for root,dirs,files in os.walk(release):
        for item in (Path(root),*(Path(root)/x for x in files)):
            st=item.lstat();require(st.st_uid==0 and not st.st_mode&0o022 and not stat.S_ISLNK(st.st_mode),'writable installed package')
    (INSTALL/'current').symlink_to(release,target_is_directory=True)
    return release


def install_state(standby,release,uid,gid):
    directory(STATE,0o700,uid,gid)
    config=json.loads((standby.state/'etcd.config.json').read_bytes())
    for item in standby.state.iterdir():
        if item.name=='etcd.config.json':continue
        st=item.lstat();require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'unexpected fixture state entry')
        publish_private(STATE/item.name,item.read_bytes(),uid,gid)
    for key,name in (('ca','etcd-ca.crt'),('certificate','etcd-client.crt'),('private_key','etcd-client.key'),('auth_file','etcd-auth.json')):
        publish_private(STATE/name,Path(config[key]).read_bytes(),uid,gid)
        config[key]=str(STATE/name)
    config['gateway']=str(release/'adapter/etcd/gateway.py')
    publish_private(STATE/'etcd.config.json',json.dumps(config,separators=(',',':')).encode(),uid,gid)


PROBE=r'''
import errno,os,socket,sys
inside,canary,sentinel=sys.argv[1:]
if inside=='outside':
    fd=os.open(canary,os.O_WRONLY);os.close(fd)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
        c.settimeout(2);c.connect(sentinel)
else:
    try:fd=os.open(canary,os.O_WRONLY)
    except OSError as exc:assert exc.errno in (errno.EACCES,errno.EROFS,errno.ENOENT)
    else:os.close(fd);raise AssertionError('outside-state canary writable')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
        c.settimeout(2)
        try:c.connect(sentinel)
        except OSError as exc:assert exc.errno in (errno.EACCES,errno.ENOENT)
        else:raise AssertionError('runtime socket visible inside service sandbox')
'''


def inspect_service(release,uid,gid,listener):
    pid=int(run('systemctl','show',UNIT,'--property=MainPID','--value'))
    require(pid>1,'missing actual systemd service process')
    cgroup=run('systemctl','show',UNIT,'--property=ControlGroup','--value')
    require(cgroup.startswith('/') and '..' not in Path(cgroup).parts and cgroup.endswith('/'+UNIT),'unexpected service cgroup')
    guard=runpy.run_path(str(release/'scripts/ha-service-preflight.py'))
    seen=set()
    for value in (Path('/sys/fs/cgroup'+cgroup)/'cgroup.procs').read_text().split():
        proc=Path('/proc')/value
        try:status=(proc/'status').read_text();exe=Path(os.readlink(proc/'exe'))
        except FileNotFoundError:continue
        guard['process_status'](status,uid,gid)
        if exe in (release/'bin/bloodk8s',release/'bin/blood-tls'):seen.add(exe.name)
        require(exe!=release/'bin/blood-cri','HA service launched local CRI')
    require(seen=={'bloodk8s','blood-tls'},'actual native/TLS children not observed in service cgroup')
    # If a pre-existing Docker socket is present outside, prove exact inert
    # marker inside the actual MainPID mount namespace as well (ExecStartPre
    # has its own setup). Never connect to the actual host Docker socket.
    if os.path.lexists('/run/docker.sock'):
        mask_probe="import os,runpy,sys; g=runpy.run_path(sys.argv[1]); p=g['MASKED_DOCKER']; assert g['verified_docker_mask'](os.stat(p,follow_symlinks=False))"
        run('nsenter','--target',pid,'--mount','--','setpriv','--reuid',uid,'--regid',gid,'--clear-groups',
            '/usr/bin/python3','-I','-B','-c',mask_probe,release/'scripts/ha-service-preflight.py',timeout=10)
        print('PASS: actual main service namespace has same verified inaccessible Docker marker; no host daemon contact',flush=True)
    # Positive outside control: same uid owns canary and can connect to the
    # real listening sentinel. No fake CRI protocol/status is ever served.
    args=['setpriv','--reuid',uid,'--regid',gid,'--clear-groups','/usr/bin/python3','-I','-B','-c',PROBE]
    run(*args,'outside',CANARY,SENTINEL,timeout=10)
    listener.settimeout(3)
    with listener.accept()[0]:pass
    # Enter only the actual service mount namespace, then drop test uid/gid.
    # Verify file-open/connect are blocked; never write the canary. Process
    # capabilities and NNP were independently verified from real proc status.
    run('nsenter','--target',pid,'--mount','--',*args,'inside',CANARY,SENTINEL,timeout=10)
    print('PASS: actual systemd native/TLS children non-root, zero capabilities, NNP; outside-state write and runtime socket denied in same service mount namespace',flush=True)


def service(action):
    run('systemctl',action,UNIT,timeout=310 if action in ('start','restart') else 40)


def policy(cluster):
    rows=H['prefix_read'](cluster,PREFIX)
    keys=(PREFIX+b'control-plane-mode',PREFIX+b'control-plane-auth-sha256',PREFIX+b'control-plane-runtime-policy')
    require(all(k in rows for k in keys),'missing durable bound HA policy')
    return tuple(rows[k] for k in keys)



def digest_private(path,uid):
    # Local fixture-only comparison of already owned credentials. No key,
    # token, digest or response body is emitted or uploaded.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==uid and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,
                'rotation state file ownership or mode changed')
        require(0<info.st_size<=128*1024,'rotation fixture file bounds exceeded')
        return hashlib.file_digest(source,'sha256').digest()


def rotate_packaged_standby(standby,primary,cluster,release,uid,gid,listener,first,authority,anchor):
    # This operation changes only the stopped eligible replica's direct
    # loopback self-signed API leaf. Shared API policy, datastore identity,
    # enrollment and external HAProxy SAN/trust rotation remain untouched.
    prefix=['setpriv','--reuid',str(uid),'--regid',str(gid),'--clear-groups','--no-new-privs',
            '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all']
    operator=prefix+['/usr/bin/python3','-I','-B',str(release/'scripts/api-tls-rotate.py'),'--state',str(STATE)]
    preserved=('auth.token','auth.readers','ha-auth.shared','storage.keys','etcd-auth.json','etcd.config.json',
               'etcd-ca.crt','etcd-client.crt','etcd-client.key')
    before={name:digest_private(STATE/name,uid) for name in preserved}
    old_leaf=digest_private(STATE/'api.crt',uid);old_key=digest_private(STATE/'api.key',uid)
    old_context=standby.context
    def unchanged():
        require({name:digest_private(STATE/name,uid) for name in preserved}==before,'TLS rotation changed preserved credential or keyring')
        require(H['owner'](cluster)==first and policy(cluster)==authority and H['get'](primary,anchor['name'])==(200,anchor),
                'standby TLS rotation changed incumbent authority or acknowledged object')
    print('STEP: actual packaged non-root standby TLS live-lock refusal and offline rotation',flush=True)
    blocked=subprocess.run(operator+['rotate'],capture_output=True,timeout=30)
    require(blocked.returncode!=0 and b'Control plane or TLS provisioning is active; stop it first' in blocked.stderr,
            'actual live non-root TLS rotation did not refuse held cluster lock')
    require(digest_private(STATE/'api.crt',uid)==old_leaf and digest_private(STATE/'api.key',uid)==old_key and not os.path.lexists(STATE/'.tls-rotation'),
            'live TLS rotation changed identity or published pending state')
    unchanged()
    require(H['native_leader'](standby.req('GET','/leaderz',leader_probe=True),503),'live refusal changed standby role')
    service('stop')
    require(run('systemctl','is-active',UNIT,ok=False)=='inactive','standby did not stop before offline rotation')
    unchanged()
    rotated=subprocess.run(operator+['rotate'],capture_output=True,timeout=90)
    require(rotated.returncode==0 and b'TLS rotation complete.' in rotated.stdout,'actual dedicated uid offline TLS rotation failed')
    run(*operator,'status','--min-days','30',timeout=30)
    require(digest_private(STATE/'api.crt',uid)!=old_leaf and digest_private(STATE/'api.key',uid)!=old_key,
            'actual dedicated uid TLS leaf/key did not rotate')
    require(not any(os.path.lexists(STATE/name) for name in ('.tls-rotation',)) and not any(x.name.startswith(('.tls-retired-','.tls-stage-','.tls-write-')) for x in STATE.iterdir()),
            'TLS rotation staging not completely retired')
    unchanged()
    # Generate a fresh kubeconfig through the same authenticated owner,
    # then store only in the root-private disposable fixture file. Never
    # add it to CI artifacts or print its content.
    cfg=subprocess.run(prefix+['/usr/bin/env','BLOODK8S_STATE_DIR='+str(STATE),'BLOODK8S_TLS_PORT=6443',
                        'PATH=/usr/bin:/bin','/bin/bash',str(release/'scripts/kubeconfig.sh')],
                       capture_output=True,timeout=30)
    require(cfg.returncode==0 and 0<len(cfg.stdout)<=65536,'fresh non-root kubeconfig generation failed')
    target=standby.work/'kubeconfig';fd=os.open(target,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,'wb') as out:
        info=os.fstat(out.fileno());require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,'unsafe fixture kubeconfig destination')
        out.truncate(0);out.write(cfg.stdout);out.flush();os.fsync(out.fileno())
    standby.context=ssl.create_default_context(cafile=STATE/'api.crt')
    service('start');H['await_leader'](standby,503);inspect_service(release,uid,gid,listener)
    require(standby.req('GET','/livez',authenticated=False)[0]==200 and H['native_fenced'](standby.req('GET','/api/v1/namespaces')),'rotated eligible standby liveness/role changed')
    # Old pre-rotation trust must fail certificate verification specifically,
    # never infer denial from a connection timeout or unavailable endpoint.
    old_denied=False
    try:
        with socket.create_connection(('127.0.0.1',6443),timeout=5) as raw:
            with old_context.wrap_socket(raw,server_hostname='127.0.0.1'):pass
    except ssl.SSLCertVerificationError:old_denied=True
    require(old_denied,'old pinned TLS trust accepted the new actual leaf')
    unchanged()
    print('PASS: actual non-root live TLS lock refusal, offline leaf/key rotation, private modes and no pending, old pinned TLS verification denied, new pin standby live/fenced, incumbent and all preserved credentials unchanged',flush=True)


def exercise(work,cluster,release,uid,gid,listener):
    # All native API peers and helpers use exact binaries/scripts from the
    # verified package rather than an unrelated checkout build.
    Instance.__init__.__globals__['ROOT']=release
    peer_ports=E['free_ports'](4)
    mode={'health_bootstrap':True,'remote_scheduling':True}
    primary=Instance(work/'primary',cluster,peer_ports[:2],initialize=True,layout='records-v1',endpoint=cluster.endpoints[0],account='ha-primary',runtime_policy=mode)
    standby=Instance(work/'standby',cluster,(8080,6443),initialize=False,layout='records-v1',endpoint=cluster.endpoints[0],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,runtime_policy=mode)
    replacement=Instance(work/'replacement',cluster,peer_ports[2:],initialize=False,layout='records-v1',endpoint=cluster.endpoints[0],account='ha-replacement',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,runtime_policy=mode)
    require(primary.token==standby.token==replacement.token and primary.leader_token==standby.leader_token==replacement.leader_token,'shared client policy mismatch')
    install_state(standby,release,uid,gid)
    try:
        print('STEP: actual direct HA peer active and encrypted policy bound',flush=True)
        primary.start();H['await_leader'](primary,200);first=H['owner'](cluster);authority=policy(cluster)
        require(first is not None,'actual primary owner absent')
        code,anchor=H['create'](primary,'ha-unit-before');require(code==201,'actual primary write failed')
        print('STEP: start exact packaged non-root systemd standby',flush=True)
        service('start');H['await_leader'](standby,503);inspect_service(release,uid,gid,listener)
        require(standby.req('GET','/livez',authenticated=False)[0]==200 and H['native_fenced'](standby.req('GET','/api/v1/namespaces')),'actual systemd standby readiness incorrectly granted')
        print('STEP: restart eligible standby',flush=True)
        service('restart');H['await_leader'](standby,503);inspect_service(release,uid,gid,listener)
        require(H['owner'](cluster)==first and policy(cluster)==authority,'standby restart changed actual owner or shared policy')
        print('PASS: eligible non-root systemd standby restart preserves real primary owner; liveness is not readiness',flush=True)
        if os.environ.get('BLOODK8S_HA_SYSTEMD_TLS_ROTATION')=='1':
            rotate_packaged_standby(standby,primary,cluster,release,uid,gid,listener,first,authority,anchor)
        print('STEP: stop actual prior primary and promote packaged service',flush=True)
        primary.stop();H['await_leader'](standby,200);second=H['owner'](cluster)
        require(second is not None and second!=first and policy(cluster)==authority,'systemd standby did not promote under exact policy')
        require(H['get'](standby,anchor['name'])==(200,anchor),'existing UID/RV not recovered by actual systemd leader')
        require(standby.req('GET','/api/v1/namespaces',authenticated=False)[0]==401 and standby.req('GET','/api/v1/namespaces',leader_probe=True)[0]==403,'least-privilege actual API authentication failed')
        require(json.loads(standby.kc('get','nodes','-o','json')).get('items') in ([],None),'HA API fabricated local Node')
        node_code,node_raw=standby.req('GET','/api/v1/nodes');native_nodes=json.loads(node_raw) if node_code==200 else {};require(native_nodes.get('kind')=='NodeList' and native_nodes.get('items')==[],'HA API raw NodeList not empty')
        code,new=H['create'](standby,'ha-unit-after');require(code==201,'real non-root systemd writer failed')
        require(json.loads(standby.kc('get','namespace',new['name'],'-o','json'))['metadata']['uid']==new['uid'],'stock kubectl failed through real systemd leader')
        require(not (STATE/'cluster.json').exists() and not (STATE/'cluster.initialized').exists(),'HA systemd service created local runtime state')
        print('PASS: actual encrypted bound etcd HA promotion to non-root systemd API; standard kubectl and exact UID/RV retained',flush=True)
        # Do NOT erase sticky role/owner or expect former active automatic rejoin.
        print('STEP: restart former-active packaged service; require sticky fence',flush=True)
        service('restart');H['await_leader'](standby,503);inspect_service(release,uid,gid,listener)
        require(standby.req('GET','/livez',authenticated=False)[0]==200 and H['native_fenced'](standby.req('GET','/api/v1/namespaces')),'former systemd active restarted with authority')
        print('STEP: promote freshly provisioned replacement and verify exact data/policy',flush=True)
        replacement.start();H['await_leader'](replacement,200);third=H['owner'](cluster)
        require(third is not None and third!=second and policy(cluster)==authority,'fresh peer failover changed durable policy')
        require(H['get'](replacement,anchor['name'])==(200,anchor) and H['get'](replacement,new['name'])==(200,new),'actual data lost after systemd former active restart')
        require(H['native_fenced'](standby.req('POST','/api/v1/namespaces',H['namespace_body']('ha-unit-stale-denied'))),'former active systemd wrote stale resource')
        require(H['get'](replacement,'ha-unit-stale-denied')[0]==404,'former active stale resource was published')
        print('PASS: former active non-root systemd restart remains fenced; newly provisioned real peer retains exact UID/RV and policy',flush=True)
    finally:
        subprocess.run(['systemctl','stop',UNIT],capture_output=True,timeout=40)
        primary.stop();replacement.stop()


def main():
    os.umask(0o077)
    require(len(sys.argv)==2,'usage: ha-systemd-api-live.py verified-candidate.tar.gz')
    require(os.environ.get('BLOODK8S_HA_SYSTEMD_TLS_ROTATION','0') in ('0','1'),'invalid explicit disposable rotation selector')
    supplied=Path(sys.argv[1]);require(not supplied.is_symlink(),'candidate archive symlink refused');archive=supplied.resolve(strict=True);fixture_guard(archive)
    created_unit=False; listener=None;phase='install'
    with tempfile.TemporaryDirectory(prefix='blood-ha-systemd-') as temp:
        work=Path(temp)
        try:
            release=install_package(archive,work)
            run('useradd','--system','--user-group','--home-dir','/nonexistent','--no-create-home','--shell','/usr/sbin/nologin',USER)
            account=pwd.getpwnam(USER);uid,gid=account.pw_uid,account.pw_gid
            require(uid>0 and gid>0,'dedicated account unexpectedly privileged')
            directory(ENVFILE.parent,0o755)
            publish_private(ENVFILE,b'BLOODK8S_REMOTE_HEALTH_BOOTSTRAP=1\nBLOODK8S_REMOTE_SCHEDULING=1\n',0,0)
            shutil.copyfile(release/'packaging/systemd'/UNIT,UNITFILE);os.chmod(UNITFILE,0o644);created_unit=True
            run('systemd-analyze','verify','--man=no',UNITFILE);run('systemctl','daemon-reload')
            directory(RUNTIME,0o711)
            listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);listener.bind(str(SENTINEL));os.chmod(SENTINEL,0o600);os.chown(SENTINEL,uid,gid);listener.listen(8)
            publish_private(CANARY,b'disposable isolation sentinel\n',uid,gid)
            phase='actual-etcd-systemd-ha'
            cluster=Cluster(work)
            try:
                for i in range(3):cluster.start(i)
                cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster)
                cluster.accounts=rbac['provision'](cluster,{'native-writer':PREFIX,'ha-primary':PREFIX,'ha-standby':PREFIX,'ha-replacement':PREFIX})
                exercise(work,cluster,release,uid,gid,listener)
            finally:cluster.cleanup()
            print('PASS: packaged dedicated HA API-only service isolation/failover; no runtime HA claim',flush=True)
        except Exception as exc:
            # Emit structural, allowlisted diagnostics rather than traceback,
            # raw HTTP/body, credentials, arbitrary journal or fixture stderr.
            print(json.dumps({'phase':phase,'status':'failed','failure_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,FixtureRefusal) else 'see fixed phase diagnostics'}),flush=True)
            if created_unit:
                status=subprocess.run(['systemctl','show',UNIT,'--property=Result','--property=ExecMainStatus','--property=ActiveState','--property=SubState'],capture_output=True,text=True,timeout=10)
                for line in status.stdout.splitlines():
                    key,sep,value=line.partition('=')
                    if sep and key in ('Result','ExecMainStatus','ActiveState','SubState') and value.replace('-','').isalnum():print(line,flush=True)
                journal=subprocess.run(['journalctl','-u',UNIT,'-n','60','-o','cat','--no-pager'],capture_output=True,text=True,timeout=10).stdout
                # Only known complete fixed preflight refusal messages, not any
                # freeform journal text. Keep precise stage without credentials.
                preflight_reasons=(
                    'ambiguous process privilege status','non-root dedicated service identity required',
                    'unexpected supplementary service groups','NoNewPrivileges required','empty capability sets required',
                    'installed release directory is not immutable to service','invalid installed release pointer',
                    *('installed release directory is not immutable to service: '+scope+' '+fault
                      for scope in ('root','opt','var','var-lib','release-tree','other-ancestor') for fault in ('type','owner','mode')),
                    'unexpected installed release','installed executable is not immutable to service',
                    'noncanonical dedicated state directory','expected private service-owned state directory',
                    'unsafe service credential or configuration file','service configuration size refused',
                    'duplicate service configuration field','invalid service configuration number','missing service credential path',
                    'service credentials must stay inside dedicated state','explicit encrypted HA configuration required',
                    'service credential paths must be distinct','expected the immutable installed etcd gateway',
                    'dedicated runtime path is visible to HA API service','dedicated Linux HA API preflight only',
                    *('dedicated runtime path is visible to HA API service: '+str(i) for i in range(7)),
                    'unexpected service identity','invalid local preflight',
                    *('invalid local preflight at '+stage for stage in ('process','release','state-parent','state-config','runtime-paths')),
                )
                lines=set(journal.splitlines())
                for reason in preflight_reasons:
                    if 'HA API service isolation refused: '+reason in lines:
                        print('Observed exact preflight refusal: '+reason,flush=True)
                for label in ('HA runtime flags do not match explicit configured policy','Pending HA API credential provision','HA API-only process listening','HA control-plane role active','API process exited unexpectedly','API certificate has expired'):
                    if any(line.startswith(label) for line in lines):print('Observed diagnostic class: '+label,flush=True)
            raise SystemExit(1) from None
        finally:
            if created_unit:
                subprocess.run(['systemctl','stop',UNIT],capture_output=True,timeout=40)
                UNITFILE.unlink(missing_ok=True);subprocess.run(['systemctl','daemon-reload'],capture_output=True,timeout=30)
            if listener is not None:
                listener.close();SENTINEL.unlink(missing_ok=True)
            # Dedicated runner discarded; do not recursively remove host paths
            # or upload state, keys, raw API responses or unrestricted journal.


if __name__=='__main__':main()
