#!/usr/bin/env python3
"""Actual two TLS HA API instances and real encrypted authenticated etcd.
No runtime HA claim: fixture is intentionally API-only and requires the real
ha-api-only implementation. All credentials/state/ports are disposable.
"""
import argparse
import base64
import collections
import http.client
import hmac
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
P=runpy.run_path(str(ROOT/'tests/etcd-rbac-api-live.py'))
S=runpy.run_path(str(ROOT/'tests/etcd-api-live.py'))
E=runpy.run_path(str(ROOT/'tests/etcd-live.py'))
Gate=runpy.run_path(str(ROOT/'tests/ha-transport-gate.py'))['Gate']
Cluster,rbac=P['ScopedCluster'],P['rbac_fixture']
read,private=E['read'],S['private']
prefix_read=runpy.run_path(str(ROOT/'tests/etcd-records-api-live.py'))['prefix_read']
PREFIX=b'/bloodk8s/api-live/'
LEASE_TTL=10
MAX_RTO=90


def require(ok,msg):
    if not ok:raise AssertionError(msg)


def owner(cluster):
    kv=cluster.transport(0,'range',read(PREFIX+b'writer-epoch')).get('kvs',[])
    return None if not kv else (base64.b64decode(kv[0]['value']),str(kv[0].get('lease','0')))


def durable_mode(cluster):
    records=cluster.transport(0,'range',read(PREFIX+b'control-plane-mode')).get('kvs',[])
    require(len(records)==1,'durable HA control-plane marker missing')
    kv=records[0]
    require(base64.b64decode(kv['value'])==b'bloodk8s-control-plane-ha-api-only-v1' and int(kv.get('lease','0'))==0,'HA marker incorrect or leased')
    return int(kv['mod_revision'])


def single_mode_refused(work,instance,cluster,marker):
    require(owner(cluster) is None and durable_mode(cluster)==marker,'HA epoch not released or mode marker changed')
    work.mkdir(mode=0o700);config=json.loads((instance.state/'etcd.config.json').read_bytes())
    config.pop('control_plane_mode');config['initialize']=False
    private(work/'etcd.config.json',json.dumps(config).encode());private(work/'storage.keys',(instance.state/'storage.keys').read_bytes())
    env=dict(instance.env,BLOODK8S_STATE_DIR=str(work))
    subprocess.run(['bash',str(ROOT/'scripts/auth-token.sh'),'init'],env=env,check=True,capture_output=True,timeout=10)
    before=prefix_read(cluster,PREFIX)
    for args,msg in ((['--ha-api',str(instance.api_port)],b'HA control-plane mode required'),([],b'etcd control-plane mode mismatch')):
        result=subprocess.run([str(ROOT/'bin/bloodk8s'),*args],cwd=work,env=env,capture_output=True,timeout=25)
        require(result.returncode!=0 and msg in result.stderr+result.stdout,'single-mode attempt did not fail at explicit native mode gate')
        require(not any((work/name).exists() for name in ('etcd.writer','etcd.lease','etcd.pending','ha.role')),'single-mode attempt created ownership state')
        if args:
            require(not (work/'cluster.backend').exists(),'single configuration entered HA prepare/backend path')
        else:
            fmt='bloodk8s-etcd-records-v1:' if config['storage_format']=='records-v1' else 'bloodk8s-etcd-v1:'
            expected=fmt+'\n'+config['cluster']+'\n'+config['etcd_cluster_id']+'\naead-v1'
            require((work/'cluster.backend').read_text()==expected,'ordinary startup did not reach the exact valid single-mode remote backend gate')
        require(owner(cluster) is None and durable_mode(cluster)==marker,'single-mode attempt altered HA epoch/mode')
        require(prefix_read(cluster,PREFIX)==before,'single-mode attempt modified actual durable etcd key/value/revision vector')


class Instance:
    def __init__(self,work,cluster,ports,*,initialize,layout,endpoint,account,keyring=None,auth_source=None,runtime_policy=None):
        self.work=work;work.mkdir(mode=0o700);self.state=work/'state';self.state.mkdir(mode=0o700)
        self.api_port,self.tls_port=ports;self.cluster=cluster;self.process=None
        self.env=dict(os.environ,BLOODK8S_STATE_DIR=str(self.state),BLOODK8S_TLS_PORT=str(self.tls_port),KUBECONFIG=str(work/'kubeconfig'),PATH=str(ROOT/'bin')+':'+os.environ['PATH'])
        for name in ('BLOODK8S_CRI_ENDPOINT','BLOODK8S_NETWORK_SYNC','BLOODK8S_REMOTE_HEALTH_BOOTSTRAP','BLOODK8S_REMOTE_SCHEDULING'):self.env.pop(name,None)
        response=cluster.transport(0,'range',read(PREFIX+b'writer-epoch'))
        config={'cluster':'api-live','endpoint':endpoint,'ca':str(cluster.ca),'certificate':str(cluster.client),'private_key':str(cluster.key),'gateway':str(ROOT/'adapter/etcd/gateway.py'),'auth_file':str(cluster.accounts[account][0]),'etcd_cluster_id':str(response['header']['cluster_id']),'initialize':initialize,'storage_format':layout,'storage_encryption':'aead-v1','control_plane_mode':'ha-api-only','lease_ttl_seconds':LEASE_TTL}
        if runtime_policy is not None:
            require(isinstance(runtime_policy,dict) and set(runtime_policy)=={"health_bootstrap","remote_scheduling"} and
                    all(type(v) is bool for v in runtime_policy.values()) and
                    (runtime_policy["health_bootstrap"] or not runtime_policy["remote_scheduling"]),"invalid fixture runtime policy")
            config["control_plane_mode"]="ha-runtime-bound"
            config["ha_remote_runtime_policy"]=runtime_policy
            self.env["BLOODK8S_REMOTE_HEALTH_BOOTSTRAP"]=str(int(runtime_policy["health_bootstrap"]))
            self.env["BLOODK8S_REMOTE_SCHEDULING"]=str(int(runtime_policy["remote_scheduling"]))
        private(self.state/'etcd.config.json',json.dumps(config).encode())
        if keyring is None:
            subprocess.run(['python3',str(ROOT/'scripts/storage-keys.py'),'--state-dir',str(self.state),'init-remote'],env=self.env,check=True,capture_output=True,timeout=30)
        else:private(self.state/'storage.keys',keyring)
        if auth_source is not None:
            provision=['python3',str(ROOT/'scripts/ha-auth-provision.py'),'--source',str(auth_source),'--destination',str(self.state)]
            for action in ('provision','verify'):
                subprocess.run(provision+[action],env=self.env,check=True,capture_output=True,timeout=30)
            # Reproduce the exact interrupted offline publication marker after
            # credential files were written, then require both real entry
            # points to fail rather than create a divergent API identity.
            pending=self.state/'ha-auth.pending';private(pending,b'bloodk8s-ha-auth-provision-v1')
            for command in (['bash',str(ROOT/'scripts/run-ha-api.sh'),str(self.api_port),str(self.tls_port)],[str(ROOT/'bin/bloodk8s'),'--ha-api',str(self.api_port)]):
                blocked=subprocess.run(command,cwd=self.state,env=self.env,capture_output=True,timeout=20)
                require(blocked.returncode!=0 and b'Pending HA API credential provision; resume offline' in blocked.stderr+blocked.stdout,'pending credential publication did not block real API entry point')
                require(not any((self.state/name).exists() for name in ('ha.role','cluster.backend','etcd.writer','etcd.lease')),'pending publication acquired API/storage role')
            for action in ('provision','verify'):
                subprocess.run(provision+[action],env=self.env,check=True,capture_output=True,timeout=30)
            require(not pending.exists(),'exact offline resume did not clear pending marker')
        with (work/'kubeconfig').open('wb') as f:
            subprocess.run(['bash',str(ROOT/'scripts/kubeconfig.sh')],env=self.env,stdout=f,stderr=subprocess.DEVNULL,check=True,timeout=10)
        self.token=subprocess.check_output(['bash',str(ROOT/'scripts/auth-token.sh'),'read'],env=self.env,stderr=subprocess.DEVNULL,timeout=10).decode().strip()
        if auth_source is None:
            subprocess.run(['bash',str(ROOT/'scripts/auth-readers.sh'),'add-leader','ha-probe'],env=self.env,capture_output=True,check=True,timeout=10)
        self.leader_token=subprocess.check_output(['bash',str(ROOT/'scripts/auth-readers.sh'),'leader-token','ha-probe'],env=self.env,stderr=subprocess.DEVNULL,timeout=10).decode().strip()
        self.context=ssl.create_default_context(cafile=self.state/'api.crt')

    def start(self):
        require(self.process is None,'instance already started')
        with (self.work/'server.log').open('ab') as f:
            self.process=subprocess.Popen(['bash',str(ROOT/'scripts/run-ha-api.sh'),str(self.api_port),str(self.tls_port)],env=self.env,cwd=self.state,stdout=f,stderr=f,start_new_session=True)
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            require(self.process.poll() is None,'HA instance exited before liveness')
            if self.req('GET','/livez',authenticated=False)[0]==200:return
            time.sleep(.2)
        raise AssertionError('HA instance liveness deadline exceeded')

    def req(self,method,path,obj=None,*,authenticated=True,leader_probe=False,timeout=5):
        headers={'Accept':'application/json'};body=None
        if authenticated:headers['Authorization']='Bearer '+(self.leader_token if leader_probe else self.token)
        if obj is not None:body=json.dumps(obj).encode();headers['Content-Type']='application/json'
        conn=http.client.HTTPSConnection('127.0.0.1',self.tls_port,context=self.context,timeout=timeout)
        try:
            conn.request(method,path,body,headers);response=conn.getresponse();raw=response.read(4*1024*1024+1)
            require(len(raw)<=4*1024*1024,'oversized real API response')
            if path=='/leaderz' and (response.status,raw.strip()) in ((200,b'ok'),(503,b'not leader')):
                require('no-store' in (response.getheader('Cache-Control') or ''),'native leader probe is cacheable')
            return response.status,raw
        except (OSError,http.client.HTTPException):return 0,b''
        finally:conn.close()

    def kc(self,*args):
        return subprocess.check_output([os.environ.get('KUBECTL','kubectl'),'--request-timeout=25s',f'--cache-dir={self.work / "cache"}',*args],env=self.env,stderr=subprocess.DEVNULL,timeout=32)

    def kill(self):
        require(self.process is not None and self.process.poll() is None,'no live primary instance to kill')
        os.killpg(self.process.pid,signal.SIGKILL);self.process.wait(timeout=5);self.process=None

    def stop(self):
        if self.process is None:return
        if self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:os.killpg(self.process.pid,signal.SIGKILL);self.process.wait(timeout=5)
        self.process=None


def native_fenced(response,*,during_transition=False):
    code,raw=response
    if code!=503:return False
    try:status=json.loads(raw)
    except (ValueError,UnicodeError):return False
    messages={'Control-plane writer unavailable'}
    if during_transition:messages.add('Cluster state unavailable')
    return status.get('kind')=='Status' and status.get('reason')=='ServiceUnavailable' and status.get('message') in messages


def native_leader(response,expected):
    code,raw=response
    return code==expected and raw.strip()==(b'ok' if expected==200 else b'not leader')


def await_leader(instance,expected,deadline=60):
    until=time.monotonic()+deadline
    while time.monotonic()<until:
        response=instance.req('GET','/leaderz',leader_probe=True)
        if native_leader(response,expected):return
        time.sleep(.2)
    raise AssertionError(f'actual leader endpoint never returned {expected}')


def namespace_body(name):return {'apiVersion':'v1','kind':'Namespace','metadata':{'name':name}}


def create(instance,name):
    code,raw=instance.req('POST','/api/v1/namespaces',namespace_body(name),timeout=8)
    if code!=201:return code,None
    m=json.loads(raw)['metadata'];require(m['name']==name and m['uid'] and int(m['resourceVersion'])>0,'invalid acknowledged resource identity')
    return code,{'name':name,'uid':m['uid'],'rv':m['resourceVersion']}


def get(instance,name):
    code,raw=instance.req('GET','/api/v1/namespaces/'+name,timeout=12)
    if code!=200:return code,None
    m=json.loads(raw)['metadata'];return code,{'name':name,'uid':m['uid'],'rv':m['resourceVersion']}


def verified_acknowledgements(active,anchor,acked):
    # Logical durable watch journal must replay exact acknowledged identities/RVs;
    # a current object listing alone cannot prove acknowledged event continuity.
    code,raw=active.req('GET','/api/v1/namespaces?watch=true&resourceVersion='+anchor['rv']+'&timeoutSeconds=2',timeout=30)
    require(code==200,'failover watch request failed')
    events=[json.loads(line) for line in raw.splitlines() if line.strip()]
    require(not any(e.get('type')=='ERROR' for e in events),'durable watch emitted error')
    seen=collections.Counter((e['object']['metadata']['name'],e['object']['metadata']['uid'],e['object']['metadata']['resourceVersion']) for e in events if e.get('type')=='ADDED')
    lost=[];duplicates=[]
    for ack in acked:
        code,value=get(active,ack['name'])
        if code!=200 or value!=ack or seen[(ack['name'],ack['uid'],ack['rv'])]==0:lost.append(ack['name'])
        if seen[(ack['name'],ack['uid'],ack['rv'])]>1:duplicates.append(ack['name'])
    return len(lost),len(duplicates)


def exercise(work,cluster,mode,layout):
    ports=E['free_ports'](4);gate=Gate(cluster.endpoints[0]);primary=standby=None;stop=threading.Event();stop_writes=threading.Event();faulted=threading.Event();failed=[];acks=[];uncertain=[];reads=collections.Counter();lock=threading.Lock();threads=[]
    try:
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=gate.endpoint,account='ha-primary')
        standby=Instance(work/'standby',cluster,ports[2:],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state)
        # Same cluster/client authorization, deliberately distinct transport TLS
        # certificates and datastore credentials. No secret value is reported.
        require(hmac.compare_digest(primary.token,standby.token) and hmac.compare_digest(primary.leader_token,standby.leader_token),'HA replicas have different logical client auth policy')
        require((primary.state/'api.crt').read_bytes()!=(standby.state/'api.crt').read_bytes(),'HA fixture TLS identity was copied instead of generated independently')
        require(json.loads((primary.state/'etcd.config.json').read_bytes())['auth_file']!=json.loads((standby.state/'etcd.config.json').read_bytes())['auth_file'],'HA datastore credentials were not independent')
        require(hmac.compare_digest((primary.state/'ha-auth.shared').read_bytes(),(standby.state/'ha-auth.shared').read_bytes()),'shared local policy digest differs')
        for instance in (primary,standby):
            for command in (['bash',str(ROOT/'scripts/auth-token.sh'),'rotate'],['bash',str(ROOT/'scripts/auth-readers.sh'),'add-leader','forbidden-unilateral-change']):
                refused=subprocess.run(command,env=instance.env,capture_output=True,timeout=15)
                require(refused.returncode!=0,'shared offline credential policy permitted unilateral mutation')
        subprocess.run(['python3',str(ROOT/'scripts/ha-auth-provision.py'),'--source',str(primary.state),'--destination',str(standby.state),'verify'],env=primary.env,check=True,capture_output=True,timeout=30)
        primary.start();await_leader(primary,200);first_owner=owner(cluster);require(first_owner is not None and int(first_owner[1])!=0,'no actual primary lease')
        marker=durable_mode(cluster)
        require(json.loads(primary.kc('get','nodes','-o','json'))['items']==[],'HA boot synthesized local node')
        standby.start();await_leader(standby,503);require(owner(cluster)==first_owner,'standby preempted live owner')
        for instance,expected in ((primary,200),(standby,503)):
            code,raw=instance.req('GET','/leaderz',authenticated=False)
            if code not in (401,403):
                category='leader-text' if raw.strip() in (b'ok',b'not leader') else 'json' if raw.startswith(b'{') else 'empty' if not raw else 'other'
                detail={}
                if category=='json':
                    try:
                        status=json.loads(raw);detail={'reason':status.get('reason'),'message':status.get('message')}
                    except ValueError:detail={'reason':'malformed-json'}
                print(json.dumps({'unauth_leader_precondition_failed':True,'replica':'primary' if instance is primary else 'standby','code':code,'body_class':category,**detail}),file=sys.stderr,flush=True)
            require(code in (401,403),'unauthenticated leader probe did not return actual auth denial')
            require(native_leader(instance.req('GET','/leaderz'),expected),'actual admin leader probe mismatch')
            require(instance.req('GET','/api/v1/namespaces',leader_probe=True)[0]==403,'leader probe credential gained resource access')
            body={'apiVersion':'v1','kind':'Namespace','metadata':{'name':'ha-probe-must-not-write'}}
            require(instance.req('POST','/api/v1/namespaces',body,leader_probe=True)[0]==403,'leader probe credential gained mutation access')
        require(native_fenced(standby.req('POST','/api/v1/namespaces',namespace_body('ha-standby-must-not-write'))),'standby did not return native fenced write denial')
        require(native_fenced(standby.req('GET','/api/v1/namespaces')),'standby did not return native fenced read denial')
        require(native_fenced(standby.req('GET','/api/v1/namespaces?watch=true&timeoutSeconds=1')),'standby did not return native fenced watch denial')
        code,anchor=create(primary,'ha-anchor');require(code==201,'primary anchor creation failed')
        require(json.loads(primary.kc('get','namespace','ha-anchor','-o','json'))['metadata']['uid']==anchor['uid'],'stock kubectl identity mismatch')
        def writer():
            try:
                for i in range(30):
                    if stop_writes.is_set():break
                    name=f'ha-load-{i:02d}';code,ack=create(primary,name)
                    with lock:
                        if ack:acks.append(ack)
                        else:uncertain.append((name,code))
                    stop_writes.wait(.1)
            except Exception as e:failed.append(type(e).__name__)
        def reader(instance,label):
            try:
                while not stop.is_set():
                    code,value=get(instance,'ha-anchor')
                    if code==200:require(value==anchor,'reader identity mismatch')
                    with lock:
                        reads[f'{label}:{code}']+=1
                        if faulted.is_set():reads[f'postfault_{label}:{code}']+=1
                    stop.wait(.2)
            except Exception as e:failed.append(type(e).__name__)
        threads=[threading.Thread(target=writer),threading.Thread(target=reader,args=(primary,'primary')),threading.Thread(target=reader,args=(standby,'standby'))]
        for t in threads:t.start()
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            with lock:
                if len(acks)>=4 and reads['primary:200']>=1 and sum(v for k,v in reads.items() if k.startswith('standby:'))>=1:break
            require(not failed,'before-fault background load failed');time.sleep(.15)
        else:raise AssertionError('insufficient actual background load before fault')
        fault=time.monotonic();faulted.set()
        if mode=='sigkill':primary.kill()
        else:gate.cut()
        # Stop new background requests, but retain acknowledged in-flight writes,
        # including a response arriving immediately after fault injection.
        stop_writes.set()
        # Continue independent actual reads throughout failover; measure RTO
        # immediately when an acknowledged replacement-owner write arrives.
        deadline=fault+MAX_RTO;leader_ms=None;write_ms=None;ack=None;attempts=[]
        while time.monotonic()<deadline:
            if native_leader(standby.req('GET','/leaderz',leader_probe=True,timeout=3),200):
                if leader_ms is None:leader_ms=(time.monotonic()-fault)*1000
                name=f'ha-failover-{len(attempts)}';code,ack=create(standby,name);attempts.append(code)
                if code==201:write_ms=(time.monotonic()-fault)*1000;break
                # A timed out/failed acknowledgement may still have committed.
                uncertain.append((name,code))
            time.sleep(.2)
        require(ack is not None and write_ms is not None and write_ms<=MAX_RTO*1000,'no successful real new-writer mutation within RTO bound')
        # Continue real mutation/read workload on the elected replacement,
        # keeping RTO tied only to the first acknowledged mutation.
        post_acks=[ack]
        for i in range(4):
            code,more=create(standby,f'ha-post-failover-{i}')
            require(code==201 and more is not None,'new writer failed bounded post-failover mutation')
            post_acks.append(more)
        stop.set()
        for t in threads:t.join(timeout=15);require(not t.is_alive(),'background request did not terminate')
        require(not failed,'background load failed')
        require(any(k.startswith('postfault_') for k in reads),'no actual read traffic during failover')
        new_owner=owner(cluster);require(new_owner is not None and new_owner!=first_owner and int(new_owner[1])!=0,'no actual new writer lease')
        require(durable_mode(cluster)==marker,'HA mode marker changed at takeover')
        require(standby.req('GET','/api/v1/namespaces',leader_probe=True)[0]==403,'replacement leader probe acquired resource access')
        require(standby.req('POST','/api/v1/namespaces',namespace_body('ha-post-probe-must-not-write'),leader_probe=True)[0]==403,'replacement leader probe acquired mutation access')
        require(get(standby,'ha-post-probe-must-not-write')[0]==404,'replacement denied probe write persisted')
        require(json.loads(standby.kc('get','nodes','-o','json'))['items']==[],'HA takeover synthesized local node')
        require(get(standby,'ha-anchor')==(200,anchor),'anchor identity lost on failover')
        lost,duplicate=verified_acknowledgements(standby,anchor,acks+post_acks);require(lost==0 and duplicate==0,'acknowledged resources/journal lost or duplicated')
        require(get(standby,'ha-standby-must-not-write')[0]==404 and get(standby,'ha-probe-must-not-write')[0]==404,'denied pre-fault write persisted')
        # Heal actual network link; previously active process must remain fenced.
        def stale_fenced(name):
            require(primary.req('GET','/livez',authenticated=False)[0]==200,'former active is not actually process-live')
            await_leader(primary,503)
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                if native_fenced(primary.req('GET','/api/v1/namespaces/ha-anchor')):break
                time.sleep(.2)
            else:raise AssertionError('actual durable former-writer role fence not observed')
            require(native_fenced(primary.req('POST','/api/v1/namespaces',namespace_body(name))),'former writer did not return actual native mutation denial')
            require(native_fenced(primary.req('GET','/api/v1/namespaces/ha-anchor')),'former writer did not return actual native read denial')
            require(native_fenced(primary.req('GET','/api/v1/namespaces?watch=true&timeoutSeconds=1')),'former writer did not return actual native watch denial')
            require(owner(cluster)==new_owner and get(standby,name)[0]==404,'former writer altered ownership/data')
            primary.stop()
            require(owner(cluster)==new_owner,'stale supervisor shutdown revoked live replacement lease')
        if mode=='transport-partition':
            gate.heal()
            require(native_fenced(primary.req('POST','/api/v1/namespaces',namespace_body('ha-healed-immediate-must-not-write')),during_transition=True),'immediate healed stale writer did not return actual native storage/role denial')
            require(get(standby,'ha-healed-immediate-must-not-write')[0]==404,'immediate healed stale write persisted')
            stale_fenced('ha-stale-must-not-write');stale_denied=True
        else:stale_denied=None  # a SIGKILLed process cannot itself be resumed
        # Same previously-active local state must never become a fresh contender
        # on restart while the replacement is active. Real liveness + 503 only.
        primary.start();stale_fenced('ha-restarted-must-not-write')
        uncertain_committed=0
        for name,_ in uncertain:
            code,_=get(standby,name);require(code in (200,404),'ambiguous write verification failed')
            uncertain_committed+=int(code==200)
        require(json.loads(standby.kc('get','namespace',ack['name'],'-o','json'))['metadata']['uid']==ack['uid'],'post-failover stock kubectl mismatch')
        print(json.dumps({'core_measurement_partial':True,'mode':mode,'leader_ms':round(leader_ms,3),'rto_ms':round(write_ms,3),'acked':len(acks)+len(post_acks),'lost':lost,'duplicates':duplicate,'stale_restart_denied':True}),file=sys.stderr,flush=True)
        standby.stop();single_mode_refused(work/'single-mode',standby,cluster,marker)
        runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'HA API-only created local CRI socket')
        return {'status':'passed','mode':mode,'layout':layout,'lease_ttl_s':LEASE_TTL,'leader_observed_ms':round(leader_ms,3),'first_acknowledged_new_write_ms':round(write_ms,3),'acknowledged_writes_verified':len(acks)+len(post_acks),'primary_acknowledged_writes':len(acks),'replacement_acknowledged_writes':len(post_acks),'acknowledged_writes_lost':lost,'duplicate_ack_events':duplicate,'uncertain_writes':len(uncertain),'uncertain_writes_committed':uncertain_committed,'background_read_status_counts':dict(reads),'post_fault_write_statuses':attempts,'actual_owner_changed':True,'same_client_policy_verified':True,'unilateral_policy_mutation_refused':True,'pending_policy_entrypoints_refused_and_resumed':True,'distinct_replica_tls_verified':True,'durable_unleased_ha_mode_verified':True,'single_mode_handoff_refused':True,'no_synthetic_local_node':True,'stale_healed_write_denied':stale_denied,'stale_restarted_write_denied':True,'runtime_ha_verified':False}
    finally:
        stop.set();stop_writes.set()
        for t in threads:t.join(timeout=15)
        gate.heal()
        if primary:primary.stop()
        if standby:standby.stop()
        gate.close()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2)
                require(probe.connect_ex(('127.0.0.1',port))!=0,'fixture API listener survived owned process cleanup')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--mode',choices=('sigkill','transport-partition','both'),default='both');p.add_argument('--layout',choices=('records-v1','snapshot-v2'),default='records-v1');args=p.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse existing dedicated runtime')
    require((ROOT/'scripts/run-ha-api.sh').is_file() and (ROOT/'scripts/ha-auth-provision.py').is_file(),'actual HA implementation/shared auth provision not present')
    os.umask(0o077);base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-test-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    modes=('sigkill','transport-partition') if args.mode=='both' else (args.mode,)
    for mode in modes:
        with tempfile.TemporaryDirectory(prefix='ha-failover-',dir=base) as tmp:
            work=Path(tmp);cluster=Cluster(work)
            try:
                for i in range(3):cluster.start(i)
                cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':PREFIX,'ha-primary':PREFIX,'ha-standby':PREFIX})
                print(json.dumps(exercise(work,cluster,mode,args.layout),sort_keys=True),flush=True)
            except Exception as e:
                print(json.dumps({'status':'failed','mode':mode,'layout':args.layout,'failure_type':type(e).__name__},sort_keys=True),flush=True)
                raise
            finally:cluster.cleanup()


if __name__=='__main__':main()
