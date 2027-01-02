#!/usr/bin/env python3
"""Fail-closed preflight for the opt-in non-root packaged HA systemd unit.
Not a general launcher or a replacement for native HA authority validation.
Reports fixed diagnostics only: never print credentials, config or paths.
"""
import json
import os
from pathlib import Path
import stat
import sys

STATE = Path('/var/lib/bloodk8s-ha')
RELEASE = Path('/var/lib/bloodk8s-ha-release/current')
RUNTIME_FILES = (
    '/run/bloodk8s/containerd.sock', '/run/containerd/containerd.sock',
    '/run/crio/crio.sock', '/run/docker.sock',
    '/var/lib/bloodk8s/control-plane/auth.token',
    '/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db',
    '/etc/cni/net.d/10-bloodk8s.conflist',
)


class Refused(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def process_status(text, uid, gid):
    fields={}
    for line in text.splitlines():
        key,sep,value=line.partition(':')
        if sep and key in ('Uid','Gid','Groups','NoNewPrivs','CapInh','CapEff','CapPrm','CapBnd','CapAmb'):
            require(key not in fields,'ambiguous process privilege status')
            fields[key]=value.split()
    require(uid>0 and gid>0,'non-root dedicated service identity required')
    require(fields.get('Uid')==[str(uid)]*4 and fields.get('Gid')==[str(gid)]*4,
            'non-root dedicated service identity required')
    require('Groups' in fields and set(fields['Groups'])<= {str(gid)},'unexpected supplementary service groups')
    require(fields.get('NoNewPrivs')==['1'],'NoNewPrivileges required')
    for key in ('CapInh','CapEff','CapPrm','CapBnd','CapAmb'):
        values=fields.get(key,[])
        require(len(values)==1 and int(values[0],16)==0,'empty capability sets required')


def root_owned_tree(path):
    # Trusted installed revision, not writable by the service. The only
    # permitted release symlink is the root-owned current pointer.
    for item in (path,*path.parents):
        info=item.lstat()
        # Report a fixed public ancestor class and fault type, not the
        # actual release revision/path or ownership values. Never relax it.
        scope={Path('/'):'root',Path('/opt'):'opt',Path('/var'):'var',Path('/var/lib'):'var-lib'}.get(item)
        if scope is None:scope='release-tree' if item.is_relative_to(RELEASE.parent) else 'other-ancestor'
        fault=('type' if not stat.S_ISDIR(info.st_mode) else 'owner' if info.st_uid!=0 else 'mode' if info.st_mode&0o022 else '')
        require(not fault,'installed release directory is not immutable to service: '+scope+' '+fault)


def installed_release():
    pointer=RELEASE.lstat()
    require(pointer.st_uid==0 and (stat.S_ISLNK(pointer.st_mode) or stat.S_ISDIR(pointer.st_mode)),
            'invalid installed release pointer')
    root_owned_tree(RELEASE.parent)
    release=RELEASE.resolve(strict=True)
    require(release==Path(__file__).resolve(strict=True).parent.parent,'unexpected installed release')
    root_owned_tree(release)
    for relative in ('bin/bloodk8s','bin/blood-tls','adapter/etcd/gateway.py',
                     'scripts/ha-service-preflight.py','scripts/run-ha-api.sh','scripts/serve-api.sh',
                     'scripts/systemd-health.sh'):
        file=release/relative
        root_owned_tree(file.parent)
        info=file.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and not info.st_mode&0o022,
                'installed executable is not immutable to service')
    return release


def state_directory(path,uid):
    require(path.is_absolute() and path==path.resolve(strict=True),'noncanonical dedicated state directory')
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700,
            'expected private service-owned state directory')


def private_file(path,uid,limit,read=False):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==uid and info.st_nlink==1 and
                stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=limit,
                'unsafe service credential or configuration file')
        if read:
            with os.fdopen(os.dup(fd),'rb') as source:
                raw=source.read(limit+1)
            require(0<len(raw)<=limit,'service configuration size refused')
            return raw
    finally:
        os.close(fd)


def strict_object(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,'duplicate service configuration field')
        result[key]=value
    return result


def bad_number(_):
    raise Refused('invalid service configuration number')


def credential_in_state(state,value,uid):
    require(isinstance(value,str),'missing service credential path')
    path=Path(value)
    require(path.is_absolute() and '..' not in path.parts and path==path.resolve(strict=True) and
            path.is_relative_to(state) and path!=state,'service credentials must stay inside dedicated state')
    parent=path.parent
    while parent!=state:
        state_directory(parent,uid)
        parent=parent.parent
    private_file(path,uid,128*1024)
    return path


def config_paths(state,release,uid):
    state_directory(state,uid)
    raw=private_file(state/'etcd.config.json',uid,16384,read=True)
    config=json.loads(raw,object_pairs_hook=strict_object,parse_constant=bad_number)
    require(isinstance(config,dict) and config.get('control_plane_mode') in ('ha-api-only','ha-runtime-bound') and
            config.get('storage_encryption')=='aead-v1','explicit encrypted HA configuration required')
    names=[credential_in_state(state,config.get(name),uid) for name in ('ca','certificate','private_key','auth_file')]
    require(len(set(names))==len(names),'service credential paths must be distinct')
    gateway=config.get('gateway')
    require(isinstance(gateway,str) and Path(gateway).is_absolute() and '..' not in Path(gateway).parts and
            Path(gateway).resolve(strict=True)==release/'adapter/etcd/gateway.py',
            'expected the immutable installed etcd gateway')
    # Native startup subsequently validates actual storage/auth/runtime policy
    # and TLS identity. Preflight does not infer or mutate authority.


def verify_runtime_paths_hidden():
    for i,path in enumerate(RUNTIME_FILES):
        try:
            os.stat(path,follow_symlinks=False)
        except (FileNotFoundError,PermissionError):
            continue
        raise Refused('dedicated runtime path is visible to HA API service: '+str(i))


def checked(stage, operation, *args):
    # Fixed stage identifiers distinguish unexpected system-call errors from
    # an explicit policy refusal without disclosing local paths or values.
    try:
        return operation(*args)
    except Refused:
        raise
    except (OSError,ValueError,TypeError,UnicodeError):
        raise Refused('invalid local preflight at '+stage) from None


def main():
    require(sys.platform=='linux' and len(sys.argv)==1,'dedicated Linux HA API preflight only')
    uid,gid=os.geteuid(),os.getegid()
    checked('process',process_status,Path('/proc/self/status').read_text(),uid,gid)
    require(os.getuid()==uid and os.getgid()==gid and set(os.getgroups())<={gid},'unexpected service identity')
    release=checked('release',installed_release)
    checked('state-parent',root_owned_tree,STATE.parent)
    checked('state-config',config_paths,STATE,release,uid)
    checked('runtime-paths',verify_runtime_paths_hidden)
    print('PASS: non-root HA API service privilege and private state preflight')


if __name__=='__main__':
    try:
        main()
    except Refused as exc:
        print('HA API service isolation refused: '+str(exc),file=sys.stderr)
        sys.exit(1)
    except (OSError,ValueError,TypeError,UnicodeError):
        print('HA API service isolation refused: invalid local preflight',file=sys.stderr)
        sys.exit(1)
