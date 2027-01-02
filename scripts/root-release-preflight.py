#!/usr/bin/env python3
"""Optional root-runtime release guard. Fixed trusted external pin and package.
The installed unit verifies this independent checker before executing it.
Never run an unverified copy from an unchecked release pathname as root.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

TRUST=Path('/etc/bloodk8s-root-profile')
ROOT=Path('/var/lib/bloodk8s-root-release')
PIN=TRUST/'release-pin.json'
MAX_FILES=1000
MAX_FILE=64*1024*1024
MAX_TOTAL=128*1024*1024
MAX_MANIFEST=256*1024


class Refused(ValueError):pass


def require(ok,reason):
    if not ok:raise Refused(reason)


def trusted_directory(path):
    for part in (path,*path.parents):
        info=part.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o022,
                'unsafe root release or trust ancestor')


def trusted_reader(path,limit,mode=None):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1 and not info.st_mode&0o022 and
                0<=info.st_size<=limit and (mode is None or stat.S_IMODE(info.st_mode)==mode),
                'unsafe root release or trust file')
        return os.fdopen(os.dup(fd),'rb'),info
    finally:os.close(fd)


def private_pin(path):
    trusted_directory(path.parent)
    with trusted_reader(path,512,0o600)[0] as source:raw=source.read(513)
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,'duplicate root release pin field');out[k]=v
        return out
    v=json.loads(raw,object_pairs_hook=unique)
    require(isinstance(v,dict) and set(v)=={'commit','manifestSha256'} and
            all(isinstance(v[k],str) for k in v) and re.fullmatch('[a-f0-9]{40}',v['commit']) and
            re.fullmatch('[a-f0-9]{64}',v['manifestSha256']),'invalid root release pin')
    return v


def manifest_entries(raw):
    require(0<len(raw)<=MAX_MANIFEST,'invalid root release manifest size')
    entries={}
    for line in raw.decode('utf-8').splitlines():
        digest,sep,name=line.partition('  ')
        require(sep and re.fullmatch('[a-f0-9]{64}',digest) and 0<len(name)<=512 and
                re.fullmatch(r'[A-Za-z0-9_.@%+/-]+',name),'invalid root release manifest entry')
        path=PurePosixPath(name)
        require(not path.is_absolute() and str(path)==name and '..' not in path.parts and
                name!='MANIFEST.sha256' and name not in entries,'unsafe root release manifest entry')
        entries[name]=digest
    require(0<len(entries)<MAX_FILES,'invalid root release manifest count')
    return entries


def verify_release(root,pin):
    trusted_directory(root)
    revision=root/'releases'/pin['commit'];trusted_directory(revision)
    pointer=root/'current';pointer_info=pointer.lstat()
    info=pointer_info
    require(stat.S_ISLNK(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1 and
            os.readlink(pointer)==str(revision),'invalid exact root release pointer')
    with trusted_reader(revision/'MANIFEST.sha256',MAX_MANIFEST)[0] as source:raw=source.read(MAX_MANIFEST+1)
    require(hashlib.sha256(raw).hexdigest()==pin['manifestSha256'],'root release manifest pin mismatch')
    entries=manifest_entries(raw)
    required={'bin/bloodk8s','bin/blood-cri','bin/blood-tls','scripts/run.sh','scripts/serve-api.sh',
              'scripts/setup-runtime.sh','scripts/systemd-health.sh','scripts/root-release-preflight.py',
              'network/bloodk8s-guard','network/service-sync.py','network/10-bloodk8s.conflist','network/Corefile',
              'build-info.json'}
    require(required<=set(entries),'root release required files missing')
    expected_dirs={str(parent) for name in entries for parent in PurePosixPath(name).parents if str(parent)!="."}
    actual=set();actual_dirs=set();total=0;members=0
    for current,dirs,files in os.walk(revision,followlinks=False):
        current=Path(current);trusted_directory(current)
        for name in dirs:
            members+=1;require(members<=MAX_FILES,'root release members bound')
            sub=current/name;relative=sub.relative_to(revision).as_posix()
            require(relative in expected_dirs and relative not in actual_dirs,'unlisted root release directory')
            trusted_directory(sub);actual_dirs.add(relative)
        for name in files:
            members+=1;require(members<=MAX_FILES,'root release members bound')
            path=current/name;relative=path.relative_to(revision).as_posix()
            if relative=='MANIFEST.sha256':continue
            require(relative in entries and relative not in actual,'unlisted root release file')
            source,info=trusted_reader(path,MAX_FILE)
            with source:
                total+=info.st_size;require(total<=MAX_TOTAL,'root release byte bound')
                require(hashlib.file_digest(source,'sha256').hexdigest()==entries[relative],'root release file digest mismatch')
            actual.add(relative)
    require(actual==set(entries) and actual_dirs==expected_dirs,'root release manifest tree mismatch')
    with trusted_reader(revision/'build-info.json',MAX_MANIFEST)[0] as source:build=json.load(source)
    require(build.get('source_commit')==pin['commit'] and build.get('target')=='linux/amd64','root release provenance mismatch')
    require(os.path.samestat(pointer.lstat(),pointer_info) and os.readlink(pointer)==str(revision),'root release pointer changed')


def main():
    require(sys.platform=='linux' and os.getuid()==os.geteuid()==0 and os.getgid()==os.getegid()==0 and len(sys.argv)==1,'root release checker requires fixed root unit')
    verify_release(ROOT,private_pin(PIN))
    print('PASS: trusted external root release pin and immutable complete tree',flush=True)


if __name__=='__main__':
    try:main()
    except Refused as exc:print('ROOT RELEASE preflight refused: '+str(exc),file=sys.stderr);sys.exit(1)
    except (OSError,ValueError,TypeError,UnicodeError,AttributeError):
        print('ROOT RELEASE preflight refused: invalid local release or trust state',file=sys.stderr);sys.exit(1)
