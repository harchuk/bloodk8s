#!/usr/bin/env python3
"""Install the exact official release Go toolchain without sudo or system changes.
No pre-existing tree or tool cache is accepted as a newly verified install.
"""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import re
import subprocess
import sys
import tarfile
import tempfile

# Official https://go.dev/dl/ Linux amd64 binary archive for Go 1.26.12.
GO_VERSION='go1.26.12'
GO_ARCHIVE=GO_VERSION+'.linux-amd64.tar.gz'
GO_ARCHIVE_SHA='625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f'
PROJECT=Path(__file__).resolve().parents[1]
HOME=PROJECT/'.deps/go-release'
MARKER='.archive-sha256'


def require(ok,message):
    if not ok:raise ValueError(message)


def digest(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'unsafe Go executable/archive file')
        return hashlib.file_digest(source,'sha256').hexdigest()


def extract_verified(archive,dest):
    # The caller has already independently checked the official SHA. Enforce
    # bounded regular archive members as a second extraction boundary.
    require(archive.stat().st_size<=128*1024*1024,'oversized Go archive')
    names=set();total=0
    with tarfile.open(archive,'r:gz') as source:
        for member in source:
            name=member.name.rstrip('/') if member.isdir() else member.name
            path=PurePosixPath(name)
            require(path.parts and path.parts[0]=='go' and not path.is_absolute() and '..' not in path.parts and
                    str(path)==name and name not in names and (member.isfile() or member.isdir()) and not member.mode&0o7000,
                    'unsafe Go archive member')
            names.add(name);require(len(names)<=100000,'Go archive member bound')
            require(0<=member.size<=128*1024*1024,'Go archive file bound')
            total+=member.size;require(total<=512*1024*1024,'Go archive extraction bound')
        require({'go/bin/go','go/VERSION'}<=names,'Go archive expected files missing')
        source.extractall(dest,filter='data')


def safe_marker(root):
    require(root.is_absolute() and root==root.resolve(strict=True),'noncanonical release Go root')
    info=root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode&0o022,'unsafe release Go root')
    fd=os.open(root/MARKER,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,
                'unsafe release Go archive marker')
        raw=source.read(131)
        require(re.fullmatch((GO_ARCHIVE_SHA+r'\n[0-9a-f]{64}\n').encode(),raw) is not None,'release Go archive digest marker mismatch')
        return raw.splitlines()[1].decode()


def go_environment(env):
    result=dict(env,GOTOOLCHAIN='local',GOENV='off',GOWORK='off')
    result.pop('GOROOT',None)
    return result


def check_version(root,env):
    tool=root/'bin/go'
    info=tool.lstat()
    require(tool==tool.resolve(strict=True) and stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1 and not info.st_mode&0o022 and os.access(tool,os.X_OK),'unsafe or missing Go executable')
    local=go_environment(env)
    version=subprocess.check_output([str(tool),'version'],env=local,text=True).strip()
    require(version=='go version '+GO_VERSION+' linux/amd64','unexpected release Go toolchain version')
    actual=Path(subprocess.check_output([str(tool),'env','GOROOT'],env=local,text=True).strip())
    require(actual==root and actual.resolve(strict=True)==root,'release Go root mismatch')
    return tool


def verified_install(root,env):
    expected=safe_marker(root)
    tool=root/'bin/go'
    require(digest(tool)==expected,'installed Go executable differs from verified archive install')
    tool=check_version(root,env)
    return tool,expected


def install(home):
    require(sys.platform=='linux' and os.uname().machine=='x86_64' and os.geteuid()!=0,'release Go installer requires unprivileged Linux amd64')
    require(home.is_absolute(),'release Go install path must be absolute')
    home.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(home.parent==home.parent.resolve(strict=True),'noncanonical Go install parent')
    parent=home.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid() and not parent.st_mode&0o022,'unsafe Go install parent')
    require(not os.path.lexists(home),'refusing existing Go install destination; choose a fresh directory')
    with tempfile.TemporaryDirectory(prefix='.blood-go-install-',dir=home.parent) as temp:
        stage=Path(temp);archive=stage/GO_ARCHIVE
        subprocess.run(['curl','--proto','=https','--proto-redir','=https','--tlsv1.2','-fLsS','--retry','2','--connect-timeout','15','--max-time','300','--max-filesize','134217728','https://go.dev/dl/'+GO_ARCHIVE,'-o',str(archive)],check=True)
        require(digest(archive)==GO_ARCHIVE_SHA,'official Go release archive checksum mismatch')
        extract_verified(archive,stage)
        staged=stage/'go';tool=check_version(staged,os.environ)
        fd=os.open(staged/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,'wb') as out:out.write((GO_ARCHIVE_SHA+'\n'+digest(tool)+'\n').encode());out.flush();os.fsync(out.fileno())
        # Exclusive outer directory, then publish the compiler into the new
        # private directory. No overwrite or reuse of an existing installation.
        home.mkdir(mode=0o700)
        os.rename(staged,home/'go')
    tool,_=verified_install(home/'go',os.environ)
    print('PASS: official checksum-pinned '+GO_VERSION+' Linux amd64 archive and exact installed compiler',flush=True)
    print(tool)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--root',type=Path,default=HOME);args=parser.parse_args()
    install(args.root)


if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError,tarfile.TarError):
        print('Official Go release installer refused or failed; no system toolchain changed',file=sys.stderr);sys.exit(1)
