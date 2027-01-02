#!/usr/bin/env python3
"""Persist a fresh guarded single-node image-unpack durability profile.

Pinned containerd 2.4.2 supports `image_pull_with_sync_fs`; it switches
CRI to local image pull and passes WithSyncFs for unpack. Never infer that
an existing cache is intact, mutate it, or silently opt old runtimes in.
"""
import os
from pathlib import Path
import re
import stat
import sys

HOME=Path("/var/lib/bloodk8s/network")
ROOT=Path("/var/lib/bloodk8s/containerd")
STATE=Path("/run/bloodk8s/containerd-state")
SOCKET=Path("/run/bloodk8s/containerd.sock")
MARKER="image-unpack-syncfs-v1"
MARKER_BYTES=b"bloodk8s-image-unpack-syncfs-v1\n"
PLUGIN="io.containerd.cri.v1.images"
MAX_CONFIG=1024*1024


def require(condition,message):
    if not condition:raise ValueError(message)


def exists(path):
    try:path.lstat();return True
    except FileNotFoundError:return False


def private_chain(path,owner=0):
    # Root-owned, non-group/world-writable real directories, no aliases.
    for part in (path,*path.parents):
        st=part.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==owner and not st.st_mode&0o022,
                "unsafe dedicated runtime directory")
    require(path.resolve()==path,"dedicated runtime path alias")


def read_private(path,owner=0,max_bytes=MAX_CONFIG):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==owner and info.st_nlink==1
                and stat.S_IMODE(info.st_mode)==0o600 and info.st_size<=max_bytes,"invalid private runtime profile/config")
        raw=stream.read(max_bytes+1)
        require(len(raw)==info.st_size<=max_bytes and os.path.samestat(info,path.lstat()),"private profile/config changed")
        return raw


def empty(path,owner=0):
    if not exists(path):return True
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==owner and not st.st_mode&0o022 and path.resolve()==path,
            "unsafe persistent/volatile runtime path")
    with os.scandir(path) as rows:return next(rows,None) is None


def image_config(raw):
    import tomllib
    require(len(raw)<=MAX_CONFIG,"oversized containerd config")
    doc=tomllib.loads(raw.decode("utf-8"))
    require(doc.get("version") in (3,4),"unsupported split CRI image configuration")
    image=doc.get("plugins",{}).get(PLUGIN)
    require(isinstance(image,dict),"missing split CRI image plugin")
    return image


def supported(version,defaults):
    if not re.search(r"(?:^|\s)v2\.4\.2(?:\s|$)",version):return False
    try:return type(image_config(defaults).get("image_pull_with_sync_fs")) is bool
    except (ImportError,ValueError,UnicodeError,TypeError,AttributeError):return False


def choose(home,persistent,volatile,socket,mode,feature,owner=0,check_chain=private_chain):
    require(mode in ("guarded","legacy"),"unknown runtime mode")
    check_chain(home,owner)
    marker=home/MARKER;conf=home/"containerd.toml"
    if exists(marker):
        require(read_private(marker,owner,128)==MARKER_BYTES,"invalid image durability marker; refuse silent downgrade")
        require(mode=="guarded" and feature,"marked image durability profile requires supported pinned containerd and guarded runtime")
        if exists(conf):read_private(conf,owner)
        return "syncfs"
    # No implicit opt-in/downgrade of an installed runtime. A manually true
    # setting without marker is ambiguous, refuse instead of overwriting.
    if exists(conf):
        raw=read_private(conf,owner)
        require(not re.search(rb"(?m)^\s*image_pull_with_sync_fs\s*=\s*true\s*(?:#.*)?$",raw),
                "unmanaged image durability setting; explicit operator verification required")
        return "legacy"
    # Missing config with existing runtime is not fresh, and we cannot know
    # whether a previous marker/config was lost. Do not start it implicitly.
    fresh=all(empty(path,owner) for path in (persistent,volatile,home/"guard-receipts",home/"ipam")) and not exists(socket)
    require(fresh,"existing unmarked runtime state with missing config requires explicit operator verification")
    if not (mode=="guarded" and feature):return "legacy"
    # Initialize only a new qualified, dedicated guarded image store, before
    # CRI startup or any image pull. Durable marker guards subsequent boots.
    fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as out:
        out.write(MARKER_BYTES);out.flush();os.fsync(out.fileno())
    for directory in (home,home.parent,home.parent.parent):
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    require(read_private(marker,owner,128)==MARKER_BYTES,"image durability marker not established")
    return "syncfs"


def main():
    require(os.geteuid()==0 and sys.argv[1] in ("select","verify-dump"),"requires dedicated-root runtime profile operation")
    raw=sys.stdin.buffer.read(MAX_CONFIG+1)
    require(len(raw)<=MAX_CONFIG,"oversized containerd config")
    if sys.argv[1]=="select":
        require(len(sys.argv)==4,"expected runtime mode and actual version")
        print(choose(HOME,ROOT,STATE,SOCKET,sys.argv[2],supported(sys.argv[3],raw)))
    else:
        require(len(sys.argv)==2 and image_config(raw).get("image_pull_with_sync_fs") is True,
                "dedicated CRI did not retain image durability setting")


if __name__=="__main__":
    try:main()
    except (OSError,ValueError,ImportError,IndexError) as exc:
        print("Image durability profile refused: "+(str(exc) if isinstance(exc,ValueError) else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
