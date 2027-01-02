#!/usr/bin/env python3
"""Read-only, bounded OCI/overlay proof for the single-image disposable guest.

No mounts, extraction to disk, snapshot/content mutation, fsync or repair.
Primary upstream hypothesis: containerd/containerd#14503 and #14336.
"""
import contextlib
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import stat
import subprocess
import tarfile

ROOT_PARTS=("var","lib","bloodk8s","containerd")
BLOB_PARTS=ROOT_PARTS+("io.containerd.content.v1.content","blobs","sha256")
OVERLAY_PARTS=ROOT_PARTS+("io.containerd.snapshotter.v1.overlayfs","snapshots")
DIGEST=re.compile(r"sha256:[0-9a-f]{64}")
MAX_BLOB=8*1024*1024
MAX_TAR=16*1024*1024


class IntegrityFailure(AssertionError):
    def __init__(self,stage,category,expected=None,actual=None):
        self.proof={"verified":False,"failureStage":stage,"failureClass":category}
        if expected is not None:self.proof["expected"]=expected
        if actual is not None:self.proof["actual"]=actual
        super().__init__(stage+":"+category)


def require(ok,stage,category="unavailable",expected=None,actual=None):
    if not ok:raise IntegrityFailure(stage,category,expected,actual)


def hash_bytes(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def descriptor(raw):
    return {"digest":hash_bytes(raw),"bytes":len(raw)}


@contextlib.contextmanager
def trusted_dirs(parts):
    # Open all established ancestors relative to the previous FD; never
    # follow symlinks or accept group/world-writeable dedicated ancestors.
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NOATIME
    with contextlib.ExitStack() as stack:
        fd=os.open("/",flags);stack.callback(os.close,fd)
        for part in parts:
            require(part not in ("",".","..") and "/" not in part,"private-path")
            fd=os.open(part,flags,dir_fd=fd);stack.callback(os.close,fd)
            st=os.fstat(fd)
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not (st.st_mode&0o022),"private-path")
        yield fd


def exact_stat_tuple(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,
            st.st_mode,st.st_uid,st.st_gid,st.st_nlink)


def read_regular(parent,name,max_bytes,stage,root_owned=False):
    require(name not in ("",".","..") and "/" not in name,stage)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NOATIME|os.O_NONBLOCK,dir_fd=parent)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=max_bytes
                and (not root_owned or (before.st_uid==0 and not (before.st_mode&0o022))),stage)
        raw=stream.read(max_bytes+1)
        after=os.fstat(fd)
        pathname=os.stat(name,dir_fd=parent,follow_symlinks=False)
        require(len(raw)==before.st_size<=max_bytes and
                exact_stat_tuple(before)==exact_stat_tuple(after)==exact_stat_tuple(pathname),stage)
        return raw,{"mode":stat.S_IMODE(before.st_mode),"uid":before.st_uid,"gid":before.st_gid}


def read_blob(digest,stage):
    require(isinstance(digest,str) and DIGEST.fullmatch(digest),stage)
    with trusted_dirs(BLOB_PARTS) as parent:
        raw,_=read_regular(parent,digest[7:],MAX_BLOB,stage,root_owned=True)
    return raw


def overlay_inventory(chain):
    # ctr ls/info only, from the same pinned release archive and private
    # containerd socket; do not use mounts/view/diff/prepare commands.
    args=("/usr/local/bin/ctr","--address","/run/bloodk8s/containerd.sock","--namespace","k8s.io",
          "snapshots","--snapshotter","overlayfs")
    listing=subprocess.run([*args,"ls"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=True).stdout
    require(len(listing)<=8192,"overlay-committed-key")
    rows=[line.split() for line in listing.decode().splitlines() if line.strip()]
    require(rows==[["KEY","PARENT","KIND"],[chain,"Committed"]],"overlay-committed-key")
    raw=subprocess.run([*args,"info",chain],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=True).stdout
    require(len(raw)<=8192,"overlay-committed-key")
    info=json.loads(raw)
    require(info.get("Name")==chain and info.get("Kind")=="Committed" and not info.get("Parent"),"overlay-committed-key")
    # One image, one layer, no previous runtime workloads: the physical
    # directory is unambiguous only if exactly one numeric snapshot exists.
    with trusted_dirs(OVERLAY_PARTS) as parent:
        entries=os.listdir(parent)
    require(len(entries)==1 and re.fullmatch(r"[1-9][0-9]{0,19}",entries[0]),"overlay-physical-inventory")
    return entries[0]


def read_unpacked(chain):
    snapshot=overlay_inventory(chain)
    with trusted_dirs(OVERLAY_PARTS+(snapshot,"fs")) as parent:
        raw,metadata=read_regular(parent,"pause",MAX_BLOB,"overlay-pause-executable",root_owned=True)
    require(overlay_inventory(chain)==snapshot,"overlay-physical-inventory")
    return raw,metadata


def verified_blob(expected,stage,reader):
    digest=expected.get("digest")
    size=expected.get("bytes")
    require(isinstance(digest,str) and DIGEST.fullmatch(digest) and
            (size is None or type(size) is int and 0<size<=MAX_BLOB),stage)
    raw=reader(digest,stage)
    actual=descriptor(raw)
    require(actual["digest"]==digest and (size is None or actual["bytes"]==size),
            stage,"observed-digest-size-mismatch",expected,actual)
    return raw


def oci_descriptor(row,stage):
    require(isinstance(row,dict) and type(row.get("size")) is int and row["size"]>0,stage)
    return {"digest":row.get("digest"),"bytes":row["size"]}


def is_exact_pause_member(name):
    stage="layer-pause-executable"
    require(isinstance(name,str) and not name.startswith("/") and ".." not in name.split("/"),stage)
    if posixpath.normpath(name)=="pause":
        require(name in ("pause","./pause"),stage)
        return True
    return False


def verify_pause(image,reader=read_blob,snapshot_reader=read_unpacked):
    stage="image-index"
    try:
        repo=image.get("repoDigest","")
        require(re.fullmatch(r"registry\.k8s\.io/pause@sha256:[0-9a-f]{64}",repo),stage)
        index_digest=repo.split("@",1)[1]
        root=verified_blob({"digest":index_digest},stage,reader)
        index=json.loads(root)
        require(index.get("schemaVersion")==2,stage)
        if isinstance(index.get("manifests"),list):
            rows=[x for x in index["manifests"] if isinstance(x,dict) and
                  x.get("platform",{}).get("os")=="linux" and x.get("platform",{}).get("architecture")=="amd64"]
            require(len(rows)==1,stage)
            stage="image-manifest"
            manifest_raw=verified_blob(oci_descriptor(rows[0],stage),stage,reader)
        else:manifest_raw=root
        manifest=json.loads(manifest_raw)
        stage="image-config"
        require(manifest.get("schemaVersion")==2 and manifest.get("config",{}).get("digest")==image.get("imageId"),stage)
        config_raw=verified_blob(oci_descriptor(manifest["config"],stage),stage,reader)
        config=json.loads(config_raw)
        require(config.get("os")=="linux" and config.get("architecture")=="amd64"
                and config.get("config",{}).get("Entrypoint")==["/pause"],stage)
        stage="image-compressed-layer"
        layers=manifest.get("layers") or []
        rootfs=config.get("rootfs") or {}
        diff_ids=rootfs.get("diff_ids") or []
        require(len(layers)==len(diff_ids)==1 and rootfs.get("type")=="layers" and DIGEST.fullmatch(diff_ids[0])
                and layers[0].get("mediaType") in ("application/vnd.oci.image.layer.v1.tar+gzip",
                    "application/vnd.docker.image.rootfs.diff.tar.gzip"),stage)
        compressed=verified_blob(oci_descriptor(layers[0],stage),stage,reader)
        stage="image-uncompressed-layer"
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            uncompressed=stream.read(MAX_TAR+1)
        require(len(uncompressed)<=MAX_TAR,stage)
        actual_diff=descriptor(uncompressed)
        require(actual_diff["digest"]==diff_ids[0],stage,"observed-digest-size-mismatch",
                {"digest":diff_ids[0]},actual_diff)
        stage="layer-pause-executable"
        with tarfile.open(fileobj=io.BytesIO(uncompressed),mode="r:") as archive:
            members=[]
            for count,member in enumerate(archive):
                require(count<256,stage)
                if is_exact_pause_member(member.name):members.append(member)
            require(len(members)==1,stage)
            obj=members[0]
            require(obj.isfile() and 0<obj.size<=MAX_BLOB and obj.uid==0 and obj.mode&0o111 and not (obj.mode&0o022),stage)
            with archive.extractfile(obj) as src:payload=src.read(MAX_BLOB+1)
            require(len(payload)==obj.size and payload.startswith(b"\x7fELF"),stage)
        expected={**descriptor(payload),"mode":obj.mode&0o7777,"uid":obj.uid,"gid":obj.gid}
        stage="overlay-pause-executable"
        disk,metadata=snapshot_reader(diff_ids[0])
        actual={**descriptor(disk),**metadata}
        require(actual["digest"]==expected["digest"] and actual["bytes"]==expected["bytes"],
                stage,"observed-digest-size-mismatch",expected,actual)
        require(actual==expected,stage,"observed-executable-metadata-mismatch",expected,actual)
        return {"verified":True,"index":descriptor(root),"manifest":descriptor(manifest_raw),"config":descriptor(config_raw),
                "compressedLayer":descriptor(compressed),"uncompressedLayer":actual_diff,
                "tarPause":expected,"committedOverlayPause":actual,"oneCommittedSnapshotAndPhysicalDirectory":True}
    except IntegrityFailure as exc:return exc.proof
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError,subprocess.SubprocessError,tarfile.TarError,EOFError):
        return {"verified":False,"failureStage":stage,"failureClass":"unavailable"}
