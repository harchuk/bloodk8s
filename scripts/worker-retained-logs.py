#!/usr/bin/env python3
"""Narrow root-private raw CRI log snapshot filesystem primitive.

The native Blood terminal controller validates actual CRI identity and its
server-issued cleanup proof before invoking this helper. No log payload is
returned, logged, or sent to the control plane. Pending snapshots are never
automatically evicted; only exact acknowledged snapshots expire.
"""
import base64, ctypes, fcntl, hashlib, json, os, re, secrets, stat, subprocess, sys, time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LOG_ROOT=Path("/var/log/bloodk8s")
RETAIN=Path("/var/lib/bloodk8s/worker/retained-logs")
MAX_RAW=65536
MAX_FILE=98304
MAX_FILES=2048
MAX_DISK=128*1024*1024
TTL=7*24*60*60
UID=re.compile(r"bloodk8s-[1-9][0-9]{0,19}")
NAME=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
HEX=re.compile(r"[0-9a-f]{64}")
IDENTITY={"nodeUID","epoch","podUID","name","containerId","attempt"}
DESCRIPTOR={"name","containerId","attempt","logDigest","logBytes","truncated"}


def require(ok):
    if not ok:raise ValueError("retained log scope or quota unavailable")

def unique(pairs):
    out={}
    for key,value in pairs:
        require(key not in out);out[key]=value
    return out

def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

def digest(v):return hashlib.sha256(v).hexdigest()

def valid_identity(v):
    require(isinstance(v,dict) and set(v)==IDENTITY)
    for key in ("nodeUID","podUID"):require(isinstance(v[key],str) and UID.fullmatch(v[key]))
    for key in ("epoch","containerId"):require(isinstance(v[key],str) and HEX.fullmatch(v[key]))
    require(isinstance(v["name"],str) and NAME.fullmatch(v["name"]) and type(v["attempt"]) is int and 0<=v["attempt"]<=1000000)
    return v

def key(identity):return digest(canonical(valid_identity(identity)))

def check_fd(fd,owner,directory=False,private=False):
    st=os.fstat(fd)
    require(st.st_uid==owner and not (stat.S_IMODE(st.st_mode)&0o022))
    if directory:
        require(stat.S_ISDIR(st.st_mode) and (not private or stat.S_IMODE(st.st_mode)==0o700))
    else:
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and (not private or stat.S_IMODE(st.st_mode)==0o600))
    return st

def open_dir(path,owner,private=True,dir_fd=None):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dir_fd)
    try:check_fd(fd,owner,True,private);return fd
    except BaseException:os.close(fd);raise

def source_bytes(log_root,identity,owner):
    # Real CRI path is derived, never passed by requester or from a raw
    # container log path. Each component is pinned and NOFOLLOW.
    root=open_dir(log_root,owner,False)
    try:
        worker=open_dir("worker",owner,dir_fd=root)
        try:
            pod=open_dir(identity["podUID"],owner,dir_fd=worker)
            try:
                fd=os.open(f"{identity['name']}-{identity['attempt']}.log",os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=pod)
                try:
                    before=check_fd(fd,owner);size=before.st_size;offset=max(0,size-MAX_RAW)
                    raw=os.pread(fd,size-offset,offset);require(len(raw)==size-offset)
                    truncated=offset>0;aligned=True
                    if truncated and os.pread(fd,1,offset-1)!=b"\n":
                        cut=raw.find(b"\n");aligned=False
                        # Preserve the bounded actual suffix even if a
                        # single oversized CRI record has no boundary. Its
                        # internal alignment proof forbids interpreting a
                        # partial record as a real tail later.
                        if 0<=cut<len(raw)-1:raw=raw[cut+1:];aligned=True
                    after=check_fd(fd,owner)
                    require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns))
                    require(len(raw)<=MAX_RAW and (not truncated or len(raw)>0))
                    return raw,truncated,aligned
                finally:os.close(fd)
            finally:os.close(pod)
        finally:os.close(worker)
    finally:os.close(root)

def read_json(directory,name,owner,limit=MAX_FILE):
    fd=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
    with os.fdopen(fd,"rb") as source:
        st=check_fd(source.fileno(),owner,private=True);require(0<st.st_size<=limit)
        raw=source.read(limit+1);require(len(raw)==st.st_size)
        return json.loads(raw,object_pairs_hook=unique)

def atomic_create(directory,name,value,replace=False):
    raw=canonical(value);require(0<len(raw)<=MAX_FILE)
    tmp=".tmp-"+secrets.token_hex(32)
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
    try:
        with os.fdopen(fd,"wb") as out:out.write(raw);out.flush();os.fsync(out.fileno())
        # Linux renameat2(RENAME_NOREPLACE) is atomic without the crash
        # window of a temporary second hardlink. Never replace a digest
        # that may already be committed by the API.
        libc=ctypes.CDLL(None,use_errno=True)
        rename=libc.renameat2;rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
        if rename(directory,os.fsencode(tmp),directory,os.fsencode(name),0 if replace else 1)!=0:
            error=ctypes.get_errno();raise OSError(error,os.strerror(error))
    finally:
        try:os.unlink(tmp,dir_fd=directory)
        except FileNotFoundError:pass
        os.fsync(directory)

def descriptor(identity,raw,truncated):
    return {"name":identity["name"],"containerId":identity["containerId"],"attempt":identity["attempt"],"logDigest":digest(raw),"logBytes":len(raw),"truncated":truncated}

def snapshot_name(k):return "snapshot-"+k+".json"
def complete_name(k):return "complete-"+k+".json"

def verified_snapshot(directory,k,owner,identity=None):
    value=read_json(directory,snapshot_name(k),owner)
    require(isinstance(value,dict) and set(value) in ({"identity","descriptor","rawBase64","createdAt"},{"identity","descriptor","rawBase64","createdAt","aligned"}))
    saved=valid_identity(value["identity"]);require(key(saved)==k and (identity is None or identity==saved))
    require(type(value["createdAt"]) is int and value["createdAt"]>0 and isinstance(value["rawBase64"],str) and len(value["rawBase64"])<=4*((MAX_RAW+2)//3))
    raw=base64.b64decode(value["rawBase64"],validate=True);require(base64.b64encode(raw).decode()==value["rawBase64"] and len(raw)<=MAX_RAW)
    d=value["descriptor"];require(isinstance(d,dict) and set(d)==DESCRIPTOR and type(d["truncated"]) is bool and type(d["attempt"]) is int and type(d["logBytes"]) is int and (not d["truncated"] or len(raw)>0))
    require(d==descriptor(saved,raw,d["truncated"]))
    # Existing older truncated snapshots have no proof of leading record
    # alignment; do not guess or rewrite their immutable raw bytes.
    aligned=value.get("aligned",not d["truncated"])
    require(type(aligned) is bool and (aligned or d["truncated"]))
    return d,raw,aligned

def verified(directory,k,owner,identity=None):return verified_snapshot(directory,k,owner,identity)[0]

def retained_read_input(directory,k,owner,identity,body):
    require(isinstance(body,dict) and set(body)=={"identity","descriptor","tailLines","timestamps"} and body["identity"]==identity and type(body["timestamps"]) is bool)
    tail=body["tailLines"];require(tail is None or (type(tail) is int and 0<=tail<=2**63-1))
    d,raw,aligned=verified_snapshot(directory,k,owner,identity)
    require(d==body["descriptor"])
    if d["truncated"]:
        require(tail is not None and (tail==0 or aligned))
        if tail>0:require(raw.count(b"\n")>=tail)
    return d,raw,tail,body["timestamps"]

def decode_retained(d,raw,tail,timestamps):
    # Same pinned actual CRI frame decoder as live logs; no alternate
    # timestamp semantics and no arbitrary path. Raw data stays private IPC.
    cmd=[str(ROOT/"bin/blood-cri")]
    if tail is not None:cmd.extend(("--log-tail",str(tail)))
    if timestamps:cmd.append("--log-timestamps")
    if d["truncated"]:cmd.append("--log-retained-truncated")
    cmd.append("decode-retained-log")
    result=subprocess.run(cmd,input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=True)
    require(len(result.stdout)<=MAX_FILE*2)
    out=json.loads(result.stdout,object_pairs_hook=unique)
    require(isinstance(out,dict) and set(out)=={"log"} and isinstance(out["log"],str))
    data=out["log"].encode();require(len(data)<=MAX_RAW)
    return {"logBase64":base64.b64encode(data).decode()}

def valid_mark(mark,k):
    require(isinstance(mark,dict) and set(mark)=={"key","identity","descriptor","observedAt","serverConfirmed"} and mark["key"]==k and type(mark["observedAt"]) is int and mark["observedAt"]>0 and type(mark["serverConfirmed"]) is bool)
    identity=valid_identity(mark["identity"]);require(key(identity)==k)
    d=mark["descriptor"]
    require(isinstance(d,dict) and set(d)==DESCRIPTOR and d["name"]==identity["name"] and d["containerId"]==identity["containerId"] and type(d["attempt"]) is int and d["attempt"]==identity["attempt"])
    require(isinstance(d["logDigest"],str) and HEX.fullmatch(d["logDigest"]) and type(d["logBytes"]) is int and 0<=d["logBytes"]<=MAX_RAW and type(d["truncated"]) is bool)
    require(d["logBytes"]>0 or (not d["truncated"] and d["logDigest"]==digest(b"")))
    return mark

def prune(directory,owner,now):
    # Only acknowledged, digest-matched files age out. A lost ACK leaves a
    # pending snapshot intact and may intentionally consume the quota.
    names=os.listdir(directory);require(len(names)<=2*MAX_FILES+256)
    for name in names:
        if name=="retention.lock" or re.fullmatch(r"snapshot-[0-9a-f]{64}\.json",name):continue
        if re.fullmatch(r"\.tmp-[0-9a-f]{64}",name):
            st=os.stat(name,dir_fd=directory,follow_symlinks=False)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==owner and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1)
            # Stale crash temporary, never a finalized snapshot. The root
            # lock is held so no other writer can own it concurrently.
            if now-int(st.st_mtime)>=TTL:os.unlink(name,dir_fd=directory)
            continue
        match=re.fullmatch(r"complete-([0-9a-f]{64})\.json",name);require(match is not None)
        k=match.group(1);mark=read_json(directory,name,owner,2048)
        mark=valid_mark(mark,k)
        if now-mark["observedAt"]<TTL:continue
        try:d=verified(directory,k,owner)
        except FileNotFoundError:d=None
        if d is not None:
            require(d==mark["descriptor"]);os.unlink(snapshot_name(k),dir_fd=directory)
        # Raw retained bytes expire at 7 days. A tiny unresolved durable
        # mark is never evicted before exact server confirmation; it
        # retains no raw content and consumes the bounded identity quota.
        # A same-epoch authoritative orphan proof may confirm it later.
        if mark["serverConfirmed"]:os.unlink(name,dir_fd=directory)
        os.fsync(directory)

def quota(directory,owner,new_bytes):
    size=0;count=0;names=set(os.listdir(directory));pending=0;marks=0
    for name in names:
        st=os.stat(name,dir_fd=directory,follow_symlinks=False)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==owner and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1)
        size+=st.st_size
        if name.startswith("complete-"):marks+=1
        if name.startswith("snapshot-"):
            count+=1
            if "complete-"+name[len("snapshot-"):] not in names:pending+=1
    # Keep room for every pending acknowledgement marker, not only the
    # currently written snapshot. A later complete operation does not
    # silently exceed the aggregate quota.
    require(count<MAX_FILES and pending+marks<MAX_FILES and size+pending*2048+new_bytes<=MAX_DISK)

def operate(op,body,log_root,retain,owner,now,wall_clock=None):
    require(type(now) is int and now>0)
    if op=="pending-marks":
        require(isinstance(body,dict) and set(body)=={"nodeUID","epoch","offset"} and isinstance(body["nodeUID"],str) and UID.fullmatch(body["nodeUID"]) and isinstance(body["epoch"],str) and HEX.fullmatch(body["epoch"]) and type(body["offset"]) is int and 0<=body["offset"]<=2**64-1)
        identity=None;k=None
    else:
        if op in ("complete","confirmed"):
            require(isinstance(body,dict) and set(body)=={"identity","descriptor"});identity=valid_identity(body["identity"])
        elif op=="read":
            require(isinstance(body,dict) and set(body)=={"identity","descriptor","tailLines","timestamps"});identity=valid_identity(body["identity"])
        else:identity=valid_identity(body)
        k=key(identity)
    require(retain.is_absolute() and retain.resolve()==retain and retain.parent.resolve()==retain.parent)
    parent=open_dir(retain.parent,owner)
    try:
        try:os.mkdir(retain.name,0o700,dir_fd=parent);os.fsync(parent)
        except FileExistsError:pass
        directory=open_dir(retain.name,owner,dir_fd=parent)
    finally:os.close(parent)
    try:
        lock=os.open("retention.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
        try:
            check_fd(lock,owner,private=True);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            prune(directory,owner,now)
            if op=="pending-marks":
                marks=[]
                for name in sorted(os.listdir(directory)):
                    match=re.fullmatch(r"complete-([0-9a-f]{64})\.json",name)
                    if not match:continue
                    m=valid_mark(read_json(directory,name,owner,2048),match.group(1));i=m["identity"]
                    if not m["serverConfirmed"] and i["nodeUID"]==body["nodeUID"] and i["epoch"]==body["epoch"]:marks.append({"identity":i,"descriptor":m["descriptor"]})
                require(len(marks)<=MAX_FILES)
                return {"items":[marks[(body["offset"]+i)%len(marks)] for i in range(min(len(marks),4))],"total":len(marks)}
            if op=="verify":return verified(directory,k,owner,identity)
            if op=="read":
                result=decode_retained(*retained_read_input(directory,k,owner,identity,body))
                # Decoder subprocess can cross the retention expiry while
                # holding this lock. Recheck the real clock and same file
                # before returning; never disclose bytes after the deadline.
                final_now=wall_clock() if wall_clock is not None else now
                require(type(final_now) is int and final_now>=now)
                prune(directory,owner,final_now)
                require(verified(directory,k,owner,identity)==body["descriptor"])
                return result
            if op in ("complete","confirmed"):
                try:mark=read_json(directory,complete_name(k),owner,2048)
                except FileNotFoundError:
                    require(op=="complete")
                    d=verified(directory,k,owner,identity);require(d==body["descriptor"])
                    mark={"key":k,"identity":identity,"descriptor":d,"observedAt":now,"serverConfirmed":False}
                    atomic_create(directory,complete_name(k),mark)
                mark=valid_mark(mark,k);require(mark["identity"]==identity and mark["descriptor"]==body["descriptor"])
                # Before expiry, verify the existing raw content as well.
                # After expiry the durable mark is still proof that exact
                # content was retained and acknowledged locally earlier.
                try:d=verified(directory,k,owner,identity)
                except FileNotFoundError:
                    require(now-mark["observedAt"]>=TTL);d=mark["descriptor"]
                require(d==mark["descriptor"])
                if op=="confirmed" and not mark["serverConfirmed"]:
                    mark["serverConfirmed"]=True;atomic_create(directory,complete_name(k),mark,replace=True)
                return d
            require(op=="snapshot")
            try:return verified(directory,k,owner,identity)
            except FileNotFoundError:pass
            # A finalized expired snapshot must never be recreated while
            # its old acknowledgement exists.
            try:read_json(directory,complete_name(k),owner,2048);raise ValueError("retained log already finalized")
            except FileNotFoundError:pass
            raw,truncated,aligned=source_bytes(log_root,identity,owner);d=descriptor(identity,raw,truncated)
            value={"identity":identity,"descriptor":d,"rawBase64":base64.b64encode(raw).decode(),"createdAt":now,"aligned":aligned}
            quota(directory,owner,len(canonical(value))+2048)
            atomic_create(directory,snapshot_name(k),value)
            return verified(directory,k,owner,identity)
        finally:os.close(lock)
    finally:os.close(directory)


def main():
    try:
        require(os.geteuid()==0 and len(sys.argv)==2 and sys.argv[1] in ("snapshot","verify","complete","confirmed","pending-marks","read"))
        subprocess.run(["python3",str(ROOT/"scripts/runtime-guard.py"),"verify"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=5)
        raw=sys.stdin.buffer.read(4097);require(0<len(raw)<=4096)
        body=json.loads(raw,object_pairs_hook=unique)
        result=operate(sys.argv[1],body,LOG_ROOT,RETAIN,0,int(time.time()),lambda:int(time.time()))
        print(json.dumps(result,separators=(",",":")))
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyError,TypeError,OverflowError,AttributeError):
        print("retained worker log unavailable",file=sys.stderr);sys.exit(2)

if __name__=="__main__":main()
