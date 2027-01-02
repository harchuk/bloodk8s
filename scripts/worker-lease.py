#!/usr/bin/env python3
"""Independent monotonic lifetime mechanism for the native mesh worker.

No API or Kubernetes policy here. The native worker validates the server ACK;
this helper bounds the time before mandatory host quarantine, including when
the native process hangs or dies. It must run under the real runtime owner lock.
"""
import json
import importlib.util
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
STATE=Path("mesh-lease-clock.json")
TOKEN="BLOODK8S_WORKER_SUPERVISOR_TOKEN"
SECOND=1_000_000_000
spec=importlib.util.spec_from_file_location("kernel_lease",ROOT/"network/mesh-lease-kernel.py")
kernel=importlib.util.module_from_spec(spec);spec.loader.exec_module(kernel)
def require(ok):
    if not ok:raise ValueError("worker lease precondition failed")
def now():return time.monotonic_ns()
def valid_token(token):return isinstance(token,str) and len(token)==64 and all(c in "0123456789abcdef" for c in token)
def read(token):
    st=STATE.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and st.st_size<=1024)
    v=json.loads(STATE.read_bytes())
    require(set(v)=={"token","deadline","start","phase","digest","sequence"} and v["token"]==token)
    require(type(v["deadline"]) is int and type(v["start"]) is int and 0<=v["start"]<=v["deadline"])
    require(v["phase"] in ("startup","pending","ack","active") and type(v["sequence"]) is int and v["sequence"]>=0)
    require((v["phase"]=="startup" and v["digest"]=="") or valid_token(v["digest"]))
    return v
def write(v):
    fd,tmp=tempfile.mkstemp(prefix=".mesh-clock-",dir=".")
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as out:
            out.write(json.dumps(v,separators=(",",":")).encode());out.flush();os.fsync(out.fileno())
        os.replace(tmp,STATE)
        d=os.open(".",os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def deadline(start,seconds):
    require(type(start) is int and start>=0 and type(seconds) is int and 3<=seconds<=30)
    return start+(seconds-2)*SECOND
def command(op,v,raw,at):
    require(at<v["deadline"])
    if op=="check":
        require(v["phase"]=="active" and set(raw)=={"digest","sequence"}
                and raw["digest"]==v["digest"] and raw["sequence"]==v["sequence"]
                and at+SECOND<v["deadline"])
        return v
    if op=="begin":
        require(set(raw)=={"digest","sequence"} and valid_token(raw["digest"]) and type(raw["sequence"]) is int and 1<=raw["sequence"]<=9007199254740991)
        require(v["phase"] in ("startup","active"))
        # No existing authorization is extended before an authenticated ACK.
        # A changed generation must be quarantined by the host apply helper.
        return {**v,"phase":"pending","start":at,"digest":raw["digest"],"sequence":raw["sequence"]}
    require(raw.get("digest")==v["digest"] and raw.get("sequence")==v["sequence"])
    if op=="ack-start":
        require(set(raw)=={"digest","sequence"} and v["phase"]=="pending")
        return {**v,"phase":"ack","start":at}
    require(op=="confirm" and set(raw)=={"digest","sequence","leaseSeconds"} and v["phase"]=="ack")
    finish=deadline(v["start"],raw["leaseSeconds"])
    require(at<finish)
    return {**v,"phase":"active","deadline":finish}
def guard():
    st=Path(".").stat()
    require(os.geteuid()==0 and stat.S_IMODE(st.st_mode)==0o700 and st.st_uid==0)
    subprocess.run(["python3",ROOT/"scripts/runtime-guard.py","verify"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3)
def quarantine():
    receipt=Path("/var/lib/bloodk8s/network/mesh/receipt.json")
    if receipt.exists():
        subprocess.run(["python3",ROOT/"scripts/worker-network.py","quarantine"],check=True,timeout=45)
    else:kernel.prepare_closed()

def confirm_kernel(value):
    receipt=Path("/var/lib/bloodk8s/network/mesh/receipt.json")
    parent=receipt.parent.lstat();st=receipt.lstat()
    require(receipt.parent.resolve()==receipt.parent and stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and stat.S_IMODE(parent.st_mode)==0o700)
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=262144)
    record=json.loads(receipt.read_bytes());require(record.get("applied") is True and record.get("digest")==value["digest"])
    kernel.arm(value["deadline"])
def watcher_started(path,pid,group,expected,owner=0):
    """Exact private watcher record plus actual live process identity."""
    try:
        parent=path.parent.lstat()
        info=path.lstat()
        require(path.parent.resolve()==path.parent and stat.S_ISDIR(parent.st_mode) and parent.st_uid==owner and stat.S_IMODE(parent.st_mode)==0o700)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==owner and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=4096)
        record=json.loads(path.read_bytes())
        require(isinstance(record,dict) and set(record)=={"pid","start","argv"} and type(record["pid"]) is int and record["pid"]==pid and record["argv"]==expected)
        proc=Path("/proc")/str(pid)
        raw=(proc/"stat").read_text()
        start=raw[raw.rfind(")")+2:].split()[19]
        argv=[os.fsdecode(v) for v in (proc/"cmdline").read_bytes().rstrip(b"\0").split(b"\0")]
        require(record["start"]==start and argv==expected and os.getpgid(pid)==group)
        return True
    except (OSError,ValueError,TypeError,KeyError,IndexError):return False
def runtime_flags(execute,logs_flag):
    # Remote logs are a separate bounded read-only lane. Never start any
    # workload lane in mesh-only mode, and require explicit opt-in for logs.
    if not execute:return ()
    base=("--runtime-reconcile","--runtime-observe","--runtime-network")
    return base+("--runtime-logs",) if logs_flag=="1" else base

def diagnostic(reason,value=None,code=None,lane=None):
    # Never include token, digest, argv, state paths or error details.
    if os.environ.get("BLOODK8S_WORKER_DIAGNOSTICS")!="1":return
    extra=""
    if value is not None:
        extra=" phase="+value["phase"]+" remainingMs="+str(max(0,(value["deadline"]-now())//1_000_000))
    if code is not None:extra+=" returnCode="+str(code)
    if lane is not None:extra+=" lane="+str(lane)
    try:print("Worker lease supervisor: "+reason+extra,file=sys.stderr,flush=True)
    except OSError:pass
def supervise(argv):
    guard();require(len(argv)>=2)
    token=secrets.token_hex(32)
    # No persisted lease is usable after restart. Actual host quarantine first.
    quarantine()
    at=now()
    write({"token":token,"deadline":at+30*SECOND,"start":at,"phase":"startup","digest":"","sequence":0})
    env={**os.environ,TOKEN:token}
    execute="--execute-assigned" in argv
    if execute:
        require(argv.count("--execute-assigned")==1 and "--mesh" in argv and len(argv)>=3)
        argv=[a for a in argv if a!="--execute-assigned"]
    child=subprocess.Popen(argv,env=env,process_group=0)
    siblings=[]
    watcher_deadline=0
    watcher_argv=[sys.executable,str(ROOT/"scripts/worker-network-services.py"),"watch"]
    status=1
    try:
        while child.poll() is None and all(p.poll() is None for p in siblings):
            try:v=read(token)
            except (OSError,ValueError,KeyError,TypeError):
                diagnostic("invalid-clock");break
            if now()>=v["deadline"]:
                diagnostic("lease-expired",v);break
            if execute and not siblings and v["phase"]=="active":
                # Separate native mutation and observation loops share one
                # supervisor-owned process group, never block mesh renewal.
                siblings.append(subprocess.Popen(watcher_argv,env=env,process_group=child.pid))
                watcher_deadline=now()+8*SECOND
                diagnostic("watcher-started",v)
            if execute and len(siblings)==1 and now()>=watcher_deadline:
                diagnostic("watcher-start-timeout",v);break
            if execute and len(siblings)==1 and v["phase"]=="active":
                # A first authenticated plan may intentionally be unavailable
                # until a real sandbox is reserved/reported. Ensure the live
                # watcher can acknowledge withdrawal before launching the
                # native network refresh process. No stale PID record is trusted.
                watcher=Path("/var/lib/bloodk8s/network/mesh-services/watcher.json")
                if now()>=watcher_deadline:
                    diagnostic("watcher-start-timeout",v);break
                if watcher_started(watcher,siblings[0].pid,child.pid,watcher_argv):
                    diagnostic("watcher-identity-verified",v)
                    for flag in runtime_flags(execute,env.get("BLOODK8S_REMOTE_LOGS","")):
                        # Same process group and fail-closed supervision as
                        # every native runtime lane; no independent child
                        # can outlive lease loss or owner quarantine.
                        siblings.append(subprocess.Popen([argv[0],argv[1],flag],env=env,process_group=child.pid))
            time.sleep(.1)
        if child.poll() is not None:
            diagnostic("mesh-child-exited",code=child.returncode)
            if not execute:status=child.returncode
        else:
            for lane,member in enumerate(siblings):
                if member.poll() is not None:diagnostic("runtime-child-exited",code=member.returncode,lane=lane)
    finally:
        # Stop all descendants before network withdrawal, so an expired ACK
        # or late mutation cannot open a path after quarantine.
        try:os.killpg(child.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        child.wait(timeout=5)
        for sibling in siblings:sibling.wait(timeout=5)
        quarantine()
        STATE.unlink(missing_ok=True)
    return status
def terminate(_signal,_frame):raise SystemExit(1)
if __name__=="__main__":
    try:
        if len(sys.argv)>=3 and sys.argv[1]=="supervise":
            signal.signal(signal.SIGTERM,terminate);signal.signal(signal.SIGINT,terminate)
            sys.exit(supervise(sys.argv[2:]))
        require(len(sys.argv)==2);guard()
        token=os.environ.get(TOKEN,"");require(valid_token(token))
        data=sys.stdin.buffer.read(1025);require(0<len(data)<=1024)
        raw=json.loads(data);require(isinstance(raw,dict))
        value=command(sys.argv[1],read(token),raw,now())
        if sys.argv[1]=="confirm":confirm_kernel(value)
        if sys.argv[1]=="check":kernel.verify(True)
        else:write(value)
        print('{"accepted":true}')
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        print("worker lease mechanism refused operation",file=sys.stderr);sys.exit(1)
