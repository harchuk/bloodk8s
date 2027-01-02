#!/usr/bin/env python3
"""Actual native API lease ownership, competitor refusal and expiry."""
import base64
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
m=runpy.run_path(str(ROOT/"tests/etcd-api-live.py"))
API,Cluster=m["API"],m["Cluster"]
H=runpy.run_path(str(ROOT/"tests/etcd-live.py"))
read,txn,compare,put=(H[k] for k in ("read","txn","compare","put"))
PREFIX=b"/bloodk8s/api-live/"
EPOCH=PREFIX+b"writer-epoch"
HEARTBEAT=("heartbeat-preproof","lease-keepalive","heartbeat-postproof")


def owner(cluster):
    found=cluster.transport(0,"range",read(EPOCH)).get("kvs",[])
    if not found:return None
    return base64.b64decode(found[0]["value"]),found[0].get("lease","0")


def trace_gateway(api):
    """Forward every request to the real gateway; record operation class only."""
    real = ROOT / "adapter/etcd/gateway.py"
    trace = api.work / "gateway-operations"
    wrapper = api.work / "trace-gateway.py"
    root_key=PREFIX+(b"records-v1/format" if api.config.get("storage_format")=="records-v1" else b"snapshot")
    wrapper.write_text(fr"""
import base64,json,os,subprocess,sys
raw=sys.stdin.buffer.read()
op=sys.argv[-2]
label=op
if op=="txn":
    req=json.loads(raw)
    ops=req.get("success",[])
    compares=req.get("compare",[])
    root_proof=ops==[{{"request_range":{{"key":base64.b64encode({root_key!r}).decode(),"keys_only":True,"serializable":False,"limit":"1"}}}}]
    if root_proof and any(x.get("target")=="LEASE" for x in compares):
        # In this single-mode fixture, exact actual pre-renew proof adds
        # VERSION > 0 for the chosen data root. Post-renew proof has only
        # actual epoch VALUE+LEASE and all three absent HA metadata keys.
        # Do not log epoch/value/credential material.
        shape=sorted((base64.b64decode(x["key"],validate=True),x.get("target"),x.get("result")) for x in compares)
        base=sorted([({EPOCH!r},"VALUE","EQUAL"),({EPOCH!r},"LEASE","EQUAL")]+
                    [(key,"VERSION","EQUAL") for key in ({PREFIX+b'control-plane-mode'!r},{PREFIX+b'control-plane-auth-sha256'!r},{PREFIX+b'control-plane-runtime-policy'!r})])
        pre=sorted(base+[({root_key!r},"VERSION","GREATER")])
        numeric=all(x.get("version")=="0" for x in compares if x.get("target")=="VERSION")
        label="heartbeat-preproof" if shape==pre and numeric else "heartbeat-postproof" if shape==base and numeric else "unexpected-owner-proof"
    elif ops and all("request_range" in x for x in ops) and not compares:
        label="linearizable-read"
    elif any("request_put" in x or "request_delete_range" in x for x in ops):
        label="mutation"
result=subprocess.run([sys.executable,{str(real)!r},*sys.argv[1:]],input=raw,capture_output=True)
ok=result.returncode==0
if ok and op=="txn":
    ok=json.loads(result.stdout).get("succeeded") is True
if ok and op=="lease-keepalive":
    # Count only an actual accepted positive TTL for the requested lease.
    reply=json.loads(result.stdout)
    ok=reply.get("ID")==json.loads(raw).get("ID") and int(reply.get("TTL","0"))>0
fd=os.open({str(trace)!r},os.O_WRONLY|os.O_APPEND|os.O_CREAT,0o600)
try:os.write(fd,(label if ok else "failed:"+label).encode("ascii")+bytes([10]))
finally:os.close(fd)
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
sys.exit(result.returncode)
""")
    wrapper.chmod(0o700)
    api.config["gateway"] = str(wrapper)
    return trace


def logical_revision(api):
    if api.config.get("storage_format", "snapshot-v2") == "records-v1":
        value = api.cluster.kv(0, b"/bloodk8s/api-live/records-v1/revision")
        return int(base64.b64decode(value["value"]))
    return api.raw_snapshot()[1]["revision"]


def complete_idle_heartbeats(ops):
    """Exact contiguous pre-proof -> renewal -> post-proof sequences.

    Sampling may cut a single heartbeat at each boundary. Only suffix/prefix
    of the known triple is permitted there; no interior missing, extra,
    failed or interleaved proof can count as a successful heartbeat.
    """
    i=0
    if ops and ops[0]==HEARTBEAT[1]:
        assert tuple(ops[:2])==HEARTBEAT[1:],"Partial leading heartbeat lacks its postproof"
        i=2
    elif ops and ops[0]==HEARTBEAT[2]:
        i=1
    complete=0
    while i<len(ops):
        if ops[i]=="linearizable-read":
            i+=1
            continue
        remaining=tuple(ops[i:i+3])
        assert remaining==HEARTBEAT[:len(remaining)],("Invalid actual heartbeat sequence",i,remaining)
        if len(remaining)<3:
            # The only legitimate partial sequence is at the sample end.
            assert i+len(remaining)==len(ops)
            break
        complete+=1
        i+=3
    return complete


def idle_heartbeat(api, first, trace):
    # There are deliberately no API requests or object writes during >2 TTLs.
    # Direct etcd Range probes don't renew a lease. The separate heartbeat
    # must keep the same remote epoch alive without every read refreshing it.
    before_revision = logical_revision(api)
    offset = len(trace.read_text().splitlines())
    deadline = time.monotonic() + api.config["lease_ttl_seconds"] * 2 + 2
    while time.monotonic() < deadline:
        assert owner(api.cluster) == first, "Idle writer lease expired or changed"
        time.sleep(0.5)
    assert owner(api.cluster) == first
    assert logical_revision(api) == before_revision, "Unexpected write during idle heartbeat fixture"
    ops = trace.read_text().splitlines()[offset:]
    reads = ops.count("linearizable-read")
    renews = ops.count("lease-keepalive")
    preproofs = ops.count(HEARTBEAT[0])
    postproofs = ops.count(HEARTBEAT[2])
    assert "mutation" not in ops
    complete=complete_idle_heartbeats(ops)
    assert complete>=2 and reads>renews, (reads, renews, preproofs, postproofs, complete)
    print(f"PASS actual idle >2 TTLs retained same epoch, no logical writes; reads={reads} renewals={renews} preproofs={preproofs} postproofs={postproofs} complete={complete}",flush=True)


def exercise(api,expire=True):
    api.config["lease_ttl_seconds"]=10
    trace=trace_gateway(api)
    api.write_config()
    api.start()
    first=owner(api.cluster)
    assert first is not None and int(first[1])!=0
    api.kc("create","namespace","lease-probe")
    record=json.loads(api.kc("get","namespace","lease-probe","-o","json"))["metadata"]
    # Another fresh control-plane state attempting the same prefix cannot
    # preempt while the current lease is alive. Run only native binary:
    # a TLS port collision would be insufficient evidence of ownership denial.
    other=api.work/"competitor"
    other.mkdir(mode=0o700)
    challenger=API(other,api.cluster)
    challenger.config["initialize"]=False
    challenger.config["storage_format"]=api.config.get("storage_format","snapshot-v2")
    challenger.config["lease_ttl_seconds"]=10
    challenger.write_config()
    response=subprocess.run(["flock","-n","-F",str(challenger.state/"cluster.lock"),str(ROOT/"bin/bloodk8s")],
                            cwd=challenger.state,env=challenger.env,capture_output=True,timeout=20)
    assert response.returncode!=0 and owner(api.cluster)==first
    api.kc("get","namespace","lease-probe")
    print("PASS competing native control plane refused while real owner lease is live",flush=True)
    idle_heartbeat(api,first,trace)
    # A new resource mutation still freshly renews and fences as one CAS.
    offset=len(trace.read_text().splitlines())
    api.kc("label","namespace","lease-probe","fresh-write=verified", "--overwrite")
    record_after=json.loads(api.kc("get","namespace","lease-probe","-o","json"))["metadata"]
    assert int(record_after["resourceVersion"])>int(record["resourceVersion"])
    assert record_after["uid"]==record["uid"] and record_after["labels"]["fresh-write"]=="verified"
    record=record_after
    writes=trace.read_text().splitlines()[offset:]
    mutations=[i for i,op in enumerate(writes) if op=="mutation"]
    assert mutations, "No actual acknowledged write transaction"
    assert all(i>=3 and tuple(writes[i-3:i])==HEARTBEAT for i in mutations), "Write lacked immediately preceding actual preproof/keepalive/postproof"
    assert not any(op.startswith("failed:") or op=="unexpected-owner-proof" for op in writes), "Failed or malformed proof during actual successful mutation"
    if expire:
        # Pause native process group so no refresh happens; actual etcd removes
        # the epoch at expiry. Resuming cannot acquire ownership automatically.
        os.killpg(api.process.pid,signal.SIGSTOP)
        try:
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                if owner(api.cluster) is None:break
                time.sleep(0.4)
            else:raise AssertionError("Etcd did not expire owner's lease")
        finally:
            os.killpg(api.process.pid,signal.SIGCONT)
        api.kc("get","namespace","lease-probe",ok=False)
        api.kc("create","namespace","expired-probe",ok=False)
        assert owner(api.cluster) is None
        api.stop()
        api.start()
        recovered=json.loads(api.kc("get","namespace","lease-probe","-o","json"))["metadata"]
        assert recovered["uid"]==record["uid"] and recovered["resourceVersion"]==record["resourceVersion"]
        assert owner(api.cluster) is not None and owner(api.cluster)!=first
        api.kc("get","namespace","expired-probe",ok=False)
        print("PASS actual lease expiry fences paused native writer; explicit restart preserves resource UID/RV",flush=True)
    api.stop()
    assert owner(api.cluster) is None, "Graceful supervisor did not revoke lease"
    # Reproduce legacy unleased epoch from same saved local locked directory.
    # This is a disposable fixture representing upgrade from the previous binary.
    old=(api.state/"etcd.writer").read_text()
    (api.state/"etcd.lease").unlink()
    assert api.cluster.transport(0,"txn",txn([compare(EPOCH,"VERSION",0)],put(EPOCH,old)))["succeeded"]
    api.start()
    upgraded=owner(api.cluster)
    assert upgraded is not None and int(upgraded[1])!=0 and upgraded[0]!=old.encode()
    api.kc("get","namespace","lease-probe")
    api.stop()
    assert owner(api.cluster) is None
    print("PASS graceful native release and same-state legacy unleased upgrade",flush=True)


def main():
    os.umask(0o077)
    runtime=Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080,6443):
        with socket.socket() as s:
            s.settimeout(0.5)
            assert s.connect_ex(("127.0.0.1",port))!=0,f"API port {port} already in use"
    dest=Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/etcd-lease-api-tmp"))
    dest.mkdir(parents=True,exist_ok=True,mode=0o700)
    for format in ("snapshot-v2","records-v1"):
        with tempfile.TemporaryDirectory(prefix="lease-api-",dir=dest) as tmp:
            work=Path(tmp);cluster=Cluster(work);api=None
            try:
                for i in range(3):cluster.start(i)
                cluster.healthy([0,1,2])
                api=API(work,cluster)
                api.config["storage_format"]=format
                exercise(api,expire=True)
            finally:
                if api is not None:api.stop()
                cluster.cleanup()


if __name__=="__main__":main()
