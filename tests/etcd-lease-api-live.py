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
EPOCH=b"/bloodk8s/api-live/writer-epoch"


def owner(cluster):
    found=cluster.transport(0,"range",read(EPOCH)).get("kvs",[])
    if not found:return None
    return base64.b64decode(found[0]["value"]),found[0].get("lease","0")


def exercise(api,expire=True):
    api.config["lease_ttl_seconds"]=10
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
                exercise(api,expire=(format=="snapshot-v2"))
            finally:
                if api is not None:api.stop()
                cluster.cleanup()


if __name__=="__main__":main()
