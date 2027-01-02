#!/usr/bin/env python3
"""Actual bound HA remote preview and stale-owner revocation at final proof.

The disposable gateway barrier forwards the exact native compare/range txn
to real authenticated etcd after the actual writer lease is revoked. It
never synthesizes an etcd response or substitutes a fake writer.
"""
import argparse
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import runpy
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"))
R=runpy.run_path(str(ROOT/"tests/dry-run-remote-live.py"))
P=H["PREFIX"]
CM=R["CM"]


def gateway_barrier(work, instance, layout):
    anchor=P+(b"snapshot" if layout=="snapshot-v2" else b"records-v1/revision")
    script=work/"proof-gateway.py"
    state=work/"proof-control"
    state.mkdir(mode=0o700)
    # No logging of the request, credentials or projected data. Capture only
    # the true transaction shape and authority result.
    script.write_text("""import json, pathlib, subprocess, sys, time
root=pathlib.Path(%r)
anchor=%r
transport=%r
raw=sys.stdin.buffer.read()
request=json.loads(raw)
success=request.get("success", [])
ranges=(success[0].get("request_range", {}) if len(success)==1 else {})
proof=(sys.argv[-2]=="txn" and ranges.get("key")==anchor and
       ranges.get("serializable") is False and ranges.get("limit")=="1" and
       any(c.get("key")==anchor and c.get("target")=="MOD" for c in request.get("compare", [])))
paused=proof and (root/"arm").exists()
if paused:
    (root/"arm").unlink()
    assert request.get("failure")==[] and list(success[0])==["request_range"]
    (root/"seen").write_text("exact compare and read only")
    deadline=time.monotonic()+3
    while not (root/"release").exists() and time.monotonic()<deadline:
        time.sleep(.01)
    if not (root/"release").exists():
        sys.exit(23)
result=subprocess.run([sys.executable,transport,*sys.argv[1:]],input=raw,capture_output=True,timeout=4)
if paused and result.returncode==0:
    reply=json.loads(result.stdout)
    assert "succeeded" not in reply or type(reply["succeeded"]) is bool
    if not reply.get("succeeded",False):
        assert reply.get("responses",[])==[]
    (root/"result").write_text(json.dumps({"succeeded":reply.get("succeeded",False)}))
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
sys.exit(result.returncode)
""" % (str(state),base64.b64encode(anchor).decode(),str(ROOT/"adapter/etcd/gateway.py")))
    script.chmod(0o600)
    path=instance.state/"etcd.config.json"
    config=json.loads(path.read_bytes())
    config["gateway"]=str(script)
    H["private"](path,json.dumps(config).encode())
    return state


def durable(cluster,layout):
    prefix=P+(b"snapshot" if layout=="snapshot-v2" else b"records-v1/")
    return H["prefix_read"](cluster,prefix)


def exercise(work,cluster,layout):
    primary=standby=None
    try:
        ports=H["E"]["free_ports"](4)
        policy={"health_bootstrap":False,"remote_scheduling":False}
        primary=H["Instance"](work/"primary",cluster,ports[:2],initialize=True,layout=layout,
                              endpoint=cluster.endpoints[0],account="ha-primary",runtime_policy=policy)
        gate=gateway_barrier(work,primary,layout)
        standby=H["Instance"](work/"standby",cluster,ports[2:],initialize=False,layout=layout,
                              endpoint=cluster.endpoints[0],account="ha-standby",
                              keyring=(primary.state/"storage.keys").read_bytes(),auth_source=primary.state,
                              runtime_policy=policy)
        primary.start()
        H["await_leader"](primary,200)
        standby.start()
        H["await_leader"](standby,503)
        before=durable(cluster,layout)
        path=CM+"?dryRun=All"
        data=R["cm"]("ha-preview")
        code,raw=primary.req("POST",path,data,timeout=40)
        assert code==201 and json.loads(raw)["data"]==data["data"],("active preview",code)
        assert standby.req("POST",path,data,timeout=15)[0]==503
        assert primary.req("GET",CM+"/ha-preview",timeout=20)[0]==404
        assert durable(cluster,layout)==before and not (primary.state/"etcd.pending").exists()
        old=H["owner"](cluster)
        assert old is not None
        (gate/"arm").write_text("armed")
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(primary.req,"POST",path,data,timeout=35)
            try:
                until=time.monotonic()+30
                while not (gate/"seen").exists() and time.monotonic()<until and not future.done():
                    time.sleep(.01)
                assert (gate/"seen").exists(),"native final read-only proof never reached barrier"
                # The scoped owner account owns this real leased epoch;
                # revoke only the actual fixture lease, not a simulated epoch.
                H["rbac"]["invoke"](cluster,cluster.accounts,0,"lease-revoke",{"ID":old[1]},auth="ha-primary")
            finally:
                (gate/"release").write_text("release")
            code,_=future.result(timeout=40)
        assert (gate/"result").exists() and json.loads((gate/"result").read_text())=={"succeeded":False}, "actual final compare did not reject stale writer"
        assert code in (409,503),("stale owner preview disclosed projection",code)
        assert durable(cluster,layout)==before and not (primary.state/"etcd.pending").exists()
        H["await_leader"](standby,200,deadline=90)
        H["await_leader"](primary,503,deadline=90)
        assert H["owner"](cluster)!=old
        assert primary.req("POST",path,data,timeout=20)[0]==503
        assert standby.req("GET",CM+"/ha-preview",timeout=20)[0]==404
        code,raw=standby.req("POST",path,data,timeout=40)
        assert code==201 and json.loads(raw)["data"]==data["data"]
        assert durable(cluster,layout)==before and not (standby.state/"etcd.pending").exists()
        code,raw=standby.req("POST",CM,data,timeout=40)
        assert code==201
        current=json.loads(raw)
        assert current["data"]==data["data"] and current["metadata"]["uid"]
        assert durable(cluster,layout)!=before
        print("PASS",layout,"actual bound encrypted HA active preview, standby refusal, stale owner compare rejected after real lease revoke, promoted owner preview+normal write",flush=True)
    finally:
        if standby is not None:
            standby.stop()
        if primary is not None:
            primary.stop()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--layout",choices=("snapshot-v2","records-v1"),required=True)
    args=p.parse_args()
    assert os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1"
    runtime=Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="blood-dry-ha-") as tmp:
        work=Path(tmp)
        cluster=H["Cluster"](work)
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0,1,2])
            H["rbac"]["gateway_client_certificate"](cluster)
            cluster.accounts=H["rbac"]["provision"](cluster,{"native-writer":P,"ha-primary":P,"ha-standby":P})
            exercise(work,cluster,args.layout)
        finally:
            cluster.cleanup()


if __name__=="__main__":
    main()
