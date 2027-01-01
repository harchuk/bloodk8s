#!/usr/bin/env python3
"""Actual native worker mTLS mesh ACK and lease withdrawal on a fresh VM."""
import copy
import hashlib
import http.client
import json
import os
import runpy
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
helpers=runpy.run_path(str(ROOT/"tests/mesh-protocol-live.py"))
run,cert,make_ca,fingerprint,modify_snapshot=(helpers[k] for k in ("run","cert","make_ca","fingerprint","modify_snapshot"))

def main():
    os.umask(0o077)
    assert os.geteuid()==0 and os.environ.get("BLOODK8S_E2E_DISPOSABLE")=="1"
    runtime=Path("/var/lib/bloodk8s/network")
    assert (runtime/"worker-runtime").read_text()=="bloodk8s-dedicated-worker-v1\n"
    assert not (runtime/"mesh/receipt.json").exists()
    workerstate=Path("/var/lib/bloodk8s/worker")
    assert not workerstate.exists()
    for port in (8080,6443):
        with socket.socket() as s:s.settimeout(.2);assert s.connect_ex(("127.0.0.1",port))!=0
    with tempfile.TemporaryDirectory(prefix="worker-mesh-live-") as temp:
        work=Path(temp);state=work/"state";state.mkdir(mode=0o700);fakebin=work/"control-bin";fakebin.mkdir()
        wrapper=fakebin/"blood-cri"
        wrapper.write_text(f'#!/bin/sh\nexec "{ROOT}/bin/blood-cri" --endpoint "unix://{work}/missing.sock" "$@"\n');wrapper.chmod(0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f'{fakebin}:{os.environ["PATH"]}')
        for k in ("BLOODK8S_NETWORK_SYNC","BLOODK8S_CRI_ENDPOINT"):env.pop(k,None)
        run("bash",ROOT/"scripts/api-tls.sh",env=env);ca=work/"ca";make_ca(ca)
        client=cert(ca,work,"worker-live","worker-live")
        run("python3",ROOT/"scripts/node-transport.py","--state-dir",state,"--ca",ca.with_suffix(".crt"),env=env)
        admin=(state/"auth.token").read_text().strip()
        ctx=ssl.create_default_context(cafile=str(state/"api.crt"))
        workerctx=ssl.create_default_context(cafile=str(state/"api.crt"));workerctx.load_cert_chain(str(client[0]),str(client[1]))
        underlay=json.loads(subprocess.check_output(["ip","-j","-4","addr","show"]))
        ip=next(a["local"] for row in underlay if row["ifname"]!="lo" for a in row.get("addr_info",[]) if a.get("scope")=="global")
        key=work/"wg.key";key.write_bytes(subprocess.check_output(["wg","genkey"]));key.chmod(0o600)
        public=subprocess.check_output(["wg","pubkey"],input=key.read_bytes()).decode().strip()
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0",0));port=sock.getsockname()[1]
        def request(method,path,body=None,who="admin"):
            h={"Content-Type":"application/json"} if body is not None else {}
            if who=="admin":h["Authorization"]="Bearer "+admin
            conn=http.client.HTTPSConnection("127.0.0.1",6443,context=workerctx if who=="worker" else ctx,timeout=6)
            try:
                conn.request(method,path,None if body is None else json.dumps(body,separators=(",",":")),headers=h)
                res=conn.getresponse();raw=res.read();return res.status,json.loads(raw) if raw.startswith(b"{") else raw
            finally:conn.close()
        def start():
            with open(work/"server.log","ab") as out:
                p=subprocess.Popen(["flock","-w","10","-F",str(state/"cluster.lock"),"bash",str(ROOT/"scripts/serve-api.sh"),str(ROOT/"bin/bloodk8s"),str(ROOT/"bin/blood-tls")],cwd=state,env=env,stdout=out,stderr=out)
            for _ in range(150):
                assert p.poll() is None, (work/"server.log").read_text()[-2000:]
                try:
                    if request("GET","/healthz",who="none")[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=15);raise AssertionError("control plane unavailable")
        def stop(p):
            if p is not None and p.poll() is None:p.terminate();p.wait(timeout=30)
        launch_env={**os.environ,"BLOODK8S_WORKER_STATE_DIR":str(workerstate),"BLOODK8S_WORKER_WIREGUARD_KEY":str(key),"BLOODK8S_CRI_ENDPOINT":"unix:///run/bloodk8s/containerd.sock"}
        cfg=work/"worker.json"
        cfg.write_text(json.dumps({"endpoint":"https://127.0.0.1:6443","nodeName":"worker-live","caFile":str(state/"api.crt"),"certFile":str(client[0]),"keyFile":str(client[1]),"maxPods":20}));cfg.chmod(0o600)
        p=start();worker=None
        try:
            code,enrollment=request("POST","/internal/v1/node-enrollments/worker-live",{"fingerprint":fingerprint(client),"transportIPv4":ip,"transportPort":port,"transportPublicKey":public})
            assert code==201
            # Actual worker registration and heartbeat, no fabricated Ready.
            subprocess.run(["bash",ROOT/"scripts/run-worker.sh",cfg,"--once"],check=True,env=launch_env,timeout=30)
            code,session=request("GET","/internal/v1/nodes/worker-live/session",who="worker");assert code==200 and session["sequence"]==1
            epoch=session["epoch"];cluster=secrets.token_hex(32)
            stop(p);p=None
            def seed(snapshot,put):
                # Offline disposable ledger fixture only. No Ready node,
                # sandbox or Pod is seeded; actual worker proves host state.
                node="bloodk8s-"+str(snapshot["revision"]+1)
                put("nodes","worker-live",node,dict(apiVersion="v1",kind="Node",metadata={},status={"conditions":[{"type":"Ready","status":"False","reason":"NoWorkloadAuthorization"}]}))
                row=dict(nodeName="worker-live",nodeUID=node,epoch=epoch,podCIDR="10.244.1.0/24",transportIPv4=ip,transportPort=port,publicKey=public,enrollmentUID=enrollment["metadata"]["uid"],enrollmentGeneration=enrollment["spec"]["generation"],slot=1,retired=False)
                ledger_uid="bloodk8s-"+str(snapshot["revision"]+1)
                for generation in (0,1):
                    put("meshledgers","cluster",ledger_uid,dict(kind="BloodMeshLedger",metadata={},spec=dict(clusterID=cluster,generation=generation,rows=[] if not generation else [row])))
            modify_snapshot(state,seed)
            p=start()
            with open(work/"worker.log","wb") as out:
                worker=subprocess.Popen(["bash",str(ROOT/"scripts/run-worker.sh"),str(cfg),"--mesh"],env=launch_env,stdout=out,stderr=out)
            url=f"/internal/v1/nodes/worker-live/session/{epoch}/mesh-plan"
            # Require two actual native ACKs, not a manually supplied ACK.
            for _ in range(80):
                assert worker.poll() is None,(work/"worker.log").read_text()[-2000:]
                code,plan=request("GET",url,who="worker")
                if code==200 and plan.get("ackSequence",0)>=2:break
                time.sleep(.5)
            else:raise AssertionError("actual native worker ACK renewal unavailable")
            receipt=json.loads((runtime/"mesh/receipt.json").read_text())
            assert receipt["applied"] is True and receipt["digest"]==plan["receiptDigest"] and receipt["clusterID"]==cluster
            assert json.loads((workerstate/"mesh-lease-clock.json").read_text())["phase"]=="active"
            node=request("GET","/api/v1/nodes/worker-live")[1]
            assert not any(c.get("type")=="Ready" and c.get("status")=="True" for c in node["status"]["conditions"])
            stop(p);p=None
            assert worker.wait(timeout=45)!=0
            assert json.loads((runtime/"mesh/receipt.json").read_text())["applied"] is False
            assert not (workerstate/"mesh-lease-clock.json").exists()
            links=json.loads(subprocess.check_output(["ip","-j","link","show","dev","bloodwg0"]))
            assert "UP" not in links[0]["flags"]
            print("PASS: actual native worker mTLS authenticated mesh apply, receipt ACK renewal, control-plane-loss quarantine, no remote Ready or workload start")
        finally:
            if worker is not None and worker.poll() is None:worker.terminate();worker.wait(timeout=60)
            stop(p)
if __name__=="__main__":main()
