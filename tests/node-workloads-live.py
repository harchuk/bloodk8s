#!/usr/bin/env python3
"""Real two-node mTLS assignment/status API tests, without a remote runtime.

The enrolled nodes and assigned Pod identities are explicit offline synthetic
fixtures in this disposable test snapshot. No production seed API and no
fabricated runtime Ready state. All authorization/read/report requests use the
actual TLS gateway, Blood API, and durable store including process restart.
"""
from pathlib import Path
import copy, hashlib, http.client, json, os, runpy, secrets, socket, ssl, subprocess, tempfile, time
ROOT=Path(__file__).resolve().parents[1]
helpers=runpy.run_path(str(ROOT/"tests/node-identity-live.py"))
run,cert,make_ca,fingerprint=(helpers[k] for k in ("run","cert","make_ca","fingerprint"))
BIND_UID="bloodk8s.io/binding-node-uid"
BIND_EPOCH="bloodk8s.io/binding-node-epoch"
REPORT_SEQ="bloodk8s.io/node-report-sequence"

def fixture_snapshot(state,epochs):
    """Paused test-only fixture with honest monotonic journal and checksum."""
    path=state/"cluster.json"
    envelope=json.loads(path.read_text())
    assert envelope["format"]=="bloodk8s-snapshot-v2"
    assert hashlib.sha256(envelope["payload"].encode()).hexdigest()==envelope["sha256"]
    snapshot=json.loads(envelope["payload"])
    def add(kind,ns,name,uid,value):
        snapshot["revision"]+=1
        rv=snapshot["revision"]
        value["metadata"].update(name=name,uid=uid,resourceVersion=str(rv))
        if ns:value["metadata"]["namespace"]=ns
        record=dict(kind=kind,namespace_=ns,name=name,value=value)
        assert not any(r["kind"]==kind and r["namespace_"]==ns and r["name"]==name for r in snapshot["records"])
        snapshot["records"].append(copy.deepcopy(record))
        snapshot["events"].append(dict(revision=rv,action="ADDED",record=copy.deepcopy(record),previous=None))
    for label in ("a","b"):
        name="worker-"+label
        add("nodes","",name,"fixture-node-"+label,dict(apiVersion="v1",kind="Node",metadata={},status={"conditions":[{"type":"Ready","status":"False","reason":"FixtureWithoutRuntime"}]}))
    def pod(name,label,epoch,uid=None):
        node="worker-"+label
        add("pods","default",name,"fixture-"+name,{
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"annotations":{BIND_UID:uid or "fixture-node-"+label,BIND_EPOCH:epoch,"private.example/key":"PRIVATE-ANNOTATION"}},
            "spec":{"nodeName":node,"containers":[{"name":"main","image":"PRIVATE-IMAGE","command":["PRIVATE-COMMAND"],"env":[{"name":"PRIVATE_ENV","value":"PRIVATE-VALUE"}]}]},
            "status":{"phase":"Pending"}})
    pod("mine","a",epochs["a"])
    pod("theirs","b",epochs["b"])
    pod("stale","a",secrets.token_hex(32))
    pod("wrong-node-uid","a",epochs["a"],"old-node-uid")
    assert len(snapshot["events"])<2048
    payload=json.dumps(snapshot,separators=(",",":"),ensure_ascii=False)
    envelope.update(payload=payload,sha256=hashlib.sha256(payload.encode()).hexdigest())
    path.write_text(json.dumps(envelope,separators=(",",":")))

def fixture_expire_heartbeat(state,name):
    path=state/"cluster.json"
    envelope=json.loads(path.read_text())
    snapshot=json.loads(envelope["payload"])
    r=next(r for r in snapshot["records"] if r["kind"]=="nodeagents" and r["name"]==name)
    previous=copy.deepcopy(r)
    snapshot["revision"]+=1
    r["value"]["metadata"]["resourceVersion"]=str(snapshot["revision"])
    r["value"]["status"]["lastHeartbeatUnixSeconds"]=int(time.time())-31
    snapshot["events"].append(dict(revision=snapshot["revision"],action="MODIFIED",record=copy.deepcopy(r),previous=previous))
    assert len(snapshot["events"])<2048
    payload=json.dumps(snapshot,separators=(",",":"),ensure_ascii=False)
    envelope.update(payload=payload,sha256=hashlib.sha256(payload.encode()).hexdigest())
    path.write_text(json.dumps(envelope,separators=(",",":")))

def main():
    os.umask(0o077)
    for port in (8080,6443):
        with socket.socket() as sock:
            sock.settimeout(.2)
            assert sock.connect_ex(("127.0.0.1",port))!=0,"test API ports occupied"
    with tempfile.TemporaryDirectory(prefix="node-workloads-") as temp:
        work=Path(temp);state=work/"state";state.mkdir(mode=0o700)
        fakebin=work/"bin";fakebin.mkdir()
        server=ROOT/"bin/bloodk8s";proxy=ROOT/"bin/blood-tls";cri=ROOT/"bin/blood-cri"
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f"{fakebin}:{os.environ['PATH']}")
        env.pop("BLOODK8S_NETWORK_SYNC",None);env.pop("BLOODK8S_CRI_ENDPOINT",None)
        wrapper=fakebin/"blood-cri";wrapper.write_text(f'#!/bin/sh\nexec "{cri}" --endpoint "unix://{work}/missing.sock" "$@"\n');wrapper.chmod(0o700)
        run("bash",ROOT/"scripts/api-tls.sh",env=env)
        ca=work/"ca";make_ca(ca)
        client={tag:cert(ca,work,"worker-"+tag,"worker-"+tag) for tag in ("a","b")}
        run("python3",ROOT/"scripts/node-transport.py","--state-dir",state,"--ca",ca.with_suffix(".crt"),env=env)
        admin=(state/"auth.token").read_text().strip()
        ctx={None:ssl.create_default_context(cafile=str(state/"api.crt"))}
        for tag,pair in client.items():
            c=ssl.create_default_context(cafile=str(state/"api.crt"));c.load_cert_chain(str(pair[0]),str(pair[1]));ctx[tag]=c
        def request(method,path,body=None,identity=None,admin_auth=False,direct=False,headers=None):
            h={"Content-Type":"application/json"} if body is not None else {}
            if admin_auth:h["Authorization"]="Bearer "+admin
            h.update(headers or {})
            con=(http.client.HTTPConnection("127.0.0.1",8080,timeout=5) if direct else http.client.HTTPSConnection("127.0.0.1",6443,context=ctx[identity],timeout=5))
            try:
                con.request(method,path,None if body is None else json.dumps(body,separators=(",",":")),headers=h)
                response=con.getresponse();raw=response.read()
                if raw.startswith(b"{"):return response.status,json.loads(raw)
                return response.status,raw
            finally:con.close()
        def want(code,*args,**kw):
            got,v=request(*args,**kw)
            assert got==code,(args[0],args[1],got,code,v)
            return v
        def start():
            log=open(work/"server.log","ab")
            p=subprocess.Popen(["flock","-n","-F",str(state/"cluster.lock"),"bash",str(ROOT/"scripts/serve-api.sh"),str(server),str(proxy)],cwd=state,env=env,stdout=log,stderr=log);log.close()
            for _ in range(150):
                assert p.poll() is None,"node workload test server exited"
                try:
                    if request("GET","/healthz")[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=30);raise AssertionError("health timeout")
        def stop(p):
            if p.poll() is None:p.terminate();p.wait(timeout=30)
        epochs={};beat={};generations={};p=start()
        try:
            observations={"runtimeReady":False,"networkReady":False,"cpuMilli":1000,"memoryBytes":1048576,"pods":1}
            def prefix(tag):
                return "/internal/v1/nodes/worker-"+tag
            def workloads(tag,epoch=None):
                return prefix(tag)+"/session/"+(epoch or epochs[tag])+"/workloads"
            def heartbeat(tag):
                beat[tag]+=1
                want(200,"POST",prefix(tag)+"/heartbeat",{"epoch":epochs[tag],"sequence":beat[tag],"observed":observations},identity=tag)
            for tag in ("a","b"):
                enrollment=want(201,"POST","/internal/v1/node-enrollments/worker-"+tag,{"fingerprint":fingerprint(client[tag])},admin_auth=True)
                generations[tag]=enrollment["spec"]["generation"]
                epochs[tag]=want(200,"POST",prefix(tag)+"/register",{"previousEpoch":"","nonce":secrets.token_hex(32),"enrollmentGeneration":generations[tag]},identity=tag)["epoch"]
                beat[tag]=0;heartbeat(tag)
            # Registration alone does not synthesize Kubernetes Nodes or offer
            # assignments. Only this isolated paused fixture creates known bindings.
            want(403,"GET",workloads("a"),identity="a")
            stop(p);fixture_snapshot(state,epochs);p=start()
            heartbeat("a");heartbeat("b")
            ap=workloads("a");bp=workloads("b");mine=ap+"/default/mine";theirs=bp+"/default/theirs"
            def assert_private(v):
                text=json.dumps(v)
                for value in ("PRIVATE-","private.example","PRIVATE_ENV","env","node-report-sequence","PodSpec"):
                    assert value not in text,value
            a=want(200,"GET",ap,identity="a");b=want(200,"GET",bp,identity="b")
            assert [i["metadata"]["name"] for i in a["items"]]==["mine"]
            assert [i["metadata"]["name"] for i in b["items"]]==["theirs"]
            assert_private(a);assert_private(b)
            mine_obj=want(200,"GET",mine,identity="a")
            assert mine_obj["runtimeSpecAvailable"] is False and mine_obj["containers"]==[{"name":"main"}]
            assert_private(mine_obj)
            want(401,"GET",ap);want(401,"GET",ap,admin_auth=True)
            want(403,"GET",bp,identity="a")
            want(403,"GET","/api/v1/pods",identity="a")
            want(403,"GET",ap+"?watch=true",identity="a")
            want(403,"GET",workloads("a","a"*64),identity="a")
            deny=want(404,"GET",ap+"/default/theirs",identity="a")
            assert deny==want(404,"GET",ap+"/default/absent",identity="a")
            want(404,"GET",ap+"/default/stale",identity="a")
            want(404,"GET",ap+"/default/wrong-node-uid",identity="a")
            want(403,"GET",mine+"/status",identity="a")
            want(401,"GET",mine,direct=True,headers={"X-Blood-Node-Name":"worker-a","X-Blood-Node-Fingerprint":fingerprint(client["a"]),"X-Blood-Node-Proof":"a"*64})
            adminpod="/api/v1/namespaces/default/pods/mine"
            before=want(200,"GET",adminpod,admin_auth=True)
            body={"uid":mine_obj["metadata"]["uid"],"resourceVersion":mine_obj["metadata"]["resourceVersion"],"sequence":1,"status":{"phase":"Pending","containers":[{"name":"main","waitingReason":"ContainerCreating","restartCount":0}]}}
            for bad in (
                {**body,"status":{"phase":"Running"}},
                {**body,"status":{"phase":"Pending","podIP":"1.2.3.4"}},
                {**body,"status":{"phase":"Pending","containers":[{"name":"foreign","waitingReason":"ContainerCreating","restartCount":0}]}},
                {**body,"status":{"phase":"Pending","containers":[{"name":"main","waitingReason":"PRIVATE-RAW-ERROR","restartCount":0}]}},
                {**body,"sequence":0},
            ):
                want(422,"POST",mine+"/status",bad,identity="a")
            want(409,"POST",mine+"/status",{**body,"uid":"wrong"},identity="a")
            want(409,"POST",mine+"/status",{**body,"resourceVersion":"1"},identity="a")
            want(404,"POST",ap+"/default/theirs/status",body,identity="a")
            want(403,"POST",theirs+"/status",body,identity="a")
            want(413,"POST",mine+"/status",{"x":"a"*5000},identity="a")
            want(415,"POST",mine+"/status",body,identity="a",headers={"Content-Type":"text/plain"})
            assert before==want(200,"GET",adminpod,admin_auth=True),"rejected report mutated Pod"
            updated=want(200,"POST",mine+"/status",body,identity="a")
            assert updated["reportSequence"]==1 and updated["metadata"]["resourceVersion"]!=body["resourceVersion"]
            assert_private(updated)
            observed=want(200,"GET",adminpod,admin_auth=True)
            assert observed["spec"]==before["spec"]
            assert observed["metadata"]["annotations"][REPORT_SEQ]=="1"
            assert observed["status"]["phase"]=="Pending"
            assert all(c["status"]!="True" for c in observed["status"]["conditions"] if c["type"] in ("Ready","ContainersReady"))
            assert "podIP" not in observed["status"] and "hostIP" not in observed["status"]
            want(409,"POST",mine+"/status",body,identity="a")
            body["resourceVersion"]=updated["metadata"]["resourceVersion"]
            want(409,"POST",mine+"/status",body,identity="a")
            body["sequence"]=2;body["status"]={"phase":"Unknown","containers":[{"name":"main","waitingReason":"RuntimeStatusUnavailable","restartCount":0}]}
            updated=want(200,"POST",mine+"/status",body,identity="a")
            assert updated["reportSequence"]==2
            want(422,"PATCH",adminpod,{"metadata":{"annotations":{REPORT_SEQ:"9"}}},admin_auth=True,headers={"Content-Type":"application/merge-patch+json"})
            # Offline change only the disposable receipt time, preserving exact
            # journal. Proof of freshness rejection needs no 30-second sleep.
            stop(p);fixture_expire_heartbeat(state,"worker-a");p=start()
            want(403,"GET",ap,identity="a")
            want(403,"POST",mine+"/status",{**body,"sequence":3,"resourceVersion":updated["metadata"]["resourceVersion"]},identity="a")
            heartbeat("a")
            assert want(200,"GET",mine,identity="a")["reportSequence"]==2
            # Re-registration fences all old assignments. A fresh certificate
            # session does not silently adopt a Pod bound to an older epoch.
            old=epochs["a"];epochs["a"]=want(200,"POST",prefix("a")+"/register",{"previousEpoch":old,"nonce":secrets.token_hex(32),"enrollmentGeneration":generations["a"]},identity="a")["epoch"]
            beat["a"]=0;heartbeat("a")
            want(403,"GET",ap,identity="a")
            assert want(200,"GET",workloads("a"),identity="a")["items"]==[]
            assert want(200,"GET",workloads("b"),identity="b")["items"][0]["metadata"]["name"]=="theirs"
            nodes=want(200,"GET","/api/v1/nodes",admin_auth=True)
            assert all(not any(c["type"]=="Ready" and c["status"]=="True" for c in n.get("status",{}).get("conditions",[])) for n in nodes["items"] if n["metadata"]["name"].startswith("worker-"))
            for log in state.glob("audit*jsonl"):
                text=log.read_text();assert "PRIVATE-VALUE" not in text and old not in text and admin not in text
        finally:stop(p)
    print("PASS: actual two-cert scoped assignment reads, non-disclosure, strict observations, CAS UID/RV and sequence replay, protected annotations, stale receipt/session fencing and restart; no remote runtime readiness")

if __name__=="__main__":main()
