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
        actual_uid=f"bloodk8s-{rv}"
        value["metadata"].update(name=name,uid=actual_uid,resourceVersion=str(rv))
        if ns:value["metadata"]["namespace"]=ns
        record=dict(kind=kind,namespace_=ns,name=name,value=value)
        assert not any(r["kind"]==kind and r["namespace_"]==ns and r["name"]==name for r in snapshot["records"])
        snapshot["records"].append(copy.deepcopy(record))
        snapshot["events"].append(dict(revision=rv,action="ADDED",record=copy.deepcopy(record),previous=None))
        return actual_uid
    node_uids={}
    for label in ("a","b"):
        name="worker-"+label
        node_uids[label]=add("nodes","",name,"fixture-node-"+label,dict(apiVersion="v1",kind="Node",metadata={},status={"conditions":[{"type":"Ready","status":"False","reason":"FixtureWithoutRuntime"}]}))
    def pod(name,label,epoch,uid=None):
        node="worker-"+label
        add("pods","default",name,"fixture-"+name,{
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"annotations":{BIND_UID:uid or node_uids[label],BIND_EPOCH:epoch,"private.example/key":"PRIVATE-ANNOTATION"}},
            "spec":{"nodeName":node,"containers":[{"name":"main","image":"PRIVATE-IMAGE","command":["PRIVATE-COMMAND"],"env":[{"name":"PRIVATE_ENV","value":"PRIVATE-VALUE"}]}]},
            "status":{"phase":"Pending"}})
    pod("mine","a",epochs["a"])
    pod("theirs","b",epochs["b"])
    pod("stale","a",secrets.token_hex(32))
    pod("wrong-node-uid","a",epochs["a"],"bloodk8s-999999")
    for tag in ("a","b"):
        name="runtime-"+tag
        add("pods","default",name,"fixture-"+name,{
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"annotations":{BIND_UID:node_uids[tag],BIND_EPOCH:epochs[tag],"private.example/key":"PRIVATE-ANNOTATION"},"labels":{"private":"PRIVATE-LABEL"}},
            "spec":{"nodeName":"worker-"+tag,"restartPolicy":"Never","hostname":name,"containers":[{"name":"main","image":"busybox:1.36.1","command":["sh","-c"],"args":["echo RUNTIME-ARG-"+tag],"workingDir":"/work","ports":[{"name":"tcp","containerPort":8080,"protocol":"TCP"}],"resources":{"requests":{"cpu":"10m","memory":"4Mi"},"limits":{"cpu":"20m","memory":"8Mi"}}}],"nodeSelector":{"team":"PRIVATE-PLACEMENT"},"tolerations":[{"key":"dedicated","operator":"Exists","effect":"NoSchedule"}]},
            "status":{"phase":"Pending"}})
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
            assert {i["metadata"]["name"] for i in a["items"]}=={"mine","runtime-a"}
            assert {i["metadata"]["name"] for i in b["items"]}=={"theirs","runtime-b"}
            assert_private(a);assert_private(b)
            mine_obj=want(200,"GET",mine,identity="a")
            assert mine_obj["runtimeSpecAvailable"] is False and mine_obj["containers"]==[{"name":"main"}]
            assert mine_obj["containerAttempts"]==[{"name":"main","restartCount":0,"observedContainer":False,"lastContainerId":""}]
            assert_private(mine_obj)
            def runtime_url(item,obj):
                m=obj["metadata"]
                return item+"/runtime-spec/"+m["uid"]+"/"+m["resourceVersion"]
            eligible_a=want(200,"GET",ap+"/default/runtime-a",identity="a")
            eligible_b=want(200,"GET",bp+"/default/runtime-b",identity="b")
            assert eligible_a["runtimeSpecAvailable"] and eligible_b["runtimeSpecAvailable"]
            runa=runtime_url(ap+"/default/runtime-a",eligible_a)
            runb=runtime_url(bp+"/default/runtime-b",eligible_b)
            # Full executable fields for only the exact assigned identity.
            for tag,url in (("a",runa),("b",runb)):
                spec=want(200,"GET",url,identity=tag)
                assert spec["kind"]=="RuntimeWorkload"
                assert spec["binding"]["nodeName"]=="worker-"+tag
                assert spec["metadata"]["uid"]== (eligible_a if tag=="a" else eligible_b)["metadata"]["uid"]
                assert spec["spec"]["restartPolicy"]=="Never" and spec["spec"]["hostname"]=="runtime-"+tag
                assert spec["spec"]["containers"]==[{"name":"main","image":"busybox:1.36.1","imagePullPolicy":"IfNotPresent","command":["sh","-c"],"args":["echo RUNTIME-ARG-"+tag],"workingDir":"/work","ports":[{"name":"tcp","containerPort":8080,"protocol":"TCP"}],"resources":{"requests":{"cpu":"10m","memory":"4Mi"},"limits":{"cpu":"20m","memory":"8Mi"}}}]
                text=json.dumps(spec)
                assert "PRIVATE-" not in text and "annotations" not in text and "nodeSelector" not in text and "tolerations" not in text and "env" not in text
            want(403,"GET",runa,identity="b")
            want(404,"GET",runtime_url(bp+"/default/runtime-a",eligible_a),identity="b")
            want(409,"GET",runa.rsplit("/",1)[0]+"/1",identity="a")
            want(409,"GET",runa.replace(eligible_a["metadata"]["uid"],"bloodk8s-999999"),identity="a")
            want(422,"GET",runtime_url(mine,mine_obj),identity="a")
            # No mesh ACK or actual runtime exists in this fixture. A
            # well-formed CRI observation is denied, and cannot fabricate a
            # Running/Ready Pod or protected sandbox proof.
            report={"uid":eligible_a["metadata"]["uid"],"resourceVersion":eligible_a["metadata"]["resourceVersion"],"sequence":1,"meshGeneration":1,"receiptDigest":"a"*64,"sandbox":{"id":"b"*64,"podIP":"10.244.1.2"},"containers":[{"name":"main","id":"c"*64,"state":"RUNNING","restartCount":0}]}
            report_path=ap+"/default/runtime-a/runtime-status"
            want(403,"POST",report_path,report,identity="a")
            want(403,"POST",report_path,report,identity="b")
            want(404,"POST",bp+"/default/runtime-a/runtime-status",report,identity="b")
            want(401,"POST",report_path,report,admin_auth=True)
            want(409,"POST",report_path,dict(report,resourceVersion="1"),identity="a")
            want(422,"POST",report_path,dict(report,ready=True),identity="a")
            cleanup_path=ap+"/default/runtime-a/cleanup-ack"
            cleanup={"uid":report["uid"],"resourceVersion":report["resourceVersion"],"terminalReportSequence":1,"meshGeneration":1,"receiptDigest":"a"*64,"sandboxId":"b"*64,"runtimeAbsent":True,"logs":[]}
            assert eligible_a["terminalCleanup"] is None
            want(409,"POST",cleanup_path,cleanup,identity="a")
            want(403,"POST",cleanup_path,cleanup,identity="b")
            want(404,"POST",bp+"/default/runtime-a/cleanup-ack",cleanup,identity="b")
            want(401,"POST",cleanup_path,cleanup,admin_auth=True)
            want(403,"GET",cleanup_path,identity="a")
            want(422,"POST",cleanup_path,dict(cleanup,runtimeAbsent=False),identity="a")
            want(413,"POST",cleanup_path,{"x":"a"*17000},identity="a")
            retention_path=ap+"/default/runtime-a/retention-ack"
            retention={"uid":report["uid"],"resourceVersion":report["resourceVersion"],"terminalReportSequence":1,"meshGeneration":1,"receiptDigest":"a"*64,"logDescriptorDigest":"b"*64,"retentionConfirmed":True}
            want(409,"POST",retention_path,retention,identity="a")
            want(403,"POST",retention_path,retention,identity="b")
            want(422,"POST",retention_path,dict(retention,retentionConfirmed=False),identity="a")
            want(413,"POST",retention_path,{"x":"a"*5000},identity="a")

            want(422,"PATCH","/api/v1/namespaces/default/pods/runtime-a",{"metadata":{"annotations":{"bloodk8s.io/node-terminal-proof":"{}"}}},admin_auth=True,headers={"Content-Type":"application/merge-patch+json"})

            untouched=want(200,"GET","/api/v1/namespaces/default/pods/runtime-a",admin_auth=True)
            assert untouched["status"]["phase"]=="Pending" and "podIP" not in untouched["status"]
            assert "bloodk8s.io/node-sandbox-proof" not in untouched["metadata"].get("annotations",{})

            want(403,"GET",runa+"?x=1",identity="a")
            want(403,"POST",runa,{},identity="a")
            # A failed audit precondition cannot disclose executable arguments.
            audit_file=state/"audit.jsonl"
            audit_file.chmod(0o644)
            try: want(503,"GET",runa,identity="a")
            finally: audit_file.chmod(0o600)
            want(200,"GET",runa,identity="a")
            # Fresh runtime payload must follow a successful status CAS (RV).
            runtime_report={"uid":eligible_a["metadata"]["uid"],"resourceVersion":eligible_a["metadata"]["resourceVersion"],"sequence":1,"status":{"phase":"Pending"}}
            current=want(200,"POST",ap+"/default/runtime-a/status",runtime_report,identity="a")
            want(409,"GET",runa,identity="a")
            want(200,"GET",runtime_url(ap+"/default/runtime-a",current),identity="a")
            # When the native worker inspection command is built, exercise
            # the real mTLS client as well. Seed only its local session from
            # the genuine session response, never rotate the bound epoch.
            worker_bin=os.environ.get("BLOODK8S_TEST_WORKER_BIN")
            if worker_bin:
                worker_transport=os.environ.get("BLOODK8S_TEST_WORKER_TRANSPORT",str(ROOT/"scripts/worker-transport.py"))
                wd=work/"native-worker-a";wd.mkdir(mode=0o700)
                cfg=wd/"worker.json"
                cfg.write_text(json.dumps({"endpoint":"https://127.0.0.1:6443","nodeName":"worker-a","caFile":str(state/"api.crt"),"certFile":str(client["a"][0]),"keyFile":str(client["a"][1]),"maxPods":250}))
                cfg.chmod(0o600)
                remote=want(200,"GET",prefix("a")+"/session",identity="a")
                local=wd/"worker-session.json"
                local.write_text(json.dumps({"node":"worker-a","uid":remote["enrollmentUid"],"generation":remote["enrollmentGeneration"],"epoch":remote["epoch"],"seq":remote["sequence"],"nonce":"","previous":""}))
                local.chmod(0o600)
                worker_env=dict(env,BLOODK8S_WORKER_TRANSPORT=str(Path(worker_transport).resolve()))
                completed=subprocess.run([str(Path(worker_bin).resolve()),str(cfg),"--once","--inspect-assignments"],cwd=wd,env=worker_env,capture_output=True,timeout=60)
                assert completed.returncode==0,completed.stderr.decode(errors="replace")[-1000:]
                assert b"Verified 1 assigned runtime specifications; no runtime mutations" in completed.stderr
                assert b"RUNTIME-ARG-" not in completed.stdout+completed.stderr and b"PRIVATE-" not in completed.stdout+completed.stderr
                beat["a"]=want(200,"GET",prefix("a")+"/session",identity="a")["sequence"]
            entries=[json.loads(line) for file in state.glob("audit*jsonl") for line in file.read_text().splitlines()]
            assert any(e.get("resource")=="runtime-spec" and e.get("actor")=="worker-a" and e.get("namespace")=="default" and e.get("name")=="runtime-a" and e.get("stage")=="request" for e in entries)
            assert any(e.get("resource")=="runtime-spec" and e.get("actor")=="worker-b" and e.get("status")==200 for e in entries)
            assert "RUNTIME-ARG-" not in json.dumps(entries)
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
            current_attempts=want(200,"GET",mine,identity="a")["containerAttempts"]
            assert current_attempts==[{"name":"main","restartCount":0,"observedContainer":False,"lastContainerId":""}]
            updated=want(200,"POST",mine+"/status",body,identity="a")
            assert updated["reportSequence"]==2
            want(422,"PATCH",adminpod,{"metadata":{"annotations":{REPORT_SEQ:"9"}}},admin_auth=True,headers={"Content-Type":"application/merge-patch+json"})
            want(422,"PATCH",adminpod,{"metadata":{"annotations":{"bloodk8s.io/node-container-attempts":"[]"}}},admin_auth=True,headers={"Content-Type":"application/merge-patch+json"})
            # Durable receipt timestamps are monotonic and cannot be edited
            # backwards, even in the disposable fixture. Let a real lease
            # age out across process restart.
            stop(p);time.sleep(31.2);p=start()
            want(403,"GET",ap,identity="a")
            want(403,"GET",mine,identity="a")
            expired_runtime=runtime_url(ap+"/default/runtime-a",current)
            want(403,"GET",expired_runtime,identity="a")
            want(403,"POST",mine+"/status",{**body,"sequence":3,"resourceVersion":updated["metadata"]["resourceVersion"]},identity="a")
            heartbeat("a")
            renewed_runtime=want(200,"GET",ap+"/default/runtime-a",identity="a")
            want(200,"GET",runtime_url(ap+"/default/runtime-a",renewed_runtime),identity="a")
            assert want(200,"GET",mine,identity="a")["reportSequence"]==2
            # Re-registration fences all old assignments. A fresh certificate
            # session does not silently adopt a Pod bound to an older epoch.
            old=epochs["a"];epochs["a"]=want(200,"POST",prefix("a")+"/register",{"previousEpoch":old,"nonce":secrets.token_hex(32),"enrollmentGeneration":generations["a"]},identity="a")["epoch"]
            beat["a"]=0;heartbeat("a")
            want(403,"GET",ap,identity="a")
            assert want(200,"GET",workloads("a"),identity="a")["items"]==[]
            heartbeat("b")
            assert {o["metadata"]["name"] for o in want(200,"GET",workloads("b"),identity="b")["items"]}=={"theirs","runtime-b"}
            nodes=want(200,"GET","/api/v1/nodes",admin_auth=True)
            assert all(not any(c["type"]=="Ready" and c["status"]=="True" for c in n.get("status",{}).get("conditions",[])) for n in nodes["items"] if n["metadata"]["name"].startswith("worker-"))
            for log in state.glob("audit*jsonl"):
                text=log.read_text();assert "PRIVATE-VALUE" not in text and old not in text and admin not in text
        finally:stop(p)
    print("PASS: actual two-cert scoped assignment reads, bounded audited executable runtime payload, non-disclosure, strict observations, CAS UID/RV and sequence replay, protected annotations, stale receipt/session fencing and restart; no remote runtime readiness")

if __name__=="__main__":main()
