#!/usr/bin/env python3
"""Actual TLS/RBAC public terminal descriptor privacy, not a runtime E2E.

Terminal observations/descriptors are deliberately synthetic in a disposable
offline checksum snapshot with valid monotonic ADDED/MODIFIED history. The
node certificate/enrollment and all user/API role requests are real. No
production seed endpoint, no actual runtime/Ready claim.
"""
from pathlib import Path
import copy,hashlib,http.client,json,os,runpy,secrets,socket,ssl,subprocess,tempfile,time
ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/node-identity-live.py'))
run,cert,make_ca,fingerprint=H['run'],H['cert'],H['make_ca'],H['fingerprint']
BIND_UID="bloodk8s.io/binding-node-uid"
BIND_EPOCH="bloodk8s.io/binding-node-epoch"
REPORT_SEQ="bloodk8s.io/node-report-sequence"
ATTEMPTS="bloodk8s.io/node-container-attempts"
TERMINAL="bloodk8s.io/node-terminal-proof"
SCOPE="/api/v1/namespaces/default/pods"
LABEL="privacy=terminal-fixture"
ENC=lambda v:json.dumps(v,separators=(",",":"),ensure_ascii=False)
D=lambda v:hashlib.sha256(ENC(v).encode()).hexdigest()


def seed(state,epoch):
    p=state/"cluster.json";outer=json.loads(p.read_bytes())
    assert outer["format"]=="bloodk8s-snapshot-v2" and hashlib.sha256(outer["payload"].encode()).hexdigest()==outer["sha256"]
    snap=json.loads(outer["payload"])
    def append(kind,ns,name,value,previous=None):
        snap["revision"]+=1;rv=snap["revision"]
        v=copy.deepcopy(value);meta=v["metadata"];meta.update(name=name,resourceVersion=str(rv))
        if ns:meta["namespace"]=ns
        meta["uid"]=f"bloodk8s-{rv}" if previous is None else previous["value"]["metadata"]["uid"]
        rec=dict(kind=kind,namespace_=ns,name=name,value=v)
        if previous is None:snap["records"].append(copy.deepcopy(rec))
        else:
            idx=next(i for i,r in enumerate(snap["records"]) if (r["kind"],r["namespace_"],r["name"])==(kind,ns,name))
            assert snap["records"][idx]==previous;snap["records"][idx]=copy.deepcopy(rec)
        snap["events"].append(dict(revision=rv,action="ADDED" if previous is None else "MODIFIED",record=copy.deepcopy(rec),previous=copy.deepcopy(previous)))
        return rec
    node=append("nodes","","worker-a",dict(apiVersion="v1",kind="Node",metadata={},spec={"unschedulable":True},status={"conditions":[{"type":"Ready","status":"False","reason":"SyntheticPrivacyFixtureNoRuntime"}]}))
    node_uid=node["value"]["metadata"]["uid"]
    results={}
    for i,name in enumerate(("terminal-a","terminal-b","terminal-pending","terminal-unconfirmed")):
        pod=append("pods","default",name,dict(apiVersion="v1",kind="Pod",metadata={"labels":{"privacy":name if name in ("terminal-pending","terminal-unconfirmed") else "terminal-fixture"},
                   "annotations":{BIND_UID:node_uid,BIND_EPOCH:epoch}},
                   spec={"containers":[{"name":"main","image":"busybox:1.36"}],"restartPolicy":"Never","nodeName":"worker-a"},
                   status={"phase":"Pending"}))
        uid=pod["value"]["metadata"]["uid"];rv=pod["value"]["metadata"]["resourceVersion"]
        # Exact normalized runtime spec ordering matches native builder: no
        # arbitrary privilege/Secret references, actual status NOT claimed.
        normalized={"containers":[{"name":"main","image":"busybox:1.36","imagePullPolicy":"IfNotPresent"}],
                    "restartPolicy":"Never","hostname":name,"nodeName":"worker-a"}
        cid=hashlib.sha256(f"synthetic-cid-{i}".encode()).hexdigest();sid=hashlib.sha256(f"synthetic-sandbox-{i}".encode()).hexdigest()
        ip=f"10.244.1.{i+2}"
        status={"phase":"Succeeded","conditions":[{"type":"PodScheduled","status":"True"},
                 {"type":"Ready","status":"False","reason":"PodCompleted"},{"type":"ContainersReady","status":"False","reason":"PodCompleted"}],
                 "containerStatuses":[{"name":"main","image":"busybox:1.36","ready":False,"restartCount":0,
                  "state":{"terminated":{"exitCode":0,"reason":"Completed"}},"containerID":"containerd://"+cid}],
                 "podIP":ip,"podIPs":[{"ip":ip}]}
        proof={"podUID":uid,"nodeUID":node_uid,"epoch":epoch,"meshGeneration":1,"sandboxId":sid,"podIP":ip,
               "observedUnixSeconds":100,"sequence":1,"assignmentRV":rv,"runtimeSpecDigest":D(normalized),
               "containers":[{"name":"main","containerId":cid,"attempt":0,"exitCode":0}],"cleanup":{"state":"Pending"}}
        pending=copy.deepcopy(pod["value"]);pending["status"]=status
        pending["metadata"]["annotations"].update({REPORT_SEQ:"1",ATTEMPTS:ENC([{"name":"main","restartCount":0,"observedContainer":True,"lastContainerId":cid}]),TERMINAL:ENC(proof)})
        retained=append("pods","default",name,pending,pod)
        if name=="terminal-pending":
            results[name]={"proof":copy.deepcopy(proof),"digest":None,"uid":uid,"pendingRV":retained["value"]["metadata"]["resourceVersion"]}
            continue
        content=f"SYNTHETIC-PRIVATE-TERMINAL-LOG-{i}".encode()
        digest=hashlib.sha256(content).hexdigest()
        proof["cleanup"]={"state":"Complete","observedUnixSeconds":101,"retentionConfirmed":False,"logs":[{"name":"main","containerId":cid,"attempt":0,"logDigest":digest,"logBytes":len(content),"truncated":False}]}
        complete=copy.deepcopy(retained["value"]);complete["metadata"]["annotations"][TERMINAL]=ENC(proof)
        complete["status"].pop("podIP");complete["status"].pop("podIPs")
        done=append("pods","default",name,complete,retained)
        if name!="terminal-unconfirmed":
            proof["cleanup"]["retentionConfirmed"]=True
            confirmed=copy.deepcopy(done["value"]);confirmed["metadata"]["annotations"][TERMINAL]=ENC(proof)
            done=append("pods","default",name,confirmed,done)
        results[name]={"proof":copy.deepcopy(proof),"digest":digest,"beforeRV":str(int(rv)-1),"uid":uid,"completeRV":done["value"]["metadata"]["resourceVersion"]}
    raw=ENC(snap);p.write_text(ENC(dict(format=outer["format"],sha256=hashlib.sha256(raw.encode()).hexdigest(),payload=raw)))
    return results


def main():
    os.umask(0o077)
    port=int(os.environ.get("BLOODK8S_TEST_TLS_PORT","6443"));backend=int(os.environ.get("BLOODK8S_TEST_NATIVE_PORT","8080"))
    assert 1024<=port<=65535 and 1024<=backend<=65535 and port!=backend
    for n in (port,backend):
        with socket.socket() as sock:sock.settimeout(.2);assert sock.connect_ex(("127.0.0.1",n))!=0,"terminal privacy test port occupied"
    assert not Path("/run/bloodk8s/containerd.sock").exists(),"refuse real runtime for synthetic terminal fixture"
    with tempfile.TemporaryDirectory(prefix="terminal-privacy-") as temp:
        work=Path(temp);state=work/"state";state.mkdir(mode=0o700);fake=work/"bin";fake.mkdir(mode=0o700)
        wrapper=fake/"blood-cri";wrapper.write_text(f'#!/bin/sh\nexec "{ROOT/"bin/blood-cri"}" --endpoint "unix://{work}/missing.sock" "$@"\n');wrapper.chmod(0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=str(fake)+":"+os.environ["PATH"])
        for key in ("BLOODK8S_NETWORK_SYNC","BLOODK8S_CRI_ENDPOINT","BLOODK8S_RUNTIME_GUARD"):env.pop(key,None)
        run("bash",ROOT/"scripts/api-tls.sh",env=env);run("bash",ROOT/"scripts/auth-readers.sh","add-rbac","privacy-user",env=env)
        grant=run("bash",ROOT/"scripts/auth-readers.sh","read","privacy-user",env=env).decode().split()
        assert grant[0]=="-";user=grant[1];admin=(state/"auth.token").read_text().strip();assert user!=admin
        ca=work/"node-ca";make_ca(ca);pair=cert(ca,work,"worker-a","worker-a")
        run("python3",ROOT/"scripts/node-transport.py","--state-dir",state,"--ca",ca.with_suffix(".crt"),env=env)
        ctx=ssl.create_default_context(cafile=str(state/"api.crt"));node=ssl.create_default_context(cafile=str(state/"api.crt"));node.load_cert_chain(str(pair[0]),str(pair[1]))
        def req(method,path,body=None,token=None,identity=False,headers=None):
            h={"Content-Type":"application/json"} if body is not None else {}
            if token:h["Authorization"]="Bearer "+token
            h.update(headers or {})
            c=http.client.HTTPSConnection("127.0.0.1",port,context=node if identity else ctx,timeout=12)
            try:
                c.request(method,path,ENC(body) if body is not None else None,h);r=c.getresponse();raw=r.read(2*1024*1024+1)
                assert len(raw)<=2*1024*1024;return r.status,raw
            finally:c.close()
        def must(code,*args,**kw):
            got,raw=req(*args,**kw)
            path=args[1].split("/session/")[0]+"/session/<private>" if "/session/" in args[1] else args[1]
            assert got==code,(args[0],path,got,code)
            return raw
        def J(code,*args,**kw):return json.loads(must(code,*args,**kw))
        def start():
            log=(work/"server.log").open("ab")
            p=subprocess.Popen(["flock","-n","-F",str(state/"cluster.lock"),"bash",str(ROOT/"scripts/serve-api.sh"),str(ROOT/"bin/bloodk8s"),str(ROOT/"bin/blood-tls")],cwd=state,env=env,stdout=log,stderr=log,start_new_session=True);log.close()
            until=time.monotonic()+30
            while time.monotonic()<until:
                assert p.poll() is None,"native terminal privacy fixture startup refused"
                try:
                    if req("GET","/healthz")[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=20);raise AssertionError("TLS startup unavailable")
        def stop(p):
            if p and p.poll() is None:p.terminate();p.wait(timeout=30)
        p=start()
        try:
            rolepath="/apis/rbac.authorization.k8s.io/v1/namespaces/default"
            J(201,"POST",rolepath+"/roles",{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"privacy-pods"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch","patch","update"]}]},token=admin)
            J(201,"POST",rolepath+"/rolebindings",{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"privacy-pods"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"privacy-user"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"privacy-pods"}},token=admin)
            e=J(201,"POST","/internal/v1/node-enrollments/worker-a",{"fingerprint":fingerprint(pair)},token=admin)
            a=J(200,"POST","/internal/v1/nodes/worker-a/register",{"previousEpoch":"","nonce":secrets.token_hex(32),"enrollmentGeneration":e["spec"]["generation"]},identity=True)
            stop(p);p=None
            seeded=seed(state,a["epoch"]);p=start()
            # Real authenticated assigned-worker identity can read its own
            # descriptor for retention; ordinary users/admin are not node
            # agents and cannot use this private workload projection.
            J(200,"POST","/internal/v1/nodes/worker-a/heartbeat",{"epoch":a["epoch"],"sequence":1,
                "observed":{"runtimeReady":False,"networkReady":False,"cpuMilli":0,"memoryBytes":0,"pods":0}},identity=True)
            private_path="/internal/v1/nodes/worker-a/session/"+a["epoch"]+"/workloads/default/terminal-a"
            internal=J(200,"GET",private_path,identity=True)
            assert internal["terminalCleanup"]["logs"][0]["logDigest"]==seeded["terminal-a"]["digest"]
            assert internal["runtimeSpecAvailable"] is False
            for token in (user,admin):assert req("GET",private_path,token=token)[0] in (401,403)
            forbidden=[TERMINAL.encode(),b"logDigest",b"logBytes",b"SYNTHETIC-PRIVATE-TERMINAL-LOG"]+[v["digest"].encode() for v in seeded.values() if v["digest"] is not None]
            def sanitized(raw):
                assert all(x not in raw for x in forbidden),"terminal descriptor leaked through public API projection"
                return json.loads(raw)
            for token in (user,admin):
                for name in seeded:
                    public=sanitized(must(200,"GET",SCOPE+"/"+name,token=token))
                    assert public["metadata"]["uid"]==seeded[name]["uid"] and public["status"]["phase"]=="Succeeded"
                listed=sanitized(must(200,"GET",SCOPE+"?labelSelector="+LABEL,token=token))
                assert len(listed["items"])==2
                table=sanitized(must(200,"GET",SCOPE+"?labelSelector="+LABEL,token=token,headers={"Accept":"application/json;as=Table;g=meta.k8s.io;v=v1"}))
                assert table["kind"]=="Table" and len(table["rows"])==2
            assert req("GET",SCOPE+"/terminal-a/log",token=user)[0]==403,"pods/get unexpectedly granted pods/log"
            # Retention authority must survive user/controller attempts to
            # delete before actual cleanup AND worker-local retention ACK.
            for name in ("terminal-pending","terminal-unconfirmed"):
                assert req("DELETE",SCOPE+"/"+name,token=admin)[0]==409
                pending=sanitized(must(200,"GET",SCOPE+"/"+name,token=admin))
                assert pending["metadata"]["uid"]==seeded[name]["uid"]
            # The continuation includes a visible SHA256 commitment; verify
            # it hashes the complete *projected* list, not hidden raw proof.
            full_raw=must(200,"GET",SCOPE+"?labelSelector="+LABEL,token=user)
            full=sanitized(full_raw)
            # Use the actual returned array serialization, not a guessed
            # JSON encoder's slash/escaping/key-order behavior.
            projected_array=full_raw.rsplit(b'"items":',1)[1][:-1]
            assert projected_array.startswith(b"[") and json.loads(projected_array)==full["items"]
            first=sanitized(must(200,"GET",SCOPE+"?labelSelector="+LABEL+"&limit=1",token=user))
            cursor=first["metadata"]["continue"];parts=cursor.split(".")
            assert parts[0]=="bk1" and parts[3]==hashlib.sha256(projected_array).hexdigest(),"continuation committed hidden terminal descriptor instead of public projection"
            second=sanitized(must(200,"GET",SCOPE+"?labelSelector="+LABEL+"&limit=1&continue="+cursor,token=user))
            assert first["items"]+second["items"]==full["items"]
            def watched(q):
                raw=must(200,"GET",SCOPE+"?watch=true&timeoutSeconds=1&labelSelector="+LABEL+"&"+q,token=user)
                assert all(x not in raw for x in forbidden),"watch leaked terminal descriptor"
                return [json.loads(line) for line in raw.splitlines() if line]
            initial=watched("resourceVersion=0");assert {e["object"]["metadata"]["name"] for e in initial if e["type"]=="ADDED"}=={"terminal-a","terminal-b"}
            replay=watched("resourceVersion="+seeded["terminal-a"]["beforeRV"])
            assert any(e["type"]=="MODIFIED" and e["object"]["metadata"]["name"]=="terminal-a" and e["object"]["metadata"]["resourceVersion"]==seeded["terminal-a"]["completeRV"] for e in replay)
            # Public users may update ordinary labels without knowing hidden
            # server-owned proof; explicit attempts to forge/remove it deny.
            before=J(200,"GET",SCOPE+"/terminal-a",token=user)
            bad={"metadata":{"annotations":{TERMINAL:"{}"}}}
            assert req("PATCH",SCOPE+"/terminal-a",bad,token=user,headers={"Content-Type":"application/merge-patch+json"})[0] in (403,422)
            assert req("PATCH",SCOPE+"/terminal-a",{"metadata":{"annotations":{TERMINAL:None}}},token=user,headers={"Content-Type":"application/merge-patch+json"})[0] in (403,422)
            updated=sanitized(must(200,"PATCH",SCOPE+"/terminal-a",{"metadata":{"labels":{"privacy":"exit"}}},token=user,headers={"Content-Type":"application/merge-patch+json"}))
            exit_events=watched("resourceVersion="+before["metadata"]["resourceVersion"])
            assert any(e["type"]=="DELETED" and e["object"]["metadata"]["name"]=="terminal-a" for e in exit_events)
            updated["metadata"]["labels"]["privacy"]="terminal-fixture"
            put=sanitized(must(200,"PUT",SCOPE+"/terminal-a",updated,token=user))
            assert put["metadata"]["uid"]==seeded["terminal-a"]["uid"]
            stop(p);p=None
            outer=json.loads((state/"cluster.json").read_bytes());snap=json.loads(outer["payload"])
            assert hashlib.sha256(outer["payload"].encode()).hexdigest()==outer["sha256"]
            for r in snap["records"]:
                if r["kind"]=="pods" and r["name"] in seeded:
                    assert json.loads(r["value"]["metadata"]["annotations"][TERMINAL])==seeded[r["name"]]["proof"],"public update changed hidden descriptor"
            p=start();sanitized(must(200,"GET",SCOPE+"/terminal-a",token=user))
            print("PASS: actual TLS/RBAC terminal descriptor private across item/list/Table/pagination hash/watch initial+replay+selector exit/PATCH/PUT/restart; pods/get cannot read logs or forge proof; synthetic terminal observation fixture only")
        finally:stop(p)

if __name__=="__main__":main()
