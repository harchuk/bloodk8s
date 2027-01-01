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
import stat
import subprocess
import tempfile
import time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
helpers=runpy.run_path(str(ROOT/"tests/mesh-protocol-live.py"))
run,cert,make_ca,fingerprint=(helpers[k] for k in ("run","cert","make_ca","fingerprint"))

def seed_stopped_snapshot(state,operation):
    # Controlled assigned-only fixture: no synthetic runtime observation.
    # The API process is stopped and the local state owner lock is exclusive.
    import fcntl
    with (state/"cluster.lock").open("rb") as owner:
        fcntl.flock(owner,fcntl.LOCK_EX|fcntl.LOCK_NB)
        path=state/"cluster.json"
        envelope=json.loads(path.read_text())
        assert envelope["format"]=="bloodk8s-snapshot-v2"
        assert hashlib.sha256(envelope["payload"].encode()).hexdigest()==envelope["sha256"]
        snapshot=json.loads(envelope["payload"])
        before=snapshot["revision"]
        operation(snapshot)
        assert snapshot["revision"]==before+1 and len(snapshot["events"])<2048
        payload=json.dumps(snapshot,separators=(",",":"),ensure_ascii=False)
        envelope.update(payload=payload,sha256=hashlib.sha256(payload.encode()).hexdigest())
        tmp=state/"cluster.fixture-tmp"
        with tmp.open("x") as out:
            json.dump(envelope,out,separators=(",",":"));out.flush();os.fsync(out.fileno())
        os.replace(tmp,path)
        fcntl.flock(owner,fcntl.LOCK_UN)

def main():
    os.umask(0o077)
    assert os.geteuid()==0 and os.environ.get("BLOODK8S_E2E_DISPOSABLE")=="1"
    execute=os.environ.get("BLOODK8S_WORKER_EXECUTE")=="1"
    health=os.environ.get("BLOODK8S_WORKER_HEALTH")=="1"
    assert not (execute and health), "separate controlled assigned and health bootstrap modes"
    runtime=Path("/var/lib/bloodk8s/network")
    assert (runtime/"worker-runtime").read_text()=="bloodk8s-dedicated-worker-v1\n"
    dns_binary=Path("/usr/local/lib/bloodk8s/bin/coredns")
    info=dns_binary.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o755 and info.st_nlink==1
    with dns_binary.open("rb") as source:
        assert hashlib.file_digest(source,"sha256").hexdigest()=="90893844a663693ab3bd7406fafe4e574137ed58845e0299c0b2aebf76172d9a"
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
        for k in ("BLOODK8S_NETWORK_SYNC","BLOODK8S_CRI_ENDPOINT","BLOODK8S_REMOTE_HEALTH_BOOTSTRAP"):env.pop(k,None)
        if health:env["BLOODK8S_REMOTE_HEALTH_BOOTSTRAP"]="1"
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
        def request(method,path,body=None,who="admin",content_type="application/json"):
            h={"Content-Type":content_type} if body is not None else {}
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
        launch_env={**os.environ,"BLOODK8S_WORKER_DIAGNOSTICS":"1","BLOODK8S_WORKER_STATE_DIR":str(workerstate),"BLOODK8S_WORKER_WIREGUARD_KEY":str(key),"BLOODK8S_CRI_ENDPOINT":"unix:///run/bloodk8s/containerd.sock"}
        cfg=work/"worker.json"
        cfg.write_text(json.dumps({"endpoint":"https://127.0.0.1:6443","nodeName":"worker-live","caFile":str(state/"api.crt"),"certFile":str(client[0]),"keyFile":str(client[1]),"maxPods":20}));cfg.chmod(0o600)
        p=start();worker=None
        try:
            code,enrollment=request("POST","/internal/v1/node-enrollments/worker-live",{"fingerprint":fingerprint(client),"transportIPv4":ip,"transportPort":port,"transportPublicKey":public})
            assert code==201
            # Actual worker registration and heartbeat, no fabricated Ready.
            subprocess.run(["bash",ROOT/"scripts/run-worker.sh",cfg,"--once"],check=True,env=launch_env,timeout=30)
            code,session=request("GET","/internal/v1/nodes/worker-live/session",who="worker");assert code==200 and session["sequence"]==1
            epoch=session["epoch"]
            # Native controller must materialize the real enrolled Node and
            # allocate its mesh identity. No offline Node or ledger seeding.
            url=f"/internal/v1/nodes/worker-live/session/{epoch}/mesh-plan"
            for _ in range(80):
                code,node=request("GET","/api/v1/nodes/worker-live")
                if code==200 and node.get("spec",{}).get("podCIDR"):
                    mesh_code,mesh_plan=request("GET",url,who="worker")
                    if mesh_code==200:break
                time.sleep(.2)
            else:raise AssertionError("automatic enrolled Node and mesh allocation unavailable")
            node_uid=node["metadata"]["uid"]
            cluster=mesh_plan["plan"]["clusterID"]
            assert mesh_plan["nodeUID"]==node_uid and mesh_plan["epoch"]==epoch
            assert mesh_plan["plan"]["local"]["podCIDR"]==node["spec"]["podCIDR"]
            assert node["spec"].get("unschedulable") is True
            assert not any(c.get("type")=="Ready" and c.get("status")=="True" for c in node.get("status",{}).get("conditions",[]))
            service_url=f"/internal/v1/nodes/worker-live/session/{epoch}/service-plan"
            # Dedicated TLS node identity and exact current epoch. A node
            # with no actual reserved sandbox must never receive a lease.
            assert request("GET",service_url,who="worker")[0]==503
            assert request("GET",service_url,who="admin")[0]==401
            assert request("POST",service_url,{},who="worker")[0]==403
            assert request("GET",service_url.replace("/worker-live/","/other-worker/"),who="worker")[0]==403
            assert request("GET",service_url.replace(epoch,"f"*64 if epoch!="f"*64 else "e"*64),who="worker")[0]==503
            if execute:
                stop(p);p=None
                def seed(snapshot):
                    # Fixture assigns only one supported Pod to the actual
                    # automatically enrolled Node, bypassing unfinished
                    # scheduler placement, not the worker or mesh lifecycle.
                    assert any(r["kind"]=="nodes" and r["name"]=="worker-live" and r["value"]["metadata"]["uid"]==node_uid for r in snapshot["records"])
                    snapshot["revision"]+=1
                    rev=snapshot["revision"]
                    pod_uid="bloodk8s-"+str(rev)
                    pod=dict(apiVersion="v1",kind="Pod",metadata={"name":"worker-web","namespace":"default","uid":pod_uid,"resourceVersion":str(rev),"labels":{"app":"worker-web"},"annotations":{"bloodk8s.io/binding-node-uid":node_uid,"bloodk8s.io/binding-node-epoch":epoch}},spec={"nodeName":"worker-live","restartPolicy":"Always","containers":[{"name":"web","image":"docker.io/library/busybox:1.36.1","imagePullPolicy":"IfNotPresent","command":["sh","-c","mkdir -p /www; echo blood-worker-actual-http >/www/index.html; echo blood-worker-actual-log; exec httpd -f -p 8080 -h /www"],"ports":[{"name":"http","containerPort":8080}]}]},status={"phase":"Pending"})
                    rec=dict(kind="pods",namespace_="default",name="worker-web",value=pod)
                    snapshot["records"].append(copy.deepcopy(rec));snapshot["events"].append(dict(revision=rev,action="ADDED",record=copy.deepcopy(rec),previous=None))
                seed_stopped_snapshot(state,seed)
                p=start()
            if execute:
                code,svc=request("POST","/api/v1/namespaces/default/services",{"apiVersion":"v1","kind":"Service","metadata":{"name":"worker-web"},"spec":{"selector":{"app":"worker-web"},"ports":[{"name":"http","port":80,"targetPort":8080}]}})
                assert code==201, (code,svc)
            with open(work/"worker.log","wb") as out:
                worker=subprocess.Popen(["bash",str(ROOT/"scripts/run-worker.sh"),str(cfg),"--mesh"]+(["--execute-assigned"] if execute or health else []),env=launch_env,stdout=out,stderr=out)
            url=f"/internal/v1/nodes/worker-live/session/{epoch}/mesh-plan"
            # Require two actual native ACKs, not a manually supplied ACK.
            for _ in range(80):
                assert worker.poll() is None,(work/"worker.log").read_text()[-2000:]
                code,plan=request("GET",url,who="worker")
                if code==200 and plan.get("ackSequence",0)>=2:
                    try:
                        clock=json.loads((workerstate/"mesh-lease-clock.json").read_text())
                        if clock.get("phase")=="active" and clock.get("sequence",0)>=2 and clock.get("digest")==plan["receiptDigest"]:break
                    except (OSError,ValueError):pass
                time.sleep(.5)
            else:raise AssertionError("actual native worker ACK renewal unavailable")
            # The active acknowledged native mesh must also be enforced by
            # the actual kernel-timed direct-peer gate, not userland alone.
            verify_peer_lease=runpy.run_path(str(ROOT/"network/mesh-lease-kernel.py"))["verify"]
            assert verify_peer_lease(True) is True
            receipt=json.loads((runtime/"mesh/receipt.json").read_text())
            assert receipt["applied"] is True and receipt["digest"]==plan["receiptDigest"] and receipt["clusterID"]==cluster
            node=request("GET","/api/v1/nodes/worker-live")[1]
            assert not any(c.get("type")=="Ready" and c.get("status")=="True" for c in node["status"]["conditions"])
            if not execute and not health:
                # Actual mesh ACK alone is insufficient for Service leasing.
                assert request("GET",service_url,who="worker")[0]==503
            if execute:
                endpoint="/api/v1/namespaces/default/pods/worker-web"
                cri=["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock","--image-endpoint","unix:///run/bloodk8s/containerd.sock"]
                def cri_json(*args):
                    return json.loads(subprocess.check_output([*cri,*args],timeout=8))
                def cli(*args):
                    return subprocess.check_output([*cri,*args],stderr=subprocess.STDOUT,text=True,timeout=8)
                for _ in range(240):
                    assert worker.poll() is None,(work/"worker.log").read_text()[-2000:]
                    code,pod=request("GET",endpoint);assert code==200
                    phase=pod.get("status",{}).get("phase")
                    ready=any(c.get("type")=="Ready" and c.get("status")=="True" for c in pod.get("status",{}).get("conditions",[]))
                    if phase=="Running" and ready:break
                    time.sleep(.5)
                else:
                    status_code,last=request("GET",endpoint)
                    plan_code,last_plan=request("GET",service_url,who="worker")
                    local_path=runtime/"mesh-services/worker-services.json"
                    local=json.loads(local_path.read_text()) if local_path.exists() else {}
                    diagnostic={"podHTTP":status_code,"phase":last.get("status",{}).get("phase"),"conditions":last.get("status",{}).get("conditions",[]),"hasSandboxProof":"bloodk8s.io/node-sandbox-proof" in last.get("metadata",{}).get("annotations",{}),"reportSequence":last.get("metadata",{}).get("annotations",{}).get("bloodk8s.io/node-report-sequence"),"serviceHTTP":plan_code,"serviceBindings":len(last_plan.get("podBindings",[])) if isinstance(last_plan,dict) else 0,"localServiceApplied":local.get("applied"),"localDNSReady":local.get("dnsReady"),"localStateRevision":local.get("stateRevision"),"localBindings":len(local.get("podBindings",[])),"actualSandboxes":len(cri_json("pods","-o","json").get("items",[])),"actualContainers":len(cri_json("ps","-a","-o","json").get("containers",[]))}
                    error_path=runtime/"mesh-services/worker-services-error.json"
                    if error_path.exists():
                        error=json.loads(error_path.read_text())
                        diagnostic["localServiceError"]={k:error.get(k) for k in ("stage","category","stateRevision","observedUnixSeconds")}
                    raise AssertionError("actual worker workload never Running/Ready: "+json.dumps(diagnostic)+"\n"+(work/"worker.log").read_text()[-6000:])
                print("Actual assigned worker Pod status Running/Ready",flush=True)
                ip=pod["status"]["podIP"];uid=pod["metadata"]["uid"]
                containers=cri_json("ps","-o","json").get("containers",[])
                cid=next(c["id"] for c in containers if c.get("labels",{}).get("io.kubernetes.pod.uid")==uid and c["metadata"]["name"]=="web")
                sid=next(s["id"] for s in cri_json("pods","-o","json").get("items",[]) if s["metadata"]["uid"]==uid)
                assert cri_json("inspect",cid)["status"]["state"]=="CONTAINER_RUNNING"
                assert cri_json("inspectp",sid)["status"]["network"]["ip"]==ip
                # Prove actual same-worker hairpin prerequisite on the exact
                # CRI/CNI sandbox's guarded host veth, not merely config.
                subprocess.run(["/usr/local/lib/bloodk8s/cni/bloodk8s-guard","--verify-receipt",str(runtime/"guard-receipts"),sid,ip,node["spec"]["podCIDR"],cluster,node_uid,epoch],check=True,timeout=10)
                guard_receipt=json.loads((runtime/"guard-receipts"/(sid+".json")).read_text())
                host_veth=guard_receipt["binding"]["host"]
                assert (Path("/sys/class/net")/host_veth/"brport/hairpin_mode").read_text().strip()=="1", "actual guarded worker veth hairpin is not enabled"
                print("Actual assigned worker CNI receipt and host veth hairpin verified",flush=True)
                for _ in range(20):
                    try:
                        if "blood-worker-actual-log" in cli("logs",cid):break
                    except (subprocess.CalledProcessError,subprocess.TimeoutExpired):pass
                    time.sleep(.5)
                else:raise AssertionError("real application log marker unavailable\n"+(work/"worker.log").read_text()[-4000:])
                print("Actual assigned worker container and log marker verified",flush=True)
                # Current server-issued lease must include the exact actual
                # containerd sandbox/IP, not a fabricated workload status.
                for _ in range(50):
                    code,desired=request("GET",service_url,who="worker")
                    if code==200:
                        bindings=desired.get("podBindings",[])
                        expected={"nodeUID":node_uid,"epoch":epoch,"podUID":uid,"sandboxID":sid,"ip":ip}
                        endpoint_rows=[ep for svc_row in desired.get("services",[]) if svc_row.get("name")=="worker-web" and svc_row.get("namespace")=="default" for port_row in svc_row["ports"] for ep in port_row["endpoints"]]
                        if expected in bindings and {"ip":ip,"port":8080} in endpoint_rows:
                            assert desired["clusterID"]==cluster
                            assert desired["local"]["nodeUID"]==node_uid and desired["local"]["epoch"]==epoch
                            assert desired["meshReceiptDigest"]==receipt["digest"]
                            assert time.time()<desired["expiresAt"]<=time.time()+30
                            break
                    else:assert code in (409,503), (code,desired)
                    time.sleep(.2)
                else:raise AssertionError("actual assigned Service lease did not contain current sandbox/Ready endpoint\n"+(work/"worker.log").read_text()[-4000:])
                print("Actual current assigned worker Service binding and Ready endpoint verified",flush=True)
                vip=request("GET","/api/v1/namespaces/default/services/worker-web")[1]["spec"]["clusterIP"]
                assert vip.startswith("10.96.")
                # CRI ExecSync is the bounded noninteractive transport used
                # by the independently verified probe and StatefulSet tests.
                # These are separate actual in-Pod checks, not host probes or
                # a substituted endpoint. Distinguish application, DNS and
                # ClusterIP data-plane errors even if the streaming Exec
                # endpoint is unavailable independently.
                gateway=node["spec"]["podCIDR"].split(".")[:3]+["1"]
                gateway=".".join(gateway)
                fqdn="worker-web.default.svc.cluster.local"
                marker="blood-worker-actual-http"
                def exec_sync(*args):
                    return cli("exec","--sync","--timeout","5",cid,*args)
                def local_service_evidence():
                    # Only test-owned chains and the disposable runner's
                    # FORWARD default/counters; preserve all rules and state.
                    commands=[("forward-policy",["iptables","-w","5","-S","FORWARD"]),
                              ("forward-counters",["iptables","-w","5","-nvxL","FORWARD"]),
                              ("service-fence",["iptables","-w","5","-nvxL","BLOODK8S-MESH-FENCE"]),
                              ("service-block",["iptables","-w","5","-nvxL","BLOODK8S-MESH-BLOCK"]),
                              ("service-DNAT",["iptables","-w","5","-t","nat","-nvxL","BLOODK8S-MESH-SVC"]),
                              ("service-SNAT",["iptables","-w","5","-t","nat","-nvxL","BLOODK8S-MESH-SNAT"]),
                              ("test-VIP-conntrack",["conntrack","-L","-p","tcp","--orig-dst",vip])]
                    for label_,argv in commands:
                        try:
                            result=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=6)
                            print("Actual diagnostic "+label_+": "+result.stdout[:3500],flush=True)
                        except (OSError,subprocess.SubprocessError) as exc:print("Actual diagnostic "+label_+" unavailable: "+type(exc).__name__,flush=True)
                    for name in ("receipt.json","worker-services.json","worker-services-error.json"):
                        try:
                            state_=json.loads((runtime/"mesh-services"/name).read_text())
                            print("Actual diagnostic local "+name+": "+json.dumps({k:state_.get(k) for k in ("applied","dnsReady","stateRevision","expiresAt","stage","category","services","podBindings")}),flush=True)
                        except (OSError,ValueError) as exc:print("Actual diagnostic local "+name+" unavailable: "+type(exc).__name__,flush=True)
                def bounded_check(label,fn,predicate,seconds):
                    until=time.monotonic()+seconds;last="no result"
                    while time.monotonic()<until:
                        try:
                            output=fn()
                            if predicate(output):
                                print("Actual in-Pod "+label+" verified",flush=True)
                                return
                            last=("unexpected output: "+output[:300]).replace("\n"," ")
                        except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
                            raw=exc.output or ""
                            if isinstance(raw,bytes):raw=raw.decode(errors="replace")
                            last=(type(exc).__name__+": "+raw[-600:]).replace("\n"," ")
                        time.sleep(.5)
                    if label in ("direct ClusterIP HTTP","Service FQDN HTTP"):local_service_evidence()
                    raise AssertionError("actual in-Pod "+label+" unavailable before bounded deadline: "+last+"\n"+(work/"worker.log").read_text()[-6000:])
                def pod_http(url):return exec_sync("wget","-T","4","-q","-O","-",url)
                def resolver_ok(raw):
                    return [row.split()[1] for row in raw.splitlines() if row.split()[:1]==["nameserver"] and len(row.split())==2]==[gateway]
                def exact_answer(raw):
                    # BusyBox emits either 'Address:' or 'Address 1:'. The
                    # server line may show the gateway; only the exact VIP
                    # in an answer line is accepted.
                    import re
                    pattern=r"(?m)^Address(?: [0-9]+)?:[ \t]+"+re.escape(vip)+r"(?:[ \t]|$)"
                    return re.search(pattern,raw) is not None
                bounded_check("application localhost HTTP",lambda:pod_http("http://127.0.0.1:8080/"),lambda out:marker in out,15)
                bounded_check("application PodIP HTTP",lambda:pod_http("http://"+ip+":8080/"),lambda out:marker in out,15)
                bounded_check("configured resolver gateway",lambda:exec_sync("cat","/etc/resolv.conf"),resolver_ok,10)
                bounded_check("exact Service A record",lambda:exec_sync("nslookup","-type=A",fqdn+".",gateway),exact_answer,30)
                bounded_check("direct ClusterIP HTTP",lambda:pod_http("http://"+vip+"/"),lambda out:marker in out,30)
                bounded_check("Service FQDN HTTP",lambda:pod_http("http://"+fqdn+"/"),lambda out:marker in out,30)
                print("Actual in-Pod Service DNS and HTTP verified",flush=True)
                code,_=request("DELETE",endpoint);assert code==200
                for _ in range(120):
                    assert worker.poll() is None,(work/"worker.log").read_text()[-2000:]
                    if sid not in [row["id"] for row in cri_json("pods","-o","json").get("items",[])] and cid not in [row["id"] for row in cri_json("ps","-a","-o","json").get("containers",[])]:break
                    time.sleep(.5)
                else:raise AssertionError("actual worker assigned workload GC unavailable\n"+(work/"worker.log").read_text()[-4000:])
                print("Actual assigned worker CRI garbage collection verified",flush=True)
                assert not (runtime/"ipam/bloodk8s"/ip).exists()
                # No remaining reserved sandbox: the same mTLS identity
                # with fresh mesh ACK must no longer receive Service lease.
                for _ in range(40):
                    code,_=request("GET",service_url,who="worker")
                    if code==503:break
                    assert code==409
                    time.sleep(.2)
                else:raise AssertionError("deleted Pod still has a Service plan")
                code,_=request("DELETE","/api/v1/namespaces/default/services/worker-web");assert code==200
                print("PASS: native assigned worker actual CRI Running/Ready, logs, Pod IP, Service DNS/HTTP, API deletion and exact CRI/IPAM cleanup")
            if health:
                # No user Pod or assignment fixture has been seeded. The
                # controller itself creates the protected real health Pod.
                probe=f"/api/v1/namespaces/kube-system/pods/bloodk8s-health-{node_uid}"
                capability=f"/internal/v1/nodes/worker-live/session/{epoch}/execution-capability"
                for _ in range(240):
                    assert worker.poll() is None,(work/"worker.log").read_text()[-2000:]
                    code,pod=request("GET",probe)
                    if code==200 and pod.get("status",{}).get("phase")=="Running" and any(c.get("type")=="Ready" and c.get("status")=="True" for c in pod["status"].get("conditions",[])):
                        ccode,cap=request("GET",capability,who="worker")
                        ncode,node=request("GET","/api/v1/nodes/worker-live")
                        if ccode==200 and cap.get("active") is True and ncode==200 and any(c.get("type")=="Bloodk8sExecutionCapability" and c.get("status")=="True" for c in node["status"]["conditions"]):break
                    time.sleep(.5)
                else:
                    _,last=request("GET",probe)
                    state=runtime/"mesh-services"
                    error_path=state/"worker-services-error.json"
                    error=json.loads(error_path.read_text()) if error_path.exists() else {}
                    diagnostic={"phase":last.get("status",{}).get("phase"),"conditions":last.get("status",{}).get("conditions",[]),"actualSandboxes":len(cri_json("pods","-o","json").get("items",[])),"actualContainers":len(cri_json("ps","-a","-o","json").get("containers",[])),"localServiceError":{k:error.get(k) for k in ("stage","category","stateRevision","observedUnixSeconds")}}
                    raise AssertionError("actual protected health Pod and capability unavailable: "+json.dumps(diagnostic)+"\n"+(work/"worker.log").read_text()[-6000:])
                assert pod["metadata"]["annotations"]["bloodk8s.io/worker-health-probe"]==node_uid+"/"+epoch
                assert any(ref["uid"]==node_uid and ref["kind"]=="Node" and ref.get("controller") is True for ref in pod["metadata"]["ownerReferences"])
                assert pod["spec"]["nodeName"]=="worker-live" and pod["spec"]["containers"][0]["image"].startswith("docker.io/library/busybox@sha256:")
                assert node["spec"]["unschedulable"] is True and node["status"]["allocatable"]["pods"]=="0"
                assert not any(c.get("type")=="Ready" and c.get("status")=="True" for c in node["status"]["conditions"])
                assert 0<cap["sequence"] and time.time()<cap["leaseUntilUnixSeconds"]<=time.time()+10
                cri=["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock"]
                uid=pod["metadata"]["uid"];ip=pod["status"]["podIP"]
                rows=json.loads(subprocess.check_output([*cri,"ps","-o","json"],timeout=8)).get("containers",[])
                cid=next(c["id"] for c in rows if c.get("labels",{}).get("io.kubernetes.pod.uid")==uid and c["metadata"]["name"]=="main")
                sandboxes=json.loads(subprocess.check_output([*cri,"pods","-o","json"],timeout=8)).get("items",[])
                sid=next(s["id"] for s in sandboxes if s["metadata"]["uid"]==uid)
                assert json.loads(subprocess.check_output([*cri,"inspect",cid],timeout=8))["status"]["state"]=="CONTAINER_RUNNING"
                assert json.loads(subprocess.check_output([*cri,"inspectp",sid],timeout=8))["status"]["network"]["ip"]==ip
                subprocess.run(["/usr/local/lib/bloodk8s/cni/bloodk8s-guard","--verify-receipt",str(runtime/"guard-receipts"),sid,ip,node["spec"]["podCIDR"],cluster,node_uid,epoch],check=True,timeout=10)
                for _ in range(60):
                    code,desired=request("GET",service_url,who="worker")
                    if code==200 and {"nodeUID":node_uid,"epoch":epoch,"podUID":uid,"sandboxID":sid,"ip":ip} in desired.get("podBindings",[]):
                        assert all(ep.get("ip")!=ip for svc_row in desired.get("services",[]) for port_row in svc_row.get("ports",[]) for ep in port_row.get("endpoints",[]))
                        assert all(ep.get("ip")!=ip for svc_row in desired.get("headlessServices",[]) for ep in svc_row.get("endpoints",[]))
                        break
                    time.sleep(.2)
                else:raise AssertionError("real health sandbox not committed in Service plan")
                assert request("PATCH",probe,{"metadata":{"labels":{"attempt":"forged"}}},content_type="application/merge-patch+json")[0]==403
                assert request("DELETE",probe)[0]==403
                assert request("GET",probe)[1]["metadata"]["uid"]==uid
                # Keep the actual API alive and stop the real worker, prove
                # capability and materialized Ready gate expire without it.
                worker.terminate();assert worker.wait(timeout=45)!=0
                for _ in range(100):
                    ccode,cap=request("GET",capability,who="worker")
                    ncode,node=request("GET","/api/v1/nodes/worker-live")
                    if ncode==200 and not any(c.get("type")=="Bloodk8sExecutionCapability" and c.get("status")=="True" for c in node["status"]["conditions"]) and (ccode==403 or (ccode==200 and cap.get("active") is False)):break
                    time.sleep(.2)
                else:raise AssertionError("stopped worker capability remained active")
                assert node["metadata"]["uid"]==node_uid
                assert request("GET",probe)[1]["metadata"]["uid"]==uid
                print("PASS: automatic protected real health sandbox and Running application, actual CNI receipt and excluded Service endpoints, current execution capability then real loss expiry, no forged Node Ready")
                stop(p);p=None
            else:
                stop(p);p=None
                assert worker.wait(timeout=45)!=0
            assert json.loads((runtime/"mesh/receipt.json").read_text())["applied"] is False
            assert not (workerstate/"mesh-lease-clock.json").exists()
            assert verify_peer_lease(False) is False
            links=json.loads(subprocess.check_output(["ip","-j","link","show","dev","bloodwg0"]))
            assert "UP" not in links[0]["flags"]
            print("PASS: actual native worker mTLS automatic Node/mesh allocation, actual mesh apply, receipt ACK renewal, control-plane-loss quarantine; "+("controlled actual worker health/capability tested, scheduler still cordoned" if health else ("controlled assigned workload tested, scheduler still cordoned" if execute else "no remote Ready or workload start")))
        finally:
            if worker is not None and worker.poll() is None:worker.terminate();worker.wait(timeout=60)
            stop(p)
if __name__=="__main__":main()
