#!/usr/bin/env python3
"""Actual native worker mTLS mesh ACK and lease withdrawal on a fresh VM."""
import base64
import copy
import fcntl
import hashlib
import http.client
import json
import os
import re
import runpy
import secrets
import shutil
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
    scheduling=os.environ.get("BLOODK8S_WORKER_SCHEDULER")=="1"
    early_health=os.environ.get("BLOODK8S_WORKER_EARLY_HEALTH")=="1"
    assert not early_health or (health and not scheduling), "early-health retry qualification uses dedicated protected health mode"
    observer_profile=os.environ.get("BLOODK8S_OBSERVER_EMPTY_PROFILE","")
    assert observer_profile in ("","baseline","candidate")
    assert not observer_profile or (health and not early_health), "observer idle qualification requires separate protected health mode"
    recovery=os.environ.get("BLOODK8S_WORKER_RECOVERY")=="1"
    terminal=os.environ.get("BLOODK8S_WORKER_TERMINAL")=="1"
    terminal_exit=int(os.environ.get("BLOODK8S_WORKER_TERMINAL_EXIT","0"))
    lost_ack=os.environ.get("BLOODK8S_WORKER_TERMINAL_LOST_ACK")=="1"
    lost_mark_ack=os.environ.get("BLOODK8S_WORKER_TERMINAL_MARK_ACK_LOSS")=="1"
    logs_mode=os.environ.get("BLOODK8S_WORKER_LOGS")=="1"
    terminal_logs=os.environ.get("BLOODK8S_WORKER_TERMINAL_LOGS")=="1"
    assert sum((execute,health,scheduling,terminal))<=1 and (not recovery or execute) and (not lost_ack or terminal) and terminal_exit in (0,1), "separate controlled assigned, health, terminal and real scheduler modes"
    assert not logs_mode or (execute and not recovery), "remote logs require separate actual assigned runtime mode"
    assert not terminal_logs or (terminal and not lost_ack and not logs_mode), "retained logs require separate completed terminal runtime case"
    assert not lost_mark_ack or (terminal_logs and terminal and not lost_ack), "single retained-mark ACK loss requires terminal logs fixture"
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
        for k in ("BLOODK8S_NETWORK_SYNC","BLOODK8S_CRI_ENDPOINT","BLOODK8S_REMOTE_HEALTH_BOOTSTRAP","BLOODK8S_REMOTE_SCHEDULING"):env.pop(k,None)
        if health or scheduling:env["BLOODK8S_REMOTE_HEALTH_BOOTSTRAP"]="1"
        if scheduling:env["BLOODK8S_REMOTE_SCHEDULING"]="1"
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
                    if request("GET","/healthz",who="none")[0]==200:
                        if env.get("BLOODK8S_PRINCIPAL_RATE_LIMIT")=="1":
                            assert "Authenticated principal rate profile v1 enabled" in (work/"server.log").read_text()
                        return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=15);raise AssertionError("control plane unavailable")
        def stop(p):
            if p is not None and p.poll() is None:p.terminate();p.wait(timeout=30)
        launch_env={**os.environ,"BLOODK8S_WORKER_DIAGNOSTICS":"1","BLOODK8S_WORKER_STATE_DIR":str(workerstate),"BLOODK8S_WORKER_WIREGUARD_KEY":str(key),"BLOODK8S_CRI_ENDPOINT":"unix:///run/bloodk8s/containerd.sock"}
        launch_env.pop("BLOODK8S_REMOTE_LOGS",None)
        if logs_mode or terminal_logs:launch_env["BLOODK8S_REMOTE_LOGS"]="1"
        cfg=work/"worker.json"
        cfg.write_text(json.dumps({"endpoint":"https://127.0.0.1:6443","nodeName":"worker-live","caFile":str(state/"api.crt"),"certFile":str(client[0]),"keyFile":str(client[1]),"maxPods":4 if scheduling else 20}));cfg.chmod(0o600)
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
            early_probe=None
            if early_health:
                # Clean CRI starts without CNI. Prove the real retry case:
                # native mesh helper successfully installs/observes host
                # network, then the disposable transport withholds its
                # first ACK *before sending*. No fake response/ACK/Ready.
                pre=work/"pre-ack-worker";pre.mkdir(mode=0o700)
                for part in ("scripts","network","bin"):shutil.copytree(ROOT/part,pre/part)
                transport=pre/"scripts/worker-transport.py"
                source=transport.read_text()
                marker=work/"withheld-before-send"
                old='        envelope=json.dumps(request(sys.argv[1],sys.argv[2],body),separators=(",",":"),ensure_ascii=False)'
                replacement=("        if sys.argv[2]=='mesh-ack':\n"
                             f"            marker=Path({str(marker)!r})\n"
                             "            fd=os.open(marker,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC,0o600)\n"
                             "            os.fsync(fd);os.close(fd)\n"
                             "            sys.exit(1)\n"
                             +old)
                assert source.count(old)==1
                # Path is already imported on the actual transport.
                assert "from pathlib import Path" in source
                transport.write_text(source.replace(old,replacement))
                withheld_log=work/"withheld-worker.log"
                with withheld_log.open("wb") as out:
                    withheld=subprocess.Popen(["bash",str(pre/"scripts/run-worker.sh"),str(cfg),"--mesh"],env=launch_env,stdout=out,stderr=out)
                    try:assert withheld.wait(timeout=45)!=0
                    finally:
                        if withheld.poll() is None:withheld.terminate();withheld.wait(timeout=45)
                assert marker.is_file(),"native actual mesh proof never reached ACK transport"
                assert re.search(r"Worker lease stage: host-apply elapsedMs=[0-9]+ status=1(?:$|\s)",withheld_log.read_text()),"actual exact host apply success not observed"
                peer_verify=runpy.run_path(str(ROOT/"network/mesh-lease-kernel.py"))["verify"]
                assert peer_verify(False) is False
                assert json.loads((runtime/"mesh/receipt.json").read_text())["applied"] is False
                assert not (workerstate/"mesh-lease-clock.json").exists()
                cri=["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock"]
                def no_actual_workload():
                    assert not json.loads(subprocess.check_output([*cri,"pods","-o","json"],timeout=8)).get("items",[])
                    assert not json.loads(subprocess.check_output([*cri,"ps","-a","-o","json"],timeout=8)).get("containers",[])
                no_actual_workload()
                observed=json.loads(subprocess.check_output([*cri,"info"],timeout=8))["status"]["conditions"]
                assert all([x.get("status") for x in observed if x.get("type")==kind]==[True] for kind in ("RuntimeReady","NetworkReady"))
                # Native actual heartbeat of same persisted session, not a
                # fabricated API report. The installed CNI remains while
                # actual mesh forwarding is quarantined.
                subprocess.run(["bash",ROOT/"scripts/run-worker.sh",cfg,"--once"],check=True,env=launch_env,timeout=30)
                code,observed_session=request("GET","/internal/v1/nodes/worker-live/session",who="worker")
                assert code==200 and observed_session["epoch"]==epoch and observed_session["sequence"]>session["sequence"]
                probe=f"/api/v1/namespaces/kube-system/pods/bloodk8s-health-{node_uid}"
                scoped=f"/internal/v1/nodes/worker-live/session/{epoch}/workloads"
                for _ in range(80):
                    pc,pending=request("GET",probe)
                    if pc==200:break
                    time.sleep(.2)
                else:raise AssertionError("desired protected health reservation absent before first ACK")
                pm=pending["metadata"];early_probe=(pm["uid"],pm["resourceVersion"])
                assert pending["status"]=={"phase":"Pending"} and pm["annotations"]["bloodk8s.io/worker-health-probe"]==node_uid+"/"+epoch
                assert request("GET",url,who="worker")[1]["ackSequence"]==0
                node=request("GET","/api/v1/nodes/worker-live")[1]
                assert node["spec"]["unschedulable"] is True and node["status"]["allocatable"]["pods"]=="0"
                assert not any(x.get("type")=="Ready" and x.get("status")=="True" for x in node["status"]["conditions"])
                code,rows=request("GET",scoped,who="worker")
                assert code==200 and len(rows["items"])==1 and rows["items"][0]["metadata"]["uid"]==early_probe[0]
                runtime_url=f"{scoped}/kube-system/{pm['name']}/runtime-spec/{early_probe[0]}/{early_probe[1]}"
                assert request("GET",runtime_url,who="worker")[0]==403
                assert request("GET",service_url,who="worker")[0]==503
                assert peer_verify(False) is False
                no_actual_workload()
                # First real ACK, no runtime lanes allowed yet: verify the
                # already-reserved exact UID/RV is not regenerated and the
                # same authorized runtime spec is now available.
                with (work/"first-ack-worker.log").open("wb") as out:
                    first=subprocess.Popen(["bash",str(ROOT/"scripts/run-worker.sh"),str(cfg),"--mesh"],env=launch_env,stdout=out,stderr=out)
                    try:
                        for _ in range(80):
                            assert first.poll() is None,"actual first ACK worker exited"
                            ac,plan=request("GET",url,who="worker")
                            try:clock=json.loads((workerstate/"mesh-lease-clock.json").read_text())
                            except (OSError,ValueError):clock={}
                            if ac==200 and plan["ackSequence"]>=1 and clock.get("phase")=="active" and clock.get("digest")==plan["receiptDigest"]:break
                            time.sleep(.25)
                        else:raise AssertionError("actual first mesh ACK unavailable")
                        assert peer_verify(True) is True
                        same=request("GET",probe)[1]
                        assert (same["metadata"]["uid"],same["metadata"]["resourceVersion"])==early_probe and same["status"]=={"phase":"Pending"}
                        rc,payload=request("GET",runtime_url,who="worker")
                        assert rc==200 and payload["metadata"]["uid"]==early_probe[0] and payload["metadata"]["resourceVersion"]==early_probe[1]
                        assert request("GET",runtime_url.replace(epoch,"f"*64 if epoch!="f"*64 else "e"*64),who="worker")[0]==403
                        no_actual_workload()
                    finally:
                        if first.poll() is None:first.terminate()
                        first.wait(timeout=45)
                assert peer_verify(False) is False
                print("PASS: actual host-applied retry before first ACK; protected Pending exact UID/RV, no runtime-spec/CRI authority; same desired identity after real ACK",flush=True)
            if execute or terminal:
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
                    if logs_mode:
                        # Actual random output, not a marker embedded in desired state.
                        cmd=pod["spec"]["containers"][0]["command"]
                        cmd[-1]=cmd[-1].replace("echo blood-worker-actual-log;",'echo blood-worker-actual-log; printf "blood-worker-private-%s\n" "$(cat /proc/sys/kernel/random/uuid)";')
                    if terminal:
                        # Fixed actual process exits with an independent random
                        # marker generated inside the real container. Sleep
                        # briefly so both actual running and final exit can be
                        # observed before the guarded cleanup removes it.
                        pod["spec"]["restartPolicy"]="Never"
                        pod["spec"]["containers"][0]["command"]=["sh","-c",f'printf "blood-terminal-private-%s\\n" "$(cat /proc/sys/kernel/random/uuid)"; sleep 5; exit {terminal_exit}']
                    rec=dict(kind="pods",namespace_="default",name="worker-web",value=pod)
                    snapshot["records"].append(copy.deepcopy(rec));snapshot["events"].append(dict(revision=rev,action="ADDED",record=copy.deepcopy(rec),previous=None))
                seed_stopped_snapshot(state,seed)
                p=start()
            if execute:
                code,svc=request("POST","/api/v1/namespaces/default/services",{"apiVersion":"v1","kind":"Service","metadata":{"name":"worker-web"},"spec":{"selector":{"app":"worker-web"},"ports":[{"name":"http","port":80,"targetPort":8080}]}})
                assert code==201, (code,svc)
            worker_install=ROOT
            fault_dir=work/"ack-fault"
            if lost_ack or lost_mark_ack:
                # Disposable fixture-only transport interception. The real
                # request is sent and HTTP 200 is obtained from the actual
                # authenticated API before we deliberately drop the reply.
                # No source checkout or production transport is modified.
                worker_install=work/"worker-install";worker_install.mkdir(mode=0o700);fault_dir.mkdir(mode=0o700)
                for part in ("scripts","network","bin"):shutil.copytree(ROOT/part,worker_install/part)
                transport=worker_install/"scripts/worker-transport.py"
                source=transport.read_text()
                old='        envelope=json.dumps(request(sys.argv[1],sys.argv[2],body),separators=(",",":"),ensure_ascii=False)'
                fault_ops=("cleanup-ack","retention-ack") if lost_ack else ("retention-ack",)
                new=("        actual=request(sys.argv[1],sys.argv[2],body)\n"
                     f"        if sys.argv[2] in {fault_ops!r} and actual.get('status')==200:\n"
                     "            import time\n"
                     f"            fault=Path({str(fault_dir)!r})\n"
                     "            committed=fault/(sys.argv[2]+'.committed')\n"
                     "            try: fd=os.open(committed,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC,0o600)\n"
                     "            except FileExistsError: pass\n"
                     "            else:\n"
                     "                os.fsync(fd);os.close(fd)\n"
                     "                until=time.monotonic()+6\n"
                     "                while not (fault/(sys.argv[2]+'.release')).exists() and time.monotonic()<until:time.sleep(.05)\n"
                     "                actual={'status':0,'body':None}\n"
                     "        envelope=json.dumps(actual,separators=(',',':'),ensure_ascii=False)")
                assert source.count(old)==1,"actual worker transport fixture interception point changed"
                transport.write_text(source.replace(old,new))
            observer_release_ns=None
            if observer_profile:
                # Paired actual fixture. Hold only the native mutation
                # lane's first LIST *before sending*, while the separate
                # real observer can run against an empty dedicated CRI.
                # No fake API/CRI reply, no altered lease or production flag.
                worker_install=work/"observer-worker";worker_install.mkdir(mode=0o700)
                for part in ("scripts","network","bin"):shutil.copytree(ROOT/part,worker_install/part)
                observer_hold=work/"mutation-list-held"
                observer_release=work/"mutation-list-release"
                observer_trace=work/"observer-trace.jsonl"
                transport=worker_install/"scripts/worker-transport.py"
                original=transport.read_text()
                needle='        envelope=json.dumps(request(sys.argv[1],sys.argv[2],body),separators=(",",":"),ensure_ascii=False)'
                insertion=rf"""
        import time
        native=Path({str(worker_install/'bin/bloodk8s-worker')!r})
        parent=os.getppid()
        argv=Path(f"/proc/{{parent}}/cmdline").read_bytes().split(b"\0")
        # Trace only this exact native binary and fixed runtime-lane flag.
        actual_parent=Path(f"/proc/{{parent}}/exe").resolve()==native.resolve()
        mutation=actual_parent and argv.count(b"--runtime-reconcile")==1
        observing=actual_parent and argv.count(b"--runtime-observe")==1
        hold=Path({str(observer_hold)!r});release=Path({str(observer_release)!r})
        if mutation and sys.argv[2]=="workloads" and not release.exists():
            try:fd=os.open(hold,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC,0o600)
            except FileExistsError:pass
            else:os.fsync(fd);os.close(fd)
            until=time.monotonic()+4
            while not release.exists() and time.monotonic()<until:time.sleep(.05)
            if not release.exists():sys.exit(1) # request never transmitted
        trace=Path({str(observer_trace)!r})
        def trace_op(event,status=None):
            if not observing or sys.argv[2] not in ("workloads","runtime-spec","runtime-status"):return
            row={{"atNs":time.monotonic_ns(),"op":sys.argv[2],"event":event,"status":status}}
            fd=os.open(trace,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            try:os.write(fd,(json.dumps(row,separators=(",",":"))+"\n").encode())
            finally:os.close(fd)
        trace_op("begin")
        actual=request(sys.argv[1],sys.argv[2],body)
        trace_op("end",actual.get("status"))
        envelope=json.dumps(actual,separators=(",",":"),ensure_ascii=False)"""
                assert original.count(needle)==1
                modified=original.replace(needle,insertion)
                compile(modified,"observable-fixture-transport","exec")
                transport.write_text(modified)
                def observer_rows():
                    if not observer_trace.exists():return []
                    # Single native observation lane appends fixed short
                    # records; ignore only an incomplete trailing write.
                    raw=observer_trace.read_bytes()
                    if raw and not raw.endswith(b"\n"):raw=raw.rsplit(b"\n",1)[0]
                    return [json.loads(line) for line in raw.splitlines()]
            with open(work/"worker.log","wb") as out:
                worker=subprocess.Popen(["bash",str(worker_install/"scripts/run-worker.sh"),str(cfg),"--mesh"]+(["--execute-assigned"] if execute or health or terminal or scheduling else []),env=launch_env,stdout=out,stderr=out)
            if observer_profile:
                try:
                    until=time.monotonic()+30
                    while time.monotonic()<until:
                        assert worker.poll() is None,"observer profile supervised worker exited before actual hold"
                        if observer_hold.is_file():break
                        time.sleep(.1)
                    else:raise AssertionError("actual native mutation lane hold absent")
                    def require_empty_actual():
                        cli=[str(ROOT/"bin/blood-cri"),"--endpoint","unix:///run/bloodk8s/containerd.sock"]
                        sb=json.loads(subprocess.check_output([*cli,"list-sandboxes"],input=b"{}",timeout=8))
                        cs=json.loads(subprocess.check_output([*cli,"list-containers"],input=b"{}",timeout=8))
                        assert sb=={"items":[]} and cs=={"containers":[]},"actual complete dedicated CRI inventory not exactly empty"
                    require_empty_actual()
                    trace_label="observe actual empty sandbox inventory; assignment read skipped"
                    log=work/"worker.log"
                    skip_before=log.read_text().count(trace_label)
                    begin=time.monotonic_ns()
                    time.sleep(7)
                    end=time.monotonic_ns()
                    require_empty_actual()
                    assert worker.poll() is None,"observer profile worker exited during actual empty window"
                    rows=[r for r in observer_rows() if begin<=r["atNs"]<=end]
                    began=sum(r["event"]=="begin" for r in rows)
                    listed=sum(r["op"]=="workloads" and r["event"]=="end" and r["status"]==200 for r in rows)
                    skipped=log.read_text().count(trace_label)-skip_before
                    print(json.dumps({"phase":"actual-empty-sandbox-observation","profile":observer_profile,
                        "seconds":(end-begin)/1e9,"actualCRIEmpty":True,"mutationListWithheldBeforeSend":True,
                        "actualObserverRequestsStarted":began,"actualObserverList200":listed,
                        "actualEmptyInventorySkips":skipped,"nativeSha256":hashlib.file_digest((ROOT/"bin/bloodk8s-worker").open("rb"),"sha256").hexdigest()},
                        sort_keys=True),flush=True)
                    if observer_profile=="baseline":assert listed>=1 and began>=1 and skipped==0,"baseline no real observer request in empty interval"
                    else:assert began==0 and listed==0 and skipped>=1,"candidate issued observer request or failed real empty-inventory proof"
                finally:
                    observer_release_ns=time.monotonic_ns()
                    observer_release.touch(exist_ok=False)
            url=f"/internal/v1/nodes/worker-live/session/{epoch}/mesh-plan"
            # Require two actual native ACKs, not a manually supplied ACK.
            for _ in range(80):
                status=worker.poll()
                assert status is None,f"supervised worker exited ({status}): " +(work/"worker.log").read_text()[-2000:]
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
            if not scheduling:
                assert not any(c.get("type")=="Ready" and c.get("status")=="True" for c in node["status"]["conditions"])
            if not execute and not health and not scheduling and not terminal:
                # Actual mesh ACK alone is insufficient for Service leasing.
                assert request("GET",service_url,who="worker")[0]==503
            if scheduling:
                # No offline seeded workload: only the native protected
                # health controller can prove remote schedulability. Use
                # the standard kubectl with a private kubeconfig.
                kube=work/"scheduler.kubeconfig"
                kube.write_text(json.dumps({"apiVersion":"v1","kind":"Config","clusters":[{"name":"cluster","cluster":{"server":"https://127.0.0.1:6443","certificate-authority":str(state/"api.crt")}}],"users":[{"name":"admin","user":{"token":admin}}],"contexts":[{"name":"ctx","context":{"cluster":"cluster","user":"admin","namespace":"default"}}],"current-context":"ctx"}));kube.chmod(0o600)
                def kubectl(*args,manifest=None):
                    result=subprocess.run(["kubectl","--kubeconfig",str(kube),"--request-timeout=20s",*args],input=None if manifest is None else json.dumps(manifest),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30)
                    assert result.returncode==0,"standard kubectl scheduler fixture failed: "+result.stderr[-500:]
                    return result.stdout
                def kubejson(*args):return json.loads(kubectl(*args,"-o","json"))
                def node_ready():
                    code,current=request("GET","/api/v1/nodes/worker-live")
                    return code==200 and current["metadata"]["uid"]==node_uid and current["spec"].get("unschedulable") is False and any(c.get("type")=="Ready" and c.get("status")=="True" for c in current["status"]["conditions"])
                probe=f"/api/v1/namespaces/kube-system/pods/bloodk8s-health-{node_uid}"
                capability=f"/internal/v1/nodes/worker-live/session/{epoch}/execution-capability"
                deadline=time.monotonic()+150
                while time.monotonic()<deadline:
                    assert worker.poll() is None,"actual scheduler worker exited"
                    pcode,health_pod=request("GET",probe)
                    ccode,cap=request("GET",capability,who="worker")
                    if pcode==200 and health_pod.get("status",{}).get("phase")=="Running" and any(c.get("type")=="Ready" and c.get("status")=="True" for c in health_pod["status"].get("conditions",[])) and ccode==200 and cap.get("active") is True and node_ready():break
                    time.sleep(.5)
                else:raise AssertionError("actual opt-in health/capability never admitted a Ready scheduler node\n"+(work/"worker.log").read_text()[-6000:])
                node=request("GET","/api/v1/nodes/worker-live")[1]
                assert node["status"]["allocatable"]["pods"]=="4" and node["status"]["capacity"]["pods"]=="4"
                assert health_pod["metadata"]["annotations"]["bloodk8s.io/worker-health-probe"]==node_uid+"/"+epoch
                health_uid=health_pod["metadata"]["uid"]
                health_rows=json.loads(subprocess.check_output(["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock","ps","-o","json"],timeout=8))["containers"]
                health_cid=next(c["id"] for c in health_rows if c.get("labels",{}).get("io.kubernetes.pod.uid")==health_uid and c["metadata"]["name"]=="main")
                health_actual=json.loads(subprocess.check_output(["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock","inspect",health_cid],timeout=8))["status"]
                assert health_actual["state"]=="CONTAINER_RUNNING","scheduler readiness not backed by real health container"
                health_sandboxes=json.loads(subprocess.check_output(["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock","pods","-o","json"],timeout=8))["items"]
                health_sid=next(c["id"] for c in health_sandboxes if c["metadata"]["uid"]==health_uid)
                hactual=json.loads(subprocess.check_output(["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock","inspectp",health_sid],timeout=8))["status"]
                assert hactual["network"]["ip"]==health_pod["status"]["podIP"]
                subprocess.run(["/usr/local/lib/bloodk8s/cni/bloodk8s-guard","--verify-receipt",str(runtime/"guard-receipts"),health_sid,health_pod["status"]["podIP"],node["spec"]["podCIDR"],cluster,node_uid,epoch],check=True,timeout=10)
                print("Actual opt-in remote Node Ready and bounded allocatable backed by real protected health",flush=True)
                manifest={"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"worker-web"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"worker-web"}},"template":{"metadata":{"labels":{"app":"worker-web"}},"spec":{"containers":[{"name":"web","image":"docker.io/library/busybox@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f","command":["sh","-c","mkdir -p /www; echo blood-worker-actual-http >/www/index.html; echo blood-worker-actual-log; exec httpd -f -p 8080 -h /www"],"ports":[{"name":"http","containerPort":8080}],"resources":{"requests":{"cpu":"50m","memory":"8Mi"}}}]}}}}
                kubectl("create","-f","-",manifest=manifest)
                kubectl("expose","deployment","worker-web","--port=80","--target-port=8080")
                deadline=time.monotonic()+100
                while time.monotonic()<deadline:
                    rows=kubejson("get","pods","-l","app=worker-web")["items"]
                    if len(rows)==1 and rows[0]["spec"].get("nodeName")=="worker-live":
                        scheduled=rows[0];break
                    time.sleep(.5)
                else:raise AssertionError("native scheduler never assigned real kubectl Deployment without offline seed")
                labels=scheduled["metadata"]["annotations"]
                assert labels["bloodk8s.io/binding-node-uid"]==node_uid and labels["bloodk8s.io/binding-node-epoch"]==epoch
                assert any(c.get("type")=="PodScheduled" and c.get("status")=="True" for c in scheduled["status"]["conditions"])
                endpoint=f"/api/v1/namespaces/default/pods/{scheduled['metadata']['name']}"
                print("Actual native scheduler placed standard kubectl Deployment with exact Node UID/epoch",flush=True)
            if execute or scheduling:
                if execute:endpoint="/api/v1/namespaces/default/pods/worker-web"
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
                    diagnostic={"podHTTP":status_code,"phase":last.get("status",{}).get("phase"),"conditions":last.get("status",{}).get("conditions",[]),"serviceHTTP":plan_code,"serviceBindings":len(last_plan.get("podBindings",[])) if isinstance(last_plan,dict) else 0,"localServiceApplied":local.get("applied"),"localDNSReady":local.get("dnsReady"),"localStateRevision":local.get("stateRevision"),"localBindings":len(local.get("podBindings",[])),"actualSandboxes":len(cri_json("pods","-o","json").get("items",[])),"actualContainers":len(cri_json("ps","-a","-o","json").get("containers",[]))}
                    # Public Pod responses deliberately hide internal proofs.
                    # Query the actual node-authenticated scoped assignment
                    # before reporting any observation/availability conclusion.
                    pm=last.get("metadata",{})
                    scoped=f"/internal/v1/nodes/worker-live/session/{epoch}/workloads"
                    list_code,listed=request("GET",scoped,who="worker")
                    assignment_code,assignment_row=request("GET",f"{scoped}/{pm.get('namespace','default')}/{pm['name']}",who="worker")
                    diagnostic["assignmentListHTTP"]=list_code
                    diagnostic["assignmentListCount"]=len(listed.get("items",[])) if isinstance(listed,dict) else None
                    diagnostic["scopedAssignmentHTTP"]=assignment_code
                    if assignment_code==200 and isinstance(assignment_row,dict):
                        am=assignment_row.get("metadata",{})
                        ab=assignment_row.get("binding",{})
                        diagnostic["scopedAssignment"]={"identityMatch":all(am.get(k)==pm.get(k) for k in ("uid","namespace","name","resourceVersion")),"bindingMatch":ab=={"nodeName":"worker-live","nodeUID":node_uid,"epoch":epoch},"runtimeSpecAvailable":assignment_row.get("runtimeSpecAvailable"),"desiredAssigned":assignment_row.get("desiredState")=="Assigned","reportSequence":assignment_row.get("reportSequence")}
                        if assignment_row.get("runtimeSpecAvailable") is True:
                            runtime_code,runtime_row=request("GET",f"{scoped}/{am['namespace']}/{am['name']}/runtime-spec/{am['uid']}/{am['resourceVersion']}",who="worker")
                            diagnostic["runtimeSpecHTTP"]=runtime_code
                            if runtime_code==200 and isinstance(runtime_row,dict):
                                diagnostic["runtimeSpecIdentityMatch"]=runtime_row.get("metadata")==am and runtime_row.get("binding")==ab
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
                if logs_mode:
                    # Invoke the real standard kubectl, not a synthetic
                    # log route or direct CRI result. Compare actual random
                    # container output without echoing it in CI diagnostics.
                    kube=work/"logs.kubeconfig"
                    kube.write_text(json.dumps({"apiVersion":"v1","kind":"Config","clusters":[{"name":"cluster","cluster":{"server":"https://127.0.0.1:6443","certificate-authority":str(state/"api.crt")}}],"users":[{"name":"admin","user":{"token":admin}}],"contexts":[{"name":"ctx","context":{"cluster":"cluster","user":"admin","namespace":"default"}}],"current-context":"ctx"}));kube.chmod(0o600)
                    marker=next((line.encode() for line in cli("logs",cid).splitlines() if re.fullmatch(r"blood-worker-private-[0-9a-f-]{36}",line)),None)
                    assert marker is not None,"actual random CRI log marker missing"
                    # Compare with actual CRI records, rather than assume
                    # the marker was the final record (the web process may
                    # also log startup output). Prove the precise local
                    # runtime-owned log and stable bytes across each query.
                    actual_status=cri_json("inspect",cid)["status"]
                    actual_attempt=actual_status["metadata"]["attempt"]
                    log_path=Path(actual_status["logPath"])
                    assert actual_attempt==0 and log_path==Path("/var/log/bloodk8s/worker")/uid/("web-"+str(actual_attempt)+".log")
                    log_info=log_path.lstat()
                    assert stat.S_ISREG(log_info.st_mode) and log_info.st_uid==0 and log_info.st_nlink==1
                    def actual_frames():
                        raw=log_path.read_bytes()
                        assert len(raw)<=65536,"fixture actual CRI log exceeds bounded remote reader"
                        frames=[line.split(b" ",3) for line in raw.splitlines(keepends=True)]
                        assert frames and all(len(f)==4 and f[1] in (b"stdout",b"stderr") and f[2]==b"F" and f[3].endswith(b"\n") for f in frames),"fixture log has incomplete actual CRI records"
                        return raw,frames
                    def logs(*args):
                        return subprocess.run(["kubectl","--kubeconfig",str(kube),"--request-timeout=22s","logs","worker-web","-c","web",*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=28,check=False)
                    def status_class(result):
                        if result.returncode==0:return "success"
                        if b"ServiceUnavailable" in result.stderr or b"server is currently unable to handle the request" in result.stderr:return "unavailable"
                        if b"Forbidden" in result.stderr:return "forbidden"
                        if b"BadRequest" in result.stderr:return "bad-request"
                        return "other"
                    def assert_exact_log(operation,options,expected_fn):
                        retries=0
                        for _ in range(5):
                            before,frames=actual_frames()
                            result=logs(*options)
                            kind=status_class(result)
                            expected=expected_fn(frames)
                            after,_=actual_frames()
                            if before!=after:
                                # No equality assertion against changing
                                # actual source. Only a stable actual read
                                # can qualify the requested semantics.
                                retries+=1;time.sleep(.2);continue
                            if kind=="unavailable" and result.stdout==b"" and marker not in result.stderr:
                                # Lease acquisition/expiry may legitimately
                                # refuse a fresh request. Retry only explicit
                                # unavailability with no leaked payload.
                                retries+=1;time.sleep(.5);continue
                            assert result.returncode==0 and result.stdout==expected,(f"remote {operation} exact actual CRI comparison failed: status={kind}, rc={result.returncode}, expectedBytes={len(expected)}, actualBytes={len(result.stdout)}, expectedFrames={len(frames)}, actualLines={len(result.stdout.splitlines())}, markerPresent={marker in result.stdout}")
                            print(f"Actual remote {operation} exact CRI bytes verified; transient retries={retries}",flush=True)
                            return result.stdout
                        raise AssertionError(f"remote {operation} never returned exact actual CRI bytes within bounded retries={retries}")
                    def stamped_last(frames):
                        stamp=re.fullmatch(rb"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",frames[-1][0])
                        assert stamp is not None,"actual CRI timestamp format unavailable"
                        zone=b"Z" if stamp[3] in (b"Z",b"+00:00",b"-00:00") else stamp[3]
                        return stamp[1]+b"."+(stamp[2] or b"").ljust(9,b"0")+zone+b" "+frames[-1][3]
                    full=assert_exact_log("full",[],lambda frames:b"".join(f[3] for f in frames))
                    assert marker in full,"actual random marker missing from exact CRI read"
                    assert_exact_log("tail",["--tail=1"],lambda frames:frames[-1][3])
                    assert_exact_log("timestamps",["--tail=1","--timestamps=true"],stamped_last)
                    assert_exact_log("empty",["--tail=0"],lambda frames:b"")
                    previous=logs("--previous=true");assert previous.returncode!=0 and marker not in previous.stdout+previous.stderr,"unsupported previous log disclosed payload"
                    raw=marker
                    # Check ordinary plaintext and canonical base64 interior
                    # alignment without printing or reading credentials.
                    forbidden=[raw]+[base64.b64encode(raw[i:len(raw)-(len(raw)-i)%3]) for i in range(3)]
                    for path in (state/"cluster.json",state/"audit.jsonl",state/"audit.previous.jsonl",work/"worker.log",work/"server.log"):
                        if path.exists():assert not any(blob in path.read_bytes() for blob in forbidden),"actual remote log bytes persisted or emitted to diagnostics"
                    print("PASS: standard kubectl real remote logs, exact tail/timestamps/empty, unsupported previous rejected, payload absent from cluster records/audit/diagnostics",flush=True)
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
                if recovery:
                    # Actual app failure, not a fabricated remote status.
                    original_cid=cid;original_sid=sid
                    original_count=next(c["restartCount"] for c in pod["status"]["containerStatuses"] if c["name"]=="web")
                    cli("stop","--timeout","2",cid)
                    def restarted(previous_id,previous_count):
                        deadline=time.monotonic()+150
                        while time.monotonic()<deadline:
                            assert worker.poll() is None,(work/"worker.log").read_text()[-2000:]
                            code,current=request("GET",endpoint)
                            if code==200 and current["metadata"]["uid"]==uid and current.get("status",{}).get("phase")=="Running":
                                status=next((c for c in current["status"].get("containerStatuses",[]) if c["name"]=="web"),None)
                                if status and status.get("ready") is True and status.get("restartCount",0)>previous_count:
                                    rows=[r for r in cri_json("ps","-o","json").get("containers",[]) if r.get("labels",{}).get("io.kubernetes.pod.uid")==uid and r["metadata"]["name"]=="web"]
                                    if len(rows)==1 and rows[0]["id"]!=previous_id:
                                        now_id=rows[0]["id"]
                                        actual=cri_json("inspect",now_id)["status"]
                                        if actual["state"]=="CONTAINER_RUNNING" and actual["metadata"]["attempt"]==status["restartCount"]:
                                            return current,now_id,status["restartCount"]
                            time.sleep(.5)
                        raise AssertionError("actual restart never advanced durable attempt and real CRI ID\n"+(work/"worker.log").read_text()[-6000:])
                    pod,cid,count=restarted(original_cid,original_count)
                    assert next(x["id"] for x in cri_json("pods","-o","json")["items"] if x["metadata"]["uid"]==uid)==original_sid
                    # Actual worker supervision exit and real CNI quarantine,
                    # then stop the existing sandbox while no executor runs.
                    worker.terminate();assert worker.wait(timeout=45)!=0
                    assert json.loads((runtime/"mesh/receipt.json").read_text())["applied"] is False
                    assert verify_peer_lease(False) is False
                    cli("stopp",original_sid)
                    assert cri_json("inspectp",original_sid)["status"]["state"]=="SANDBOX_NOTREADY"
                    old_cid=cid
                    with open(work/"worker.log","ab") as out:
                        worker=subprocess.Popen(["bash",str(ROOT/"scripts/run-worker.sh"),str(cfg),"--mesh","--execute-assigned"],env=launch_env,stdout=out,stderr=out)
                    pod,cid,next_count=restarted(old_cid,count)
                    assert next_count>count and pod["metadata"]["uid"]==uid
                    code,session=request("GET","/internal/v1/nodes/worker-live/session",who="worker")
                    assert code==200 and session["epoch"]==epoch
                    sid=next(x["id"] for x in cri_json("pods","-o","json")["items"] if x["metadata"]["uid"]==uid)
                    ip=pod["status"]["podIP"]
                    assert sid!=original_sid and cri_json("inspectp",sid)["status"]["network"]["ip"]==ip
                    assert original_sid not in [x["id"] for x in cri_json("pods","-o","json").get("items",[])]
                    assert not {original_cid,old_cid}.intersection(x["id"] for x in cri_json("ps","-a","-o","json").get("containers",[]))
                    assert not (runtime/"guard-receipts"/(original_sid+".json")).exists()
                    subprocess.run(["/usr/local/lib/bloodk8s/cni/bloodk8s-guard","--verify-receipt",str(runtime/"guard-receipts"),sid,ip,node["spec"]["podCIDR"],cluster,node_uid,epoch],check=True,timeout=10)
                    assert verify_peer_lease(True) is True
                    bounded_check("recovered Service A record",lambda:exec_sync("timeout","4","nslookup",fqdn,gateway),exact_answer,30)
                    bounded_check("recovered direct ClusterIP HTTP",lambda:pod_http(f"http://{vip}/"),lambda v:marker in v,45)
                    bounded_check("recovered Service FQDN HTTP",lambda:pod_http(f"http://{fqdn}/"),lambda v:marker in v,45)
                    print("PASS: actual same-epoch app crash and stopped sandbox recovery, real replacement CRI IDs and monotonic durable restart floor, same Pod UID and restored Service DNS/HTTP")
                if scheduling:
                    # Wait for the current capability after the new actual
                    # assignment, then verify placement rejection while the
                    # only remote node is truly Ready (not merely cordoned).
                    deadline=time.monotonic()+60
                    while time.monotonic()<deadline:
                        cc,cap=request("GET",capability,who="worker")
                        if node_ready() and cc==200 and cap.get("active") is True:break
                        time.sleep(.5)
                    else:raise AssertionError("actual scheduler node did not regain verified readiness after ordinary workload")
                    for rejected,policy,cpu in (("reject-never","Never","1m"),("reject-capacity","Always","1000000000m")):
                        denied={"apiVersion":"v1","kind":"Pod","metadata":{"name":rejected},"spec":{"restartPolicy":policy,"containers":[{"name":"main","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","exit 0"],"resources":{"requests":{"cpu":cpu,"memory":"1Mi"}}}]}}
                        kubectl("create","-f","-",manifest=denied)
                    deadline=time.monotonic()+40;stable=None
                    while time.monotonic()<deadline:
                        rows=[kubejson("get","pod",n) for n in ("reject-never","reject-capacity")]
                        assert all(not p["spec"].get("nodeName") for p in rows),"unsupported restart policy or overcapacity Pod remotely bound"
                        denied=all(p.get("status",{}).get("phase")=="Pending" and any(c.get("type")=="PodScheduled" and c.get("status")=="False" and c.get("reason")=="Unschedulable" for c in p["status"].get("conditions",[])) for p in rows)
                        if denied and node_ready():
                            if stable is None:stable=time.monotonic()
                            if time.monotonic()-stable>=3:break
                        else:stable=None
                        time.sleep(.5)
                    else:raise AssertionError("native scheduler negative placement not observed on actual Ready remote node")
                    kubectl("delete","pod","reject-never","reject-capacity","--wait=false")
                    kubectl("delete","deployment","worker-web","--wait=false")
                    print("Actual Ready remote scheduler rejects Never and excessive CPU; standard Deployment deletion requested",flush=True)
                else:
                    code,_=request("DELETE",endpoint);assert code==200
                for _ in range(120):
                    assert worker.poll() is None,(work/"worker.log").read_text()[-2000:]
                    if sid not in [row["id"] for row in cri_json("pods","-o","json").get("items",[])] and cid not in [row["id"] for row in cri_json("ps","-a","-o","json").get("containers",[])]:break
                    time.sleep(.5)
                else:raise AssertionError("actual worker assigned workload GC unavailable\n"+(work/"worker.log").read_text()[-4000:])
                print("Actual assigned worker CRI garbage collection verified",flush=True)
                assert not (runtime/"ipam/bloodk8s"/ip).exists()
                # No stale ordinary workload binding after actual deletion.
                # Scheduler mode retains its protected health sandbox;
                # controlled assigned mode has no remaining reservation.
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    code,desired=request("GET",service_url,who="worker")
                    if scheduling:
                        pc,_=request("GET",endpoint)
                        if code==200 and pc==404 and any(b.get("podUID")==health_uid for b in desired.get("podBindings",[])) and all(b.get("podUID")!=uid for b in desired.get("podBindings",[])) and not any(ep.get("ip")==ip for svc_ in desired.get("services",[]) for port_ in svc_["ports"] for ep in port_["endpoints"]):break
                    else:
                        if code==503:break
                        assert code==409
                    time.sleep(.2)
                else:raise AssertionError("deleted ordinary Pod still has stale actual Service binding")
                if scheduling:
                    kubectl("delete","service","worker-web","--wait=false")
                    print("PASS: opt-in native remote scheduler actual protected health, standard kubectl Deployment placement, real containerd/CNI/Service DNS+HTTP and exact cleanup; Never/overcapacity rejected; single actual worker only",flush=True)
                else:
                    code,_=request("DELETE","/api/v1/namespaces/default/services/worker-web");assert code==200
                    print("PASS: native assigned worker actual CRI Running/Ready, logs, Pod IP, Service DNS/HTTP, API deletion and exact CRI/IPAM cleanup")
            if terminal:
                endpoint="/api/v1/namespaces/default/pods/worker-web"
                assignment=f"/internal/v1/nodes/worker-live/session/{epoch}/workloads/default/worker-web"
                cri=["crictl","--runtime-endpoint","unix:///run/bloodk8s/containerd.sock"]
                def actual_json(*args):return json.loads(subprocess.check_output([*cri,*args],timeout=8))
                actual_sid=None;actual_cid=None;running=False;exited=False
                dropped_cleanup=False;dropped_retention=False;deleted=False
                want_phase="Failed" if terminal_exit else "Succeeded"
                deadline=time.monotonic()+150
                while time.monotonic()<deadline:
                    assert worker.poll() is None,"actual terminal worker exited unexpectedly"
                    code,pod=request("GET",endpoint);assert code==200
                    uid=pod["metadata"]["uid"]
                    sandboxes=actual_json("pods","-o","json").get("items",[])
                    own_sb=[x for x in sandboxes if x.get("metadata",{}).get("uid")==uid]
                    assert len(own_sb)<=1,"duplicate actual terminal sandbox"
                    if own_sb:
                        sid=own_sb[0]["id"]
                        assert actual_sid is None or sid==actual_sid,"terminal Never sandbox unexpectedly replaced"
                        actual_sid=sid
                    containers=actual_json("ps","-a","-o","json").get("containers",[])
                    own=[x for x in containers if x.get("labels",{}).get("io.kubernetes.pod.uid")==uid and x.get("metadata",{}).get("name")=="web"]
                    assert len(own)<=1,"terminal Never container unexpectedly restarted"
                    if own:
                        cid=own[0]["id"]
                        assert actual_cid is None or cid==actual_cid,"terminal Never actual attempt replaced"
                        actual_cid=cid
                        try:
                            status=actual_json("inspect",cid)["status"]
                            if status["state"]=="CONTAINER_RUNNING":running=True
                            if status["state"]=="CONTAINER_EXITED":
                                assert status["exitCode"]==terminal_exit;exited=True
                        except subprocess.CalledProcessError:pass # actual cleanup raced this read
                    acode,row=request("GET",assignment,who="worker")
                    if acode==200:
                        proof=row.get("terminalCleanup") or {}
                        if lost_ack and not dropped_cleanup and (fault_dir/"cleanup-ack.committed").exists():
                            # Actual server accepted cleanup but its response
                            # is still paused in the disposable transport.
                            assert proof.get("state")=="Complete" and proof.get("retentionConfirmed") is False
                            assert request("DELETE",endpoint)[0]==409,"Pod deletable before durable local retention confirmation"
                            (fault_dir/"cleanup-ack.release").touch(mode=0o600);dropped_cleanup=True
                        if lost_ack and dropped_cleanup and not dropped_retention and (fault_dir/"retention-ack.committed").exists():
                            assert pod.get("status",{}).get("phase")==want_phase and proof.get("state")=="Complete" and proof.get("retentionConfirmed") is True
                            # Local mark is durable but the successful server
                            # response is not yet delivered. Delete the real
                            # Pod now, before the worker can mark it confirmed.
                            candidate=proof["containers"][0]
                            identity_={"nodeUID":node_uid,"epoch":epoch,"podUID":uid,"name":candidate["name"],"containerId":candidate["containerId"],"attempt":candidate["attempt"]}
                            key__=hashlib.sha256(json.dumps(identity_,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
                            local_mark=json.loads((workerstate/"retained-logs"/("complete-"+key__+".json")).read_text())
                            assert local_mark.get("serverConfirmed") is False,"fault did not precede local confirmation"
                            assert request("DELETE",endpoint)[0]==200 and request("GET",endpoint)[0]==404
                            (fault_dir/"retention-ack.release").touch(mode=0o600);dropped_retention=True;deleted=True;break
                        if lost_mark_ack and not dropped_retention and (fault_dir/"retention-ack.committed").exists():
                            # Actual authenticated second ACK reached the server,
                            # but its successful response is withheld. Keep the
                            # Pod and prove its exact private local mark false.
                            assert pod.get("status",{}).get("phase")==want_phase and proof.get("state")=="Complete" and proof.get("retentionConfirmed") is True
                            candidate=proof["containers"][0]
                            identity_={"nodeUID":node_uid,"epoch":epoch,"podUID":uid,"name":candidate["name"],"containerId":candidate["containerId"],"attempt":candidate["attempt"]}
                            key__=hashlib.sha256(json.dumps(identity_,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
                            local_mark=json.loads((workerstate/"retained-logs"/("complete-"+key__+".json")).read_text())
                            assert local_mark.get("serverConfirmed") is False and request("GET",endpoint)[0]==200
                            mark_release_time=time.monotonic()
                            (fault_dir/"retention-ack.release").touch(mode=0o600);dropped_retention=True
                        if not lost_ack and (not lost_mark_ack or dropped_retention) and pod.get("status",{}).get("phase")==want_phase and proof.get("state")=="Complete" and proof.get("retentionConfirmed") is True:break
                    time.sleep(.2)
                else:raise AssertionError("actual terminal worker completion/retention confirmation unavailable\n"+(work/"worker.log").read_text()[-6000:])
                assert running and exited and actual_sid==proof["sandboxId"],"did not observe genuine CRI Running and exact terminal exit"
                assert proof["containers"]==[{"name":"web","containerId":actual_cid,"attempt":0,"exitCode":terminal_exit}]
                status=pod["status"]
                assert status["containerStatuses"][0]["state"]["terminated"]["exitCode"]==terminal_exit and status["containerStatuses"][0]["restartCount"]==0
                assert "podIP" not in status and "podIPs" not in status,"terminal live IP not cleared after actual cleanup"
                assert "bloodk8s.io/node-terminal-proof" not in pod["metadata"].get("annotations",{}),"private terminal proof exposed"
                assert actual_sid not in [x["id"] for x in actual_json("pods","-o","json").get("items",[])]
                assert actual_cid not in [x["id"] for x in actual_json("ps","-a","-o","json").get("containers",[])]
                assert not (runtime/"guard-receipts"/(actual_sid+".json")).exists()
                assert not (runtime/"ipam/bloodk8s"/proof["podIP"]).exists()
                assert len(proof["logs"])==1 and proof["logs"][0]["truncated"] is False
                descriptor=proof["logs"][0]
                identity={"nodeUID":node_uid,"epoch":epoch,"podUID":uid,"name":"web","containerId":actual_cid,"attempt":0}
                key_=hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
                snapshot=workerstate/"retained-logs"/("snapshot-"+key_+".json")
                snap_info=snapshot.lstat();assert stat.S_ISREG(snap_info.st_mode) and snap_info.st_uid==0 and stat.S_IMODE(snap_info.st_mode)==0o600 and snap_info.st_nlink==1
                retained=json.loads(snapshot.read_text());raw=base64.b64decode(retained["rawBase64"],validate=True)
                assert retained["identity"]==identity and retained["descriptor"]==descriptor and hashlib.sha256(raw).hexdigest()==descriptor["logDigest"] and len(raw)==descriptor["logBytes"]
                assert b" stdout F blood-terminal-private-" in raw,"no actual raw process log frame retained"
                marker=raw.split(b"blood-terminal-private-",1)[1].splitlines()[0]
                assert len(marker)==36 and all(c in b"0123456789abcdef-" for c in marker),"actual random terminal marker missing"
                marker=b"blood-terminal-private-"+marker
                # Server confirmation precedes public deletion; local mark
                # may be updated asynchronously after the response.
                complete=workerstate/"retained-logs"/("complete-"+key_+".json")
                confirmation_deadline=(mark_release_time if lost_mark_ack else time.monotonic())+(45 if lost_ack else 20)
                while True:
                    value=json.loads(complete.read_text())
                    if value.get("serverConfirmed") is True and value.get("descriptor")==descriptor and time.monotonic()<=confirmation_deadline:break
                    if time.monotonic()>=confirmation_deadline:
                        # Fixed code-only stage categories, never raw bytes,
                        # identity, epoch, paths, descriptors or API bodies.
                        categories=[]
                        for line in (work/"worker.log").read_text().splitlines():
                            if re.fullmatch(r"Worker runtime diagnostic: terminal-mark [a-z ]{1,100}",line):categories.append(line)
                            elif re.fullmatch(r"Worker runtime diagnostic: terminal-retention-ack-http status=[0-9]+",line):categories.append(line)
                        raise AssertionError("actual durable local terminal confirmation unavailable: "+json.dumps({"localConfirmed":value.get("serverConfirmed") is True,"descriptorMatches":value.get("descriptor")==descriptor,"workerAlive":worker.poll() is None,"stages":categories[-30:]}))
                    time.sleep(.2)
                if lost_mark_ack:
                    assert dropped_retention and not deleted and request("GET",endpoint)[0]==200
                    print("PASS: actual committed retained-mark ACK response lost; exact local confirmation recovered while Pod remains, within 20s",flush=True)
                if terminal_logs:
                    # This is a separate privileged gate, not a mocked log
                    # response. The exact final container and sandbox are
                    # already proven absent; only the private retained bytes
                    # matching the authenticated descriptor may satisfy logs.
                    kube=work/"terminal-logs.kubeconfig"
                    kube.write_text(json.dumps({"apiVersion":"v1","kind":"Config","clusters":[{"name":"cluster","cluster":{"server":"https://127.0.0.1:6443","certificate-authority":str(state/"api.crt")}}],"users":[{"name":"admin","user":{"token":admin}}],"contexts":[{"name":"ctx","context":{"cluster":"cluster","user":"admin","namespace":"default"}}],"current-context":"ctx"}));kube.chmod(0o600)
                    def retained_logs(*args):
                        return subprocess.run(["kubectl","--kubeconfig",str(kube),"--request-timeout=22s","logs","worker-web","-c","web",*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=28,check=False)
                    frames=[line.split(b" ",3) for line in raw.splitlines(keepends=True)]
                    assert frames and all(len(f)==4 and f[1]==b"stdout" and f[2]==b"F" and f[3].endswith(b"\n") for f in frames),"retained fixture does not contain complete actual CRI frames"
                    expected=b"".join(f[3] for f in frames)
                    def retained_status(result):
                        if result.returncode==0:return "success"
                        if b"ServiceUnavailable" in result.stderr or b"server is currently unable to handle the request" in result.stderr:return "unavailable"
                        if b"Forbidden" in result.stderr:return "forbidden"
                        if b"BadRequest" in result.stderr:return "bad-request"
                        return "other"
                    def assert_exact_retained(operation,options,expect):
                        retries=0
                        for _ in range(5):
                            # The acknowledged snapshot is immutable and
                            # digest-checked. No source-change tolerance.
                            assert snapshot.exists() and hashlib.sha256(base64.b64decode(json.loads(snapshot.read_text())["rawBase64"],validate=True)).hexdigest()==descriptor["logDigest"]
                            result=retained_logs(*options)
                            kind=retained_status(result)
                            if kind=="unavailable" and result.stdout==b"" and marker not in result.stderr:
                                retries+=1;time.sleep(.5);continue
                            assert result.returncode==0 and result.stdout==expect,(f"remote retained {operation} exact actual CRI comparison failed: status={kind}, rc={result.returncode}, expectedBytes={len(expect)}, actualBytes={len(result.stdout)}, actualLines={len(result.stdout.splitlines())}, markerPresent={marker in result.stdout}")
                            print(f"Actual remote retained {operation} exact CRI bytes verified; unavailable retries={retries}",flush=True)
                            return
                        raise AssertionError(f"remote retained {operation} never returned exact actual CRI bytes within bounded unavailable retries={retries}")
                    assert_exact_retained("full",[],expected)
                    assert_exact_retained("tail",["--tail=1"],frames[-1][3])
                    stamp=re.fullmatch(rb"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",frames[-1][0])
                    assert stamp is not None,"actual CRI timestamp format unavailable"
                    zone=b"Z" if stamp[3] in (b"Z",b"+00:00",b"-00:00") else stamp[3]
                    actual_timestamp=stamp[1]+b"."+(stamp[2] or b"").ljust(9,b"0")+zone
                    assert_exact_retained("timestamps",["--tail=1","--timestamps=true"],actual_timestamp+b" "+frames[-1][3])
                    assert_exact_retained("empty",["--tail=0"],b"")
                    previous=retained_logs("--previous=true")
                    assert previous.returncode!=0 and previous.stdout==b"" and marker not in previous.stderr,"unsupported retained previous disclosed data"
                    print("PASS: standard kubectl exact retained raw-derived bytes, tail/timestamp/empty, after actual terminal CRI/CNI absence",flush=True)
                    # Age only this fixture-owned retention acknowledgement,
                    # under the actual root-private helper's lock. The
                    # server descriptor and Pod UID/RV remain unmodified;
                    # use the real wall-clock expiration path, no fake timer
                    # or replacement log response. No global clock changes.
                    lock_fd=os.open(complete.parent/"retention.lock",os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
                    try:
                        fcntl.flock(lock_fd,fcntl.LOCK_EX)
                        aged=json.loads(complete.read_text())
                        assert aged.get("serverConfirmed") is True and aged.get("identity")==identity and aged.get("descriptor")==descriptor
                        aged["observedAt"]=int(time.time())-7*24*60*60-60
                        temp_mark=complete.parent/(".fixture-expired-"+key_)
                        with temp_mark.open("x") as out:
                            json.dump(aged,out,separators=(",",":"));out.flush();os.fsync(out.fileno())
                        temp_mark.chmod(0o600)
                        os.replace(temp_mark,complete)
                        dir_fd=os.open(complete.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
                        try:os.fsync(dir_fd)
                        finally:os.close(dir_fd)
                    finally:os.close(lock_fd)
                    # A successful response after fixture aging is never
                    # tolerated, even empty. Every real request must fail
                    # without payload; wait for actual prune of this exact
                    # snapshot/mark, then verify again while authenticated.
                    prune_deadline=time.monotonic()+45
                    while True:
                        expired=retained_logs()
                        assert expired.returncode!=0 and expired.stdout==b"" and marker not in expired.stderr,"expired retained logs disclosed payload or returned false success"
                        if not snapshot.exists() and not complete.exists():break
                        assert time.monotonic()<prune_deadline and worker.poll() is None,"actual helper failed to prune acknowledged expired retained content"
                        time.sleep(.2)
                    assert request("GET",url,who="worker")[0]==200 and worker.poll() is None,"expiry tested without current authenticated worker session"
                    expired=retained_logs()
                    assert expired.returncode!=0 and expired.stdout==b"" and marker not in expired.stderr,"expired retained payload was readable after real prune"
                    still_code,still=request("GET",endpoint)
                    assert still_code==200 and still["metadata"]["uid"]==uid and still["status"]["phase"]==want_phase,"expiration changed actual terminal Pod identity/status"
                    proof_code,still_row=request("GET",assignment,who="worker")
                    assert proof_code==200 and still_row["terminalCleanup"]["logs"]==[descriptor] and still_row["terminalCleanup"]["retentionConfirmed"] is True,"expiration rewrote authenticated terminal descriptor"
                    print("PASS: actual retained TTL expiry refuses reads without disclosing payload or modifying persisted terminal status/descriptor",flush=True)
                forbidden=[marker]+[base64.b64encode(marker[i:len(marker)-(len(marker)-i)%3]) for i in range(3)]
                for file in (state/"cluster.json",state/"audit.jsonl",state/"audit.previous.jsonl",work/"worker.log",work/"server.log"):
                    if file.exists():assert not any(blob in file.read_bytes() for blob in forbidden),"raw retained terminal log disclosed in state/audit/diagnostics"
                if not deleted:
                    code,_=request("DELETE",endpoint);assert code==200
                assert request("GET",endpoint)[0]==404
                if terminal_logs:
                    assert not snapshot.exists() and not complete.exists()
                    gone=retained_logs()
                    assert gone.returncode!=0 and gone.stdout==b"" and marker not in gone.stderr,"deleted terminal Pod disclosed retained payload"
                else:assert snapshot.exists(),"acknowledged retained log vanished immediately on Pod deletion"
                if lost_ack:
                    assert dropped_cleanup and dropped_retention and deleted
                    print("PASS: both actual API acknowledgement responses dropped after durable commit; deletion refused before retention mark, then exact same-epoch orphan receipt confirmed after deletion",flush=True)
                print("PASS: actual Never container Running/exit, final Succeeded/Failed report, root-private raw retained log SHA256, real CRI/CNI/IPAM cleanup, two-phase durable retention ACK, public Pod deletion; finite scheduler remains disabled",flush=True)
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
                if early_health:assert uid==early_probe[0],"actual protected health changed pre-ACK identity"
                rows=json.loads(subprocess.check_output([*cri,"ps","-o","json"],timeout=8)).get("containers",[])
                cid=next(c["id"] for c in rows if c.get("labels",{}).get("io.kubernetes.pod.uid")==uid and c["metadata"]["name"]=="main")
                sandboxes=json.loads(subprocess.check_output([*cri,"pods","-o","json"],timeout=8)).get("items",[])
                sid=next(s["id"] for s in sandboxes if s["metadata"]["uid"]==uid)
                assert json.loads(subprocess.check_output([*cri,"inspect",cid],timeout=8))["status"]["state"]=="CONTAINER_RUNNING"
                assert json.loads(subprocess.check_output([*cri,"inspectp",sid],timeout=8))["status"]["network"]["ip"]==ip
                subprocess.run(["/usr/local/lib/bloodk8s/cni/bloodk8s-guard","--verify-receipt",str(runtime/"guard-receipts"),sid,ip,node["spec"]["podCIDR"],cluster,node_uid,epoch],check=True,timeout=10)
                if observer_profile:
                    # Only the actual observer lane produces runtime-status.
                    # Require its first actual accepted report after release,
                    # and the unchanged normal real Running/CNI gates.
                    accepted=[r for r in observer_rows() if r["op"]=="runtime-status" and r["event"]=="end" and r["status"]==200 and r["atNs"]>=observer_release_ns]
                    assert accepted,"no real observer runtime-status acceptance after sandbox creation"
                    print(json.dumps({"phase":"actual-first-report-and-running","profile":observer_profile,
                        "releaseToFirstAcceptedReportMs":(min(r["atNs"] for r in accepted)-observer_release_ns)/1e6,
                        "actualCRIRunning":True,"actualGuardReceipt":True,"actualObserverReportAccepted":True},
                        sort_keys=True),flush=True)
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
                if early_health:
                    final_probe=request("GET",probe)[1]["metadata"]
                    final_runtime=f"/internal/v1/nodes/worker-live/session/{epoch}/workloads/kube-system/{final_probe['name']}/runtime-spec/{uid}/{final_probe['resourceVersion']}"
                    assert request("DELETE","/internal/v1/node-enrollments/worker-live")[0]==200
                    assert request("GET",final_runtime,who="worker")[0] in (401,403)
                    assert request("GET",probe)[1]["metadata"]["uid"]==uid
                    print("PASS: exact historical desired health retained after revoke; revoked epoch cannot obtain executable payload",flush=True)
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
            print("PASS: actual native worker mTLS automatic Node/mesh allocation, actual mesh apply, receipt ACK renewal, control-plane-loss quarantine; "+("actual opt-in single-worker scheduler tested" if scheduling else ("controlled actual terminal lifecycle/retention tested, finite scheduler still disabled" if terminal else ("controlled actual worker health/capability tested, scheduler still cordoned" if health else ("controlled assigned workload tested, scheduler still cordoned" if execute else "no remote Ready or workload start")))))
        finally:
            if worker is not None and worker.poll() is None:worker.terminate();worker.wait(timeout=60)
            stop(p)
if __name__=="__main__":main()
