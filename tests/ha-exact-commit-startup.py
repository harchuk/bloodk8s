#!/usr/bin/env python3
"""Matched actual HA control-plane queue benchmark, no Pod/mesh Ready claim.

Run identically against exact baseline/candidate checkouts. Two genuine
heartbeat-only native worker processes use separate mTLS identities and
private state. The dedicated CRI socket is intentionally absent, so both
remain cordoned. No external resources, no fake runtime observations.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import ssl
import statistics
import subprocess
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
HA=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"))
IDENTITY=runpy.run_path(str(ROOT/"tests/node-identity-live.py"))
Cluster,rbac,Instance,await_leader,owner=map(HA.__getitem__,("Cluster","rbac","Instance","await_leader","owner"))
PREFIX=HA["PREFIX"]
make_ca,cert,fingerprint=map(IDENTITY.__getitem__,("make_ca","cert","fingerprint"))
NAMES=("queue-worker-a","queue-worker-b")


def require(ok,message):
    if not ok:raise AssertionError(message)


def measured(fn):
    at=time.monotonic()
    try:status,value=fn()
    except (OSError,http.client.HTTPException,ValueError):status,value=0,None
    return status,value,round(1000*(time.monotonic()-at),2)


def summarize(samples):
    values=sorted(row[1] for row in samples)
    return {
        "requests":len(values),"http200":sum(row[0]==200 for row in samples),
        "timeoutsOrOther":sum(row[0]!=200 for row in samples),
        "meanMs":round(statistics.mean(values),2) if values else None,
        "p95Ms":values[(95*len(values)+99)//100-1] if values else None,
        "maxMs":max(values) if values else None,
    }


def x25519_public(path):
    # Actual generated public key, never share private key or test fixture
    # credential. Transport tuple is enrollment-only here, not topology.
    subprocess.run(["openssl","genpkey","-algorithm","X25519","-out",str(path)],check=True,capture_output=True,timeout=10)
    raw=subprocess.check_output(["openssl","pkey","-in",str(path),"-pubout","-outform","DER"],timeout=10)
    require(len(raw)==44 and raw[:12]==bytes.fromhex("302a300506032b656e032100"),"unexpected X25519 public format")
    path.unlink()
    return base64.b64encode(raw[-32:]).decode()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--label",required=True)
    parser.add_argument("--seconds",type=int,default=45)
    parser.add_argument("--layout",choices=("records-v1","snapshot-v2"),required=True)
    args=parser.parse_args()
    require(35<=args.seconds<=120,"bounded actual benchmark only")
    require(not Path("/run/bloodk8s/containerd.sock").exists() and not Path("/run/bloodk8s/containerd.sock").is_symlink(),"refuse real host runtime")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="blood-ha-remote-queue-") as tmp:
        work=Path(tmp);cluster=Cluster(work);primary=standby=None;workers=[];threads=[]
        finish=threading.Event();lock=threading.Lock()
        supervisor_threads=[];worker_by_name={};first_ack={};exits={name:[] for name in NAMES}
        plan_kinds=tuple("mesh-plan-"+n for n in NAMES)
        samples={k:[] for k in ("leader","nodes",*NAMES,*plan_kinds)}
        observed={};epochs={};plans=set();first_nodes_ms=None;first_sessions_ms=None;first_plans_ms=None
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
            cluster.accounts=rbac["provision"](cluster,{"native-writer":PREFIX,"ha-primary":PREFIX,"ha-standby":PREFIX})
            ports=HA["E"]["free_ports"](4)
            policy={"health_bootstrap":True,"remote_scheduling":False}
            primary=Instance(work/"primary",cluster,ports[:2],initialize=True,layout=args.layout,endpoint=cluster.endpoints[0],account="ha-primary",runtime_policy=policy)
            standby=Instance(work/"standby",cluster,ports[2:],initialize=False,layout=args.layout,endpoint=cluster.endpoints[0],account="ha-standby",keyring=(primary.state/"storage.keys").read_bytes(),auth_source=primary.state,runtime_policy=policy)
            # Explicit durable bound runtime policy; no remote scheduling
            # and no actual runtime available, so health cannot become Ready.
            ca=work/"node-ca";make_ca(ca)
            pairs={name:cert(ca,work,name,name) for name in NAMES}
            for instance in (primary,standby):
                subprocess.run(["python3",str(ROOT/"scripts/node-transport.py"),"--state-dir",str(instance.state),"--ca",str(ca.with_suffix(".crt"))],env=instance.env,check=True,capture_output=True,timeout=20)
            primary.start();await_leader(primary,200)
            standby.start();await_leader(standby,503)
            first_owner=owner(cluster);require(first_owner is not None,"missing actual HA owner")
            contexts={};worker_configs={}
            for i,name in enumerate(NAMES):
                pair=pairs[name];ctx=ssl.create_default_context(cafile=primary.state/"api.crt");ctx.load_cert_chain(str(pair[0]),str(pair[1]));contexts[name]=ctx
                body={"fingerprint":fingerprint(pair),"transportIPv4":f"192.168.90.{i+2}","transportPort":51820,"transportPublicKey":x25519_public(work/f"wg-key-{i}")}
                code,_=primary.req("POST","/internal/v1/node-enrollments/"+name,body,timeout=10)
                require(code==201,"actual enrollment rejected")
                cfg=work/f"{name}.json"
                cfg.write_text(json.dumps({"endpoint":f"https://127.0.0.1:{primary.tls_port}","nodeName":name,"caFile":str(primary.state/"api.crt"),"certFile":str(pair[0]),"keyFile":str(pair[1]),"maxPods":20}))
                cfg.chmod(0o600);worker_configs[name]=cfg

            def worker_get(name,path):
                client=http.client.HTTPSConnection("127.0.0.1",primary.tls_port,context=contexts[name],timeout=5)
                try:
                    client.request("GET",path)
                    response=client.getresponse();raw=response.read(65537)
                    require(len(raw)<=65536,"oversized worker response")
                    return response.status,json.loads(raw) if response.status==200 else None
                finally:client.close()
            def session(name):return worker_get(name,"/internal/v1/nodes/"+name+"/session")
            def mesh_plan(name):
                with lock:epoch=epochs.get(name)
                if epoch is None:return -1,None # no request until actual registered identity
                return worker_get(name,"/internal/v1/nodes/"+name+"/session/"+epoch+"/mesh-plan")
            def nodes():
                code,raw=primary.req("GET","/api/v1/nodes",timeout=5)
                return code,json.loads(raw) if code==200 else None
            start=time.monotonic()
            def observe(kind,fn):
                nonlocal first_nodes_ms,first_sessions_ms,first_plans_ms
                code,body,elapsed=measured(fn)
                with lock:
                    if code!=-1:samples[kind].append((code,elapsed))
                    if kind=="nodes" and code==200:
                        rows=body.get("items",[])
                        if {r["metadata"]["name"] for r in rows}==set(NAMES) and len(rows)==2 and all(r["spec"].get("podCIDR") for r in rows):
                            require(len({r["spec"]["podCIDR"] for r in rows})==2,"duplicate actual node CIDR")
                            require(all(r["spec"].get("unschedulable") is True and r["status"]["allocatable"]["pods"]=="0" for r in rows),"unexpected runtime activation")
                            if first_nodes_ms is None:first_nodes_ms=round(1000*(time.monotonic()-start))
                    elif kind in NAMES and code==200:
                        observed[kind]=int(body.get("sequence",0))
                        epoch=body.get("epoch","")
                        if isinstance(epoch,str) and len(epoch)==64 and all(c in "0123456789abcdef" for c in epoch):epochs[kind]=epoch
                        if first_sessions_ms is None and all(observed.get(n,0)>=3 for n in NAMES):
                            first_sessions_ms=round(1000*(time.monotonic()-start))
                    elif kind in plan_kinds and code==200:
                        name=kind.removeprefix("mesh-plan-")
                        plan=body.get("plan",{})
                        require(plan.get("local",{}).get("nodeName")==name and body.get("nodeUID")==plan.get("local",{}).get("nodeUID"),"actual mesh plan wrong worker")
                        if plan.get("generation",0)>=2 and {peer.get("nodeName") for peer in plan.get("peers",[])}==set(NAMES)-{name}:plans.add(name)
                        if first_plans_ms is None and plans==set(NAMES):first_plans_ms=round(1000*(time.monotonic()-start))
            errors=[]
            def supervise_probe(fn):
                try:fn()
                except BaseException as exc:errors.append(type(exc).__name__);finish.set()
            def leader_probe():
                # Same cadence as real HAProxy. No discovery/session flood.
                while not finish.is_set():
                    began=time.monotonic()
                    observe("leader",lambda:primary.req("GET","/leaderz",leader_probe=True,timeout=5))
                    finish.wait(max(0,3-(time.monotonic()-began)))
            def status_probe():
                # One serialized read lane, started only after two actual
                # first ACKs. There can be at most one status read in flight.
                sequence=(("nodes",nodes),*((n,lambda name=n:session(name)) for n in NAMES),*(("mesh-plan-"+n,lambda name=n:mesh_plan(name)) for n in NAMES))
                while not finish.is_set():
                    for kind,fn in sequence:
                        if finish.is_set():return
                        began=time.monotonic();observe(kind,fn)
                        finish.wait(max(0,1-(time.monotonic()-began)))
            def reason(output):
                # Fixed code labels only, not arbitrary stderr or paths.
                for match,label in (("worker session unavailable","session-unavailable"),("registration retry unavailable","registration-retry-unavailable"),("worker register unavailable","registration-unavailable"),("worker session changed","session-changed"),("worker session fenced","session-fenced"),("heartbeat not confirmed","heartbeat-unconfirmed"),("worker heartbeat unavailable","heartbeat-unavailable")):
                    if match in output:return label
                return "process-exit"
            def worker_supervisor(name):
                env=dict(os.environ,BLOODK8S_WORKER_STATE_DIR=str(work/f"state-{name}"),BLOODK8S_CRI_ENDPOINT="unix:///run/bloodk8s/containerd.sock")
                for key in ("BLOODK8S_REMOTE_LOGS","BLOODK8S_WORKER_WIREGUARD_KEY","BLOODK8S_WORKER_DIAGNOSTICS"):env.pop(key,None)
                logfile=work/f"{name}.log"
                for attempt in range(5):
                    if finish.is_set():return
                    previous=logfile.stat().st_size if logfile.exists() else 0
                    with logfile.open("ab") as out:
                        process=subprocess.Popen(["bash",str(ROOT/"scripts/run-worker.sh"),str(worker_configs[name])],env=env,stdout=out,stderr=out)
                    with lock:worker_by_name[name]=process
                    while process.poll() is None and not finish.is_set():
                        if name not in first_ack and "Worker heartbeat acknowledged" in logfile.read_text(errors="replace"):
                            with lock:first_ack.setdefault(name,round(1000*(time.monotonic()-start)))
                        finish.wait(.15)
                    if finish.is_set():
                        if process.poll() is None:
                            process.terminate()
                            try:process.wait(timeout=10)
                            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
                        return
                    with logfile.open("rb") as log:
                        log.seek(previous);output=log.read(16384).decode(errors="replace")
                    with lock:
                        if "Worker heartbeat acknowledged" in output:first_ack.setdefault(name,round(1000*(time.monotonic()-start)))
                        exits[name].append({"returnCode":process.returncode,"reason":reason(output),"elapsedMs":round(1000*(time.monotonic()-start))})
                    finish.wait(2)
            # Workers are real native processes, started BEFORE any offered
            # read workload. Bounded restart-on-failure matches the real VM
            # systemd supervision, retaining the private session state.
            for name in NAMES:
                t=threading.Thread(target=worker_supervisor,args=(name,),daemon=True);supervisor_threads.append(t);t.start()
            t=threading.Thread(target=supervise_probe,args=(leader_probe,),daemon=True);threads.append(t);t.start()
            deadline=start+args.seconds
            while time.monotonic()<deadline and not finish.is_set():
                with lock:both=all(n in first_ack for n in NAMES)
                if both:
                    t=threading.Thread(target=supervise_probe,args=(status_probe,),daemon=True);threads.append(t);t.start()
                    break
                finish.wait(.1)
            finish.wait(max(0,deadline-time.monotonic()))
            with lock:alive=all(n in worker_by_name and worker_by_name[n].poll() is None for n in NAMES)
            finish.set()
            for t in threads+supervisor_threads:t.join(timeout=15)
            stable=owner(cluster)==first_owner
            statuses={name:(work/f"{name}.log").read_text().count("Worker heartbeat acknowledged") for name in NAMES}
            passed=(not errors and not any(t.is_alive() for t in threads+supervisor_threads) and alive and first_nodes_ms is not None and first_sessions_ms is not None and first_plans_ms is not None and stable and all(value>=3 for value in statuses.values()))
            print(json.dumps({"qualificationPassed":passed,"workerProcessesAlive":alive,"probeErrorKinds":errors,"startupAckMs":first_ack,"startupExitReasons":exits,"loadProfile":"startup-first-serialized-status-v2","label":args.label,"layout":args.layout,"apiSha256":hashlib.file_digest((ROOT/"bin/bloodk8s").open("rb"),"sha256").hexdigest(),"workerSha256":hashlib.file_digest((ROOT/"bin/bloodk8s-worker").open("rb"),"sha256").hexdigest(),"durationSeconds":args.seconds,"actualEtcdMembers":3,"actualAPIReplicas":2,"boundRuntimePolicy":policy,"actualHeartbeatOnlyNativeWorkers":2,"runtimeAvailable":False,"queueProbes":{k:summarize(v) for k,v in samples.items()},"twoDistinctCordonedNodeCIDRsMs":first_nodes_ms,"bothWorkerSessionsSequenceAtLeast3Ms":first_sessions_ms,"bothAuthorizedMeshPlansMs":first_plans_ms,"nativeHeartbeatAcknowledgements":statuses,"ownerPreserved":stable},sort_keys=True),flush=True)
            require(passed,"actual remote queue qualification failed; see measured partial result")
            await_leader(standby,503,deadline=20);await_leader(primary,200,deadline=20)
        finally:
            finish.set()
            for t in threads+supervisor_threads:t.join(timeout=15)
            for p in worker_by_name.values():
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=10)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
            if primary:primary.stop()
            if standby:standby.stop()
            cluster.cleanup()

if __name__=="__main__":main()
