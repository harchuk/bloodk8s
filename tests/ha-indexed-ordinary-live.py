#!/usr/bin/env python3
"""Matched normal-operation desired workload profile; real etcd/native TLS.

One active API on a fresh three-member bound encrypted etcd cluster for
each mode, identical binary and fixture. No runtime socket, no worker
Ready/CRI or failover claim. Terminal fixture remains native unit-only.
"""
import argparse
import collections
import hashlib
import json
import math
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"))
P=runpy.run_path(str(ROOT/"tests/ha-leader-probe-profile.py"))
Cluster,Instance,rbac=H["Cluster"],H["Instance"],H["rbac"]
require,private,owner=H["require"],H["private"],H["owner"]
PREFIX=H["PREFIX"]
NS="ordinary-controller"
FLAG="BLOODK8S_INDEXED_ORDINARY_CONTROLLER"
DEP_COUNT=8
DIRECT_COUNT=8
WORKLOAD="large"
FAMILY_PROFILE=False
FAMILY=runpy.run_path(str(ROOT/"tests/ha-family-trace.py"))
READ_TIMEOUT=25
CONVERGENCE_SECONDS=120


def body(name,replicas,strategy="Recreate",image="nginx:latest",kind="Deployment"):
    metadata={"name":name,"namespace":NS}
    spec={"replicas":replicas,"selector":{"matchLabels":{"app":name}},
          "template":{"metadata":{"labels":{"app":name}},
                      "spec":{"containers":[{"name":"nginx","image":image}]}}}
    if kind=="Deployment":
        spec["strategy"]={"type":strategy}
        if strategy=="RollingUpdate":
            spec["strategy"]["rollingUpdate"]={"maxSurge":1,"maxUnavailable":0}
    return {"apiVersion":"apps/v1","kind":kind,"metadata":metadata,"spec":spec}


class ApiFailure(AssertionError):
    def __init__(self,method,path,code,raw):
        super().__init__(f"normal API operation returned unexpected HTTP {code}")
        # Fixed route and response classifications only. Never emit a URL,
        # response body, dynamic status message, UID, lease identifier or token.
        route=path.rsplit("/",1)[-1]
        route=route if route in ("deployments","replicasets","pods","namespaces","metrics") else "other"
        reason="unclassified";message="unclassified"
        try:
            obj=json.loads(raw)
            if isinstance(obj,dict) and obj.get("kind")=="Status":
                r=obj.get("reason")
                if r in ("ServiceUnavailable","Timeout","ServerTimeout","Conflict","Invalid","Forbidden","Unauthorized","NotFound","TooManyRequests"):
                    reason=r
                messages={
                    "Control-plane writer unavailable":"writer-unavailable",
                    "Cluster state unavailable":"cluster-state-unavailable",
                    "Transport deadline unavailable":"transport-deadline-unavailable",
                    "Native API unavailable":"native-api-unavailable",
                    "Guarded runtime ownership unavailable":"guarded-runtime-unavailable",
                }
                m=obj.get("message")
                if isinstance(m,str):message=messages.get(m,"unclassified")
        except (ValueError,TypeError,UnicodeError):
            pass
        self.evidence={"method":method if method in ("GET","POST","PATCH","DELETE") else "other",
                       "route_class":route,"http_code":code,
                       "status_reason":reason,"message_class":message}


def api(instance,method,path,obj=None,want=200):
    code,raw=instance.req(method,path,obj,timeout=READ_TIMEOUT)
    if code!=want:raise ApiFailure(method,path,code,raw)
    return json.loads(raw) if raw else None


def lists(instance):
    root=f"/apis/apps/v1/namespaces/{NS}"
    return (api(instance,"GET",root+"/deployments")["items"],
            api(instance,"GET",root+"/replicasets")["items"],
            api(instance,"GET",f"/api/v1/namespaces/{NS}/pods")["items"])


def ref(obj,kind):
    rows=[x for x in obj["metadata"].get("ownerReferences",[])
          if x.get("kind")==kind and x.get("controller") is True]
    require(len(rows)<=1,"unexpected duplicate controller owner")
    return rows[0] if rows else None


def inventory(rows):
    deployments,sets,pods=rows
    by_deploy={d["metadata"]["uid"]:d for d in deployments}
    by_set={s["metadata"]["uid"]:s for s in sets}
    require(len(by_deploy)==len(deployments) and len(by_set)==len(sets),"duplicate actual identity")
    result={}
    direct={}
    for s in sets:
        m=s["metadata"];o=ref(s,"Deployment")
        target=s["spec"]["replicas"]
        children=[]
        for p in pods:
            r=ref(p,"ReplicaSet")
            if r and r["uid"]==m["uid"]:
                require(r["name"]==m["name"] and p["metadata"]["namespace"]==NS,"Pod owner mismatch")
                require(p.get("status",{}).get("phase")=="Pending" and not p["spec"].get("nodeName"),
                        "API-only fixture invented actual runtime readiness/placement")
                children.append(p["metadata"]["uid"])
        require(len(children)==len(set(children)),"duplicate actual Pod identity")
        value={"uid":m["uid"],"replicas":target,"pods":sorted(children),
               "image":s["spec"]["template"]["spec"]["containers"][0]["image"]}
        if o:
            if o["uid"] not in by_deploy:
                return None # transient old owner waiting for normal GC
            d=by_deploy[o["uid"]]
            require(o["name"]==d["metadata"]["name"],"ReplicaSet owner name mismatch")
            result.setdefault(o["name"],[]).append(value)
        else:
            direct[m["name"]]=value
    for p in pods:
        r=ref(p,"ReplicaSet")
        require(r is not None,"unexpected direct Pod in this fixture")
        if r["uid"] not in by_set:
            return None # transient old ReplicaSet waiting for GC
    return {"deployments":result,"direct":direct}


def await_inventory(instance,expected_deploy,expected_direct):
    deadline=time.monotonic()+CONVERGENCE_SECONDS
    began=time.monotonic()
    while time.monotonic()<deadline:
        data=inventory(lists(instance))
        if data is not None and set(data["deployments"])==set(expected_deploy) and set(data["direct"])==set(expected_direct):
            if all(sorted((x["replicas"],len(x["pods"]),x["image"]) for x in data["deployments"][name])==sorted(expect)
                   for name,expect in expected_deploy.items()) and all(
                   data["direct"][name]["replicas"]==target and len(data["direct"][name]["pods"])==target
                   for name,target in expected_direct.items()):
                return data,round((time.monotonic()-began)*1000,3)
        time.sleep(.3)
    raise AssertionError("actual desired inventory did not converge within fixed deadline")


def controller_counters(instance,timeout=READ_TIMEOUT):
    code,raw=instance.req("GET","/metrics",timeout=timeout)
    if code!=200:raise ApiFailure("GET","/metrics",code,raw)
    prefixes={
        'bloodk8s_reconcile_runs_total{component="controller"}':"runs",
        'bloodk8s_reconcile_duration_seconds_count{component="controller",outcome="success"}':"success",
        'bloodk8s_reconcile_duration_seconds_count{component="controller",outcome="failure"}':"failure",
        'bloodk8s_reconcile_duration_seconds_sum{component="controller",outcome="success"}':"service_seconds",
    }
    out={}
    for line in raw.decode().splitlines():
        for key,field in prefixes.items():
            if line.startswith(key+" "):out[field]=float(line.split()[-1])
    require(set(out)==set(prefixes.values()) and all(math.isfinite(x) and x>=0 for x in out.values()),"actual controller metrics absent or invalid")
    return out


def percentile(values,q):
    require(bool(values),"no latency samples")
    sorted_=sorted(values)
    return round(sorted_[max(0,math.ceil(q*len(sorted_))-1)],3)


def family_summary(instance,trace,host_floor,window_start,window_end,layout):
    # Private logs are consumed locally; only fixed aggregate fields leave.
    log=FAMILY["bounded_read"](instance.work/"server.log",FAMILY["MAX_LOG_BYTES"])
    rows=FAMILY["load_rows"](trace)
    return FAMILY["aggregate"](log,rows,host_floor,window_start,window_end,time.monotonic_ns(),layout)


def idle_profile(instance,trace,trace_floor=0,layout="records-v1"):
    first=controller_counters(instance)
    start=time.monotonic_ns();times=[];statuses=collections.Counter()
    # Fixed actual request count and gap for both modes.
    for _ in range(6):
        at=time.monotonic_ns()
        code,raw=instance.req("GET",f"/apis/apps/v1/namespaces/{NS}/deployments",timeout=READ_TIMEOUT)
        times.append((time.monotonic_ns()-at)/1e6);statuses[str(code)]+=1
        if code==200:require(len(json.loads(raw)["items"])==DEP_COUNT,"idle ordinary Deployment inventory changed")
        elif WORKLOAD=="small" or FAMILY_PROFILE:
            error=ApiFailure("GET",f"/apis/apps/v1/namespaces/{NS}/deployments",code,raw)
            error.evidence["idle_completed_read_samples"]=len(times)
            error.evidence["idle_http_status_counts"]=dict(statuses)
            raise error
        time.sleep(2)
    end=time.monotonic_ns()
    last=controller_counters(instance)
    delta={key:round(last[key]-first[key],6) for key in first}
    trace_rows=FAMILY["load_rows"](trace) if FAMILY_PROFILE else P["rows"](trace)
    reads=[r for r in trace_rows if start<=r["start_ns"] and r["end_ns"]<=end]
    # The explicit linearizable owner proof added after the measured
    # candidate is a keys-only root range, not a full payload observation.
    # Keep these actual operations visible, but exclude from full-range counts.
    bounded=sum(r["operation"]=="txn" and bool(r.get("bounded_root")) for r in reads)
    full=sum(r["operation"]=="txn" and not r.get("bounded_root") and r["range_ops"]>0 and r["range_ops"]==r["success_ops"] for r in reads)
    qualified=delta["success"]>=1 and delta["failure"]==0 and statuses=={"200":6} and full>0
    report={"qualification_passed":qualified,"http_status_counts":dict(statuses),"duration_ms":round((end-start)/1e6,3),"read_samples":len(times),
            "read_p50_ms":percentile(times,.5),"read_p95_ms":percentile(times,.95),
            "read_max_ms":round(max(times),3),"controller_delta":delta,
            "actual_full_range_txns":full,"bounded_owner_root_proof_txns":bounded,"gateway_calls":len(reads),
            "full_range_per_completed_success_mixed":round(full/delta["success"],3) if delta["success"] else None,
            "mean_controller_seconds":round(delta["service_seconds"]/delta["success"],6) if delta["success"] else None}
    if FAMILY_PROFILE:
        summary=family_summary(instance,trace,trace_floor,start,end,layout)
        report["family_trace"]=summary
        report["qualification_passed"]=qualified and summary["valid"] and summary["completed_spans"]>0 and summary["attributed_gateway_calls"]>0
    return report


def after_failure(primary,cluster,initial_owner):
    # Bounded observation only *after* the normal profile has stopped. No
    # mutation, lease renewal request, retry or interpretation as simultaneous.
    result={"sampled_after_failure":True,"owner":"unavailable"}
    try:
        current=owner(cluster) # Existing scoped bounded transport (10s maximum)
        if current is None:result["owner"]="absent"
        elif current[1]=="0":result["owner"]="unleased"
        elif initial_owner is not None and current==initial_owner:result["owner"]="same-leased-owner"
        else:result["owner"]="other-leased-owner"
    except Exception:pass
    for path in ("/leaderz","/livez"):
        try:
            code,raw=primary.req("GET",path,authenticated=path=="/leaderz",
                                 leader_probe=path=="/leaderz",timeout=5)
            key="leader" if path=="/leaderz" else "live"
            result[key+"_http_code"]=code
            if key=="leader":
                result["leader_outcome"]="active" if code==200 and raw.strip()==b"ok" else (
                    "not-leader" if code==503 and raw.strip()==b"not leader" else "other")
        except Exception:
            result[("leader" if path=="/leaderz" else "live")+"_outcome"]="unavailable"
    try:
        result["controller_counters"]=controller_counters(primary,timeout=5)
    except Exception:
        result["controller_counters"]="unavailable"
    return result


def case(work,layout,enabled):
    report={"layout":layout,"profile_enabled":enabled,"workload":WORKLOAD,
            "requested_initial_deployments":DEP_COUNT,"requested_direct_replicasets":DIRECT_COUNT,
            "actual_three_member_etcd":False,
            "requested_bound_runtime_policy":{"health_bootstrap":False,"remote_scheduling":False},
            "runtime_available":False,"terminal_live_executed":False,"failover_executed":False,
            "qualification_passed":False,"stages":{},
            "trace_overhead":"same additional local trace-wrapper process in both modes"}
    cluster=Cluster(work/"etcd");primary=None;ports=H["E"]["free_ports"](2)
    stage="setup";initial_owner=None;trace=None;trace_floor=0;trace_cutoff=0
    if FAMILY_PROFILE:report["family_profiling_enabled"]=True
    report["seed_acknowledged"]={"deployments":0,"direct_replicasets":0}
    try:
        for i in range(3):cluster.start(i)
        cluster.healthy([0,1,2]);report["actual_three_member_etcd"]=True
        rbac["gateway_client_certificate"](cluster)
        cluster.accounts=rbac["provision"](cluster,{"native-writer":PREFIX,"ha-primary":PREFIX})
        primary=Instance(work/"primary",cluster,ports,initialize=True,layout=layout,
                         endpoint=cluster.endpoints[0],account="ha-primary",
                         runtime_policy={"health_bootstrap":False,"remote_scheduling":False})
        primary.env[FLAG]="1" if enabled else "0"
        if FAMILY_PROFILE:primary.env["BLOODK8S_CONTROLLER_FAMILY_TRACE"]="1"
        # Real HA offline policy provisioning is required even for a single
        # active API. The fresh companion directory never runs an API process.
        stage="offline-shared-policy"
        companion=work/"offline-companion";companion.mkdir(mode=0o700)
        companion_config=json.loads((primary.state/"etcd.config.json").read_bytes())
        companion_config["initialize"]=False
        companion_config["auth_file"]=str(cluster.accounts["native-writer"][0])
        private(companion/"etcd.config.json",json.dumps(companion_config).encode())
        private(companion/"storage.keys",(primary.state/"storage.keys").read_bytes())
        provision=["python3",str(ROOT/"scripts/ha-auth-provision.py"),
                   "--source",str(primary.state),"--destination",str(companion)]
        for action in ("provision","verify"):
            subprocess.run(provision+[action],env=primary.env,check=True,capture_output=True,timeout=30)
        report["actual_offline_shared_policy_verified"]=True
        stage="trace-setup"
        wrapper,trace=P["gateway_trace"](work)
        config=primary.state/"etcd.config.json";data=json.loads(config.read_bytes())
        data["gateway"]=str(wrapper);private(config,json.dumps(data).encode())
        stage="start-active"
        trace_floor=time.monotonic_ns()
        primary.start()
        stage="initial-leader-proof"
        H["await_leader"](primary,200);initial_owner=owner(cluster)
        require(initial_owner is not None and initial_owner[1]!="0","initial owner missing")
        report["actual_initial_bound_owner"]=True
        api(primary,"POST","/api/v1/namespaces",H["namespace_body"](NS),201)
        stage="initial"
        expected={f"ordinary-{i:02}":[(1,1,"nginx:latest")] for i in range(DEP_COUNT)}
        direct={f"direct-{i:02}":0 for i in range(DIRECT_COUNT)}
        t0=time.monotonic()
        seed_start=time.monotonic_ns()
        for name in expected:
            api(primary,"POST",f"/apis/apps/v1/namespaces/{NS}/deployments",body(name,1),201)
            report["seed_acknowledged"]["deployments"]+=1
        for name in direct:
            api(primary,"POST",f"/apis/apps/v1/namespaces/{NS}/replicasets",body(name,0,kind="ReplicaSet"),201)
            report["seed_acknowledged"]["direct_replicasets"]+=1
        inv,elapsed=await_inventory(primary,expected,direct)
        report["stages"]["initial"]={"deployments":DEP_COUNT,"direct_sets":DIRECT_COUNT,"pods":DEP_COUNT,
                                      "convergence_ms":elapsed,"total_wall_ms":round((time.monotonic()-t0)*1000,3)}
        log=(primary.work/"server.log").read_text(errors="replace")
        require(("Indexed ordinary controller candidate enabled (HA only)" in log)==enabled,"profile selection marker mismatched")
        if FAMILY_PROFILE:
            seed_end=time.monotonic_ns()
            report["stages"]["initial"]["family_trace"]=family_summary(primary,trace,trace_floor,seed_start,seed_end,layout)
        stage="idle"
        report["stages"]["idle"]=idle_profile(primary,trace,trace_floor,layout)
        require(report["stages"]["idle"]["qualification_passed"],"actual idle controller/reads not fully qualified")
        # Stock kubectl scale through standard API; exact owned Pod count.
        stage="scale-up"
        name="ordinary-00";old_ids=set(inv["deployments"][name][0]["pods"])
        t0=time.monotonic()
        primary.kc("scale","deployment",name,"--replicas=3","-n",NS)
        primary.kc("scale","replicaset","direct-00","--replicas=2","-n",NS)
        expected[name]=[(3,3,"nginx:latest")];direct["direct-00"]=2
        inv,elapsed=await_inventory(primary,expected,direct)
        require(old_ids.issubset(inv["deployments"][name][0]["pods"]),"scale-up replaced prior Pod")
        grown=set(inv["deployments"][name][0]["pods"])
        report["stages"]["scale_up"]={"convergence_ms":elapsed,"total_wall_ms":round((time.monotonic()-t0)*1000,3)}
        stage="scale-down-fallback"
        primary.kc("scale","deployment",name,"--replicas=1","-n",NS);expected[name]=[(1,1,"nginx:latest")]
        inv,elapsed=await_inventory(primary,expected,direct)
        require(set(inv["deployments"][name][0]["pods"]).issubset(grown),"scale-down unexpectedly recreated retained Pod")
        report["stages"]["scale_down"]={"convergence_ms":elapsed}
        stage="recreate-fallback"
        old_set=inv["deployments"][name][0]["uid"];old_pods=set(inv["deployments"][name][0]["pods"])
        patch={"spec":{"template":{"spec":{"containers":[{"name":"nginx","image":"nginx:1.29"}]}}}}
        primary.kc("patch","deployment",name,"--type=merge","-p",json.dumps(patch),"-n",NS)
        expected[name]=[(1,1,"nginx:1.29")]
        inv,elapsed=await_inventory(primary,expected,direct)
        require(inv["deployments"][name][0]["uid"]!=old_set and not old_pods.intersection(inv["deployments"][name][0]["pods"]),
                "Recreate retained old ReplicaSet/Pod identity")
        report["stages"]["recreate"]={"convergence_ms":elapsed}
        stage="rolling-fallback"
        # Actual Pending-only rolling state: no replacement counted Ready.
        rolling="rolling"
        api(primary,"POST",f"/apis/apps/v1/namespaces/{NS}/deployments",body(rolling,1,"RollingUpdate"),201)
        expected[rolling]=[(1,1,"nginx:latest")]
        inv,_=await_inventory(primary,expected,direct)
        old_set=inv["deployments"][rolling][0]["uid"]
        primary.kc("patch","deployment",rolling,"--type=merge","-p",json.dumps(patch),"-n",NS)
        expected[rolling]=[(1,1,"nginx:latest"),(1,1,"nginx:1.29")]
        inv,elapsed=await_inventory(primary,expected,direct)
        require(any(s["uid"]==old_set for s in inv["deployments"][rolling]),"old Pending rolling set removed prematurely")
        report["stages"]["rolling"]={"convergence_ms":elapsed,"old_set_preserved":True}
        stage="owner-deletion-fallback"
        primary.kc("delete","deployment",name,"-n",NS);del expected[name]
        primary.kc("delete","deployment",rolling,"-n",NS);del expected[rolling]
        inv,elapsed=await_inventory(primary,expected,direct)
        require(owner(cluster)==initial_owner,"actual control-plane owner moved unexpectedly")
        code,raw=primary.req("GET","/leaderz",leader_probe=True,timeout=5)
        require(code==200 and raw.strip()==b"ok","final active leader proof unavailable")
        report["stages"]["owner_deletion"]={"convergence_ms":elapsed,"exact_cascade":True}
        report["unchanged_leased_owner"]=True;report["qualification_passed"]=True
        trace_cutoff=time.monotonic_ns()
        return report
    except Exception as exc:
        trace_cutoff=time.monotonic_ns()
        # Never include raw responses, command details, paths or credentials.
        report["failed_stage"]=stage;report["failure_type"]=type(exc).__name__
        fixed_failures={
            'API-only fixture invented actual runtime readiness/placement',
            'HA instance exited before liveness',
            'HA instance liveness deadline exceeded',
            'Pod owner mismatch',
            'Recreate retained old ReplicaSet/Pod identity',
            'ReplicaSet owner name mismatch',
            'actual control-plane owner moved unexpectedly',
            'actual controller metrics absent or invalid',
            'actual desired inventory did not converge within fixed deadline',
            'actual host runtime refused',
            'actual idle controller/reads not fully qualified',
            'duplicate actual Pod identity',
            'duplicate actual identity',
            'explicit disposable HA fixture required',
            'final active leader proof unavailable',
            'idle ordinary Deployment inventory changed',
            'initial owner missing',
            'no latency samples',
            'normal workload profile not qualified',
            'old Pending rolling set removed prematurely',
            'owned fixture listener survived',
            'profile selection marker mismatched',
            'scale-down unexpectedly recreated retained Pod',
            'scale-up replaced prior Pod',
            'unexpected direct Pod in this fixture',
            'unexpected duplicate controller owner',
        }
        if isinstance(exc,ApiFailure):report["failure"]=str(exc)
        elif isinstance(exc,AssertionError):
            report["failure"]=str(exc) if str(exc) in fixed_failures else "assertion failed; details withheld"
        if isinstance(exc,ApiFailure):report["api_failure"]=exc.evidence
        if isinstance(exc,subprocess.CalledProcessError):report["command_exit_code"]=exc.returncode
        if primary is not None and initial_owner is not None:
            report["observed_after_failure"]=after_failure(primary,cluster,initial_owner)
        if stage=="start-active" and primary is not None and primary.process is not None:
            rc=primary.process.poll()
            if rc is not None:
                report["startup_exit_code"]=rc
                known=(("HA API policy not provisioned or locally changed","shared-policy-not-provisioned"),
                       ("Invalid loopback port","invalid-loopback-port"),
                       ("HA requires an existing private state directory","private-state-directory-required"),
                       ("blood failure: std.sys.IoError","native-io-error"),
                       ("API process exited unexpectedly","api-child-exited"))
                file=primary.work/"server.log"
                log=file.read_text(errors="replace") if file.is_file() else ""
                report["startup_failure_reason"]=next((label for message,label in known if message in log),"unclassified")
        return report
    finally:
        if FAMILY_PROFILE and primary is not None and trace is not None and trace_floor and trace_cutoff:
            try:
                report["family_trace_whole_profile"]=family_summary(primary,trace,trace_floor,trace_floor,trace_cutoff,layout)
                if report["qualification_passed"] and (not report["family_trace_whole_profile"]["valid"] or
                        report["family_trace_whole_profile"]["completed_spans"]==0):
                    report["qualification_passed"]=False;report["failed_stage"]="family-trace-invalid"
            except Exception:
                report["family_trace_whole_profile"]={"valid":False,"unavailable":True}
                if report["qualification_passed"]:
                    report["qualification_passed"]=False;report["failed_stage"]="family-trace-unavailable"
        if primary is not None:primary.stop()
        cluster.cleanup()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2)
                require(probe.connect_ex(("127.0.0.1",port))!=0,"owned fixture listener survived")


def main():
    global WORKLOAD,DEP_COUNT,DIRECT_COUNT,FAMILY_PROFILE
    parser=argparse.ArgumentParser()
    parser.add_argument("--layout",choices=("records-v1","snapshot-v2"),required=True)
    parser.add_argument("--mode",choices=("both","off","on"),default="both")
    parser.add_argument("--workload",choices=("large","small"),default="large",
                        help="small is a separate matched 2+2 normal profile, not qualification of large 8+8")
    parser.add_argument("--family-ladder",action="store_true",
                        help="instrumented sequential 2,4,8 matched profiles; stop larger sizes on first incomplete pair")
    args=parser.parse_args()
    FAMILY_PROFILE=args.family_ladder
    if FAMILY_PROFILE:require(args.mode=="both","family ladder requires paired off/on mode")
    WORKLOAD=args.workload
    DEP_COUNT=DIRECT_COUNT=2 if WORKLOAD=="small" else 8
    require(os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1","explicit disposable HA fixture required")
    require(not Path("/run/bloodk8s/containerd.sock").exists() and not Path("/run/bloodk8s/containerd.sock").is_symlink(),"actual host runtime refused")
    os.umask(0o077)
    modes=(False,True) if args.mode=="both" else (args.mode=="on",)
    base=Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/indexed-ordinary-tmp"))
    base.mkdir(mode=0o700,parents=True,exist_ok=True)
    reports=[]
    sizes=(("small",2),("medium",4),("large",8)) if FAMILY_PROFILE else ((WORKLOAD,DEP_COUNT),)
    for profile,size in sizes:
        WORKLOAD=profile;DEP_COUNT=DIRECT_COUNT=size
        pair=[]
        for enabled in modes:
            with tempfile.TemporaryDirectory(prefix="ordinary-",dir=base) as tmp:
                work=Path(tmp);(work/"etcd").mkdir(mode=0o700)
                report=case(work,args.layout,enabled)
                report["binary_sha256"]=hashlib.file_digest((ROOT/"bin/bloodk8s").open("rb"),"sha256").hexdigest()
                reports.append(report);pair.append(report)
                print(json.dumps(report,sort_keys=True),flush=True)
        # Each failed mode stops its own case on the first failure. We retain
        # its matched partner at this size, but never progress to a larger size.
        if FAMILY_PROFILE and not all(r["qualification_passed"] for r in pair):break
    require(all(r["qualification_passed"] for r in reports),"normal workload profile not qualified")
    if FAMILY_PROFILE:require(len(reports)==6,"family ladder did not reach all three matched sizes")


if __name__=="__main__":main()
