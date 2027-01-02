#!/usr/bin/env python3
"""Read-only observation plus two real direct CRI RunPodSandbox calls in an isolated test VM."""
import contextlib
from collections import Counter
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import runpy
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
COMMON = runpy.run_path(str(ROOT/"tests/e2e/containerd-sigkill.py"))
GUEST = runpy.run_path(str(ROOT/"tests/e2e/host-power-loss-guest.py"))
INTEGRITY = runpy.run_path(str(ROOT/"tests/e2e/cri-image-integrity.py"))
SYNCFS = runpy.run_path(str(ROOT/"tests/e2e/cri-syncfs-fixture.py"))
require,run,document=(COMMON[k] for k in ("require","run","document"))
RECEIPTS,IPAM,GUARD,ENDPOINT=(COMMON[k] for k in ("RECEIPTS","IPAM","GUARD","ENDPOINT"))
CID=COMMON["CID"]
PAUSE_IMAGE="registry.k8s.io/pause:3.10"
TARGET="bloodk8s-cri-only-test.target"
MARKER=Path("/var/lib/bloodk8s/cri-only-power-loss-fixture")
UNITS=("bloodk8s-network.service","bloodk8s-containerd.service",TARGET)


def cri(*args):
    return run("crictl","--timeout","8s","--runtime-endpoint",ENDPOINT,
               "--image-endpoint",ENDPOINT,*args,timeout=15)


def forbidden_absent():
    # No Blood API/worker/TLS programs or service units are installed in this
    # diagnostic, and no API ports may listen. Recheck before/after both Run.
    for name in ("bloodk8s-api.service","bloodk8s-dns.service","bloodk8s-worker.service","bloodk8s.target"):
        # A not-found unit can return nonzero depending on systemd version;
        # require the actual LoadState output, never a generic command failure.
        absent=subprocess.run(["systemctl","show",name,"-p","LoadState","--value"],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
        require(not (Path("/etc/systemd/system")/name).exists()
                and absent.stdout.strip()==b"not-found","unexpected Blood service installed")
    require(not (ROOT/"bin").exists(),"unexpected native binaries")
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():continue
        try:comm=(path/"comm").read_text().strip()
        except OSError:continue
        require(comm not in ("bloodk8s","bloodk8s-worker","blood-cri","blood-tls"),"unexpected native process")
    lines=run("ss","-H","-ltn",timeout=5).decode().splitlines()
    for line in lines:
        fields=line.split()
        if len(fields)>=4:
            require(fields[3].rsplit(":",1)[-1] not in ("6443","8080"),"unexpected API port listener")
    return True


def scope():
    require(os.geteuid()==0 and os.uname().sysname=="Linux" and os.uname().machine=="x86_64"
            and os.environ.get("BLOODK8S_CRI_ONLY_POWER_LOSS_GUEST")=="1",
            "refusing non-disposable CRI diagnostic")
    require(COMMON["private_file"](MARKER)==b"bloodk8s-cri-only-power-loss-v1\n","missing guest fixture marker")
    require(Path("/proc/1/comm").read_text().strip()=="systemd"
            and ROOT.is_relative_to(Path("/opt/bloodk8s/releases")),"not dedicated installed guest")
    require(run("systemctl","is-enabled",TARGET,timeout=5).strip()==b"enabled","fixture target not enabled")
    require(run("bash",str(ROOT/"scripts/guarded-mode.sh"),"check",timeout=5).strip()==b"guarded","guarded CNI not installed")
    forbidden_absent()
    return GUEST["boot_identity"]()


def ready_runtime():
    require(all(run("systemctl","is-active",unit,timeout=8).strip()==b"active" for unit in UNITS),"dedicated CRI units not active")
    require(run("bash",str(ROOT/"scripts/setup-runtime.sh"),"cri-check",timeout=15)==b"","dedicated CRI readiness unavailable")
    fd=GUEST["owned_systemd_containerd"]()
    os.close(fd)
    version=cri("version").decode()
    require(re.search(r"(?m)^RuntimeVersion:\s*v?2\.4\.2\s*$",version)
            and re.search(r"(?m)^RuntimeApiVersion:\s*v1\s*$",version)
            and re.search(rb"(?m)^runc version 1\.3\.4\s*$",run("/usr/local/bin/runc","--version")),
            "unexpected pinned runtime version")
    return hashlib.sha256(COMMON["private_file"](COMMON["CONFIG"])).hexdigest()


def wait_runtime():
    deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        try:return ready_runtime()
        except (AssertionError,OSError,subprocess.SubprocessError):time.sleep(1)
    raise AssertionError("dedicated CRI units/version not ready")


def all_sandboxes():
    return document(cri("pods","-o","json")).get("items") or []


def command_identity(inspected,sid):
    status=inspected["status"]
    require(status.get("id")==sid,"unexpected inspect sandbox identity")
    info=inspected.get("info") or {}
    if isinstance(info.get("info"),str):info=json.loads(info["info"])
    elif isinstance(info.get("info"),dict):info=info["info"]
    spec=info.get("runtimeSpec") or {}
    require(spec.get("process",{}).get("args")==["/pause"]
            and info.get("runtimeType")=="io.containerd.runc.v2"
            and info.get("image")=="registry.k8s.io/pause:3.10","actual CRI pause OCI identity differs")
    return status,info


def new_sandbox(label):
    require(label in ("before-cut","after-cut","after-restart"),"unknown diagnostic sandbox")
    uid="bloodk8s-cri-only-"+label+"-20270102"
    name="cri-only-"+label
    # Match the local native sandbox config shape without invoking any native
    # scheduler/API/controller; labels are explicitly separate from API ownership.
    config={
        "metadata":{"name":name,"namespace":"diagnostic","uid":uid,"attempt":0},
        "hostname":name,
        "labels":{"bloodk8s.io/runtime-only-repro":"true","io.kubernetes.pod.uid":uid,
                  "io.kubernetes.pod.name":name,"io.kubernetes.pod.namespace":"diagnostic"},
        "log_directory":"/var/log/bloodk8s/"+uid,
        "dns_config":{"servers":["10.244.0.1"],"searches":["diagnostic.svc.cluster.local","svc.cluster.local","cluster.local"],"options":["ndots:5"]},
        "linux":{"security_context":{"namespace_options":{"network":0,"pid":1,"ipc":0}}},
    }
    # CRI enum NamespaceMode POD=0, CONTAINER=1. Actual standard crictl
    # uses numeric protobuf JSON, no shell execution within the sandbox.
    Path(config["log_directory"]).mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w",prefix="cri-only-config-",dir="/run/bloodk8s") as stream:
        os.fchmod(stream.fileno(),0o600)
        json.dump(config,stream);stream.flush()
        sid=cri("runp",stream.name).decode().strip()
    require(CID.fullmatch(sid),"invalid actual direct CRI RunPodSandbox response")
    return sid,uid


def probe(sid,uid):
    status,info=command_identity(document(cri("inspectp",sid)),sid)
    require(status["metadata"]["uid"]==uid and status["labels"]["io.kubernetes.pod.uid"]==uid,
            "unexpected direct CRI UID")
    ip=status.get("network",{}).get("ip","")
    require(ipaddress.IPv4Address(ip) in ipaddress.IPv4Network("10.244.0.0/24"),"sandbox lacks actual IP")
    run("python3",str(GUARD),"--verify-receipt",str(RECEIPTS),sid,ip,timeout=15)
    proof=document(COMMON["private_file"](RECEIPTS/(sid+".json")))
    require(proof.get("config",{}).get("durableIPAM") is True,"actual durable IPAM guard receipt absent")
    require(COMMON["private_file"](IPAM/ip)==(sid+"\r\neth0").encode(),"exact IPAM owner absent")
    ready=status["state"]=="SANDBOX_READY"
    if ready:
        proc=COMMON["process_identity"](info.get("pid"),sid)
        require(proc[0]>1 and proc[1]>0,"missing actual pause task")
    else:
        require(status["state"]=="SANDBOX_NOTREADY","unknown actual direct CRI state")
        proc=None
    return {"ready":ready,"actualProcess":proc is not None,"namespaceOpen":info.get("netNamespaceClosed") is False,
            "actualGuardAndIpam":True,"process":proc}


def observe(sid,uid,seconds):
    deadline=time.monotonic()+seconds
    count=0
    all_ready=True
    stable_process=None
    final=None
    while time.monotonic()<deadline:
        proof=probe(sid,uid)
        if proof["ready"]:
            if stable_process is None:stable_process=proof["process"]
            require(proof["process"]==stable_process,"actual pause PID identity changed")
        else:all_ready=False
        count+=1;final=proof
        time.sleep(1)
    require(count>0 and final is not None,"no actual pause observation")
    return {"allObservationsReady":all_ready,"samples":count,
            "finalReady":final["ready"],"actualFinalProcess":final["actualProcess"],
            "finalNamespaceOpen":final["namespaceOpen"],"actualExactGuardIpam":final["actualGuardAndIpam"]}


ERROR_CLASSES=frozenset(("AssertionError","AttributeError","CalledProcessError","FileNotFoundError",
    "IndexError","JSONDecodeError","KeyError","NameError","OSError","PermissionError","ProcessLookupError",
    "TimeoutExpired","TypeError","ValueError","AddressValueError","OverflowError"))

def category(exc):
    name=type(exc).__name__
    return name if name in ERROR_CLASSES else "other"


def post_probe(sid,uid):
    # Read actual list, inspect/process and actual guard independently. A
    # disappeared task never turns Ready, and one failed read cannot erase
    # other observations or the earlier successful direct Run return.
    result={"listState":"unavailable","inspectState":"unavailable","process":"unavailable","guard":"unavailable"}
    try:
        matches=[s for s in all_sandboxes() if s.get("id")==sid]
        if not matches:result["listState"]="absent"
        elif len(matches)==1:
            s=matches[0]
            require(s.get("metadata",{}).get("uid")==uid and s.get("labels",{}).get("io.kubernetes.pod.uid")==uid,
                    "unexpected exact returned sandbox label")
            state=s.get("state")
            require(state in ("SANDBOX_READY","SANDBOX_NOTREADY"),"unrecognized actual sandbox state")
            result["listState"]=state
        else:raise AssertionError("duplicate actual sandbox")
    except Exception as exc:result["listError"]=category(exc)
    try:
        status,info=command_identity(document(cri("inspectp",sid)),sid)
        require(status.get("metadata",{}).get("uid")==uid and status.get("labels",{}).get("io.kubernetes.pod.uid")==uid,
                "unexpected inspect UID")
        state=status.get("state")
        require(state in ("SANDBOX_READY","SANDBOX_NOTREADY"),"unrecognized actual inspect state")
        result["inspectState"]=state
        if state=="SANDBOX_READY":
            try:
                proc=COMMON["process_identity"](info.get("pid"),sid)
                require(proc[0]>1 and proc[1]>0,"actual pause process absent")
                result["process"]="owned"
                result["privateProcessIdentity"]=proc
            except Exception as exc:result["processError"]=category(exc)
        else:result["process"]="not-ready"
    except Exception as exc:result["inspectError"]=category(exc)
    try:
        proof=document(COMMON["private_file"](RECEIPTS/(sid+".json")))
        require(proof.get("containerID")==sid and proof.get("config",{}).get("durableIPAM") is True,
                "actual receipt identity unavailable")
        ip=proof["binding"]["ip"]
        require(ipaddress.IPv4Address(ip) in ipaddress.IPv4Network("10.244.0.0/24"),"sandbox receipt IP invalid")
        require(COMMON["private_file"](IPAM/ip)==(sid+"\r\neth0").encode(),"exact IPAM owner unavailable")
        run("python3",str(GUARD),"--verify-receipt",str(RECEIPTS),sid,ip,timeout=15)
        result["guard"]="ok"
    except Exception as exc:result["guardError"]=category(exc)
    return result


def observe_post(sid,uid,seconds):
    deadline=time.monotonic()+seconds
    samples=[]
    while time.monotonic()<deadline:
        samples.append(post_probe(sid,uid))
        time.sleep(1)
    require(samples,"no actual post-cut CRI samples")
    final=samples[-1]
    all_ready=all(s["listState"]==s["inspectState"]=="SANDBOX_READY" and s["process"]=="owned" and s["guard"]=="ok" for s in samples)
    processes={tuple(s["privateProcessIdentity"]) for s in samples if "privateProcessIdentity" in s}
    return {"samples":len(samples),"allObservationsReady":all_ready and len(processes)==1,
            "finalReady":True if final["listState"]==final["inspectState"]=="SANDBOX_READY" else
                         False if final["listState"] in ("absent","SANDBOX_NOTREADY") or final["inspectState"]=="SANDBOX_NOTREADY" else None,
            "actualFinalProcess":final["process"]=="owned","actualExactGuardIpam":final["guard"]=="ok",
            "actualNotReadyOrAbsentSamples":sum(s["listState"] in ("absent","SANDBOX_NOTREADY") or s["inspectState"]=="SANDBOX_NOTREADY" for s in samples),
            "actualGuardIpamSuccessfulSamples":sum(s["guard"]=="ok" for s in samples),
            "listStates":dict(Counter(s["listState"] for s in samples)),
            "inspectStates":dict(Counter(s["inspectState"] for s in samples)),
            "fixedProbeErrorCounts":dict(Counter(k+":"+s[k] for s in samples
                for k in ("listError","inspectError","guardError","processError") if k in s))}


def runtime_context():
    # Fixed nonsecret environment keys only, hash values inside this wholly
    # synthetic guest and never publish environment or PID. The peer check
    # binds the observation to the actual dedicated daemon.
    fd=GUEST["owned_systemd_containerd"]()
    try:
        pid=int(run("systemctl","show","bloodk8s-containerd.service","-p","MainPID","--value",timeout=5))
        require(pid>1 and not select.select([fd],[],[],0)[0],"dedicated daemon changed")
        proc=Path("/proc")/str(pid)
        keys={b"PATH",b"HOME",b"LANG",b"USER",b"LOGNAME",b"XDG_RUNTIME_DIR",b"NOTIFY_SOCKET",
              b"CONTAINERD_ADDRESS",b"CONTAINERD_NAMESPACE"}
        selected=sorted(value for value in (proc/"environ").read_bytes().split(b"\0")
                        if value.partition(b"=")[0] in keys)
        cgroup=(proc/"cgroup").read_text()
        require(not select.select([fd],[],[],0)[0],"dedicated daemon changed")
        return {"fixedEnvironmentDigest":hashlib.sha256(b"\0".join(selected)).hexdigest(),
                "actualDedicatedSystemdCgroup":"/system.slice/bloodk8s-containerd.service" in cgroup}
    finally:os.close(fd)


def untouched_inventory_counts():
    # Counts only, no removals. The runtime itself may naturally reconcile
    # its own metadata during restart, which is reported, never overwritten.
    result={"sandboxCount":len(all_sandboxes()),"receiptCount":len(COMMON["receipt_rows"]()),
            "vethCount":len(COMMON["bridge_ports"]())}
    if IPAM.is_dir():
        result["ipamOwnerCount"]=len(COMMON["allocations"]())
    else:result["ipamOwnerCount"]=0
    require(not (document(cri("ps","-a","-o","json")).get("containers") or []),"unexpected application containers")
    return result


def require_exact_empty_inventory():
    counts=untouched_inventory_counts()
    require(set(counts)=={"sandboxCount","receiptCount","vethCount","ipamOwnerCount"}
            and all(value==0 for value in counts.values()),"empty-runtime trial contains previous sandbox/network state")
    return counts


def exact_cached_pause_image():
    # Read-only CRI image identity; no fallback pull/recreate after the cut.
    status=document(cri("inspecti",PAUSE_IMAGE))["status"]
    image_id=status.get("id")
    tags=status.get("repoTags") or []
    # Pinned crictl v1.32.0 uses protojson: uint64 is a decimal string.
    size=status.get("size")
    require(isinstance(size,str) and re.fullmatch(r"[1-9][0-9]{0,19}",size)
            and int(size)<2**64,"invalid actual cached-image uint64 size")
    digests=sorted(d for d in (status.get("repoDigests") or [])
                   if isinstance(d,str) and re.fullmatch(r"registry\.k8s\.io/pause@sha256:[a-f0-9]{64}",d))
    require(isinstance(image_id,str) and re.fullmatch(r"sha256:[a-f0-9]{64}",image_id)
            and PAUSE_IMAGE in tags and len(digests)==1,
            "exact cached pause image identity unavailable")
    return {"imageId":image_id,"repoDigest":digests[0],"imageBytes":int(size)}


def require_same_cached_pause_image(expected):
    actual=exact_cached_pause_image()
    require(isinstance(expected,dict) and set(expected)==set(actual)
            and type(expected.get("imageBytes")) is int and expected==actual,
            "exact prior cached pause image identity changed before Run")
    return actual


def post_cut_integrity(body):
    require(isinstance(body,dict) and set(body)=={"image","preCutIntegrity"}
            and isinstance(body["preCutIntegrity"],dict) and body["preCutIntegrity"].get("verified") is True,
            "missing exact pre-cut integrity proof")
    image=require_same_cached_pause_image(body["image"])
    current=INTEGRITY["verify_pause"](image)
    if current.get("verified") is True and current!=body["preCutIntegrity"]:
        return image,{"verified":False,"failureStage":"pre-post-integrity","failureClass":"unavailable"}
    return image,current


def restart_exact_runtime(body,boot,config):
    require(isinstance(body,dict) and set(body)=={"sandboxId","uid"} and CID.fullmatch(body["sandboxId"])
            and body["uid"]=="bloodk8s-cri-only-after-cut-20270102","invalid exact failed direct reference")
    observed=post_probe(body["sandboxId"],body["uid"])
    require(observed["listState"]=="SANDBOX_NOTREADY" and observed["guard"]=="ok"
            and observed["inspectState"]!="SANDBOX_READY" and observed["process"]!="owned",
            "refuse restart without previously classified exact failed direct sandbox")
    before=untouched_inventory_counts()
    before_context=runtime_context()
    old_fd=GUEST["owned_systemd_containerd"]()
    try:
        old_pid=int(run("systemctl","show","bloodk8s-containerd.service","-p","MainPID","--value",timeout=5))
        require(old_pid>1 and not select.select([old_fd],[],[],0)[0],"old dedicated runtime unavailable")
        # Only this known fixture-owned systemd unit. No other service,
        # sandbox, CNI/IPAM/namespace or persistent path is removed.
        print("CRI-ONLY STAGE: restart-dedicated-daemon",flush=True)
        run("systemctl","restart","bloodk8s-containerd.service",timeout=90)
        require(select.select([old_fd],[],[],10)[0],"old actual dedicated daemon still alive")
        require(wait_runtime()==config and GUEST["boot_identity"]()==boot,"restart changed persistent config/boot")
        new_fd=GUEST["owned_systemd_containerd"]()
        try:
            new_pid=int(run("systemctl","show","bloodk8s-containerd.service","-p","MainPID","--value",timeout=5))
            require(new_pid!=old_pid and not select.select([new_fd],[],[],0)[0],
                    "new exact dedicated daemon not established")
        finally:os.close(new_fd)
        require(forbidden_absent(),"unexpected Blood API after restart")
        return {"actualNewDedicatedDaemonSameBootConfig":True,"beforeInventory":before,
                "afterInventory":untouched_inventory_counts(),"beforeRuntimeContext":before_context,
                "afterRuntimeContext":runtime_context()}
    finally:os.close(old_fd)


def main():
    require(len(sys.argv)==2 and sys.argv[1] in ("before-cut","before-empty","before-image","before-integrity","after-create","after-empty-create","after-image-create","after-integrity-create","after-observe",
                                               "restart-runtime","after-restart-create"),"invalid direct CRI phase")
    phase=sys.argv[1]
    print("CRI-ONLY STAGE: scope",file=sys.stderr,flush=True)
    boot=scope()
    with contextlib.redirect_stdout(sys.stderr):
        print("CRI-ONLY STAGE: runtime",flush=True)
        config=wait_runtime()
        context=runtime_context()
        syncfs=SYNCFS["actual_syncfs_proof"]() if SYNCFS["SYNC_MARKER"].exists() else None
        if phase=="restart-runtime":
            result={"boot":boot,"dedicatedRuntimeConfigSha256":config,
                    "runtimeContext":context,"nativeApiNeverInstalledAndAbsent":True,
                    "restart":restart_exact_runtime(json.load(sys.stdin),boot,config)}
        elif phase=="after-observe":
            body=json.load(sys.stdin)
            require(isinstance(body,dict) and set(body)=={"sandboxId","uid"} and CID.fullmatch(body["sandboxId"])
                    and body["uid"] in ("bloodk8s-cri-only-after-cut-20270102","bloodk8s-cri-only-after-restart-20270102"),
                    "invalid exact returned sandbox reference")
            sid,uid=body["sandboxId"],body["uid"]
            print("CRI-ONLY STAGE: observe",flush=True)
            observed=observe_post(sid,uid,30)
            require(forbidden_absent(),"unexpected native API")
            result={"boot":boot,"dedicatedRuntimeConfigSha256":config,"sandboxId":sid,
                    "observed":observed,"nativeApiNeverInstalledAndAbsent":True}
        else:
            print("CRI-ONLY STAGE: old-inventory",flush=True)
            before=all_sandboxes()
            if phase in ("before-empty","before-image","before-integrity"):
                counts=require_exact_empty_inventory()
                cached_image=None
                if phase in ("before-image","before-integrity"):
                    # Only the approved public pause image, before fault injection;
                    # no sandbox or task is created and no explicit fsync after pull.
                    require(not (document(cri("images","-o","json")).get("images") or []),"unexpected initial image cache")
                    print("CRI-ONLY STAGE: pull-pause-image",flush=True)
                    run("crictl","--timeout","90s","--runtime-endpoint",ENDPOINT,"--image-endpoint",ENDPOINT,
                        "pull",PAUSE_IMAGE,timeout=120)
                    cached_image=exact_cached_pause_image()
                    counts=require_exact_empty_inventory()
                    require(forbidden_absent(),"unexpected native API")
                result={"boot":boot,"dedicatedRuntimeConfigSha256":config,"nativeApiNeverInstalledAndAbsent":True,
                        "actualInitialEmptyInventory":counts}
                if cached_image is not None:result["actualCachedPauseImage"]=cached_image
                if phase=="before-integrity":
                    print("CRI-ONLY STAGE: image-integrity",flush=True)
                    result["actualPreCutImageIntegrity"]=INTEGRITY["verify_pause"](cached_image)
                    result["actualInitialEmptyInventory"]=require_exact_empty_inventory()
            elif phase=="before-cut":
                require(not before and not COMMON["receipt_rows"]() and not COMMON["bridge_ports"](),"direct runtime not fresh")
                require(not IPAM.exists() or not COMMON["allocations"](),"initial IPAM not empty")
                sid,uid=new_sandbox("before-cut")
                print("CRI-ONLY STAGE: initial-observe",flush=True)
                observed=observe(sid,uid,15)
                require(observed["allObservationsReady"] and observed["actualFinalProcess"],"initial direct pause unstable")
                require(not (document(cri("ps","-a","-o","json")).get("containers") or []),"unexpected application containers")
                require(forbidden_absent(),"unexpected native API")
                result={"boot":boot,"dedicatedRuntimeConfigSha256":config,"sandboxId":sid,
                        "observed":observed,"nativeApiNeverInstalledAndAbsent":True,
                        "actualOldSandboxCountBeforeRun":len(before)}
            else:
                # Do not touch old metadata/IPAM. Return exact new ID
                # immediately after actual Run; subsequent probe is separate.
                require(len(before)<=8,"unexpected direct runtime inventory")
                cached_image=None
                integrity=None
                if phase=="after-image-create":
                    cached_image=require_same_cached_pause_image(json.load(sys.stdin))
                elif phase=="after-integrity-create":
                    print("CRI-ONLY STAGE: image-integrity",flush=True)
                    cached_image,integrity=post_cut_integrity(json.load(sys.stdin))
                empty_counts=require_exact_empty_inventory() if phase in ("after-empty-create","after-image-create","after-integrity-create") else None
                result={"boot":boot,"dedicatedRuntimeConfigSha256":config,
                        "nativeApiNeverInstalledAndAbsent":forbidden_absent(),"actualOldSandboxCountBeforeRun":len(before)}
                if integrity is not None:result["actualPostCutImageIntegrity"]=integrity
                if integrity is None or integrity["verified"] is True:
                    print("CRI-ONLY STAGE: direct-runp",flush=True)
                    sid,uid=new_sandbox("after-restart" if phase=="after-restart-create" else "after-cut")
                    result.update(sandboxId=sid,uid=uid)
                else:result["directRunWithheldForIntegrity"]=True
                if empty_counts is not None:result["actualPostCutEmptyInventoryBeforeRun"]=empty_counts
                if cached_image is not None:result["actualCachedPauseImageBeforeRun"]=cached_image
        result.setdefault("runtimeContext",context)
        if syncfs is not None:result["actualSyncfsConfigProof"]=syncfs
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    main()
