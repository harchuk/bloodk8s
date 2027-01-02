#!/usr/bin/env python3
"""Guest-only phase helper for actual persistent-disk KVM power-loss acceptance."""
import contextlib
from datetime import datetime
from collections import Counter
import http.client
import ipaddress
import hashlib
import json
import os
from pathlib import Path
import runpy
import re
import signal
import socket
import stat
import select
import tomllib
import struct
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
COMMON = runpy.run_path(str(ROOT / "tests/e2e/containerd-sigkill.py"))
Fixture = COMMON["Fixture"]
require, run, document = (COMMON[k] for k in ("require", "run", "document"))
private_file = COMMON["private_file"]
process_alive, allocations, receipt_rows, bridge_ports = (COMMON[k] for k in
    ("process_alive", "allocations", "receipt_rows", "bridge_ports"))
STATE = Path("/var/lib/bloodk8s/control-plane")
ENDPOINT = COMMON["ENDPOINT"]
IMAGE = COMMON["IMAGE"]
MARKER = COMMON["MARKER"]
UNITS = ("bloodk8s.target", "bloodk8s-network.service", "bloodk8s-containerd.service",
         "bloodk8s-dns.service", "bloodk8s-api.service")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def boot_identity():
    return {
        "bootID": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "machineIdDigest": hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest(),
        "rootFilesystemUUID": run("findmnt", "-n", "-o", "UUID", "/").decode().strip(),
    }


def guest_scope():
    require(os.geteuid() == 0 and os.uname().sysname == "Linux" and os.uname().machine == "x86_64"
            and os.environ.get("BLOODK8S_HOST_POWER_LOSS_GUEST") == "1",
            "refusing non-disposable guest")
    stamp = Path("/var/lib/bloodk8s/power-loss-fixture")
    mode = stamp.lstat()
    require(stat.S_ISREG(mode.st_mode) and mode.st_uid == 0 and mode.st_nlink == 1
            and stat.S_IMODE(mode.st_mode) == 0o600 and stamp.read_text().strip() == "bloodk8s-host-power-loss-v1",
            "missing private fixture marker")
    require(Path("/proc/1/comm").read_text().strip() == "systemd" and
            ROOT.is_relative_to(Path("/opt/bloodk8s/releases")), "not fixture's installed systemd release")
    require(run("bash", str(ROOT / "scripts/guarded-mode.sh"), "check").strip() == b"guarded",
            "guarded runtime activation missing")
    require(run("systemctl", "is-enabled", "bloodk8s.target").strip() == b"enabled", "persistent target not enabled")
    identity = boot_identity()
    require(identity["bootID"] and identity["rootFilesystemUUID"], "unverified guest kernel/root filesystem")
    return identity


def make_fixture():
    fixture = Fixture(STATE, Path("/var/lib/bloodk8s"))
    fixture.env["KUBECONFIG"] = str(STATE / "power-loss-kubeconfig")
    return fixture


def init_kubeconfig(f):
    path = Path(f.env["KUBECONFIG"])
    require(not path.exists() and not path.is_symlink(), "preexisting fixture kubeconfig")
    with path.open("xb") as target:
        os.fchmod(target.fileno(), 0o600)
        target.write(run("bash", str(ROOT / "scripts/kubeconfig.sh"), env=f.env))
        # Fixture-generated client configuration is not cluster state. Make
        # it durable during initial provisioning, before workloads or ACKs.
        target.flush()
        os.fsync(target.fileno())
    directory = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    conf = document(f.kube("config", "view", "--raw", "-o", "json"))
    require(len(conf["clusters"]) == 1 and conf["clusters"][0]["cluster"]["server"] == "https://127.0.0.1:6443",
            "refusing non-local kubeconfig")


def wait_systemd(f):
    def active():
        return all(run("systemctl", "is-active", name, timeout=10).strip() == b"active" for name in UNITS)
    f.wait(120, "persistent systemd target and all exact units active", active)
    f.wait(120, "actual HTTPS/API, dedicated CRI and CoreDNS ready",
           lambda: run("bash", str(ROOT / "scripts/systemd-health.sh"), "ready", timeout=15).endswith(b"verified\n"))
    f.wait(90, "Node observed Ready with runtime reachable", f.ready_node)


# Diagnostic only. Every returned value is a count, fixed status or boolean;
# do not export journal text, adapter errors, credentials or arbitrary bodies.
READINESS_FIELDS = ("store", "cycle", "node", "controller", "kubelet", "dataplane", "dns")
READINESS_STATES = ("ok", "unavailable", "not-observed", "unknown", "stale", "failed",
                    "completed-with-errors", "not-ready", "stale-sync", "not-synchronized", "skipped")
GUARD_ERRORS = ("missing or host network namespace", "refusing command in host network namespace",
                "sandbox namespace identity changed", "reciprocal veth identity", "host-mac-mismatch",
                "actual MAC differs", "actual IPv4 differs", "guard receipt address or namespace identity mismatch",
                "observed veth differs from guard receipt", "missing or extra guard filters",
                "No such file or directory", "File exists", "Permission denied")


def fixed_counts(raw, allowed):
    lower = raw.lower()
    return {value: lower.count(value.lower()) for value in allowed}


def test_status(command, *, env=None, timeout=15):
    try:
        return "ok" if subprocess.run(command, env=env, stdout=subprocess.DEVNULL,
               stderr=subprocess.DEVNULL, timeout=timeout).returncode == 0 else "failed"
    except subprocess.TimeoutExpired:
        return "timeout"
    except OSError:
        return "unavailable"


def http_observation(f, path):
    try:
        token = run("bash", "scripts/auth-token.sh", "read", env=f.env).decode().strip()
        context = ssl.create_default_context(cafile=str(STATE / "api.crt"))
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                             urllib.request.HTTPSHandler(context=context))
        req = urllib.request.Request("https://127.0.0.1:6443" + path,
                                     headers={"Authorization": "Bearer " + token})
        try:
            response = opener.open(req, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            raw = response.read(1025)
            code = response.code
        result = {"httpCode": code, "boundedBody": len(raw) <= 1024}
        if path.startswith("/readyz") and len(raw) <= 1024:
            fields = {}
            for line in raw.decode(errors="replace").splitlines():
                key, sep, value = line.partition("=")
                if sep and key in READINESS_FIELDS and value in READINESS_STATES and key not in fields:
                    fields[key] = value
            result["checks"] = fields
        return result
    except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as exc:
        cls = type(exc).__name__
        return {"httpCode": None, "transportUnavailable": True,
                "category": cls if cls in DIAGNOSTIC_CLASSES else "other"}


DIAGNOSTIC_CLASSES = frozenset(("AssertionError", "AttributeError", "BadStatusLine",
    "BrokenPipeError", "CalledProcessError", "ConnectionError", "ConnectionRefusedError",
    "ConnectionResetError", "FileNotFoundError", "HTTPError", "HTTPException", "IncompleteRead",
    "IndexError", "JSONDecodeError", "KeyError", "NameError", "OSError", "PermissionError",
    "ProcessLookupError", "RemoteDisconnected", "RuntimeError", "SSLError", "TimeoutError",
    "TimeoutExpired", "TypeError", "URLError", "ValueError"))

def diagnostic_step(result, name, probe):
    # This exception boundary is exclusively diagnostic: it records no
    # successful oracle and alters no runtime state or acceptance outcome.
    print("DIAGNOSTIC:", name, "begin", flush=True)
    try:
        result[name] = probe()
        print("DIAGNOSTIC:", name, "observed", flush=True)
    except Exception as exc:
        cls = type(exc).__name__
        category = cls if cls in DIAGNOSTIC_CLASSES else "other"
        result[name] = {"probeUnavailable": category}
        print("DIAGNOSTIC:", name, category, flush=True)


def diagnostic_api_json(f, path):
    # Read directly from the same persisted TLS/token identity. This reduces
    # dependence on the fixture kubeconfig after a hard cut. No raw bodies or
    # credentials leave this function.
    token = run("bash","scripts/auth-token.sh","read",env=f.env).decode().strip()
    context = ssl.create_default_context(cafile=str(STATE/"api.crt"))
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),
                                         urllib.request.HTTPSHandler(context=context))
    req = urllib.request.Request("https://127.0.0.1:6443"+path,
                                 headers={"Authorization":"Bearer "+token})
    with opener.open(req,timeout=5) as response:
        raw = response.read(262145)
        require(response.code == 200 and len(raw)<=262144,"bounded actual diagnostic API response unavailable")
        return document(raw)


def diagnostic_node(f):
    node = diagnostic_api_json(f,"/api/v1/nodes/bloodk8s")["status"]["conditions"]
    conditions = {}
    allowed_reasons = ("RuntimeStatusAvailable", "RuntimeStatusUnavailable",
                       "InvalidNodePlacementConfig", "RuntimeAndNetworkReady", "RuntimeOrNetworkNotReady")
    for c in node:
        if c.get("type") in ("Ready", "Bloodk8sRuntimeReachable"):
            conditions[c["type"]] = {"status": c.get("status") if c.get("status") in ("True", "False", "Unknown") else "other",
                                     "reason": c.get("reason") if c.get("reason") in allowed_reasons else "other"}
    return conditions


def diagnostic_pods(f):
    phases = ("Pending", "Running", "Unknown", "Succeeded", "Failed")
    pods = diagnostic_api_json(f,"/api/v1/namespaces/default/pods")["items"]
    values = [(p.get("status") or {}).get("phase") for p in pods
              if p.get("metadata",{}).get("labels",{}).get("fault-fixture")=="containerd-sigkill"]
    return dict(Counter(value if value in phases else "other" for value in values))


def diagnostic_runtime(f):
    sandboxes, containers = f.runtime()
    sb_states = ("SANDBOX_READY", "SANDBOX_NOTREADY")
    c_states = ("CONTAINER_CREATED", "CONTAINER_RUNNING", "CONTAINER_EXITED", "CONTAINER_UNKNOWN")
    result = {"sandboxStates": dict(Counter(s.get("state") if s.get("state") in sb_states else "other" for s in sandboxes)),
              "containerStates": dict(Counter(c.get("state") if c.get("state") in c_states else "other" for c in containers))}
    ids = {s["id"] for s in sandboxes if COMMON["CID"].fullmatch(s.get("id", ""))}
    def inventory():
        receipts = receipt_rows()
        owners = set()
        ipam_counts = Counter()
        if COMMON["IPAM"].is_dir():
            for path in COMMON["IPAM"].iterdir():
                try:
                    ip = ipaddress.IPv4Address(path.name)
                except ValueError:
                    continue
                if ip not in ipaddress.IPv4Network("10.244.0.0/24"):
                    ipam_counts["outsideManagedSubnet"]+=1
                    continue
                try:
                    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                    with os.fdopen(fd,"rb") as source:
                        st=os.fstat(source.fileno())
                        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                                or stat.S_IMODE(st.st_mode)!=0o600):
                            ipam_counts["unsafeFile"]+=1
                            continue
                        raw=source.read(257)
                except OSError:
                    ipam_counts["unreadable"]+=1
                    continue
                if not raw:
                    ipam_counts["emptyOwnerFile"]+=1
                elif re.fullmatch(rb"[a-f0-9]{64}\r\neth0",raw):
                    owner=raw.split(b"\r\n",1)[0].decode("ascii")
                    owners.add(owner)
                    ipam_counts["exactOwnerPresent" if owner in ids else "ownerAbsentFromActualSandboxList"]+=1
                else:
                    ipam_counts["malformedOwnerFile"]+=1
        return {"receipts": len(receipts), "ipamOwners": len(owners), "veths": len(bridge_ports()),
                "receiptWithoutActualSandbox": len(receipts - ids),
                "ipamWithoutActualSandbox": len(owners - ids),
                "actualSandboxWithoutReceipt": len(ids - receipts),
                "actualSandboxWithoutIpam": len(ids - owners),
                "ipamFileClasses": dict(ipam_counts)}
    diagnostic_step(result, "runtimeInventory", inventory)
    guard_outcomes = Counter()
    guard_reasons = Counter()
    sandbox_details = Counter()
    try:
        pod_data=diagnostic_api_json(f,"/api/v1/namespaces/default/pods")["items"]
        desired_ids={p["metadata"]["uid"] for p in pod_data
                     if p.get("metadata",{}).get("labels",{}).get("fault-fixture")=="containerd-sigkill"}
        for sandbox in sandboxes:
            uid=sandbox.get("metadata",{}).get("uid")
            label=sandbox.get("labels",{}).get("io.kubernetes.pod.uid")
            category=("actualSandboxMatchesDesiredUID" if uid==label and uid in desired_ids else
                      "actualSandboxNotDesiredUID" if uid==label and uid else "actualSandboxUIDLabelMismatch")
            sandbox_details[category]+=1
    except Exception as exc:
        cls=type(exc).__name__
        sandbox_details["desiredUidCheck:"+ (cls if cls in DIAGNOSTIC_CLASSES else "other")]+=1
    try:
        group=run("systemctl","show","bloodk8s-containerd.service","-p","ControlGroup","--value",timeout=5).strip()
        if group==b"/system.slice/bloodk8s-containerd.service":
            events=Path("/sys/fs/cgroup/system.slice/bloodk8s-containerd.service/memory.events")
            fields={}
            if events.is_file():
                for line in events.read_text().splitlines():
                    key,_,raw=line.partition(" ")
                    if key in ("oom","oom_kill","oom_group_kill","max") and raw.isdigit():
                        fields[key]=int(raw)
            result["dedicatedContainerdCgroupMemoryEvents"]=fields
        else:result["dedicatedContainerdCgroupMemoryEvents"]={"fixedControlGroupUnavailable":True}
    except (OSError,subprocess.SubprocessError):
        result["dedicatedContainerdCgroupMemoryEvents"]={"probeUnavailable":True}
    boot_seconds = next((int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines() if line.startswith("btime ")),0)
    for s in sandboxes[:3]:
        sid = s.get("id", "")
        if not COMMON["CID"].fullmatch(sid):
            continue
        try:
            inspected = document(f.cri("inspectp", sid))
            status = inspected["status"]
            ip = (status.get("network") or {}).get("ip", "")
            sandbox_details["inspectSucceeded"]+=1
            sandbox_details["inspectStatusReady" if status.get("state")=="SANDBOX_READY" else "inspectStatusNotReady"]+=1
            # containerd CRI verbose info is JSON with process/netns state.
            # Whitelist only fixed process classes and counts, never config,
            # container arguments, raw status messages, PID or sandbox IDs.
            info = inspected.get("info") or {}
            if isinstance(info.get("info"),str):
                nested = json.loads(info["info"])
                if isinstance(nested,dict):info=nested
            elif isinstance(info.get("info"),dict):info=info["info"]
            proc_state = info.get("processStatus", info.get("status"))
            allowed=("running","stopped","deleted","unknown","created","paused","pausing","RUNNING","STOPPED","UNKNOWN","CREATED","PAUSED")
            sandbox_details["processState:"+proc_state if proc_state in allowed else "processStateUnavailable"]+=1
            closed = info.get("netNamespaceClosed")
            sandbox_details["networkNamespaceClosed" if closed is True else "networkNamespaceOpen" if closed is False else "networkNamespaceStateUnavailable"]+=1
            pid = info.get("pid")
            if type(pid) is int and pid>1:
                try:
                    cgroup = (Path("/proc")/str(pid)/"cgroup").read_text()
                    sandbox_details["actualSandboxProcessOwned" if sid in cgroup else "actualSandboxProcessIdentityMismatch"]+=1
                except OSError:
                    sandbox_details["actualSandboxProcessAbsent"]+=1
            else:sandbox_details["sandboxPIDUnavailable"]+=1
            created = status.get("createdAt",s.get("createdAt","0"))
            # crictl versions may render either nanoseconds or RFC3339.
            try:
                seconds=int(created)//1000000000
            except (TypeError,ValueError):
                try:seconds=int(datetime.fromisoformat(str(created).replace("Z","+00:00")).timestamp())
                except (TypeError,ValueError,OverflowError):seconds=0
            if boot_seconds and seconds:
                sandbox_details["sandboxCreatedBeforeBoot" if seconds<boot_seconds else "sandboxCreatedThisBoot"]+=1
            else:sandbox_details["sandboxCreationClockUnavailable"]+=1
            spec=info.get("runtimeSpec")
            if isinstance(spec,dict):
                args=spec.get("process",{}).get("args")
                sandbox_details["ociExactPauseCommand" if args==["/pause"] else "ociOtherCommand" if args else "ociCommandUnavailable"]+=1
                cgroup=spec.get("linux",{}).get("cgroupsPath")
                sandbox_details["ociCgroupIncludesExactSandboxID" if isinstance(cgroup,str) and sid in cgroup else "ociSandboxCgroupUnavailableOrOther"]+=1
            else:sandbox_details["ociSpecUnavailable"]+=1
            runtime_type=info.get("runtimeType")
            sandbox_details["ociRuncV2" if runtime_type=="io.containerd.runc.v2" else "ociRuntimeOtherOrUnavailable"]+=1
            image=info.get("image")
            sandbox_details["ociPinnedPauseImageRef" if image=="registry.k8s.io/pause:3.10" else "ociImageDigest" if isinstance(image,str) and re.fullmatch(r"sha256:[a-f0-9]{64}",image) else "ociImageOtherOrUnavailable"]+=1
            if not ip:
                sandbox_details["sandboxIPUnavailable"]+=1
                continue
            sandbox_details["sandboxIPPresent"]+=1
            check = subprocess.run(["python3", str(COMMON["GUARD"]), "--verify-receipt",
                str(COMMON["RECEIPTS"]), sid, ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            guard_outcomes["ok" if check.returncode == 0 else "failed"] += 1
            guard_reasons.update(fixed_counts((check.stdout+check.stderr).decode(errors="replace"), GUARD_ERRORS))
        except Exception as exc:
            cls = type(exc).__name__
            sandbox_details[cls if cls in DIAGNOSTIC_CLASSES else "other"] += 1
    result["sandboxDetails"] = dict(sandbox_details)
    result["guardVerification"] = dict(guard_outcomes)
    result["fixedGuardErrorCounts"] = dict(guard_reasons)
    return result


def diagnostic_snapshot(f):
    result = {}
    for name, probe in (
        ("boot", boot_identity),
        ("livez", lambda: http_observation(f, "/livez")),
        ("readyz", lambda: http_observation(f, "/readyz?verbose")),
        ("externalCriCheck", lambda: test_status(["bash", str(ROOT / "scripts/setup-runtime.sh"), "cri-check"])),
        ("externalDnsCheck", lambda: test_status(["bash", str(ROOT / "scripts/setup-runtime.sh"), "dns-check"])),
        ("nodeConditions", lambda: diagnostic_node(f)),
        ("apiPodPhaseCounts", lambda: diagnostic_pods(f)),
        ("runtime", lambda: diagnostic_runtime(f)),
    ):
        diagnostic_step(result, name, probe)
    return result


def deployment_and_services(f):
    labels = {"fault-fixture": "containerd-sigkill", "app": "daemon-crash-web"}
    f.create({"apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "daemon-crash-web"}, "spec": {"replicas": 2, "selector": {"matchLabels": labels},
        "template": {"metadata": {"labels": labels}, "spec": {"restartPolicy": "Always",
        "containers": [{"name": "main", "image": IMAGE, "command": ["sh", "-ec",
            "mkdir -p /www; echo " + MARKER + " >/www/index.html; exec httpd -f -p 8080 -h /www"],
            "ports": [{"containerPort": 8080, "name": "http"}]}]}}}})
    f.create({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "daemon-crash-client",
        "labels": {"fault-fixture": "containerd-sigkill", "app": "daemon-crash-client"}},
        "spec": {"restartPolicy": "Always",
        "containers": [{"name": "main", "image": IMAGE, "command": ["sleep", "3600"]}]}})
    f.create({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "daemon-crash-web"},
              "spec": {"selector": labels, "ports": [{"port": 80, "targetPort": 8080}]}})
    f.create({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "daemon-crash-headless"},
              "spec": {"clusterIP": "None", "selector": labels,
                       "ports": [{"name": "http", "port": 8080, "targetPort": 8080}]}})


def desired(f):
    objects = {}
    for kind, name in (("node", "bloodk8s"), ("deployment", "daemon-crash-web"),
                       ("service", "daemon-crash-web"), ("service", "daemon-crash-headless")):
        item = f.get(kind, name)
        m = item["metadata"]
        objects[name if kind != "deployment" else "deployment"] = {
            "uid": m["uid"], "resourceVersion": m["resourceVersion"], "generation": m.get("generation"),
            "specDigest": digest(item["spec"]),
        }
        if kind == "service":
            objects[name]["clusterIP"] = item["spec"]["clusterIP"]
    f.vip = objects["daemon-crash-web"]["clusterIP"]
    require(objects["daemon-crash-headless"]["clusterIP"] == "None", "headless Service identity changed")
    return objects


def namespace_identity(f, name):
    m = f.get("namespace", name)["metadata"]
    return {"uid": m["uid"], "resourceVersion": m["resourceVersion"]}


def actual_image_syncfs_proof():
    marker=Path("/var/lib/bloodk8s/network/image-unpack-syncfs-v1")
    config=Path("/var/lib/bloodk8s/network/containerd.toml")
    require(private_file(marker)==b"bloodk8s-image-unpack-syncfs-v1\n","fresh guarded image durability marker absent")
    raw=private_file(config)
    parsed=tomllib.loads(raw.decode())
    plugin="io.containerd.cri.v1.images"
    require(parsed["plugins"][plugin].get("image_pull_with_sync_fs") is True,"fresh runtime syncfs setting absent")
    dumped=run("/usr/local/bin/containerd","--config",str(config),"config","dump",timeout=10)
    require(len(dumped)<=1024*1024 and tomllib.loads(dumped.decode())["plugins"][plugin].get("image_pull_with_sync_fs") is True,
            "pinned parser did not retain image durability setting")
    unit="bloodk8s-containerd.service"
    fd=owned_systemd_containerd()
    try:
        pid=int(run("systemctl","show",unit,"-p","MainPID","--value",timeout=5))
        require(pid>1 and not select.select([fd],[],[],0)[0],"dedicated CRI changed")
        journal=run("journalctl","-b","--no-pager","-u",unit,"-o","json","--output-fields=MESSAGE,_PID","-n","2000",timeout=15)
        require(len(journal)<=8*1024*1024,"unbounded containerd journal")
        fallback="Found 'ImagePullWithSyncFs' in CRI config which is incompatible with transfer service (not supported with transfer service). Falling back to local image pull mode."
        rows=[json.loads(line) for line in journal.splitlines() if line.strip()]
        require(any(row.get("_PID")==str(pid) and isinstance(row.get("MESSAGE"),str) and fallback in row["MESSAGE"] for row in rows),
                "current dedicated daemon local-pull fallback not observed")
        require(run("bash",str(ROOT/"scripts/setup-runtime.sh"),"cri-check",timeout=15)==b"","actual CRI not ready")
        require(int(run("systemctl","show",unit,"-p","MainPID","--value",timeout=5))==pid and
                not select.select([fd],[],[],0)[0],"dedicated CRI changed after readiness proof")
        return {"durableFreshProfileMarker":True,"imagePullWithSyncFsConfigured":True,
                "pinnedContainerdConfigDumpRetainsSetting":True,"actualCurrentDaemonLocalPullFallbackObserved":True,
                "actualDedicatedCriReady":True}
    finally:os.close(fd)


def snapshot(f, identity):
    wait_systemd(f)
    syncfs=actual_image_syncfs_proof()
    fd = owned_systemd_containerd()
    os.close(fd)
    version = f.cri("version").decode()
    require(re.search(r"(?m)^RuntimeVersion:\s*v?2\.4\.2\s*$", version) is not None
            and re.search(r"(?m)^RuntimeApiVersion:\s*v1\s*$", version) is not None
            and re.search(rb"(?m)^runc version 1\.3\.4\s*$", run("/usr/local/bin/runc", "--version")) is not None,
            "actual pinned CRI/runc version differs after reboot")
    config = private_file(Path("/var/lib/bloodk8s/network/containerd.toml"))
    f.vip = f.get("service", "daemon-crash-web")["spec"]["clusterIP"]
    def complete_observation():
        rows = f.all_running()
        pods = {p["metadata"]["uid"]: {"resourceVersion": p["metadata"]["resourceVersion"],
                "specDigest": digest(p["spec"])} for p in f.pods()}
        require(set(pods) == set(rows), "mixed Pod identity observations")
        all_sb, all_c = f.runtime()
        for row in rows.values():
            proof = document(private_file(COMMON["RECEIPTS"]/(row["sandboxId"]+".json")))
            require(proof.get("config",{}).get("durableIPAM") is True,
                    "actual local guard receipt missing exact durable IPAM profile")
        # Complete actual inventory: no old exited/orphan sandbox/container,
        # not merely a positive Running subset. Poll ordinary reconciliation
        # to its preexisting bounded gate, never edit CNI/IPAM files.
        inventory = {"sandboxes": sorted(s["id"] for s in all_sb),
                     "containers": sorted(c["id"] for c in all_c),
                     "receipts": sorted(receipt_rows()),
                     "ipamOwners": sorted(allocations().values())}
        require(inventory["sandboxes"] == inventory["receipts"] == inventory["ipamOwners"]
                and len(inventory["sandboxes"]) == 3 and len(inventory["containers"]) == 3
                and len(bridge_ports()) == 3, "unexpected retained runtime/CNI resources")
        require(set(inventory["containers"]) == {r["containerId"] for r in rows.values()},
                "container inventory differs from current exact Pods")
        return rows, pods, inventory
    rows, pods, inventory = f.wait(240, "three real guarded Ready Pods and exact complete inventory", complete_observation)
    f.wait(90, "actual PodIP, ClusterIP, FQDN and headless HTTP", lambda: f.traffic(rows))
    return {"boot": identity, "desired": desired(f), "pods": pods, "rows": rows,
            "inventory": inventory, "actualImageSyncfsProof": syncfs, "dedicatedContainerdConfigSha256": hashlib.sha256(config).hexdigest(),
            "runtimeVersion": "2.4.2", "runcVersion": "1.3.4", "tlsLeafSha256": hashlib.sha256((STATE / "api.crt").read_bytes()).hexdigest()}


def healthy_ack(f, name):
    # This is the last actual durable request before the external host kill.
    # No guest-wide sync or shutdown follows an acknowledgement.
    item = f.create({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}})
    require(item["metadata"]["name"] == name and item["metadata"]["uid"] and
            int(item["metadata"]["resourceVersion"]) > 0, "invalid real write acknowledgement")
    return {k: item["metadata"][k] for k in ("uid", "resourceVersion")}


def owned_systemd_containerd():
    pid = int(run("systemctl", "show", "bloodk8s-containerd.service", "-p", "MainPID", "--value").strip())
    require(pid > 1, "dedicated systemd runtime PID absent")
    fd = os.pidfd_open(pid)
    try:
        path = Path("/run/bloodk8s/containerd.sock")
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == 0,
                "unsafe private CRI socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(path))
            peer, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require((peer, uid) == (pid, 0), "CRI peer does not match exact dedicated unit")
        proc = Path("/proc") / str(pid)
        require(Path(os.readlink(proc / "exe")) == Path("/usr/local/bin/containerd"),
                "not pinned guest containerd executable")
        argv = (proc / "cmdline").read_bytes().split(b"\0")
        require(argv[1:] == [b"--config", b"/var/lib/bloodk8s/network/containerd.toml", b""],
                "not exact dedicated containerd config")
        conf = private_file(Path("/var/lib/bloodk8s/network/containerd.toml"))
        require(b'root = "/var/lib/bloodk8s/containerd"' in conf and b'state = "/run/bloodk8s/containerd-state"' in conf
                and b'address = "/run/bloodk8s/containerd.sock"' in conf and b"imports = []" in conf,
                "not exact dedicated persisted/volatile runtime config")
        require(os.path.samestat(info, path.lstat()), "socket changed during proof")
        return fd
    except BaseException:
        os.close(fd)
        raise


def compound_ack(f, orphan_uid, old, identity):
    require(old["boot"] == identity and orphan_uid in old["rows"], "compound precondition stale boot/UID")
    f.vip = old["desired"]["daemon-crash-web"]["clusterIP"]
    f.before = old["rows"]
    orphan = old["rows"][orphan_uid]
    require(orphan["name"].startswith("daemon-crash-web-") and process_alive(orphan),
            "no actual owned live target")
    fd = owned_systemd_containerd()
    success = False
    try:
        # CRI pause is preparation only: guarantee the real task survives
        # desired-state deletion. The actual power-loss fault is afterwards,
        # an out-of-guest SIGKILL of the entire KVM QEMU process.
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        f.wait(90, "compound setup actual CRI unavailable with guarded withdrawal", f.outage)
        require(process_alive(orphan), "real old task did not survive CRI outage")
        f.kube("delete", "pod", orphan["name"], "--wait=false")
        f.wait(30, "desired Pod deleted while real old task survives",
               lambda: all(p["metadata"]["uid"] != orphan_uid for p in f.pods()))
        require(process_alive(orphan), "real orphan task absent before external VM kill")
        ack = healthy_ack(f, "power-loss-ack-two")
        success = True
        return {"ack": ack, "orphanUid": orphan_uid, "oldLiveTaskProvenAfterDeletion": True}
    finally:
        if not success:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
        os.close(fd)


def clean(f):
    f.kube("delete", "deployment", "daemon-crash-web", "--wait=false")
    f.kube("delete", "pod", "daemon-crash-client", "--wait=false")
    f.kube("delete", "service", "daemon-crash-web", "daemon-crash-headless", "--wait=false")
    f.kube("delete", "namespace", "power-loss-ack-one", "power-loss-ack-two", "--wait=false")
    f.wait(180, "all actual CRI/CNI/IPAM resources reclaimed through API", f.clean)
    return {"containers": len(f.runtime()[1]), "sandboxes": len(f.runtime()[0]),
            "receipts": len(receipt_rows()), "veths": len(bridge_ports()), "allocations": len(allocations())}


def main():
    identity = guest_scope()
    f = make_fixture()
    require(len(sys.argv) == 2, "expected one fixture phase")
    action = sys.argv[1]
    with contextlib.redirect_stdout(sys.stderr):
        if action == "initial":
            init_kubeconfig(f)
            wait_systemd(f)
            actual_image_syncfs_proof()
            require(f.runtime() == ([], []) and not receipt_rows() and not bridge_ports(), "guest runtime is not fresh")
            require(not COMMON["IPAM"].exists() or not allocations(), "guest has stale IPAM")
            deployment_and_services(f)
            result = snapshot(f, identity)
        elif action == "snapshot":
            result = snapshot(f, identity)
            result["acks"] = {name: namespace_identity(f, name) for name in
                              ("power-loss-ack-one", "power-loss-ack-two")
                              if f.kube("get", "namespace", name, "--ignore-not-found", "-o", "name").strip()}
        elif action == "ack-one":
            result = healthy_ack(f, "power-loss-ack-one")
        elif action == "compound-ack":
            body = json.load(sys.stdin)
            result = compound_ack(f, body["orphanUid"], body["snapshot"], identity)
        elif action == "clean":
            result = clean(f)
        elif action == "diagnostic":
            result = diagnostic_snapshot(f)
        else:
            raise ValueError("unsupported fixture phase")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
