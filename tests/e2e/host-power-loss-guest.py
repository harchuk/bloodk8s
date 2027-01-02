#!/usr/bin/env python3
"""Guest-only phase helper for actual persistent-disk KVM power-loss acceptance."""
import contextlib
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import runpy
import re
import signal
import socket
import stat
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
RUNTIME_ERRORS = ("failed to create sandbox", "failed to start sandbox", "failed to reserve sandbox name",
                  "failed to create containerd task", "failed to create shim task", "failed to mount",
                  "failed to create snapshot", "failed to setup network", "failed to destroy network",
                  "failed to get netns", "failed to get network namespace", "failed to get sandbox status",
                  "failed to load sandbox", "failed to recover sandbox", "failed to get sandbox",
                  "sandbox is not ready", "sandbox not found", "sandbox container not found",
                  "already exists", "no such file or directory", "file exists", "permission denied",
                  "failed to remove", "failed to delete", "failed to stop", "failed to find",
                  "failed to unmount", "failed to cleanup", "not found", "operation not permitted",
                  "context deadline exceeded", "failed to setup", "name is reserved", "networkPlugin cni",
                  "bloodk8s veth guard rejected configuration", "host-mac-mismatch", "invalid capacity",
                  "failed to allocate", "no IP addresses available",
                  "CRI run-sandbox failed", "CRI remove-sandbox failed", "CRI stop-sandbox failed",
                  "CRI list-sandboxes failed", "CRI sandbox-status failed",
                  "Dataplane mutation refused", "Service sync failed")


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
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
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
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"httpCode": None, "transportUnavailable": True}


def diagnostic_snapshot(f):
    result = {"boot": boot_identity(),
              "livez": http_observation(f, "/livez"),
              "readyz": http_observation(f, "/readyz?verbose"),
              "externalCriCheck": test_status(["bash", str(ROOT / "scripts/setup-runtime.sh"), "cri-check"]),
              "externalDnsCheck": test_status(["bash", str(ROOT / "scripts/setup-runtime.sh"), "dns-check"])}
    try:
        node = f.get("node", "bloodk8s")["status"]["conditions"]
        conditions = {}
        allowed_reasons = ("RuntimeStatusAvailable", "RuntimeStatusUnavailable",
                           "InvalidNodePlacementConfig", "RuntimeAndNetworkReady", "RuntimeOrNetworkNotReady")
        for c in node:
            if c.get("type") in ("Ready", "Bloodk8sRuntimeReachable"):
                conditions[c["type"]] = {"status": c.get("status") if c.get("status") in ("True", "False", "Unknown") else "other",
                                         "reason": c.get("reason") if c.get("reason") in allowed_reasons else "other"}
        result["nodeConditions"] = conditions
        pods = f.pods()
        phases = ("Pending", "Running", "Unknown", "Succeeded", "Failed")
        result["apiPodPhaseCounts"] = dict(Counter(p["status"].get("phase") if p["status"].get("phase") in phases else "other"
                                                   for p in pods))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        result["apiSnapshotUnavailable"] = True
    try:
        sandboxes, containers = f.runtime()
        sb_states = ("SANDBOX_READY", "SANDBOX_NOTREADY")
        c_states = ("CONTAINER_CREATED", "CONTAINER_RUNNING", "CONTAINER_EXITED", "CONTAINER_UNKNOWN")
        result["criSandboxStates"] = dict(Counter(s.get("state") if s.get("state") in sb_states else "other" for s in sandboxes))
        result["criContainerStates"] = dict(Counter(c.get("state") if c.get("state") in c_states else "other" for c in containers))
        ids = {s["id"] for s in sandboxes if COMMON["CID"].fullmatch(s.get("id", ""))}
        receipts = receipt_rows()
        ipam = set(allocations().values()) if COMMON["IPAM"].is_dir() else set()
        result["inventory"] = {"receipts": len(receipts), "ipamOwners": len(ipam), "veths": len(bridge_ports()),
                               "receiptWithoutActualSandbox": len(receipts - ids),
                               "ipamWithoutActualSandbox": len(ipam - ids),
                               "actualSandboxWithoutReceipt": len(ids - receipts),
                               "actualSandboxWithoutIpam": len(ids - ipam)}
        guard_outcomes = Counter()
        guard_reasons = Counter()
        for s in sandboxes[:8]:
            sid = s.get("id", "")
            if not COMMON["CID"].fullmatch(sid) or s.get("state") != "SANDBOX_READY":
                continue
            try:
                status = document(f.cri("inspectp", sid))["status"]
                ip = status.get("network", {}).get("ip", "")
                check = subprocess.run(["python3", str(COMMON["GUARD"]), "--verify-receipt",
                    str(COMMON["RECEIPTS"]), sid, ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
                guard_outcomes["ok" if check.returncode == 0 else "failed"] += 1
                guard_reasons.update(fixed_counts((check.stdout+check.stderr).decode(errors="replace"), GUARD_ERRORS))
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                guard_outcomes["unavailable"] += 1
        result["guardVerification"] = dict(guard_outcomes)
        result["fixedGuardErrorCounts"] = dict(guard_reasons)
    except (AssertionError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        result["runtimeInventoryUnavailable"] = True
    # Read-only bounded journal counts by fixed category, not any raw lines.
    for unit, key in (("bloodk8s-containerd.service", "containerd"), ("bloodk8s-api.service", "nativeApi")):
        try:
            raw = run("journalctl", "--no-pager", "-b", "-n", "1000", "-u", unit, timeout=15).decode(errors="replace")
            result[key + "FixedErrorCounts"] = fixed_counts(raw, RUNTIME_ERRORS + GUARD_ERRORS)
            if key == "containerd":
                result[key + "OperationCounts"] = fixed_counts(raw, ("RunPodSandbox", "CreateContainer",
                   "StartContainer", "StopPodSandbox", "RemovePodSandbox", "RemoveContainer",
                   "succeeded", "failed", "error"))
        except (OSError, subprocess.SubprocessError):
            result[key + "JournalUnavailable"] = True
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


def snapshot(f, identity):
    wait_systemd(f)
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
            "inventory": inventory, "dedicatedContainerdConfigSha256": hashlib.sha256(config).hexdigest(),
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
