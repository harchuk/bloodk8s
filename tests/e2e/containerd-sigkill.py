#!/usr/bin/env python3
"""Actual guarded CRI abrupt daemon death/recovery, only on a fresh disposable Linux VM.

No shims, container tasks, state, CNI receipts or IPAM files are manually
deleted. This tests daemon SIGKILL, not machine power loss.
"""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import struct
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
RUN = Path("/run/bloodk8s")
HOME = Path("/var/lib/bloodk8s/network")
CONFIG = HOME / "containerd.toml"
PIDFILE = RUN / "containerd.pid"
SOCKET = RUN / "containerd.sock"
RECEIPTS = HOME / "guard-receipts"
IPAM = HOME / "ipam/bloodk8s"
GUARD = Path("/usr/local/lib/bloodk8s/cni/bloodk8s-guard")
ENDPOINT = "unix://" + str(SOCKET)
IMAGE = "docker.io/library/busybox@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f"
MARKER = "bloodk8s-daemon-sigkill-real-http"
CID = re.compile(r"^[0-9a-f]{64}$")


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def run(*args, timeout=30, env=None, data=None):
    return subprocess.run([str(a) for a in args], input=data, env=env, cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True, timeout=timeout).stdout


def document(raw):
    return json.loads(raw)


def private_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        st = os.fstat(source.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600, "dedicated private file identity invalid")
        return source.read()


def owned_daemon():
    # Exact private runtime path, socket peer PID, effective UID, executable
    # and arguments. pidfd prevents PID reuse between proof and SIGKILL.
    require(RUN.resolve() == RUN and HOME.resolve() == HOME, "runtime path aliases refused")
    st = RUN.stat()
    require(st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700, "runtime directory is not root-private")
    raw = private_file(PIDFILE).strip()
    require(re.fullmatch(rb"[1-9][0-9]*", raw) is not None, "invalid dedicated PID file")
    pid = int(raw)
    require(pid > 1, "refusing PID 1")
    fd = os.pidfd_open(pid)
    try:
        st = SOCKET.lstat()
        require(stat.S_ISSOCK(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o600,
                "dedicated runtime socket not root-private")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(SOCKET))
            peer, uid, _ = struct.unpack("3i", client.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        require((peer, uid) == (pid, 0), "runtime PID file does not match actual dedicated Unix peer")
        require(os.path.samestat(st, SOCKET.lstat()), "runtime socket changed during proof")
        proc = Path("/proc") / str(pid)
        executable = Path(os.readlink(proc / "exe"))
        expected = Path(shutil.which("containerd")).resolve()
        require(executable == expected and executable.name == "containerd", "runtime executable differs from pinned path")
        args = (proc / "cmdline").read_bytes().split(b"\0")
        require(args[1:] == [b"--config", os.fsencode(CONFIG), b""], "not exact dedicated containerd invocation")
        conf = private_file(CONFIG)
        require(b'root = "/var/lib/bloodk8s/containerd"' in conf and b'state = "/run/bloodk8s/containerd-state"' in conf
                and b'address = "/run/bloodk8s/containerd.sock"' in conf
                and b"imports = []" in conf, "dedicated runtime configuration differs")
        require(private_file(PIDFILE).strip() == raw and not select.select([fd], [], [], 0)[0],
                "dedicated daemon changed during proof")
        return pid, fd, hashlib.sha256(conf).hexdigest()
    except BaseException:
        os.close(fd)
        raise


def process_start(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return None if fields[0] == "Z" else int(fields[19])


def process_identity(pid, container_id):
    require(type(pid) is int and pid > 1 and CID.fullmatch(container_id), "bad actual CRI process identity")
    proc = Path("/proc") / str(pid)
    # comm may contain spaces. The starttime is field 22; split after ')'.
    start = process_start(pid)
    require(start is not None and container_id in (proc / "cgroup").read_text(),
            "actual process is not the identified container")
    return (pid, start)


def process_alive(row):
    try:
        return process_identity(row["pid"], row["containerId"]) == (row["pid"], row["starttime"])
    except (OSError, AssertionError, IndexError, ValueError):
        return False


def original_task_alive(row):
    # Negative cleanup oracle does not mistake an unexpected cgroup change
    # for death; the same PID/starttime must truly cease to be live.
    try:
        return process_start(row["pid"]) == row["starttime"]
    except (FileNotFoundError, ProcessLookupError):
        return False


def allocations():
    require(IPAM.is_dir() and IPAM.resolve() == IPAM, "dedicated CNI allocation directory missing")
    items = {}
    for path in IPAM.iterdir():
        try:
            ip = ipaddress.IPv4Address(path.name)
        except ValueError:
            continue  # host-local lock/reservation files are not allocations
        require(ip in ipaddress.IPv4Network("10.244.0.0/24"), "unexpected allocation outside dedicated subnet")
        require(path.is_file() and not path.is_symlink(), "allocation is not a regular file")
        items[str(ip)] = path.read_text().splitlines()[0].strip()
    return items


def receipt_rows():
    require(RECEIPTS.is_dir() and RECEIPTS.resolve() == RECEIPTS, "dedicated receipt directory missing")
    result = set()
    for path in RECEIPTS.glob("*.json"):
        require(CID.fullmatch(path.stem), "unexpected guard receipt filename")
        result.add(path.stem)
    return result


def bridge_ports():
    raw = document(run("ip", "-j", "-d", "link", "show", "master", "blood0"))
    return {(r["ifindex"], r["ifname"]) for r in raw}


class Fixture:
    def __init__(self, state, artifacts):
        self.state = state
        self.artifacts = artifacts
        self.env = dict(os.environ, BLOODK8S_STATE_DIR=str(state),
                        BLOODK8S_CRI_ENDPOINT=ENDPOINT, KUBECONFIG=str(state / "kubeconfig"))
        self.api = None
        self.log = None
        self.daemon_down = False
        self.phase = "initial"
        self.report = {"status": "not-passed", "fault": "SIGKILL-containerd-only", "hostPowerLossVerified": False}
        self.before = {}
        self.scope_proven = False

    def kube(self, *args, data=None):
        return run("kubectl", "--kubeconfig", self.env["KUBECONFIG"], "--request-timeout=10s",
                   *args, env=self.env, data=data, timeout=15)

    def cri(self, *args):
        return run("crictl", "--timeout", "8s", "--runtime-endpoint", ENDPOINT,
                   "--image-endpoint", ENDPOINT, *args, timeout=15)

    def get(self, *args):
        return document(self.kube("get", *args, "-o", "json"))

    def pods(self):
        return self.get("pods", "-l", "fault-fixture=containerd-sigkill")["items"]

    def runtime(self):
        return (document(self.cri("pods", "-o", "json")).get("items") or [],
                document(self.cri("ps", "-a", "-o", "json")).get("containers") or [])

    def wait(self, timeout, label, predicate):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                result = predicate()
                if result is not False and result is not None:
                    print("PASS:", label, flush=True)
                    return result
            except (AssertionError, OSError, ValueError, KeyError, TypeError, IndexError,
                    subprocess.SubprocessError) as exc:
                last = exc
            time.sleep(1)
        raise AssertionError(f"timeout: {label}; last={type(last).__name__ if last else 'predicate-false'} "
                             f"{str(last)[:240] if last else ''}")

    def start_api(self, label):
        self.log = (self.artifacts / f"containerd-sigkill-api-{label}.log").open("wb")
        self.api = subprocess.Popen(["bash", str(ROOT / "scripts/run.sh")], env=self.env, cwd=ROOT,
                                    stdout=self.log, stderr=subprocess.STDOUT)
        self.wait(90, "actual local API and guard ready " + label,
                  lambda: self.api.poll() is None and self.kube("get", "--raw", "/readyz").strip() == b"ok")

    def stop_api(self):
        if self.api is not None:
            if self.api.poll() is None:
                self.api.terminate()
                self.api.wait(timeout=30)
            self.api = None
        if self.log is not None:
            self.log.close()
            self.log = None

    def create(self, manifest):
        return document(self.kube("create", "-f", "-", "-o", "json", data=json.dumps(manifest).encode()))

    def observe(self, pod, sandboxes, containers):
        meta, status = pod["metadata"], pod["status"]
        name, uid = meta["name"], meta["uid"]
        require(pod["spec"]["nodeName"] == "bloodk8s" and status["phase"] == "Running"
                and any(c["type"] == "Ready" and c["status"] == "True" for c in status["conditions"]),
                "Pod not actual Ready")
        app = status["containerStatuses"]
        require(len(app) == 1 and app[0]["name"] == "main" and app[0]["ready"] is True, "container status not Ready")
        cid = app[0]["containerID"].removeprefix("containerd://")
        require(app[0]["containerID"] == "containerd://" + cid and CID.fullmatch(cid), "invalid real container ID")
        actual = [s for s in sandboxes if s["metadata"]["uid"] == uid]
        require(len(actual) == 1 and actual[0]["state"] == "SANDBOX_READY"
                and actual[0]["metadata"]["name"] == name and actual[0]["metadata"]["namespace"] == "default",
                "actual sandbox identity not exact")
        sid = actual[0]["id"]
        require(CID.fullmatch(sid), "invalid sandbox ID")
        matching = [c for c in containers if c["podSandboxId"] == sid and c["state"] == "CONTAINER_RUNNING"]
        require(len(matching) == 1 and matching[0]["id"] == cid, "actual running container cardinality differs")
        inspected = document(self.cri("inspect", cid))
        cs = inspected["status"]
        require(cs["id"] == cid and cs["state"] == "CONTAINER_RUNNING"
                and cs["metadata"]["name"] == "main"
                and cs["metadata"]["attempt"] == app[0]["restartCount"]
                and cs["labels"]["io.kubernetes.pod.uid"] == uid
                and cs["labels"]["bloodk8s.io/managed"] == "true", "actual container/attempt differs")
        ip = status["podIP"]
        ss = document(self.cri("inspectp", sid))["status"]
        require(ss["id"] == sid and ss["network"]["ip"] == ip, "actual CNI IP differs")
        run(GUARD, "--verify-receipt", RECEIPTS, sid, ip, timeout=15)
        receipt = document(private_file(RECEIPTS / (sid + ".json")))
        require(receipt["containerID"] == sid and receipt["binding"]["ip"] == ip, "guard receipt mismatch")
        host = receipt["binding"]["host"]
        index = receipt["binding"]["host_index"]
        require((index, host) in bridge_ports(), "guarded host veth absent")
        require(allocations().get(ip) == sid, "real IPAM allocation belongs to different sandbox")
        pid, start = process_identity(int(inspected["info"]["pid"]), cid)
        return {"name": name, "uid": uid, "sandboxId": sid, "containerId": cid,
                "restartCount": app[0]["restartCount"], "ip": ip, "hostVeth": host,
                "hostIfindex": index, "pid": pid, "starttime": start}

    def all_running(self):
        pods, (sandboxes, containers) = self.pods(), self.runtime()
        require(len(pods) == len(sandboxes) == 3, "expected exactly 2 server and 1 client pods/sandboxes")
        running = [c for c in containers if c["state"] == "CONTAINER_RUNNING"]
        require(len(running) == 3, "expected exactly 3 actual running containers")
        rows = [self.observe(p, sandboxes, containers) for p in pods]
        require(len({r["uid"] for r in rows}) == 3 and len({r["sandboxId"] for r in rows}) == 3,
                "duplicate identity")
        require(len([r for r in rows if r["name"].startswith("daemon-crash-web-")]) == 2
                and len([r for r in rows if r["name"] == "daemon-crash-client"]) == 1, "wrong workload set")
        return {r["uid"]: r for r in rows}

    def traffic(self, rows):
        client = next(r for r in rows.values() if r["name"] == "daemon-crash-client")
        targets = [f'http://{r["ip"]}:8080/' for r in rows.values() if r["uid"] != client["uid"]]
        targets += ["http://" + self.vip + "/", "http://daemon-crash-web.default.svc.cluster.local/",
                    "http://daemon-crash-headless.default.svc.cluster.local:8080/"]
        for url in targets:
            raw = self.cri("exec", "--sync", "--timeout", "5", client["containerId"],
                           "wget", "-Y", "off", "-T", "4", "-qO-", url)
            require(raw.strip() == MARKER.encode(), "actual guarded PodIP/Service/DNS marker missing")
        return True

    def not_ready(self):
        # Check exact authenticated HTTPS response; a client transport error
        # or arbitrary nonzero kubectl exit is not evidence of readiness 503.
        token = run("bash", "scripts/auth-token.sh", "read", env=self.env).decode().strip()
        request = urllib.request.Request("https://127.0.0.1:6443/readyz",
                                         headers={"Authorization": "Bearer " + token})
        context = ssl.create_default_context(cafile=str(self.state / "api.crt"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=context))
        try:
            with opener.open(request, timeout=5):
                return False
        except urllib.error.HTTPError as exc:
            with exc:
                require(len(exc.read(65537)) <= 65536, "oversized readiness response")
                return exc.code == 503

    def ready_node(self):
        node = self.get("node", "bloodk8s")
        conditions = node["status"]["conditions"]
        return all(any(c["type"] == wanted and c["status"] == "True" for c in conditions)
                   for wanted in ("Ready", "Bloodk8sRuntimeReachable")) and self.kube(
                       "get", "--raw", "/readyz").strip() == b"ok"

    def dns_absent(self, service):
        # Query the real authoritative CoreDNS wire response directly, not
        # a cached client or expected lookup failure from dead CRI.
        qid = int.from_bytes(os.urandom(2), "big")
        question = b"".join(bytes([len(label)]) + label for label in
                            (service + ".default.svc.cluster.local").encode().split(b".")) + b"\0"
        question += struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.connect(("10.244.0.1", 53))
            client.send(struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + question)
            reply = client.recv(4096)
        ident, flags, _, answers, _, _ = struct.unpack("!6H", reply[:12])
        return ident == qid and flags & 0x8000 and flags & 0x0400 and flags & 15 == 3 and answers == 0

    def owner_identity(self):
        # Capture only the two proof selectors from the fixture launcher;
        # never dump or publish process environment/credentials.
        source = (Path("/proc") / str(self.api.pid) / "environ").read_bytes().split(b"\0")
        keys = ("BLOODK8S_RUNTIME_OWNER_PID", "BLOODK8S_RUNTIME_OWNER_FD")
        proof = {key: next(row.split(b"=", 1)[1].decode()
                           for row in source if row.startswith(key.encode() + b"=")) for key in keys}
        require(proof[keys[0]] == str(self.api.pid) and proof[keys[1]].isdigit(), "fixture launcher owner proof absent")
        return proof

    def reject_foreign_closure(self, proof, rows):
        # The exact full closed payload is valid, but a sibling process
        # (or the saved selector of a dead launcher) is not its owner. The
        # real installed DNAT/Service must remain unchanged and functioning.
        closed = {key: [] for key in ("services", "headlessServices", "knownPodIPs",
                                     "ingressPolicies", "egressPolicies", "podBindings")}
        before = run("iptables", "-t", "nat", "-S", "BLOODK8S-SVC")
        require((self.vip + "/32").encode() in before and b"DNAT" in before, "no published Service to protect")
        result = subprocess.run(["python3", str(ROOT / "network/service-sync.py"), "-", "--guarded-close"],
                                input=json.dumps(closed).encode(), env=dict(self.env, **proof), cwd=ROOT,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        require(result.returncode != 0 and b"not a live ancestor" in result.stderr,
                "foreign/stale launcher was not explicitly denied closure")
        require(run("iptables", "-t", "nat", "-S", "BLOODK8S-SVC") == before,
                "foreign/stale closure changed current owner's DNAT rules")
        require(self.traffic(rows), "foreign/stale closure denied actual serving state")
        return True

    def outage(self):
        # CRI socket cannot answer while the old daemon pidfd is dead. Honest
        # API readiness must withdraw even though real shim tasks still run.
        try:
            self.cri("version")
        except subprocess.SubprocessError:
            pass
        else:
            raise AssertionError("actual dedicated CRI still reachable during announced daemon death")
        node = self.get("node", "bloodk8s")
        for condition in ("Ready", "Bloodk8sRuntimeReachable"):
            require(any(c["type"] == condition and c["status"] == "False"
                        and c["reason"] == "RuntimeStatusUnavailable" for c in node["status"]["conditions"]),
                    "Node status not truthful during daemon death")
        pods = self.pods()
        require(len(pods) == 3 and {p["metadata"]["uid"] for p in pods} == set(self.before), "desired identities changed during outage")
        for p in pods:
            old = self.before[p["metadata"]["uid"]]
            s = p["status"]
            require(s["phase"] == "Unknown" and len(s["containerStatuses"]) == 1,
                    "stale Pod phase on dead daemon")
            c = s["containerStatuses"][0]
            require(c["ready"] is False and c["containerID"] == "containerd://" + old["containerId"]
                    and c["restartCount"] == old["restartCount"], "stale Ready or corrupt accounting during outage")
        require(self.kube("get", "--raw", "/livez").strip() == b"ok", "API unavailable during CRI death")
        require(self.not_ready(), "actual HTTPS readiness did not fail 503")
        rules = run("iptables", "-t", "nat", "-S", "BLOODK8S-SVC").decode()
        require(self.vip + "/32" not in rules, "guarded Service DNAT not withdrawn on daemon death")
        endpoints = self.get("endpoints", "daemon-crash-web")
        require(not any(s.get("addresses") for s in endpoints.get("subsets", [])), "stale ready endpoints on dead daemon")
        require(self.dns_absent("daemon-crash-web") and self.dns_absent("daemon-crash-headless"),
                "stale ClusterIP or headless Service DNS on dead daemon")
        return True

    def restore_daemon(self):
        run("bash", "scripts/setup-runtime.sh", "start", env=self.env, timeout=240)
        self.daemon_down = False

    def orphan_gone(self, old):
        sandboxes, containers = self.runtime()
        require(not any(s["id"] == old["sandboxId"] or s["metadata"]["uid"] == old["uid"] for s in sandboxes), "deleted Pod sandbox still present")
        require(not any(c["id"] == old["containerId"] or c["podSandboxId"] == old["sandboxId"]
                        for c in containers), "deleted Pod container still present")
        require(not original_task_alive(old), "deleted Pod original process still alive")
        require(old["sandboxId"] not in receipt_rows(), "deleted Pod guard receipt still present")
        require((old["hostIfindex"], old["hostVeth"]) not in bridge_ports(), "deleted Pod original veth still present")
        require(old["sandboxId"] not in allocations().values(), "deleted Pod CNI IPAM still owned")
        return True

    def clean(self):
        sandboxes, containers = self.runtime()
        return (not sandboxes and not containers and not allocations() and not receipt_rows()
                and not bridge_ports() and not self.pods() and not self.get("replicasets", "-l", "app=daemon-crash-web")["items"])

    def validate_recovered(self, rows, orphan):
        require(orphan["uid"] not in rows and set(self.before) - {orphan["uid"]} <= set(rows),
                "surviving desired Pod UID lost or deleted UID reused")
        require(self.get("deployment", "daemon-crash-web")["metadata"]["uid"] == self.deployment_uid
                and self.get("deployment", "daemon-crash-web")["spec"]["replicas"] == 2, "Deployment desired state lost")
        service = self.get("service", "daemon-crash-web")
        require(service["metadata"]["uid"] == self.service_uid and service["spec"]["clusterIP"] == self.vip,
                "Service desired state or VIP lost")
        headless = self.get("service", "daemon-crash-headless")
        require(headless["metadata"]["uid"] == self.headless_uid and headless["spec"]["clusterIP"] == "None",
                "headless Service desired identity lost")
        recovery = {}
        for uid, old in self.before.items():
            if uid == orphan["uid"]:
                continue
            new = rows[uid]
            if new["containerId"] == old["containerId"]:
                require((new["pid"], new["starttime"], new["sandboxId"], new["restartCount"]) ==
                        (old["pid"], old["starttime"], old["sandboxId"], old["restartCount"]),
                        "same container ID unexpectedly changed process, sandbox or restart accounting")
                recovery[uid] = "survived"
            else:
                require(new["restartCount"] > old["restartCount"] and not original_task_alive(old),
                        "replacement lacks advanced restart accounting or duplicates old process")
                recovery[uid] = "recovered"
        self.report["survivorOutcomes"] = recovery
        self.report["replacementUID"] = next(uid for uid in rows if uid not in self.before)
        return True

    def exercise(self):
        self.phase = "fresh-private-guarded-runtime"
        require(run("bash", "scripts/guarded-mode.sh", "check").strip() == b"guarded", "guarded runtime not enabled")
        pid, fd, config_digest = owned_daemon()
        os.close(fd)
        require(self.runtime() == ([], []) and not receipt_rows() and not bridge_ports(),
                "refusing pre-existing runtime workload, receipt or bridge port")
        if IPAM.exists():
            require(not allocations(), "refusing pre-existing allocation")
        for port in (8080, 6443):
            with socket.socket() as sock:
                sock.settimeout(1)
                require(sock.connect_ex(("127.0.0.1", port)) != 0, "existing API listener")
        raw_version = self.cri("version").decode()
        require(re.search(r"(?m)^RuntimeVersion:\s*v?2\.4\.2\s*$", raw_version) is not None
                and re.search(r"(?m)^RuntimeApiVersion:\s*v1\s*$", raw_version) is not None,
                "actual pinned containerd CRI v1 not running")
        require(re.search(r"(?m)^runc version 1\.3\.4\s*$", run("runc", "--version").decode()) is not None,
                "pinned runc executable version differs")
        self.report["runtimeVersion"] = "2.4.2"
        self.report["runcVersion"] = "1.3.4"
        kubeconfig = run("bash", "scripts/kubeconfig.sh", env=self.env)
        with (self.state / "kubeconfig").open("xb") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(kubeconfig)
        view = document(self.kube("config", "view", "--raw", "-o", "json"))
        require(len(view["clusters"]) == 1 and view["clusters"][0]["cluster"]["server"] == "https://127.0.0.1:6443",
                "refusing non-local kubeconfig")
        self.scope_proven = True
        self.start_api("initial")

        self.phase = "baseline-three-real-guarded-pods"
        labels = {"fault-fixture": "containerd-sigkill", "app": "daemon-crash-web"}
        self.deployment_uid = self.create({"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "daemon-crash-web"}, "spec": {"replicas": 2, "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": {"restartPolicy": "Always",
            "containers": [{"name": "main", "image": IMAGE, "command": ["sh", "-ec",
                "mkdir -p /www; echo " + MARKER + " >/www/index.html; exec httpd -f -p 8080 -h /www"],
                "ports": [{"containerPort": 8080, "name": "http"}]}]}}}})["metadata"]["uid"]
        self.create({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "daemon-crash-client",
            "labels": {"fault-fixture": "containerd-sigkill", "app": "daemon-crash-client"}},
            "spec": {"restartPolicy": "Always",
            "containers": [{"name": "main", "image": IMAGE, "command": ["sleep", "3600"]}]}})
        svc = self.create({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "daemon-crash-web"},
            "spec": {"selector": labels, "ports": [{"port": 80, "targetPort": 8080}]}})
        self.service_uid, self.vip = svc["metadata"]["uid"], svc["spec"]["clusterIP"]
        self.headless_uid = self.create({"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "daemon-crash-headless"}, "spec": {"clusterIP": "None", "selector": labels,
            "ports": [{"name": "http", "port": 8080, "targetPort": 8080}]}})["metadata"]["uid"]
        require(ipaddress.IPv4Address(self.vip) in ipaddress.IPv4Network("10.96.0.0/16"), "invalid Service VIP")
        self.before = self.wait(240, "three exact CRI+guard+IPAM+kernel processes Running/Ready", self.all_running)
        self.wait(60, "actual PodIP, ClusterIP and FQDN HTTP baseline", lambda: self.traffic(self.before))
        old_owner = self.owner_identity()
        self.wait(20, "foreign sibling cannot close actual current-owner Service", lambda: self.reject_foreign_closure(old_owner, self.before))
        orphan = sorted([r for r in self.before.values() if r["name"].startswith("daemon-crash-web-")],
                        key=lambda r: r["name"])[0]
        self.report["baseline"] = list(self.before.values())

        self.phase = "abrupt-daemon-kill-and-honest-outage"
        new_pid, fd, digest = owned_daemon()
        require(pid == new_pid and digest == config_digest, "dedicated daemon/config changed before injection")
        try:
            # The pidfd names precisely the already-proven private daemon,
            # not a process group, shim, container process, or system runtime.
            fault_time = time.monotonic()
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            self.daemon_down = True
            require(select.select([fd], [], [], 15)[0], "SIGKILL did not terminate exact daemon")
        finally:
            os.close(fd)
        self.report["oldDaemonPID"] = pid
        self.wait(90, "dead CRI -> truthful NotReady/Unknown, live API and guarded withdrawal", self.outage)
        require(process_alive(orphan), "fixture did not retain an actual shim-managed task after abrupt daemon death")
        self.kube("delete", "pod", orphan["name"], "--wait=false")
        self.wait(30, "deleted desired UID absent while CRI unavailable",
                  lambda: all(p["metadata"]["uid"] != orphan["uid"] for p in self.pods()))
        require(process_alive(orphan), "orphan task disappeared without restored daemon")
        self.report["orphanSurvivedDeletionWhileCRIUnavailable"] = True

        self.phase = "restart-exact-daemon-and-reconcile-orphan"
        self.restore_daemon()
        replacement_pid, fd, after_digest = owned_daemon()
        try:
            require(replacement_pid != pid and after_digest == config_digest, "not a new daemon with same persisted configuration")
        finally:
            os.close(fd)
        self.report["newDaemonPID"] = replacement_pid
        rows = self.wait(240, "actual recovery: 3 Running/Ready guarded Pods", self.all_running)
        self.wait(90, "old live orphan reaped through CRI/CNI/IPAM", lambda: self.orphan_gone(orphan))
        self.validate_recovered(rows, orphan)
        self.wait(90, "Node and exact readiness recovered", self.ready_node)
        self.wait(90, "actual recovered Service/PodIP/DNS HTTP", lambda: self.traffic(rows))
        self.report["faultToGuardedTrafficRecoveryMs"] = round(1000 * (time.monotonic() - fault_time))
        self.report["recovered"] = list(rows.values())

        self.phase = "control-plane-restart-durable-identities"
        self.stop_api()
        self.start_api("restarted")
        recovered = self.wait(180, "real Pods after control-plane process restart", self.all_running)
        require(recovered == rows, "recovered identities changed across control-plane restart")
        self.validate_recovered(recovered, orphan)
        self.wait(90, "Service still serves after durable state restore", lambda: self.traffic(recovered))
        require(self.owner_identity() != old_owner, "expected new live launcher after API restart")
        self.wait(20, "stale dead-owner proof cannot close new-owner actual Service", lambda: self.reject_foreign_closure(old_owner, recovered))
        self.report["foreignAndStaleClosureDenied"] = True

        self.phase = "api-deletion-reclaims-all-actual-resources"
        self.kube("delete", "deployment", "daemon-crash-web", "--wait=false")
        self.kube("delete", "pod", "daemon-crash-client", "--wait=false")
        self.kube("delete", "service", "daemon-crash-web", "daemon-crash-headless", "--wait=false")
        self.wait(180, "all dedicated CRI containers/sandboxes, guard receipts, veths and IPAM reclaimed", self.clean)
        require(not self.pods(), "fixture Pods still exist after deletion")
        require(all(not original_task_alive(row) for row in recovered.values()), "actual container process leaked")
        self.report.update(status="passed", cleanRuntime=True, cleanCNI=True, cleanIPAM=True,
                           durableControlPlaneIdentity=True, networkHTTPVerified=True)
        self.phase = "passed"
        print("PASS: actual guarded abrupt containerd SIGKILL, orphan cleanup, durable UID/accounting and network recovery", flush=True)

    def close(self):
        # Recovery is also attempted on failed assertions, but never converts
        # their failure to success or removes CNI/IPAM/runtime files manually.
        if self.daemon_down:
            try:
                self.restore_daemon()
            except BaseException:
                print("FAIL: could not restore dedicated containerd for cleanup", flush=True)
        try:
            self.stop_api()
        finally:
            self.report["lastStage"] = self.phase
            (self.artifacts / "containerd-sigkill-result.json").write_text(json.dumps(self.report, indent=2) + "\n")
            if self.scope_proven:
                # Fixture contains only synthetic workload/identity metadata. Do
                # not dump raw state/config, kubeconfig, process env, or receipts.
                for args, name in ((["pods", "-o", "json"], "sandboxes"),
                                   (["ps", "-a", "-o", "json"], "containers")):
                    try:
                        data = document(self.cri(*args))
                        key = "items" if name == "sandboxes" else "containers"
                        safe = [{k: r.get(k) for k in ("id", "podSandboxId", "metadata", "state")}
                                for r in (data.get(key) or [])]
                        (self.artifacts / f"containerd-sigkill-final-{name}.json").write_text(json.dumps(safe))
                    except Exception:
                        pass


def main():
    require(os.uname().sysname == "Linux" and os.uname().machine == "x86_64" and os.geteuid() == 0
            and os.environ.get("BLOODK8S_E2E_DISPOSABLE") == "1", "requires rootful disposable Linux amd64 VM")
    require(os.environ.get("BLOODK8S_CRI_ENDPOINT", ENDPOINT) == ENDPOINT,
            "refusing non-dedicated CRI endpoint")
    require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"), "Linux pidfd support required for safe signal")
    artifacts = Path(os.environ.get("BLOODK8S_E2E_ARTIFACTS", ROOT / "tests/e2e/artifacts")).resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bloodk8s-daemon-sigkill-") as tmp:
        fixture = Fixture(Path(tmp), artifacts)
        try:
            fixture.exercise()
        finally:
            fixture.close()


if __name__ == "__main__":
    main()
