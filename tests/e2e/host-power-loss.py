#!/usr/bin/env python3
"""Actual single KVM guest power-loss, same disk, healthy and compound orphan trials.

No host network bridge, containerd, guest shutdown, snapshots, restored memory,
or manual CNI/IPAM cleanup. Use only a fresh GitHub-hosted disposable runner.
"""
import concurrent.futures
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
# Reuse the already qualified, pinned dependency constants; do not silently
# move to a latest cloud image or container runtime.
# Parse only the literal constants, not the multi-VM fixture's live HA setup.
import ast
parsed = ast.parse((ROOT / "tests/e2e/multi-vm-ha.py").read_text())
PINS = {}
for node in parsed.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        key = node.targets[0].id
        if key in ("IMAGE_URL", "IMAGE_SHA", "CONTAINERD_URL", "CONTAINERD_SHA", "RUNC_URL", "RUNC_SHA"):
            PINS[key] = ast.literal_eval(node.value)
KUBECTL_SHA = "7c3807c0f5c1b30110a2ff1e55da1d112a6d0096201f1beb81b269f582b5d1c5"
UNITS = ("bloodk8s-network.service", "bloodk8s-containerd.service", "bloodk8s-dns.service",
         "bloodk8s-api.service", "bloodk8s.target")
UUID = re.compile(r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$")


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def run(*args, timeout=60, data=None, cwd=ROOT):
    return subprocess.run([str(arg) for arg in args], input=data, cwd=cwd, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout


def git(*args):
    # The disposable outer fixture runs as root on a runner-owned checkout.
    # Authorize only the exact fixture checkout for read-only commands.
    return run("git", "-c", "safe.directory=" + str(ROOT), *args)


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def download(url, expected, path):
    run("curl", "--proto", "=https", "--fail", "--silent", "--show-error", "--location",
        "--retry", "3", "--max-time", "240", url, "-o", path, timeout=300)
    require(sha(path) == expected, "pinned dependency digest mismatch")


def sandbox_exit_sequence(raw):
    """Return fixed counts only, based on exact bounded journal records.

    containerd v2.4.2 logs TaskExit in the PodSandbox controller and a
    second SandboxExit in CRI. Associate both by the private exact ID in
    memory, do not double-count or publish IDs, and do not infer spontaneous
    exits when the bounded excerpt lacks the corresponding Run success.
    """
    observed = defaultdict(lambda: {"run": [], "exit": [], "stop": [], "remove": [], "codes": []})
    rejected = 0
    for line in raw.splitlines()[:4000]:
        try:
            row = json.loads(line)
            msg = row["MESSAGE"]
            ts = int(row["__MONOTONIC_TIMESTAMP"])
            if not isinstance(msg,str) or ts<0:
                raise ValueError("invalid record")
        except (ValueError,TypeError,KeyError):
            rejected += 1
            continue
        # logrus textformatter quotes inner protobuf/CRI IDs. Only normalize
        # escaped double-quotes, never evaluate arbitrary text.
        msg = msg.replace('\\"','"')
        match = re.search(r'returns sandbox id\s+"?([a-f0-9]{64})"?(?:\W|$)',msg)
        if "RunPodSandbox" in msg and match:
            observed[match.group(1)]["run"].append(ts)
        for op,key in (("StopPodSandbox","stop"),("RemovePodSandbox","remove")):
            m=re.search(op+r'\s+(?:for\s+)?[" ]*([a-f0-9]{64})(?:[" ]|$)',msg)
            if m and "returns successfully" not in msg:
                observed[m.group(1)][key].append(ts)
        if "received sandbox exit event" in msg or "received sandbox container exit event" in msg:
            m=re.search(r'(?:\bsandbox_id|\bcontainer_id|\bid)\s*:\s*"([a-f0-9]{64})"',msg)
            if m:
                item=observed[m.group(1)]
                item["exit"].append(ts)
                c=re.search(r'\bexit_status\s*:\s*([0-9]{1,10})(?:\W|$)',msg)
                # Protobuf3 zero-valued scalar may be omitted. Preserve this
                # as a distinct diagnostic class, not an observed numeric 0.
                code=int(c.group(1)) if c else None
                item["codes"].append(code if code is not None and code<=4294967295 else None)
    sequence = Counter()
    codes = Counter()
    for item in observed.values():
        if not item["exit"]:
            continue
        values=set(item["codes"])
        if len(values)==1:
            value=next(iter(values))
            codes[str(value) if value is not None else "fieldOmittedOrUnparsed"]+=1
        else:
            codes["conflictingOrIncompleteEvents"]+=1
        exit_at=min(item["exit"])
        if not item["run"]:
            sequence["exitWithoutObservedRunReturn"]+=1
            continue
        run_at=min(item["run"])
        stops=item["stop"]+item["remove"]
        if any(t<=exit_at for t in stops):
            sequence["stopOrRemoveObservedBeforeOrAtFirstExit"]+=1
        elif exit_at<run_at:
            sequence["exitBeforeObservedRunReturnNoPriorStopObserved"]+=1
        elif exit_at==run_at:
            sequence["exitAtObservedRunReturnNoPriorStopObserved"]+=1
        else:
            sequence["exitAfterObservedRunReturnNoPriorStopObserved"]+=1
        if any(t>exit_at for t in stops):
            sequence["stopOrRemoveObservedAfterFirstExit"]+=1
    return {"rejectedJournalRecords":rejected,"uniqueSandboxExitCodes":dict(codes),
            "monotonicEventOrderCounts":dict(sequence),
            "pairedSandboxExitEventTypes":sum(len(x["exit"])>=2 for x in observed.values()),
            "runReturnWithoutObservedExit":sum(bool(x["run"]) and not x["exit"] for x in observed.values())}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def exact_artifact(work):
    # Only tracked source files + the exact tested native/adapter binaries
    # are sent to the guest. No repository state, local credentials, keys,
    # build caches or private file trees.
    payload = work / "payload"
    payload.mkdir(mode=0o700)
    selection = ("scripts", "network", "packaging/systemd", "tests/e2e/containerd-sigkill.py",
                 "tests/e2e/host-power-loss-guest.py")
    names = git("ls-files", "-z", "--", *selection).decode().split("\0")
    files = [n for n in names if n]
    require(all((ROOT / name).is_file() and not (ROOT / name).is_symlink() for name in files),
            "guest payload contains non-regular source")
    require(git("diff", "--name-only", "HEAD", "--", *selection).strip() == b"",
            "tracked guest payload differs from exact tested commit")
    binaries = ["bloodk8s", "bloodk8s-worker", "blood-cri", "blood-tls"]
    run("sha256sum", "-c", "SHA256SUMS", cwd=ROOT / "bin")
    files += ["bin/" + n for n in binaries]
    checksums = []
    for name in files:
        target = payload / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
        target.chmod(0o755 if os.access(ROOT / name, os.X_OK) else 0o644)
        checksums.append(sha(target) + "  " + name)
    (payload / "VM-SHA256SUMS").write_text("\n".join(sorted(checksums)) + "\n")
    archive = work / "guest.tar.gz"
    with tarfile.open(archive, "w:gz") as dest:
        for name in sorted(files + ["VM-SHA256SUMS"]):
            dest.add(payload / name, arcname=name, recursive=False)
    return archive


class Guest:
    def __init__(self, work, image):
        self.work, self.image = work, image
        self.disk = work / "disk.qcow2"
        self.seed = work / "seed.iso"
        self.qmp = work / "qmp.sock"
        self.key = work / "ssh-key"
        self.known = work / "known-hosts"
        self.port = free_port()
        self.proc = None
        self.pidfd = None
        self.serial = None
        self.generation = 0
        self.known_ready = False
        self.mac = "52:54:00:fa:71:02"
        run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", image, self.disk, "16G")
        self.disk_identity = self.disk.stat().st_dev, self.disk.stat().st_ino
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key)
        public = self.key.with_suffix(".pub").read_text().strip()
        (work / "user-data").write_text("#cloud-config\nusers:\n  - default\nssh_authorized_keys:\n  - "
            + public + "\nssh_pwauth: false\ndisable_root: true\npackage_update: false\n")
        (work / "meta-data").write_text("instance-id: bloodk8s-power-loss\nlocal-hostname: blood-power-loss\n")
        (work / "network-config").write_text("version: 2\nethernets:\n  uplink:\n    match:\n"
            "      macaddress: " + self.mac + "\n    set-name: egress0\n    dhcp4: true\n    dhcp6: false\n")
        run("cloud-localds", "--network-config", work / "network-config", self.seed,
            work / "user-data", work / "meta-data")

    def start(self):
        require(self.proc is None, "VM already running")
        require((self.disk.stat().st_dev, self.disk.stat().st_ino) == self.disk_identity, "persistent disk replaced")
        require(not self.qmp.exists() and not self.qmp.is_symlink(), "unexpected private QMP socket")
        self.generation += 1
        self.serial = self.work / f"serial-{self.generation}.log"
        self.argv = [str(shutil.which("qemu-system-x86_64")), "-accel", "kvm", "-cpu", "host", "-machine", "q35",
                     "-smp", "2", "-m", "3072", "-no-reboot", "-display", "none", "-monitor", "none",
                     "-serial", f"file:{self.serial}", "-qmp", f"unix:{self.qmp},server=on,wait=off",
                     "-drive", f"file={self.disk},if=virtio,format=qcow2,cache=none",
                     "-drive", f"file={self.seed},media=cdrom,readonly=on,format=raw",
                     "-netdev", f"user,id=egress,hostfwd=tcp:127.0.0.1:{self.port}-:22",
                     "-device", f"virtio-net-pci,netdev=egress,mac={self.mac}"]
        require(self.argv[0] != "None", "QEMU unavailable")
        with (self.work / f"qemu-{self.generation}.log").open("wb") as out:
            self.proc = subprocess.Popen(self.argv, stdout=out, stderr=out)
        self.pidfd = os.pidfd_open(self.proc.pid)
        self.wait("private QMP socket ready", lambda: self.qmp.is_socket(), 20)
        self.prove_running()
        print(f"Actual KVM guest generation {self.generation}, same private qcow2 disk", flush=True)

    def qmp_queries(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(str(self.qmp))
            peer, _, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(peer == self.proc.pid, "QMP peer differs from exact child")
            with sock.makefile("rwb") as channel:
                greeting = json.loads(channel.readline(65537))
                require("QMP" in greeting, "invalid QMP greeting")
                responses = {}
                for n, command in enumerate(("qmp_capabilities", "query-kvm", "query-status", "query-block")):
                    channel.write(json.dumps({"execute": command, "id": n}).encode() + b"\n")
                    channel.flush()
                    for _ in range(16):
                        raw = channel.readline(65537)
                        require(raw and len(raw) <= 65536, "QMP response invalid")
                        obj = json.loads(raw)
                        if obj.get("id") == n:
                            require("return" in obj, "QMP actual read failed")
                            responses[command] = obj["return"]
                            break
                    else:
                        raise AssertionError("QMP reply missing")
                return responses

    def prove_running(self):
        require(self.proc.poll() is None and not select.select([self.pidfd], [], [], 0)[0], "QEMU child not alive")
        proc = Path("/proc") / str(self.proc.pid)
        require(Path(os.readlink(proc / "exe")) == Path(self.argv[0]).resolve(), "not exact QEMU process")
        require((proc / "cmdline").read_bytes().split(b"\0") == [os.fsencode(arg) for arg in self.argv] + [b""],
                "QEMU process arguments differ")
        q = self.qmp_queries()
        require(q["query-kvm"] == {"enabled": True, "present": True}, "actual hardware KVM not enabled")
        require(q["query-status"]["running"] is True and q["query-status"]["status"] == "running", "guest not running")
        disks = [x["inserted"] for x in q["query-block"] if x.get("inserted", {}).get("image", {}).get("filename") == str(self.disk)]
        require(len(disks) == 1 and disks[0]["image"]["format"] == "qcow2"
                and disks[0]["ro"] is False and disks[0]["cache"]["direct"] is True and disks[0]["cache"]["no-flush"] is False,
                "exact direct-cache persistent disk not attached")
        return True

    def wait(self, label, predicate, seconds):
        start = time.monotonic()
        last = None
        next_log = start + 25
        while time.monotonic() < start + seconds:
            require(self.proc is not None and self.proc.poll() is None, "QEMU exited before " + label)
            try:
                result = predicate()
                if result is not None and result is not False:
                    print("PASS:", label, flush=True)
                    return result
            except (OSError, subprocess.SubprocessError, ValueError, KeyError, AssertionError) as exc:
                last = exc
            if time.monotonic() >= next_log:
                print("Actual guest wait " + label + " elapsed=" + str(int(time.monotonic()-start))
                      + " last=" + (type(last).__name__ if last else "not-ready"), flush=True)
                next_log = time.monotonic() + 25
            time.sleep(2)
        raise AssertionError(f"timeout: {label}, last={type(last).__name__ if last else 'predicate-false'}")

    def ssh_args(self):
        return ["-i", self.key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ConnectionAttempts=1",
                "-o", "StrictHostKeyChecking=" + ("yes" if self.known_ready else "accept-new"),
                "-o", f"UserKnownHostsFile={self.known}", "-o", "LogLevel=ERROR"]

    def ssh(self, command, timeout=60, data=None):
        return run("ssh", "-p", self.port, *self.ssh_args(), "ubuntu@127.0.0.1", command,
                   timeout=timeout, data=data)

    def upload(self, path, dest):
        run("scp", "-P", self.port, *self.ssh_args(), path, "ubuntu@127.0.0.1:" + dest, timeout=180)

    def await_boot(self):
        self.wait("actual guest SSH", lambda: self.ssh("true", timeout=20) == b"", 300)
        self.known_ready = True
        self.wait("actual cloud-init complete", lambda: self.ssh("cloud-init status", timeout=20).strip() == b"status: done", 240)
        require(self.ssh("cat /proc/1/comm").strip() == b"systemd", "guest did not boot real Linux systemd")
        boot = self.ssh("cat /proc/sys/kernel/random/boot_id").decode().strip()
        require(UUID.fullmatch(boot) and boot != Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "guest did not have independent Linux kernel boot")
        return boot

    def provision(self, artifact, containerd, runc, kubectl, commit):
        require(self.generation == 1, "never reinstall after guest power loss")
        for local, remote in ((artifact, "guest.tar.gz"), (containerd, "containerd.tar.gz"),
                              (runc, "runc"), (kubectl, "kubectl")):
            self.upload(local, "/tmp/" + remote)
        sums = "\n".join(f"{sha(local)}  /tmp/{remote}" for local, remote in
            ((artifact, "guest.tar.gz"), (containerd, "containerd.tar.gz"), (runc, "runc"), (kubectl, "kubectl"))) + "\n"
        self.ssh("sha256sum -c -", data=sums.encode())
        rel = "/opt/bloodk8s/releases/" + commit
        command = f"""set -eu
for dir in /opt/bloodk8s /var/lib/bloodk8s /run/bloodk8s /usr/local/lib/bloodk8s; do test ! -e "$dir"; done
{ ' '.join(['test ! -e /etc/systemd/system/'+name+'; ' for name in UNITS]) }
install -d -m 0755 {rel} /usr/local/bin
tar --no-same-owner -xzf /tmp/guest.tar.gz -C {rel}
cd {rel}
sha256sum -c VM-SHA256SUMS
tar --no-same-owner -xzf /tmp/containerd.tar.gz -C /usr/local bin/containerd bin/containerd-shim-runc-v2
install -o root -g root -m 0755 /tmp/runc /usr/local/bin/runc
install -o root -g root -m 0755 /tmp/kubectl /usr/local/bin/kubectl
/usr/local/bin/containerd --version | grep -F v2.4.2
/usr/local/bin/runc --version | grep -F 'runc version 1.3.4'
/usr/local/bin/kubectl version --client -o json | grep -F v1.30.0
ln -s {rel} /opt/bloodk8s/current
BLOODK8S_GUARDED_RUNTIME=1 bash scripts/guarded-mode.sh enable
bash scripts/setup-runtime.sh install
umask 077
printf 'bloodk8s-host-power-loss-v1\\n' >/var/lib/bloodk8s/power-loss-fixture
for unit in {' '.join(UNITS)}; do install -m 0644 packaging/systemd/"$unit" /etc/systemd/system/"$unit"; done
systemd-analyze verify --man=no {' '.join('/etc/systemd/system/'+name for name in UNITS)}
systemctl daemon-reload
systemctl enable --now bloodk8s.target
# This initial installation is fully committed before testing workload
# durability. The actual fault phases never issue a guest sync/shutdown.
sync
"""
        self.ssh("sudo bash -se", data=command.encode(), timeout=600)

    def phase(self, action, body=None, timeout=360):
        command = "sudo env BLOODK8S_HOST_POWER_LOSS_GUEST=1 python3 /opt/bloodk8s/current/tests/e2e/host-power-loss-guest.py " + action
        raw = subprocess.run(["ssh", "-p", str(self.port), *[str(a) for a in self.ssh_args()],
                              "ubuntu@127.0.0.1", command],
                             input=None if body is None else json.dumps(body).encode(), timeout=timeout,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stderr = raw.stderr.decode(errors="replace")
        # Only exact fixture-owned labels; arbitrary process output cannot
        # become public CI diagnostics. Errors are classified, not echoed.
        labels = ("persistent systemd target and all exact units active",
                  "actual HTTPS/API, dedicated CRI and CoreDNS ready",
                  "Node observed Ready with runtime reachable",
                  "three real guarded Ready Pods and exact complete inventory",
                  "actual PodIP, ClusterIP, FQDN and headless HTTP",
                  "compound setup actual CRI unavailable with guarded withdrawal",
                  "desired Pod deleted while real old task survives",
                  "all actual CRI/CNI/IPAM resources reclaimed through API")
        lines = stderr.splitlines()
        for label in labels:
            if "PASS: " + label in lines:
                print("PASS:", label, flush=True)
        # Independent fixed diagnostic milestones only; no arbitrary stderr.
        if action == "diagnostic":
            for line in lines:
                if re.fullmatch(r"DIAGNOSTIC: (boot|livez|readyz|externalCriCheck|externalDnsCheck|nodeConditions|apiPodPhaseCounts|runtime|runtimeInventory) (begin|observed|[A-Za-z]{1,48}Error|BadStatusLine|IncompleteRead|RemoteDisconnected|TimeoutExpired|other)", line):
                    print(line, flush=True)
        if raw.returncode:
            stage = next((label for label in labels if "timeout: " + label in stderr), "guest phase prerequisites or observation")
            known_errors = ("actual sandbox identity not exact", "actual running container cardinality differs",
                "actual container/attempt differs", "actual CNI IP differs", "guard receipt mismatch",
                "guarded host veth absent", "real IPAM allocation belongs to different sandbox",
                "unexpected retained runtime/CNI resources", "container inventory differs from current exact Pods",
                "actual guarded PodIP/Service/DNS marker missing", "Pod not actual Ready",
                "old runtime identity", "not exact dedicated containerd config",
                "actual pinned CRI/runc version differs after reboot", "actual process is not the identified container",
                "stale Pod phase", "guarded Service DNAT not withdrawn", "stale ClusterIP or headless Service DNS")
            failure = [label for label in known_errors if label in stderr]
            print(json.dumps({"guestPhase": action, "exitCode": raw.returncode, "stage": stage,
                              "knownFailurePredicates": failure,
                              "assertion": "AssertionError" in stderr,
                              "subprocessError": "CalledProcessError" in stderr,
                              "timeoutError": "TimeoutExpired" in stderr,
                              "keyError": "KeyError" in stderr,
                              "nameError": "NameError" in stderr}, sort_keys=True), flush=True)
            raise AssertionError("guest phase failed: " + action)
        return json.loads(raw.stdout)

    def power_cut(self):
        self.prove_running()
        # No guest stop, ACPI/QMP quit, savevm, snapshot or sync. Kill only
        # the verified child process; a dead pidfd and SIGKILL exit are mandatory.
        signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
        require(select.select([self.pidfd], [], [], 15)[0], "QEMU did not die after power cut")
        require(self.proc.wait(timeout=15) == -signal.SIGKILL, "QEMU did not exit due to SIGKILL")
        os.close(self.pidfd)
        self.proc = self.pidfd = None
        # QEMU may leave stale private Unix socket name; the disk and guest
        # runtime state are never modified here.
        if self.qmp.exists():
            require(self.qmp.is_socket(), "stale QMP pathname changed type")
            self.qmp.unlink()
        require((self.disk.stat().st_dev, self.disk.stat().st_ino) == self.disk_identity, "disk identity changed across power cut")

    def diagnostics(self, artifacts):
        if self.proc is not None and self.proc.poll() is None and self.known_ready:
            summary = {"unitStates": {}}
            for unit in UNITS:
                try:
                    raw = self.ssh("sudo systemctl show -p ActiveState -p SubState -p Result "
                        "-p NRestarts -p ExecMainStatus " + unit, timeout=8).decode(errors="replace")
                    fields = {}
                    for line in raw.splitlines():
                        key, _, value = line.partition("=")
                        if key in ("ActiveState","SubState","Result","NRestarts","ExecMainStatus") and re.fullmatch(r"[A-Za-z0-9_-]{0,64}",value):
                            fields[key] = value
                    summary["unitStates"][unit] = fields
                except (OSError, subprocess.SubprocessError) as exc:
                    summary["unitStates"][unit] = {"probeUnavailable": type(exc).__name__}
            try:
                journal = self.ssh("sudo journalctl --no-pager -b -n 200 "
                    + " ".join("-u " + unit for unit in UNITS if unit.endswith(".service")), timeout=30).decode(errors="replace")
                events = ("RunPodSandbox","CreateContainer","StartContainer","RemoveContainer",
                          "StopPodSandbox","RemovePodSandbox","host-mac-mismatch",
                          "Dataplane mutation refused","Service sync failed","RuntimeStatusUnavailable",
                          "failed to setup network","failed to load","not found","CNI")
                summary["fixedJournalEventCounts"] = {event:journal.count(event) for event in events}
            except (OSError, subprocess.SubprocessError) as exc:
                summary["combinedJournalUnavailable"] = type(exc).__name__
            # This already-qualified outer SSH observation is independent
            # of the guest diagnostic Python program and its API probes.
            phrases = (
                "failed to create sandbox", "failed to start sandbox", "failed to reserve sandbox name",
                "name is reserved", "already reserved", "failed to create containerd task",
                "failed to create containerd container", "failed to create shim task", "failed to create task",
                "failed to mount", "failed to create snapshot", "failed to setup network",
                "failed to setup sandbox", "failed to destroy network", "failed to get netns",
                "failed to get network namespace", "failed to get sandbox status", "failed to load sandbox",
                "failed to recover sandbox", "failed to recover", "failed to get sandbox",
                "sandbox is not ready", "sandbox not found", "sandbox container not found",
                "already exists", "no such file or directory", "file exists", "permission denied",
                "failed to remove", "failed to delete", "failed to stop", "failed to find",
                "failed to unmount", "failed to cleanup", "failed to clean up", "not found",
                "operation not permitted", "context deadline exceeded", "networkPlugin cni",
                "bloodk8s veth guard rejected configuration", "host-mac-mismatch",
                "failed to allocate", "no IP addresses available",
                "missing or host network namespace", "sandbox namespace identity changed",
                "reciprocal veth identity", "actual MAC differs", "actual IPv4 differs",
                "guard receipt address or namespace identity mismatch", "observed veth differs from guard receipt",
                "missing or extra guard filters", "CRI run-sandbox failed", "CRI remove-sandbox failed",
                "CRI stop-sandbox failed", "CRI list-sandboxes failed", "CRI sandbox-status failed",
                "Dataplane mutation refused", "Service sync failed", "returns sandbox id",
                "TaskExit", "task exit", "sandbox exited", "sandbox exit", "exit event",
                "failed to wait sandbox", "failed to start sandbox container",
                "durable IPAM exact allocation owner mismatch", "durable IPAM lock unavailable")
            operations = ("RunPodSandbox", "CreateContainer", "StartContainer",
                          "StopPodSandbox", "RemovePodSandbox", "RemoveContainer")
            for unit, name in (("bloodk8s-containerd.service", "containerd"), ("bloodk8s-api.service", "nativeApi")):
                try:
                    lines = self.ssh("sudo journalctl --no-pager -b -n 1000 -u " + unit, timeout=30).decode(errors="replace").lower().splitlines()
                    summary[name + "FixedErrorCounts"] = {phrase: sum(phrase.lower() in line for line in lines) for phrase in phrases}
                    summary[name + "OperationLineCounts"] = {op: {
                        "total": sum(op.lower() in line for line in lines),
                        "failedOrError": sum(op.lower() in line and ("failed" in line or "error" in line) for line in lines),
                        "succeeded": sum(op.lower() in line and ("succeeded" in line or "returns sandbox id" in line or "returns successfully" in line) for line in lines)
                    } for op in operations}
                except (OSError, subprocess.SubprocessError) as exc:
                    summary[name + "DiagnosticUnavailable"] = type(exc).__name__
            try:
                journal_json = self.ssh("sudo journalctl --no-pager -b -n 2000 -o json "
                    "--output-fields=MESSAGE,__MONOTONIC_TIMESTAMP -u bloodk8s-containerd.service",timeout=30).decode(errors="replace")
                summary["sandboxExitSequence"] = sandbox_exit_sequence(journal_json)
            except (OSError, subprocess.SubprocessError) as exc:
                summary["sandboxExitSequenceUnavailable"] = type(exc).__name__
            try:
                kernel = self.ssh("sudo journalctl --no-pager -b -k -n 1000 -o cat",timeout=30).decode(errors="replace").lower()
                flags=("out of memory","oom-kill","oom_reaper","killed process","segfault at",
                       "trap invalid opcode","general protection fault","i/o error","ext4-fs error",
                       "buffer i/o error","memory cgroup out of memory")
                summary["kernelFixedFailureCounts"]={flag:kernel.count(flag) for flag in flags}
            except (OSError, subprocess.SubprocessError) as exc:
                summary["kernelDiagnosticUnavailable"] = type(exc).__name__
            (artifacts / "guest-unit-diagnostics.json").write_text(json.dumps(summary,sort_keys=True,indent=2))
            try:
                # The guest helper exposes only fixed categories and bounded
                # counters; it cannot perform runtime mutations in this phase.
                components = self.phase("diagnostic", timeout=180)
            except (OSError, subprocess.SubprocessError, AssertionError, ValueError) as exc:
                components = {"componentDiagnosticUnavailable": type(exc).__name__}
            (artifacts / "guest-component-diagnostics.json").write_text(json.dumps(components,sort_keys=True,indent=2))
        # Never publish raw serial, guest journal, credentials, disk or QEMU
        # argv/path text. Preserve fixed boot flags and error-class counts.
        for path in self.work.glob("serial-*.log"):
            with path.open("rb") as source:
                source.seek(max(0, source.seek(0, os.SEEK_END)-131072))
                serial = source.read(131072)
            summary = {"linuxBootSeen": b"Linux version" in serial,
                       "cloudInitDoneSeen": b"DataSourceNoCloud" in serial and b"finished at" in serial}
            (artifacts / (path.stem + "-milestones.json")).write_text(json.dumps(summary))
        for log in self.work.glob("qemu-*.log"):
            with log.open("rb") as stream:
                stream.seek(max(0, stream.seek(0, os.SEEK_END)-8192))
                raw=stream.read(8192).decode(errors="replace").lower()
            classes=("kvm","permission denied","address already in use","could not","i/o error",
                     "failed","not supported","invalid parameter")
            (artifacts / (log.stem + "-diagnostics.json")).write_text(json.dumps(
                {"fixedQemuErrorCounts": {event:raw.count(event) for event in classes}}))

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            # Failure cleanup only for this verified child in the private
            # fixture. Do not operate on arbitrary PID or host service.
            if self.pidfd is not None:
                signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
            else:
                self.proc.kill()  # failed start only; owned Popen child
            self.proc.wait(timeout=15)
        if self.pidfd is not None:
            os.close(self.pidfd)
        self.proc = self.pidfd = None


def prove_durable(before, after, expected_ack, *, orphan=None):
    require(after["boot"]["bootID"] != before["boot"]["bootID"] and
            after["boot"]["machineIdDigest"] == before["boot"]["machineIdDigest"] and
            after["boot"]["rootFilesystemUUID"] == before["boot"]["rootFilesystemUUID"],
            "not new kernel on same persisted guest disk")
    require(after["tlsLeafSha256"] == before["tlsLeafSha256"], "guest API trust identity changed")
    require(after["dedicatedContainerdConfigSha256"] == before["dedicatedContainerdConfigSha256"]
            and after["runtimeVersion"] == before["runtimeVersion"] == "2.4.2"
            and after["runcVersion"] == before["runcVersion"] == "1.3.4", "actual pinned runtime identity/config changed")
    for name, ack in expected_ack.items():
        require(after["acks"].get(name) == ack, "acknowledged durable Namespace UID/resourceVersion lost: " + name)
    for key, old in before["desired"].items():
        new = after["desired"][key]
        require(new["uid"] == old["uid"] and int(new["resourceVersion"]) >= int(old["resourceVersion"]),
                "durable desired UID/RV regressed")
        if key != "bloodk8s":  # Node capacity/status are boot-local observations
            require(new["specDigest"] == old["specDigest"] and new["generation"] == old["generation"],
                    "durable desired spec/generation changed")
    survivors = set(before["rows"]) - ({orphan} if orphan else set())
    require(survivors <= set(after["rows"]) and (orphan is None or orphan not in after["rows"]),
            "durable survivor UID lost or deleted orphan UID reused")
    new_uids = set(after["rows"]) - set(before["rows"])
    require(len(new_uids) == (1 if orphan else 0), "unexpected replacement UID cardinality")
    for uid in survivors:
        old, new = before["rows"][uid], after["rows"][uid]
        require(new["containerId"] != old["containerId"] and new["sandboxId"] != old["sandboxId"],
                "old task/sandbox identity reused across fresh kernel boot")
        require(new["restartCount"] > old["restartCount"], "new actual container lacks advanced restartCount")
        require(int(after["pods"][uid]["resourceVersion"]) > int(before["pods"][uid]["resourceVersion"])
                and after["pods"][uid]["specDigest"] == before["pods"][uid]["specDigest"], "durable Pod UID/RV/spec mismatch")
    for key in ("sandboxes", "containers", "receipts", "ipamOwners"):
        require(not set(before["inventory"][key]) & set(after["inventory"][key]),
                "pre-power-loss runtime identity leaked: " + key)
    return {"survivingDesiredPodUids": len(survivors), "replacementUids": len(new_uids),
            "allActualContainerAttemptsAdvanced": True, "oldRuntimeCniIpamIdentitiesGone": True,
            "acknowledgedNamespacesExactUidRv": len(expected_ack), "actualGuestBootChanged": True,
            "samePersistentFilesystemAndTlsIdentity": True, "actualGuardedHttpVerified": True}


def verify_image_syncfs_snapshot(snapshot):
    proof=snapshot.get("actualImageSyncfsProof")
    require(isinstance(proof,dict) and set(proof)=={"durableFreshProfileMarker","imagePullWithSyncFsConfigured",
            "pinnedContainerdConfigDumpRetainsSetting","actualCurrentDaemonLocalPullFallbackObserved","actualDedicatedCriReady"}
            and all(value is True for value in proof.values()),"exact actual image durability profile proof missing")


def main():
    require(os.geteuid() == 0 and os.uname().sysname == "Linux" and os.uname().machine == "x86_64"
            and os.environ.get("BLOODK8S_HOST_POWER_LOSS_DISPOSABLE") == "1"
            and os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "requires explicit fresh rootful GitHub-hosted Linux amd64 runner")
    require(Path("/dev/kvm").is_char_device() and os.access("/dev/kvm", os.R_OK | os.W_OK),
            "actual KVM unavailable; never substitute TCG or mock for this gate")
    require(len(PINS) == 6 and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
            "pinned dependency/real pidfd missing")
    commit = git("rev-parse", "HEAD").decode().strip()
    require(re.fullmatch(r"[a-f0-9]{40}", commit), "invalid tested commit")
    artifacts = Path(os.environ["BLOODK8S_HOST_POWER_LOSS_EVIDENCE"]).resolve()
    require(artifacts.is_dir() and not any(artifacts.iterdir()), "evidence directory must be fresh")
    report = {"status": "not-passed", "sourceCommit": commit, "physicalHostPowerLossVerified": False,
              "multiHostRuntimeHaVerified": False, "actualGuestPowerLossVerified": False, "trials": []}
    guest = None
    with tempfile.TemporaryDirectory(prefix="bloodk8s-power-loss-") as tmp:
        work = Path(tmp)
        try:
            image, containerd, runc = (work / name for name in ("ubuntu.qcow2", "containerd.tgz", "runc"))
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                pending = [pool.submit(download, PINS[prefix+"_URL"], PINS[prefix+"_SHA"], path)
                           for prefix, path in (("IMAGE", image), ("CONTAINERD", containerd), ("RUNC", runc))]
                for job in pending:
                    job.result()
            require(json.loads(run("qemu-img", "info", "--output=json", image))["format"] == "qcow2",
                    "unexpected cloud image format")
            kubectl = Path("/usr/local/bin/kubectl")
            require(sha(kubectl) == KUBECTL_SHA, "fixture kubectl does not match pinned official digest")
            artifact = exact_artifact(work)
            guest = Guest(work, image)
            report["stage"] = "initial-boot"
            guest.start()
            first_boot = guest.await_boot()
            guest.provision(artifact, containerd, runc, kubectl, commit)
            baseline = guest.phase("initial", timeout=540)
            require(baseline["boot"]["bootID"] == first_boot, "initial boot observation mismatch")
            verify_image_syncfs_snapshot(baseline)
            report["baseline"] = baseline
            report["stage"] = "healthy-host-abrupt-power-cut"
            ack1 = guest.phase("ack-one", timeout=30)
            report["healthyAcknowledgedNamespace"] = ack1
            fault = time.monotonic()
            guest.power_cut()
            report["healthyCut"] = {"actualKvm": True, "exactQemuPidfdSigkill": True,
                                    "samePersistentDiskInode": True, "newKernelBoot": False}
            guest.start()
            boot2 = guest.await_boot()
            require(boot2 != first_boot, "first VM did not really reboot")
            report["healthyCut"].update(newKernelBoot=True, afterBootID=boot2)
            restored = guest.phase("snapshot", timeout=540)
            verify_image_syncfs_snapshot(restored)
            report["firstRestored"] = restored
            healthy = prove_durable(baseline, restored, {"power-loss-ack-one": ack1})
            healthy.update(case="healthy-guest-abrupt-sigkill", faultToRestoredGuardedTrafficMs=round((time.monotonic()-fault)*1000))
            report["trials"].append(healthy)
            print("PASS: healthy KVM guest SIGKILL and same-disk real durable recovery", flush=True)

            report["stage"] = "compound-orphan-then-abrupt-power-cut"
            orphan_uid = sorted(uid for uid, row in restored["rows"].items()
                                if row["name"].startswith("daemon-crash-web-"))[0]
            compound = guest.phase("compound-ack", {"orphanUid": orphan_uid, "snapshot": restored}, timeout=160)
            require(compound["orphanUid"] == orphan_uid and compound["oldLiveTaskProvenAfterDeletion"] is True,
                    "compound failure did not produce real live orphan")
            report["compoundAcknowledgedNamespace"] = compound["ack"]
            fault = time.monotonic()
            guest.power_cut()
            report["compoundCut"] = {"actualKvm": True, "exactQemuPidfdSigkill": True,
                                     "samePersistentDiskInode": True, "newKernelBoot": False}
            guest.start()
            boot3 = guest.await_boot()
            require(boot3 not in (first_boot, boot2), "second VM did not really reboot")
            report["compoundCut"].update(newKernelBoot=True, afterBootID=boot3)
            final = guest.phase("snapshot", timeout=540)
            verify_image_syncfs_snapshot(final)
            report["secondRestored"] = final
            second = prove_durable(restored, final, {"power-loss-ack-one": ack1, "power-loss-ack-two": compound["ack"]}, orphan=orphan_uid)
            second.update(case="compound-dead-cri-deleted-live-orphan-then-guest-sigkill",
                          liveOrphanBeforeWholeVmLoss=True, orphanUidAbsentAndActualResourcesReclaimed=True,
                          faultToRestoredGuardedTrafficMs=round((time.monotonic()-fault)*1000))
            report["trials"].append(second)
            report["stage"] = "final-api-cleanup"
            clean = guest.phase("clean", timeout=240)
            require(set(clean) == {"containers", "sandboxes", "receipts", "veths", "allocations"} and
                    all(value == 0 for value in clean.values()), "final actual resources leaked")
            report.update(status="passed", stage="passed", actualGuestPowerLossVerified=True,
                          actualKvmVerified=True, freshKernelBoots=3, finalInventory=clean)
            print("PASS: compound KVM guest SIGKILL and actual live orphan cleanup; final CRI/CNI/IPAM empty", flush=True)
        finally:
            try:
                if guest is not None:
                    try:
                        guest.diagnostics(artifacts)
                    finally:
                        guest.close()
            finally:
                (artifacts / "host-power-loss-result.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
