#!/usr/bin/env bash
# Static unit and shell validation, never installs, enables or starts units.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
command -v systemd-analyze >/dev/null || { echo "systemd-analyze is required for unit validation" >&2; exit 1; }
for script in scripts/setup-runtime.sh scripts/systemd-health.sh scripts/run.sh scripts/run-ha-api.sh scripts/run-worker.sh scripts/setup-worker-runtime.sh scripts/serve-api.sh; do
    bash -n "$script"
done
systemd-analyze verify --man=no packaging/systemd/*.service packaging/systemd/bloodk8s.target
systemd-analyze verify --man=no packaging/systemd/root-immutable/*.service packaging/systemd/root-immutable/bloodk8s.target
# The executable scripts must remain packaged; verify critical lifecycle
# contracts in addition to systemd's parser and dependency-graph checks.
python3 - <<'PY'
from configparser import ConfigParser
from pathlib import Path
base = Path("packaging/systemd")
services = {
    "network": "setup-runtime.sh prepare",
    "containerd": "setup-runtime.sh containerd-foreground",
    "dns": "setup-runtime.sh dns-foreground",
    "api": "run.sh",
}
def read(name):
    unit = ConfigParser(interpolation=None, strict=False)
    assert unit.read(base / name), name
    return unit
target = read("bloodk8s.target")
for name, entry in services.items():
    unit_name = f"bloodk8s-{name}.service"
    unit = read(unit_name)
    assert unit_name in target["Unit"]["Wants"].split()
    assert "bloodk8s.target" in unit["Unit"]["PartOf"].split()
    script = Path("scripts") / entry.split()[0]
    assert script.is_file()
    svc = unit["Service"]
    assert svc["ExecStart"] == "/bin/bash /opt/bloodk8s/current/scripts/" + entry
    assert svc["User"] == svc["Group"] == "root" and svc["UMask"] == ("0022" if name == "containerd" else "0077")
    assert "ExecStop" not in svc, "No destructive stop operations"
    if name != "network":
        assert svc["Type"] == "exec" and svc["Restart"] == "always"
        assert "bloodk8s-network.service" in unit["Unit"]["Requires"].split()
        expected = {
          "containerd": "setup-runtime.sh cri-ready",
          "dns": "setup-runtime.sh dns-ready",
          "api": "systemd-health.sh wait-live",
        }[name]
        assert svc["ExecStartPost"] == "/bin/bash /opt/bloodk8s/current/scripts/" + expected
assert read("bloodk8s-api.service")["Service"]["SuccessExitStatus"] == "143"
assert read("bloodk8s-containerd.service")["Service"]["Delegate"] == "yes"
assert read("bloodk8s-containerd.service")["Service"]["KillMode"] == "process"
worker = read("bloodk8s-worker.service")
assert "bloodk8s-worker.service" not in target["Unit"]["Wants"].split()
assert worker["Service"]["ExecStart"] == "/bin/bash /opt/bloodk8s/current/scripts/run-worker.sh /etc/bloodk8s/worker.json"
assert worker["Service"]["User"] == worker["Service"]["Group"] == "root"
assert worker["Service"]["NoNewPrivileges"] == "true"
assert worker["Service"]["CapabilityBoundingSet"] == ""
assert worker["Service"]["StateDirectoryMode"] == "0700"
assert Path("scripts/run-worker.sh").is_file()
worker_runtime = read("bloodk8s-worker-containerd.service")
assert "bloodk8s-worker-containerd.service" not in target["Unit"]["Wants"].split()
assert "bloodk8s-containerd.service" in worker_runtime["Unit"]["Conflicts"].split()
assert worker_runtime["Service"]["ExecStart"] == "/bin/bash /opt/bloodk8s/current/scripts/setup-worker-runtime.sh foreground"
assert worker_runtime["Service"]["ExecStartPost"] == "/bin/bash /opt/bloodk8s/current/scripts/setup-worker-runtime.sh ready"
assert worker_runtime["Service"]["Delegate"] == "yes"
assert "ExecStop" not in worker_runtime["Service"]
ha = read("bloodk8s-ha-api.service")
svc = ha["Service"]
assert "bloodk8s-ha-api.service" not in target["Unit"]["Wants"].split()
assert "PartOf" not in ha["Unit"] and "Requires" not in ha["Unit"] and "Conflicts" not in ha["Unit"]
assert svc["User"] == svc["Group"] == "bloodk8s-ha"
assert svc["SupplementaryGroups"] == "" and svc["CapabilityBoundingSet"] == "" and svc["AmbientCapabilities"] == ""
assert svc["NoNewPrivileges"] == "yes" and svc["ProtectSystem"] == "strict" and svc["ProtectHome"] == "yes"
assert svc["PrivateDevices"] == svc["PrivateTmp"] == "yes"
assert svc["ReadWritePaths"] == "/var/lib/bloodk8s-ha" and "StateDirectory" not in svc
assert svc["InaccessiblePaths"].split() == ["-/run/bloodk8s","-/var/lib/bloodk8s","-/run/containerd","-/var/lib/containerd","-/run/crio","-/run/docker.sock","-/etc/cni/net.d","-/opt/cni/bin"]
assert svc["ExecStartPre"] == "/usr/bin/python3 -I -B /var/lib/bloodk8s-ha-release/current/scripts/ha-service-preflight.py"
prefix = "/usr/bin/env BLOODK8S_STATE_DIR=/var/lib/bloodk8s-ha PATH=/usr/bin:/bin /bin/bash /var/lib/bloodk8s-ha-release/current/scripts/"
assert svc["ExecStart"] == prefix+"run-ha-api.sh 8080 6443"
assert svc["ExecStartPost"] == prefix+"systemd-health.sh wait-live"
assert svc["EnvironmentFile"] == "/etc/bloodk8s/ha-api.env" and "ExecStop" not in svc
assert Path("scripts/ha-service-preflight.py").is_file()
# Optional immutable root profile must preserve every legacy lifecycle setting,
# changing only the fixed package prefix and adding a trusted precondition.
import hashlib,shlex
root_profile=base/"root-immutable"
assert (root_profile/"bloodk8s.target").read_bytes()==(base/"bloodk8s.target").read_bytes()
checker=Path("scripts/root-release-preflight.py")
digest=hashlib.sha256(checker.read_bytes()).hexdigest()
for name in services:
    unit_name=f"bloodk8s-{name}.service"
    raw=(root_profile/unit_name).read_text()
    pre=[line for line in raw.splitlines() if line.startswith("ExecStartPre=")]
    assert len(pre)==1
    argv=shlex.split(pre[0].split("=",1)[1])
    assert argv[:4]==["/usr/bin/python3","-I","-B","-c"] and len(argv)==5
    assert 'p=Path("/etc/bloodk8s-root-profile/release-preflight.py")' in argv[4]
    assert 'os.O_NOFOLLOW' in argv[4] and 'hashlib.sha256(d).hexdigest()=="'+digest+'"' in argv[4]
    assert '/opt/bloodk8s' not in argv[4] and '/var/lib/bloodk8s-root-release' not in argv[4]
    reconstructed=raw.replace(pre[0]+"\n","").replace("/var/lib/bloodk8s-root-release/current","/opt/bloodk8s/current")
    assert reconstructed==(base/unit_name).read_text()
print("PASS: static systemd lifecycle contracts; optional isolated HA and immutable root profiles")
PY
