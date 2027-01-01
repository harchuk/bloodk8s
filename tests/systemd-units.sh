#!/usr/bin/env bash
# Static unit and shell validation, never installs, enables or starts units.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
command -v systemd-analyze >/dev/null || { echo "systemd-analyze is required for unit validation" >&2; exit 1; }
for script in scripts/setup-runtime.sh scripts/systemd-health.sh scripts/run.sh scripts/serve-api.sh; do
    bash -n "$script"
done
systemd-analyze verify --man=no packaging/systemd/*.service packaging/systemd/bloodk8s.target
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
print("PASS: static systemd lifecycle contract and readiness helpers")
PY
