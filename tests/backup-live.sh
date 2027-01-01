#!/usr/bin/env bash
# Real Blood state / kubectl recovery. No container runtime or network changes.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
k="${KUBECTL:-kubectl}"
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]] || { echo "Refusing API-only test with configured runtime" >&2; exit 1; }
python3 - <<'PY'
import socket
for port in (8080,6443):
    with socket.socket() as s:
        try: s.bind(("127.0.0.1",port))
        except OSError: raise SystemExit(f"Refusing test: localhost:{port} already in use")
PY
work="$(mktemp -d)"
pid=""
cleanup() {
    local rc=$?
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT
export PATH="$root/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
export KUBECONFIG="$work/kubeconfig"
export BLOODK8S_STATE_DIR="$work/source"
mkdir -m 700 "$BLOODK8S_STATE_DIR"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
kc() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
start() {
    (exec flock -n -F "$BLOODK8S_STATE_DIR/cluster.lock" bash "$root/scripts/serve-api.sh" "$root/bin/bloodk8s" "$root/bin/blood-tls") >"$work/server.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 80); do
        kill -0 "$pid" 2>/dev/null || { echo "Server exited" >&2; return 1; }
        if curl --cacert "$BLOODK8S_STATE_DIR/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1; then return 0; fi
        sleep 0.1
    done
    echo "Server startup timed out" >&2; return 1
}
stop() { kill "$pid"; wait "$pid" 2>/dev/null || true; pid=""; }
backup() { python3 "$root/scripts/state-backup.py" "$@"; }
start
kc create namespace backup-probe
kc label namespace backup-probe verified=before
kc create namespace removed-probe
kc delete namespace removed-probe
kc get namespace backup-probe -o json >"$work/expected.json"
if backup backup --output "$work/should-fail"; then echo "Live backup unexpectedly succeeded" >&2; exit 1; fi
stop
backup backup --output "$work/checkpoint.json"
start
kc create namespace after-checkpoint
stop
# Fresh restore and in-place replacement both preserve the identical snapshot and identity.
backup --state-dir "$work/recovered" restore --input "$work/checkpoint.json"
backup restore --input "$work/checkpoint.json" --replace
cmp "$work/source/cluster.json" "$work/recovered/cluster.json"
export BLOODK8S_STATE_DIR="$work/recovered"
start
kc get namespace backup-probe -o json >"$work/actual.json"
python3 - "$work/expected.json" "$work/actual.json" <<'PY'
import json,sys
with open(sys.argv[1]) as f: before=json.load(f)["metadata"]
with open(sys.argv[2]) as f: after=json.load(f)["metadata"]
assert before["uid"]==after["uid"] and before["resourceVersion"]==after["resourceVersion"]
assert after["labels"]["verified"]=="before"
PY
if kc get namespace after-checkpoint >/dev/null 2>&1; then echo "Newer object leaked into backup" >&2; exit 1; fi
if kc get namespace removed-probe >/dev/null 2>&1; then echo "Deleted object leaked into backup" >&2; exit 1; fi
stop
echo "Native offline recovery passed; namespace UID and resourceVersion preserved."
