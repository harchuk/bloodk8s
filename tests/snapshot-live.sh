#!/usr/bin/env bash
# Actual native process migration + SIGKILL/restart. Disposable API-only state.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]] || { echo "Refusing API-only test with configured runtime" >&2; exit 1; }
if (echo >/dev/tcp/127.0.0.1/8080) >/dev/null 2>&1; then
    echo "API port already in use" >&2; exit 1
fi
work="$(mktemp -d)"
pid=""
cleanup() {
    local rc=$?
    [[ -z "$pid" ]] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT
export PATH="$root/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
export BLOODK8S_STATE_DIR="$work/state"
mkdir -m 700 "$BLOODK8S_STATE_DIR"
bash "$root/scripts/api-tls.sh"
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-token.sh" read)" >"$work/header"
state="$BLOODK8S_STATE_DIR"
http() { curl --fail --silent --show-error --max-time 5 --header "@$work/header" "$@"; }
start() {
    # No TLS adapter: kill the real native API process itself, not its supervisor.
    (cd "$state"; exec flock -n -F "$state/cluster.lock" "$root/bin/bloodk8s") >"$work/server.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 80); do
        kill -0 "$pid" 2>/dev/null || { echo "Native API exited" >&2; return 1; }
        if http http://127.0.0.1:8080/healthz >/dev/null 2>&1; then return 0; fi
        sleep 0.1
    done
    echo "API startup timed out" >&2; return 1
}
crash() {
    kill -KILL "$pid"
    wait "$pid" 2>/dev/null || true
    pid=""
}
fail_start() {
    local rc=0
    (cd "$state"; timeout 8s flock -n -F "$state/cluster.lock" "$root/bin/bloodk8s") >"$work/server.log" 2>&1 || rc=$?
    [[ "$rc" -ne 0 && "$rc" -ne 124 ]] || { echo "Corrupt snapshot did not fail closed" >&2; return 1; }
}
start
http -H 'Content-Type: application/json' -X POST -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"snapshot-probe","labels":{"test":"original"}}}' http://127.0.0.1:8080/api/v1/namespaces >"$work/before.json"
crash
# Convert the native committed v2 payload into a genuine legacy v1 snapshot.
# This reproduces an existing deployment without fabricating resource records.
python3 - "$state" "$work" <<'PY'
import hashlib,json,pathlib,sys
s=pathlib.Path(sys.argv[1])
w=pathlib.Path(sys.argv[2])
raw=(s/"cluster.json").read_bytes()
e=json.loads(raw)
assert e["format"]=="bloodk8s-snapshot-v2"
assert hashlib.sha256(e["payload"].encode()).hexdigest()==e["sha256"]
assert (s/"cluster.initialized").read_bytes()==b"bloodk8s-state-v2"
(w/"native.json").write_bytes(raw)
(s/"cluster.json").write_bytes(e["payload"].encode())
(s/"cluster.initialized").write_bytes(b"bloodk8s-state-v1")
PY
start
http http://127.0.0.1:8080/api/v1/namespaces/snapshot-probe >"$work/after.json"
crash
python3 - "$state" "$work" <<'PY'
import hashlib,json,pathlib,sys
s=pathlib.Path(sys.argv[1])
w=pathlib.Path(sys.argv[2])
before=json.loads((w/"before.json").read_bytes())["metadata"]
after=json.loads((w/"after.json").read_bytes())["metadata"]
assert before["uid"]==after["uid"] and before["resourceVersion"]==after["resourceVersion"]
assert after["labels"]["test"]=="original"
e=json.loads((s/"cluster.json").read_bytes())
assert e["format"]=="bloodk8s-snapshot-v2"
assert hashlib.sha256(e["payload"].encode()).hexdigest()==e["sha256"]
assert (s/"cluster.initialized").read_bytes()==b"bloodk8s-state-v2"
(w/"good.json").write_bytes((s/"cluster.json").read_bytes())
# Interrupted migration: v2 publication completed, marker remained v1.
(s/"cluster.initialized").write_bytes(b"bloodk8s-state-v1")
PY
start
http http://127.0.0.1:8080/api/v1/namespaces/snapshot-probe >/dev/null
crash
[[ "$(cat "$state/cluster.initialized")" == bloodk8s-state-v2 ]]
# Independent Python backup knows the exact native SHA-256 payload bytes.
python3 "$root/scripts/state-backup.py" backup --output "$work/backup.json"
python3 "$root/scripts/state-backup.py" --state-dir "$work/recovered" restore --input "$work/backup.json"
cmp "$state/cluster.json" "$work/recovered/cluster.json"
# Change a valid arbitrary label without changing the digest.
python3 - "$state" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])/"cluster.json"
e=json.loads(p.read_bytes())
altered=e["payload"].replace("original","tampered")
assert altered!=e["payload"]
e["payload"]=altered
p.write_text(json.dumps(e))
PY
cp "$state/cluster.json" "$work/corrupt.json"
fail_start
cmp "$state/cluster.json" "$work/corrupt.json"
# A structurally valid legacy payload cannot bypass the migrated marker.
python3 - "$state" "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])/"cluster.json"
e=json.loads((pathlib.Path(sys.argv[2])/"good.json").read_bytes())
p.write_text(e["payload"])
PY
fail_start
echo "Native snapshot migration, SIGKILL/restart, digest/legacy-downgrade rejection and backup roundtrip passed."
