#!/usr/bin/env bash
# Real native API, TLS and kubectl with a unique absent CRI socket. No Secret
# API is advertised here; ConfigMap current/history values are synthetic probes.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
k="${KUBECTL:-kubectl}"
server="$(realpath "${BLOODK8S_BIN:-$root/bin/bloodk8s}")"
tls="$(realpath "$root/bin/blood-tls")"
cri="$(realpath "${BLOOD_CRI_BIN:-$root/bin/blood-cri}")"
[[ -x "$server" && -x "$tls" && -x "$cri" ]]
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]]
python3 - <<'PY'
import socket
for port in (8080,6443):
    with socket.socket() as s:
        s.settimeout(.2)
        assert s.connect_ex(('127.0.0.1',port)) != 0, 'Refusing occupied test port'
PY
work="$(mktemp -d)"; state="$work/state"; pid=""
mkdir -m700 "$state" "$work/bin"
cleanup() { if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$work"; }
trap cleanup EXIT
export BLOODK8S_STATE_DIR="$state" KUBECONFIG="$work/kubeconfig" PATH="$work/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
export BLOODK8S_TEST_CRI_BIN="$cri" BLOODK8S_TEST_CRI_SOCKET="unix://$work/missing.sock"
cat >"$work/bin/blood-cri" <<'EOF'
#!/usr/bin/env bash
exec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"
EOF
chmod +x "$work/bin/blood-cri"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
kc() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
keys() { python3 "$root/scripts/storage-keys.py" --state-dir "$state" --binary "$server" "$@"; }
start() {
    (cd "$state"; exec flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$server" "$tls") >>"$work/api.log" 2>&1 & pid=$!
    for _ in $(seq 1 120); do
        kill -0 "$pid" 2>/dev/null || { echo 'Native encrypted API startup failed' >&2; return 1; }
        if curl --cacert "$state/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1; then return 0; fi
        sleep .1
    done
    echo 'API startup timed out' >&2; return 1
}
stop() { kill "$pid"; wait "$pid" 2>/dev/null || true; pid=""; }
reject() { if "$@" >"$work/rejected.log" 2>&1; then echo 'Unsafe operation was accepted' >&2; exit 1; fi; }
refuse_native() { local rc=0; (cd "$state"; timeout 5 "$server") >"$work/refused.log" 2>&1 || rc=$?; [[ $rc != 0 && $rc != 124 && $rc != 137 ]]; }
assert_encrypted() { python3 - "$state/cluster.json" <<'PY'
import json,sys
from pathlib import Path
raw=Path(sys.argv[1]).read_bytes(); obj=json.loads(raw)
assert set(obj)=={'format','keyID','salt','ciphertext'} and obj['format']=='bloodk8s-aead-v1'
assert b'synthetic-before' not in raw and b'synthetic-after' not in raw and b'synthetic-rotated' not in raw
PY
}
backup() { python3 "$root/scripts/state-backup.py" --state-dir "$state" "$@"; }
start
kc create configmap encryption-probe --from-literal=probe=synthetic-before
rv="$(kc get configmap encryption-probe -o jsonpath='{.metadata.resourceVersion}')"
kc patch configmap encryption-probe --type merge -p '{"data":{"probe":"synthetic-after"}}'
kc get configmap encryption-probe -o json >"$work/object-before"
reject keys activate-local  # live cluster lock prohibits migration
stop
backup backup --output "$work/plaintext-test-backup"
cp "$state/cluster.json" "$work/plaintext-test-snapshot"
# Invalid initial source is rejected without creating key material or intent.
printf '{}' >"$state/cluster.json"
reject keys activate-local
[[ ! -e "$state/cluster.encryption" && ! -e "$state/storage.keys" ]]
cp "$work/plaintext-test-snapshot" "$state/cluster.json"
# Simulate interruption after real native preflight and durable intent, but before
# encryption invocation. No fake API/runtime data is used by the test wrapper.
export ENCRYPTION_TEST_SERVER="$server"
cat >"$work/interrupted-activation" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == --check-local-encryption-source ]]; then exec "$ENCRYPTION_TEST_SERVER" "$@"; fi
exit 99
EOF
chmod 700 "$work/interrupted-activation"
reject python3 "$root/scripts/storage-keys.py" --state-dir "$state" --binary "$work/interrupted-activation" activate-local
[[ -f "$state/cluster.encryption" && -f "$state/storage.keys" ]]
cmp -s "$work/plaintext-test-snapshot" "$state/cluster.json"
refuse_native
reject backup backup --output "$work/pending-backup"
(umask 022; keys activate-local)
[[ "$(stat -c '%a:%h' "$state/cluster.json")" == 600:1 && "$(stat -c '%a:%h' "$state/cluster.initialized")" == 600:1 ]]
[[ "$(cat "$state/cluster.initialized")" == bloodk8s-state-v3-encrypted ]]
assert_encrypted
# Crash after AEAD publication before v3 marker: resume existing ciphertext.
cp "$state/cluster.json" "$work/first-sealed"
printf '%s' bloodk8s-state-v2 >"$state/cluster.initialized"
refuse_native
keys activate-local
cmp -s "$state/cluster.json" "$work/first-sealed"
reject backup backup --output "$work/encrypted-backup-unsupported"
reject backup restore --input "$work/plaintext-test-backup" --replace
start
kc get configmap encryption-probe -o json >"$work/object-after"
python3 - "$work/object-before" "$work/object-after" <<'PY'
import json,sys
with open(sys.argv[1]) as a,open(sys.argv[2]) as b:
    x,y=json.load(a),json.load(b)
assert x==y, 'Object identity/data/revision changed by storage migration'
PY
# Durable journal survives encryption and restart, not just the current object.
kc get --raw "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$work/replay"
python3 - "$work/replay" <<'PY'
import json,sys
items=[json.loads(row) for row in open(sys.argv[1]) if row.strip()]
assert any(e['type']=='MODIFIED' and e['object']['metadata']['name']=='encryption-probe' and e['object']['data']['probe']=='synthetic-after' for e in items)
PY
stop
keys rotate
active="$(awk '$1=="active"{print $2}' "$state/storage.keys")"  # key ID, not credential
start
kc get configmap encryption-probe -o jsonpath='{.data.probe}' | grep -qx 'synthetic-after'
kc patch configmap encryption-probe --type merge -p '{"data":{"probe":"synthetic-rotated"}}'
stop
assert_encrypted
python3 - "$state/cluster.json" "$active" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))['keyID']==sys.argv[2]
PY
cp "$state/cluster.json" "$work/valid-sealed"
cp "$state/storage.keys" "$work/valid-keys"
# Invalid ciphertext/tag, valid JSON: never rewrite or serve an initialized cluster.
python3 - "$state/cluster.json" <<'PY'
import base64,json,sys
from pathlib import Path
p=Path(sys.argv[1]);d=json.loads(p.read_text());c=bytearray(base64.b64decode(d['ciphertext']));c[-1]^=1
d['ciphertext']=base64.b64encode(c).decode();p.write_text(json.dumps(d,separators=(',',':')))
PY
cp "$state/cluster.json" "$work/corrupted"
refuse_native
cmp -s "$state/cluster.json" "$work/corrupted"
cp "$work/valid-sealed" "$state/cluster.json"
# A previous plaintext snapshot must never be treated as an encrypted state.
cp "$work/plaintext-test-snapshot" "$state/cluster.json"
refuse_native
reject keys activate-local
cp "$work/valid-sealed" "$state/cluster.json"
mv "$state/storage.keys" "$work/missing-keys"
refuse_native
reject keys activate-local
[[ ! -e "$state/storage.keys" ]]
mv "$work/missing-keys" "$state/storage.keys"
python3 - "$state/storage.keys" <<'PY'
import base64,sys
from pathlib import Path
p=Path(sys.argv[1]);rows=p.read_bytes().splitlines();active=rows[0].split()[1]
for n,row in enumerate(rows[1:],1):
    i,key=row.split();raw=bytearray(base64.b64decode(key));raw[0]^=1
    if i==active: rows[n]=i+b' '+base64.b64encode(raw)
p.write_bytes(b'\n'.join(rows)+b'\n')
PY
refuse_native
reject keys activate-local
cp "$work/valid-keys" "$state/storage.keys"
mv "$state/cluster.encryption" "$work/missing-context"
refuse_native
reject keys activate-local
mv "$work/missing-context" "$state/cluster.encryption"
start
kc get configmap encryption-probe -o jsonpath='{.data.probe}' | grep -qx 'synthetic-rotated'
stop
printf 'PASS: native TLS kubectl encrypted local migration, exact object UID/RV, durable watch journal, restart/rotation, interrupted activation, tamper/wrong/missing key/context and downgrade refusal\n'
