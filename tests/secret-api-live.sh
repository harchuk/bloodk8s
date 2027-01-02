#!/usr/bin/env bash
# Actual TLS native Secret API and kubectl, synthetic test values only.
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
        s.settimeout(.2);assert s.connect_ex(('127.0.0.1',port))!=0
PY
work="$(mktemp -d)"; state="$work/state"; pid=""; watch_pid=""
mkdir -m700 "$state" "$work/bin"
cleanup(){ [[ -z "$watch_pid" ]] || { kill "$watch_pid" 2>/dev/null || true;wait "$watch_pid" 2>/dev/null || true; }; [[ -z "$pid" ]] || { kill "$pid" 2>/dev/null || true;wait "$pid" 2>/dev/null || true; };rm -rf "$work"; }
trap cleanup EXIT
export BLOODK8S_STATE_DIR="$state" KUBECONFIG="$work/admin-kubeconfig" PATH="$work/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
export BLOODK8S_TEST_CRI_BIN="$cri" BLOODK8S_TEST_CRI_SOCKET="unix://$work/missing.sock"
cat >"$work/bin/blood-cri" <<'EOF'
#!/usr/bin/env bash
exec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"
EOF
chmod +x "$work/bin/blood-cri"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-token.sh" read)" >"$work/admin-header"
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
client(){ local n="$1";shift; "$k" --kubeconfig "$work/$n-kubeconfig" --request-timeout=10s --cache-dir="$work/$n-cache" "$@"; }
policy(){ bash "$root/scripts/auth-readers.sh" "$@"; }
start(){
    export BLOODK8S_STATE_DIR="$state"
    (cd "$state";exec flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$server" "$tls") >>"$work/server.log" 2>&1 & pid=$!
    for _ in $(seq 1 100);do
        kill -0 "$pid" 2>/dev/null || { echo 'Secret test API exited' >&2;return 1; }
        if curl --cacert "$state/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1;then return 0;fi
        sleep .1
    done;return 1
}
stop(){ kill "$pid";wait "$pid" 2>/dev/null || true;pid=""; }
reject(){ if "$@" >"$work/rejected.log" 2>&1;then echo 'Unexpected Secret access/invalid mutation accepted' >&2;exit 1;fi; }
http_code(){ local who="$1";shift;curl --cacert "$state/api.crt" --header "@$work/$who-header" --max-time 5 -sS -o "$work/result" -w '%{http_code}' "$@"; }
base=https://127.0.0.1:6443
start
# Plaintext storage mode: hide discovery/OpenAPI and deny direct read/watch/write.
kc get --raw /api/v1 >"$work/discovery-plain"
python3 - "$work/discovery-plain" <<'PY'
import json,sys
assert not any(x['name']=='secrets' for x in json.load(open(sys.argv[1]))['resources'])
PY
for path in /api/v1/secrets /api/v1/namespaces/default/secrets '/api/v1/namespaces/default/secrets?watch=true'; do
    [[ "$(http_code admin "$base$path")" == 404 ]]
done
[[ "$(http_code admin -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Secret","metadata":{"name":"must-not-store"},"stringData":{"key":"synthetic-not-stored"}}' "$base/api/v1/namespaces/default/secrets")" == 404 ]]
kc get --raw /openapi/v2 >"$work/openapi-plain"
python3 - "$work/openapi-plain" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));assert 'io.bloodk8s.Secret' not in x['definitions'];assert not any('/secrets' in p for p in x['paths'])
PY
kc get --raw /openapi/v3/api/v1 >"$work/openapi-v3-plain"
python3 - "$work/openapi-v3-plain" <<'PYDATA'
import json,sys
x=json.load(open(sys.argv[1]));assert 'io.bloodk8s.Secret' not in x['components']['schemas'];assert not any('/secrets' in p for p in x['paths'])
PYDATA
stop
if grep -q 'synthetic-not-stored' "$state/cluster.json";then echo 'Plaintext Secret persisted' >&2;exit 1;fi
python3 "$root/scripts/storage-keys.py" --state-dir "$state" --binary "$server" activate-local
start
BLOODK8S_PROTOBUF_DISPOSABLE=1 bash "$root/tests/guarded-protobuf-live.sh" "$state" secret-encrypted
kc get --raw /api/v1 >"$work/discovery-encrypted"
python3 - "$work/discovery-encrypted" <<'PY'
import json,sys
r=next(i for i in json.load(open(sys.argv[1]))['resources'] if i['name']=='secrets');assert r['kind']=='Secret' and r['namespaced']
PY
kc get --raw /openapi/v2 >"$work/openapi-encrypted"
python3 - "$work/openapi-encrypted" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));assert 'io.bloodk8s.Secret' in x['definitions'];assert '/api/v1/namespaces/{ns}/secrets' in x['paths']
PY
kc get --raw /openapi/v3/api/v1 >"$work/openapi-v3-encrypted"
python3 - "$work/openapi-v3-encrypted" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));assert 'io.bloodk8s.Secret' in x['components']['schemas'];assert '/api/v1/namespaces/{ns}/secrets' in x['paths']
PY
# Use normal kubectl schema validation (not --validate=false).
cat <<'EOF' | kc create -f -
apiVersion: v1
kind: Secret
metadata:
  name: private-probe
  annotations:
    synthetic.example/annotation: synthetic-annotation-private
data:
  binary: AAE=
  overlap: b2xk
stringData:
  overlap: synthetic-initial-private
  empty: ""
EOF
kc get secret private-probe -o json >"$work/first-secret"
python3 - "$work/first-secret" <<'PY'
import base64,json,sys
x=json.load(open(sys.argv[1]));assert x['type']=='Opaque' and 'stringData' not in x
assert base64.b64decode(x['data']['overlap'])==b'synthetic-initial-private';assert x['data']['binary']=='AAE=' and x['data']['empty']==''
PY
# GET table contains only safe metadata, no data or annotation values; no-store.
curl --cacert "$state/api.crt" --header "@$work/admin-header" -D "$work/headers" -fsS \
  -H 'Accept: application/json;as=Table;g=meta.k8s.io;v=v1' "$base/api/v1/namespaces/default/secrets" >"$work/table"
grep -Eqi '^Cache-Control: no-store' "$work/headers"
python3 - "$work/table" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));r=x['rows'][0];assert r['object']['kind']=='PartialObjectMetadata';assert 'data' not in r['object'];assert 'annotations' not in r['object']['metadata']
assert 'synthetic-annotation-private' not in repr(x)
PY
# Client-side kubectl apply retains normal schema/patch behavior. The
# last-applied annotation may carry input text, protected just like data.
cat <<'EOF' | kc apply -f -
apiVersion: v1
kind: Secret
metadata:
  name: apply-secret-probe
stringData:
  sample: synthetic-apply-initial
EOF
cat <<'EOF' | kc apply -f -
apiVersion: v1
kind: Secret
metadata:
  name: apply-secret-probe
stringData:
  sample: synthetic-apply-updated
EOF
kc get secret apply-secret-probe -o json >"$work/applied-secret"
python3 - "$work/applied-secret" <<'PYDATA'
import base64,json,sys
x=json.load(open(sys.argv[1]));assert 'stringData' not in x and base64.b64decode(x['data']['sample'])==b'synthetic-apply-updated'
PYDATA
kc delete secret apply-secret-probe
# Reject malformed data, unsupported type and consuming secretKeyRef/volume.
[[ "$(http_code admin -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Secret","metadata":{"name":"malformed"},"data":{"x":"not-base64"}}' "$base/api/v1/namespaces/default/secrets")" == 422 ]]
[[ "$(http_code admin -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Secret","metadata":{"name":"unsupported"},"type":"kubernetes.io/tls"}' "$base/api/v1/namespaces/default/secrets")" == 422 ]]
[[ "$(http_code admin -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"secret-consumer"},"spec":{"containers":[{"name":"test","image":"busybox","env":[{"name":"X","valueFrom":{"secretKeyRef":{"name":"private-probe","key":"overlap","optional":true}}}]}]}}' "$base/api/v1/namespaces/default/pods")" == 422 ]]
# No grant for namespace reader, RBAC-only reader until explicit RoleBinding.
policy add static-probe default
policy add-rbac secret-reader
bash "$root/scripts/kubeconfig.sh" static-probe >"$work/static-probe-kubeconfig"
bash "$root/scripts/kubeconfig.sh" secret-reader >"$work/secret-reader-kubeconfig"
reject client static-probe get secrets
reject client secret-reader get secrets
kc create namespace secret-isolation
kc create secret generic other-private -n secret-isolation --from-literal=probe=synthetic-other-namespace
reject kc delete namespace secret-isolation --wait=false
kc create role only-secret-read --verb=get,list,watch --resource=secrets
kc create rolebinding only-secret-read --role=only-secret-read --user=secret-reader
client secret-reader get secret private-probe -o json >"$work/reader-result"
python3 - "$work/reader-result" <<'PY'
import base64,json,sys
assert base64.b64decode(json.load(open(sys.argv[1]))['data']['overlap'])==b'synthetic-initial-private'
PY
reject client secret-reader get secrets --all-namespaces
reject client secret-reader get secrets -n kube-system
reject client secret-reader get secret other-private -n secret-isolation
reject client secret-reader patch secret private-probe --type merge -p '{"stringData":{"overlap":"synthetic-denied-write"}}'
# Actual streaming watch must terminate after RoleBinding revocation (even if
# bearer remains valid), before delivering any later Secret object.
read -r _ token < <(policy read secret-reader)
printf 'Authorization: Bearer %s\n' "$token" >"$work/secret-reader-header";unset token
curl --cacert "$state/api.crt" --header "@$work/secret-reader-header" -D "$work/watch-headers" -NfsS --max-time 15 \
    "$base/api/v1/namespaces/default/secrets?watch=true&resourceVersion=0&timeoutSeconds=12" >"$work/secret-watch" & watch_pid=$!
for _ in $(seq 1 60);do grep -q '"type":"ADDED"' "$work/secret-watch" && break;sleep .1;done
grep -q '"type":"ADDED"' "$work/secret-watch"
grep -Eqi '^Cache-Control: no-store' "$work/watch-headers"
kc delete rolebinding only-secret-read
kc patch secret private-probe --type merge -p '{"stringData":{"overlap":"synthetic-after-revoke"}}'
wait "$watch_pid";watch_pid=""
python3 - "$work/secret-watch" <<'PY'
import base64,json,sys
items=[json.loads(line) for line in open(sys.argv[1]) if line.strip()]
assert items[-1]['type']=='ERROR' and items[-1]['object']['code']==403
assert not any(i.get('object',{}).get('data',{}).get('overlap')==base64.b64encode(b'synthetic-after-revoke').decode() for i in items)
PY
reject client secret-reader get secret private-probe
# A ClusterRole referenced by a namespaced RoleBinding cannot expand
# Secret visibility. Only an explicit ClusterRoleBinding grants global
# reads/watches, still through encrypted storage and no-store/audit gates.
kc create clusterrole bounded-secret-reader --verb=get,list,watch --resource=secrets
kc create rolebinding bounded-secret-reader --clusterrole=bounded-secret-reader --user=secret-reader
client secret-reader get secret private-probe -o name
reject client secret-reader get secrets --all-namespaces
reject client secret-reader get secret other-private -n secret-isolation
kc create clusterrolebinding bounded-secret-reader --clusterrole=bounded-secret-reader --user=secret-reader
client secret-reader get secrets --all-namespaces -o json | python3 -c 'import json,sys; rows=json.load(sys.stdin)["items"]; assert {("default","private-probe"),("secret-isolation","other-private")} <= {(v["metadata"]["namespace"],v["metadata"]["name"]) for v in rows}'
reject client static-probe get secrets --all-namespaces
curl --cacert "$state/api.crt" --header "@$work/secret-reader-header" -D "$work/cluster-watch-headers" -NfsS --max-time 15 \
    "$base/api/v1/secrets?watch=true&resourceVersion=0&timeoutSeconds=12" >"$work/cluster-secret-watch" & watch_pid=$!
for _ in $(seq 1 60);do grep -q '"type":"ADDED"' "$work/cluster-secret-watch" && break;sleep .1;done
grep -q '"type":"ADDED"' "$work/cluster-secret-watch"
grep -Eqi '^Cache-Control: no-store' "$work/cluster-watch-headers"
kc delete clusterrolebinding bounded-secret-reader
kc patch secret other-private -n secret-isolation --type merge -p '{"stringData":{"probe":"synthetic-cluster-after-revoke"}}'
wait "$watch_pid";watch_pid=""
python3 - "$work/cluster-secret-watch" <<'PYVERIFY'
import base64,json,sys
items=[json.loads(line) for line in open(sys.argv[1]) if line.strip()]
assert items[-1]['type']=='ERROR' and items[-1]['object']['code']==403
assert not any(i.get('object',{}).get('data',{}).get('probe')==base64.b64encode(b'synthetic-cluster-after-revoke').decode() for i in items)
PYVERIFY
reject client secret-reader get secrets --all-namespaces
client secret-reader get secret private-probe -o name
kc delete rolebinding bounded-secret-reader
kc delete clusterrole bounded-secret-reader
reject client secret-reader get secret private-probe
# Immutable data updates denied but metadata-only permitted.
kc patch secret private-probe --type merge -p '{"immutable":true}'
kc label secret private-probe safe-label=true
reject kc patch secret private-probe --type merge -p '{"stringData":{"overlap":"synthetic-immutable-denied"}}'
reject kc patch secret private-probe --type merge -p '{"immutable":false}'
kc get secret private-probe -o json >"$work/restart-before"
kc delete secret other-private -n secret-isolation
kc delete namespace secret-isolation --wait=false
stop
python3 - "$state" <<'PY'
import base64,json,sys
from pathlib import Path
s=Path(sys.argv[1]);raw=(s/'cluster.json').read_bytes();obj=json.loads(raw);assert obj['format']=='bloodk8s-aead-v1'
events=[json.loads(row) for audit in s.glob('audit*jsonl') for row in audit.read_text().splitlines() if row]
assert any(e.get('resource')=='secrets' and e.get('method')=='GET' and e.get('stage')=='request' for e in events)
for value in (b'synthetic-initial-private',b'synthetic-after-revoke',b'synthetic-annotation-private',b'synthetic-denied-write',b'synthetic-immutable-denied',b'synthetic-apply-initial',b'synthetic-apply-updated',b'synthetic-other-namespace'):
    assert value not in raw and base64.b64encode(value) not in raw
    for audit in s.glob('audit*jsonl'):
        assert value not in audit.read_bytes() and base64.b64encode(value) not in audit.read_bytes()
    server=(s.parent/'server.log').read_bytes()
    assert value not in server and base64.b64encode(value) not in server
PY
# Restore an authenticated CMS checkpoint containing the actual Secret and
# its encrypted retained journal. Use a distinct disposable recipient key.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=synthetic-secret-recovery \
    -keyout "$work/recipient.key" -out "$work/recipient.crt" >/dev/null 2>&1
chmod 600 "$work/recipient.key"
python3 "$root/scripts/state-backup.py" --state-dir "$state" --binary "$server" backup \
    --output "$work/secrets.cms" --encrypt-to "$work/recipient.crt"
python3 "$root/scripts/state-backup.py" --state-dir "$work/recovered" --binary "$server" restore \
    --input "$work/secrets.cms" --recipient-cert "$work/recipient.crt" --decrypt-with "$work/recipient.key"
for name in cluster.json cluster.initialized cluster.encryption storage.keys auth.token auth.readers api.crt api.key; do
    cmp -s "$state/$name" "$work/recovered/$name"
done
state="$work/recovered"
start
# Restored identity still contains the token, but no revoked RoleBinding.
reject client secret-reader get secret private-probe
kc get secret private-probe -o json >"$work/restart-after"
python3 - "$work/restart-before" "$work/restart-after" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))==json.load(open(sys.argv[2]))
PY
rv="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["metadata"]["resourceVersion"])' "$work/first-secret")"
kc get --raw "/api/v1/namespaces/default/secrets?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$work/restored-watch"
python3 - "$work/restored-watch" <<'PYDATA'
import base64,json,sys
assert any(e.get('type')=='MODIFIED' and e['object']['metadata']['name']=='private-probe' and base64.b64decode(e['object']['data']['overlap'])==b'synthetic-after-revoke' for e in map(json.loads,open(sys.argv[1])))
PYDATA
kc delete secret private-probe
reject kc get secret private-probe
stop
printf 'PASS: Secret hidden on plaintext, encrypted Opaque CRUD, no-store/table, canonical data, explicit RBAC/cross-namespace/role revocation, immutable and non-consumer gates, encrypted CMS restore/restart/journal and audit redaction\n'
