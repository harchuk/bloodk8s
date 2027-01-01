#!/usr/bin/env bash
# Actual Blood API + kubectl, deliberately without containerd. Not runtime E2E.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
k="${KUBECTL:-kubectl}"
server="$(realpath "${BLOODK8S_BIN:-$root/bin/bloodk8s}")"
cri="$(realpath "${BLOOD_CRI_BIN:-$root/bin/blood-cri}")"
[[ -x "$server" && -x "$cri" ]] || { echo "Run scripts/build.sh first or set binary paths" >&2; exit 1; }
command -v "$k" >/dev/null
"$k" version --client -o json | python3 -c 'import sys,json; assert json.load(sys.stdin)["clientVersion"]["gitVersion"]=="v1.30.0", "pin kubectl v1.30.0"'
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]] || { echo "Refusing API-only test with a configured runtime socket" >&2; exit 1; }
python3 - <<'PY'
import socket
with socket.socket() as s:
    try: s.bind(("127.0.0.1",8080))
    except OSError: raise SystemExit("Refusing test: localhost:8080 already in use")
PY
work="$(mktemp -d)"
pid=""
cleanup() {
    local status=$?
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    if ((status)); then tail -80 "$work/server.log" >&2 || true; fi
    rm -rf "$work"
}
trap cleanup EXIT
export KUBECONFIG="$work/kubeconfig"
export PATH="$work/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
mkdir "$work/bin"
# Use real transport directed to a unique missing socket; no mocked CRI responses.
export BLOODK8S_TEST_CRI_BIN="$cri"
export BLOODK8S_TEST_CRI_SOCKET="unix://$work/missing-cri.sock"
cat >"$work/bin/blood-cri" <<'SH'
#!/usr/bin/env bash
exec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"
SH
chmod +x "$work/bin/blood-cri"
cat >"$KUBECONFIG" <<'YAML'
apiVersion: v1
kind: Config
clusters:
- name: local
  cluster:
    server: http://127.0.0.1:8080
contexts:
- name: local
  context: {cluster: local, user: local, namespace: default}
current-context: local
users:
- name: local
  user: {}
YAML
kc() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
start() {
    (cd "$work"; exec "$server") >>"$work/server.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 80); do
        kill -0 "$pid" 2>/dev/null || { echo "Server exited" >&2; return 1; }
        if curl -fsS --max-time 1 http://127.0.0.1:8080/healthz >/dev/null 2>&1; then return 0; fi
        sleep 0.1
    done
    echo "API startup timed out" >&2; return 1
}
stop() { kill "$pid"; wait "$pid" 2>/dev/null || true; pid=""; }
wait_pods() {
    local want=$1
    for _ in $(seq 1 30); do
        if kc get pods -l app=nginx -o json | python3 -c 'import json,sys; p=json.load(sys.stdin)["items"]; sys.exit(not (len(p)==int(sys.argv[1]) and all(x["status"]["phase"]=="Pending" for x in p)))' "$want"; then return 0; fi
        sleep 1
    done
    echo "Expected $want Pending pods" >&2; return 1
}
http_code() { curl --max-time 5 -sS -o "$work/result" -w '%{http_code}' "$@"; }
start
[[ "$(http_code http://127.0.0.1:8080/readyz)" == 503 ]]
kc get nodes
kc get nodes -o json | python3 -c 'import sys,json; c=json.load(sys.stdin)["items"][0]["status"]["conditions"]; assert any(x["type"]=="Ready" and x["status"]=="False" for x in c)'
kc get namespaces
kc create deployment nginx --image=nginx --replicas=2
wait_pods 2
kc get pods
kc get pods --field-selector=status.phase=Pending -o json | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==2'
kc get pods -l app=wrong -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
if kc logs deployment/nginx >"$work/logs" 2>&1; then
    echo "Logs unexpectedly succeeded without a real runtime" >&2; exit 1
fi
kc scale deployment nginx --replicas=3
wait_pods 3
kc get --raw /metrics | python3 "$root/tests/metrics-check.py" --pods 3 --pending 3 --running 0 --replicas 3 --ready-nodes 0 --deployments 1 --services 0
kc expose deployment nginx --port=80
kc get services
kc patch service nginx --type=merge -p '{"metadata":{"labels":{"test":"integration"}}}'
kc get services -l test=integration -o json | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==1'
base=http://127.0.0.1:8080
[[ "$(http_code -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"bad"},"spec":{"containers":[]}}' "$base/api/v1/namespaces/default/pods")" == 422 ]]
[[ "$(http_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"resourceVersion":"0"},"spec":{"replicas":1}}' "$base/apis/apps/v1/namespaces/default/deployments/nginx/scale")" == 409 ]]
[[ "$(http_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"spec":{"replicas":-1}}' "$base/apis/apps/v1/namespaces/default/deployments/nginx/scale")" == 422 ]]
kc get deployment nginx -o json >"$work/deployment-before.json"
kc get pods -l app=nginx -o json >"$work/pods-before.json"
kc get service nginx -o json >"$work/service-before.json"
stop
start
wait_pods 3
kc get deployment nginx -o json >"$work/deployment-after.json"
kc get pods -l app=nginx -o json >"$work/pods-after.json"
kc get service nginx -o json >"$work/service-after.json"
python3 - "$work" <<'PY'
import pathlib,sys,json
p=pathlib.Path(sys.argv[1])
def data(name): return json.loads((p/(name+".json")).read_text())
for kind in ("deployment","service"):
    a,b=data(kind+"-before"),data(kind+"-after")
    assert a["metadata"]["uid"]==b["metadata"]["uid"]
    assert int(b["metadata"]["resourceVersion"])>=int(a["metadata"]["resourceVersion"])
assert data("service-before")["spec"]["clusterIP"]==data("service-after")["spec"]["clusterIP"]
assert data("deployment-after")["spec"]["replicas"]==3
assert {p["metadata"]["uid"] for p in data("pods-before")["items"]}=={p["metadata"]["uid"] for p in data("pods-after")["items"]}
PY
old="$(kc get pods -l app=nginx -o jsonpath='{.items[0].metadata.name}')"
kc delete pod "$old"
wait_pods 3
kc get pods -l app=nginx -o json | python3 -c 'import json,sys; assert all(x["metadata"]["name"]!=sys.argv[1] for x in json.load(sys.stdin)["items"])' "$old"
kc delete deployment nginx
wait_pods 0
kc get replicasets -l app=nginx -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
kc delete service nginx
kc get --raw /metrics | python3 "$root/tests/metrics-check.py" --pods 0 --replicas 0 --ready-nodes 0 --deployments 0 --services 0
echo "PASS: real kubectl API/reconciliation/persistence test (no runtime; NotReady/Pending; not E2E)"
