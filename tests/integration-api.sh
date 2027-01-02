#!/usr/bin/env bash
# Actual Blood API + kubectl, deliberately without containerd. Not runtime E2E.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
k="${KUBECTL:-kubectl}"
server="$(realpath "${BLOODK8S_BIN:-$root/bin/bloodk8s}")"
tls="$(realpath "$root/bin/blood-tls")"
cri="$(realpath "${BLOOD_CRI_BIN:-$root/bin/blood-cri}")"
[[ -x "$server" && -x "$cri" && -x "$tls" ]] || { echo "Run scripts/build.sh first or set binary paths" >&2; exit 1; }
command -v "$k" >/dev/null
"$k" version --client -o json | python3 -c 'import sys,json; assert json.load(sys.stdin)["clientVersion"]["gitVersion"]=="v1.30.0", "pin kubectl v1.30.0"'
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]] || { echo "Refusing API-only test with a configured runtime socket" >&2; exit 1; }
python3 - <<'PY'
import socket
for port in (8080,6443):
    with socket.socket() as s:
        s.settimeout(0.5)
        if s.connect_ex(("127.0.0.1",port)) == 0:
            raise SystemExit(f"Refusing test: localhost:{port} already in use")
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
export BLOODK8S_STATE_DIR="$work"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-token.sh" read)" >"$work/auth-header"
kc() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
start() {
    (cd "$work"; exec bash "$root/scripts/serve-api.sh" "$server" "$tls") >>"$work/server.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 80); do
        kill -0 "$pid" 2>/dev/null || { echo "Server exited" >&2; return 1; }
        if curl --cacert "$work/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1; then return 0; fi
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
http_code() { curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/result" -w '%{http_code}' "$@"; }
start
# The HTTPS entrypoint must require certificate trust, and its direct
# loopback HTTP backend must not bypass the native authentication guard.
if curl -fsS --max-time 2 https://127.0.0.1:6443/healthz >/dev/null 2>&1; then
    echo "TLS endpoint accepted without its pinned certificate" >&2; exit 1
fi
[[ "$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/api)" == 401 ]]
# Watch and mutation require authentication just like GET. Reject query tokens,
# malformed/multiple Authorization headers, and invalid credentials.
for path in /metrics /openapi/v2 /api /api/v1/namespaces "/api/v1/namespaces?watch=true" "/api/v1/namespaces?token=invalid" /readyz; do
    [[ "$(curl --cacert "$work/api.crt" --max-time 5 -sS -o "$work/denied" -w '%{http_code}' "https://127.0.0.1:6443$path")" == 401 ]]
    grep -q '"reason":"Unauthorized"' "$work/denied"
done
[[ "$(curl --cacert "$work/api.crt" --max-time 5 -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"metadata":{"name":"unauthorized"}}' https://127.0.0.1:6443/api/v1/namespaces)" == 401 ]]
[[ "$(curl --cacert "$work/api.crt" --max-time 5 -sS -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer invalid' https://127.0.0.1:6443/api)" == 401 ]]
[[ "$(curl --cacert "$work/api.crt" --max-time 5 -sS -o /dev/null -w '%{http_code}' --header "@$work/auth-header" -H 'Authorization: Bearer invalid' https://127.0.0.1:6443/api)" == 401 ]]
[[ "$(http_code https://127.0.0.1:6443/readyz)" == 503 ]]
grep -qx 'store=ok' "$work/result"
grep -qx 'node=not-ready' "$work/result"
grep -qx 'dns=skipped' "$work/result"
# A process that cannot read its initialized durable snapshot must not report
# readiness, even if it can still accept requests. Only the private API test
# snapshot is moved; the initialized marker prevents an accidental reset.
mv "$work/cluster.json" "$work/readiness-snapshot"
[[ "$(http_code https://127.0.0.1:6443/readyz)" == 503 ]]
grep -qx 'store=unavailable' "$work/result"
[[ "$(http_code https://127.0.0.1:6443/livez)" == 200 ]]
mv "$work/readiness-snapshot" "$work/cluster.json"

bash "$root/tests/audit-live.sh" "$work"
bash "$root/tests/self-review-live.sh" "$work"
python3 "$root/tests/dry-run-live.py" "$work"
# The systemd helper must distinguish TLS liveness from actual readiness.
bash "$root/scripts/systemd-health.sh" wait-live
bash "$root/scripts/systemd-health.sh" live
if BLOODK8S_STATE_DIR="$work/absent-ca" bash "$root/scripts/systemd-health.sh" live >/dev/null 2>&1; then
    echo "Liveness accepted without the pinned API certificate" >&2; exit 1
fi
if bash "$root/scripts/systemd-health.sh" ready >"$work/systemd-ready" 2>&1; then
    echo "Systemd readiness succeeded against an absent CRI runtime" >&2; exit 1
fi
grep -q '503' "$work/systemd-ready"

kc get nodes
kc get nodes -o json | python3 -c 'import sys,json; c=json.load(sys.stdin)["items"][0]["status"]["conditions"]; assert any(x["type"]=="Ready" and x["status"]=="False" for x in c)'
kc get namespaces
bash "$root/tests/placement-api.sh" "$work"
bash "$root/tests/configmap-api.sh" "$work"
bash "$root/tests/ssa-live.sh" "$work"
bash "$root/tests/deployment-ssa-live.sh" "$work"
bash "$root/tests/job-api.sh" "$work"
bash "$root/tests/cronjob-api.sh" "$work"
bash "$root/tests/daemonset-api.sh" "$work"
# Native OpenAPI schema transport: standard kubectl client validates manifest
# fields through the protobuf schema; the JSON endpoint is available for tooling.
curl --cacert "$work/api.crt" --header "@$work/auth-header" -fsS https://127.0.0.1:6443/openapi/v2 | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["swagger"]=="2.0" and "io.bloodk8s.Pod" in s["definitions"] and "/api/v1/namespaces/{ns}/pods" in s["paths"]'
kc explain pod.spec.containers --output=plaintext-openapiv2 | grep -F 'Container image, command'
bash "$root/tests/security-context-live.sh" "$work"
bash "$root/tests/openapi-v3-live.sh" "$work"
kc create -f "$root/tests/e2e/oversized.yaml"
kc create -f "$root/tests/e2e/probe.yaml"
kc delete pod impossible-request dns-probe
cat > "$work/bad-schema.json" <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"bad-schema"},"spec":{"containers":[{"name":"nginx","image":"nginx"}],"unimplementedField":true}}
JSON
if kc create -f "$work/bad-schema.json" >"$work/schema-error" 2>&1; then
    echo "Unexpectedly accepted unknown schema field" >&2; exit 1
fi
grep -F 'unknown field "unimplementedField"' "$work/schema-error"
kc get pods -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
# An explicit bounded RollingUpdate creates a distinct ReplicaSet and one
# surged Pod, but cannot retire the prior revision without actual readiness.
kc create namespace rollout-check
kc -n rollout-check create deployment rollout --image=nginx --replicas=2
for _ in $(seq 1 30); do
    if [[ "$(kc -n rollout-check get pods -o json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["items"]))')" == 2 ]]; then break; fi
    sleep 1
done
kc -n rollout-check patch deployment rollout --type=merge -p '{"spec":{"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}},"template":{"spec":{"containers":[{"name":"nginx","image":"nginx:1.28-alpine"}]}}}}'
for _ in $(seq 1 30); do
    if [[ "$(kc -n rollout-check get pods -o json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["items"]))')" == 3 ]]; then break; fi
    sleep 1
done
sleep 2
kc -n rollout-check get pods -o json | python3 -c 'import json,sys; p=json.load(sys.stdin)["items"]; assert len(p)==3 and all(x["status"]["phase"]=="Pending" for x in p); assert sorted(x["spec"]["containers"][0]["image"] for x in p)==["nginx","nginx","nginx:1.28-alpine"]'
kc -n rollout-check get replicasets -o json | python3 -c 'import json,sys; r=json.load(sys.stdin)["items"]; assert len(r)==2 and len({x["metadata"]["annotations"]["bloodk8s.io/template-sha256"] for x in r})==2'
kc -n rollout-check get deployment rollout -o json | python3 -c 'import json,sys; s=json.load(sys.stdin)["status"]; assert s["updatedReplicas"]==1 and s["replicas"]==3 and s["readyReplicas"]==0'
if kc -n rollout-check patch deployment rollout --type=merge -p '{"spec":{"strategy":{"rollingUpdate":{"maxUnavailable":1}}}}' >/dev/null 2>&1; then echo 'Unsupported rollout budget accepted' >&2; exit 1; fi
kc -n rollout-check delete deployment rollout
for _ in $(seq 1 30); do
    if kc -n rollout-check get pods,replicasets -o json | python3 -c 'import json,sys;assert not json.load(sys.stdin)["items"]' 2>/dev/null; then break; fi
    sleep 1
done
kc delete namespace rollout-check
kc create deployment nginx --image=nginx --replicas=2
wait_pods 2
bash "$root/tests/transport-live.sh" "$work"
bash "$root/tests/scoped-auth-live.sh" "$work"
bash "$root/tests/rbac-live.sh" "$work"
bash "$root/tests/cluster-rbac-live.sh" "$work" before-restart
bash "$root/tests/metrics-auth-live.sh" "$work"
bash "$root/tests/credential-live.sh" "$work"
kc get pods
kc get pods --field-selector=status.phase=Pending -o json | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==2'
kc get pods -l app=wrong -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
# Equality, sets, existence and absence now use the same semantic matcher as WATCH.
kc get pods -l 'app in (nginx,redis),app,!zone' -o json | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==2'
kc get pods -l 'app notin (nginx,redis)' -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
kc get pods -l 'zone notin (west,east)' -o json | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==2'
[[ "$(http_code --get --data-urlencode 'labelSelector=app=missing,zone in (east' https://127.0.0.1:6443/api/v1/namespaces/default/pods)" == 400 ]]
[[ "$(http_code --get --data-urlencode 'watch=true' --data-urlencode 'labelSelector=app=missing,zone in (east' https://127.0.0.1:6443/api/v1/namespaces/default/pods)" == 400 ]]
if kc logs deployment/nginx >"$work/logs" 2>&1; then
    echo "Logs unexpectedly succeeded without a real runtime" >&2; exit 1
fi
kc scale deployment nginx --replicas=3
wait_pods 3
# Metrics count the entire cluster, not just the nginx fixture in default.
# Batch/daemon workloads deliberately survive until the restart checks below.
# Compare their aggregate against an independent real API inventory, while
# retaining exact nginx scale assertions and the runtime-absent Pending gate.
cluster_pods="$(kc get pods -A -o json | python3 -c 'import json,sys; pods=json.load(sys.stdin)["items"]; assert len([x for x in pods if x["metadata"]["namespace"]=="default"])==3; assert all(x["status"]["phase"]=="Pending" for x in pods); print(len(pods))')"
# The Deployment SSA fixture is intentionally retained at zero replicas until
# its restart ownership verification. Demand the exact two deployment IDs.
kc get deployments -A -o json | python3 -c 'import json,sys; d=json.load(sys.stdin)["items"]; assert {(x["metadata"]["namespace"],x["metadata"]["name"],x["spec"]["replicas"]) for x in d}=={("default","nginx",3),("deploy-ssa","demo",0)}'
kc get --raw /metrics > "$work/metrics-before"
python3 "$root/tests/metrics-check.py" --pods "$cluster_pods" --pending "$cluster_pods" --running 0 --replicas 3 --ready-nodes 0 --deployments 2 --services 0 --reconcile-degraded < "$work/metrics-before"
# Native ticker must update the same process-local telemetry seen by API
# scrapes, and degrade repeatedly against the genuinely absent CRI socket.
for _ in $(seq 1 20); do
    kc get --raw /metrics > "$work/metrics-after"
    if python3 - "$work/metrics-before" "$work/metrics-after" <<'PYTEST'
import sys
key = 'bloodk8s_reconcile_errors_total{component="node",reason="node_not_ready"}'
def value(path):
    return int(next(line.split()[-1] for line in open(path) if line.startswith(key + " ")))
sys.exit(0 if value(sys.argv[2]) > value(sys.argv[1]) else 1)
PYTEST
    then break; fi
    sleep 0.2
done
python3 - "$work/metrics-before" "$work/metrics-after" <<'PYTEST'
import sys
key = 'bloodk8s_reconcile_errors_total{component="node",reason="node_not_ready"}'
def value(path):
    return int(next(line.split()[-1] for line in open(path) if line.startswith(key + " ")))
assert value(sys.argv[2]) > value(sys.argv[1]), "Reconciling native process did not advance its error counter"
PYTEST
grep -q 'event=reconciliation_error component=node reason=node_not_ready' "$work/server.log"
grep -q 'event=reconciliation_error component=services reason=service_sync' "$work/server.log"
kc expose deployment nginx --port=80
kc get services
kc patch service nginx --type=merge -p '{"metadata":{"labels":{"test":"integration"}}}'
kc get services -l test=integration -o json | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==1'
base=https://127.0.0.1:6443
# Admission is authoritative even for requests bypassing client-side OpenAPI.
for payload in \
 '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"invalid-runtime"},"spec":{"containers":[{"name":"probe","image":"nginx"}],"runtimeClassName":"custom"}}' \
 '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"invalid-limits"},"spec":{"containers":[{"name":"probe","image":"nginx","resources":{"requests":{"cpu":"100m"},"limits":{"cpu":"invalid"}}}]}}' \
 '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"invalid-label","labels":{"app":false}},"spec":{"containers":[{"name":"probe","image":"nginx"}]}}'; do
    [[ "$(http_code -X POST -H 'Content-Type: application/json' -d "$payload" "$base/api/v1/namespaces/default/pods")" == 422 ]]
done
kc get pods -o json | python3 -c 'import json,sys; assert all(not p["metadata"]["name"].startswith("invalid-") for p in json.load(sys.stdin)["items"])'
for payload in \
 '{"spec":{"ports":[{"name":"a","port":80},{"name":"b","port":80}]}}' \
 '{"spec":{"ipFamilies":["IPv6"]}}' \
 '{"metadata":{"name":null}}'; do
    [[ "$(http_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d "$payload" "$base/api/v1/namespaces/default/services/nginx")" == 422 ]]
done
[[ "$(http_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"spec":{"replicas":1,"invalid":true}}' "$base/apis/apps/v1/namespaces/default/deployments/nginx/scale")" == 422 ]]
[[ "$(kc get deployment nginx -o jsonpath='{.spec.replicas}')" == 3 ]]
kc get service nginx -o json | python3 -c 'import json,sys; s=json.load(sys.stdin)["spec"]; assert len(s["ports"])==1 and s["ports"][0]["port"]==80'
[[ "$(http_code -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"bad"},"spec":{"containers":[]}}' "$base/api/v1/namespaces/default/pods")" == 422 ]]
[[ "$(http_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"resourceVersion":"0"},"spec":{"replicas":1}}' "$base/apis/apps/v1/namespaces/default/deployments/nginx/scale")" == 409 ]]
[[ "$(http_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"spec":{"replicas":-1}}' "$base/apis/apps/v1/namespaces/default/deployments/nginx/scale")" == 422 ]]
kc get deployment nginx -o json >"$work/deployment-before.json"
kc get pods -l app=nginx -o json >"$work/pods-before.json"
kc get service nginx -o json >"$work/service-before.json"
bash "$root/tests/statefulset-api.sh" "$work"
bash "$root/tests/network-policy-api-off.sh" "$work"
bash "$root/tests/localvolume-api.sh" "$work"
bash "$root/tests/node-scope-api.sh" "$work"
bash "$root/tests/stateful-claims-api.sh" "$work"
bash "$root/tests/service-ssa-live.sh" "$work"
if [[ -n "${HELM_TEST_BIN:-}" ]]; then bash "$root/tests/helm-template-ssa-live.sh" "$work"; fi
# Rotate the actual API TLS identity while stopped. Old trust must fail
# despite unchanged bearer credentials; new trust accesses persisted state.
cp "$KUBECONFIG" "$work/old-kubeconfig"
cp "$work/api.crt" "$work/old-api.crt"
bash "$root/scripts/auth-readers.sh" add tls-reader default
bash "$root/scripts/kubeconfig.sh" tls-reader >"$work/old-reader-kubeconfig"
stop
python3 "$root/scripts/api-tls-rotate.py" rotate
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
bash "$root/scripts/kubeconfig.sh" tls-reader >"$work/new-reader-kubeconfig"
python3 - "$work" <<'PYVERIFY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1])
def token(name):
    return re.search(r'token: "([^"]+)"',(p/name).read_text()).group(1)
assert token("old-kubeconfig")==token("kubeconfig")
assert token("old-reader-kubeconfig")==token("new-reader-kubeconfig")
assert (p/"old-api.crt").read_bytes()!=(p/"api.crt").read_bytes()
PYVERIFY
start
bash "$root/tests/cluster-rbac-live.sh" "$work" after-restart
bash "$root/tests/configmap-api.sh" "$work" after-restart
bash "$root/tests/ssa-live.sh" "$work" after-restart
bash "$root/tests/deployment-ssa-live.sh" "$work" after-restart
bash "$root/tests/service-ssa-live.sh" "$work" after-restart
bash "$root/tests/job-api.sh" "$work" after-restart
bash "$root/tests/cronjob-api.sh" "$work" after-restart
bash "$root/tests/daemonset-api.sh" "$work" after-restart
bash "$root/tests/statefulset-api.sh" "$work" after-restart
bash "$root/tests/localvolume-api.sh" "$work" after-restart
bash "$root/tests/stateful-claims-api.sh" "$work" after-restart
if curl --cacert "$work/old-api.crt" -fsS --max-time 2 "$base/healthz" >/dev/null 2>&1; then
    echo "Old pinned CA unexpectedly accepted rotated API" >&2; exit 1
fi
if "$k" --kubeconfig "$work/old-kubeconfig" --request-timeout=3s get --raw /api >"$work/old-trust-error" 2>&1; then
    echo "Old kubeconfig unexpectedly accepted rotated TLS identity" >&2; exit 1
fi
grep -Eqi 'x509|certificate' "$work/old-trust-error"
"$k" --kubeconfig "$work/new-reader-kubeconfig" --request-timeout=10s get deployment nginx -o name | grep -Fx deployment.apps/nginx
echo "PASS: real TLS trust transition, stale kubeconfig rejected, reader/admin credentials preserved"
# Offline administrator token rotation is independent of TLS trust and
# leaves named readers/cluster state intact. Old auth must be revoked.
cp "$KUBECONFIG" "$work/admin-before-rotation"
cp "$work/auth-header" "$work/admin-old-header"
stop
bash "$root/scripts/auth-token.sh" rotate
bash "$root/scripts/kubeconfig.sh" > "$KUBECONFIG"
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-token.sh" read)" > "$work/auth-header"
start
[[ "$(curl --cacert "$work/api.crt" --header "@$work/admin-old-header" -sS -o /dev/null -w '%{http_code}' "$base/api")" == 401 ]]
if "$k" --kubeconfig "$work/admin-before-rotation" --request-timeout=5s get --raw /api >"$work/admin-old-error" 2>&1; then
    echo "Old administrator token unexpectedly remained active" >&2; exit 1
fi
kc get --raw /api >/dev/null
"$k" --kubeconfig "$work/new-reader-kubeconfig" --request-timeout=10s get deployment nginx -o name | grep -Fx deployment.apps/nginx
bash "$root/scripts/auth-readers.sh" remove tls-reader
echo "PASS: offline administrator token rotation preserves TLS trust, reader credentials and workload state; old credential denied"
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
bash "$root/tests/endpoints-live.sh" "$work"
bash "$root/tests/headless-api.sh" "$work"
bash "$root/tests/pagination-live.sh" "$work"
bash "$root/tests/apply-live.sh" "$work"
bash "$root/tests/delete-options-live.sh" "$work"
bash "$root/tests/log-options-live.sh" "$work"
bash "$root/tests/probes-api.sh" "$work"
for mode in secret-plain network-plain network-egress-plain daemonset statefulset; do
    BLOODK8S_PROTOBUF_DISPOSABLE=1 bash "$root/tests/guarded-protobuf-live.sh" "$work" "$mode"
done
echo "PASS: real kubectl API/reconciliation/persistence test (no runtime; NotReady/Pending; not E2E)"
