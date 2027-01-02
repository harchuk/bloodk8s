#!/usr/bin/env bash
# Actual native TLS and ordinary kubectl auth can-i. No CRI or workload claims.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?private state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
review="$base/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
a=ssar-a
b=ssar-b
admin() { "$k" --request-timeout=10s --cache-dir="$work/ssar-admin-cache" "$@"; }
user() { "$k" --kubeconfig "$work/ssar-user-kubeconfig" --request-timeout=10s --cache-dir="$work/ssar-user-cache" "$@"; }
reader() { "$k" --kubeconfig "$work/ssar-reader-kubeconfig" --request-timeout=10s --cache-dir="$work/ssar-reader-cache" "$@"; }
can() {
    local expected=$1; shift
    local output rc=0
    output="$("$@" 2>"$work/ssar-stderr")" || rc=$?
    if [[ "$expected" == yes ]];then
        [[ "$rc" == 0 && "$output" == yes ]] || { echo "Expected yes: principal/action $*; exit=$rc output=$output" >&2; cat "$work/ssar-stderr" >&2;exit 1; }
    else
        [[ "$rc" == 1 && "$output" == "no - No matching supported permission" ]] || { echo "Expected no: principal/action $*; exit=$rc output=$output" >&2; cat "$work/ssar-stderr" >&2;exit 1; }
    fi
}
http_review() {
    local principal=$1;shift
    curl --cacert "$work/api.crt" --header "@$work/$principal" --max-time 10 -sS -D "$work/ssar-response.headers" -o "$work/ssar-response.json" -w '%{http_code}' "$@"
}
admin api-resources --api-group=authorization.k8s.io -o name | grep -Fx selfsubjectaccessreviews.authorization.k8s.io
admin create namespace "$a"
admin create namespace "$b"
bash "$root/scripts/auth-readers.sh" add-rbac ssar-user
bash "$root/scripts/auth-readers.sh" add ssar-reader "$a"
bash "$root/scripts/auth-readers.sh" add-metrics ssar-metrics
for principal in user reader;do
    bash "$root/scripts/kubeconfig.sh" "ssar-$principal" >"$work/ssar-$principal-kubeconfig"
    python3 - "$work/ssar-$principal-kubeconfig" "$work/ssar-$principal-header" <<'PY'
import pathlib,re,sys
token=re.search(r'token: "([0-9a-f]{64})"',pathlib.Path(sys.argv[1]).read_text()).group(1)
pathlib.Path(sys.argv[2]).write_text("Authorization: Bearer "+token+"\n")
PY
done
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-readers.sh" metrics-token ssar-metrics)" >"$work/ssar-metrics-header"
can yes admin auth can-i create namespace
can yes admin auth can-i delete role -n "$a"
can no admin auth can-i delete nodes
can no admin auth can-i '*' '*'
if admin auth can-i --list >"$work/ssar-rules-output" 2>"$work/ssar-stderr";then
    echo 'Unsupported SelfSubjectRulesReview unexpectedly succeeded' >&2;exit 1
fi
can no user auth can-i get pods -n "$a"
can yes reader auth can-i list pods -n "$a"
can yes reader auth can-i get "namespace/$a"
can no reader auth can-i get "namespace/$b"
can no reader auth can-i list pods -n "$b"
can no reader auth can-i create pods -n "$a"
can no reader auth can-i get pods --subresource=log -n "$a"
admin create role ssar-pods -n "$a" --verb=get,list --resource=pods
admin create rolebinding ssar-pods -n "$a" --role=ssar-pods --user=ssar-user
can yes user auth can-i get pod/probe -n "$a"
can yes user auth can-i list pods -n "$a"
can no user auth can-i watch pods -n "$a"
can no user auth can-i get pods --subresource=log -n "$a"
can no user auth can-i list pods -A
can no user auth can-i list pods -n "$b"
admin create role ssar-scale -n "$a" --verb=get,patch --resource=deployments/scale
admin create rolebinding ssar-scale -n "$a" --role=ssar-scale --user=ssar-user
can yes user auth can-i patch deployments --subresource=scale -n "$a"
can no user auth can-i patch deployments -n "$a"
admin create clusterrole ssar-cluster --verb=get,list --resource=configmaps,nodes
admin create rolebinding ssar-cluster -n "$a" --clusterrole=ssar-cluster --user=ssar-user
can yes user auth can-i list configmaps -n "$a"
can no user auth can-i list configmaps -A
can no user auth can-i list nodes
admin create clusterrolebinding ssar-cluster --clusterrole=ssar-cluster --user=ssar-user
can yes user auth can-i list configmaps -A
can yes user auth can-i list nodes
can no user auth can-i create configmaps -n "$a"
can no user auth can-i patch clusterroles
# Exact non-persisted positive/negative reviews don't alter any resource or
# journal bytes in the idle API-only state. Audit remains metadata-only.
body='{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"ssar-a","verb":"get","resource":"pods"}}}'
cp "$work/cluster.json" "$work/ssar-snapshot-before"
[[ "$(http_review ssar-user-header -X POST -H 'Content-Type: application/json' -d "$body" "$review")" == 201 ]]
python3 - "$work/ssar-response.json" <<'PY'
import json,sys
v=json.load(open(sys.argv[1]))
assert v["kind"]=="SelfSubjectAccessReview" and v["status"]["allowed"] is True
assert "metadata" not in v
PY
grep -Eiq '^Cache-Control: no-store' "$work/ssar-response.headers"
for bad in \
 '{"resourceAttributes":{"namespace":"ssar-a","verb":"get","resource":"pods"},"user":"local"}' \
 '{"resourceAttributes":{"verb":"get","resource":"pods","namespace":null}}' \
 '{"resourceAttributes":{"verb":"get","resource":"pods","verb":"create"}}' \
 '{"resourceAttributes":{"verb":"get","resource":"pods","fieldSelector":{"rawSelector":"metadata.name=probe"}}}' \
 '{"nonResourceAttributes":{"verb":"get","path":"/metrics"}}'; do
    [[ "$(http_review ssar-user-header -X POST -H 'Content-Type: application/json' -d "{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectAccessReview\",\"spec\":$bad}" "$review")" == 422 ]]
done
[[ "$(http_review ssar-user-header -X POST -H 'Content-Type: application/json' -d "${body%\}},\"status\":{\"allowed\":true}}" "$review")" == 422 ]]
[[ "$(http_review ssar-user-header -X POST -H 'Content-Type: application/json' -H 'Impersonate-User: local' -d "$body" "$review")" == 403 ]]
[[ "$(http_review ssar-user-header -X POST -H 'Content-Type: application/json' -H 'Impersonate-Extra-scopes: admin' -d "$body" "$review")" == 403 ]]
[[ "$(http_review ssar-user-header -X POST -H 'Content-Type: application/json' -H 'iMpErSoNaTe-UsEr: local' -H 'Connection: Impersonate-User' -d "$body" "$review")" == 403 ]]
[[ "$(curl --header "@$work/ssar-user-header" --max-time 10 -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H 'Impersonate-User: local' -d "$body" "http://127.0.0.1:8080/apis/authorization.k8s.io/v1/selfsubjectaccessreviews")" == 403 ]]
[[ "$(http_review ssar-metrics-header -X POST -H 'Content-Type: application/json' -d "$body" "$review")" == 403 ]]
[[ "$(curl --cacert "$work/api.crt" --max-time 10 -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "$body" "$review")" == 401 ]]
[[ "$(http_review auth-header "$review")" == 404 ]]
cmp "$work/ssar-snapshot-before" "$work/cluster.json"
python3 - "$work/audit.jsonl" "$work/audit.previous.jsonl" <<'PY_AUDIT'
import json,pathlib,sys
rows=[]
for file in sys.argv[1:]:
    path=pathlib.Path(file)
    if path.exists():
        rows.extend(json.loads(line) for line in path.read_text().splitlines())
reviews=[r for r in rows if r.get("resource")=="selfsubjectaccessreviews"]
assert any(r.get("actor")=="ssar-user" and r.get("stage")=="response" and r.get("status")==201 for r in reviews)
assert all(set(r)<={"timestamp","requestId","stage","actor","identityMode","method","group","resource","status"} for r in reviews)
PY_AUDIT
admin delete clusterrolebinding ssar-cluster
can no user auth can-i list configmaps -A
can yes user auth can-i list configmaps -n "$a"
admin delete rolebinding ssar-cluster ssar-pods ssar-scale -n "$a"
can no user auth can-i list configmaps -n "$a"
can no user auth can-i get pods -n "$a"
can no user auth can-i patch deployments --subresource=scale -n "$a"
admin delete role ssar-pods ssar-scale -n "$a"
admin delete clusterrole ssar-cluster
admin delete namespace "$a" "$b"
bash "$root/scripts/auth-readers.sh" remove ssar-user
[[ "$(http_review ssar-user-header -X POST -H 'Content-Type: application/json' -d "$body" "$review")" == 401 ]]
bash "$root/scripts/auth-readers.sh" remove ssar-reader
bash "$root/scripts/auth-readers.sh" remove ssar-metrics
echo 'PASS: real kubectl auth can-i exact current admin, static reader, Role/ClusterRole and scale subresource scope, revocation, forbidden identity fields and zero durable review writes'
