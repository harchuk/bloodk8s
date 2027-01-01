#!/usr/bin/env bash
# Actual authenticated TLS/native API, kubectl SSA and scale with real
# reconciliation. The API-only harness has no runtime; Pods stay Pending.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state directory required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
ns=deploy-ssa
item="$base/apis/apps/v1/namespaces/$ns/deployments/demo"
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
apply(){ kc apply --server-side -n "$ns" --field-manager="$1" -f "$2" "${@:3}"; }
get(){ kc get deployment demo -n "$ns" --show-managed-fields -o json; }
projection(){ get | python3 -c 'import json,sys; x=json.load(sys.stdin); print(json.dumps({"spec":x["spec"],"uid":x["metadata"]["uid"],"generation":x["metadata"]["generation"],"managedFields":x["metadata"].get("managedFields"),"labels":x["metadata"].get("labels"),"annotations":x["metadata"].get("annotations")},sort_keys=True))'; }
code(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/dssa-response" -w '%{http_code}' "$@"; }
raw(){ code -X PATCH -H 'Content-Type: application/apply-patch+yaml' -d "$1" "${item}?fieldManager=$2&force=${3:-false}"; }
wait_pods(){
    for _ in $(seq 1 40); do
        if kc get pods -n "$ns" -o json | python3 -c 'import json,sys; p=json.load(sys.stdin)["items"]; assert len(p)==int(sys.argv[1]) and all(x["status"]["phase"]=="Pending" for x in p)' "$1" >/dev/null 2>&1; then return; fi
        sleep .25
    done
    return 1
}
if [[ "${2:-}" == after-restart ]]; then
    projection >"$work/dssa-after"; cmp "$work/dssa-persisted" "$work/dssa-after"
    [[ "$(raw '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"replicas":1}}' other)" == 409 ]]
    kc delete deployment demo -n "$ns"
    for _ in $(seq 1 40); do
        if kc get replicasets,pods -n "$ns" -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]' >/dev/null 2>&1; then break; fi
        sleep .25
    done
    kc get replicasets,pods -n "$ns" -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
    kc delete namespace "$ns"
    echo "PASS: Deployment SSA ownership persists through real restart"
    exit 0
fi
kc create namespace "$ns"
cat >"$work/dssa-one.json" <<'JSON'
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","namespace":"deploy-ssa","labels":{"team":"gitops"}},"spec":{"replicas":0,"selector":{"matchLabels":{"app":"demo"}},"template":{"metadata":{"labels":{"app":"demo"}},"spec":{"containers":[{"name":"main","image":"nginx:1.28-alpine"},{"name":"side","image":"busybox:1.36.1"}]}}}}
JSON
python3 - "$work" <<'PY'
import json,sys,pathlib
d=pathlib.Path(sys.argv[1]); a=json.loads((d/"dssa-one.json").read_text())
b=json.loads(json.dumps(a)); b["metadata"].pop("labels"); b["spec"].pop("replicas")
b["spec"]["template"]["spec"]["containers"]=[{"name":"main","image":"nginx:1.28-alpine","args":["-g","daemon off;"]}]
(d/"dssa-two.json").write_text(json.dumps(b))
a["spec"]["template"]["spec"]["containers"].pop()
(d/"dssa-shrink.json").write_text(json.dumps(a))
b["spec"]["template"]["spec"]["containers"][0]["image"]="nginx:1.27-alpine"
(d/"dssa-change.json").write_text(json.dumps(b))
PY
apply one "$work/dssa-one.json"
# Wait for real zero-replica controller status before requiring a stable RV.
for _ in $(seq 1 40); do
    if get | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x.get("status",{}).get("observedGeneration")==x["metadata"]["generation"]' >/dev/null 2>&1; then break; fi
    sleep .25
done
get >"$work/dssa-before"
apply one "$work/dssa-one.json"
get >"$work/dssa-after"
cmp "$work/dssa-before" "$work/dssa-after"
apply two "$work/dssa-two.json"
apply one "$work/dssa-shrink.json"
get | python3 -c 'import json,sys; x=json.load(sys.stdin); c=x["spec"]["template"]["spec"]["containers"]; assert c==[{"name":"main","image":"nginx:1.28-alpine","args":["-g","daemon off;"]}],c; e={e["manager"]:e["fieldsV1"] for e in x["metadata"]["managedFields"]}; lists=lambda y:y["f:spec"]["f:template"]["f:spec"]["f:containers"]; k="k:{\"name\":\"main\"}"; assert set(lists(e["one"]))=={k} and lists(e["one"])[k]=={".":{},"f:name":{},"f:image":{}}; assert "f:args" in lists(e["two"])[k]'
# Independent manager cannot change image shared by one and two.
projection >"$work/dssa-before"
if apply three "$work/dssa-change.json" >"$work/dssa-error" 2>&1; then exit 1; fi
grep -qi conflict "$work/dssa-error"
projection >"$work/dssa-after"; cmp "$work/dssa-before" "$work/dssa-after"
apply three "$work/dssa-change.json" --force-conflicts
get | python3 -c 'import json,sys; x=json.load(sys.stdin); e={e["manager"]:e["fieldsV1"] for e in x["metadata"]["managedFields"]}; k="k:{\"name\":\"main\"}"; node=lambda y:y["f:spec"]["f:template"]["f:spec"]["f:containers"][k]; assert "f:image" not in node(e["one"]) and "f:image" not in node(e["two"]) and "f:image" in node(e["three"]); assert "f:args" in node(e["two"]) and "f:args" in node(e["three"])'
# Raw partial Apply tests a field independently; standard kubectl uses its
# client-side full-manifest required-field schema for the complete examples.
projection >"$work/dssa-before"
[[ "$(raw '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"selector":{"matchLabels":{"app":"other"}},"template":{"metadata":{"labels":{"app":"other"}}}}}' four true)" == 422 ]]
grep -qi 'selector immutable' "$work/dssa-response"
projection >"$work/dssa-after"; cmp "$work/dssa-before" "$work/dssa-after"
for body in '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"status":{"replicas":3}}' '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"template":{"spec":{"containers":[{"name":"main","env":[{"name":"SECRET","valueFrom":{"secretKeyRef":{"name":"s","key":"k"}}}]}]}}}}' '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"template":{"spec":{"containers":[{"name":"main","image":"a"},{"name":"main","image":"b"}]}}}}' '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","managedFields":[]}}'; do
    [[ "$(raw "$body" four true)" == 422 ]]
done
projection >"$work/dssa-after"; cmp "$work/dssa-before" "$work/dssa-after"
# Imperative scale transfers ownership of replicas and actually changes the
# desired Pod count. The former owner must force to take it back.
kc scale deployment demo -n "$ns" --replicas=1
wait_pods 1
projection >"$work/dssa-before"
[[ "$(raw '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"replicas":0}}' scale-gitops)" == 409 ]]
projection >"$work/dssa-after"; cmp "$work/dssa-before" "$work/dssa-after"
[[ "$(raw '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"replicas":0}}' scale-gitops true)" == 200 ]]
wait_pods 0
get | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["spec"]["replicas"]==0; e={v["manager"]:v["fieldsV1"] for v in x["metadata"]["managedFields"]}; assert e["scale-gitops"]=={"f:spec":{"f:replicas":{}}}; assert "f:replicas" not in e["one"].get("f:spec",{})'
# Reject active shapes outside the SSA subset instead of silently dropping
# existing env/secret refs or treating their lists as atomic.
kc patch deployment demo -n "$ns" --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"main","env":[{"name":"OTHER","value":"preserve"}]}]}}}}'
projection >"$work/dssa-before"
[[ "$(raw '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"replicas":0}}' scale-gitops true)" == 422 ]]
projection >"$work/dssa-after"; cmp "$work/dssa-before" "$work/dssa-after"
kc patch deployment demo -n "$ns" --type=merge -p '{"spec":{"template":{"spec":{"containers":[{"name":"main","image":"nginx:1.27-alpine","args":["-g","daemon off;"]}]}}}}'
# Ensure patch-only RBAC cannot indirectly create a deployment through SSA.
bash "$root/scripts/auth-readers.sh" add-rbac deploy-writer
bash "$root/scripts/kubeconfig.sh" deploy-writer >"$work/dssa-user.conf"
user(){ "$k" --kubeconfig "$work/dssa-user.conf" --request-timeout=10s --cache-dir="$work/dssa-user-cache" "$@"; }
kc create role deploy-patcher -n "$ns" --verb=get,patch --resource=deployments.apps
kc create rolebinding deploy-patcher -n "$ns" --role=deploy-patcher --user=deploy-writer
sed 's/"name":"demo","namespace"/"name":"missing","namespace"/' "$work/dssa-one.json" >"$work/dssa-rbac-create.json"
if user apply --server-side -n "$ns" --field-manager=writer -f "$work/dssa-rbac-create.json" >"$work/dssa-error" 2>&1; then exit 1; fi
grep -qi forbidden "$work/dssa-error"
kc create role deploy-creator -n "$ns" --verb=create --resource=deployments.apps
kc create rolebinding deploy-creator -n "$ns" --role=deploy-creator --user=deploy-writer
user apply --server-side -n "$ns" --field-manager=writer -f "$work/dssa-rbac-create.json"
kc delete deployment missing -n "$ns"
kc delete rolebinding deploy-patcher deploy-creator -n "$ns"
kc delete role deploy-patcher deploy-creator -n "$ns"
bash "$root/scripts/auth-readers.sh" remove deploy-writer
projection >"$work/dssa-persisted"
echo "PASS: real kubectl Deployment SSA create/repeat, associative membership prune, independent field ownership, conflict/force, strict admission, scale and RBAC"
