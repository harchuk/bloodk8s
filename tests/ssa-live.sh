#!/usr/bin/env bash
# Actual kubectl SSA against the dedicated native TLS API. Runtime not required.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state directory required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
ns=ssa-test
item="$base/api/v1/namespaces/$ns/configmaps/settings"
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
apply(){ kc apply --server-side -n "$ns" --field-manager="$1" -f "$2" "${@:3}"; }
get(){ kc get configmap settings -n "$ns" --show-managed-fields -o json; }
code(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/ssa-response" -w '%{http_code}' "$@"; }
manifest(){
    python3 - "$1" "$2" <<'PY'
import json,sys
obj={"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"settings","namespace":"ssa-test"}}
obj.update(json.loads(sys.argv[2]))
with open(sys.argv[1],"w") as f: json.dump(obj,f)
PY
}
conflict(){
    get >"$work/ssa-before"
    if apply "$@" >"$work/ssa-error" 2>&1; then echo "unexpected SSA success" >&2; exit 1; fi
    grep -Eqi 'conflict' "$work/ssa-error"
    get >"$work/ssa-after"
    cmp "$work/ssa-before" "$work/ssa-after"
}
if [[ "${2:-}" == after-restart ]]; then
    get >"$work/ssa-after"
    cmp "$work/ssa-persisted" "$work/ssa-after"
    conflict gitops-a "$work/ssa-first.json"
    kc delete configmap settings -n "$ns"
    kc delete namespace "$ns"
    echo "PASS: durable ownership and conflict survive restart; cleanup"
    exit 0
fi

kc create namespace "$ns"
manifest "$work/ssa-first.json" '{"metadata":{"name":"settings","namespace":"ssa-test","labels":{"app":"demo"},"annotations":{"team.example/owner":"A"}},"data":{"shared":"same","a":"one","overlap":"old"}}'
manifest "$work/ssa-second.json" '{"data":{"shared":"same","b":"two","overlap":"new"}}'
manifest "$work/ssa-empty.json" '{}'
apply gitops-a "$work/ssa-first.json"
get >"$work/ssa-first-result"
# Enforce genuine FieldsV1 and real UID/RV from persisted object.
python3 - "$work/ssa-first-result" <<'PY'
import json,sys
x=json.load(open(sys.argv[1])); m=x["metadata"]; e=m["managedFields"]
assert m["uid"] and m["resourceVersion"] and len(e)==1
assert e[0]["manager"]=="gitops-a" and e[0]["operation"]=="Apply" and e[0]["apiVersion"]=="v1" and e[0]["fieldsType"]=="FieldsV1"
assert e[0]["fieldsV1"]=={"f:data":{"f:shared":{},"f:a":{},"f:overlap":{}},"f:metadata":{"f:labels":{"f:app":{}},"f:annotations":{"f:team.example/owner":{}}}}
PY
apply gitops-a "$work/ssa-first.json"
get >"$work/ssa-repeat"
cmp "$work/ssa-first-result" "$work/ssa-repeat"
conflict gitops-b "$work/ssa-second.json"
apply gitops-b "$work/ssa-second.json" --force-conflicts
get | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["data"]=={"shared":"same","a":"one","overlap":"new","b":"two"}; e={i["manager"]:i["fieldsV1"] for i in x["metadata"]["managedFields"]}; assert "f:overlap" not in e["gitops-a"]["f:data"]; assert "f:shared" in e["gitops-a"]["f:data"] and "f:shared" in e["gitops-b"]["f:data"]'
# A relinquishes omitted fields; last owner deletes only its own entries.
apply gitops-a "$work/ssa-empty.json"
get | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["data"]=={"shared":"same","overlap":"new","b":"two"} and "labels" not in x["metadata"] and "annotations" not in x["metadata"]; assert [e["manager"] for e in x["metadata"]["managedFields"]]==["gitops-b"]'
# Ordinary imperative write takes only the changed field; omission by former
# Apply owner cannot undo it, and attempts to restore now conflict.
kc patch configmap settings -n "$ns" --type=merge --field-manager=operator -p '{"data":{"b":"operator"}}'
conflict gitops-b "$work/ssa-second.json"
apply gitops-b "$work/ssa-empty.json"
get | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["data"]=={"b":"operator"}; e=x["metadata"]["managedFields"]; assert len(e)==1 and e[0]["operation"]=="Update" and e[0]["manager"]=="operator" and e[0]["fieldsV1"]=={"f:data":{"f:b":{}}}'
# Forging ownership or selecting unsupported paths never mutates live data.
get >"$work/ssa-before"
for query in '' 'fieldManager=one&force=broken' 'fieldManager=one&fieldManager=two' 'fieldManager=one&dryRun=Invalid' 'fieldManager=one&dryRun=&dryRun=All'; do
    [[ "$(code -X PATCH -H 'Content-Type: application/apply-patch+yaml' --data-binary @"$work/ssa-first.json" "$item?$query")" == 400 ]]
done
for body in '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"settings","managedFields":[]}}' '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"settings"},"binaryData":{"x":"YQ=="}}' '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"settings"},"data":null}' '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"settings"},"data":{"x":"1","x":"2"}}'; do
    [[ "$(code -X PATCH -H 'Content-Type: application/apply-patch+yaml' -d "$body" "$item?fieldManager=one&force=true")" == 422 ]]
done
[[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"managedFields":[]}}' "$item")" == 422 ]]
[[ "$(code -X PATCH -H 'Content-Type: application/apply-patch+yaml' -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}' "$base/api/v1/namespaces/default?fieldManager=one")" == 415 ]]
get >"$work/ssa-after"; cmp "$work/ssa-before" "$work/ssa-after"
# Immutable data cannot be modified by force.
manifest "$work/ssa-lock.json" '{"immutable":true,"data":{"b":"operator"}}'
apply gitops-lock "$work/ssa-lock.json"
get >"$work/ssa-before"
manifest "$work/ssa-change-lock.json" '{"immutable":true,"data":{"b":"invalid"}}'
if apply gitops-lock "$work/ssa-change-lock.json" --force-conflicts >"$work/ssa-error" 2>&1; then exit 1; fi
grep -qi 'Immutable ConfigMap' "$work/ssa-error"
get >"$work/ssa-after"; cmp "$work/ssa-before" "$work/ssa-after"
# RBAC: patch can update existing ConfigMap, but can't create by Apply.
bash "$root/scripts/auth-readers.sh" add-rbac ssa-writer
bash "$root/scripts/kubeconfig.sh" ssa-writer >"$work/ssa-user.conf"
user(){ "$k" --kubeconfig "$work/ssa-user.conf" --request-timeout=10s --cache-dir="$work/ssa-user-cache" "$@"; }
kc create role ssa-patcher -n "$ns" --verb=get,patch --resource=configmaps
kc create rolebinding ssa-patcher -n "$ns" --role=ssa-patcher --user=ssa-writer
manifest "$work/ssa-rbac.json" '{"metadata":{"name":"settings","namespace":"ssa-test","labels":{"rbac":"ok"}}}'
user apply --server-side -n "$ns" --field-manager=writer -f "$work/ssa-rbac.json"
sed 's/"settings"/"missing"/' "$work/ssa-rbac.json" >"$work/ssa-rbac-create.json"
if user apply --server-side -n "$ns" --field-manager=writer -f "$work/ssa-rbac-create.json" >"$work/ssa-error" 2>&1; then exit 1; fi
grep -qi 'forbidden' "$work/ssa-error"
[[ "$(code "$base/api/v1/namespaces/$ns/configmaps/missing")" == 404 ]]
kc create role ssa-creator -n "$ns" --verb=create --resource=configmaps
kc create rolebinding ssa-creator -n "$ns" --role=ssa-creator --user=ssa-writer
user apply --server-side -n "$ns" --field-manager=writer -f "$work/ssa-rbac-create.json"
kc get configmap missing -n "$ns" -o name | grep -Fx configmap/missing
kc delete configmap missing -n "$ns"
kc delete rolebinding ssa-patcher ssa-creator -n "$ns"
kc delete role ssa-patcher ssa-creator -n "$ns"
bash "$root/scripts/auth-readers.sh" remove ssa-writer
# Keep a deliberately conflict-bearing record for actual process restart.
manifest "$work/ssa-first.json" '{"data":{"b":"conflict"}}'
get >"$work/ssa-persisted"
echo "PASS: actual kubectl SSA create, repeat/no-op, conflict/force, shared and stale granular fields, Update ownership, admission, immutable data and RBAC"
