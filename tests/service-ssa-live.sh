#!/usr/bin/env bash
# Real native API + authenticated TLS/kubectl. No runtime/traffic claim here;
# the separate privileged E2E applies selectors to actual nginx Services.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state directory required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
ns=service-ssa
item="https://127.0.0.1:6443/api/v1/namespaces/$ns/services/demo"
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
apply(){ kc apply --server-side -n "$ns" --field-manager="$1" -f "$2" "${@:3}"; }
get(){ kc -n "$ns" get service demo --show-managed-fields -o json; }
raw(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/sssa-response" -w '%{http_code}' -X PATCH -H 'Content-Type: application/apply-patch+yaml' -d "$1" "$item?fieldManager=$2&force=${3:-false}"; }
if [[ "${2:-}" == after-restart ]]; then
    get >"$work/sssa-after"; cmp "$work/sssa-persisted" "$work/sssa-after"
    [[ "$(raw '{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo"},"spec":{"selector":{"app":"wrong"}}}' outsider)" == 409 ]]
    kc -n "$ns" get service peer --show-managed-fields -o json >"$work/sssa-headless-after"
    cmp "$work/sssa-headless-persisted" "$work/sssa-headless-after"
    kc -n "$ns" delete service demo peer
    # Endpoint/EndpointSlice records are independently reconciled; wait
    # for actual controller-owned objects, not an arbitrary sleep.
    for _ in $(seq 1 40); do
        if kc -n "$ns" get endpoints,endpointslices -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]' >/dev/null 2>&1; then break; fi
        sleep .25
    done
    kc -n "$ns" get endpoints,endpointslices -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
    kc delete namespace "$ns"
    echo 'PASS: real Service Apply ownership, allocated/headless identity and conflict survive API restart'
    exit 0
fi
kc create namespace "$ns"
cat >"$work/sssa-one.json" <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo","namespace":"service-ssa","labels":{"team":"gitops"}},"spec":{"selector":{"app":"demo","tier":"web"},"ports":[{"name":"http","port":80,"targetPort":8080},{"name":"udp","port":80,"protocol":"UDP","targetPort":8081}]}}
JSON
python3 - "$work" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); a=json.loads((p/'sssa-one.json').read_text())
b=json.loads(json.dumps(a)); b['metadata'].pop('labels'); b['metadata']['annotations']={'test':'shared'}; b['spec']['ports']=[{'name':'http','port':80,'protocol':'TCP'}]
(p/'sssa-two.json').write_text(json.dumps(b))
a['spec']['ports'].pop();(p/'sssa-shrink.json').write_text(json.dumps(a))
b['spec']['selector']={'app':'other'};(p/'sssa-change.json').write_text(json.dumps(b))
PY
apply one "$work/sssa-one.json"
get >"$work/sssa-before"
apply one "$work/sssa-one.json"
get >"$work/sssa-after"; cmp "$work/sssa-before" "$work/sssa-after"
allocated="$(get | python3 -c 'import json,sys;x=json.load(sys.stdin);assert x["spec"]["clusterIP"].startswith("10.96.0.");print(x["spec"]["clusterIP"])')"
apply two "$work/sssa-two.json"
apply one "$work/sssa-shrink.json"
get | python3 -c 'import json,sys;x=json.load(sys.stdin); assert x["spec"]["clusterIP"]==sys.argv[1] and x["spec"]["clusterIPs"]==[sys.argv[1]]; assert x["spec"]["ports"]==[{"name":"http","port":80,"targetPort":8080,"protocol":"TCP"}]; e={r["manager"]:r["fieldsV1"] for r in x["metadata"]["managedFields"]}; key="k:{\"port\":80,\"protocol\":\"TCP\"}"; ports=lambda y:y["f:spec"]["f:ports"]; assert set(ports(e["one"]))=={key}; assert ports(e["one"])[key]=={".":{},"f:port":{},"f:protocol":{},"f:name":{},"f:targetPort":{}}; assert ports(e["two"])[key]=={".":{},"f:port":{},"f:protocol":{},"f:name":{}}; assert e["one"]["f:spec"]["f:selector"]=={} and e["two"]["f:spec"]["f:selector"]=={}; assert "clusterIP" not in json.dumps(e)' "$allocated"
get >"$work/sssa-before"
if apply three "$work/sssa-change.json" >"$work/sssa-error" 2>&1; then exit 1; fi
grep -qi conflict "$work/sssa-error"
get >"$work/sssa-after"; cmp "$work/sssa-before" "$work/sssa-after"
apply three "$work/sssa-change.json" --force-conflicts
get | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["spec"]["selector"]=={"app":"other"}; assert x["spec"]["clusterIP"]==sys.argv[1]; e={r["manager"]:r["fieldsV1"] for r in x["metadata"]["managedFields"]}; assert "f:selector" not in e["one"]["f:spec"] and "f:selector" not in e["two"]["f:spec"] and e["three"]["f:spec"]["f:selector"]=={}' "$allocated"
# Ordinary patch transfers the entire atomic selector, not the VIP or ports.
kc -n "$ns" patch service demo --type=merge --field-manager=imperative -p '{"spec":{"selector":{"app":"demo"}}}'
get >"$work/sssa-before"
[[ "$(raw '{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo"},"spec":{"selector":{"app":"new"}}}' one)" == 409 ]]
for body in '{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo"},"spec":{"clusterIP":"None"}}' '{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo"},"spec":{"clusterIP":"10.96.0.250"}}' '{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo"},"spec":{"ports":[{"port":80},{"port":80,"protocol":"TCP"}]}}' '{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo"},"spec":{"type":"NodePort"}}' '{"apiVersion":"v1","kind":"Service","metadata":{"name":"demo","managedFields":[]}}'; do
    [[ "$(raw "$body" outsider true)" == 422 ]]
done
get >"$work/sssa-after"; cmp "$work/sssa-before" "$work/sssa-after"
# Headless identity is not pruned when the applying manager omits clusterIP.
cat >"$work/sssa-headless.json" <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"peer","namespace":"service-ssa"},"spec":{"clusterIP":"None","selector":{"app":"peer"},"ports":[{"name":"http","port":80}]}}
JSON
apply peer "$work/sssa-headless.json"
python3 - "$work/sssa-headless.json" <<'PY'
import pathlib,json,sys
p=pathlib.Path(sys.argv[1]); o=json.loads(p.read_text());del o['spec']['clusterIP'];p.write_text(json.dumps(o))
PY
kc -n "$ns" get service peer --show-managed-fields -o json >"$work/sssa-headless-before"
apply peer "$work/sssa-headless.json"
kc -n "$ns" get service peer --show-managed-fields -o json >"$work/sssa-headless-persisted"
cmp "$work/sssa-headless-before" "$work/sssa-headless-persisted"
# Across field managers, validate the cumulative effective port cap, not
# just each Apply body. No state/RV mutation on the resulting-shape denial.
python3 - "$work" <<'PYWIDE'
import pathlib,json,sys
p=pathlib.Path(sys.argv[1]);base={"apiVersion":"v1","kind":"Service","metadata":{"name":"wide","namespace":"service-ssa"},"spec":{"selector":{"app":"wide"}}}
def save(file,start,stop,name="wide"):
    o=json.loads(json.dumps(base));o["metadata"]["name"]=name;o["spec"]["ports"]=[{"name":f"p{i}","port":1000+i} for i in range(start,stop)];(p/file).write_text(json.dumps(o))
save("sssa-wide.json",0,64);save("sssa-wide-extra.json",64,65);save("sssa-legacy.json",0,65,"legacy");save("sssa-legacy-small.json",0,1,"legacy")
PYWIDE
apply wide-one "$work/sssa-wide.json"
kc -n "$ns" get service wide --show-managed-fields -o json >"$work/sssa-wide-before"
if apply wide-two "$work/sssa-wide-extra.json" --force-conflicts >"$work/sssa-error" 2>&1; then exit 1; fi
grep -qi 'bounded Apply profile' "$work/sssa-error"
kc -n "$ns" get service wide --show-managed-fields -o json >"$work/sssa-wide-after"
cmp "$work/sssa-wide-before" "$work/sssa-wide-after"
kc -n "$ns" delete service wide
# Existing ordinary large Service behavior remains available without a
# misleading partial ownership history; after explicit shrink, Apply works.
kc create -f "$work/sssa-legacy.json"
kc -n "$ns" get service legacy --show-managed-fields -o json | python3 -c 'import json,sys;x=json.load(sys.stdin);assert len(x["spec"]["ports"])==65 and not x["metadata"].get("managedFields")'
if apply legacy-gitops "$work/sssa-legacy-small.json" --force-conflicts >"$work/sssa-error" 2>&1; then exit 1; fi
grep -Eqi 'outside|unsupported Service Apply' "$work/sssa-error"
legacy_patch="$(python3 -c 'import json,sys;print(json.dumps({"spec":{"ports":json.load(open(sys.argv[1]))["spec"]["ports"]}}))' "$work/sssa-legacy-small.json")"
kc -n "$ns" patch service legacy --type=merge -p "$legacy_patch"
apply legacy-gitops "$work/sssa-legacy-small.json"
kc -n "$ns" delete service legacy
# Patch-only RBAC cannot create a Service indirectly through Apply.
bash "$root/scripts/auth-readers.sh" add-rbac service-writer
bash "$root/scripts/kubeconfig.sh" service-writer >"$work/sssa-user.conf"
user(){ "$k" --kubeconfig "$work/sssa-user.conf" --request-timeout=10s --cache-dir="$work/sssa-user-cache" "$@"; }
kc create role service-patcher -n "$ns" --verb=get,patch --resource=services
kc create rolebinding service-patcher -n "$ns" --role=service-patcher --user=service-writer
sed 's/"name":"demo","namespace"/"name":"missing","namespace"/' "$work/sssa-one.json" >"$work/sssa-user-create.json"
if user apply --server-side -n "$ns" --field-manager=writer -f "$work/sssa-user-create.json" >"$work/sssa-error" 2>&1; then exit 1; fi
grep -qi forbidden "$work/sssa-error"
kc create role service-creator -n "$ns" --verb=create --resource=services
kc create rolebinding service-creator -n "$ns" --role=service-creator --user=service-writer
user apply --server-side -n "$ns" --field-manager=writer -f "$work/sssa-user-create.json"
kc -n "$ns" get service missing --show-managed-fields -o json >"$work/sssa-user-before"
kc -n "$ns" delete rolebinding service-patcher
if user apply --server-side -n "$ns" --field-manager=writer -f "$work/sssa-user-create.json" >"$work/sssa-error" 2>&1; then exit 1; fi
grep -qi forbidden "$work/sssa-error"
kc create rolebinding service-patcher -n "$ns" --role=service-patcher --user=service-writer
bash "$root/scripts/auth-readers.sh" remove service-writer
if user apply --server-side -n "$ns" --field-manager=writer -f "$work/sssa-user-create.json" >"$work/sssa-error" 2>&1; then exit 1; fi
kc -n "$ns" get service missing --show-managed-fields -o json >"$work/sssa-user-after"
cmp "$work/sssa-user-before" "$work/sssa-user-after"
kc -n "$ns" delete service missing
kc -n "$ns" delete rolebinding service-patcher service-creator
kc -n "$ns" delete role service-patcher service-creator
# Keep exact projection for restart validation, after initial metrics gates.
get >"$work/sssa-persisted"
echo 'PASS: real kubectl Service Apply, atomic selector conflict/force, associative port/protocol pruning, Update transfer, headless/allocated identity and RBAC'
