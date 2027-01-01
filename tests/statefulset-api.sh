#!/usr/bin/env bash
# Real native API without runtime: OrderedReady must not progress beyond the
# first unready ordinal, while Parallel requests all stable named replicas.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state=${1:?test state required}
phase=${2:-initial}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" && -d "$state" ]]
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
[[ "$(kc config view -o jsonpath='{.clusters[0].cluster.server}')" == https://127.0.0.1:6443 ]]
ns=stateful-api
wait_ordinals() {
  local set_name="$1" count="$2"
  for _ in $(seq 1 45); do
    kc get sts "$set_name" -n "$ns" -o json >"$state/sts-current.json"
    kc get pods -n "$ns" -l "set=$set_name" -o json >"$state/sts-pods.json"
    if python3 - "$state" "$set_name" "$count" 2>/dev/null <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1]); name=sys.argv[2]; count=int(sys.argv[3]); sts=json.loads((d/"sts-current.json").read_text()); pods=json.loads((d/"sts-pods.json").read_text())["items"]
assert len(pods)==count and sts["status"]["replicas"]==count and sts["status"]["readyReplicas"]==0
assert sorted(p["metadata"]["name"] for p in pods)==[f"{name}-{i}" for i in range(count)]
for p in pods:
    m=p["metadata"]; spec=p["spec"]
    assert m["ownerReferences"]==[{"apiVersion":"apps/v1","kind":"StatefulSet","name":name,"uid":sts["metadata"]["uid"],"controller":True}]
    assert m["labels"]["statefulset.kubernetes.io/pod-name"]==m["name"]==spec["hostname"]
    assert m["labels"]["apps.kubernetes.io/pod-index"]==m["name"].split("-")[-1]
    assert spec["subdomain"]=="peers" and not spec.get("nodeName") and p["status"]["phase"]=="Pending"
PY
    then return; fi
    sleep .25
  done
  return 1
}
clean_namespace() {
  for _ in $(seq 1 45); do
    if kc get pods,endpoints,endpointslices -n "$ns" -o json | python3 -c 'import sys,json; assert not json.load(sys.stdin)["items"]' 2>/dev/null; then kc delete namespace "$ns" --wait=false;return;fi
    sleep .25
  done
  return 1
}
if [[ "$phase" == after-restart ]]; then
  wait_ordinals parallel 1
  python3 - "$state" <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1]); a=json.loads((d/"sts-before.json").read_text()); b=json.loads((d/"sts-current.json").read_text()); assert a==b
a=json.loads((d/"sts-pods-before.json").read_text())["items"]; b=json.loads((d/"sts-pods.json").read_text())["items"]; assert a[0]["metadata"]["uid"]==b[0]["metadata"]["uid"]
PY
  kc delete sts parallel -n "$ns" --wait=false
  kc delete service peers -n "$ns"
  clean_namespace
  echo 'PASS: StatefulSet ordinal survives actual native restart; cascade cleanup'
  exit
fi
[[ "$phase" == initial ]]
kc api-resources --api-group=apps -o name | grep -Fx statefulsets.apps
kc get --raw /openapi/v3/apis/apps/v1 | python3 -c 'import json,sys;d=json.load(sys.stdin);assert "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/scale" in d["paths"] and "io.bloodk8s.StatefulSet" in d["components"]["schemas"]'
kc explain statefulset.spec.serviceName --output=plaintext-openapiv2 | grep -F serviceName
kc create namespace "$ns"
reject() {
  if "$@" >"$state/sts-reject" 2>&1; then echo 'Invalid StatefulSet operation accepted' >&2;return 1;fi
  grep -Eq 'Unsupported or invalid field in object|StatefulSet requires|controller-owned|immutable|StatefulSet replica limit|Runtime status is server-owned' "$state/sts-reject"
}
manifest() {
  local set_name="$1" policy="$2" strategy="$3"
  printf '{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"%s"},"spec":{"serviceName":"peers","replicas":2,"podManagementPolicy":"%s","updateStrategy":{"type":"%s"},"selector":{"matchLabels":{"app":"stateful-api","set":"%s"}},"template":{"metadata":{"labels":{"app":"stateful-api","set":"%s"}},"spec":{"containers":[{"name":"probe","image":"busybox"}]}}}}\n' "$set_name" "$policy" "$strategy" "$set_name" "$set_name"
}
manifest missing OrderedReady RollingUpdate | reject kc create -n "$ns" -f -
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"peers"},"spec":{"clusterIP":"None","selector":{"app":"stateful-api"}}}
JSON
manifest ordered OrderedReady RollingUpdate | kc create -n "$ns" -f -
wait_ordinals ordered 1
kc get sts ordered -n "$ns" | grep -E 'ordered[[:space:]]+0/2'
# The Node has no runtime; no second ordinal may appear without Ready.
sleep 2
wait_ordinals ordered 1
kc delete sts ordered -n "$ns" --wait=false
manifest parallel Parallel OnDelete | kc create -n "$ns" -f -
wait_ordinals parallel 2
rv="$(kc get sts parallel -n "$ns" -o jsonpath='{.metadata.resourceVersion}')"
kc scale sts parallel -n "$ns" --replicas=3
wait_ordinals parallel 3
curl --cacert "$state/api.crt" --header "@$state/auth-header" -fsS --max-time 5 "https://127.0.0.1:6443/apis/apps/v1/namespaces/$ns/statefulsets?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$state/sts-watch.jsonl"
python3 - "$state/sts-watch.jsonl" <<'PY'
import sys,json
assert any(e["type"]=="MODIFIED" and e["object"]["spec"]["replicas"]==3 for e in map(json.loads,open(sys.argv[1])))
PY
kc scale sts parallel -n "$ns" --replicas=1
wait_ordinals parallel 1
old="$(kc get pod parallel-0 -n "$ns" -o jsonpath='{.metadata.uid}')"
kc patch sts parallel -n "$ns" --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"probe","image":"busybox:1.36.1"}]}}}}'
sleep 2
[[ "$(kc get pod parallel-0 -n "$ns" -o jsonpath='{.metadata.uid}')" == "$old" ]]
[[ "$(kc get pod parallel-0 -n "$ns" -o jsonpath='{.spec.containers[0].image}')" == busybox ]]
reject kc label pod parallel-0 -n "$ns" controller-revision-hash=forged --overwrite
reject kc label pod parallel-0 -n "$ns" statefulset.kubernetes.io/pod-name=forged --overwrite
kc delete pod parallel-0 -n "$ns" --wait=false
wait_ordinals parallel 1
[[ "$(kc get pod parallel-0 -n "$ns" -o jsonpath='{.metadata.uid}')" != "$old" ]]
[[ "$(kc get pod parallel-0 -n "$ns" -o jsonpath='{.spec.containers[0].image}')" == busybox:1.36.1 ]]
reject kc patch sts parallel -n "$ns" --type=merge -p '{"spec":{"serviceName":"other"}}'
reject kc patch sts parallel -n "$ns" --type=merge -p '{"spec":{"podManagementPolicy":"OrderedReady"}}'
reject kc patch sts parallel -n "$ns" --type=merge -p '{"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{}}]}}'
reject kc patch sts parallel -n "$ns" --type=merge -p '{"spec":{"template":{"spec":{"hostname":"forged"}}}}'
reject kc patch sts parallel -n "$ns" --type=merge -p '{"status":{"readyReplicas":1}}'
reject kc scale sts parallel -n "$ns" --replicas=33
bash "$root/scripts/auth-readers.sh" add-rbac stateful-reader
bash "$root/scripts/kubeconfig.sh" stateful-reader >"$state/sts-reader-kubeconfig"
reader() { "$k" --kubeconfig "$state/sts-reader-kubeconfig" --request-timeout=10s --cache-dir="$state/sts-reader-cache" "$@"; }
denied() { if reader "$@" >"$state/sts-denied" 2>&1; then return 1;fi; grep -qi forbidden "$state/sts-denied"; }
denied get sts parallel -n "$ns"
kc create role stateful-get -n "$ns" --verb=get --resource=statefulsets.apps
kc create rolebinding stateful-get -n "$ns" --role=stateful-get --user=stateful-reader
reader get sts parallel -n "$ns" -o name | grep -Fx statefulset.apps/parallel
denied get sts parallel -n default
denied get sts -n "$ns"
kc delete rolebinding stateful-get -n "$ns"
kc delete role stateful-get -n "$ns"
bash "$root/scripts/auth-readers.sh" remove stateful-reader
wait_ordinals parallel 1
cp "$state/sts-current.json" "$state/sts-before.json"
cp "$state/sts-pods.json" "$state/sts-pods-before.json"
echo 'PASS: real StatefulSet API, governing Service enforcement, stable Pending ordinals, scale, OnDelete, immutable/protected labels, watch and RBAC'
