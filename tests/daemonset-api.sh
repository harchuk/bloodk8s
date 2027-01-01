#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state=${1:?test state required}
phase=${2:-initial}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" && -d "$state" ]]
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
[[ "$(kc config view -o jsonpath='{.clusters[0].cluster.server}')" == https://127.0.0.1:6443 ]]
ns=daemon-api
wait_daemon() {
  local desired="$1" image="${2:-}"
  for _ in $(seq 1 45); do
    kc get ds agent -n "$ns" -o json >"$state/ds-current.json"
    kc get pods -n "$ns" -l app=daemon-api -o json >"$state/ds-pods.json"
    if python3 - "$state" "$desired" "$image" 2>/dev/null <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1]); desired=int(sys.argv[2]); image=sys.argv[3]
ds=json.loads((d/"ds-current.json").read_text()); pods=json.loads((d/"ds-pods.json").read_text())["items"]
s=ds["status"]
assert s["desiredNumberScheduled"]==desired and s["currentNumberScheduled"]==s["numberReady"]==s["numberAvailable"]==s["updatedNumberScheduled"]==0 and s["numberUnavailable"]==desired
assert len(pods)==desired
for p in pods:
    assert p["metadata"]["ownerReferences"]==[{"apiVersion":"apps/v1","kind":"DaemonSet","name":"agent","uid":ds["metadata"]["uid"],"controller":True}]
    assert p["metadata"]["uid"]!=ds["metadata"]["uid"]
    assert p["status"]["phase"]=="Pending" and not p["spec"].get("nodeName")
    assert p["spec"]["nodeSelector"]["kubernetes.io/hostname"]=="bloodk8s"
    assert p["spec"]["containers"][0]["image"]==image
PY
    then return; fi
    sleep .25
  done
  return 1
}
if [[ "$phase" == after-restart ]]; then
  wait_daemon 1 busybox:1.36.1
  python3 - "$state" <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1]); assert json.loads((d/"ds-before.json").read_text())==json.loads((d/"ds-current.json").read_text())
a=json.loads((d/"ds-pods-before.json").read_text())["items"]; b=json.loads((d/"ds-pods.json").read_text())["items"]
assert len(a)==len(b)==1 and a[0]["metadata"]["uid"]==b[0]["metadata"]["uid"]
PY
  kc delete ds agent -n "$ns" --wait=false
  for _ in $(seq 1 40); do
    if kc get pods -n "$ns" -o json | python3 -c 'import sys,json;assert not json.load(sys.stdin)["items"]' 2>/dev/null; then
      kc delete namespace "$ns" --wait=false
      echo 'PASS: DaemonSet persists, stable Pod UID and cascade across actual API restart'
      exit
    fi
    sleep .25
  done
  exit 1
fi
[[ "$phase" == initial ]]
kc api-resources --api-group=apps -o name | grep -Fx daemonsets.apps
kc get --raw /openapi/v3/apis/apps/v1 | python3 -c 'import sys,json;v=json.load(sys.stdin);assert "/apis/apps/v1/namespaces/{ns}/daemonsets" in v["paths"] and "io.bloodk8s.DaemonSet" in v["components"]["schemas"]'
kc explain daemonset.spec.template --output=plaintext-openapiv2 | grep -F template
kc create namespace "$ns"
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"agent"},"spec":{"selector":{"matchLabels":{"app":"daemon-api"}},"template":{"metadata":{"labels":{"app":"daemon-api"}},"spec":{"nodeSelector":{"kubernetes.io/os":"wrong"},"containers":[{"name":"probe","image":"busybox"}]}}}}
JSON
wait_daemon 0
rv="$(kc get ds agent -n "$ns" -o jsonpath='{.metadata.resourceVersion}')"
kc patch ds agent -n "$ns" --type=strategic -p '{"spec":{"template":{"spec":{"nodeSelector":{"kubernetes.io/os":"linux"}}}}}'
wait_daemon 1 busybox
kc get ds agent -n "$ns" | grep -E 'agent[[:space:]]+1[[:space:]]+0[[:space:]]+0[[:space:]]+0[[:space:]]+0'
curl --cacert "$state/api.crt" --header "@$state/auth-header" -fsS --max-time 5 "https://127.0.0.1:6443/apis/apps/v1/namespaces/$ns/daemonsets?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$state/ds-watch.jsonl"
python3 - "$state/ds-watch.jsonl" <<'PY'
import sys,json
assert any(e["type"]=="MODIFIED" and e["object"]["spec"]["template"]["spec"]["nodeSelector"]["kubernetes.io/os"]=="linux" for e in map(json.loads,open(sys.argv[1])))
PY
lost="$(kc get pods -n "$ns" -l app=daemon-api -o jsonpath='{.items[0].metadata.name}')"
kc delete pod "$lost" -n "$ns" --wait=false
wait_daemon 1 busybox
if kc get pod "$lost" -n "$ns" >/dev/null 2>&1; then exit 1; fi
previous="$(kc get pods -n "$ns" -l app=daemon-api -o jsonpath='{.items[0].metadata.uid}')"
kc patch ds agent -n "$ns" --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"probe","image":"busybox:1.36.1"}]}}}}'
wait_daemon 1 busybox:1.36.1
[[ "$(kc get pods -n "$ns" -l app=daemon-api -o jsonpath='{.items[0].metadata.uid}')" != "$previous" ]]
reject() {
  if "$@" >"$state/ds-reject" 2>&1; then return 1; fi
  grep -Eq 'Unsupported or invalid field in object|Workload selector immutable|Runtime status is server-owned|Namespace not empty' "$state/ds-reject"
}
reject kc patch ds agent -n "$ns" --type=merge -p '{"spec":{"replicas":2}}'
reject kc patch ds agent -n "$ns" --type=merge -p '{"spec":{"updateStrategy":{"type":"OnDelete"}}}'
reject kc patch ds agent -n "$ns" --type=merge -p '{"spec":{"updateStrategy":{"rollingUpdate":{"maxSurge":1}}}}'
reject kc patch ds agent -n "$ns" --type=merge -p '{"spec":{"template":{"spec":{"restartPolicy":"Never"}}}}'
reject kc patch ds agent -n "$ns" --type=merge -p '{"spec":{"template":{"spec":{"nodeName":"bloodk8s"}}}}'
reject kc patch ds agent -n "$ns" --type=merge -p '{"spec":{"selector":{"matchLabels":{"app":"other"}},"template":{"metadata":{"labels":{"app":"other"}}}}}'
reject kc patch ds agent -n "$ns" --type=merge -p '{"status":{"numberReady":1}}'
reject kc delete namespace "$ns" --wait=false
bash "$root/scripts/auth-readers.sh" add-rbac daemon-reader
bash "$root/scripts/kubeconfig.sh" daemon-reader >"$state/ds-reader-kubeconfig"
reader() { "$k" --kubeconfig "$state/ds-reader-kubeconfig" --request-timeout=10s --cache-dir="$state/ds-reader-cache" "$@"; }
denied() { if reader "$@" >"$state/ds-denied" 2>&1; then return 1; fi; grep -qi forbidden "$state/ds-denied"; }
denied get ds agent -n "$ns"
kc create role daemon-get -n "$ns" --verb=get --resource=daemonsets.apps
kc create rolebinding daemon-get -n "$ns" --role=daemon-get --user=daemon-reader
reader get ds agent -n "$ns" -o name | grep -Fx daemonset.apps/agent
denied get ds agent -n default
denied get ds -n "$ns"
kc delete rolebinding daemon-get -n "$ns"
kc delete role daemon-get -n "$ns"
bash "$root/scripts/auth-readers.sh" remove daemon-reader
wait_daemon 1 busybox:1.36.1
cp "$state/ds-current.json" "$state/ds-before.json"
cp "$state/ds-pods.json" "$state/ds-pods-before.json"
echo 'PASS: native DaemonSet discovery, watch, selectors, ownership, Pending only, strategic recreate, admission and RBAC'
