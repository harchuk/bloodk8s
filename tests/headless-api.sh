#!/usr/bin/env bash
# Actual native HTTPS/kubectl schema/admission, intentionally no runtime.
set -euo pipefail
state=${1:?test state required}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" && -d "$state" ]]
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
[[ "$(kc config view -o jsonpath='{.clusters[0].cluster.server}')" == https://127.0.0.1:6443 ]]
ns=headless-api
kc create namespace "$ns"
kc create service clusterip peers -n "$ns" --clusterip=None --tcp=80:8080
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"portless"},"spec":{"clusterIP":"None","clusterIPs":["None"],"selector":{"app":"peer"}}}
JSON
kc create service clusterip ordinary -n "$ns" --tcp=80:8080
for name in peers portless; do
  kc get service "$name" -n "$ns" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["spec"]["clusterIP"]=="None" and v["spec"]["clusterIPs"]==["None"] and v["spec"]["type"]=="ClusterIP"'
done
[[ "$(kc get service ordinary -n "$ns" -o jsonpath='{.spec.clusterIP}')" == 10.96.0.* ]]
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"peer-random","labels":{"app":"peer"}},"spec":{"hostname":"peer-0","subdomain":"portless","containers":[{"name":"probe","image":"busybox"}]}}
JSON
kc get pod peer-random -n "$ns" -o json | python3 -c 'import json,sys;p=json.load(sys.stdin);assert p["spec"]["hostname"]=="peer-0" and p["spec"]["subdomain"]=="portless" and p["status"]["phase"]=="Pending"'
endpoint_empty() {
  for s in peers portless; do
    kc get endpoints "$s" -n "$ns" -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin).get("subsets",[])' || return 1
    kc get endpointslices -n "$ns" -l "kubernetes.io/service-name=$s" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin)["items"]; assert len(v)==1 and not v[0]["endpoints"]' || return 1
  done
}
for _ in $(seq 1 30); do if endpoint_empty 2>/dev/null; then break; fi; sleep .2; done
endpoint_empty
reject() {
  if "$@" >"$state/headless-reject" 2>&1; then return 1; fi
  grep -Eq 'Unsupported or invalid field in object|ClusterIP is server allocated|ClusterIPs is server allocated' "$state/headless-reject"
}
reject kc patch svc peers -n "$ns" --type=merge -p '{"spec":{"publishNotReadyAddresses":true}}'
reject kc patch svc ordinary -n "$ns" --type=merge -p '{"spec":{"clusterIP":"None","clusterIPs":["None"]}}'
reject kc patch svc peers -n "$ns" --type=merge -p '{"spec":{"clusterIP":"10.96.0.200","clusterIPs":["10.96.0.200"]}}'
reject kc patch svc peers -n "$ns" --type=merge -p '{"spec":{"selector":null}}'
kc delete pod peer-random -n "$ns" --wait=false
kc delete svc peers portless ordinary -n "$ns"
for _ in $(seq 1 40); do
  if kc get endpoints,endpointslices,pods -n "$ns" -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]' 2>/dev/null; then
    kc delete namespace "$ns" --wait=false
    echo 'PASS: real headless API, distinct None vs VIP allocation, optional ports, hostname admission, no fake endpoints, strict immutability and cleanup'
    exit
  fi
  sleep .25
done
exit 1
