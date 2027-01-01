#!/usr/bin/env bash
set -euo pipefail
state=${1:?test state dir}
[[ ${BLOODK8S_STATE_DIR:-} == "$state" ]]
k=${KUBECTL:-kubectl}
kc(){ "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
kc get --raw /apis | jq -e '.groups|all(.name!="networking.k8s.io")'
kc get --raw /openapi/v3 | jq -e '.paths|has("apis/networking.k8s.io/v1")|not'
kc get --raw /openapi/v2 | jq -e '[.paths|keys[]|select(startswith("/apis/networking.k8s.io/"))]|length==0'
for path in /apis/networking.k8s.io /apis/networking.k8s.io/v1 /apis/networking.k8s.io/v1/networkpolicies \
  /apis/networking.k8s.io/v1/namespaces/default/networkpolicies \
  /openapi/v3/apis/networking.k8s.io/v1; do
  code=$(curl --cacert "$state/api.crt" --header "@$state/auth-header" -sS --max-time 5 -o /dev/null -w '%{http_code}' "https://127.0.0.1:6443$path")
  [[ "$code" == 404 ]]
done
code=$(curl --cacert "$state/api.crt" --header "@$state/auth-header" -sS --max-time 5 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"must-not-store"},"spec":{"podSelector":{}}}' \
  https://127.0.0.1:6443/apis/networking.k8s.io/v1/namespaces/default/networkpolicies)
[[ "$code" == 404 ]]
echo 'PASS: unguarded native server hides NetworkPolicy discovery, OpenAPI, list and mutation'
