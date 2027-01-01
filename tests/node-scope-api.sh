#!/usr/bin/env bash
# Real TLS/kubectl rejection: user cannot forge scheduler/agent provenance.
set -euo pipefail
state=${1:?}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" ]]
k=${KUBECTL:-kubectl}
kc(){ "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
reject(){ if "$@" >"$state/node-scope-denied" 2>&1; then cat "$state/node-scope-denied";return 1;fi; }
ns=node-scope-test
kc create namespace "$ns"
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pending"},"spec":{"containers":[{"name":"app","image":"busybox"}]}}
JSON
for annotation in binding-node-uid binding-node-epoch node-report-sequence node-sandbox-proof; do
  reject kc patch pod pending -n "$ns" --type=merge -p "{\"metadata\":{\"annotations\":{\"bloodk8s.io/$annotation\":\"forged\"}}}"
  reject kc create --validate=false -n "$ns" -f - <<JSON
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"forged","annotations":{"bloodk8s.io/$annotation":"forged"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}
JSON
  reject kc create --validate=false -n "$ns" -f - <<JSON
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"forged"},"spec":{"selector":{"matchLabels":{"app":"forged"}},"template":{"metadata":{"labels":{"app":"forged"},"annotations":{"bloodk8s.io/$annotation":"forged"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}}}
JSON
done
reject kc patch pod pending -n "$ns" --type=merge -p '{"spec":{"nodeName":"remote"}}'
kc get pod pending -n "$ns" -o json | python3 -c 'import json,sys; p=json.load(sys.stdin); assert not p["spec"].get("nodeName") and p["status"]["phase"]=="Pending"'
kc delete pod pending -n "$ns" --wait=false
kc delete namespace "$ns" --wait=false
echo 'PASS: real API rejects forged node binding/session/report annotations in Pod and workload template'
