#!/usr/bin/env bash
# Called by integration-api.sh in its dedicated API-only test state directory.
set -euo pipefail
state=${1:?dedicated test state directory required}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" && -d "$state" ]] || { echo "Refusing non-test placement state" >&2; exit 1; }
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
[[ "$(kc config view -o jsonpath='{.clusters[0].cluster.server}')" == "https://127.0.0.1:6443" ]] || { echo "Refusing non-local kubeconfig" >&2; exit 1; }
[[ ! -e "$state/node-placement.json" ]] || { echo "Refusing existing placement policy" >&2; exit 1; }
write_policy() { printf '%s\n' "$1" > "$state/.placement-test.tmp"; mv "$state/.placement-test.tmp" "$state/node-placement.json"; }
wait_node() {
  for _ in $(seq 1 30); do
    if kc get node bloodk8s -o json | python3 -c "import sys,json; n=json.load(sys.stdin); assert $1" 2>/dev/null; then return 0; fi
    sleep .25
  done
  kc get node bloodk8s -o json >&2
  return 1
}
write_policy '{"labels":{"example.org/pool":"batch"},"taints":[{"key":"example.org/pool","value":"batch","effect":"NoSchedule"}]}'
expect='n["metadata"]["labels"].get("example.org/pool")=="batch" and n["metadata"]["labels"].get("kubernetes.io/arch")=="amd64" and n["spec"]["taints"]==[{"key":"example.org/pool","value":"batch","effect":"NoSchedule"}] and n["spec"]["unschedulable"] is False'
wait_node "$expect"
rm "$state/node-placement.json"
sleep 1.3
wait_node "$expect"
# A malformed operator configuration fails closed without removing applied taints.
write_policy '{"taints":[{"key":"a","effect":"NoExecute"}]}'
wait_node 'n["spec"]["unschedulable"] is True and n["spec"]["taints"][0]["key"]=="example.org/pool" and any(c["type"]=="Ready" and c["reason"]=="InvalidNodePlacementConfig" and c["status"]=="False" for c in n["status"]["conditions"]) and any(c["type"]=="Bloodk8sRuntimeReachable" and c["status"]=="False" and c["reason"]=="RuntimeStatusUnavailable" for c in n["status"]["conditions"])'
write_policy '{"labels":{"example.org/pool":"batch"},"taints":[{"key":"example.org/pool","value":"batch","effect":"NoSchedule"}]}'
wait_node "$expect"
cat > "$state/placement-valid.json" <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"placement-valid"},"spec":{"containers":[{"name":"p","image":"nginx"}],"nodeSelector":{"example.org/pool":"batch"},"tolerations":[{"key":"example.org/pool","operator":"Equal","value":"batch","effect":"NoSchedule"}]}}
JSON
kc create -f "$state/placement-valid.json"
kc get pod placement-valid -o json | python3 -c 'import sys,json; p=json.load(sys.stdin); assert p["spec"]["nodeSelector"]["example.org/pool"]=="batch" and p["spec"]["tolerations"][0]["effect"]=="NoSchedule"'
for fields in '"nodeSelector":{"pool":false}' '"tolerations":[{"key":"pool","operator":"Exists","value":"invalid"}]' '"tolerations":[{"key":"pool","effect":"NoExecute"}]' '"tolerations":[{"key":"pool","tolerationSeconds":5}]' '"affinity":{}'; do
  printf '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"placement-invalid"},"spec":{"containers":[{"name":"p","image":"nginx"}],%s}}\n' "$fields" > "$state/placement-invalid.json"
  if kc create --validate=false -f "$state/placement-invalid.json" > "$state/placement-error" 2>&1; then
    echo 'Server accepted an unsupported placement specification' >&2; exit 1
  fi
  grep -Fq 'Unsupported or invalid field in object' "$state/placement-error" || { cat "$state/placement-error" >&2; exit 1; }
done
kc delete pod placement-valid
write_policy '{}'
wait_node 'n["spec"]["unschedulable"] is False and n["spec"]["taints"]==[] and "example.org/pool" not in n["metadata"]["labels"]'
rm "$state/node-placement.json" "$state/placement-valid.json" "$state/placement-invalid.json" "$state/placement-error"
echo 'PASS: real kubectl placement admission, persistent local node policy and malformed policy fail-closed (runtime absent)'
