#!/usr/bin/env bash
# Actual API-to-containerd/CNI policy acceptance. Invoked only after the real
# guarded-runtime acceptance has proved CNI guard, receipt and ACK behavior.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ ${BLOODK8S_E2E_DISPOSABLE:-} == 1 && $EUID == 0 && -n ${KUBECONFIG:-} ]] || {
  echo 'Requires live isolated guarded E2E runtime' >&2; exit 1;
}
endpoint=unix:///run/bloodk8s/containerd.sock
tmp=$(mktemp -d)
held_receipt=
restore_guard_receipt(){
  if [[ -n $held_receipt && -f "$tmp/held-receipt.json" ]];then
    mv "$tmp/held-receipt.json" "$held_receipt"
    held_receipt=
  fi
}
cleanup(){ restore_guard_receipt;rm -rf "$tmp"; }
trap cleanup EXIT
kc(){ kubectl --kubeconfig="$KUBECONFIG" --request-timeout=20s --cache-dir="$tmp/cache" "$@"; }
cri(){ crictl --runtime-endpoint="$endpoint" --image-endpoint="$endpoint" "$@"; }
wait_for(){
  local end=$((SECONDS+$1)) label=$2
  shift 2
  until "$@" >"$tmp/last.log" 2>&1; do
    if (( SECONDS>=end )); then cat "$tmp/last.log" >&2; echo "FAIL: $label" >&2; return 1; fi
    sleep 2
  done
  echo "PASS: $label"
}
pod_ready(){ kc -n "$1" get pod "$2" -o json | jq -e '.status.phase=="Running" and any(.status.conditions[];.type=="Ready" and .status=="True")' >/dev/null; }
cid(){
  local sid
  sid=$(cri pods --name "^$1$" -o json | jq -er '.items|map(select(.state=="SANDBOX_READY"))|if length==1 then .[0].id else empty end') || return 1
  cri ps --pod "$sid" -o json | jq -er '.containers|if length==1 then .[0].id else empty end'
}
source_ip(){
  local sid
  sid=$(cri pods --name "^$1$" -o json | jq -er '.items|map(select(.state=="SANDBOX_READY"))|if length==1 then .[0].id else empty end')
  cri inspectp "$sid" | jq -er '.status.network.ip'
}
server=$(kc get pod guarded-server -o jsonpath='{.status.podIP}')
vip=$(kc get service guarded-server -o jsonpath='{.spec.clusterIP}')
request(){
  local id
  id=$(cid "$1") || return 1
  cri exec --sync --timeout 10 "$id" wget -Y off -T 3 -qO- "$2" | grep -Fxq bloodk8s-guarded
}
allow(){
  request "$1" "http://$server:8080/" && request "$1" "http://$vip/"
}
deny(){
  local id
  id=$(cid "$1") || return 1
  [[ -n "$id" ]] || return 1
  if request "$1" "http://$server:8080/"; then return 1; fi
  if request "$1" "http://$vip/"; then return 1; fi
  true
}
reject(){
  if "$@" >"$tmp/reject.log" 2>&1; then
    echo 'Unsupported NetworkPolicy input was accepted' >&2; return 1
  fi
  grep -Eq 'Unsupported or invalid field|Invalid|immutable|unprocessable|cannot be deleted|Conflict|not empty' "$tmp/reject.log"
}
kc get --raw /apis | jq -e '.groups|any(.name=="networking.k8s.io")'
kc get --raw /apis/networking.k8s.io/v1 | jq -e '.resources|any(.name=="networkpolicies" and .namespaced==true and (.verbs|index("watch"))!=null)'
kc get --raw /openapi/v3 | jq -e '.paths|has("apis/networking.k8s.io/v1")'
kc get --raw /openapi/v3/apis/networking.k8s.io/v1 | jq -e '.paths|has("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies")'
kc api-resources | grep -E '^networkpolicies[[:space:]]+netpol[[:space:]]+networking.k8s.io/v1[[:space:]]+true[[:space:]]+NetworkPolicy'
kc label pod guarded-client role=allowed
kc create namespace np-trusted
kc create namespace np-other
[[ $(kc get ns np-trusted -o json | jq -r '.metadata.labels["kubernetes.io/metadata.name"]') == np-trusted ]]
reject kc label ns np-trusted kubernetes.io/metadata.name=np-other --overwrite
kc label ns np-trusted team=trusted
create_peer() {
  jq -n --arg ns "$1" --arg name "$2" '{apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:$ns,labels:{role:"client"}},spec:{restartPolicy:"Never",containers:[{name:"main",image:"busybox:1.36",command:["sleep","3600"]}]}}' | kc create -f -
}
create_peer np-trusted trusted-client
create_peer np-other other-client
wait_for 150 'trusted namespace client actually Running' pod_ready np-trusted trusted-client
wait_for 150 'other namespace client actually Running' pod_ready np-other other-client
for name in guarded-client trusted-client other-client; do wait_for 60 "unrestricted baseline $name direct/ClusterIP" allow "$name"; done

cat > "$tmp/deny.json" <<'JSON'
{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"isolate-server"},"spec":{"podSelector":{"matchLabels":{"app":"guarded-server"}},"ingress":[]}}
JSON
kc apply -f "$tmp/deny.json"
[[ $(kc get netpol isolate-server -o json | jq -r '.spec.policyTypes[0]') == Ingress ]]
for name in guarded-client trusted-client other-client; do wait_for 60 "default deny $name direct/ClusterIP" deny "$name"; done
# Node-local traffic is intentionally exempt, real server must remain healthy.
curl --noproxy '*' -fsS --max-time 5 "http://$server:8080/" | grep -Fxq bloodk8s-guarded
# Periodic forced publication replaces counters. Real isolated transport CI
# checks counters without a concurrent reconcile; here prove socket outcomes.
iptables -t filter -nvxL BLOODK8S-INGRESS

cat > "$tmp/local.json" <<'JSON'
{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"local-client"},"spec":{"podSelector":{"matchLabels":{"app":"guarded-server"}},"ingress":[{"from":[{"podSelector":{"matchLabels":{"role":"allowed"}}}],"ports":[{"port":8080}]}]}}
JSON
kc create -f "$tmp/local.json"
[[ $(kc get networkpolicy local-client -o json | jq -r '.spec.ingress[0].ports[0].protocol') == TCP ]]
wait_for 60 'additive same-namespace client allow' allow guarded-client
wait_for 60 'other namespace still denied' deny trusted-client
wait_for 60 'untrusted namespace still denied' deny other-client

cat > "$tmp/cross.json" <<'JSON'
{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"namespace-client"},"spec":{"podSelector":{"matchLabels":{"app":"guarded-server"}},"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"team":"trusted"}},"podSelector":{"matchLabels":{"role":"client"}}}],"ports":[{"protocol":"TCP","port":8080}]}]}}
JSON
kc apply -f "$tmp/cross.json"
wait_for 60 'combined cross-namespace selector allowed' allow trusted-client
wait_for 60 'nonmatching namespace denied' deny other-client
wait_for 60 'same-namespace policy remains additive' allow guarded-client
kc label ns np-trusted team=revoked --overwrite
wait_for 60 'namespace label update revokes new sessions' deny trusted-client
wait_for 60 'independent local policy still allows' allow guarded-client
# PUT replacement via standard kubectl, resourceVersion preserved.
kc get netpol namespace-client -o json | jq '.spec.ingress[0].from[0].namespaceSelector.matchLabels={"kubernetes.io/metadata.name":"np-trusted"}' | kc replace -f -
wait_for 60 'immutable namespace-name selector allows trusted' allow trusted-client
kc label pod -n np-trusted trusted-client role=other --overwrite
wait_for 60 'Pod selector label update revokes new sessions' deny trusted-client
kc label pod -n np-trusted trusted-client role=client --overwrite
wait_for 60 'Pod selector label restored' allow trusted-client
# Merge patch replacing exact numeric TCP port must revoke HTTP traffic.
kc patch netpol namespace-client --type=merge -p '{"spec":{"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"np-trusted"}}}],"ports":[{"port":8081}]}]}}'
wait_for 60 'numeric port restriction enforced post-DNAT' deny trusted-client
wait_for 60 'local allow still additive after port change' allow guarded-client

# Bypass client schema validation: server admission must reject these shapes.
for spec in '{"podSelector":{},"policyTypes":["Ingress"],"egress":[]}' \
  '{"podSelector":{"matchExpressions":[]}}' \
  '{"podSelector":{},"ingress":[{"from":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}' \
  '{"podSelector":{},"ingress":[{"ports":[{"port":"http"}]}]}' \
  '{"podSelector":{},"ingress":[{"ports":[{"port":8080,"endPort":8081}]}]}'; do
  printf '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"unsupported"},"spec":%s}\n' "$spec" > "$tmp/invalid.json"
  reject kc create --validate=false -f "$tmp/invalid.json"
done
if kc get netpol unsupported >/dev/null 2>&1; then echo 'Unsupported policy persisted' >&2; exit 1; fi

# Read real committed watch events through the correct API group.
rv=$(kc get --raw /apis/networking.k8s.io/v1/namespaces/default/networkpolicies | jq -er '.metadata.resourceVersion | select(type=="string" and test("^[1-9][0-9]*$"))')
printf '%s\n' '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"np-watch","labels":{"probe":"np-watch"}},"spec":{"podSelector":{"matchLabels":{"app":"unused"}}}}' >"$tmp/watch.json"
kc create -f "$tmp/watch.json"
kc patch netpol np-watch --type=merge -p '{"spec":{"ingress":[{}]}}'
kc delete netpol np-watch --wait=false
# Guarded reconciliation serially verifies each actual sandbox receipt and
# publishes rules. With six active workloads, one reconcile can consume a
# two-second watch deadline before the first reactor pull. Request a realistic
# bounded timeout and keep the exact event assertion (no retries or relisting).
echo "NetworkPolicy replay start resourceVersion=$rv"
kc --request-timeout=60s get --raw "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies?watch=true&resourceVersion=$rv&timeoutSeconds=30&labelSelector=probe%3Dnp-watch" > "$tmp/watch.jsonl"
# Metadata-only diagnostics, preserving the exact types/order and UID.
jq -s '[.[] | {type,kind:.object.kind,name:.object.metadata.name,uid:.object.metadata.uid,rv:.object.metadata.resourceVersion,reason:.object.reason,code:.object.code}]' "$tmp/watch.jsonl"
jq -s -e '([.[].type] == ["ADDED","MODIFIED","DELETED"]) and all(.[]; .object.metadata.name=="np-watch") and ([.[].object.metadata.uid] | unique | length==1) and ([.[].object.metadata.resourceVersion|tonumber] as $r | $r[0]<$r[1] and $r[1]<$r[2])' "$tmp/watch.jsonl"
kc get netpol -A -o json | jq -e '[.items[]|select(.metadata.name=="isolate-server")]|length==1'
kc delete netpol namespace-client local-client isolate-server --wait=false
for name in guarded-client trusted-client other-client; do wait_for 60 "policy deletion restores $name direct/ClusterIP" allow "$name"; done
echo 'PASS: real guarded NetworkPolicy CRUD/discovery/watch, default deny, additive and cross-namespace/Pod/port updates'

# Independent direction isolation and cross-namespace selectors on real Pods.
cat > "$tmp/egress-deny.json" <<'JSON'
{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"egress-deny-client"},"spec":{"podSelector":{"matchLabels":{"app":"guarded-client"}},"policyTypes":["Egress"]}}
JSON
kc create -f "$tmp/egress-deny.json"
wait_for 60 'egress default denial direct and ClusterIP' deny guarded-client
# DNS is hosted on the node and intentionally exempt from Pod isolation.
cri exec --sync --timeout 10 "$(cid guarded-client)" nslookup guarded-server.default.svc.cluster.local 10.244.0.1 | grep -Fq "$vip"
kc create -f "$tmp/deny.json"
wait_for 60 'both directions deny' deny guarded-client
kc create -f "$tmp/local.json"
wait_for 60 'ingress-only allow cannot bypass egress denial' deny guarded-client
cat > "$tmp/egress-allow.json" <<'JSON'
{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"egress-allow-server"},"spec":{"podSelector":{"matchLabels":{"app":"guarded-client"}},"policyTypes":["Egress"],"egress":[{"to":[{"podSelector":{"matchLabels":{"app":"guarded-server"}}}],"ports":[{"port":8080}]}]}}
JSON
kc create -f "$tmp/egress-allow.json"
wait_for 60 'both independent directions permit actual traffic' allow guarded-client
kc delete netpol local-client --wait=false
wait_for 60 'egress-only allow cannot bypass ingress denial' deny guarded-client
kc delete netpol isolate-server --wait=false
wait_for 60 'egress allow succeeds independently after ingress policy removed' allow guarded-client
kc delete netpol egress-allow-server --wait=false
wait_for 60 'egress-only default deny with no ingress isolation' deny guarded-client
# Real guard loss while Egress is ACTIVE. A failed current publication
# quarantines the dataplane; restoration must not erase the persisted policy.
sid=$(cri pods --name '^guarded-client$' -o json | jq -er '.items|map(select(.state=="SANDBOX_READY"))|if length==1 then .[0].id else empty end')
held_receipt="/var/lib/bloodk8s/network/guard-receipts/$sid.json"
mv "$held_receipt" "$tmp/held-receipt.json"
ready_code(){
  local expected=$1 code token
  token=$(bash scripts/auth-token.sh read)
  code=$(curl -sS --max-time 20 --cacert "$BLOODK8S_STATE_DIR/api.crt" \
      -H "Authorization: Bearer $token" -o /dev/null -w '%{http_code}' https://127.0.0.1:6443/readyz) || return 1
  [[ $code == "$expected" ]]
}
wait_for 60 'active egress guard loss produces readiness 503' ready_code 503
restore_guard_receipt
wait_for 60 'actual publication recovers after egress guard restored' ready_code 200
wait_for 60 'persisted egress restriction survives guard recovery' deny guarded-client
kc delete netpol egress-deny-client --wait=false
wait_for 60 'explicit egress policy deletion restores networking' allow guarded-client
echo 'PASS: guarded API ingress/egress isolation matrix'
