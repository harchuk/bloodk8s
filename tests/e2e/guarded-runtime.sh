#!/usr/bin/env bash
# Actual guarded CNI + containerd admission acceptance on a dedicated fresh VM.
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
[[ ${BLOODK8S_E2E_DISPOSABLE:-} == 1 && $EUID == 0 ]] || {
  echo 'Guarded E2E requires a disposable rootful Linux host' >&2; exit 1;
}
[[ $(bash scripts/guarded-mode.sh check) == guarded ]] || {
  echo 'Guarded CNI runtime is not activated' >&2; exit 1;
}
endpoint=unix:///run/bloodk8s/containerd.sock
receipt_dir=/var/lib/bloodk8s/network/guard-receipts
verifier=/usr/local/lib/bloodk8s/cni/bloodk8s-guard
state=$(mktemp -d /tmp/bloodk8s-guarded-e2e.XXXXXX)
artifacts=${BLOODK8S_E2E_ARTIFACTS:-$PWD/tests/e2e/artifacts}
mkdir -p "$artifacts"
export BLOODK8S_STATE_DIR="$state" BLOODK8S_CRI_ENDPOINT="$endpoint" KUBECONFIG="$state/kubeconfig"
bash scripts/kubeconfig.sh > "$KUBECONFIG"
chmod 600 "$KUBECONFIG"
if (echo >/dev/tcp/127.0.0.1/8080) >/dev/null 2>&1 || (echo >/dev/tcp/127.0.0.1/6443) >/dev/null 2>&1; then
  echo 'API port occupied' >&2; exit 1
fi
kubec() { kubectl --kubeconfig="$KUBECONFIG" --request-timeout=20s "$@"; }
cri() { crictl --runtime-endpoint="$endpoint" --image-endpoint="$endpoint" "$@"; }
pid=
missing_receipt=
restore_receipt() {
  if [[ -n "$missing_receipt" && -f "$state/held-receipt.json" ]]; then
    mv "$state/held-receipt.json" "$missing_receipt"; missing_receipt=
  fi
}
finish() {
  local rc=$?
  trap - EXIT
  set +e
  restore_receipt
  ip link set dev blood0 type bridge nf_call_iptables 1
  kubec get pods,services -A -o yaml > "$artifacts/guarded-api.yaml" 2>&1
  cri pods -o json > "$artifacts/guarded-sandboxes.json" 2>&1
  cri ps -a -o json > "$artifacts/guarded-containers.json" 2>&1
  iptables-save > "$artifacts/guarded-iptables.txt" 2>&1
  if [[ -n "$pid" ]]; then kill -TERM "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; fi
  rm -rf "$state"
  exit "$rc"
}
trap finish EXIT
wait_for() {
  local seconds=$1 label=$2; shift 2
  local end=$((SECONDS+seconds))
  until "$@" >"$artifacts/guarded-last-check.log" 2>&1; do
    if (( SECONDS>=end )); then cat "$artifacts/guarded-last-check.log" >&2; echo "Timeout: $label" >&2; return 1; fi
    sleep 2
  done
  echo "PASS: $label"
}
ready() { kubec get --raw /readyz | grep -qx ok; }
unready() {
  local token code
  token=$(bash scripts/auth-token.sh read)
  code=$(curl --silent --show-error --max-time 20 --cacert "$state/api.crt" \
    -H "Authorization: Bearer $token" -o /dev/null -w '%{http_code}' https://127.0.0.1:6443/readyz) || return 1
  [[ "$code" == 503 ]] && kubec get --raw /version >/dev/null
}
pod_ready() { kubec get pod "$1" -o json | jq -e '.status.phase=="Running" and any(.status.conditions[]; .type=="Ready" and .status=="True")' >/dev/null; }
sandbox_id() { cri pods --name "^$1$" -o json | jq -er '.items | map(select(.state=="SANDBOX_READY")) | if length==1 then .[0].id else empty end'; }
container_id() { cri ps --pod "$(sandbox_id "$1")" -o json | jq -er '.containers | if length==1 then .[0].id else empty end'; }
sandbox_exists() { [[ -n $(sandbox_id "$1") ]]; }
no_container() { cri ps -a --pod "$(sandbox_id "$1")" -o json | jq -e '(.containers//[])|length==0' >/dev/null; }
verify_guard() {
  local pod=$1 sid ip
  sid=$(sandbox_id "$pod")
  ip=$(kubec get pod "$pod" -o jsonpath='{.status.podIP}')
  python3 "$verifier" --verify-receipt "$receipt_dir" "$sid" "$ip"
}
# kubectl run injects unsupported generic Pod defaults (e.g. dnsPolicy).
# Use the exact admitted Kubernetes manifest, as the compatibility E2E does.
create_pod() {
  local name=$1
  shift
  jq -n --arg name "$name" --argjson command "$(jq -cn --args '$ARGS.positional' -- "$@")" \
    '{apiVersion:"v1",kind:"Pod",metadata:{name:$name,labels:{app:$name}},spec:{restartPolicy:"Never",containers:[{name:"main",image:"busybox:1.36",command:$command}]}}' |
    kubec create -f -
}
echo 'Starting actual native API and dedicated runtime gate'
bash scripts/run.sh > "$artifacts/guarded-server.log" 2>&1 &
pid=$!
wait_for 90 'API and initially quarantined runtime become ready' ready
create_pod guarded-server sh -c 'mkdir -p /tmp/web; echo bloodk8s-guarded > /tmp/web/index.html; exec httpd -f -p 8080 -h /tmp/web'
create_pod guarded-client sleep 3600
wait_for 180 'guarded HTTP server actually Running' pod_ready guarded-server
wait_for 120 'guarded client actually Running' pod_ready guarded-client
verify_guard guarded-server
verify_guard guarded-client
kubec expose pod guarded-server --port=80 --target-port=8080
network() {
  local client server_ip vip
  client=$(container_id guarded-client)
  server_ip=$(kubec get pod guarded-server -o jsonpath='{.status.podIP}')
  vip=$(kubec get service guarded-server -o jsonpath='{.spec.clusterIP}')
  cri exec --sync --timeout 10 "$client" wget -Y off -T 5 -qO- "http://$server_ip:8080/" | grep -Fxq bloodk8s-guarded || return 1
  cri exec --sync --timeout 10 "$client" wget -Y off -T 5 -qO- "http://$vip/" | grep -Fxq bloodk8s-guarded || return 1
  cri exec --sync --timeout 10 "$client" wget -Y off -T 5 -qO- http://guarded-server.default.svc.cluster.local/ | grep -Fxq bloodk8s-guarded || return 1
}
wait_for 60 'guarded Pod-IP, ClusterIP and DNS HTTP' network
# Actual missing CNI receipt: previous adapter success must not authorize
# either continued readiness or a newly allocated workload.
missing_receipt="$receipt_dir/$(sandbox_id guarded-server).json"
mv "$missing_receipt" "$state/held-receipt.json"
wait_for 60 'missing live guard receipt yields readiness 503' unready
create_pod guarded-blocked sleep 3600
wait_for 90 'new sandbox allocated without workload admission' sandbox_exists guarded-blocked
no_container guarded-blocked
sleep 3
no_container guarded-blocked
unready
restore_receipt
wait_for 120 'restored guard permits actual workload start' pod_ready guarded-blocked
verify_guard guarded-blocked
wait_for 60 'readiness recovers after real ACK' ready
wait_for 60 'network recovers after quarantine' network
# Actual adapter failure on the dedicated bridge; no mocked applied status.
ip link set dev blood0 type bridge nf_call_iptables 0
wait_for 60 'adapter failure yields readiness 503' unready
create_pod guarded-no-ack sleep 3600
wait_for 90 'sandbox allocated while publication fails' sandbox_exists guarded-no-ack
no_container guarded-no-ack
sleep 3
no_container guarded-no-ack
unready
ip link set dev blood0 type bridge nf_call_iptables 1
wait_for 120 'real successful publication permits workload start' pod_ready guarded-no-ack
verify_guard guarded-no-ack
wait_for 60 'readiness recovers after publication' ready
wait_for 60 'guarded networking remains functional' network
echo 'PASS: actual guarded CRI starts, receipt loss, real adapter failure and recovery'

BLOODK8S_PROTOBUF_DISPOSABLE=1 bash tests/guarded-protobuf-live.sh "$state" network-guarded
BLOODK8S_PROTOBUF_DISPOSABLE=1 bash tests/guarded-protobuf-live.sh "$state" network-egress-guarded
bash tests/e2e/network-policy-api.sh
