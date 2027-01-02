#!/usr/bin/env bash
# Real, destructive-to-the-test-cluster checks. Never run against an existing cluster.
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]] || { echo "E2E requires Linux amd64" >&2; exit 1; }
[[ "${BLOODK8S_E2E_DISPOSABLE:-}" == 1 ]] || { echo 'Set BLOODK8S_E2E_DISPOSABLE=1 only on a dedicated disposable Linux host.' >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo 'Run E2E as root on a dedicated disposable host.' >&2; exit 1; }

for tool in kubectl crictl jq curl timeout; do command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }; done
for script in scripts/run.sh scripts/kubeconfig.sh; do [[ -f "$script" ]] || { echo "Missing $script" >&2; exit 1; }; done
endpoint="${BLOODK8S_CRI_ENDPOINT:-unix:///run/bloodk8s/containerd.sock}"
[[ "$endpoint" == unix:///run/bloodk8s/* ]] || { echo 'Refusing to run destructive E2E on a non-dedicated CRI socket.' >&2; exit 1; }
artifacts="${BLOODK8S_E2E_ARTIFACTS:-$PWD/tests/e2e/artifacts}"
mkdir -p "$artifacts"
artifacts="$(realpath "$artifacts")"
state_dir="$(mktemp -d /tmp/bloodk8s-e2e-state.XXXXXX)"
export BLOODK8S_STATE_DIR="$state_dir"
export BLOODK8S_LOCAL_VOLUME_ROOT="$state_dir/volumes"
install -d -m 0700 "$BLOODK8S_LOCAL_VOLUME_ROOT"
export KUBECONFIG="$artifacts/kubeconfig"
export BLOODK8S_CRI_ENDPOINT="$endpoint"
bash scripts/kubeconfig.sh > "$KUBECONFIG"
chmod 600 "$KUBECONFIG"
kubectl --kubeconfig="$KUBECONFIG" config view --raw -o json | jq -e '.clusters | length==1 and .[0].cluster.server=="https://127.0.0.1:6443" and (.[0].cluster."certificate-authority-data"|length>0)' >/dev/null || { echo "Refusing non-local kubeconfig" >&2; exit 1; }
if (echo >/dev/tcp/127.0.0.1/8080) >/dev/null 2>&1 || (echo >/dev/tcp/127.0.0.1/6443) >/dev/null 2>&1; then echo "API port already in use" >&2; exit 1; fi
kubec() { kubectl --kubeconfig="$KUBECONFIG" --request-timeout=15s "$@"; }
cri() { crictl --runtime-endpoint="$endpoint" --image-endpoint="$endpoint" "$@"; }
die() { echo "FAIL: $*" >&2; exit 1; }
check() { printf '\n==> %s\n' "$*"; }
# Diagnostics on failure; no suppression of test failures.
# Collect facts after an HTTP failure so a response from nginx can be
# distinguished from a network intermediary. Diagnostics must not change
# container/network configuration, replace the actual Pod-to-Pod test, or
# expose credentials from process environment or CRI runtime config.
collect_http_diagnostics() {
  local list name id ip addr
  [[ -n "${probe_id:-}" && -n "${nginx_ip:-}" ]] || return 0
  list="$(api_pods)" || return 0
  {
    printf '\n=== Probe runtime identity ===\n'
    cri inspect "$probe_id" | jq '{id:.status.id,image:.status.image,imageRef:.status.imageRef,state:.status.state,metadata:.status.metadata}'
    cri exec --sync --timeout 10 "$probe_id" sh -c '
      command -v wget; command -v nc; busybox | head -1
      # Only presence, never values: injected proxy credentials are private.
      for key in http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY no_proxy NO_PROXY; do
        if printenv "$key" >/dev/null; then printf "%s is set\n" "$key"; fi
      done
    '
    for addr in "$nginx_ip" "${cluster_ip:-}"; do
      [[ "$addr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
      printf '\n=== Probe wget response / %s ===\n' "$addr"
      cri exec --sync --timeout 10 "$probe_id" wget -S -Y off -O- -T 5 "http://$addr/bloodk8s-probe.txt"
      printf '\n=== Probe raw response (bounded) / %s ===\n' "$addr"
      # Same authorized in-cluster test request; preserve status, headers and
      # the beginning of the error body when wget discards it on a non-2xx.
      cri exec --sync --timeout 10 "$probe_id" sh -c '
        printf "GET /bloodk8s-probe.txt HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$1" |
          nc -w 5 "$1" 80 | head -c 4096
      ' _ "$addr"
    done
  } > "$artifacts/http-probe-diagnostics.txt" 2>&1
  # Each target is an actual Pod selected by the nginx Deployment. Capture
  # active server configuration, marker accessibility, loopback and own
  # Pod IP response, then logs after the failed cross-Pod requests.
  while IFS=$'\t' read -r name ip; do
    [[ -n "$name" && "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    id="$(container_id "$name")" || continue
    {
      printf '=== Target %s / %s ===\n' "$name" "$ip"
      cri inspect "$id" | jq '{id:.status.id,image:.status.image,imageRef:.status.imageRef,state:.status.state,metadata:.status.metadata}'
      cri exec --sync --timeout 10 "$id" sh -c '
        printf "\n=== Active nginx config ===\n"
        nginx -T
        printf "\n=== Marker and paths ===\n"
        ls -ld / /usr /usr/share /usr/share/nginx /usr/share/nginx/html /usr/share/nginx/html/bloodk8s-probe.txt
        stat /usr/share/nginx/html/bloodk8s-probe.txt
        cat /usr/share/nginx/html/bloodk8s-probe.txt
        printf "\n=== Non-root read check ===\n"
        if command -v su >/dev/null; then su -s /bin/sh nginx -c "id; cat /usr/share/nginx/html/bloodk8s-probe.txt"; fi
        printf "\n=== Listening sockets ===\n"
        cat /proc/net/tcp /proc/net/tcp6
        printf "\n=== HTTP from target netns ===\n"
        for addr in 127.0.0.1 "$1"; do
          printf "\n--- http://%s/bloodk8s-probe.txt ---\n" "$addr"
          if command -v curl >/dev/null 2>&1; then
            curl --noproxy "$addr" --max-time 5 -sS -i "http://$addr/bloodk8s-probe.txt" | head -c 4096
          elif command -v wget >/dev/null 2>&1; then
            wget -S -O- -T 5 "http://$addr/bloodk8s-probe.txt"
          elif command -v bash >/dev/null 2>&1; then
            timeout 5 bash -c '\''exec 3<>"/dev/tcp/$1/80"; printf "GET /bloodk8s-probe.txt HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$1" >&3; head -c 4096 <&3'\'' _ "$addr"
          else
            echo "No target-side HTTP client available"
          fi
        done
      ' _ "$ip"
    } > "$artifacts/http-target-$name.txt" 2>&1
    cri logs "$id" > "$artifacts/http-target-$name.log" 2>&1
  done < <(jq -r '.items[] | [.metadata.name,.status.podIP] | @tsv' <<<"$list")
}
pid=""
watch_pid=""
finish() {
  original_rc=$?
  trap - EXIT
  set +e
  if [[ -n "$watch_pid" ]]; then kill -TERM "$watch_pid" 2>/dev/null; wait "$watch_pid" 2>/dev/null; fi
  kubec get pods,deployments,replicasets,services -A -o yaml > "$artifacts/final-api.yaml" 2>&1
  cri pods -o json > "$artifacts/final-runtime-pods.json" 2> "$artifacts/final-runtime-pods.stderr"
  cri ps -a -o json > "$artifacts/final-runtime-containers.json" 2> "$artifacts/final-runtime-containers.stderr"
  if (( original_rc != 0 )); then
    { ip -br address; ip route; ip -d link show blood0; bridge link; iptables-save; } > "$artifacts/network-diagnostics.txt" 2>&1
    collect_http_diagnostics
    if [[ -n "${probe_id:-}" ]]; then
      { cri exec --sync --timeout 10 "$probe_id" ip address; cri exec --sync --timeout 10 "$probe_id" ip route; cri exec --sync --timeout 10 "$probe_id" cat /etc/resolv.conf; } > "$artifacts/probe-network.txt" 2>&1
    fi
  fi
  if [[ -n "$pid" ]]; then kill -TERM "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; fi
  if (( original_rc != 0 )); then echo "E2E failed; logs in $artifacts" >&2; else echo 'PASS: all real runtime E2E checks'; fi
  # Don't upload kubeconfig; may contain credentials. Clean only this test's private state.
  rm -f "$KUBECONFIG"
  rm -rf -- "$state_dir"
  exit "$original_rc"
}
trap finish EXIT
wait_for() {
  local seconds="$1" label="$2"; shift 2
  local end=$((SECONDS + seconds))
  until "$@" >/dev/null 2>&1; do
    if (( SECONDS >= end )); then
      # Report the final real check, including stderr/exit status, instead of
      # hiding the reason behind the polling timeout.
      "$@" >"$artifacts/last-check.log" 2>&1 || true
      cat "$artifacts/last-check.log" >&2
      die "timeout waiting for $label"
    fi
    sleep 2
  done
  echo "PASS: $label"
}
start_server() {
  local phase="$1"
  bash scripts/run.sh > "$artifacts/server-$phase.log" 2>&1 &
  pid=$!
  wait_for 60 "API server startup ($phase)" kubec get --raw /version
  kill -0 "$pid" || die 'server launcher must remain in foreground'
}
stop_server() {
  [[ -n "$pid" ]] || die "no server process"
  kill -TERM "$pid"
  local end=$((SECONDS + 30))
  while kill -0 "$pid" 2>/dev/null && [[ "$(ps -o stat= -p "$pid" 2>/dev/null)" != Z* ]]; do
    (( SECONDS < end )) || die 'server failed to stop gracefully'
    sleep 1
  done
  wait "$pid" || [[ $? -eq 143 ]] || die 'server returned unexpected exit code'
  pid=""
}
api_pods() { kubec get pods -n default -l app=nginx -o json; }
runtime_containers() { cri ps -a -o json; }
runtime_pods() { cri pods -o json; }
nginx_runtime_running() {
  local pods="$1"
  runtime_containers | jq -e --argjson n "$pods" '
    [(.containers // [])[] | select(.state == "CONTAINER_RUNNING" and
      .labels["io.kubernetes.pod.namespace"]=="default" and
      (.labels["io.kubernetes.pod.name"] // "" | startswith("nginx-")))] | length==$n'
}
container_id() {
  kubec get pod "$1" -n default -o json | jq -er '
    .status.containerStatuses[] | select(.name=="nginx" or .name=="probe") |
    .containerID | select(startswith("containerd://")) | ltrimstr("containerd://")'
}
runtime_running() {
  local id="$1"
  cri inspect "$id" | jq -e --arg id "$id" '.status.id==$id and .status.state=="CONTAINER_RUNNING"'
}
real_nginx() {
  local n="$1" listing pod id pods
  listing="$(api_pods)" || return 1
  jq -e --argjson n "$n" '.items | length==$n and all(.[]; .status.phase=="Running" and ((.status.podIP // "") | length>0))' <<<"$listing" || return 1
  nginx_runtime_running "$n" || return 1
  pods="$(jq -r '.items[].metadata.name' <<<"$listing")" || return 1
  for pod in $pods; do
    id="$(container_id "$pod")" || return 1
    runtime_running "$id" || return 1
    # Check advertised Pod IP against the address assigned to the real CRI sandbox.
    local uid ip sid
    uid="$(jq -er --arg name "$pod" '.items[] | select(.metadata.name==$name) | .metadata.uid' <<<"$listing")" || return 1
    ip="$(jq -er --arg name "$pod" '.items[] | select(.metadata.name==$name) | .status.podIP' <<<"$listing")" || return 1
    sid="$(runtime_pods | jq -er --arg uid "$uid" '.items[] | select(.metadata.uid==$uid and .state=="SANDBOX_READY") | .id')" || return 1
    cri inspectp "$sid" | jq -e --arg ip "$ip" '.status.network.ip==$ip' || return 1
  done
}
saved_ids() {
  api_pods | jq -r '.items | sort_by(.metadata.name) | .[] | [.metadata.name,.metadata.uid] | @tsv'
}
no_runtime_nginx() {
  runtime_containers | jq -e '[(.containers // [])[] | select(.labels["io.kubernetes.pod.namespace"]=="default" and (.labels["io.kubernetes.pod.name"] // "" | startswith("nginx-")))] | length==0' &&
  runtime_pods | jq -e '[(.items // [])[] | select(.metadata.namespace=="default" and (.metadata.name | startswith("nginx-")))] | length==0'
}

check 'Real CRI v1 and clean test runtime'
cri version | tee "$artifacts/cri-version.txt"
cri info | jq -e '.status.conditions[] | select(.type=="RuntimeReady" and .status==true)' >/dev/null || die "CRI RuntimeReady not true"
cri info | jq -e '.status.conditions[] | select(.type=="NetworkReady" and .status==true)' >/dev/null || die "CRI NetworkReady not true"
cri pods -o json | jq -e '(.items // [])|length==0' || die "dedicated test runtime must initially contain no pods"

check 'Discovery / nodes / namespaces'
start_server initial
source tests/e2e/readiness.sh
run_readiness_e2e
kubec get nodes
kubec get namespaces
kubec get --raw /api/v1 | jq -e '[.resources[].name] | contains(["nodes","namespaces","pods","services"])'
kubec get --raw /apis/apps/v1 | jq -e '[.resources[].name] | contains(["deployments","replicasets","deployments/scale"])'
kubec get nodes -o json | jq -e '.items | length==1 and all(.[]; any(.status.conditions[]; .type=="Ready" and .status=="True"))'
kubec get namespaces -o json | jq -e 'any(.items[]; .metadata.name=="default")'
kubec get pods -A -o json | jq -e '.items|length==0' || die 'API state is not fresh'
source tests/e2e/placement.sh
run_placement_e2e
source tests/e2e/daemonsets.sh
daemonsets_e2e
source tests/e2e/jobs.sh
jobs_e2e
source tests/e2e/cronjobs.sh
cronjobs_e2e
source tests/e2e/configmaps.sh
configmaps_e2e
source tests/e2e/headless.sh
headless_e2e
source tests/e2e/statefulsets.sh
statefulsets_e2e

check 'Scheduler rejects an impossible CPU/RAM request without starting a real container'
# Standard kubectl client validates these manifests through OpenAPI v2.
kubec create -f tests/e2e/oversized.yaml
unschedulable() {
  kubec get pod impossible-request -o json |
    jq -e '.status.phase=="Pending" and ((.spec.nodeName // "")=="") and any(.status.conditions[]; .type=="PodScheduled" and .status=="False" and .reason=="Unschedulable")' &&
  runtime_pods | jq -e '[(.items // [])[] | select(.metadata.name=="impossible-request")]|length==0'
}
wait_for 30 'oversized request remains genuinely unscheduled' unschedulable
kubec delete pod impossible-request --wait=false
source tests/e2e/resource-limits.sh
resource_limits_e2e
source tests/e2e/pod-lifecycle.sh
pod_lifecycle_e2e
source tests/e2e/exec-probes.sh
exec_probes_e2e
source tests/e2e/security-context.sh
security_context_e2e

check 'kubectl create deployment and two actual nginx containers'
kubec create deployment nginx --image=nginx --replicas=2
wait_for 240 'two actual Running Pods with assigned CRI IPs' real_nginx 2
# Verify actual scheduler binding provenance for both Running local Pods.
local_node_uid="$(kubec get node bloodk8s -o jsonpath='{.metadata.uid}')"
[[ -n "$local_node_uid" ]]
api_pods | jq -e --arg uid "$local_node_uid" '.items|length==2 and all(.[];.spec.nodeName=="bloodk8s" and .metadata.annotations["bloodk8s.io/binding-node-uid"]==$uid and (.metadata.annotations["bloodk8s.io/binding-node-epoch"] // "")=="")'

kubec get pods
kubec get replicasets
kubec logs deployment/nginx | tee "$artifacts/nginx.log"
[[ -s "$artifacts/nginx.log" ]] || die 'nginx log output unexpectedly empty'
logs_match() {
  local pod id
  for pod in $(api_pods | jq -r '.items[].metadata.name'); do
    id="$(container_id "$pod")" || return 1
    cri logs "$id" > "$artifacts/runtime-$pod.log" 2>&1 || continue
    # kubectl and crictl may place stderr differently; compare a real, nonempty
    # log line from the runtime rather than requiring exact stream ordering.
    if grep -Fxf "$artifacts/runtime-$pod.log" "$artifacts/nginx.log" | grep '[^[:space:]]' >/dev/null; then return 0; fi
  done
  return 1
}
wait_for 30 'kubectl logs overlap real CRI log lines' logs_match
source tests/e2e/log-options.sh
log_options_e2e
source tests/e2e/runtime-outage.sh
runtime_outage_e2e

check 'A different state directory cannot claim the same dedicated CRI runtime'
contender="$(mktemp -d /tmp/bloodk8s-e2e-contender.XXXXXX)"
set +e
BLOODK8S_STATE_DIR="$contender" timeout 10 bash scripts/run.sh >"$artifacts/runtime-contender.log" 2>&1
contender_rc=$?
set -e
rm -rf -- "$contender"
[[ $contender_rc -eq 1 ]] || die "expected host runtime lock refusal, got $contender_rc"
grep -Fq 'dedicated runtime already has a control-plane owner' "$artifacts/runtime-contender.log" || die 'contender failed for another reason'
kill -0 "$pid" || die 'contending launcher stopped the original owner'
nginx_runtime_running 2 || die 'contender affected the original workload runtime'

check 'Default nginx worker can serve a world-readable marker from its root filesystem'
local_marker="bloodk8s-original-image-$(cat /proc/sys/kernel/random/uuid)"
first_nginx_id="$(container_id "$(api_pods | jq -er '.items[0].metadata.name')")"
cri exec --sync --timeout 10 "$first_nginx_id" sh -c '
  ls -ld /
  printf "%s\n" "$1" >/usr/share/nginx/html/bloodk8s-original.txt
  chmod 644 /usr/share/nginx/html/bloodk8s-original.txt
  if command -v curl >/dev/null 2>&1; then
    body="$(curl --noproxy "*" --fail --silent --show-error --max-time 5 http://127.0.0.1/bloodk8s-original.txt)"
  elif command -v wget >/dev/null 2>&1; then
    body="$(wget -Y off -qO- -T 5 http://127.0.0.1/bloodk8s-original.txt)"
  else
    echo "No HTTP client in nginx test image" >&2; exit 1
  fi
  test "$body" = "$1"
' _ "$local_marker"

check 'Real CRI absent-image error and bounded retry without false Running'
# Never-pull makes the failure deterministic and independent of registry
# availability. The random tag cannot already exist in this dedicated runtime.
missing_tag="bloodk8s-absent-$(cat /proc/sys/kernel/random/uuid)"
kubec create -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: missing-image
spec:
  containers:
  - name: missing
    image: localhost/bloodk8s-test:$missing_tag
    imagePullPolicy: Never
EOF
image_failure() {
  kubec get pod missing-image -o json |
    jq -e '.status.phase=="Pending" and any(.status.containerStatuses[]; .ready==false and .state.waiting.reason=="CreateBackOff")' &&
  runtime_containers | jq -e '[.containers[]? | select(.labels["io.kubernetes.pod.name"]=="missing-image")]|length==0' &&
  kubec get --raw /metrics | grep -Eq '^bloodk8s_reconcile_errors_total\{component="kubelet",reason="stage_failed"\} [1-9][0-9]*$'
}
wait_for 30 'unavailable image stays Pending, no actual container, failure metric reported' image_failure
wait_for 30 'healthy nginx Pods remain Running while failed image backs off' real_nginx 2
wait_for 30 'readiness stays healthy with an isolated unavailable image' readiness_http '/readyz?verbose=true' 200
kubec delete pod missing-image --wait=false
missing_cleanup() {
  runtime_pods | jq -e '[.items[]? | select(.metadata.name=="missing-image")]|length==0'
}
wait_for 60 'failed-image sandbox reclaimed' missing_cleanup

check 'Deletion and watch: controller restores deleted Pod'
old_name="$(api_pods | jq -er '.items[0].metadata.name')"
old_uid="$(kubec get pod "$old_name" -o json | jq -er '.metadata.uid')"
resource_version="$(api_pods | jq -er '.metadata.resourceVersion')"
# Raw watch request must contain event envelopes, not a synthetic success message.
(timeout 60s kubectl --kubeconfig="$KUBECONFIG" get --raw "/api/v1/namespaces/default/pods?watch=true&resourceVersion=$resource_version" > "$artifacts/pod-watch.jsonl") &
watch_pid=$!
sleep 1
kubec delete pod "$old_name" --wait=false
wait_for 180 'two real Running Pods restored' real_nginx 2
wait_for 30 'deleted Pod UID absent and new UID present' bash -c '
  kubectl --request-timeout=10s get pods -l app=nginx -o json |
  jq -e --arg old "$1" "[.items[].metadata.uid]|length==2 and index(\$old)==null"
' _ "$old_uid"
watch_recovered() {
  jq -es --arg uid "$old_uid" 'any(.[]; .type=="DELETED" and .object.metadata.uid==$uid) and any(.[]; .type=="ADDED" and .object.metadata.uid!=$uid)' "$artifacts/pod-watch.jsonl"
}
wait_for 60 'watch reports real DELETED and ADDED events' watch_recovered
kill -TERM "$watch_pid" 2>/dev/null || true
wait "$watch_pid" 2>/dev/null || true
watch_pid=""

check 'Crash recovery using actual container process'
crash_pod="$(api_pods | jq -er '.items[0].metadata.name')"
crash_uid="$(kubec get pod "$crash_pod" -o json | jq -er '.metadata.uid')"
old_container="$(container_id "$crash_pod")"
old_restarts="$(kubec get pod "$crash_pod" -o json | jq -er '.status.containerStatuses[]|select(.name=="nginx")|.restartCount')"
host_pid="$(cri inspect "$old_container" | jq -er '.info.pid | tonumber')"
[[ "$host_pid" =~ ^[0-9]+$ && "$host_pid" -gt 1 ]] || die 'invalid container PID'
# Ensure PID belongs to this exact container before signaling it, not a host daemon.
grep -Fq "$old_container" "/proc/$host_pid/cgroup" || die 'container PID ownership could not be verified; refusing to signal'
kill -KILL "$host_pid"
restarted_container() {
  local new_id
  new_id="$(container_id "$crash_pod")" || return 1
  [[ "$new_id" != "$old_container" ]] || return 1
  runtime_running "$new_id" &&
    kubec get pod "$crash_pod" -o json | jq -e --arg uid "$crash_uid" --argjson restarts "$old_restarts" '
      .metadata.uid==$uid and .status.phase=="Running" and any(.status.containerStatuses[]; .name=="nginx" and .restartCount>$restarts)'
}
wait_for 180 'same Pod UID, new real running container, restartCount advanced' restarted_container

check 'Scale to three actual containers'
kubec scale deployment nginx --replicas=3
wait_for 180 'three actual Running Pods' real_nginx 3
kubec get --raw /metrics | python3 tests/metrics-check.py --pods 3 --running 3 --ready-nodes 1 --replicas 3

check 'RollingUpdate with one surge slot and no planned unavailability'
old_rollout_ids="$(saved_ids)"
kubec patch deployment nginx --type=merge -p '{"spec":{"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}},"template":{"spec":{"containers":[{"name":"nginx","image":"nginx:1.28-alpine"}]}}}}'
rollout_complete() {
  api_pods | jq -e '.items | length==3 and all(.[]; .spec.containers[0].image=="nginx:1.28-alpine")' &&
    kubec get deployment nginx -o json | jq -e '.status.updatedReplicas==3 and .status.readyReplicas==3 and .status.replicas==3' &&
    real_nginx 3
}
rollout_deadline=$((SECONDS+240))
while ! rollout_complete >/dev/null 2>&1; do
  # During the planned update, at most one additional Pod is desired and the
  # previous observed Running/Ready capacity must be maintained.
  api_pods | jq -e '.items | length<=4 and ([.[] | select(.status.phase=="Running" and any(.status.conditions[]?; .type=="Ready" and .status=="True"))]|length)>=3' >/dev/null ||
    die 'RollingUpdate breached the surge/readiness invariant'
  (( SECONDS < rollout_deadline )) || die 'Real container rollout did not finish'
  sleep 1
done
kubec rollout status deployment/nginx --timeout=30s
# Every old Pod UID and old actual container must have been replaced.
new_rollout_ids="$(saved_ids)"
if comm -12 <(cut -f2 <<<"$old_rollout_ids" | sort) <(cut -f2 <<<"$new_rollout_ids" | sort) | grep .; then
  die 'Old Pod UID survived a completed rollout'
fi
for pod in $(api_pods | jq -r '.items[].metadata.name'); do
  cri inspect "$(container_id "$pod")" | jq -e '.status.state=="CONTAINER_RUNNING" and (.status.image.image | contains("nginx:1.28-alpine"))'
done
echo 'PASS: actual containerd rolling image replacement with bounded surge'

check 'Service, Pod-to-Pod, ClusterIP, and DNS through real busybox container'
kubec expose deployment nginx --port=80
kubec get services
cluster_ip="$(kubec get service nginx -o json | jq -er '.spec.clusterIP | select(length>0 and .!="None")')"

endpoint_views() {
  local want="$1" expected endpoints slices
  expected="$(api_pods | jq -c '[.items[] | {ip:.status.podIP,uid:.metadata.uid}] | sort_by(.ip)')" || return 1
  if [[ "$want" == empty ]]; then expected='[]'; fi
  endpoints="$(kubec get endpoints nginx -o json)" || return 1
  slices="$(kubec get endpointslices -l kubernetes.io/service-name=nginx -o json)" || return 1
  jq -e --argjson expected "$expected" '[.subsets[]?.addresses[]? | {ip:.ip,uid:.targetRef.uid}] | sort_by(.ip)==$expected' <<<"$endpoints" &&
    jq -e --argjson expected "$expected" '[.items[].endpoints[]? | select(.conditions.ready==true) | {ip:.addresses[0],uid:.targetRef.uid}] | sort_by(.ip)==$expected' <<<"$slices"
}
wait_for 30 'Endpoints and EndpointSlices reflect actual Ready Pod IP/UIDs' endpoint_views ready
kubec patch service nginx --type=merge -p '{"spec":{"selector":{"app":"no-endpoint-test-match"}}}'
wait_for 30 'Service selector removal clears both endpoint views' endpoint_views empty
kubec patch service nginx --type=merge -p '{"spec":{"selector":{"app":"nginx"}}}'
wait_for 30 'Service selector restore republishes actual Ready Pod IP/UIDs' endpoint_views ready
kubec create -f tests/e2e/probe.yaml
probe_running() {
  kubec get pod dns-probe -o json | jq -e '.status.phase=="Running"' &&
    runtime_running "$(container_id dns-probe)"
}
wait_for 180 'actual network-probe container running' probe_running
probe_id="$(container_id dns-probe)"
nginx_ip="$(api_pods | jq -er '.items[0].status.podIP')"
# Serve a known, unique test payload from every real nginx container. Do not
# depend on the default image's welcome page (latest image returned HTTP 403).
# A request must reach nginx and return our exact bytes, not merely TCP/HTTP.
probe_marker="bloodk8s-e2e-$(cat /proc/sys/kernel/random/uuid)"
for nginx_pod in $(api_pods | jq -r '.items[].metadata.name'); do
  nginx_id="$(container_id "$nginx_pod")"
  cri exec --sync --timeout 10 "$nginx_id" sh -c '
    test -d /usr/share/nginx/html
    printf "%s\n" "$1" >/usr/share/nginx/html/bloodk8s-probe.txt
    chmod 644 /usr/share/nginx/html/bloodk8s-probe.txt
    test "$(cat /usr/share/nginx/html/bloodk8s-probe.txt)" = "$1"
  ' _ "$probe_marker"
done
probe_http() {
  local body
  # crictl exec --sync merges the command's stderr into its output.
  # Compare the body in the container without wget's status/progress chatter;
  # wget still fails on non-2xx. Separate failure diagnostics retain headers.
  body="$(cri exec --sync --timeout 10 "$probe_id" sh -ec '
    body="$(wget -q -Y off -O- -T 5 "$1")"
    test "$body" = "$2"
    printf "%s" "$body"
  ' _ "${1%/}/bloodk8s-probe.txt" "$probe_marker")" || return 1
  if [[ "$body" != "$probe_marker" ]]; then
    printf '%s
' "$body" >&2
    return 1
  fi
}
probe_dns() { cri exec --sync "$probe_id" nslookup nginx.default.svc.cluster.local | grep -Fq "$cluster_ip"; }
wait_for 60 'Pod-to-Pod HTTP' probe_http "http://$nginx_ip/"
wait_for 60 'ClusterIP HTTP from Pod' probe_http "http://$cluster_ip/"
wait_for 60 'Service DNS resolves allocated ClusterIP' probe_dns
wait_for 60 'Service DNS name routes to working Pod' probe_http http://nginx.default.svc.cluster.local/

check 'Service SSA changes actual endpoint selection and ClusterIP traffic without changing VIP'
cat > "$state_dir/service-apply.json" <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"nginx","namespace":"default"},"spec":{"selector":{"app":"nginx"},"ports":[{"port":80,"protocol":"TCP","targetPort":80}]}}
JSON
kubec apply --server-side --field-manager=service-gitops -f "$state_dir/service-apply.json"
service_before_uid="$(kubec get service nginx -o json | jq -er '.metadata.uid')"
service_before_rv="$(kubec get service nginx -o json | jq -er '.metadata.resourceVersion')"
kubec apply --server-side --field-manager=service-gitops -f "$state_dir/service-apply.json"
kubec get service nginx -o json | jq -e --arg ip "$cluster_ip" --arg rv "$service_before_rv" '.spec.clusterIP==$ip and .metadata.resourceVersion==$rv'
jq '.spec.selector={"app":"no-ssa-endpoint-match"}' "$state_dir/service-apply.json" > "$state_dir/service-apply-change.json"
if kubec apply --server-side --field-manager=other-gitops -f "$state_dir/service-apply-change.json" > "$state_dir/service-apply-conflict" 2>&1; then
    echo 'Conflicting Service Apply unexpectedly accepted' >&2; exit 1
fi
grep -qi conflict "$state_dir/service-apply-conflict"
kubec get service nginx -o json | jq -e --arg rv "$service_before_rv" '.metadata.resourceVersion==$rv'
kubec apply --server-side --field-manager=other-gitops --force-conflicts -f "$state_dir/service-apply-change.json"
wait_for 30 'Actual endpoint views empty after forced atomic selector' endpoint_views empty
service_unreachable() { probe_http "http://$nginx_ip/" && ! probe_http "http://$cluster_ip/" && probe_dns; }
wait_for 60 'Actual Pod HTTP and Service DNS persist, but empty Service no longer forwards' service_unreachable
kubec apply --server-side --field-manager=service-gitops --force-conflicts -f "$state_dir/service-apply.json"
wait_for 30 'Actual endpoint views restored after forced selector' endpoint_views ready
wait_for 60 'Actual restored ClusterIP HTTP' probe_http "http://$cluster_ip/"
wait_for 60 'Actual restored Service FQDN HTTP' probe_http http://nginx.default.svc.cluster.local/
kubec get service nginx -o json | jq -e --arg ip "$cluster_ip" --arg uid "$service_before_uid" '.spec.clusterIP==$ip and .metadata.uid==$uid'
echo 'PASS: real kubectl Service SSA selector conflict/force changed and restored actual traffic with same immutable VIP'

check 'Repair owned Service rules after simulated host firewall reload'
# Test-only: this script is refused outside a dedicated disposable cluster.
# Flush only the orchestrator-owned Service chain, not the host's firewall.
iptables -w 10 -t nat -F BLOODK8S-SVC
[[ "$(iptables -t nat -S BLOODK8S-SVC | grep -c -- '-j DNAT' || true)" == 0 ]] || die 'failed to inject rule drift'
wait_for 45 'periodic reconciliation repairs real Service DNAT and HTTP' probe_http "http://$cluster_ip/"

check 'Persist state and reconcile after cold process restart'
before_ids="$(saved_ids)"
before_deploy_uid="$(kubec get deployment nginx -o json | jq -er '.metadata.uid')"
before_service_uid="$(kubec get service nginx -o json | jq -er '.metadata.uid')"
stop_server
start_server restarted
wait_for 120 'three real Pods after server restart' real_nginx 3
[[ "$(saved_ids)" == "$before_ids" ]] || die 'Pod object identities changed across restart'
kubec get deployment nginx -o json | jq -e --arg uid "$before_deploy_uid" '.metadata.uid==$uid and .spec.replicas==3'
kubec get service nginx -o json | jq -e --arg uid "$before_service_uid" --arg ip "$cluster_ip" '.metadata.uid==$uid and .spec.clusterIP==$ip'
probe_id="$(container_id dns-probe)"
wait_for 60 'Service DNS still routes after state recovery' probe_http http://nginx.default.svc.cluster.local/

check 'Scale down and verify actual Service endpoint reconciliation'
before_scale_ips="$(api_pods | jq -r '.items[].status.podIP' | sort)"
kubec scale deployment nginx --replicas=2
wait_for 120 'two real Running Pods after scale-down' real_nginx 2
after_scale_ips="$(api_pods | jq -r '.items[].status.podIP' | sort)"
retired_ip="$(comm -23 <(printf '%s\n' "$before_scale_ips") <(printf '%s\n' "$after_scale_ips"))"
[[ "$retired_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'expected exactly one retired Pod IP'
endpoints_updated() {
  local rules
  rules="$(iptables -t nat -S BLOODK8S-SVC)" || return 1
  ! grep -Fq -- "--to-destination $retired_ip:80" <<<"$rules" &&
  [[ "$(grep -Fc -- "-d $cluster_ip/32 " <<<"$rules")" == 2 ]] &&
  probe_http "http://$cluster_ip/"
}
wait_for 60 'removed Pod is absent from real DNAT and remaining endpoints serve' endpoints_updated

check 'Deployment deletion cleans API and actual runtime resources'
kubec delete deployment nginx
wait_for 180 'all nginx runtime containers and sandboxes removed' no_runtime_nginx
wait_for 120 'Pods and ReplicaSets removed' bash -c '
 kubectl get pods,replicasets -l app=nginx -o json | jq -e ".items|length==0"
'
kubec delete service nginx --wait=false
service_removed() {
  local rules answer
  rules="$(iptables -t nat -S BLOODK8S-SVC)" || return 1
  if grep -Fq -- "-d $cluster_ip/32 " <<<"$rules"; then
    printf '%s\n' "$rules" >&2; return 1
  fi
  # Verify an explicit negative DNS response in the actual Pod. Some
  # BusyBox builds render RCODE 3 as "Name does not resolve" rather than
  # the literal NXDOMAIN; do not mistake timeouts for deletion.
  # The CRI ExecSync CLI drops stdout for a nonzero command result.
  # A negative lookup naturally fails; wrap it so we can inspect the real
  # client output and status, rather than losing the DNS error text.
  answer="$(cri exec --sync --timeout 10 "$probe_id" sh -c '
    nslookup -type=A nginx.default.svc.cluster.local. 10.244.0.1 2>&1
    rc=$?
    printf "\nlookup_exit=%s\n" "$rc"
    exit 0
  ' 2>&1)" || return 1
  printf '%s\n' "$answer"
  if grep -Fq "$cluster_ip" <<<"$answer" || grep -Eiq 'timed out|no servers could be reached|connection refused|SERVFAIL' <<<"$answer"; then return 1; fi
  grep -Eiq 'NXDOMAIN|name does not resolve|cannot resolve|can.t resolve|can.t find|no answer' <<<"$answer" || return 1
  # Independently assert the authoritative wire RCODE, not a client-specific
  # rendering of a negative result; query the live CoreDNS bridge address.
  python3 - <<'PYDNS'
import secrets, socket, struct
qid = secrets.randbelow(65536)
question = b"\x05nginx\x07default\x03svc\x07cluster\x05local\x00" + struct.pack("!HH", 1, 1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    sock.connect(("10.244.0.1", 53))
    sock.send(struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + question)
    data = sock.recv(4096)
ident, flags, questions, answers, _, _ = struct.unpack("!6H", data[:12])
print("authoritative DNS response", hex(flags), "answers", answers)
assert ident == qid and flags & 0x8000 and flags & 0x0400 and flags & 15 == 3 and answers == 0
PYDNS
}
wait_for 60 'deleted Service removed from actual DNAT and DNS returns NXDOMAIN' service_removed
kubec delete pod dns-probe --wait=false
probe_gone() {
  runtime_pods | jq -e '[(.items // [])[] | select(.metadata.name=="dns-probe" and .metadata.namespace=="default")]|length==0' &&
  runtime_containers | jq -e '[(.containers // [])[]|select(.labels["io.kubernetes.pod.name"]=="dns-probe")]|length==0'
}
wait_for 180 'probe cleanup' probe_gone

source tests/e2e/localvolume.sh
localvolume_e2e
source tests/e2e/stateful-claims.sh
stateful_claims_e2e
source tests/e2e/secret-env.sh
secret_env_e2e

check 'Dedicated runtime and IPAM leak check'
all_runtime_reclaimed() {
  runtime_pods | jq -e '(.items // [])|length==0' &&
  runtime_containers | jq -e '(.containers // [])|length==0' &&
  # host-local stores one file named by allocated IP, plus lock/reservation
  # metadata. Never delete these files here; require CNI DEL to reclaim them.
  local ipam_base network_name allocations
  ipam_base="$(jq -er '.plugins[] | select(.type=="bridge").ipam.dataDir' /var/lib/bloodk8s/network/cni/10-bloodk8s.conflist)" || return 1
  network_name="$(jq -er '.name' /var/lib/bloodk8s/network/cni/10-bloodk8s.conflist)" || return 1
  [[ "$ipam_base" == /var/lib/bloodk8s/network/ipam && "$network_name" == bloodk8s ]] || die 'unexpected CNI state path'
  [[ -d "$ipam_base/$network_name" ]] || { echo "CNI allocation directory missing: $ipam_base/$network_name" >&2; return 1; }
  allocations="$(find "$ipam_base/$network_name" -maxdepth 1 -type f -name '10.244.0.*' -print)" || return 1
  if [[ -n "$allocations" ]]; then printf '%s\n' "$allocations" >&2; return 1; fi
}
wait_for 60 'all runtime sandboxes, containers and CNI IP allocations reclaimed' all_runtime_reclaimed
