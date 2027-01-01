#!/usr/bin/env bash
# Sourced only by the explicitly disposable, root-only, real-runtime E2E suite.
# Pausing the actual dedicated DNS daemon is safe here only before workload
# tests and with guaranteed resume on exit. Never use on another cluster.
readiness_http() {
  local path=$1 expected=$2
  local token code
  token="$(bash scripts/auth-token.sh read)" || return 1
  code="$(printf 'Authorization: Bearer %s\n' "$token" |
    curl --noproxy '*' --cacert "$state_dir/api.crt" --max-time 5 -sS \
      --header @- -o "$state_dir/readiness-response" -w '%{http_code}' "https://127.0.0.1:6443$path")" || return 1
  [[ "$code" == "$expected" ]]
}

run_readiness_e2e() (
  [[ "${BLOODK8S_E2E_DISPOSABLE:-}" == 1 && "$EUID" == 0 ]] || die 'readiness fault test requires dedicated disposable runtime'
  check 'Authenticated readiness reports observed components and real DNS'
  wait_for 60 'healthy actual CRI/CNI/dataplane and DNS readiness' readiness_http '/readyz?verbose=true' 200
  for component in store cycle node controller kubelet dataplane dns; do
    grep -qx "$component=ok" "$state_dir/readiness-response" || die "healthy readiness missing $component=ok"
  done

  # setup-runtime.sh owns this exact path and process. Do not stop system or
  # foreign CoreDNS, and use the kernel start time to fence PID reuse.
  local pid start_time
  [[ -f /run/bloodk8s/coredns.pid && ! -L /run/bloodk8s/coredns.pid ]] || die 'missing dedicated CoreDNS PID'
  pid="$(cat /run/bloodk8s/coredns.pid)"
  [[ "$pid" =~ ^[1-9][0-9]+$ && "$(readlink -f "/proc/$pid/exe")" == /usr/local/lib/bloodk8s/bin/coredns ]] || die 'not the dedicated CoreDNS process'
  tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fxq /var/lib/bloodk8s/network/Corefile || die 'CoreDNS ownership mismatch'
  start_time="$(awk '{print $22}' "/proc/$pid/stat")"
  resume_dns() {
    if [[ -r "/proc/$pid/stat" && "$(awk '{print $22}' "/proc/$pid/stat")" == "$start_time" ]]; then
      kill -CONT "$pid"
    fi
  }
  trap resume_dns EXIT
  trap 'exit 1' INT TERM
  kill -STOP "$pid"
  wait_for 15 'actual DNS outage fails readiness' readiness_http '/readyz?verbose=true' 503
  grep -qx 'dns=unavailable' "$state_dir/readiness-response" || die 'readiness did not identify real DNS outage'
  readiness_http '/livez' 200 || die 'DNS outage incorrectly failed process liveness'
  resume_dns
  trap - EXIT
  wait_for 30 'actual DNS recovery restores readiness' readiness_http '/readyz?verbose=true' 200
  grep -qx 'dns=ok' "$state_dir/readiness-response" || die 'readiness did not observe restored DNS'
)
