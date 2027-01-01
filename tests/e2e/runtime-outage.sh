#!/usr/bin/env bash
# Real unavailable-CRI failure injection. Only the dedicated disposable CI
# runtime process is paused; shims/workloads keep running. Always resume it.
runtime_outage_e2e() (
  [[ "${BLOODK8S_E2E_DISPOSABLE:-}" == 1 && "$EUID" == 0 ]] || die 'CRI outage test requires disposable runtime'
  check 'Real unavailable CRI does not report stale Running/Ready'
  local runtime_pid start_time before after
  [[ -f /run/bloodk8s/containerd.pid && ! -L /run/bloodk8s/containerd.pid ]] || die 'missing dedicated runtime PID'
  runtime_pid="$(cat /run/bloodk8s/containerd.pid)"
  [[ "$runtime_pid" =~ ^[1-9][0-9]+$ && "$(basename "$(readlink -f "/proc/$runtime_pid/exe")")" == containerd ]] || die 'not containerd'
  tr '\0' '\n' < "/proc/$runtime_pid/cmdline" | grep -Fxq /var/lib/bloodk8s/network/containerd.toml || die 'not the dedicated containerd config'
  start_time="$(awk '{print $22}' "/proc/$runtime_pid/stat")"
  # Exit trap also covers failure of any wait_for assertion.
  resume_runtime() {
    if [[ -r "/proc/$runtime_pid/stat" && "$(awk '{print $22}' "/proc/$runtime_pid/stat")" == "$start_time" ]]; then
      kill -CONT "$runtime_pid"
    fi
  }
  trap resume_runtime EXIT
  trap 'exit 1' INT TERM
  before="$(api_pods | jq -c '[.items[]|{uid:.metadata.uid,containers:[.status.containerStatuses[].containerID]}]|sort_by(.uid)')"
  kill -STOP "$runtime_pid"
  runtime_unavailable() {
    kubec get node bloodk8s -o json | jq -e 'any(.status.conditions[]; .type=="Ready" and .status=="False")' &&
      api_pods | jq -e '.items|length==2 and all(.[]; .status.phase=="Unknown" and (.status.containerStatuses|all(.[]; .ready==false)))'
  }
  wait_for 60 'actual CRI unavailable -> Node NotReady and Pods Unknown' runtime_unavailable
  resume_runtime
  trap - EXIT
  wait_for 90 'real runtime recovered and two Pods Running' real_nginx 2
  after="$(api_pods | jq -c '[.items[]|{uid:.metadata.uid,containers:[.status.containerStatuses[].containerID]}]|sort_by(.uid)')"
  [[ "$before" == "$after" ]] || die 'CRI pause/resume unexpectedly replaced real workloads'
)
