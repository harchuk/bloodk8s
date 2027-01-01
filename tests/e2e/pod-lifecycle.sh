#!/usr/bin/env bash
# Actual multi-container completion semantics; sourced by disposable E2E.
pod_lifecycle_e2e() {
  check 'Mixed Running/completed containers and terminal Never policy'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"mixed-lifecycle"},"spec":{"restartPolicy":"Never","containers":[{"name":"short","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","exit 0"]},{"name":"long","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","sleep 15; exit 0"]}]}}
JSON
  mixed_running() {
    local pod
    pod="$(kubec get pod mixed-lifecycle -o json)" || return 1
    jq -e '.status.phase=="Running" and any(.status.conditions[]; .type=="Ready" and .status=="False") and any(.status.containerStatuses[]; .name=="short" and .state.terminated.exitCode==0) and any(.status.containerStatuses[]; .name=="long" and .state.running!=null)' <<<"$pod" || return 1
    local running
    running="$(jq -er '.status.containerStatuses[] | select(.name=="long") | .containerID | ltrimstr("containerd://")' <<<"$pod")" || return 1
    runtime_running "$running"
  }
  wait_for 60 'one real container exited while the other Running; Pod not terminal or Ready' mixed_running
  terminal_success() {
    local pod
    pod="$(kubec get pod mixed-lifecycle -o json)" || return 1
    jq -e '.status.phase=="Succeeded" and (.status.containerStatuses|length==2 and all(.[]; .state.terminated.exitCode==0 and .restartCount==0))' <<<"$pod" || return 1
    local id
    for id in $(jq -r '.status.containerStatuses[].containerID | ltrimstr("containerd://")' <<<"$pod"); do
      cri inspect "$id" | jq -e '.status.state=="CONTAINER_EXITED" and .status.exitCode==0' || return 1
    done
  }
  wait_for 60 'both real Never-policy containers terminate successfully' terminal_success
  local before
  before="$(kubec get pod mixed-lifecycle -o json | jq -c '[.status.containerStatuses[].containerID]')"
  sleep 3
  terminal_success
  [[ "$(kubec get pod mixed-lifecycle -o json | jq -c '[.status.containerStatuses[].containerID]')" == "$before" ]] || die 'terminal containers were recreated'
  kubec delete pod mixed-lifecycle --wait=false
  mixed_gone() { runtime_pods | jq -e '[.items[]? | select(.metadata.name=="mixed-lifecycle")]|length==0'; }
  wait_for 60 'terminal pod sandbox reclaimed' mixed_gone
}
