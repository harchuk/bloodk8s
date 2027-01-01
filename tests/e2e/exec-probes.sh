#!/usr/bin/env bash
# Actual CRI ExecSync probes and readiness-derived EndpointSlices; sourced on
# the existing rootful, disposable Linux test cluster only.
exec_probes_e2e() {
  check 'Exec readiness/liveness drive actual Ready, endpoints and container replacement'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"exec-probe","labels":{"app":"exec-probe"}},"spec":{"restartPolicy":"OnFailure","containers":[{"name":"main","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","touch /tmp/live; mkdir -p /www; echo ready >/www/index.html; exec httpd -f -p 8080 -h /www"],"ports":[{"name":"http","containerPort":8080}],"readinessProbe":{"exec":{"command":["sh","-c","test -f /tmp/ready"]},"periodSeconds":2,"timeoutSeconds":1,"successThreshold":2,"failureThreshold":2},"livenessProbe":{"exec":{"command":["sh","-c","test -f /tmp/live"]},"initialDelaySeconds":2,"periodSeconds":2,"timeoutSeconds":1,"failureThreshold":2}}]}}
JSON
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"exec-probe-service"},"spec":{"selector":{"app":"exec-probe"},"ports":[{"name":"http","port":80,"targetPort":"http"}]}}
JSON
  probe_status() {
    local expected="$1" pod id
    pod="$(kubec get pod exec-probe -o json)" || return 1
    jq -e --arg expected "$expected" '.status.phase=="Running" and (.status.containerStatuses|length==1) and (.status.containerStatuses[0].ready==($expected=="True")) and any(.status.conditions[]; .type=="Ready" and .status==$expected) and any(.status.conditions[]; .type=="ContainersReady" and .status==$expected)' <<<"$pod" || return 1
    id="$(jq -er '.status.containerStatuses[0].containerID|ltrimstr("containerd://")' <<<"$pod")" || return 1
    runtime_running "$id" || return 1
    local want
    want="$(jq -c --arg flag "$expected" 'if $flag=="True" then [{ip:.status.podIP,uid:.metadata.uid}] else [] end' <<<"$pod")"
    kubec get endpoints exec-probe-service -o json | jq -e --argjson want "$want" '[.subsets[]?.addresses[]?|{ip:.ip,uid:.targetRef.uid}]==$want' || return 1
    kubec get endpointslices -l kubernetes.io/service-name=exec-probe-service -o json |
      jq -e --argjson want "$want" '[.items[].endpoints[]?|select(.conditions.ready==true)|{ip:.addresses[0],uid:.targetRef.uid}]==$want'
  }
  wait_for 120 'actual Running container remains unready, endpoint set empty until probe success' probe_status False
  probe_container_id() { kubec get pod exec-probe -o json | jq -er '.status.containerStatuses[] | select(.name=="main") | .containerID | select(startswith("containerd://")) | ltrimstr("containerd://")'; }
  local id uid newid
  id="$(probe_container_id)"
  uid="$(kubec get pod exec-probe -o jsonpath='{.metadata.uid}')"
  cri exec --sync --timeout 5 "$id" touch /tmp/ready
  wait_for 60 'two actual readiness successes publish the real Pod IP in endpoints' probe_status True
  cri exec --sync --timeout 5 "$id" rm /tmp/ready
  wait_for 60 'actual failed readiness removes EndpointSlice address while same container runs' probe_status False
  [[ "$(probe_container_id)" == "$id" ]] || die 'Readiness failure restarted the container'
  cri exec --sync --timeout 5 "$id" touch /tmp/ready
  wait_for 60 'readiness recovery republishes same actual container endpoint' probe_status True
  cri exec --sync --timeout 5 "$id" rm /tmp/live
  probe_restarted() {
    local pod newid
    pod="$(kubec get pod exec-probe -o json)" || return 1
    jq -e --arg uid "$uid" '.metadata.uid==$uid and .status.phase=="Running" and .status.containerStatuses[0].restartCount>=1 and .status.containerStatuses[0].ready==false' <<<"$pod" || return 1
    newid="$(jq -er '.status.containerStatuses[0].containerID|ltrimstr("containerd://")' <<<"$pod")" || return 1
    [[ "$newid" != "$id" && -n "$newid" ]] && runtime_running "$newid" || return 1
    ! cri inspect "$id" >/dev/null 2>&1 || return 1
    probe_status False
  }
  wait_for 120 'liveness failure causes actual OnFailure replacement, preserves Pod UID, readiness resets' probe_restarted
  newid="$(probe_container_id)"
  cri exec --sync --timeout 5 "$newid" touch /tmp/ready
  wait_for 60 'replacement becomes Ready only after actual new probe successes' probe_status True
  kubec delete service exec-probe-service --wait=false
  kubec delete pod exec-probe --wait=false
  probe_gone() { runtime_pods | jq -e '[.items[]? | select(.metadata.name=="exec-probe")]|length==0'; }
  wait_for 60 'actual probe workload sandbox reclaimed' probe_gone
  check 'Never policy stops a runtime-confirmed timed-out liveness container without recreating it'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"exec-probe-never"},"spec":{"restartPolicy":"Never","containers":[{"name":"main","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","touch /tmp/live; exec sleep 3600"],"livenessProbe":{"exec":{"command":["sh","-c","if test -f /tmp/live; then exit 0; else exec sleep 5; fi"]},"initialDelaySeconds":2,"periodSeconds":2,"timeoutSeconds":1,"failureThreshold":1}}]}}
JSON
  never_running() {
    local pod id
    pod="$(kubec get pod exec-probe-never -o json)" || return 1
    jq -e '.status.phase=="Running" and .status.containerStatuses[0].ready==true' <<<"$pod" || return 1
    id="$(jq -er '.status.containerStatuses[0].containerID|ltrimstr("containerd://")' <<<"$pod")" || return 1
    runtime_running "$id" && cri exec --sync --timeout 5 "$id" test -f /tmp/live
  }
  wait_for 120 'actual Never policy probe is Running' never_running
  local neverid
  neverid="$(kubec get pod exec-probe-never -o json | jq -er '.status.containerStatuses[0].containerID|ltrimstr("containerd://")')"
  cri exec --sync --timeout 5 "$neverid" rm /tmp/live
  never_stopped() {
    local pod code
    pod="$(kubec get pod exec-probe-never -o json)" || return 1
    jq -e --arg id "containerd://$neverid" '(.status.phase=="Failed" or .status.phase=="Succeeded") and (.status.containerStatuses[0]|.containerID==$id and .restartCount==0 and .ready==false and .state.terminated.reason=="LivenessProbeFailed" and .state.terminated.exitCode!=null)' <<<"$pod" || return 1
    code="$(jq -er '.status.containerStatuses[0].state.terminated.exitCode' <<<"$pod")" || return 1
    cri inspect "$neverid" | jq -e --argjson code "$code" '.status.state=="CONTAINER_EXITED" and .status.exitCode==$code'
  }
  wait_for 60 'Never policy actual container terminates with truthful exit status' never_stopped
  sleep 4
  never_stopped || die 'Never liveness container was restarted'
  kubec delete pod exec-probe-never --wait=false
  never_gone() { runtime_pods | jq -e '[.items[]? | select(.metadata.name=="exec-probe-never")]|length==0'; }
  wait_for 60 'Never liveness workload sandbox reclaimed' never_gone
  echo 'PASS: real CRI readiness changes, EndpointSlice removal/re-add, OnFailure replacement and Never timeout stop'
}
