#!/usr/bin/env bash
# Requires real dedicated containerd, not the API-only test environment.
jobs_e2e() {
  check 'NonIndexed Job genuine container completion, bounded retries, durable accounting and cleanup'
  kubec create -f - <<'JSON'
{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"job-complete"},"spec":{"completions":2,"parallelism":2,"backoffLimit":0,"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","echo job-real-success; exit 0"]}]}}}}
JSON
  complete_actual() {
    kubec get job job-complete -o json | jq -e '.status.succeeded==2 and .status.failed==0 and .status.active==0 and any(.status.conditions[]?;.type=="Complete" and .status=="True")' || return 1
    local pods pod cid uid
    pods="$(kubec get pods -l job-name=job-complete -o json)" || return 1
    jq -e '.items|length==2 and all(.[];.status.phase=="Succeeded" and .status.containerStatuses[0].state.terminated.exitCode==0)' <<<"$pods" || return 1
    for pod in $(jq -r '.items[].metadata.name' <<<"$pods"); do
      cid="$(kubec get pod "$pod" -o jsonpath='{.status.containerStatuses[0].containerID}')" || return 1
      uid="$(kubec get pod "$pod" -o jsonpath='{.metadata.uid}')" || return 1
      cri inspect "${cid#containerd://}" | jq -e --arg uid "$uid" '.status.state=="CONTAINER_EXITED" and .status.exitCode==0 and .status.labels["io.kubernetes.pod.uid"]==$uid' || return 1
      cri logs "${cid#containerd://}" 2>/dev/null | grep -Fx job-real-success || return 1
    done
  }
  wait_for 180 'Job succeeded from two actual CRI exits' complete_actual
  kubec logs job/job-complete | grep -Fx job-real-success
  local completed
  completed="$(kubec get pods -l job-name=job-complete -o jsonpath='{.items[0].metadata.name}')"
  kubec delete pod "$completed"
  accounted() {
    kubec get job job-complete -o json | jq -e '.status.succeeded==2 and .status.active==0 and any(.status.conditions[]?;.type=="Complete" and .status=="True")' &&
      kubec get pods -l job-name=job-complete -o json | jq -e '.items|length==1 and all(.[];.status.phase=="Succeeded")'
  }
  wait_for 30 'deleting counted successful Pod does not rerun the Job' accounted
  kubec create -f - <<'JSON'
{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"job-fail"},"spec":{"completions":1,"parallelism":1,"backoffLimit":0,"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","echo job-real-failure; exit 7"]}]}}}}
JSON
  failed_actual() {
    kubec get job job-fail -o json | jq -e '.status.failed==1 and .status.succeeded==0 and .status.active==0 and any(.status.conditions[]?;.type=="Failed" and .status=="True" and .reason=="BackoffLimitExceeded")' || return 1
    local pods cid
    pods="$(kubec get pods -l job-name=job-fail -o json)" || return 1
    jq -e '.items|length==1 and all(.[];.status.phase=="Failed" and .status.containerStatuses[0].state.terminated.exitCode==7)' <<<"$pods" || return 1
    cid="$(jq -er '.items[0].status.containerStatuses[0].containerID|ltrimstr("containerd://")' <<<"$pods")" || return 1
    cri inspect "$cid" | jq -e '.status.state=="CONTAINER_EXITED" and .status.exitCode==7' &&
      cri logs "$cid" 2>/dev/null | grep -Fx job-real-failure
  }
  wait_for 180 'Job failed from real exit code and exhausted backoff' failed_actual
  kubec create -f - <<'JSON'
{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"job-retry"},"spec":{"completions":1,"parallelism":1,"backoffLimit":2,"template":{"spec":{"restartPolicy":"OnFailure","containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","echo job-real-retry; sleep 6; exit 9"]}]}}}}
JSON
  retry_observed() {
    local p cid
    p="$(kubec get pods -l job-name=job-retry -o json)" || return 1
    jq -e '.items|length==1 and .[0].status.containerStatuses[0].restartCount>=1' <<<"$p" || return 1
    cid="$(jq -er '.items[0].status.containerStatuses[0].containerID|select(startswith("containerd://"))|ltrimstr("containerd://")' <<<"$p")" || return 1
    cri inspect "$cid" | jq -e '(.status.metadata.attempt|tonumber)>=1 and .status.state=="CONTAINER_RUNNING"'
  }
  wait_for 180 'OnFailure retries an actual container inside the same Pod' retry_observed
  retry_stopped() {
    kubec get job job-retry -o json | jq -e '.status.active==0 and .status.succeeded==0 and any(.status.conditions[]?;.type=="Failed" and .status=="True")' &&
      kubec get pods -l job-name=job-retry -o json | jq -e '.items|length==0'
  }
  wait_for 90 'OnFailure retry budget terminates active Pod without fake successful count' retry_stopped
  kubec delete job job-complete job-fail job-retry --wait=false
  no_job_runtime() {
    kubec get pods -o json | jq -e '[.items[]?|select(any(.metadata.ownerReferences[]?;.kind=="Job"))]|length==0' &&
      cri pods -o json | jq -e '[.items[]?|select(.metadata.namespace=="default" and (.metadata.name|startswith("job-")))]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.namespace"]=="default" and ((.labels["io.kubernetes.pod.name"] // "")|startswith("job-")))]|length==0'
  }
  wait_for 90 'Job garbage collection removes actual CRI containers and sandboxes' no_job_runtime
}
