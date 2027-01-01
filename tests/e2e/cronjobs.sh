#!/usr/bin/env bash
# A real wall-clock CronJob schedules a real containerd-backed Job; only the
# test wait depends on the next minute boundary.
cronjobs_e2e() {
  check 'CronJob native wall-clock scheduling and genuine Job/container completion'
  kubec create -f - <<'JSON'
{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"cron-runtime"},"spec":{"schedule":"* * * * *","concurrencyPolicy":"Forbid","jobTemplate":{"spec":{"completions":1,"parallelism":1,"backoffLimit":0,"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","echo cron-real-success; exit 0"]}]}}}}}}
JSON
  cron_complete() {
    local cron uid j pod cid jobs
    cron="$(kubec get cronjob cron-runtime -o json)" || return 1
    uid="$(jq -r .metadata.uid <<<"$cron")" || return 1
    jq -e '.status.lastScheduleTime!=null' <<<"$cron" || return 1
    jobs="$(kubec get jobs -o json)" || return 1
    j="$(jq -er --arg uid "$uid" '.items[] | select(any(.metadata.ownerReferences[]?;.uid==$uid and .kind=="CronJob") and any(.status.conditions[]?;.type=="Complete" and .status=="True"))|.metadata.name' <<<"$jobs" | head -1)" || return 1
    [[ -n "$j" ]] || return 1
    pod="$(kubec get pods -l "job-name=$j" -o json)" || return 1
    jq -e '.items|length==1 and .[0].status.phase=="Succeeded" and .[0].status.containerStatuses[0].state.terminated.exitCode==0' <<<"$pod" || return 1
    cid="$(jq -er '.items[0].status.containerStatuses[0].containerID|ltrimstr("containerd://")' <<<"$pod")" || return 1
    cri inspect "$cid" | jq -e '.status.state=="CONTAINER_EXITED" and .status.exitCode==0' &&
      cri logs "$cid" 2>/dev/null | grep -Fx cron-real-success &&
      kubec logs "job/$j" | grep -Fx cron-real-success
  }
  wait_for 180 'actual scheduled child Job reaches Complete through real CRI exit' cron_complete
  kubec patch cronjob cron-runtime --type=merge -p '{"spec":{"suspend":true}}'
  local uid
  uid="$(kubec get cj cron-runtime -o jsonpath='{.metadata.uid}')"
  kubec delete cronjob cron-runtime --wait=false
  cron_clean() {
    kubec get jobs -o json | jq -e --arg uid "$uid" '[.items[]?|select(any(.metadata.ownerReferences[]?;.uid==$uid))]|length==0' &&
      kubec get pods -o json | jq -e '[.items[]?|select((.metadata.labels["job-name"] // "")|startswith("cron-runtime-"))]|length==0' &&
      cri pods -o json | jq -e '[.items[]?|select(.metadata.namespace=="default" and (.metadata.name|startswith("cron-runtime-")))]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.namespace"]=="default" and ((.labels["io.kubernetes.pod.name"] // "")|startswith("cron-runtime-")))]|length==0'
  }
  wait_for 90 'CronJob background cascade releases Jobs, Pods and actual CRI resources' cron_clean
}
