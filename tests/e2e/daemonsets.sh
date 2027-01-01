#!/usr/bin/env bash
daemonsets_e2e() {
  check 'Native DaemonSet actual placement, zero-surge replacement and runtime cleanup'
  [[ "${BLOODK8S_E2E_DISPOSABLE:-}" == 1 && "${BLOODK8S_STATE_DIR:-}" == "$state_dir" && ! -e "$state_dir/node-placement.json" ]] ||
    die 'DaemonSet requires empty dedicated placement config'
  daemon_policy() {
    printf '%s\n' "$1" >"$state_dir/.daemon-test.tmp"
    mv "$state_dir/.daemon-test.tmp" "$state_dir/node-placement.json"
  }
  kubec create -f - <<'JSON'
{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"daemon-runtime"},"spec":{"selector":{"matchLabels":{"app":"daemon-runtime"}},"template":{"metadata":{"labels":{"app":"daemon-runtime"}},"spec":{"nodeSelector":{"example.org/daemon-pool":"yes"},"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","echo daemon-first; exec sleep 3600"]}]}}}}
JSON
  daemon_clean() {
    kubec get pods -l app=daemon-runtime -o json | jq -e '.items|length==0' &&
      cri pods -o json | jq -e '[.items[]?|select(.metadata.name|startswith("daemon-ds-"))]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select((.labels["io.kubernetes.pod.name"] // "")|startswith("daemon-ds-"))]|length==0'
  }
  daemon_absent() {
    kubec get ds daemon-runtime -o json | jq -e '.status.desiredNumberScheduled==0 and .status.currentNumberScheduled==0 and .status.numberReady==0' && daemon_clean
  }
  wait_for 40 'mismatched node creates no desired Pod or actual sandbox' daemon_absent
  daemon_policy '{"labels":{"example.org/daemon-pool":"yes"},"taints":[{"key":"example.org/daemon-pool","value":"yes","effect":"NoSchedule"}]}'
  daemon_node() {
    kubec get node bloodk8s -o json | jq -e --arg value "$1" '.metadata.labels["example.org/daemon-pool"]=="yes" and .spec.taints==[{key:"example.org/daemon-pool",value:$value,effect:"NoSchedule"}] and any(.status.conditions[]?;.type=="Ready" and .status=="True")'
  }
  wait_for 30 'real Ready local Node reports selected pool and taint' daemon_node yes
  daemon_absent
  kubec patch ds daemon-runtime --type=strategic -p '{"spec":{"template":{"spec":{"tolerations":[{"key":"example.org/daemon-pool","operator":"Equal","value":"yes","effect":"NoSchedule"}]}}}}'
  daemon_running() {
    local marker="$1" p cid uid owner
    kubec get ds daemon-runtime -o json | jq -e '.status.desiredNumberScheduled==1 and .status.currentNumberScheduled==1 and .status.numberReady==1 and .status.updatedNumberScheduled==1 and .status.numberAvailable==1 and .status.numberUnavailable==0' || return 1
    p="$(kubec get pods -l app=daemon-runtime -o json)" || return 1
    owner="$(kubec get ds daemon-runtime -o jsonpath='{.metadata.uid}')" || return 1
    jq -e --arg owner "$owner" '.items|length==1 and .[0].status.phase=="Running" and .[0].spec.nodeName=="bloodk8s" and any(.[0].metadata.ownerReferences[]?;.kind=="DaemonSet" and .uid==$owner and .controller==true)' <<<"$p" || return 1
    cid="$(jq -er '.items[0].status.containerStatuses[0].containerID|select(startswith("containerd://"))|ltrimstr("containerd://")' <<<"$p")" || return 1
    uid="$(jq -r '.items[0].metadata.uid' <<<"$p")" || return 1
    cri inspect "$cid" | jq -e --arg uid "$uid" '.status.state=="CONTAINER_RUNNING" and .status.labels["io.kubernetes.pod.uid"]==$uid' &&
      cri logs "$cid" 2>/dev/null | grep -Fx "$marker"
  }
  wait_for 180 'explicit toleration starts genuine daemon container' daemon_running daemon-first
  local old_uid old_cid old_name
  save_old() {
    old_uid="$(kubec get pods -l app=daemon-runtime -o jsonpath='{.items[0].metadata.uid}')"
    old_name="$(kubec get pods -l app=daemon-runtime -o jsonpath='{.items[0].metadata.name}')"
    old_cid="$(kubec get pods -l app=daemon-runtime -o jsonpath='{.items[0].status.containerStatuses[0].containerID}')"
  }
  save_old
  daemon_policy '{"labels":{"example.org/daemon-pool":"yes"},"taints":[{"key":"example.org/daemon-pool","value":"different","effect":"NoSchedule"}]}'
  wait_for 30 'NoSchedule value changed' daemon_node different
  misscheduled() {
    kubec get ds daemon-runtime -o json | jq -e '.status.desiredNumberScheduled==0 and .status.numberMisscheduled==1' &&
      [[ "$(kubec get pods -l app=daemon-runtime -o jsonpath='{.items[0].status.containerStatuses[0].containerID}')" == "$old_cid" ]] &&
      cri inspect "${old_cid#containerd://}" | jq -e '.status.state=="CONTAINER_RUNNING"'
  }
  wait_for 40 'NoSchedule does not evict already bound daemon' misscheduled
  daemon_policy '{"labels":{"example.org/daemon-pool":"yes"},"taints":[{"key":"example.org/daemon-pool","value":"yes","effect":"NoSchedule"}]}'
  wait_for 30 'node eligible again' daemon_node yes
  wait_for 40 'same daemon remains Ready without duplication' daemon_running daemon-first
  [[ "$(kubec get pods -l app=daemon-runtime -o jsonpath='{.items[0].metadata.uid}')" == "$old_uid" ]]
  kubec patch ds daemon-runtime --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"probe","command":["sh","-c","echo daemon-second; exec sleep 3600"]}]}}}}'
  replaced() {
    daemon_running daemon-second &&
      [[ "$(kubec get pods -l app=daemon-runtime -o jsonpath='{.items[0].metadata.uid}')" != "$old_uid" ]] &&
      cri pods -o json | jq -e --arg name "$old_name" '[.items[]?|select(.metadata.name==$name)]|length==0' &&
      cri ps -a -o json | jq -e --arg cid "${old_cid#containerd://}" '[.containers[]?|select(.id==$cid)]|length==0'
  }
  wait_for 180 'template recreate produces actual new container and reclaims old runtime' replaced
  save_old
  kubec delete pod "$old_name" --wait=false
  wait_for 180 'manual daemon Pod deletion creates exactly one genuine replacement' replaced
  daemon_policy '{"labels":{"example.org/daemon-pool":"elsewhere"}}'
  wait_for 60 'node label mismatch removes daemon and runtime' daemon_absent
  daemon_policy '{"labels":{"example.org/daemon-pool":"yes"}}'
  wait_for 180 'matching node creates daemon again' daemon_running daemon-second
  kubec delete ds daemon-runtime --wait=false
  wait_for 90 'DaemonSet cascade releases owned Pods and real CRI resources' daemon_clean
  daemon_policy '{}'
  daemon_policy_cleared() { kubec get node bloodk8s -o json | jq -e '(.metadata.labels|has("example.org/daemon-pool")|not) and .spec.taints==[]'; }
  wait_for 30 'restore empty Node policy' daemon_policy_cleared
  rm "$state_dir/node-placement.json"
}
