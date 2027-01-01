#!/usr/bin/env bash
# Source this file from run.sh and call run_placement_e2e after the real Node Ready
# and clean dedicated runtime checks. Uses that runner's kubec/cri/wait_for/die.
run_placement_e2e() {
  [[ "${BLOODK8S_E2E_DISPOSABLE:-}" == 1 && "${BLOODK8S_STATE_DIR:-}" == "$state_dir" && ! -e "$state_dir/node-placement.json" ]] ||
    die 'placement requires an empty dedicated test state directory'
  placement_policy() {
    printf '%s\n' "$1" > "$state_dir/.placement-test.tmp"
    mv "$state_dir/.placement-test.tmp" "$state_dir/node-placement.json"
  }
  placement_node() {
    kubec get node bloodk8s -o json | jq -e --arg value "$1" '
      .metadata.labels["example.org/pool"]=="batch" and
      .spec.taints==[{"key":"example.org/pool","value":$value,"effect":"NoSchedule"}] and
      .spec.unschedulable==false and any(.status.conditions[];.type=="Ready" and .status=="True")'
  }
  placement_policy '{"labels":{"example.org/pool":"batch"},"taints":[{"key":"example.org/pool","value":"batch","effect":"NoSchedule"}]}'
  wait_for 30 'local NoSchedule policy visible on the Ready node' placement_node batch
  # Both negative Pods would otherwise fit the node. Valid manifests pass the
  # native OpenAPI schema and server admission; only real placement blocks them.
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"placement-wrong-label"},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sleep","3600"]}],"nodeSelector":{"example.org/pool":"elsewhere"},"tolerations":[{"operator":"Exists","effect":"NoSchedule"}]}}
JSON
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"placement-wrong-taint"},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sleep","3600"]}],"nodeSelector":{"example.org/pool":"batch"},"tolerations":[{"key":"example.org/pool","operator":"Equal","value":"wrong","effect":"NoSchedule"}]}}
JSON
  placement_rejected() {
    kubec get pod "$1" -o json | jq -e '.status.phase=="Pending" and ((.spec.nodeName // "")=="") and any(.status.conditions[]?;.type=="PodScheduled" and .status=="False" and .reason=="Unschedulable")' &&
      cri pods -o json | jq -e --arg name "$1" '[.items[]? | select(.metadata.name==$name and .metadata.namespace=="default")]|length==0'
  }
  wait_for 40 'mismatching selector refused by ready scheduler; no sandbox' placement_rejected placement-wrong-label
  wait_for 40 'untolerated NoSchedule taint refused; no sandbox' placement_rejected placement-wrong-taint
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"placement-positive"},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sleep","3600"]}],"nodeSelector":{"example.org/pool":"batch"},"tolerations":[{"key":"example.org/pool","operator":"Equal","value":"batch","effect":"NoSchedule"}]}}
JSON
  placement_running() {
    local pod uid cid
    pod="$(kubec get pod placement-positive -o json)" || return 1
    jq -e '.spec.nodeName=="bloodk8s" and .status.phase=="Running" and any(.status.conditions[]?;.type=="PodScheduled" and .status=="True")' <<<"$pod" || return 1
    uid="$(jq -r .metadata.uid <<<"$pod")" || return 1
    cid="$(jq -er '.status.containerStatuses[]|select(.name=="probe")|.containerID|select(startswith("containerd://"))|ltrimstr("containerd://")' <<<"$pod")" || return 1
    cri inspect "$cid" | jq -e --arg uid "$uid" --arg cid "$cid" '.status.id==$cid and .status.state=="CONTAINER_RUNNING" and .status.labels["io.kubernetes.pod.uid"]==$uid'
  }
  wait_for 180 'correct selector and toleration start a real CRI container' placement_running
  local before
  before="$(kubec get pod placement-positive -o jsonpath='{.status.containerStatuses[0].containerID}')"
  # NoSchedule does not evict running Pods, even if their original toleration
  # would not allow them to be scheduled again.
  placement_policy '{"labels":{"example.org/pool":"batch"},"taints":[{"key":"example.org/pool","value":"changed","effect":"NoSchedule"}]}'
  wait_for 30 'updated taint visible' placement_node changed
  sleep 2
  placement_running && [[ "$(kubec get pod placement-positive -o jsonpath='{.status.containerStatuses[0].containerID}')" == "$before" ]] || die 'NoSchedule incorrectly evicted bound Pod'
  kubec delete pod placement-wrong-label placement-wrong-taint placement-positive
  placement_clean() {
    cri pods -o json | jq -e '[.items[]?|select(.metadata.namespace=="default" and (.metadata.name|startswith("placement-")))]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.namespace"]=="default" and ((.labels["io.kubernetes.pod.name"] // "")|startswith("placement-")))]|length==0'
  }
  wait_for 60 'placement Pods fully removed from CRI' placement_clean
  placement_policy '{}'
  placement_cleared() {
    kubec get node bloodk8s -o json | jq -e '.spec.taints==[] and .spec.unschedulable==false and (.metadata.labels|has("example.org/pool")|not)'
  }
  wait_for 30 'placement policy explicitly cleared' placement_cleared
  rm "$state_dir/node-placement.json"
}
