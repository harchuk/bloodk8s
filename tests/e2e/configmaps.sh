#!/usr/bin/env bash
# Run against actual containerd via the privileged suite.
configmaps_e2e() {
  check 'ConfigMap env required / optional / empty, namespace scope and real CRI restart'
  kubec create namespace cm-runtime-other
  kubec -n cm-runtime-other create cm runtime-config --from-literal=key=wrong
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"cm-runtime"},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","if [ \"$CM_REQUIRED\" = first ] || [ \"$CM_REQUIRED\" = second ]; then test \"${CM_EMPTY+x}\" = x && test -z \"$CM_EMPTY\" && test -z \"${CM_MISSING_KEY+x}\" && test -z \"${CM_MISSING_MAP+x}\" && test \"$CM_LITERAL\" = literal || exit 2; echo \"config-verified:$CM_REQUIRED\"; exec sleep 3600; else exit 3; fi"],"env":[{"name":"CM_REQUIRED","valueFrom":{"configMapKeyRef":{"name":"runtime-config","key":"key"}}},{"name":"CM_EMPTY","valueFrom":{"configMapKeyRef":{"name":"runtime-config","key":"empty"}}},{"name":"CM_MISSING_KEY","valueFrom":{"configMapKeyRef":{"name":"runtime-config","key":"absent","optional":true}}},{"name":"CM_MISSING_MAP","valueFrom":{"configMapKeyRef":{"name":"no-such-map","key":"key","optional":true}}},{"name":"CM_LITERAL","value":"literal"}]}]}}
JSON
  config_waiting() {
    kubec get pod cm-runtime -o json | jq -e '.spec.nodeName=="bloodk8s" and .status.phase=="Pending" and .status.containerStatuses[0].state.waiting.reason=="CreateContainerConfigError" and .status.containerStatuses[0].containerID==""' &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.name"]=="cm-runtime" and .labels["io.kubernetes.pod.namespace"]=="default")]|length==0'
  }
  wait_for 90 'required ConfigMap missing locally (same name exists only in other namespace)' config_waiting
  kubec create cm runtime-config --from-literal=empty=
  wait_for 30 'required key still absent; no CRI create' config_waiting
  kubec patch cm runtime-config --type=merge -p '{"data":{"key":"first"}}'
  config_running() {
    local expected="$1" pod cid
    pod="$(kubec get pod cm-runtime -o json)" || return 1
    jq -e '.status.phase=="Running" and .status.containerStatuses[0].ready==true' <<<"$pod" || return 1
    cid="$(jq -er '.status.containerStatuses[0].containerID|select(startswith("containerd://"))|ltrimstr("containerd://")' <<<"$pod")" || return 1
    cri inspect "$cid" | jq -e '.status.state=="CONTAINER_RUNNING"' &&
      cri logs "$cid" 2>/dev/null | grep -Fx "config-verified:$expected" &&
      kubec logs cm-runtime | grep -Fx "config-verified:$expected"
  }
  wait_for 180 'real container gets required, optional and explicit empty env semantics' config_running first
  local before
  before="$(kubec get pod cm-runtime -o jsonpath='{.status.containerStatuses[0].containerID}')"
  kubec patch cm runtime-config --type=merge -p '{"data":{"key":"second"}}'
  sleep 3
  [[ "$(kubec get pod cm-runtime -o jsonpath='{.status.containerStatuses[0].containerID}')" == "$before" ]] || die 'ConfigMap modification restarted running container'
  config_running first
  cri stop "${before#containerd://}"
  config_restarted() {
    [[ "$(kubec get pod cm-runtime -o jsonpath='{.status.containerStatuses[0].containerID}')" != "$before" ]] && config_running second
  }
  wait_for 180 'replacement container reads updated ConfigMap through native resolution' config_restarted
  kubec delete pod cm-runtime
  kubec delete cm runtime-config
  kubec -n cm-runtime-other delete cm runtime-config
  kubec delete namespace cm-runtime-other --wait=false
  config_clean() {
    cri pods -o json | jq -e '[.items[]?|select(.metadata.name=="cm-runtime" and .metadata.namespace=="default")]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.name"]=="cm-runtime" and .labels["io.kubernetes.pod.namespace"]=="default")]|length==0'
  }
  wait_for 60 'ConfigMap test leaves no runtime resources' config_clean
}
