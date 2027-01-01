#!/usr/bin/env bash
# Actual dedicated CRI-O/containerd-compatible CRI via rootful disposable suite.
# Synthetic test values are never printed or stored in Pod specs/diagnostics.
secret_env_e2e() {
  check 'Enable authenticated local storage for required Secret environment consumers'
  stop_server
  python3 scripts/storage-keys.py --state-dir "$state_dir" --binary "$PWD/bin/bloodk8s" activate-local
  start_server encrypted-secret-env
  kubec api-resources --cached=false >/dev/null
  kubec create namespace secret-env-other
  kubec -n secret-env-other create secret generic env-runtime --from-literal=required=synthetic-wrong-namespace --from-literal=empty=
  bash scripts/auth-readers.sh add-rbac secret-runtime-writer
  local writer_config="$state_dir/secret-runtime-writer-kubeconfig"
  bash scripts/kubeconfig.sh secret-runtime-writer >"$writer_config"
  chmod 600 "$writer_config"
  secret_writer() { kubectl --kubeconfig="$writer_config" --request-timeout=15s "$@"; }
  kubec create role env-pod-writer --verb=get,list,watch,create,patch,update,delete --resource=pods,deployments
  kubec create rolebinding env-pod-writer --role=env-pod-writer --user=secret-runtime-writer
  kubec create role env-secret-get --verb=get --resource=secrets
  kubec create rolebinding env-secret-get --role=env-secret-get --user=secret-runtime-writer
  # Actor has explicit namespace Secret GET, but required Secret is missing
  # locally (same name only in another namespace). No launch until correct data.
  secret_writer create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"secret-env-runtime"},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sleep","3600"],"env":[{"name":"REQUIRED","valueFrom":{"secretKeyRef":{"name":"env-runtime","key":"required"}}},{"name":"EMPTY","valueFrom":{"secretKeyRef":{"name":"env-runtime","key":"empty"}}}]}]}}
JSON
  secret_waiting() {
    kubec get pod secret-env-runtime -o json | jq -e '.spec.nodeName=="bloodk8s" and .status.phase=="Pending" and .status.containerStatuses[0].state.waiting.reason=="CreateContainerConfigError" and .status.containerStatuses[0].containerID==""' >/dev/null &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.name"]=="secret-env-runtime" and .labels["io.kubernetes.pod.namespace"]=="default")]|length==0' >/dev/null
  }
  wait_for 90 'missing local Secret fails closed despite same-named other namespace' secret_waiting
  kubec create secret generic env-runtime --from-literal=empty=
  wait_for 30 'missing required key fails closed (no real container)' secret_waiting
  kubec patch secret env-runtime --type merge -p '{"stringData":{"required":"synthetic-env-first"}}'
  local first_digest second_digest
  first_digest="$(printf %s synthetic-env-first | sha256sum | cut -d' ' -f1)"
  second_digest="$(printf %s synthetic-env-second | sha256sum | cut -d' ' -f1)"
  secret_env_matches() {
    local name="$1" digest="$2" pod cid
    pod="$(kubec get pod "$name" -o json)" || return 1
    jq -e '.status.phase=="Running" and .status.containerStatuses[0].ready==true' <<<"$pod" >/dev/null || return 1
    cid="$(jq -er '.status.containerStatuses[0].containerID|select(startswith("containerd://"))|ltrimstr("containerd://")' <<<"$pod")" || return 1
    # Inspect only state (not config/env); compare digest inside actual process,
    # not output values. Empty variable must exist, not merely be absent.
    cri inspect "$cid" | jq -e '.status.state=="CONTAINER_RUNNING"' >/dev/null &&
      cri exec --sync --timeout 10 "$cid" sh -c 'test "${EMPTY+x}" = x && test -z "$EMPTY" && test "$(printf %s "$REQUIRED" | sha256sum | cut -d" " -f1)" = "$1"' _ "$digest" >/dev/null 2>&1
  }
  wait_for 180 'actual CRI container receives Secret value and set-empty variable' secret_env_matches secret-env-runtime "$first_digest"
  local before
  before="$(kubec get pod secret-env-runtime -o jsonpath='{.status.containerStatuses[0].containerID}')"
  kubec patch secret env-runtime --type merge -p '{"stringData":{"required":"synthetic-env-second"}}'
  sleep 2
  [[ "$(kubec get pod secret-env-runtime -o jsonpath='{.status.containerStatuses[0].containerID}')" == "$before" ]] || die 'Secret edit restarted existing process'
  secret_env_matches secret-env-runtime "$first_digest" || die 'Existing process env unexpectedly changed'
  # Role revocation is observed at a real new runtime start, not just at REST.
  kubec delete rolebinding env-secret-get
  cri stop "${before#containerd://}"
  wait_for 120 'revoked creator cannot receive new Secret data on restart' secret_waiting
  kubec create rolebinding env-secret-get --role=env-secret-get --user=secret-runtime-writer
  secret_restarted() {
    [[ "$(kubec get pod secret-env-runtime -o jsonpath='{.status.containerStatuses[0].containerID}')" != "$before" ]] &&
      secret_env_matches secret-env-runtime "$second_digest"
  }
  wait_for 180 'restored get grant permits real replacement container with updated Secret' secret_restarted
  # Controlled Deployment creates a child Pod with namespace/actor provenance.
  secret_writer create -f - <<'JSON'
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"secret-env-controlled"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"secret-env-controlled"}},"template":{"metadata":{"labels":{"app":"secret-env-controlled"}},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sleep","3600"],"env":[{"name":"REQUIRED","valueFrom":{"secretKeyRef":{"name":"env-runtime","key":"required"}}},{"name":"EMPTY","valueFrom":{"secretKeyRef":{"name":"env-runtime","key":"empty"}}}]}]}}}}
JSON
  controlled_running() {
    local name
    name="$(kubec get pods -l app=secret-env-controlled -o json | jq -er '.items|select(length==1)|.[0].metadata.name')" || return 1
    [[ "$(kubec get pod "$name" -o jsonpath='{.metadata.annotations.bloodk8s\.io/secret-consumer}')" == v1:default:rbac:secret-runtime-writer ]] &&
      secret_env_matches "$name" "$second_digest"
  }
  wait_for 180 'actual controller-created Pod inherits approved actor and resolves Secret' controlled_running
  # A valid binary Secret containing NUL is not a legal process env value.
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Secret","metadata":{"name":"secret-env-binary"},"data":{"binary":"AAE="}}
JSON
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"secret-env-invalid"},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sleep","3600"],"env":[{"name":"BAD","valueFrom":{"secretKeyRef":{"name":"secret-env-binary","key":"binary"}}}]}]}}
JSON
  binary_waiting() {
    kubec get pod secret-env-invalid -o json | jq -e '.status.containerStatuses[0].state.waiting.reason=="CreateContainerConfigError" and .status.containerStatuses[0].containerID==""' >/dev/null &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.name"]=="secret-env-invalid")]|length==0' >/dev/null
  }
  wait_for 90 'binary NUL is rejected as env without creating a container' binary_waiting
  # No durable plaintext native request file or payload logs.
  [[ ! -e "$state_dir/cri-request.json" ]] || die 'CRI plaintext request file exists'
  python3 - "$state_dir" <<'PY'
import json,base64,sys
from pathlib import Path
state=Path(sys.argv[1]);raw=(state/'cluster.json').read_bytes();assert json.loads(raw)['format']=='bloodk8s-aead-v1'
for v in (b'synthetic-env-first',b'synthetic-env-second',b'synthetic-wrong-namespace'):
    assert v not in raw and base64.b64encode(v) not in raw
    for audit in state.glob('audit*jsonl'):
        assert v not in audit.read_bytes() and base64.b64encode(v) not in audit.read_bytes()
PY
  kubec delete deployment secret-env-controlled
  kubec delete pod secret-env-runtime secret-env-invalid --wait=false
  kubec delete secret env-runtime secret-env-binary
  kubec -n secret-env-other delete secret env-runtime
  kubec delete namespace secret-env-other --wait=false
  kubec delete rolebinding env-pod-writer env-secret-get
  kubec delete role env-pod-writer env-secret-get
  bash scripts/auth-readers.sh remove secret-runtime-writer
  rm -f "$writer_config"
  secret_env_clean() {
    cri pods -o json | jq -e '[.items[]?|select(.metadata.name|startswith("secret-env-"))]|length==0' >/dev/null &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.name"]|startswith("secret-env-"))]|length==0' >/dev/null
  }
  wait_for 120 'all actual Secret consumer runtime resources reclaimed' secret_env_clean
}
