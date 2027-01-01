#!/usr/bin/env bash
# Actual native HTTPS and pinned kubectl. Runtime is intentionally absent.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state=${1:?test state required}
phase=${2:-initial}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" && -d "$state" ]]
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
[[ "$(kc config view -o jsonpath='{.clusters[0].cluster.server}')" == https://127.0.0.1:6443 ]]
ns=job-api
wait_count() {
  local desired="$1"
  for _ in $(seq 1 40); do
    if kc get pods -n "$ns" -l job-name=bounded -o json | python3 -c 'import json,sys; v=json.load(sys.stdin)["items"]; assert len(v)==int(sys.argv[1]); assert all(p["status"]["phase"]=="Pending" for p in v)' "$desired" 2>/dev/null; then return; fi
    sleep .25
  done
  return 1
}
if [[ "$phase" == after-restart ]]; then
  wait_count 1
  kc get job bounded -n "$ns" -o json >"$state/job-after.json"
  python3 - "$state" <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1]); a=json.loads((d/"job-before.json").read_text()); b=json.loads((d/"job-after.json").read_text()); assert a==b
PY
  kc delete job bounded -n "$ns" --wait=false
  wait_count 0
  kc delete namespace "$ns" --wait=false
  echo 'PASS: Job persists unchanged across real API restart; cascade deletion'
  exit
fi
[[ "$phase" == initial ]]
kc api-resources --api-group=batch -o name | grep -Fx jobs.batch
kc get --raw /openapi/v3/apis/batch/v1 | python3 -c 'import sys,json; v=json.load(sys.stdin); assert "/apis/batch/v1/namespaces/{ns}/jobs" in v["paths"]; assert "io.bloodk8s.Job" in v["components"]["schemas"]'
kc explain job.spec.completions --output=plaintext-openapiv2 | grep -F completions
kc create namespace "$ns"
kc create job cli-job -n "$ns" --image=busybox:1.36.1 -- /bin/sh -c 'echo job'
kc delete job cli-job -n "$ns" --wait=false
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"bounded"},"spec":{"completions":3,"parallelism":2,"backoffLimit":0,"template":{"metadata":{"labels":{"app":"worker"}},"spec":{"restartPolicy":"Never","containers":[{"name":"probe","image":"busybox","command":["true"]}]}}}}
JSON
wait_count 2
job="$(kc get job bounded -n "$ns" -o json)"
job_uid="$(python3 -c 'import sys,json; print(json.load(sys.stdin)["metadata"]["uid"])' <<<"$job")"
kc get pods -n "$ns" -l job-name=bounded -o json | python3 -c 'import json,sys; p=json.load(sys.stdin)["items"]; assert all(v["metadata"]["labels"]["batch.kubernetes.io/controller-uid"]==sys.argv[1] and v["metadata"]["ownerReferences"][0]=={"apiVersion":"batch/v1","kind":"Job","name":"bounded","uid":sys.argv[1],"controller":True} for v in p)' "$job_uid"
python3 -c 'import sys,json; j=json.load(sys.stdin); assert j["spec"]["selector"]["matchLabels"]["batch.kubernetes.io/controller-uid"]==sys.argv[1]; assert j["status"]["succeeded"]==j["status"]["failed"]==0 and j["status"]["active"]==2' "$job_uid" <<<"$job"
kc get jobs -n "$ns" | grep -E 'bounded[[:space:]]+0/3'
lost="$(kc get pods -n "$ns" -l job-name=bounded -o jsonpath='{.items[0].metadata.name}')"
kc delete pod "$lost" -n "$ns" --wait=false
wait_count 2
if kc get pod "$lost" -n "$ns" >/dev/null 2>&1; then echo 'Deleted Job Pod reused' >&2; exit 1; fi
rv="$(kc get job bounded -n "$ns" -o jsonpath='{.metadata.resourceVersion}')"
kc patch job bounded -n "$ns" --type=merge -p '{"spec":{"parallelism":0}}'
wait_count 0
curl --cacert "$state/api.crt" --header "@$state/auth-header" -fsS --max-time 5 "https://127.0.0.1:6443/apis/batch/v1/namespaces/$ns/jobs?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$state/job-watch.jsonl"
python3 - "$state/job-watch.jsonl" <<'PY'
import json,sys
assert any(e["type"]=="MODIFIED" and e["object"]["spec"]["parallelism"]==0 for e in map(json.loads,open(sys.argv[1])))
PY
kc patch job bounded -n "$ns" --type=merge -p '{"spec":{"parallelism":1}}'
wait_count 1
reject() {
  if "$@" >"$state/job-reject.log" 2>&1; then echo 'Invalid Job operation accepted' >&2; return 1; fi
  grep -Eq 'Unsupported or invalid field in object|Job spec immutable|Job selector and controller labels|Runtime status is server-owned|Namespace not empty' "$state/job-reject.log"
}
reject kc patch job bounded -n "$ns" --type=merge -p '{"spec":{"parallelism":17}}'
reject kc patch job bounded -n "$ns" --type=merge -p '{"spec":{"completions":20}}'
reject kc patch job bounded -n "$ns" --type=merge -p '{"status":{"succeeded":3}}'
reject kc patch job bounded -n "$ns" --type=merge -p '{"spec":{"completionMode":"Indexed"}}'
reject kc patch job bounded -n "$ns" --type=merge -p '{"spec":{"template":{"spec":{"restartPolicy":"Always"}}}}'
reject kc delete namespace "$ns" --wait=false
# Explicit batch RBAC grant, no cluster-wide or cross-namespace grant.
bash "$root/scripts/auth-readers.sh" add-rbac job-reader
bash "$root/scripts/kubeconfig.sh" job-reader >"$state/job-reader-kubeconfig"
reader() { "$k" --kubeconfig "$state/job-reader-kubeconfig" --request-timeout=10s --cache-dir="$state/job-reader-cache" "$@"; }
denied() { if reader "$@" >"$state/job-denied.log" 2>&1; then echo 'Job RBAC unexpectedly allowed' >&2; return 1; fi; grep -qi forbidden "$state/job-denied.log"; }
denied get job bounded -n "$ns"
kc create role job-get -n "$ns" --verb=get --resource=jobs.batch
kc create rolebinding job-get -n "$ns" --role=job-get --user=job-reader
reader get job bounded -n "$ns" -o name | grep -Fx job.batch/bounded
denied get job bounded -n default
denied get jobs -n "$ns"
kc delete rolebinding job-get -n "$ns"
kc delete role job-get -n "$ns"
bash "$root/scripts/auth-readers.sh" remove job-reader
kc get job bounded -n "$ns" -o json >"$state/job-before.json"
echo 'PASS: real kubectl Job discovery/OpenAPI v2+v3, Pending ownership, bounded parallelism, pause/resume, watch and RBAC'
