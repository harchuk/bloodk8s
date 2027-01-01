#!/usr/bin/env bash
# Real native HTTPS with actual process wall clock; no runtime configured.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state=${1:?test state required}
phase=${2:-initial}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" && -d "$state" ]]
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
[[ "$(kc config view -o jsonpath='{.clusters[0].cluster.server}')" == https://127.0.0.1:6443 ]]
ns=cron-api
if [[ "$phase" == after-restart ]]; then
  kc get cj clock -n "$ns" -o json >"$state/cron-after.json"
  python3 - "$state" <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1]); a=json.loads((d/"cron-before.json").read_text()); b=json.loads((d/"cron-after.json").read_text())
assert a==b, (a,b)
PY
  [[ "$(kc get jobs -n "$ns" -o json | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["items"]))')" == 1 ]]
  kc delete cronjob clock -n "$ns" --wait=false
  for _ in $(seq 1 40); do
    if kc get jobs,pods -n "$ns" -o json | python3 -c 'import sys,json; assert not json.load(sys.stdin)["items"]' 2>/dev/null; then
      kc delete namespace "$ns" --wait=false
      echo 'PASS: CronJob persisted across native restart; no duplicate and cascade cleanup'
      exit
    fi
    sleep .25
  done
  exit 1
fi
[[ "$phase" == initial ]]
kc api-resources --api-group=batch -o name | grep -Fx cronjobs.batch
kc get --raw /openapi/v3/apis/batch/v1 | python3 -c 'import sys,json; v=json.load(sys.stdin); assert "/apis/batch/v1/namespaces/{ns}/cronjobs" in v["paths"]; assert "io.bloodk8s.CronJob" in v["components"]["schemas"]'
kc explain cronjob.spec.schedule --output=plaintext-openapiv2 | grep -F schedule
kc create namespace "$ns"
# Standard kubectl CLI emits template metadata.name; the controller supplies
# the actual deterministic name instead.
kc create cronjob cli-cron -n "$ns" --image=busybox --schedule='0 0 1 1 *' -- /bin/sh -c 'echo cron'
kc delete cronjob cli-cron -n "$ns" --wait=false
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"clock"},"spec":{"schedule":"* * * * *","concurrencyPolicy":"Forbid","startingDeadlineSeconds":60,"jobTemplate":{"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"probe","image":"busybox","command":["true"]}]}}}}}}
JSON
# Wait for the next real minute, not a mocked time or manual status patch.
scheduled=false
for _ in $(seq 1 80); do
  kc get cj clock -n "$ns" -o json >"$state/cron-check.json"
  if python3 - "$state/cron-check.json" 2>/dev/null <<'PY'
import datetime,json,sys,time
j=json.load(open(sys.argv[1])); stamp=j.get("status",{}).get("lastScheduleTime"); assert stamp
d=datetime.datetime.fromisoformat(stamp.replace("Z","+00:00"))
assert d.second==0 and d.microsecond==0 and 0<=time.time()-d.timestamp()<90
assert len(j["status"]["active"])==1
PY
  then scheduled=true; break; fi
  sleep 1
done
[[ "$scheduled" == true ]]
kc get cronjob clock -n "$ns" | grep -E 'clock[[:space:]]+\* \* \* \* \*'
kc get jobs -n "$ns" -o json >"$state/cron-jobs.json"
python3 - "$state/cron-check.json" "$state/cron-jobs.json" <<'PY'
import json,sys,datetime
c=json.load(open(sys.argv[1])); jobs=json.load(open(sys.argv[2]))["items"]; assert len(jobs)==1
j=jobs[0]; d=datetime.datetime.fromisoformat(c["status"]["lastScheduleTime"].replace("Z","+00:00")); slot=int(d.timestamp())//60
assert j["metadata"]["name"]==f"clock-{slot}"
assert j["metadata"]["ownerReferences"]==[{"apiVersion":"batch/v1","kind":"CronJob","name":"clock","uid":c["metadata"]["uid"],"controller":True}]
assert c["status"]["active"][0]["uid"]==j["metadata"]["uid"]
assert j["metadata"]["uid"]!=c["metadata"]["uid"]
PY
# Watch commits actual API mutations; suspension doesn't stop a previously
# created Job but must prevent future schedules.
rv="$(kc get cj clock -n "$ns" -o jsonpath='{.metadata.resourceVersion}')"
kc patch cronjob clock -n "$ns" --type=merge -p '{"spec":{"suspend":true}}'
kc patch cronjob clock -n "$ns" --type=strategic -p '{"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"probe","image":"busybox:1.36.1"}]}}}}}}'
[[ "$(kc get cj clock -n "$ns" -o jsonpath='{.spec.jobTemplate.spec.template.spec.containers[0].image}')" == busybox:1.36.1 ]]
# Updating a CronJob template is prospective; it must not mutate an existing Job.
[[ "$(kc get jobs -n "$ns" -o jsonpath='{.items[0].spec.template.spec.containers[0].image}')" == busybox ]]
curl --cacert "$state/api.crt" --header "@$state/auth-header" -fsS --max-time 5 "https://127.0.0.1:6443/apis/batch/v1/namespaces/$ns/cronjobs?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$state/cron-watch.jsonl"
python3 - "$state/cron-watch.jsonl" <<'PY'
import sys,json
assert any(e["type"]=="MODIFIED" and e["object"]["spec"]["suspend"] for e in map(json.loads,open(sys.argv[1])))
PY
reject() {
  if "$@" >"$state/cron-reject" 2>&1; then echo 'Invalid CronJob operation accepted' >&2; return 1; fi
  grep -Eq 'Unsupported or invalid field in object|Runtime status is server-owned|Namespace not empty' "$state/cron-reject"
}
reject kc patch cj clock -n "$ns" --type=merge -p '{"spec":{"schedule":"* * * *"}}'
reject kc patch cj clock -n "$ns" --type=merge -p '{"spec":{"timeZone":"Europe/Moscow"}}'
reject kc patch cj clock -n "$ns" --type=merge -p '{"spec":{"concurrencyPolicy":"Replace"}}'
reject kc patch cj clock -n "$ns" --type=merge -p '{"spec":{"jobTemplate":{"spec":{"template":{"spec":{"restartPolicy":"Always"}}}}}}'
reject kc patch cj clock -n "$ns" --type=merge -p '{"status":{"lastScheduleTime":"2027-01-01T00:00:00Z"}}'
reject kc delete namespace "$ns" --wait=false
[[ "$(curl --cacert "$state/api.crt" --header "@$state/auth-header" -sS -o /dev/null -w '%{http_code}' "https://127.0.0.1:6443/apis/batch/v1/namespaces/$ns/cronaccounts")" == 404 ]]
bash "$root/scripts/auth-readers.sh" add-rbac cron-reader
bash "$root/scripts/kubeconfig.sh" cron-reader >"$state/cron-reader-kubeconfig"
reader() { "$k" --kubeconfig "$state/cron-reader-kubeconfig" --request-timeout=10s --cache-dir="$state/cron-reader-cache" "$@"; }
denied() { if reader "$@" >"$state/cron-denied" 2>&1; then return 1; fi; grep -qi forbidden "$state/cron-denied"; }
denied get cj clock -n "$ns"
kc create role cron-get -n "$ns" --verb=get --resource=cronjobs.batch
kc create rolebinding cron-get -n "$ns" --role=cron-get --user=cron-reader
reader get cj clock -n "$ns" -o name | grep -Fx cronjob.batch/clock
denied get cj clock -n default
denied get cj -n "$ns"
kc delete rolebinding cron-get -n "$ns"
kc delete role cron-get -n "$ns"
bash "$root/scripts/auth-readers.sh" remove cron-reader
# Give the controller a tick to persist prospective generation changes.
sleep 2
kc get cj clock -n "$ns" -o json >"$state/cron-before.json"
echo 'PASS: native CronJob discovery, actual wall-clock scheduling, deterministic UID-owned Job, watch, strict admission and RBAC'
