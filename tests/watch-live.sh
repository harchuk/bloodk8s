#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
# API and watch transport integration only — no CRI or networking claims.
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]] || { echo "Dedicated CRI socket exists; refusing isolated test" >&2; exit 1; }
umask 077
if (echo >/dev/tcp/127.0.0.1/8080) >/dev/null 2>&1 || (echo >/dev/tcp/127.0.0.1/6443) >/dev/null 2>&1; then
  echo "Port 8080 already occupied; isolated watch integration refused" >&2; exit 1
fi
[[ -x "$root/bin/bloodk8s" && -x "$root/bin/blood-tls" ]] || { echo "Build bloodk8s first" >&2; exit 1; }
tmp="$(mktemp -d /tmp/blood-watch-live.XXXXXX)"
echo "test directory $tmp"
cd "$tmp"
export BLOODK8S_STATE_DIR="$tmp"
bash "$root/scripts/api-tls.sh"
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-token.sh" read)" >auth-header
authcurl() { curl --cacert "$tmp/api.crt" --header "@$tmp/auth-header" "$@"; }
unset BLOODK8S_NETWORK_SYNC
# No live CRI & no network helper; only API/store/Watch paths are exercised.
env PATH=/usr/bin:/bin bash "$root/scripts/serve-api.sh" "$root/bin/bloodk8s" "$root/bin/blood-tls" >server.log 2>&1 &
server=$!
watch=''
cleanup() {
  rc=$?
  trap - EXIT
  if [[ -n "$watch" ]]; then kill "$watch" 2>/dev/null || true; wait "$watch" 2>/dev/null || true; fi
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  if [[ "$rc" == 0 ]]; then
    cd /tmp
    rm -rf -- "$tmp"
  else
    echo "Watch integration failed; diagnostics retained at $tmp" >&2
    cat "$tmp/server.log" >&2 || true
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
base=https://127.0.0.1:6443
for i in {1..50}; do
  kill -0 "$server" || { cat server.log >&2; exit 1; }
  if curl --cacert "$tmp/api.crt" -fsS --max-time 1 "$base/healthz" >/dev/null 2>&1; then break; fi
  sleep .1
done
[[ "$(authcurl -sS --max-time 2 -o ready.json -w '%{http_code}' "$base/readyz")" == 503 ]] || { echo "Expected NotReady where CRI is unavailable" >&2; exit 1; }
authcurl -fsS --max-time 2 "$base/api/v1/namespaces" >list.json
rv="$(python3 -c 'import json;print(json.load(open("list.json"))["metadata"]["resourceVersion"])')"
echo "list RV $rv"
authcurl --no-buffer --max-time 12 -fsS "$base/api/v1/namespaces?watch=true&resourceVersion=$rv&timeoutSeconds=8" >watch.jsonl &
watch=$!
sleep .4
kill -0 "$watch"
authcurl -fsS --max-time 3 -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"watchdemo","labels":{"suite":"watch"}}}' "$base/api/v1/namespaces" >create.json
for i in {1..40}; do
  if grep -q '"type":"ADDED"' watch.jsonl; then break; fi
  sleep .1
done
grep -q '"type":"ADDED"' watch.jsonl
kill -0 "$watch"  # event arrived while stream remained open.
authcurl -fsS --max-time 3 "$base/api/v1/namespaces/watchdemo" >/dev/null
authcurl -fsS --max-time 3 -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"labels":{"suite":"modified"}}}' "$base/api/v1/namespaces/watchdemo" >/dev/null
for i in {1..30}; do
  if grep -q '"type":"MODIFIED"' watch.jsonl; then break; fi
  sleep .1
done
grep -q '"type":"MODIFIED"' watch.jsonl
authcurl -fsS --max-time 3 -X DELETE "$base/api/v1/namespaces/watchdemo" >/dev/null
for i in {1..30}; do
  if grep -q '"type":"DELETED"' watch.jsonl; then break; fi
  sleep .1
done
grep -q '"type":"DELETED"' watch.jsonl
kill -0 "$watch"
wait "$watch"
watch=''
python3 - "$rv" <<'PY'
import json,sys
events=[json.loads(line) for line in open('watch.jsonl')]
assert [x['type'] for x in events]==['ADDED','MODIFIED','DELETED'],events
assert all(x['object']['metadata']['name']=='watchdemo' for x in events)
rv=[int(x['object']['metadata']['resourceVersion']) for x in events]
assert int(sys.argv[1])<rv[0]<rv[1]<rv[2],rv
print('PASS: live HTTP chunk stream delivered', [(x['type'],x['object']['metadata']['resourceVersion']) for x in events], 'with responsive concurrent CRUD')
PY
cat watch.jsonl

# A live filtered watch must emit selector entry/exit as ADDED/DELETED,
# and must not expose objects which never matched the filter.
authcurl -fsS --max-time 3 -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"selectordemo","labels":{"suite":"other"}}}' "$base/api/v1/namespaces" >/dev/null
authcurl -fsS --max-time 2 "$base/api/v1/namespaces" >list.json
rv="$(python3 -c 'import json;print(json.load(open("list.json"))["metadata"]["resourceVersion"])')"
authcurl --no-buffer --max-time 10 -fsS --get --data-urlencode "watch=true" --data-urlencode "resourceVersion=$rv" --data-urlencode "timeoutSeconds=6" --data-urlencode 'labelSelector=suite in (blue,green),!excluded' "$base/api/v1/namespaces" >selector-watch.jsonl &
watch=$!
sleep .4
kill -0 "$watch"
authcurl -fsS --max-time 3 -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"labels":{"suite":"blue"}}}' "$base/api/v1/namespaces/selectordemo" >/dev/null
for i in {1..30}; do
  if grep -q '"type":"ADDED"' selector-watch.jsonl; then break; fi
  sleep .1
done
grep -q '"type":"ADDED"' selector-watch.jsonl
authcurl -fsS --max-time 3 -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"labels":{"excluded":""}}}' "$base/api/v1/namespaces/selectordemo" >/dev/null
for i in {1..30}; do
  if grep -q '"type":"DELETED"' selector-watch.jsonl; then break; fi
  sleep .1
done
grep -q '"type":"DELETED"' selector-watch.jsonl
authcurl -fsS --max-time 3 -X DELETE "$base/api/v1/namespaces/selectordemo" >/dev/null
wait "$watch"
watch=''
python3 - "$rv" <<'PYTEST'
import json,sys
events=[json.loads(line) for line in open('selector-watch.jsonl')]
assert [x['type'] for x in events]==['ADDED','DELETED'],events
assert all(x['object']['metadata']['name']=='selectordemo' and x['object']['metadata']['labels']=={'suite':'blue'} for x in events),events
rv=[int(x['object']['metadata']['resourceVersion']) for x in events]
assert int(sys.argv[1])<rv[0]<rv[1],rv
print('PASS: set/existence selector watch entry and exit', [(x['type'], x['object']['metadata']['resourceVersion']) for x in events])
PYTEST
