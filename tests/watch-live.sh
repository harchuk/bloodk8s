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
assert all(x['object']['metadata']['name']=='selectordemo' and x['object']['metadata']['labels']=={'suite':'blue','kubernetes.io/metadata.name':'selectordemo'} for x in events),events
rv=[int(x['object']['metadata']['resourceVersion']) for x in events]
assert int(sys.argv[1])<rv[0]<rv[1],rv
print('PASS: set/existence selector watch entry and exit', [(x['type'], x['object']['metadata']['resourceVersion']) for x in events])
PYTEST

# Legacy RV=0 sends initial matching objects, then a truthful progress
# bookmark; no WatchList-specific initial-events-end annotation is fabricated.
authcurl -fsS --max-time 3 -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"bookmarkdemo","labels":{"suite":"bookmark"}}}' "$base/api/v1/namespaces" >/dev/null
authcurl --no-buffer --max-time 8 -fsS "$base/api/v1/namespaces?watch=true&resourceVersion=0&allowWatchBookmarks=true&timeoutSeconds=4&labelSelector=suite%3Dbookmark" >bookmark-watch.jsonl &
watch=$!
for i in {1..25}; do
  if grep -q '"type":"BOOKMARK"' bookmark-watch.jsonl; then break; fi
  sleep .1
done
grep -q '"type":"BOOKMARK"' bookmark-watch.jsonl
kill -0 "$watch"
authcurl -fsS --max-time 3 -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"labels":{"extra":"observed"}}}' "$base/api/v1/namespaces/bookmarkdemo" >/dev/null
wait "$watch"
watch=''
python3 - <<'PY'
import json
e=[json.loads(line) for line in open('bookmark-watch.jsonl')]
assert [x['type'] for x in e]==['ADDED','BOOKMARK','MODIFIED','BOOKMARK'],e
assert e[0]['object']['metadata']['name']=='bookmarkdemo'
assert e[2]['object']['metadata']['labels']['extra']=='observed'
for i in (1,3):
    o=e[i]['object']
    assert o['apiVersion']=='v1' and o['kind']=='Namespace',o
    assert set(o['metadata'])=={'resourceVersion'},o
    assert int(o['metadata']['resourceVersion'])>=int(e[i-1]['object']['metadata']['resourceVersion']),e
assert int(e[3]['object']['metadata']['resourceVersion'])>int(e[1]['object']['metadata']['resourceVersion']),e
print('PASS: initial matching state, truthful bookmarks, then actual changes')
PY
authcurl -fsS --max-time 3 -X DELETE "$base/api/v1/namespaces/bookmarkdemo" >/dev/null

# Strict query parsing: no duplicate, signed, overflowing, empty or otherwise
# malformed timeout; invalid bookmark flags cannot silently change semantics.
for args in 'timeoutSeconds=-1' 'timeoutSeconds=%2B1' 'timeoutSeconds=18446744073709551616' 'timeoutSeconds=' 'timeoutSeconds=1&timeoutSeconds=2' 'resourceVersion=%2B1' 'resourceVersion=1&resourceVersion=2' 'allowWatchBookmarks=maybe' 'allowWatchBookmarks=true&allowWatchBookmarks=false' 'sendInitialEvents=true' 'limit=1'; do
  code="$(authcurl -sS --max-time 3 -o invalid.json -w '%{http_code}' "$base/api/v1/namespaces?watch=true&$args")"
  [[ "$code" == 400 ]] || { cat invalid.json; echo "Unexpected $code: $args"; exit 1; }
done
nowrv="$(authcurl -fsS "$base/api/v1/namespaces" | python3 -c 'import sys,json;print(json.load(sys.stdin)["metadata"]["resourceVersion"])')"
elapsed="$(authcurl -sS --max-time 4 -o timed.jsonl -w '%{time_total}' "$base/api/v1/namespaces?watch=true&resourceVersion=$nowrv&timeoutSeconds=1")"
python3 - "$elapsed" <<'PY'
import sys
t=float(sys.argv[1]); assert .8<=t<3.0,t
print('PASS: absolute timeoutSeconds=1 closed in',t,'seconds')
PY
# More than maximum 32 sequential cancellations must not exhaust watch slots.
for i in {1..34}; do
  curl --cacert "$tmp/api.crt" --header "@$tmp/auth-header" --no-buffer --max-time 5 -fsS "$base/api/v1/namespaces?watch=true&resourceVersion=$nowrv&allowWatchBookmarks=true&timeoutSeconds=600" >cancel-watch.jsonl &
  watch=$!
  for retry in {1..40}; do
    if grep -q '"type":"BOOKMARK"' cancel-watch.jsonl; then break; fi
    sleep .1
  done
  grep -q '"type":"BOOKMARK"' cancel-watch.jsonl
  kill -0 "$watch"
  # Kill the actual curl PID, not a wrapper subshell, after stream admission.
  kill "$watch"
  wait "$watch" 2>/dev/null || true
  watch=''
done
[[ "$(authcurl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$base/api/v1/namespaces?watch=true&resourceVersion=$nowrv&timeoutSeconds=1")" == 200 ]]
echo 'PASS: disconnected clients release bounded watch slots'

# Compact-history fixture loaded offline into this isolated test state only:
# preserve the actual current objects, use a deterministic non-runtime
# ADDED/DELETED history to represent an already-compacted journal. This tests
# the native API's 410 boundary and relist using a legitimate envelope,
# without thousands of slow fsyncs or claiming an actual cluster deployment.
kill "$server"
wait "$server" 2>/dev/null || true
python3 - <<'PY'
import hashlib,json,pathlib
p=pathlib.Path("cluster.json")
envelope=json.loads(p.read_text())
s=json.loads(envelope["payload"])
begin=s["revision"]
events=[]
for i in range(2048):
    rv=begin+i+1
    uid=f"watch-fixture-{begin+i//2}"
    name="compaction-fixture"
    obj={"apiVersion":"v1","kind":"Namespace","metadata":{"name":name,"uid":uid,"resourceVersion":str(rv)}}
    record={"kind":"namespaces","namespace_":"","name":name,"value":obj}
    event={"revision":rv,"action":"ADDED" if i%2==0 else "DELETED","record":record,"previous":None}
    # A deletion retains the preceding object with the same UID and its
    # original revision, exactly as Store.append does for real mutations.
    if i%2:
        event["previous"]={"kind":"namespaces","namespace_":"","name":name,"value":{"apiVersion":"v1","kind":"Namespace","metadata":{"name":name,"uid":uid,"resourceVersion":str(rv-1)}}}
    events.append(event)
s["events"]=events
s["revision"]=begin+2048
payload=json.dumps(s,separators=(",",":"))
envelope={"format":"bloodk8s-snapshot-v2","sha256":hashlib.sha256(payload.encode()).hexdigest(),"payload":payload}
p.write_text(json.dumps(envelope,separators=(",",":")))
PY
# Validate the offline fixture against the same native decoder before restart.
"$root/bin/bloodk8s" --check-local-encryption-source
env PATH=/usr/bin:/bin bash "$root/scripts/serve-api.sh" "$root/bin/bloodk8s" "$root/bin/blood-tls" >>server.log 2>&1 &
server=$!
for i in {1..80}; do
  kill -0 "$server" || { cat server.log >&2; exit 1; }
  if curl --cacert "$tmp/api.crt" -fsS --max-time 1 "$base/healthz" >/dev/null 2>&1; then break; fi
  sleep .1
done
[[ "$(authcurl -sS --max-time 4 -o expired.json -w '%{http_code}' "$base/api/v1/namespaces?watch=true&resourceVersion=1&allowWatchBookmarks=true&timeoutSeconds=1")" == 410 ]]
python3 - <<'PY'
import json
d=json.load(open("expired.json"))
assert d["kind"]=="Status" and d["code"]==410 and d["reason"]=="Expired",d
PY
nowrv="$(authcurl -fsS "$base/api/v1/namespaces" | python3 -c 'import sys,json;print(json.load(sys.stdin)["metadata"]["resourceVersion"])')"
authcurl --no-buffer --max-time 8 -fsS "$base/api/v1/namespaces?watch=true&resourceVersion=$nowrv&timeoutSeconds=3&labelSelector=suite%3Drelist" >relist-watch.jsonl &
watch=$!
sleep .3
authcurl -fsS --max-time 3 -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"relistdemo","labels":{"suite":"relist"}}}' "$base/api/v1/namespaces" >/dev/null
wait "$watch"
watch=''
python3 - "$nowrv" <<'PY'
import json,sys
e=[json.loads(line) for line in open('relist-watch.jsonl')]
assert len(e)==1 and e[0]['type']=='ADDED' and e[0]['object']['metadata']['name']=='relistdemo',e
assert int(e[0]['object']['metadata']['resourceVersion'])>int(sys.argv[1]),e
print('PASS: compacted cursor returns HTTP410; real LIST and rewatch deliver new committed event')
PY
