#!/usr/bin/env bash
# Real API, no runtime: validate unsupported query flags, never report a fake log.
set -euo pipefail
work="${1:?state dir}"
k="${KUBECTL:-kubectl}"
kc(){ "$k" --request-timeout=15s "$@"; }
kc create namespace log-check
kc -n log-check create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pending-logs"},"spec":{"restartPolicy":"Never","containers":[{"name":"main","image":"busybox:1.36"}]}}
JSON
base="https://127.0.0.1:6443"
authcurl(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS "$@"; }
for suffix in 'tailLines=-1' 'tailLines=%2B1' 'tailLines=9223372036854775808' 'tailLines=1&tailLines=2' 'tailLines=' 'timestamps=maybe' 'timestamps=true&timestamps=false' 'follow=true' 'previous=true' 'sinceSeconds=1' 'sinceTime=2026-01-01T00%3A00%3A00Z' 'limitBytes=1' 'insecureSkipTLSVerifyBackend=true' 'stream=stdout'; do
  code="$(authcurl -o "$work/log-option-result.json" -w '%{http_code}' "$base/api/v1/namespaces/log-check/pods/pending-logs/log?$suffix")"
  [[ "$code" == 400 ]] || { echo "Unexpected HTTP $code for $suffix"; exit 1; }
  python3 - "$work/log-option-result.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert d["status"]=="Failure" and d["code"]==400
assert any(x in d["message"] for x in ("Invalid","Unsupported","Duplicate")),d
PY
done
code="$(authcurl -o "$work/log-option-result.json" -w '%{http_code}' "$base/api/v1/namespaces/log-check/pods/pending-logs/log?container=wrong")"
[[ "$code" == 400 ]]
grep -F 'Select an existing container' "$work/log-option-result.json"
code="$(authcurl -o "$work/log-option-result.json" -w '%{http_code}' "$base/api/v1/namespaces/log-check/pods/pending-logs/log?container=main&tailLines=0&timestamps=true&follow=false&previous=false")"
[[ "$code" == 400 ]]
grep -F 'Container log unavailable' "$work/log-option-result.json"
authcurl -f "$base/openapi/v2" | python3 -c 'import json,sys; p=json.load(sys.stdin)["paths"]["/api/v1/namespaces/{ns}/pods/{name}/log"]["get"]["parameters"]; d={x["name"]:x for x in p if x["in"]=="query"}; assert set(d)=={"container","tailLines","timestamps"} and d["tailLines"]["type"]=="integer" and d["timestamps"]["type"]=="boolean",d'
authcurl -fL "$base/openapi/v3/api/v1" | python3 -c 'import json,sys; p=json.load(sys.stdin)["paths"]["/api/v1/namespaces/{ns}/pods/{name}/log"]["get"]["parameters"]; d={x["name"]:x["schema"] for x in p if x["in"]=="query"}; assert d["tailLines"]=={"type":"integer","format":"int64","minimum":0} and d["timestamps"]=={"type":"boolean"},d'
kc -n log-check delete pod pending-logs --wait=false
kc delete namespace log-check --wait=false
echo 'PASS: native log query validation, missing runtime does not claim empty logs, OpenAPI v2/v3'
