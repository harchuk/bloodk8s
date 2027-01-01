#!/usr/bin/env bash
# Real native HTTPS identity lifecycle; integration harness owns test state.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
policy() { bash "$root/scripts/auth-readers.sh" "$@"; }
admin() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
client() { local name="$1"; shift; "$k" --kubeconfig "$work/$name-kubeconfig" --request-timeout=10s --cache-dir="$work/$name-cache" "$@"; }
export_client() { bash "$root/scripts/kubeconfig.sh" "$1" >"$work/$2-kubeconfig"; }
header() {
    local grant scope token
    grant="$(policy read "$1")"
    read -r scope token <<<"$grant"
    printf 'Authorization: Bearer %s\n' "$token" >"$work/$2-header"
}
code() { local key="$1"; shift; curl --cacert "$work/api.crt" --header "@$work/$key-header" --max-time 5 -sS -o "$work/credential-result" -w '%{http_code}' "$@"; }
deny_client() {
    if client "$@" >"$work/credential-error" 2>&1; then echo "Revoked kubeconfig succeeded" >&2; exit 1; fi
    grep -Eqi 'unauthorized|logged in|credentials' "$work/credential-error"
}
watch_pid=""
cleanup() { [[ -z "$watch_pid" ]] || { kill "$watch_pid" 2>/dev/null || true; wait "$watch_pid" 2>/dev/null || true; }; }
trap cleanup EXIT

# Static namespace reader: same principal and scope, old token revoked and
# existing watch terminated before the next event batch.
policy add rotating-reader default
export_client rotating-reader reader-old
header rotating-reader reader-old
client reader-old get pods -o name | grep -q pod/
curl --cacert "$work/api.crt" --header "@$work/reader-old-header" --no-buffer --max-time 20 -fsS "$base/api/v1/namespaces/default/pods?watch=true&timeoutSeconds=60" >"$work/rotated-watch" &
watch_pid=$!
for _ in $(seq 1 50); do
    if grep -q '"type":"ADDED"' "$work/rotated-watch"; then break; fi
    sleep 0.1
done
grep -q '"type":"ADDED"' "$work/rotated-watch"
policy rotate rotating-reader
[[ "$(policy status rotating-reader)" == 'rotating-reader scope=default expiry=0 active' ]]
[[ "$(code reader-old "$base/api")" == 401 ]]
deny_client reader-old get --raw /api
export_client rotating-reader reader-new
header rotating-reader reader-new
client reader-new get pods -o name | grep -q pod/
[[ "$(code reader-new "$base/api/v1/nodes")" == 403 ]]
for _ in $(seq 1 50); do
    if grep -q '"type":"ERROR"' "$work/rotated-watch"; then break; fi
    sleep 0.1
done
python3 - "$work/rotated-watch" <<'PY'
import json,sys
rows=[json.loads(x) for x in open(sys.argv[1]) if x.strip()]
assert rows[-1]["type"]=="ERROR" and rows[-1]["object"]["code"]==401, "revoked watch did not terminate"
PY
wait "$watch_pid"
watch_pid=""
policy remove rotating-reader

# RBAC identity retains its binding and expiry across token rotation.
policy add-rbac rotating-rbac 120
admin create role rotate-role --verb=get,list --resource=pods -n default
admin create rolebinding rotate-role --role=rotate-role --user=rotating-rbac -n default
uid="$(admin get rolebinding rotate-role -n default -o jsonpath='{.metadata.uid}')"
before="$(policy status rotating-rbac)"
export_client rotating-rbac rbac-old
header rotating-rbac rbac-old
client rbac-old get pods -o name | grep -q pod/
policy rotate rotating-rbac
[[ "$before" == "$(policy status rotating-rbac)" ]]
[[ "$uid" == "$(admin get rolebinding rotate-role -n default -o jsonpath='{.metadata.uid}')" ]]
[[ "$(code rbac-old "$base/api")" == 401 ]]
deny_client rbac-old get --raw /api
export_client rotating-rbac rbac-new
header rotating-rbac rbac-new
client rbac-new get pods -o name | grep -q pod/
[[ "$(code rbac-new "$base/api/v1/nodes")" == 403 ]]
admin delete rolebinding rotate-role -n default
admin delete role rotate-role -n default
policy remove rotating-rbac

# Monitoring identity has the same narrow scope after rotation.
policy add-metrics rotating-monitor 120
header rotating-monitor monitor-old
[[ "$(code monitor-old "$base/metrics")" == 200 ]]
policy rotate rotating-monitor
header rotating-monitor monitor-new
[[ "$(code monitor-old "$base/metrics")" == 401 ]]
[[ "$(code monitor-new "$base/metrics")" == 200 ]]
[[ "$(code monitor-new "$base/api")" == 403 ]]
policy remove rotating-monitor

# Actual wall-clock expiry and explicit renewal. Existing credential cannot
# be exported after expiry, and old token never becomes valid on renewal.
policy add-metrics expiring-monitor 6
header expiring-monitor expiring-old
[[ "$(code expiring-old "$base/metrics")" == 200 ]]
expiry="$(policy status expiring-monitor | sed -nE 's/.*expiry=([0-9]+) .*/\1/p')"
[[ "$expiry" =~ ^[0-9]+$ ]]
for _ in $(seq 1 80); do
    if (( $(date +%s) >= expiry )); then break; fi
    sleep 0.1
done
[[ "$(code expiring-old "$base/metrics")" == 401 ]]
if policy metrics-token expiring-monitor >/dev/null 2>&1; then exit 1; fi
if policy rotate expiring-monitor >/dev/null 2>&1; then exit 1; fi
policy rotate expiring-monitor 60
header expiring-monitor expiring-new
[[ "$(code expiring-old "$base/metrics")" == 401 ]]
[[ "$(code expiring-new "$base/metrics")" == 200 ]]
policy remove expiring-monitor
admin get --raw /api >/dev/null
[[ "$(stat -c '%a' "$work/auth.readers")" == 600 ]]
echo "PASS: real TLS reader/RBAC/metrics token rotation, retained binding/scope/expiry, active watch revocation and actual wall-clock expiry/renewal"
