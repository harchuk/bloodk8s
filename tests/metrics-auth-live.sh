#!/usr/bin/env bash
# Run against the private real TLS API created by integration-api.sh.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
name=metrics-scraper
admin() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
monitor() { "$k" --kubeconfig "$work/monitor-kubeconfig" --request-timeout=10s --cache-dir="$work/monitor-cache" "$@"; }
code() { curl --cacert "$work/api.crt" --header "@$work/monitor-header" --max-time 5 -sS -o "$work/monitor-result" -w '%{http_code}' "$@"; }
bash "$root/scripts/auth-readers.sh" add-metrics "$name"
bash "$root/scripts/auth-readers.sh" metrics-token "$name" >"$work/monitor-token"
printf 'Authorization: Bearer %s\n' "$(cat "$work/monitor-token")" >"$work/monitor-header"
bash "$root/scripts/kubeconfig.sh" "$name" >"$work/monitor-kubeconfig"
monitor get --raw /metrics | grep -F 'bloodk8s_store_revision '
monitor get --raw /metrics/ha | grep -F 'bloodk8s_ha_local_role{role="standalone"} 1'
# Monitor must not even discover the resource API or elevate via a matching
# RBAC User subject. Raw kubectl requests bypass client-side discovery.
admin create role monitor-no-elevation --verb=get,list --resource=pods -n default
admin create rolebinding monitor-no-elevation --role=monitor-no-elevation --user="$name" -n default
for path in /api /apis /api/v1 /version /openapi/v2 /readyz /api/v1/nodes /api/v1/namespaces /api/v1/namespaces/default/pods '/api/v1/namespaces/default/pods?watch=true' '/metrics?watch=1' '/metrics/ha?watch=1' /leaderz; do
    if monitor get --raw "$path" >"$work/monitor-error" 2>&1; then
        echo "Monitoring credential escaped scope: $path" >&2; exit 1
    fi
    grep -Eqi 'forbidden|Request outside assigned permissions' "$work/monitor-error"
    [[ "$(code "$base$path")" == 403 ]]
done
for verb in POST PUT PATCH DELETE; do
    [[ "$(code -X "$verb" "$base/metrics")" == 403 ]]
    [[ "$(code -X "$verb" "$base/metrics/ha")" == 403 ]]
done
[[ "$(code -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"denied-monitor"}}' "$base/api/v1/namespaces")" == 403 ]]
[[ "$(code http://127.0.0.1:8080/metrics)" == 200 ]]
[[ "$(code http://127.0.0.1:8080/api)" == 403 ]]
# Public static health is independent of any credential.
[[ "$(curl --cacert "$work/api.crt" -sS -o /dev/null -w '%{http_code}' "$base/healthz")" == 200 ]]
admin delete rolebinding monitor-no-elevation -n default
admin delete role monitor-no-elevation -n default
bash "$root/scripts/auth-readers.sh" remove "$name"
[[ "$(code "$base/metrics")" == 401 ]]
[[ "$(code "$base/metrics/ha")" == 401 ]]
if monitor get --raw /metrics >"$work/monitor-error" 2>&1; then exit 1; fi
admin get --raw /metrics | grep -F 'bloodk8s_store_revision '
echo "PASS: dedicated monitoring-only bearer, real kubectl and TLS scrape, denied discovery/resources/mutations/RBAC elevation, independent revocation"
