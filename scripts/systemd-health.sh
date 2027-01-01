#!/usr/bin/env bash
# No mutations. TLS pinning and loopback-only request; never expose a token in argv.
set +x
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
curl_flags=(--silent --show-error --fail --noproxy '*' --proto '=https' --connect-timeout 2 --max-time 3 --cacert "$state/api.crt")
live() { curl "${curl_flags[@]}" https://127.0.0.1:6443/livez >/dev/null; }
wait_live() {
    local deadline=$((SECONDS+240))
    while (( SECONDS < deadline )); do
        if [[ -r "$state/api.crt" ]] && live 2>/dev/null; then
            echo "Bloodk8s HTTPS liveness verified"
            return 0
        fi
        sleep 1
    done
    echo "Bloodk8s HTTPS liveness did not become available" >&2
    return 1
}
ready() {
    # Explicitly read from the protected token file; never pass token as an
    # argument to curl or write a temporary credential to disk.
    local token
    token="$(bash "$root/scripts/auth-token.sh" read)" || return 1
    printf 'Authorization: Bearer %s\n' "$token" |
        curl "${curl_flags[@]}" --header @- https://127.0.0.1:6443/readyz >/dev/null || return 1
    bash "$root/scripts/setup-runtime.sh" cri-check || { echo "Dedicated CRI not ready" >&2; return 1; }
    bash "$root/scripts/setup-runtime.sh" dns-check || { echo "Cluster DNS not ready" >&2; return 1; }
    echo "Bloodk8s HTTPS readiness, dedicated CRI and cluster DNS verified"
}
case "${1:-}" in
    live) [[ $# == 1 ]] && live ;;
    wait-live) [[ $# == 1 ]] && wait_live ;;
    ready) [[ $# == 1 ]] && ready ;;
    *) echo "Usage: $0 live|wait-live|ready" >&2; exit 2 ;;
esac
