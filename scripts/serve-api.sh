#!/usr/bin/env bash
# Supervise the local TLS adapter alongside the native Blood API. run.sh holds
# the single-writer lock; API-only tests invoke this helper from isolated state.
set -Eeuo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
bash "$root/scripts/api-tls.sh"
bash "$root/scripts/auth-readers.sh" check
api_pid="" tls_pid=""
cleanup() {
    local rc=$?
    trap - EXIT
    for p in "$api_pid" "$tls_pid"; do [[ -z "$p" ]] || kill "$p" 2>/dev/null || true; done
    for p in "$api_pid" "$tls_pid"; do [[ -z "$p" ]] || wait "$p" 2>/dev/null || true; done
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
cd "$state"
"$1" & api_pid=$!
"$2" "$state/api.crt" "$state/api.key" & tls_pid=$!
wait -n "$api_pid" "$tls_pid"
echo "API process exited unexpectedly" >&2
exit 1
