#!/usr/bin/env bash
# Explicit API-only HA replica. No host CRI/CNI or runtime owner lock.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
[[ $# == 2 && -n "${BLOODK8S_STATE_DIR:-}" ]] || { echo 'Usage: BLOODK8S_STATE_DIR=PRIVATE run-ha-api.sh NATIVE_PORT TLS_PORT' >&2; exit 1; }
for port in "$1" "$2"; do
    [[ "$port" =~ ^[1-9][0-9]{3,4}$ ]] && (( port >= 1024 && port <= 65535 )) || { echo 'Invalid loopback port' >&2; exit 1; }
done
[[ "$1" != "$2" ]] || { echo 'Distinct native and TLS ports required' >&2; exit 1; }
umask 077
[[ -d "$BLOODK8S_STATE_DIR" && ! -L "$BLOODK8S_STATE_DIR" && "$(stat -c '%u:%a' -- "$BLOODK8S_STATE_DIR")" == "$EUID:700" ]] || {
    echo 'HA requires an existing private state directory' >&2; exit 1;
}
state="$(realpath -- "$BLOODK8S_STATE_DIR")"
export BLOODK8S_STATE_DIR="$state"
cd "$state"
export PATH="$root/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_RUNTIME_GUARD BLOODK8S_RUNTIME_OWNER_PID BLOODK8S_RUNTIME_OWNER_FD BLOODK8S_CRI_ENDPOINT
[[ ! -L "$state/cluster.lock" ]] || { echo 'Invalid state lock' >&2; exit 1; }
if [[ -e "$state/cluster.lock" ]]; then
    [[ -f "$state/cluster.lock" && "$(stat -c '%u:%a:%h' -- "$state/cluster.lock")" == "$EUID:600:1" ]] || { echo 'Invalid state lock' >&2; exit 1; }
fi
exec flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$root/bin/bloodk8s" "$root/bin/blood-tls" --ha "$1" "$2"
