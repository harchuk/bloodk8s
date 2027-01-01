#!/usr/bin/env bash
# Supervise the local TLS adapter alongside the native Blood API. run.sh holds
# the single-writer lock; API-only tests invoke this helper from isolated state.
set -Eeuo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
bash "$root/scripts/api-tls.sh"
bash "$root/scripts/auth-readers.sh" check
# Validate owner/mode and committed format before spawning TLS/native children.
if [[ -e "$state/etcd.config.json" || -L "$state/etcd.config.json" ]]; then
    python3 "$root/scripts/storage-keys.py" --state-dir "$state" verify-remote
elif [[ -e "$state/storage.keys" || -L "$state/storage.keys" || -e "$state/cluster.encryption" || -L "$state/cluster.encryption" ]]; then
    python3 "$root/scripts/storage-keys.py" --state-dir "$state" verify-local
fi
native="$1"
old_lease=""
if [[ -f "$state/etcd.lease" && ! -L "$state/etcd.lease" ]]; then old_lease="$(cat "$state/etcd.lease")"; fi
api_pid="" tls_pid=""
cleanup() {
    local rc=$?
    trap - EXIT
    for p in "$api_pid" "$tls_pid"; do [[ -z "$p" ]] || kill "$p" 2>/dev/null || true; done
    for p in "$api_pid" "$tls_pid"; do [[ -z "$p" ]] || wait "$p" 2>/dev/null || true; done
    # Release only an owner acquired by this execution, while run.sh still
    # holds its host flock. A failed competing startup must never revoke an old
    # or foreign lease. The native helper also compares epoch + lease identity.
    if [[ -f "$state/etcd.lease" && ! -L "$state/etcd.lease" ]]; then
        current_lease="$(cat "$state/etcd.lease")"
        if [[ -n "$current_lease" && "$current_lease" != "$old_lease" ]]; then
            "$native" --release-etcd-writer >/dev/null 2>&1 || echo "etcd writer release failed; lease will expire" >&2
        fi
    fi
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
