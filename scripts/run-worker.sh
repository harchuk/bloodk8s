#!/usr/bin/env bash
# Heartbeat-only worker. No runtime mutation or scheduling permission yet.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
config="${1:?usage: run-worker.sh /absolute/config.json [--once] [--replace-session] [--inspect-assignments]}"
shift
[[ "$config" == /* && -f "$config" && ! -L "$config" ]] || { echo 'Worker configuration must be an absolute regular owned file' >&2; exit 1; }
state="${BLOODK8S_WORKER_STATE_DIR:-/var/lib/bloodk8s/worker}"
[[ "$state" == /* && ! -L "$state" ]] || { echo 'Worker state directory must be absolute and private' >&2; exit 1; }
mkdir -p -m 0700 "$state"
[[ "$(stat -c '%u:%a' "$state")" == "$EUID:700" ]] || { echo 'Worker state directory must be owned, mode 0700' >&2; exit 1; }
[[ "$(realpath "$state")" == "$state" ]] || { echo 'Worker state directory must be canonical, without symlinks' >&2; exit 1; }
export BLOODK8S_WORKER_TRANSPORT="$root/scripts/worker-transport.py"
export BLOODK8S_CRI_ENDPOINT="${BLOODK8S_CRI_ENDPOINT:-unix:///run/bloodk8s/containerd.sock}"
[[ "$BLOODK8S_CRI_ENDPOINT" == unix:///run/bloodk8s/containerd.sock ]] || { echo 'Worker only observes the dedicated CRI socket' >&2; exit 1; }
export PATH="$root/bin:$PATH"
cd "$state"
exec flock -n -F "$state/worker.lock" "$root/bin/bloodk8s-worker" "$config" "$@"
