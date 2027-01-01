#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
umask 077
bash "$root/scripts/auth-token.sh" init
state="$(realpath -- "$state")"
export BLOODK8S_STATE_DIR="$state"
cd "$state"
export PATH="$root/bin:$PATH"
export BLOODK8S_CRI_ENDPOINT="${BLOODK8S_CRI_ENDPOINT:-unix:///run/bloodk8s/containerd.sock}"
[[ "$BLOODK8S_CRI_ENDPOINT" == unix:///run/bloodk8s/containerd.sock ]] || { echo "Only the dedicated bloodk8s socket is supported" >&2; exit 1; }
export BLOODK8S_NETWORK_SYNC="$root/network/service-sync.py"
# Single writer: lock persists until control-plane exits.
exec flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$root/bin/bloodk8s" "$root/bin/blood-tls"
