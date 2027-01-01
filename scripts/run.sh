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
guard_mode=$(bash "$root/scripts/guarded-mode.sh" check)
if [[ "$guard_mode" == guarded ]]; then
    export BLOODK8S_CNI_GUARD_VERIFY=/usr/local/lib/bloodk8s/cni/bloodk8s-guard
    export BLOODK8S_CNI_GUARD_STATE=/var/lib/bloodk8s/network/guard-receipts
fi
export BLOODK8S_NETWORK_SYNC="$root/network/service-sync.py"
export BLOODK8S_LOCAL_VOLUME_HELPER="$root/scripts/local-volume.py"
export BLOODK8S_RUNTIME_GUARD="$root/scripts/runtime-guard.py"
# Lock order: fixed per-host runtime owner, then state-dir writer. Both
# remain held by the supervisor through native/TLS child shutdown and lease release.
exec python3 "$BLOODK8S_RUNTIME_GUARD" launch flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$root/bin/bloodk8s" "$root/bin/blood-tls"
