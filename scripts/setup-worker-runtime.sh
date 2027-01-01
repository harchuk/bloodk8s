#!/usr/bin/env bash
# Explicit dedicated remote worker bootstrap. This NEVER starts the legacy
# fixed-CIDR bridge/DNS. No workload may start before an assigned mesh/CNI.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
REPO=$PWD
HOME_DIR=/var/lib/bloodk8s/network
RUN=/run/bloodk8s
LIB=/usr/local/lib/bloodk8s
MARKER="$HOME_DIR/worker-runtime"
PATH="$LIB/bin:$PATH"
export PATH
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 && $EUID -eq 0 ]] || { echo 'Dedicated Linux amd64 root worker required' >&2; exit 1; }
require_fresh_host(){
  [[ ${BLOODK8S_WORKER_HOST:-} == 1 ]] || { echo 'Set BLOODK8S_WORKER_HOST=1 only on a dedicated worker host' >&2; exit 1; }
}
private_dir(){
  [[ -d "$1" && ! -L "$1" && "$(realpath "$1")" == "$1" && "$(stat -c '%u:%a' "$1")" == 0:700 ]]
}
owned_marker(){
  private_dir "$HOME_DIR" && private_dir "$RUN" &&
    [[ -f "$MARKER" && ! -L "$MARKER" && "$(stat -c '%u:%a:%h' "$MARKER")" == 0:600:1 && "$(cat "$MARKER")" == bloodk8s-dedicated-worker-v1 ]]
}
empty_or_absent(){
  [[ ! -L "$1" && "$(realpath -m "$1")" == "$1" ]] || return 1
  [[ ! -e "$1" ]] && return 0
  [[ -d "$1" && "$(stat -c '%u' "$1")" == 0 && -z "$(find "$1" -mindepth 1 -maxdepth 1 -print -quit)" ]]
}
configure_containerd(){
  local defaults major bin_setting socket_settings drain_setting configured
  containerd --version
  defaults=$(containerd config default)
  # The pinned containerd 2.4.2 supports this runtime-level setting.
  # Detect it from the actual binary for older compatible installations.
  # Bound IO draining after an ExecSync command timeout even if a child
  # process still holds the probe's stdout/stderr pipe open.
  drain_setting=""
  if grep -Eq '^[[:space:]]*drain_exec_sync_io_timeout[[:space:]]*=' <<<"$defaults"; then
    drain_setting='  drain_exec_sync_io_timeout = "1s"'
  fi
  major=$(sed -n 's/^version = \([0-9]*\).*$/\1/p' <<<"$defaults" | head -1)
  # Dedicated config and socket; never edit /etc/containerd/config.toml.
  case "$major" in
    2)
      cat > "$HOME_DIR/containerd.toml" <<EOF
version = 2
root = "/var/lib/bloodk8s/containerd"
state = "$RUN/containerd-state"
imports = []
[grpc]
  address = "$RUN/containerd.sock"
  uid = 0
  gid = 0
[plugins."io.containerd.grpc.v1.cri"]
$drain_setting
  sandbox_image = "registry.k8s.io/pause:3.10"
  [plugins."io.containerd.grpc.v1.cri".cni]
    conf_dir = "$HOME_DIR/cni"
    bin_dir = "$LIB/cni"
    max_conf_num = 1
EOF
      ;;
    3|4)
      if grep -q 'bin_dirs =' <<<"$defaults"; then
        bin_setting="bin_dirs = [\"$LIB/cni\"]"
      else
        bin_setting="bin_dir = \"$LIB/cni\""
      fi
      # Version 4 moved listeners under server plugins; TTRPC must also
      # get an explicit private address to avoid the system containerd socket.
      if [[ $major == 4 ]]; then
        socket_settings=$(cat <<EOF
[plugins."io.containerd.server.v1.grpc"]
  address = "$RUN/containerd.sock"
  uid = 0
  gid = 0
[plugins."io.containerd.server.v1.ttrpc"]
  address = "$RUN/containerd.sock.ttrpc"
  uid = 0
  gid = 0
EOF
)
      else
        socket_settings=$(cat <<EOF
[grpc]
  address = "$RUN/containerd.sock"
  uid = 0
  gid = 0
EOF
)
      fi
      cat > "$HOME_DIR/containerd.toml" <<EOF
version = $major
root = "/var/lib/bloodk8s/containerd"
state = "$RUN/containerd-state"
imports = []
$socket_settings
[plugins."io.containerd.cri.v1.images".pinned_images]
  sandbox = "registry.k8s.io/pause:3.10"
[plugins."io.containerd.cri.v1.runtime"]
$drain_setting
[plugins."io.containerd.cri.v1.runtime".cni]
  conf_dir = "$HOME_DIR/cni"
  $bin_setting
  max_conf_num = 1
EOF
      ;;
    *) echo "Unsupported containerd config version: $major (requires 1.7+ or 2.x)" >&2; exit 1 ;;
  esac
  configured=$(containerd --config "$HOME_DIR/containerd.toml" config dump)
  if [[ -n "$drain_setting" ]] && ! grep -Eq "^[[:space:]]*drain_exec_sync_io_timeout[[:space:]]*=[[:space:]]*['\"]1s['\"]" <<<"$configured"; then
    echo "Dedicated CRI did not retain the bounded ExecSync IO drain setting" >&2
    return 1
  fi
}
prepare(){
  require_fresh_host
  # Fail early with a repair instruction rather than reserving a sandbox
  # whose Service/DNS gate can never pass executable ownership validation.
  bash scripts/setup-runtime.sh verify-coredns
  if owned_marker; then
    [[ -f "$HOME_DIR/containerd.toml" && ! -L "$HOME_DIR/containerd.toml" ]] || { echo 'Worker runtime configuration missing; inspect manually' >&2; return 1; }
    echo 'Dedicated worker configuration already provisioned'
    return
  fi
  # Never adopt or reset an existing control-plane, static CNI, CRI state,
  # bridge, socket, mount or prior partial installation.
  for directory in "$HOME_DIR" "$RUN" /var/lib/bloodk8s/containerd /var/lib/bloodk8s/control-plane; do
    empty_or_absent "$directory" || { echo "Refusing pre-existing nonempty worker/cluster state: $directory" >&2;return 1; }
  done
  if ip link show blood0 >/dev/null 2>&1 || ip link show bloodwg0 >/dev/null 2>&1; then
    echo 'Refusing pre-existing Blood network interfaces' >&2; return 1
  fi
  command -v wg >/dev/null && command -v nft >/dev/null
  [[ -x "$LIB/cni/bridge" && -x "$LIB/cni/host-local" && -x "$LIB/bin/coredns" ]] || { echo 'Run worker install first' >&2;return 1; }
  install -d -m 0700 "$HOME_DIR" "$HOME_DIR/cni" "$HOME_DIR/guard-receipts" "$HOME_DIR/mesh" "$RUN" /var/lib/bloodk8s/containerd
  install -m 0755 network/bloodk8s-guard "$LIB/cni/bloodk8s-guard"
  configure_containerd
  printf 'bloodk8s-dedicated-worker-v1\n' >"$MARKER"
  chmod 0600 "$MARKER"
  sync -f "$MARKER"
  sync -f "$HOME_DIR"
  echo 'Dedicated worker CRI configured with empty CNI directory; no static bridge or DNS'
}
case "${1:-}" in
  install)
    require_fresh_host
    BLOODK8S_GUARDED_RUNTIME=1 bash scripts/setup-runtime.sh install
    if ! command -v wg >/dev/null || ! command -v nft >/dev/null; then
      command -v apt-get >/dev/null || { echo 'Install wireguard-tools and nftables first' >&2; exit 1; }
      apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard-tools nftables
    fi
    ;;
  prepare) prepare ;;
  foreground)
    owned_marker || { echo 'Dedicated worker configuration required' >&2; exit 1; }
    umask 022
    exec containerd --config "$HOME_DIR/containerd.toml"
    ;;
  ready)
    owned_marker || { echo 'Dedicated worker configuration required' >&2; exit 1; }
    for _ in {1..60}; do
      if [[ -S "$RUN/containerd.sock" && ! -L "$RUN/containerd.sock" && "$(stat -c '%u' "$RUN/containerd.sock")" == 0 ]] &&
         crictl --timeout 2s --runtime-endpoint "unix://$RUN/containerd.sock" info 2>/dev/null |
         jq -e '[.status.conditions[]|select(.type=="RuntimeReady" and .status==true)]|length==1' >/dev/null; then
        chmod 0600 "$RUN/containerd.sock"
        echo 'Dedicated worker CRI RuntimeReady; network still requires its actual assignment'
        exit 0
      fi
      sleep 1
    done
    echo 'Dedicated worker CRI RuntimeReady unavailable' >&2;exit 1
    ;;
  *) echo 'Usage: setup-worker-runtime.sh [install|prepare|foreground|ready]' >&2;exit 1 ;;
esac
