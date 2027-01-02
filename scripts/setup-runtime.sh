#!/usr/bin/env bash
# Dedicated, single-node runtime. Run only on an isolated Linux development VM.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/.."
REPO=$PWD
HOME_DIR=/var/lib/bloodk8s/network
RUN=/run/bloodk8s
LIB=/usr/local/lib/bloodk8s
BRIDGE=blood0
DNS=10.244.0.1
COREDNS_SHA=90893844a663693ab3bd7406fafe4e574137ed58845e0299c0b2aebf76172d9a
PATH="$LIB/bin:$PATH"
export PATH
if [[ $(uname -s):$(uname -m) != Linux:x86_64 ]]; then
  echo "Linux amd64 required" >&2; exit 1
fi
if (( EUID != 0 )); then
  echo "Run as root on a dedicated Linux VM (requires CAP_NET_ADMIN and container runtime privileges)." >&2
  exit 1
fi

download() {
  local url=$1 sha=$2 file=$3
  curl --fail --silent --show-error --location --retry 3 "$url" -o "$file"
  printf '%s  %s\n' "$sha" "$file" | sha256sum -c -
}

# The pinned upstream archive contains uid 1001/gid 118. Never let a
# privileged tar extraction preserve that ownership on the dedicated
# executable subsequently launched as root.
coredns_ok() {
  local binary="$LIB/bin/coredns"
  [[ -f "$binary" && ! -L "$binary" && "$(realpath -- "$binary")" == "$binary" &&
     "$(stat -c '%u:%g:%a:%h' -- "$binary")" == 0:0:755:1 ]] &&
    printf '%s  %s\n' "$COREDNS_SHA" "$binary" | sha256sum -c --status -
}

install_deps() (
  # Never replace a pre-existing containerd, runc, kubectl or crictl installation.
  local pkgs=()
  for entry in 'containerd:containerd' 'runc:runc' 'iptables:iptables' 'iptables-restore:iptables' 'ip:iproute2' 'python3:python3' 'jq:jq' 'curl:curl' 'modprobe:kmod'; do
    local cmd=${entry%%:*} pkg=${entry#*:}
    command -v "$cmd" >/dev/null || pkgs+=("$pkg")
  done
  local mode
  mode=$(bash "$REPO/scripts/guarded-mode.sh" check)
  if [[ ${BLOODK8S_GUARDED_RUNTIME:-} == 1 || "$mode" == guarded ]]; then
    for entry in 'conntrack:conntrack' 'tc:iproute2' 'nsenter:util-linux'; do
      local cmd=${entry%%:*} pkg=${entry#*:}
      command -v "$cmd" >/dev/null || pkgs+=("$pkg")
    done
  fi
  if (( ${#pkgs[@]} )); then
    command -v apt-get >/dev/null || { echo "Install containerd, runc, iptables, iproute2, Python3, jq, curl, kmod first." >&2; exit 1; }
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates "${pkgs[@]}"
  fi
  install -d -m 0755 "$LIB/bin" "$LIB/cni"
  local tmp dns_tmp=""
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"; if [[ -n "$dns_tmp" ]]; then rm -f -- "$dns_tmp"; fi' EXIT
  if [[ ! -x $LIB/cni/bridge || ! -x $LIB/cni/host-local || ! -x $LIB/cni/loopback ]]; then
    download "https://github.com/containernetworking/plugins/releases/download/v1.7.1/cni-plugins-linux-amd64-v1.7.1.tgz" \
      1a28a0506bfe5bcdc981caf1a49eeab7e72da8321f1119b7be85f22621013098 "$tmp/cni.tgz"
    tar -xzf "$tmp/cni.tgz" -C "$LIB/cni"
  fi
  if ! coredns_ok; then
    # Repair only our fixed dedicated binary from the independently verified
    # release; never chown or execute an arbitrary existing non-root file.
    [[ "$(realpath -- "$LIB/bin")" == "$LIB/bin" && "$(stat -c '%u:%g:%a' -- "$LIB/bin")" == 0:0:755 &&
       ! -L "$LIB/bin/coredns" && ( ! -e "$LIB/bin/coredns" || -f "$LIB/bin/coredns" ) ]] || {
      echo "Unsafe dedicated CoreDNS destination" >&2; exit 1;
    }
    download "https://github.com/coredns/coredns/releases/download/v1.12.4/coredns_1.12.4_linux_amd64.tgz" \
      46dcee6d9b406310a2dbf793e414c4a999317ddacbdfc307215a006144592f8f "$tmp/coredns.tgz"
    tar --no-same-owner --no-same-permissions -xzf "$tmp/coredns.tgz" -C "$tmp" coredns
    [[ -f "$tmp/coredns" && ! -L "$tmp/coredns" ]] || { echo "Pinned CoreDNS archive member invalid" >&2;exit 1; }
    printf '%s  %s\n' "$COREDNS_SHA" "$tmp/coredns" | sha256sum -c -
    dns_tmp=$(mktemp "$LIB/bin/.coredns.XXXXXX")
    install -o root -g root -m 0755 "$tmp/coredns" "$dns_tmp"
    printf '%s  %s\n' "$COREDNS_SHA" "$dns_tmp" | sha256sum -c -
    mv -fT -- "$dns_tmp" "$LIB/bin/coredns"
    dns_tmp=""
    sync -f "$LIB/bin/coredns"
    sync -f "$LIB/bin"
  fi
  coredns_ok || { echo "Pinned root-owned CoreDNS installation verification failed" >&2;exit 1; }
  if ! command -v kubectl >/dev/null; then
    download "https://dl.k8s.io/release/v1.30.0/bin/linux/amd64/kubectl" \
      7c3807c0f5c1b30110a2ff1e55da1d112a6d0096201f1beb81b269f582b5d1c5 "$tmp/kubectl"
    install -m 0755 "$tmp/kubectl" /usr/local/bin/kubectl
  fi
  if ! command -v crictl >/dev/null; then
    download "https://github.com/kubernetes-sigs/cri-tools/releases/download/v1.32.0/crictl-v1.32.0-linux-amd64.tar.gz" \
      f050b71d3a73a91a4e0990b90143ed04dcd100cc66f953736fcb6a2730e283c4 "$tmp/crictl.tgz"
    tar -xzf "$tmp/crictl.tgz" -C "$tmp" crictl
    install -m 0755 "$tmp/crictl" /usr/local/bin/crictl
  fi
)

runtime_config() {
  if [[ ${BLOODK8S_GUARDED_RUNTIME:-} == 1 ]]; then bash "$REPO/scripts/guarded-mode.sh" enable; fi
  local mode
  mode=$(bash "$REPO/scripts/guarded-mode.sh" check)
  install -d -m 0700 "$HOME_DIR" "$HOME_DIR/cni" "$RUN" /var/lib/bloodk8s/containerd /var/lib/bloodk8s/volumes
  if [[ "$mode" == guarded ]]; then
    install -d -m 0700 "$HOME_DIR/guard-receipts"
    install -d -m 0755 "$LIB/cni"
    install -m 0755 network/bloodk8s-guard "$LIB/cni/bloodk8s-guard"
    local guarded_conf
    guarded_conf=$(mktemp "$HOME_DIR/.cni-guarded.XXXXXX")
    jq --arg state "$HOME_DIR/guard-receipts" '.plugins += [{type:"bloodk8s-guard",stateDir:$state,durableIPAM:true}]' \
      network/10-bloodk8s.conflist > "$guarded_conf"
    install -m 0644 "$guarded_conf" "$HOME_DIR/cni/10-bloodk8s.conflist"
    rm -f "$guarded_conf"
  else
    install -m 0644 network/10-bloodk8s.conflist "$HOME_DIR/cni/"
  fi
  install -m 0644 network/Corefile "$HOME_DIR/Corefile"
  local defaults major bin_setting socket_settings drain_setting configured runtime_version image_profile image_setting
  runtime_version=$(containerd --version)
  printf '%s\n' "$runtime_version"
  defaults=$(containerd config default)
  # Select and durably bind a fresh guarded profile before any CRI startup.
  # Prior configs/caches remain their prior profile; no implicit repair.
  image_profile=$(python3 "$REPO/scripts/image-durability-profile.py" select "$mode" "$runtime_version" <<<"$defaults")
  image_setting=""
  if [[ "$image_profile" == syncfs ]]; then
    image_setting=$'[plugins."io.containerd.cri.v1.images"]\n  image_pull_with_sync_fs = true'
  elif [[ "$image_profile" != legacy ]]; then
    echo "Unknown dedicated image durability profile" >&2; return 1
  fi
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
      if [[ -n "$image_setting" ]]; then socket_settings+=$'\n'; socket_settings+="$image_setting"; fi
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
  if [[ "$image_profile" == syncfs ]]; then
    python3 "$REPO/scripts/image-durability-profile.py" verify-dump <<<"$configured"
  fi
  if [[ -n "$drain_setting" ]] && ! grep -Eq "^[[:space:]]*drain_exec_sync_io_timeout[[:space:]]*=[[:space:]]*['\"]1s['\"]" <<<"$configured"; then
    echo "Dedicated CRI did not retain the bounded ExecSync IO drain setting" >&2
    return 1
  fi
}

ensure_bridge() {
  if ! ip link show "$BRIDGE" > /dev/null 2>&1; then
    ip link add "$BRIDGE" type bridge
  else
    ip -d link show "$BRIDGE" | grep -q 'bridge ' || { echo "$BRIDGE exists but is not a bridge" >&2; exit 1; }
  fi
  ip address replace "$DNS/24" dev "$BRIDGE"
  ip link set "$BRIDGE" up
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  # Same-bridge Pod traffic must traverse the IPv4 FORWARD filter. Scope
  # the bridge flag to our dedicated bridge; do not alter global defaults.
  modprobe br_netfilter
  ip link set dev "$BRIDGE" type bridge nf_call_iptables 1
  [[ $(cat "/sys/class/net/$BRIDGE/bridge/nf_call_iptables") == 1 ]] || {
    echo "$BRIDGE does not provide IPv4 bridge netfilter hooks" >&2; exit 1;
  }
}

owns_pid() {
  local pidfile=$1 marker=$2 pid
  [[ -s $pidfile ]] || return 1
  pid=$(cat "$pidfile")
  [[ $pid =~ ^[0-9]+$ && -r /proc/$pid/cmdline ]] || return 1
  kill -0 "$pid" 2>/dev/null && tr '\0' '\n' </proc/"$pid"/cmdline | grep -Fxq -- "$marker"
}
start_daemon() {
  local pidfile=$1 marker=$2 logfile=$3; shift 3
  if owns_pid "$pidfile" "$marker"; then return 0; fi
  nohup "$@" </dev/null >>"$logfile" 2>&1 &
  echo $! > "$pidfile"
}
stop_daemon() {
  local pidfile=$1 marker=$2 pid
  if owns_pid "$pidfile" "$marker"; then
    pid=$(cat "$pidfile")
    kill -TERM "$pid"
    for _ in {1..40}; do
      if ! owns_pid "$pidfile" "$marker"; then break; fi
      sleep .25
    done
    if owns_pid "$pidfile" "$marker"; then echo "Process $pid did not stop; inspect manually" >&2; return 1; fi
  fi
  rm -f "$pidfile"
}

# Shared runtime preparation for foreground systemd units and the existing
# manual setup. Foreground mode checks legacy PID ownership before calling it.
prepare_runtime() {
  runtime_config
  ensure_bridge
  # A persisted binding is never a startup authorization. Guarded runtime
  # starts with the complete quarantine before containerd/API reconciliation.
  local mode
  mode=$(bash "$REPO/scripts/guarded-mode.sh" check)
  if [[ "$mode" == guarded ]]; then
    printf '{"services":[],"headlessServices":[],"knownPodIPs":[],"ingressPolicies":[],"egressPolicies":[],"podBindings":[]}\n' |
      python3 "$REPO/network/service-sync.py" -
  # Legacy runtime retains its previous Service-only behavior.
  elif [[ -f $HOME_DIR/services.json ]]; then
    python3 "$REPO/network/service-sync.py" "$HOME_DIR/services.json"
  elif [[ ! -f $HOME_DIR/db.cluster.local ]]; then
    printf '{"services":[]}\n' | python3 "$REPO/network/service-sync.py" -
  fi
}

refuse_legacy_runtime() {
  if owns_pid "$RUN/containerd.pid" "$HOME_DIR/containerd.toml" ||
     owns_pid "$RUN/coredns.pid" "$HOME_DIR/Corefile"; then
    echo "A PID-file-managed Bloodk8s runtime is active; stop it before starting systemd units" >&2
    return 1
  fi
}

cri_check() {
  [[ -S "$RUN/containerd.sock" && ! -L "$RUN/containerd.sock" ]] &&
    crictl --timeout 2s --runtime-endpoint "unix://$RUN/containerd.sock" info |
    jq -e '[.status.conditions[] | select(.type == "RuntimeReady" or .type == "NetworkReady")] | length == 2 and all(.[]; .status == true)' >/dev/null
}

cri_ready() {
  for _ in {1..60}; do
    if cri_check 2>/dev/null; then
      chmod 0600 "$RUN/containerd.sock"
      return 0
    fi
    sleep 1
  done
  echo "Dedicated CRI did not become ready; inspect bloodk8s-containerd.service logs" >&2
  return 1
}

dns_check() {
python3 - <<'PY'
import secrets, socket, struct
query_id = secrets.randbits(16)
hdr = struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 0)
question = b"\x02ns\x07cluster\x05local\x00" + struct.pack("!2H", 1, 1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    sock.connect(("10.244.0.1", 53))
    sock.send(hdr + question)
    resp = sock.recv(4096)
response_id, flags, qd, an, *_ = struct.unpack("!6H", resp[:12])
assert response_id == query_id and flags & 0x8000 and flags & 0xf == 0 and qd == 1 and an >= 1, "CoreDNS did not resolve cluster DNS"
PY
}

dns_ready() {
  for _ in {1..10}; do
    if dns_check 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "CoreDNS did not answer cluster DNS; inspect bloodk8s-dns.service logs" >&2
  return 1
}

start_runtime() {
  local new_runtime=0 new_dns=0
  prepare_runtime
  owns_pid "$RUN/containerd.pid" "$HOME_DIR/containerd.toml" || new_runtime=1
  # Runtime unpack/mount operations must preserve traversable container
  # root filesystems for ordinary (non-root) workload users. Keep host state
  # private via explicit directory/socket modes, not a restrictive inherited
  # process umask. Only the dedicated containerd child gets the standard mask.
  start_daemon "$RUN/containerd.pid" "$HOME_DIR/containerd.toml" "$HOME_DIR/containerd.log" \
    bash -c 'umask 022; exec "$@"' _ containerd --config "$HOME_DIR/containerd.toml"
  for _ in {1..60}; do
    if owns_pid "$RUN/containerd.pid" "$HOME_DIR/containerd.toml" &&
       crictl --timeout 2s --runtime-endpoint "unix://$RUN/containerd.sock" info 2>/dev/null |
      jq -e '[.status.conditions[] | select(.type == "RuntimeReady" or .type == "NetworkReady")] | length == 2 and all(.[]; .status == true)' >/dev/null; then
      break
    fi
    sleep 1
  done
  if ! owns_pid "$RUN/containerd.pid" "$HOME_DIR/containerd.toml" ||
     ! crictl --timeout 2s --runtime-endpoint "unix://$RUN/containerd.sock" info |
       jq -e '[.status.conditions[] | select(.type == "RuntimeReady" or .type == "NetworkReady")] | length == 2 and all(.[]; .status == true)' >/dev/null; then
    echo "Dedicated CRI did not become ready; inspect $HOME_DIR/containerd.log" >&2
    tail -n 100 "$HOME_DIR/containerd.log" >&2
    if (( new_runtime )); then stop_daemon "$RUN/containerd.pid" "$HOME_DIR/containerd.toml"; fi
    return 1
  fi
  chmod 0600 "$RUN/containerd.sock"
  owns_pid "$RUN/coredns.pid" "$HOME_DIR/Corefile" || new_dns=1
  start_daemon "$RUN/coredns.pid" "$HOME_DIR/Corefile" "$HOME_DIR/coredns.log" \
    "$LIB/bin/coredns" -conf "$HOME_DIR/Corefile"
  sleep 1
  if ! owns_pid "$RUN/coredns.pid" "$HOME_DIR/Corefile"; then
    tail -n 100 "$HOME_DIR/coredns.log" >&2
    if (( new_dns )); then stop_daemon "$RUN/coredns.pid" "$HOME_DIR/Corefile"; fi
    if (( new_runtime )); then stop_daemon "$RUN/containerd.pid" "$HOME_DIR/containerd.toml"; fi
    return 1
  fi
  # DNS check directly on the actual UDP listener (not a process-only check).
  if ! dns_check; then
    echo "DNS readiness check failed" >&2
    if (( new_dns )); then stop_daemon "$RUN/coredns.pid" "$HOME_DIR/Corefile"; fi
    if (( new_runtime )); then stop_daemon "$RUN/containerd.pid" "$HOME_DIR/containerd.toml"; fi
    return 1
  fi
  echo "CRI ready: unix://$RUN/containerd.sock; DNS ready: $DNS:53"
}

case "${1:-setup}" in
  install) install_deps ;;
  verify-coredns)
    coredns_ok || { echo "Pinned root-owned CoreDNS required; run setup-runtime.sh install on the dedicated host" >&2;exit 1; }
    ;;
  setup) install_deps; start_runtime ;;
  start) start_runtime ;;
  # Foreground systemd mode: install dependencies ahead of time. The unit
  # manager supervises the executable and never relies on PID files.
  prepare)
    refuse_legacy_runtime
    prepare_runtime
    ;;
  containerd-foreground)
    refuse_legacy_runtime
    umask 022
    exec containerd --config "$HOME_DIR/containerd.toml"
    ;;
  dns-foreground)
    refuse_legacy_runtime
    exec "$LIB/bin/coredns" -conf "$HOME_DIR/Corefile"
    ;;
  cri-check) cri_check ;;
  cri-ready) cri_ready ;;
  dns-check) dns_check ;;
  dns-ready) dns_ready ;;
  stop)
    stop_daemon "$RUN/coredns.pid" "$HOME_DIR/Corefile"
    stop_daemon "$RUN/containerd.pid" "$HOME_DIR/containerd.toml"
    ;;
  *) echo "Usage: $0 [setup|install|verify-coredns|start|stop|prepare|containerd-foreground|dns-foreground|cri-check|cri-ready|dns-check|dns-ready]" >&2; exit 2 ;;
esac
