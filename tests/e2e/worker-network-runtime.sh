#!/usr/bin/env bash
# Destructive only to a dedicated disposable worker host. Runtime owner
# launcher must hold its real root socket guard before invoking this script.
set -Eeuo pipefail
umask 077
cd "$(dirname "$0")/../.."
[[ "$EUID" == 0 && "${BLOODK8S_E2E_DISPOSABLE:-}" == 1 ]]
python3 scripts/runtime-guard.py verify
state="/var/lib/bloodk8s/network"
[[ "$(cat "$state/worker-runtime")" == bloodk8s-dedicated-worker-v1 ]]
dns=/usr/local/lib/bloodk8s/bin/coredns
[[ -f "$dns" && ! -L "$dns" && "$(stat -c '%u:%g:%a:%h' -- "$dns")" == 0:0:755:1 ]]
printf '%s  %s\n' 90893844a663693ab3bd7406fafe4e574137ed58845e0299c0b2aebf76172d9a "$dns" | sha256sum -c -
work="$(mktemp -d /tmp/bloodk8s-worker-network-e2e.XXXXXX)"
sandbox="";container=""
cri(){ crictl --runtime-endpoint unix:///run/bloodk8s/containerd.sock --image-endpoint unix:///run/bloodk8s/containerd.sock "$@"; }
cleanup(){
  local status=$?
  [[ -z "$container" ]] || { cri stop "$container" >/dev/null 2>&1 || true;cri rm "$container" >/dev/null 2>&1 || true; }
  [[ -z "$sandbox" ]] || { cri stopp "$sandbox" >/dev/null 2>&1 || true;cri rmp "$sandbox" >/dev/null 2>&1 || true; }
  if [[ -e "$state/mesh/receipt.json" ]]; then python3 scripts/worker-network.py quarantine || true;fi
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT
wg genkey >"$work/key"; chmod 0600 "$work/key"
pub="$(wg pubkey <"$work/key")"
underlay="$(ip -j -4 addr show | jq -er '[.[]|select(.ifname!="lo")|.addr_info[]?|select(.scope=="global")|.local][0]')"
cluster="$(openssl rand -hex 32)"
epoch="$(openssl rand -hex 32)"
nodeuid=bloodk8s-900
cidr=10.244.47.0/24
port="$(python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.bind(('0.0.0.0',0));print(s.getsockname()[1])
PY
)"
jq -n --arg cluster "$cluster" --arg epoch "$epoch" --arg uid "$nodeuid" --arg cidr "$cidr" --arg underlay "$underlay" --arg public "$pub" --argjson port "$port" '{clusterID:$cluster,generation:1,local:{nodeName:"worker-live",nodeUID:$uid,epoch:$epoch,podCIDR:$cidr,transportIPv4:$underlay,transportPort:$port,publicKey:$public},peers:[]}' >"$work/plan"
python3 scripts/worker-network.py apply "$work/key" <"$work/plan" >"$work/proof"
jq -e --arg cidr "$cidr" --arg epoch "$epoch" '.applied==true and .networkReady==true and .podCIDR==$cidr and .epoch==$epoch' "$work/proof"
python3 scripts/worker-network.py verify <"$work/plan" >"$work/verified"
[[ "$(jq -r '.receiptDigest' "$work/proof")" == "$(jq -r '.receiptDigest' "$work/verified")" ]]
# Actual CRI sandbox + guarded dynamic CNI (no fake IP or Pod status).
cat >"$work/sandbox.json" <<JSON
{"metadata":{"name":"worker-proof","namespace":"default","uid":"bloodk8s-901","attempt":0},"hostname":"worker-proof","log_directory":"$work","labels":{"bloodk8s.io/managed":"true","bloodk8s.io/worker-managed":"true","bloodk8s.io/worker-node-uid":"$nodeuid","bloodk8s.io/worker-epoch":"$epoch","io.kubernetes.pod.name":"worker-proof","io.kubernetes.pod.namespace":"default","io.kubernetes.pod.uid":"bloodk8s-901"},"linux":{"security_context":{"namespace_options":{"network":0,"pid":1,"ipc":0}}}}
JSON
sandbox="$(cri runp "$work/sandbox.json")"
ip="$(cri inspectp "$sandbox" | jq -er '.status.network.ip')"
[[ "$ip" == 10.244.47.* && "$ip" != 10.244.47.1 ]]
/usr/local/lib/bloodk8s/cni/bloodk8s-guard --verify-receipt "$state/guard-receipts" "$sandbox" "$ip" "$cidr" "$cluster" "$nodeuid" "$epoch"
cri pull docker.io/library/busybox:1.36.1
cat >"$work/container.json" <<JSON
{"metadata":{"name":"app","attempt":0},"image":{"image":"docker.io/library/busybox:1.36.1"},"command":["sh","-c","echo worker-runtime-marker; exec sleep 120"],"log_path":"app.log","linux":{"security_context":{"namespace_options":{"network":0,"pid":1,"ipc":0},"privileged":false,"no_new_privs":true,"seccomp":{"profile_type":0}}}}
JSON
container="$(cri create "$sandbox" "$work/container.json" "$work/sandbox.json")"
cri start "$container"
cri inspect "$container" | jq -e --arg id "$container" --arg path "$work/app.log" '.status.id==$id and .status.state=="CONTAINER_RUNNING" and .status.logPath==$path'
for _ in {1..20}; do
  if cri logs "$container" | grep -Fx worker-runtime-marker; then break; fi
  sleep 1
done
cri logs "$container" | grep -Fx worker-runtime-marker
cri stop "$container";cri rm "$container";container=""
cri stopp "$sandbox";cri rmp "$sandbox";sandbox=""
cri pods -o json | jq -e '(.items // [])|length==0'
cri ps -a -o json | jq -e '(.containers // [])|length==0'
[[ -d "$state/ipam/bloodk8s" ]]
[[ -z "$(find "$state/ipam/bloodk8s" -maxdepth 1 -type f -name '10.244.47.*' -print)" ]]
python3 scripts/worker-network.py quarantine
if python3 scripts/worker-network.py verify <"$work/plan"; then echo 'Quarantined mesh verified unexpectedly' >&2;exit 1;fi
# Actual independently supervised watchdog: deliberately never acknowledge
# an applied real mesh. The child must be killed and the receipt withdrawn by
# the monotonic deadline, despite a stuck worker. No fake ACK is sent.
repo="$PWD"
if (cd "$work"; python3 "$repo/scripts/worker-lease.py" supervise bash -c '
  set -e
  python3 "$1/scripts/worker-network.py" apply "$2/key" <"$2/plan" >"$2/watchdog-proof"
  touch "$2/watchdog-applied"
  exec sleep 120
' _ "$repo" "$work"); then
  echo 'Unacknowledged mesh unexpectedly retained lease' >&2;exit 1
fi
[[ -f "$work/watchdog-applied" ]]
jq -e '.applied==true' "$work/watchdog-proof"
jq -e '.applied==false' "$state/mesh/receipt.json"
ip -j link show dev bloodwg0 | jq -e '.[0].flags|index("UP")|not'
echo 'PASS: actual dedicated dynamic worker containerd, assigned bridge/WireGuard, CNI guard receipt, Running container/logs, CRI/IPAM cleanup and independent unacknowledged lease quarantine'
