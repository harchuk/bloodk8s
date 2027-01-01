#!/usr/bin/env bash
# Real pinned CNI bridge ADD + chained veth guard, in a private host netns.
# Do not execute this on a shared/production machine.
set -euo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
[[ ${BLOODK8S_E2E_DISPOSABLE:-} == 1 && $(id -u) == 0 ]] || {
  echo 'Requires disposable rootful Linux' >&2; exit 1;
}
slot=${BLOODK8S_GUARD_TEST_SLOT:-0}
[[ $slot == 0 || $slot == 7 ]] || { echo 'Invalid fixture slot';exit 1; }
cidr="10.244.$slot.0/24"; gateway="10.244.$slot.1"; spoof="10.244.$slot.253"
cluster=$(printf 'c%.0s' {1..64}); epoch=$(printf 'e%.0s' {1..64})
if [[ ${1:-} != --inside ]]; then
  if [[ $slot != 0 ]];then modprobe wireguard;fi
  # Download and verify while the outer runner still has network access.
  # The test's private host netns is deliberately disconnected from uplinks.
  assets=$(mktemp -d)
  trap 'rm -rf "$assets"' EXIT
  curl --fail --silent --show-error --location --retry 3 \
    https://github.com/containernetworking/plugins/releases/download/v1.7.1/cni-plugins-linux-amd64-v1.7.1.tgz \
    -o "$assets/cni.tgz"
  printf '%s  %s\n' '1a28a0506bfe5bcdc981caf1a49eeab7e72da8321f1119b7be85f22621013098' "$assets/cni.tgz" | sha256sum -c -
  unshare --mount --net --propagation private bash "$0" --inside "$assets/cni.tgz"
  exit
fi
[[ -f ${2:-} ]] || { echo 'Missing verified CNI archive' >&2; exit 1; }
mount -t sysfs sysfs /sys
ip link set lo up
tmp=$(mktemp -d)
prefix=bkg-$$
server="$prefix-server"
client="$prefix-client"
server_pid=
cleanup() {
  [[ -z $server_pid ]] || kill "$server_pid" 2>/dev/null || true
  for ns in "$server" "$client"; do
    if [[ -f "$tmp/$ns-config.json" ]]; then
      CNI_COMMAND=DEL CNI_CONTAINERID="$ns" CNI_NETNS="/run/netns/$ns" CNI_IFNAME=eth0 CNI_PATH="$tmp/bin" \
        "$tmp/bin/bridge" < "$tmp/$ns-config.json" >/dev/null 2>&1 || true
    fi
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/bin" "$tmp/ipam"
install -d -m 0700 "$tmp/receipts"
tar -xzf "$2" -C "$tmp/bin"
verify_args=()
if [[ $slot != 0 ]];then
  # Actual mesh mechanism receipt, not a synthetic "applied" fixture.
  ip link add mesh-underlay type dummy
  ip addr add 192.168.50.2/24 dev mesh-underlay
  ip link set mesh-underlay up
  ip link add blood0 type bridge
  ip addr add "$gateway/24" dev blood0
  ip link set blood0 up
  (umask 077; wg genkey > "$tmp/mesh-key")
  pub=$(wg pubkey < "$tmp/mesh-key")
  jq -n --arg cluster "$cluster" --arg epoch "$epoch" --arg cidr "$cidr" --arg pub "$pub"     '{clusterID:$cluster,generation:7,local:{nodeName:"node-seven",nodeUID:"uid-seven",epoch:$epoch,podCIDR:$cidr,transportIPv4:"192.168.50.2",transportPort:51820,publicKey:$pub},peers:[]}' > "$tmp/mesh-plan"
  chmod 600 "$tmp/mesh-plan"
  python3 "$REPO/network/mesh-sync.py" "$tmp/mesh-plan" --state-dir "$tmp/mesh-state" --private-key "$tmp/mesh-key"
  jq -e '.applied and .generation==7' "$tmp/mesh-state/receipt.json"
  verify_args=("$cidr" "$cluster" uid-seven "$epoch")
fi
make_pod() {
  local ns=$1
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
  jq --arg data "$tmp/ipam" --arg cidr "$cidr" --arg gateway "$gateway" '.plugins[0]+{name:"bloodk8s",cniVersion:"1.0.0"} | .ipam.dataDir=$data | .ipam.ranges=[[{subnet:$cidr,gateway:$gateway}]]' \
    "$REPO/network/10-bloodk8s.conflist" > "$tmp/$ns-config.json"
  CNI_COMMAND=ADD CNI_CONTAINERID="$ns" CNI_NETNS="/run/netns/$ns" CNI_IFNAME=eth0 CNI_PATH="$tmp/bin" \
    "$tmp/bin/bridge" < "$tmp/$ns-config.json" > "$tmp/$ns-result.json"
  jq --arg state "$tmp/receipts" '{name:"bloodk8s",type:"bloodk8s-guard",cniVersion:"1.0.0",stateDir:$state,prevResult:.}' "$tmp/$ns-result.json" > "$tmp/$ns-guard.json"
  if [[ $slot != 0 ]];then
    jq --arg cidr "$cidr" --arg receipt "$tmp/mesh-state/receipt.json" --arg cluster "$cluster" --arg epoch "$epoch"       '.+{podCIDR:$cidr,meshAssignment:{receipt:$receipt,clusterID:$cluster,nodeUID:"uid-seven",epoch:$epoch,minimumGeneration:7}}' "$tmp/$ns-guard.json" > "$tmp/$ns-dynamic.json"
    mv "$tmp/$ns-dynamic.json" "$tmp/$ns-guard.json"
  fi
}
guard_cmd() {
  local command=$1 ns=$2
  local file=${3:-"$tmp/$ns-guard.json"}
  CNI_COMMAND="$command" CNI_CONTAINERID="$ns" CNI_NETNS="/run/netns/$ns" CNI_IFNAME=eth0 CNI_PATH="$tmp/bin" \
    python3 "$REPO/network/bloodk8s-guard" < "$file"
}
make_pod "$server"
make_pod "$client"
server_ip=$(jq -r '.ips[0].address|split("/")[0]' "$tmp/$server-result.json")
client_ip=$(jq -r '.ips[0].address|split("/")[0]' "$tmp/$client-result.json")
client_mac=$(jq -r '.interfaces[.ips[0].interface].mac' "$tmp/$client-result.json")
server_mac=$(jq -r '.interfaces[.ips[0].interface].mac' "$tmp/$server-result.json")
client_veth=$(jq -r '.interfaces[]|select((.sandbox//"")=="" and .name!="blood0")|.name' "$tmp/$client-result.json")
server_veth=$(jq -r '.interfaces[]|select((.sandbox//"")=="" and .name!="blood0")|.name' "$tmp/$server-result.json")
printf 'guard real IPv4 HTTP\n' > "$tmp/index.html"
ip netns exec "$server" python3 -m http.server 8080 --bind "$server_ip" --directory "$tmp" > "$tmp/http.log" 2>&1 &
server_pid=$!
request() { ip netns exec "$client" curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 "$@" "http://$server_ip:8080/"; }
for _ in {1..30}; do
  if request >/dev/null 2>&1; then break; fi
  sleep .2
done
request | grep -Fx 'guard real IPv4 HTTP'
# Tampered host peer identity must fail before touching either veth.
jq --arg wrong "$server_veth" '(.prevResult.interfaces[]|select((.sandbox//"")=="" and .name!="blood0")|.name)=$wrong' \
  "$tmp/$client-guard.json" > "$tmp/wrong-peer.json"
if guard_cmd ADD "$client" "$tmp/wrong-peer.json"; then
  echo 'Accepted wrong veth identity' >&2; exit 1
fi
if [[ $slot != 0 ]];then
  # A colliding scope/epoch or CIDR from the wrong committed assignment
  # must be rejected before installing guard qdiscs on a valid veth.
  for mutation in '.podCIDR="10.244.8.0/24"' '.meshAssignment.nodeUID="uid-eight"' '.meshAssignment.epoch=("f"*64)' '.meshAssignment.minimumGeneration=8';do
    jq "$mutation" "$tmp/$client-guard.json" > "$tmp/wrong-scope.json"
    if guard_cmd ADD "$client" "$tmp/wrong-scope.json";then echo 'accepted wrong dynamic assignment';exit 1;fi
  done
fi
guard_cmd ADD "$server" >/dev/null
guard_cmd ADD "$client" >/dev/null
guard_cmd CHECK "$server"
guard_cmd CHECK "$client"
python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"
if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$server_ip" "${verify_args[@]}"; then
  echo "Accepted wrong receipt IP" >&2; exit 1
fi
request | grep -Fx 'guard real IPv4 HTTP'
if [[ $slot != 0 ]];then
  if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip";then echo 'legacy verifier accepted dynamic receipt';exit 1;fi
  if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "$cidr" "$cluster" uid-eight "$epoch";then echo 'wrong node UID accepted';exit 1;fi
  python3 "$REPO/network/mesh-sync.py" --quarantine --state-dir "$tmp/mesh-state"
  if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}";then echo 'quarantined worker remained admission-ready';exit 1;fi
  python3 "$REPO/network/mesh-sync.py" "$tmp/mesh-plan" --state-dir "$tmp/mesh-state" --private-key "$tmp/mesh-key"
  python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"
fi
# Real per-netns proof: no IPv6 address remains after ADD.
[[ $(ip netns exec "$client" sysctl -n net.ipv6.conf.eth0.disable_ipv6) == 1 ]]
[[ -z $(ip netns exec "$client" ip -6 addr show dev eth0 scope link) ]]
# Force destination neighbour to avoid confusing an ARP failure with the
# actual IPv4 egress source guard. Then send a TCP connection from a spoofed IP.
ip netns exec "$client" ip neigh replace "$server_ip" lladdr "$server_mac" dev eth0 nud permanent
counter() { tc -s filter show dev "$client_veth" "$1" pref 100 | awk '$1=="Sent" {print $4;exit}'; }
assert_increased() {
  local before=$1 after
  after=$(counter "$2")
  [[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ && $after -gt $before ]] || {
    tc -s filter show dev "$client_veth" "$2" >&2
    echo 'Expected real guard drop counter to increase' >&2; exit 1;
  }
}
deny_request() {
  if request "$@" >/dev/null 2>&1; then echo 'Spoofed connection unexpectedly passed' >&2; exit 1; fi
}
before=$(counter ingress)
ip netns exec "$client" ip addr add "$spoof/24" dev eth0
deny_request --interface "$spoof"
assert_increased "$before" ingress
ip netns exec "$client" ip addr del "$spoof/24" dev eth0
# An IPv4 packet with an incorrect source Ethernet address is likewise denied.
before=$(counter ingress)
ip netns exec "$client" ip link set eth0 address 02:de:ad:be:ef:01
deny_request
assert_increased "$before" ingress
ip netns exec "$client" ip link set eth0 address "$client_mac"
request | grep -Fx 'guard real IPv4 HTTP'
# Send malformed-for-this-binding ARP and raw IPv6 frames despite netns IPv6
# disable. Counters must prove the per-veth hook discarded each actual frame.
send_raw() {
  ip netns exec "$client" python3 - "$1" "$client_mac" "$server_mac" "$server_ip" "$spoof" <<'PY'
import socket, struct, sys
kind, src, dst, dst_ip, spoof = sys.argv[1:]
sm, dm = bytes.fromhex(src.replace(":","")), bytes.fromhex(dst.replace(":",""))
if kind == "arp":
    frame = b"\xff"*6+sm+struct.pack("!H",0x0806)+struct.pack("!HHBBH",1,0x0800,6,4,1)+sm+socket.inet_aton(spoof)+b"\x00"*6+socket.inet_aton(dst_ip)
else:
    frame = dm+sm+struct.pack("!H",0x86dd)+struct.pack("!IHBB16s16s",6<<28,0,59,64,socket.inet_pton(socket.AF_INET6,"fd00::a"),socket.inet_pton(socket.AF_INET6,"fd00::b"))
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as s:
    s.bind(("eth0",0)); s.send(frame)
PY
}
before=$(counter ingress); send_raw arp; assert_increased "$before" ingress
before=$(counter ingress); send_raw ipv6; assert_increased "$before" ingress
# Host-originated IPv6 cannot enter a guarded veth either.
before=$(counter egress)
python3 - "$client_mac" <<'PY'
import socket, struct, sys
dst=bytes.fromhex(sys.argv[1].replace(":",""))
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as s:
    s.bind(("blood0",0))
    src=s.getsockname()[4]
    frame=dst+src+struct.pack("!H",0x86dd)+struct.pack("!IHBB16s16s",6<<28,0,59,64,socket.inet_pton(socket.AF_INET6,"fd00::a"),socket.inet_pton(socket.AF_INET6,"fd00::b"))
    s.send(frame)
PY
assert_increased "$before" egress
guard_cmd CHECK "$client"
guard_cmd DEL "$client"
# DEL withdraws the receipt immediately but not kernel guard rules.
if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"; then
  echo "Deleting sandbox retained an admission receipt" >&2; exit 1
fi
before=$(counter ingress); send_raw arp; assert_increased "$before" ingress
request | grep -Fx 'guard real IPv4 HTTP'
echo 'PASS: real CNI veth source IPv4/MAC/ARP guard and IPv6 drop, including CHECK/DEL'
