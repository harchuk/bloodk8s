#!/usr/bin/env bash
# Real pinned CNI bridge ADD + chained veth guard, in a private host netns.
# Do not execute this on a shared/production machine.
set -euo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
[[ ${BLOODK8S_E2E_DISPOSABLE:-} == 1 && $(id -u) == 0 ]] || {
  echo 'Requires disposable rootful Linux' >&2; exit 1;
}
if [[ ${1:-} != --inside ]]; then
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
make_pod() {
  local ns=$1
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
  jq --arg data "$tmp/ipam" '.plugins[0]+{name:"bloodk8s",cniVersion:"1.0.0"} | .ipam.dataDir=$data' \
    "$REPO/network/10-bloodk8s.conflist" > "$tmp/$ns-config.json"
  CNI_COMMAND=ADD CNI_CONTAINERID="$ns" CNI_NETNS="/run/netns/$ns" CNI_IFNAME=eth0 CNI_PATH="$tmp/bin" \
    "$tmp/bin/bridge" < "$tmp/$ns-config.json" > "$tmp/$ns-result.json"
  jq --arg state "$tmp/receipts" '{name:"bloodk8s",type:"bloodk8s-guard",cniVersion:"1.0.0",stateDir:$state,prevResult:.}' "$tmp/$ns-result.json" > "$tmp/$ns-guard.json"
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
guard_cmd ADD "$server" >/dev/null
guard_cmd ADD "$client" >/dev/null
guard_cmd CHECK "$server"
guard_cmd CHECK "$client"
python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip"
if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$server_ip"; then
  echo "Accepted wrong receipt IP" >&2; exit 1
fi
request | grep -Fx 'guard real IPv4 HTTP'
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
ip netns exec "$client" ip addr add 10.244.0.253/24 dev eth0
deny_request --interface 10.244.0.253
assert_increased "$before" ingress
ip netns exec "$client" ip addr del 10.244.0.253/24 dev eth0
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
  ip netns exec "$client" python3 - "$1" "$client_mac" "$server_mac" "$server_ip" <<'PY'
import socket, struct, sys
kind, src, dst, dst_ip = sys.argv[1:]
sm, dm = bytes.fromhex(src.replace(":","")), bytes.fromhex(dst.replace(":",""))
if kind == "arp":
    frame = b"\xff"*6+sm+struct.pack("!H",0x0806)+struct.pack("!HHBBH",1,0x0800,6,4,1)+sm+socket.inet_aton("10.244.0.253")+b"\x00"*6+socket.inet_aton(dst_ip)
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
if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip"; then
  echo "Deleting sandbox retained an admission receipt" >&2; exit 1
fi
before=$(counter ingress); send_raw arp; assert_increased "$before" ingress
request | grep -Fx 'guard real IPv4 HTTP'
echo 'PASS: real CNI veth source IPv4/MAC/ARP guard and IPv6 drop, including CHECK/DEL'
