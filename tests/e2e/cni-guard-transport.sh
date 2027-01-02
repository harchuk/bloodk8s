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
  if [[ $slot != 0 ]];then modprobe wireguard;modprobe br_netfilter;fi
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
gate_pid=
cleanup() {
  [[ -z $gate_pid ]] || kill -KILL "$gate_pid" 2>/dev/null || true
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
local_gate(){
  python3 - "$REPO/network/mesh-lease-kernel.py" "$@" <<'PY'
import importlib.util,sys,time
spec=importlib.util.spec_from_file_location("kernel",sys.argv[1]);k=importlib.util.module_from_spec(spec);spec.loader.exec_module(k)
op=sys.argv[2]
if op=="close":k.prepare_closed()
elif op=="arm":k.arm(time.monotonic_ns()+int(sys.argv[3])*k.SECOND)
elif op=="active":k.verify(True)
elif op=="inactive":k.verify(False)
else:raise ValueError("unknown test operation")
PY
}
if [[ $slot != 0 ]];then
  # Actual mesh mechanism receipt, not a synthetic "applied" fixture.
  ip link add mesh-underlay type dummy
  ip addr add 192.168.50.2/24 dev mesh-underlay
  ip link set mesh-underlay up
  ip link add blood0 type bridge
  ip addr add "$gateway/24" dev blood0
  ip link set blood0 up
  ip link set dev blood0 type bridge nf_call_iptables 1
  [[ $(cat /sys/class/net/blood0/bridge/nf_call_iptables) == 1 ]]
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  iptables -w 5 -P FORWARD DROP
  local_gate close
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
# Legacy fixture verifies ungated baseline before adding the source guard.
# The dynamic worker's actual kernel gate must remain closed until after
# both chained guard ADD/CHECK receipts exist; do not expect pregrant HTTP.
if [[ $slot == 0 ]];then
  for _ in {1..30}; do
    if request >/dev/null 2>&1; then break; fi
    sleep .2
  done
  request | grep -Fx 'guard real IPv4 HTTP'
fi
# Reproduce the actual observed host-only divergence between pinned bridge
# CNI ADD result and guard ADD, with a legitimate kernel MAC change on this
# exact owned host endpoint. This does not assert who caused the CI race.
host_mac() { ip -j -d link show dev "$1" | jq -er '.[0].address'; }
expected_client_host=$(jq -r '.interfaces[]|select((.sandbox//"")=="" and .name!="blood0")|.mac' "$tmp/$client-result.json")
expected_server_host=$(jq -r '.interfaces[]|select((.sandbox//"")=="" and .name!="blood0")|.mac' "$tmp/$server-result.json")
bridge_mac_before=$(host_mac blood0)
drift=02:fe:ed:cf:ab:19
[[ $drift != "$expected_client_host" && $drift != "$expected_server_host" && $drift != "$client_mac" && $drift != "$server_mac" && $drift != "$bridge_mac_before" ]]
ip link set dev "$client_veth" address "$drift"
[[ $(host_mac "$client_veth") == "$drift" && $(host_mac "$client_veth") != "$expected_client_host" ]]
# Tampered host peer identity must fail before touching either veth, even
# when the forgery supplies the other valid actual host MAC.
server_before=$(host_mac "$server_veth")
jq --arg wrong "$server_veth" --arg mac "$server_before" '(.prevResult.interfaces[]|select((.sandbox//"")=="" and .name!="blood0"))|= . + {name:$wrong,mac:$mac}' \
  "$tmp/$client-guard.json" > "$tmp/wrong-peer.json"
if guard_cmd ADD "$client" "$tmp/wrong-peer.json" > "$tmp/wrong-peer-out"; then
  echo 'Accepted wrong veth identity with matching other MAC' >&2; exit 1
fi
grep -Eq 'host-peer-index-mismatch|pod-peer-index-mismatch|host-peer-namespace-id-mismatch' "$tmp/wrong-peer-out"
[[ $(host_mac "$client_veth") == "$drift" && $(host_mac "$server_veth") == "$server_before" ]]
# A malformed/multicast prior host MAC or wrong allocated Pod MAC cannot
# trigger even the ADD-only host pin. The exact legitimate drift remains.
for bad in invalid 01:fe:ed:cf:ab:19 00:00:00:00:00:00;do
  jq --arg mac "$bad" '(.prevResult.interfaces[]|select((.sandbox//"")=="" and .name!="blood0")|.mac)=$mac' "$tmp/$client-guard.json" > "$tmp/wrong-mac.json"
  if guard_cmd ADD "$client" "$tmp/wrong-mac.json" > "$tmp/wrong-mac-out";then echo 'accepted invalid host allocation MAC';exit 1;fi
  [[ $(host_mac "$client_veth") == "$drift" ]]
done
jq --arg mac "$drift" '(.prevResult.interfaces[.prevResult.ips[0].interface].mac)=$mac' "$tmp/$client-guard.json" > "$tmp/wrong-pod-mac.json"
if guard_cmd ADD "$client" "$tmp/wrong-pod-mac.json" > "$tmp/wrong-pod-mac-out";then echo 'accepted wrong allocated Pod MAC';exit 1;fi
grep -Fq 'actual MAC differs from CNI allocation' "$tmp/wrong-pod-mac-out"
[[ $(host_mac "$client_veth") == "$drift" && $(host_mac "$server_veth") == "$server_before" ]]
client_qdisc=$(tc qdisc show dev "$client_veth");server_qdisc=$(tc qdisc show dev "$server_veth")
[[ $client_qdisc != *clsact* && $server_qdisc != *clsact* ]]
if [[ $slot != 0 ]];then
  # A colliding scope/epoch or CIDR from the wrong committed assignment
  # must be rejected before installing guard qdiscs on a valid veth.
  for mutation in '.podCIDR="10.244.8.0/24"' '.meshAssignment.nodeUID="uid-eight"' '.meshAssignment.epoch=("f"*64)' '.meshAssignment.minimumGeneration=8';do
    jq "$mutation" "$tmp/$client-guard.json" > "$tmp/wrong-scope.json"
    if guard_cmd ADD "$client" "$tmp/wrong-scope.json";then echo 'accepted wrong dynamic assignment';exit 1;fi
  done
fi
guard_cmd ADD "$server" > "$tmp/$server-guard-result.json"
guard_cmd ADD "$client" > "$tmp/$client-guard-result.json"
# Restore the original CNI host MAC, never adopt drift; both normal and
# repaired ADD explicitly pin NET_ADDR_SET. Bridge and Pod MACs stay intact.
[[ $(host_mac "$client_veth") == "$expected_client_host" && $(host_mac "$server_veth") == "$expected_server_host" && $(host_mac blood0) == "$bridge_mac_before" ]]
[[ $(cat /sys/class/net/"$client_veth"/addr_assign_type) == 3 && $(cat /sys/class/net/"$server_veth"/addr_assign_type) == 3 ]]
[[ $(ip netns exec "$client" ip -j link show dev eth0 | jq -er '.[0].address') == "$client_mac" ]]
jq -e --arg mac "$expected_client_host" '.interfaces[]|select((.sandbox//"")=="" and .name!="blood0")|.mac==$mac' "$tmp/$client-guard-result.json"
bridge_check_client() {
  jq --slurpfile result "$tmp/$client-guard-result.json" '.prevResult=$result[0]' "$tmp/$client-config.json" > "$tmp/$client-bridge-check.json"
  CNI_COMMAND=CHECK CNI_CONTAINERID="$client" CNI_NETNS="/run/netns/$client" CNI_IFNAME=eth0 CNI_PATH="$tmp/bin" \
    "$tmp/bin/bridge" < "$tmp/$client-bridge-check.json"
}
bridge_check_client
guard_cmd CHECK "$server"
guard_cmd CHECK "$client"
python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"
# After receipt publication a changed MAC is no longer repairable. Guard
# CHECK and native receipt proof both refuse; neither changes the interface.
ip link set dev "$client_veth" address "$drift"
if guard_cmd CHECK "$client" > "$tmp/post-drift-check";then echo 'CHECK accepted later host MAC drift';exit 1;fi
grep -Fq 'host-mac-mismatch' "$tmp/post-drift-check"
if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}" > "$tmp/post-drift-receipt";then echo 'receipt accepted later host MAC drift';exit 1;fi
grep -Fq 'host-mac-mismatch' "$tmp/post-drift-receipt"
[[ $(host_mac "$client_veth") == "$drift" ]]
tc qdisc show dev "$client_veth" | grep -q clsact
# Explicit test-owner restoration (not guard CHECK) permits exact proof again.
ip link set dev "$client_veth" address "$expected_client_host"
bridge_check_client
guard_cmd CHECK "$client"
python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"
echo 'PASS: real owned veth ADD restores original CNI host MAC, exact NET_ADDR_SET, upstream CHECK; cross-veth/malformed/Pod MAC denial and later CHECK/receipt drift refusal'
if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$server_ip" "${verify_args[@]}"; then
  echo "Accepted wrong receipt IP" >&2; exit 1
fi
if [[ $slot != 0 ]];then
  # Both actual chained guards have been installed and checked before
  # any grant. Verify both durable CNI identities independently.
  python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"
  python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$server" "$server_ip" "${verify_args[@]}"
  # Confirm actual application before proving denial, not merely a dead
  # listener.
  for _ in {1..30};do
    if ip netns exec "$server" curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 "http://$server_ip:8080/" | grep -Fxq 'guard real IPv4 HTTP';then break;fi
    sleep .2
  done
  ip netns exec "$server" curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 "http://$server_ip:8080/" | grep -Fxq 'guard real IPv4 HTTP'
  local_gate inactive
  if request >/dev/null 2>&1;then echo 'raw same-worker Pod traffic before kernel grant';exit 1;fi
  # Mechanism-only fixture; actual native worker authorizes the same
  # atomic grant only after verified authenticated ACK. Kill the actual
  # grant process while valid, with no cleanup or watchdog running.
  python3 -c 'import importlib.util,sys,time,pathlib
spec=importlib.util.spec_from_file_location("kernel",sys.argv[1]);k=importlib.util.module_from_spec(spec);spec.loader.exec_module(k)
k.arm(time.monotonic_ns()+10*k.SECOND);pathlib.Path(sys.argv[2]).touch();time.sleep(120)' "$REPO/network/mesh-lease-kernel.py" "$tmp/local-gate-armed" & gate_pid=$!
  for _ in {1..30};do [[ -f "$tmp/local-gate-armed" ]] && break;sleep .1;done
  [[ -f "$tmp/local-gate-armed" ]];local_gate active
  request | grep -Fx 'guard real IPv4 HTTP'
  kill -KILL "$gate_pid";wait "$gate_pid" || true;gate_pid=
  sleep 8
  local_gate inactive
  if request >/dev/null 2>&1;then echo 'expired raw local kernel gate allowed direct traffic';exit 1;fi
  # Actual guard receipt and mesh remain, so denial is the traffic lease,
  # not disappearing veth or synthetic runtime status.
  python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"
  python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$server" "$server_ip" "${verify_args[@]}"
  local_gate arm 15
  request | grep -Fx 'guard real IPv4 HTTP'
  local_gate close
  if request >/dev/null 2>&1;then echo 'withdrawn raw local kernel gate allowed traffic';exit 1;fi
  # Remaining legacy mechanism guard checks own the entire disposable
  # namespace and do not run a native worker ACK. Remove only test-owned
  # timed tables after proving both fences; keep FORWARD policy DROP.
  nft delete table inet bloodk8s_peer_lease_v1
  nft delete table inet bloodk8s_local_lease_v1
  echo 'PASS: actual same-worker guarded raw Pod-to-Pod HTTP under restrictive FORWARD, both atomic kernel gates, SIGKILL expiry with real CNI intact, recovery and withdrawal'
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
# DEL still withdraws receipt after a later legitimate host-only change; it
# must not repair the MAC nor remove restrictive kernel filters.
ip link set dev "$client_veth" address "$drift"
if guard_cmd CHECK "$client" > "$tmp/del-drift-check";then echo 'CHECK accepted drift before DEL';exit 1;fi
grep -Fq 'host-mac-mismatch' "$tmp/del-drift-check"
guard_cmd DEL "$client"
[[ $(host_mac "$client_veth") == "$drift" && ! -e "$tmp/receipts/$client.json" ]]
# DEL withdraws the receipt immediately but not kernel guard rules.
if python3 "$REPO/network/bloodk8s-guard" --verify-receipt "$tmp/receipts" "$client" "$client_ip" "${verify_args[@]}"; then
  echo "Deleting sandbox retained an admission receipt" >&2; exit 1
fi
before=$(counter ingress); send_raw arp; assert_increased "$before" ingress
request | grep -Fx 'guard real IPv4 HTTP'
[[ -f "$tmp/ipam/bloodk8s/$client_ip" ]]
CNI_COMMAND=DEL CNI_CONTAINERID="$client" CNI_NETNS="/run/netns/$client" CNI_IFNAME=eth0 CNI_PATH="$tmp/bin" \
  "$tmp/bin/bridge" < "$tmp/$client-config.json"
ip -j link show | jq -e --arg name "$client_veth" 'all(.[]; .ifname!=$name)'
ip netns exec "$client" ip -j link show | jq -e 'all(.[]; .ifname!="eth0")'
[[ ! -e "$tmp/ipam/bloodk8s/$client_ip" ]]
echo 'PASS: real CNI veth source IPv4/MAC/ARP guard and IPv6 drop, including CHECK/DEL after drift and actual bridge/IPAM cleanup'
