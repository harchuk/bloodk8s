#!/usr/bin/env bash
# Privileged transport acceptance test, independent of Kubernetes API support.
# Real same-bridge IPv4 connections and Service DNAT through explicit rules
# format produced by the Blood planner (transport fixture, not API E2E).
set -euo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
[[ ${BLOODK8S_E2E_DISPOSABLE:-} == 1 && $(id -u) == 0 ]] || {
  echo 'Requires disposable rootful Linux with network namespace capabilities' >&2; exit 1;
}
if [[ ${1:-} != --inside ]]; then
  modprobe br_netfilter
  exec unshare --mount --net --propagation private bash "$0" --inside
fi
# sysfs must represent our test network namespace, not the host's interfaces.
mount -t sysfs sysfs /sys
ip link set lo up
ip link add blood0 type bridge
ip link set blood0 up
ip addr add 10.244.0.1/24 dev blood0
ip link set dev blood0 type bridge nf_call_iptables 1
[[ $(cat /sys/class/net/blood0/bridge/nf_call_iptables) == 1 ]]
sysctl -w net.ipv4.ip_forward=1 >/dev/null
tmp=$(mktemp -d)
prefix=bkpol-$$
server="$prefix-server"
allowed="$prefix-allowed"
blocked="$prefix-blocked"
external="$prefix-external"
ext_pid=
pid=
udp_pid=
cleanup() {
  [[ -z $pid ]] || kill "$pid" 2>/dev/null || true
  [[ -z $ext_pid ]] || kill "$ext_pid" 2>/dev/null || true
  [[ -z $udp_pid ]] || kill "$udp_pid" 2>/dev/null || true
  for ns in "$server" "$allowed" "$blocked" "$external"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT
make_pod() {
  local ns=$1 last=$2
  ip netns add "$ns"
  ip link add "v-$last" type veth peer name pod0 netns "$ns"
  ip link set "v-$last" master blood0 up
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip link set pod0 up
  ip netns exec "$ns" ip addr add "10.244.0.$last/24" dev pod0
  ip netns exec "$ns" ip route add default via 10.244.0.1
}
make_pod "$server" 2
make_pod "$allowed" 3
make_pod "$blocked" 4
printf 'real bridge server\n' > "$tmp/index.html"
ip netns exec "$server" python3 -m http.server 8080 --bind 10.244.0.2 --directory "$tmp" >"$tmp/http.log" 2>&1 &
pid=$!
# Each curl invocation creates a separate connection. No retries on expected
# rejection; a failed server or route cannot pass because both clients are
# proven reachable before and after policy changes.
request() { ip netns exec "$1" curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 "http://$2/"; }
must_allow() { request "$1" "$2" | grep -Fxq 'real bridge server'; }
must_deny() { if request "$1" "$2" >/dev/null 2>&1; then echo "Unexpectedly reachable: $1 -> $2" >&2; exit 1; fi; }
apply_plan() {
  local known="" bindings="" egress=""
  if (( $# >= 2 )); then known=",\"knownPodIPs\":$2"; fi
  if (( $# >= 3 )); then bindings=",\"podBindings\":$3"; fi
  if (( $# >= 4 )); then egress=",\"egressPolicies\":$4"; fi
  python3 "$REPO/network/service-sync.py" - --state-dir "$tmp" <<JSON
{"services":[{"namespace":"default","name":"web","clusterIP":"10.96.0.2","ports":[{"protocol":"TCP","port":80,"endpoints":[{"ip":"10.244.0.2","port":8080}]},{"protocol":"UDP","port":99,"endpoints":[{"ip":"10.244.0.2","port":9999}]}]}],"ingressPolicies":$1$known$bindings$egress}
JSON
}
# First prove unrestricted same-bridge and DNAT traffic.
apply_plan '[]'
for _ in {1..30}; do
  if request "$allowed" 10.244.0.2:8080 >/dev/null 2>&1; then break; fi
  sleep .2
done
must_allow "$allowed" 10.244.0.2:8080
must_allow "$blocked" 10.244.0.2:8080
must_allow "$allowed" 10.96.0.2:80
must_allow "$blocked" 10.96.0.2:80
# Default deny, plus additive explicit peer allowance against post-DNAT port.
apply_plan '[{"destinationIP":"10.244.0.2","allow":[{"sourceIP":"10.244.0.3","protocol":"TCP","port":8080}]}]'
must_allow "$allowed" 10.244.0.2:8080
must_allow "$allowed" 10.96.0.2:80
must_deny "$blocked" 10.244.0.2:8080
must_deny "$blocked" 10.96.0.2:80
# Prove rejection traversed the dedicated chain; no bridged bypass.
iptables -t filter -nvxL BLOODK8S-INGRESS
iptables -t filter -nvxL BLOODK8S-INGRESS | awk '$3=="DROP" && $1>0 {found=1} END {exit !found}'
# Removing the complete policy plan restores connectivity.
apply_plan '[]'
must_allow "$blocked" 10.244.0.2:8080
must_allow "$blocked" 10.96.0.2:80
# Explicit managed-IP quarantine is independent of destination isolation:
# an address omitted from the fresh observed-sandbox snapshot must not talk.
apply_plan '[]' '["10.244.0.2","10.244.0.3"]'
must_allow "$allowed" 10.244.0.2:8080
must_allow "$allowed" 10.96.0.2:80
must_deny "$blocked" 10.244.0.2:8080
must_deny "$blocked" 10.96.0.2:80
iptables -t filter -nvxL BLOODK8S-QSRC | awk '$3=="DROP" && $1>0 {found=1} END {exit !found}'
# A legacy writer cannot silently disable the quarantine.
if apply_plan '[]' >/dev/null 2>&1; then
  echo "Legacy snapshot disabled quarantine" >&2; exit 1
fi
must_deny "$blocked" 10.244.0.2:8080
# A no-longer-observed destination is quarantined even if a stale Service
# still DNATs to the address; it may only be released by a fresh plan.
apply_plan '[]' '["10.244.0.3","10.244.0.4"]'
must_deny "$allowed" 10.244.0.2:8080
must_deny "$allowed" 10.96.0.2:80
iptables -t filter -nvxL BLOODK8S-QDST | awk '$3=="DROP" && $1>0 {found=1} END {exit !found}'
apply_plan '[]' '["10.244.0.2","10.244.0.3","10.244.0.4"]'
must_allow "$blocked" 10.244.0.2:8080
must_allow "$blocked" 10.96.0.2:80
# Address reuse can inherit ESTABLISHED UDP state if only an IP allowlist
# is used. Exercise real direct and DNAT sockets with fixed source ports.
ip netns exec "$server" python3 -u -c '
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("10.244.0.2",9999))
while True:
    data,peer=s.recvfrom(1024);s.sendto(data,peer)
' > "$tmp/udp.log" 2>&1 &
udp_pid=$!
udp_request() {
  ip netns exec "$allowed" python3 - "$1" "$2" "$3" <<'PYUDP'
import socket,sys
host,port,source=sys.argv[1:];s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("10.244.0.3",int(source)));s.settimeout(1)
s.sendto(b"fresh real udp",(host,int(port)))
assert s.recvfrom(1024)[0]==b"fresh real udp"
PYUDP
}
all_known='["10.244.0.2","10.244.0.3","10.244.0.4"]'
initial_bindings='[{"uid":"server-a","sandboxID":"sb-a","ip":"10.244.0.2"},{"uid":"client-a","sandboxID":"sb-b","ip":"10.244.0.3"},{"uid":"client-b","sandboxID":"sb-c","ip":"10.244.0.4"}]'
new_bindings='[{"uid":"server-b","sandboxID":"sb-new","ip":"10.244.0.2"},{"uid":"client-a","sandboxID":"sb-b","ip":"10.244.0.3"},{"uid":"client-b","sandboxID":"sb-c","ip":"10.244.0.4"}]'
apply_plan '[]' "$all_known" "$initial_bindings"
for _ in {1..20}; do
  if udp_request 10.244.0.2 9999 49999 >/dev/null 2>&1; then break; fi
  sleep .2
done
udp_request 10.244.0.2 9999 49999
udp_request 10.96.0.2 99 49998
# Direct and DNAT paths populated reply-src tuples of the old backend.
conntrack -L -f ipv4 --reply-src 10.244.0.2 -p udp | grep -q 'sport=9999'
# Model an explicitly changed sandbox identity at identical CNI address.
# The transport must stage quarantine and purge old conntrack state before
# publishing the new identity. This is NOT a real containerd identity E2E.
apply_plan '[{"destinationIP":"10.244.0.2","allow":[]}]' "$all_known" "$new_bindings"
[[ -z $(conntrack -L -f ipv4 --reply-src 10.244.0.2 -p udp) ]]
for request in '10.244.0.2 9999 49999' '10.96.0.2 99 49998'; do
  if udp_request $request >/dev/null 2>&1; then
    echo "Old UDP session bypassed reused-address policy: $request" >&2; exit 1
  fi
done
# Explicit UDP backend-port/peer allow admits new sessions on the same
# identity. Other protocols still remain denied by the isolated destination.
apply_plan '[{"destinationIP":"10.244.0.2","allow":[{"sourceIP":"10.244.0.3","protocol":"UDP","port":9999}]}]' "$all_known" "$new_bindings"
udp_request 10.244.0.2 9999 49999
udp_request 10.96.0.2 99 49998
must_deny "$allowed" 10.244.0.2:8080
must_deny "$allowed" 10.96.0.2:80
echo "PASS: bridge, Service DNAT, managed quarantine, and conntrack identity replacement transport"

# Dual-direction filter checks, on fresh TCP connections.
ingress_allow='[{"destinationIP":"10.244.0.2","allow":[{"sourceIP":"10.244.0.3","protocol":"TCP","port":8080}]}]'
egress_allow='[{"sourceIP":"10.244.0.3","allow":[{"destinationIP":"10.244.0.2","protocol":"TCP","port":8080}]}]'
ingress_deny='[{"destinationIP":"10.244.0.2","allow":[]}]'
egress_deny='[{"sourceIP":"10.244.0.3","allow":[]}]'
for matrix in neither ingress-only egress-only both; do
  case "$matrix" in
    neither) i=$ingress_deny; e=$egress_deny ;;
    ingress-only) i=$ingress_allow; e=$egress_deny ;;
    egress-only) i=$ingress_deny; e=$egress_allow ;;
    both) i=$ingress_allow; e=$egress_allow ;;
  esac
  apply_plan "$i" "$all_known" "$new_bindings" "$e"
  for addr in 10.244.0.2:8080 10.96.0.2:80; do
    if [[ $matrix == both ]]; then must_allow "$allowed" "$addr"; else must_deny "$allowed" "$addr"; fi
  done
done
# Active egress cannot be erased by an older snapshot.
if apply_plan "$ingress_allow" "$all_known" "$new_bindings" 2>/dev/null; then exit 1; fi
# Egress default deny plus ingress allow is not bypassed; record actual drop.
apply_plan "$ingress_allow" "$all_known" "$new_bindings" "$egress_deny"
must_deny "$allowed" 10.244.0.2:8080
iptables -t filter -nvxL BLOODK8S-EGRESS | awk '$3=="DROP" && $1>0 {found=1} END {exit !found}'
apply_plan '[]' "$all_known" "$new_bindings" '[]'
must_allow "$allowed" 10.244.0.2:8080
must_allow "$allowed" 10.96.0.2:80
echo "PASS: independent ingress and egress decisions on direct and DNAT paths"

# A routed isolated test network represents an external IPv4 endpoint; never
# contact the Internet. Selector-only egress must not permit this destination.
ip netns add "$external"
ip link add ext-host type veth peer name ext0 netns "$external"
ip addr add 198.18.0.1/30 dev ext-host
ip link set ext-host up
ip -n "$external" link set lo up
ip -n "$external" addr add 198.18.0.2/30 dev ext0
ip -n "$external" link set ext0 up
ip -n "$external" route add 10.244.0.0/24 via 198.18.0.1
ip netns exec "$external" python3 -m http.server 8080 --bind 198.18.0.2 --directory "$tmp" >"$tmp/external.log" 2>&1 &
ext_pid=$!
for _ in {1..30}; do
  if request "$allowed" 198.18.0.2:8080 >/dev/null 2>&1; then break; fi
  sleep .2
done
must_allow "$allowed" 198.18.0.2:8080
apply_plan '[]' "$all_known" "$new_bindings" "$egress_allow"
must_deny "$allowed" 198.18.0.2:8080
must_allow "$allowed" 10.244.0.2:8080
apply_plan '[]' "$all_known" "$new_bindings" '[{"sourceIP":"10.244.0.3","allow":[{"destinationIP":null,"protocol":"TCP","port":8080}]}]'
must_allow "$allowed" 198.18.0.2:8080
must_allow "$allowed" 10.244.0.2:8080
apply_plan '[]' "$all_known" "$new_bindings" "$egress_deny"
must_deny "$allowed" 198.18.0.2:8080
must_allow "$blocked" 198.18.0.2:8080
apply_plan '[]' "$all_known" "$new_bindings" '[]'
must_allow "$allowed" 198.18.0.2:8080
echo "PASS: routed external IPv4 restriction and wildcard egress, no Internet access"
# Reused source sandbox IP must not inherit an established egress flow,
# including an identical UDP tuple through Service DNAT.
udp_ingress='[{"destinationIP":"10.244.0.2","allow":[{"sourceIP":"10.244.0.3","protocol":"UDP","port":9999}]}]'
udp_egress='[{"sourceIP":"10.244.0.3","allow":[{"destinationIP":"10.244.0.2","protocol":"UDP","port":9999}]}]'
apply_plan "$udp_ingress" "$all_known" "$new_bindings" "$udp_egress"
udp_request 10.244.0.2 9999 49997
udp_request 10.96.0.2 99 49996
conntrack -L -f ipv4 --orig-src 10.244.0.3 -p udp | grep -q 'sport=49997'
client_reused='[{"uid":"server-b","sandboxID":"sb-new","ip":"10.244.0.2"},{"uid":"client-new","sandboxID":"sb-client-new","ip":"10.244.0.3"},{"uid":"client-b","sandboxID":"sb-c","ip":"10.244.0.4"}]'
apply_plan "$udp_ingress" "$all_known" "$client_reused" "$egress_deny"
[[ -z $(conntrack -L -f ipv4 --orig-src 10.244.0.3 -p udp) ]]
for request in '10.244.0.2 9999 49997' '10.96.0.2 99 49996'; do
  if udp_request $request >/dev/null 2>&1; then echo "Old source identity bypassed egress policy" >&2; exit 1; fi
done
apply_plan "$udp_ingress" "$all_known" "$client_reused" "$udp_egress"
udp_request 10.244.0.2 9999 49997
udp_request 10.96.0.2 99 49996
echo 'PASS: reused source identity fenced before egress publication'
# A real existing UDP flow with its admission mark withdrawn must not
# become an allowed reverse flow from conntrack ESTABLISHED alone.
# Exercise the actual kernel tuple (not a fabricated policy status).
apply_plan '[]' "$all_known" "$client_reused" '[]'
udp_request 10.244.0.2 9999 49995
# Actual admitted flow was marked by the policy mechanism. Clear only that
# exact test tuple's dedicated admission bit, modeling an unmarked old flow.
conntrack -L -f ipv4 --orig-src 10.244.0.3 -p udp | grep 'sport=49995' | grep -q 'mark=536870912'
conntrack -U -f ipv4 -p udp --orig-src 10.244.0.3 --orig-dst 10.244.0.2 --sport 49995 --dport 9999 --mark 0
conntrack -L -f ipv4 --orig-src 10.244.0.3 -p udp | grep 'sport=49995' | grep -q 'mark=0'
# Deny either independent direction as well. A legitimate reverse packet on
# the pre-existing tuple must hit the unmarked ESTABLISHED reply drop.
apply_plan '[{"destinationIP":"10.244.0.3","allow":[]}]' "$all_known" "$client_reused" "$egress_deny"
ip netns exec "$allowed" python3 - <<'PYDENIED' &
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("10.244.0.3",49995));s.settimeout(3)
try:
    data,_=s.recvfrom(1024)
except socket.timeout:
    pass
else:
    raise SystemExit("unapproved reverse packet received: "+repr(data))
PYDENIED
reverse_test_pid=$!
sleep .5
# Use the same backend port from a real UDP socket (stop echo server first,
# which frees its port without deleting the kernel connection tuple).
kill "$udp_pid";wait "$udp_pid" 2>/dev/null || true;udp_pid=
ip netns exec "$server" python3 - <<'PYREVERSE'
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("10.244.0.2",9999))
s.sendto(b"cooperating-unapproved-reply",("10.244.0.3",49995))
PYREVERSE
wait "$reverse_test_pid"
iptables -t filter -nvxL BLOODK8S-FORWARD | grep 'ctdir REPLY' | awk '$3=="DROP" && $1>0 {found=1} END {exit !found}'
apply_plan '[]' "$all_known" "$client_reused" '[]'
echo 'PASS: conntrack alone cannot turn an unmarked original flow into an admitted reply'
