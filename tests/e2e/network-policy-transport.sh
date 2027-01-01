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
pid=
cleanup() {
  [[ -z $pid ]] || kill "$pid" 2>/dev/null || true
  for ns in "$server" "$allowed" "$blocked"; do ip netns del "$ns" 2>/dev/null || true; done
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
  local known=""
  if [[ $# == 2 ]]; then known=",\"knownPodIPs\":$2"; fi
  python3 "$REPO/network/service-sync.py" - --state-dir "$tmp" <<JSON
{"services":[{"namespace":"default","name":"web","clusterIP":"10.96.0.2","ports":[{"protocol":"TCP","port":80,"endpoints":[{"ip":"10.244.0.2","port":8080}]}]}],"ingressPolicies":$1$known}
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
echo "PASS: direct same-bridge IPv4, Service DNAT ingress and managed-IP quarantine transport"
