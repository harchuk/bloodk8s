#!/usr/bin/env bash
# Actual encrypted routed traffic in a disposable host's PRIVATE netns only.
# Not a multi-node Kubernetes cluster test or a claim of worker integration.
set -Eeuo pipefail
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
[[ ${BLOODK8S_E2E_DISPOSABLE:-} == 1 && $EUID == 0 ]] || { echo 'Requires disposable rootful Linux VM'; exit 1; }
if [[ ${1:-} != --inside ]]; then
  command -v wg >/dev/null || { echo 'Install wireguard-tools'; exit 1; }
  modprobe wireguard
  modprobe xt_time
  modprobe br_netfilter
  exec unshare --mount --net --propagation private bash "$0" --inside
fi
mount -t sysfs sysfs /sys
tmp=$(mktemp -d); chmod 700 "$tmp"
prefix=bkmesh-$$
a=$prefix-a; b=$prefix-b; pa=$prefix-pa; pb=$prefix-pb
pids=()
cleanup(){
  for p in "${pids[@]}";do if jobs -pr | grep -Fxq "$p";then kill "$p" 2>/dev/null || true;fi;done
  for ns in "$pa" "$pb" "$a" "$b";do ip netns del "$ns" 2>/dev/null || true;done
  rm -rf "$tmp"
}
trap cleanup EXIT
for ns in "$a" "$b" "$pa" "$pb";do ip netns add "$ns";ip -n "$ns" link set lo up;done
ip link add under-a netns "$a" type veth peer name under-b netns "$b"
ip -n "$a" addr add 192.168.50.2/24 dev under-a
ip -n "$b" addr add 192.168.50.3/24 dev under-b
ip -n "$a" link set under-a up;ip -n "$b" link set under-b up
make_node(){
  local node=$1 pod=$2 slot=$3
  ip -n "$node" link add blood0 type bridge
  ip -n "$node" addr add "10.244.$slot.1/24" dev blood0
  ip -n "$node" link set blood0 up
  ip -n "$node" link set dev blood0 type bridge nf_call_iptables 1
  ip netns exec "$node" unshare --mount --propagation private sh -c 'mount -t sysfs sysfs /sys; test "$(cat /sys/class/net/blood0/bridge/nf_call_iptables)" = 1'
  ip link add "vp-$slot" netns "$node" type veth peer name pod0 netns "$pod"
  ip -n "$node" link set "vp-$slot" master blood0 up
  ip -n "$pod" addr add "10.244.$slot.2/24" dev pod0
  ip -n "$pod" link set pod0 up
  ip -n "$pod" route add default via "10.244.$slot.1"
  ip netns exec "$node" sysctl -w net.ipv4.ip_forward=1 >/dev/null
}
make_node "$a" "$pa" 1
make_node "$b" "$pb" 2
umask 077
wg genkey > "$tmp/key-a"; wg genkey > "$tmp/key-b"
pub_a=$(wg pubkey < "$tmp/key-a"); pub_b=$(wg pubkey < "$tmp/key-b")
one=$(jq -n --arg pub "$pub_a" '{nodeName:"node-a",nodeUID:"uid-a",epoch:("a"*64),podCIDR:"10.244.1.0/24",transportIPv4:"192.168.50.2",transportPort:51820,publicKey:$pub}')
two=$(jq -n --arg pub "$pub_b" '{nodeName:"node-b",nodeUID:"uid-b",epoch:("b"*64),podCIDR:"10.244.2.0/24",transportIPv4:"192.168.50.3",transportPort:51820,publicKey:$pub}')
plan(){
  jq -n --argjson local "$1" --argjson peers "$2" --argjson gen "$3" '{clusterID:("c"*64),generation:$gen,local:$local,peers:$peers}'
}
plan "$one" "[$two]" 2 > "$tmp/a-v2"
plan "$two" "[$one]" 2 > "$tmp/b-v2"
apply(){
  local ns=$1 key=$2 file=$3
  ip netns exec "$ns" python3 "$REPO/network/mesh-sync.py" "$file" --state-dir "$tmp/state-$key" --private-key "$tmp/key-$key"
}
apply "$a" a "$tmp/a-v2"
apply "$b" b "$tmp/b-v2"
# Real dedicated workers may have restrictive host defaults. Only the
# exact authenticated direct-peer/Service permission may carry traffic.
ip netns exec "$a" iptables -w 5 -P FORWARD DROP
ip netns exec "$b" iptables -w 5 -P FORWARD DROP
jq -e '.applied and .generation==2' "$tmp/state-a/receipt.json"
jq -e '.applied and .generation==2' "$tmp/state-b/receipt.json"
ip -n "$a" route show 10.244.2.0/24 | grep -q 'dev bloodwg0'
ip -n "$b" route show 10.244.1.0/24 | grep -q 'dev bloodwg0'
# Host underlay routes are unchanged.
ip -n "$a" route show 192.168.50.0/24 | grep -q 'dev under-a'
mkdir -m 755 "$tmp/web"
echo 'node-b real HTTP' > "$tmp/web/index.html"
ip netns exec "$pb" python3 -m http.server 8080 --bind 10.244.2.2 --directory "$tmp/web" > "$tmp/http-b" 2>&1 & pids+=("$!")
ip netns exec "$pa" python3 -m http.server 8080 --bind 10.244.1.2 --directory "$tmp/web" > "$tmp/http-a" 2>&1 & pids+=("$!")
request(){ ip netns exec "$1" curl --noproxy '*' -fsS --connect-timeout 2 --max-time 3 "http://$2:8080/"; }
for _ in {1..20};do if request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP';then break;fi;sleep 1;done
request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP'
request "$pb" 10.244.1.2 | grep -Fxq 'node-b real HTTP'
# A foreign earlier ACCEPT must invalidate actual peer proof. Reapply the
# exact current generation to restore owned leading hooks, preserving
# unrelated rules and their ordering.
ip netns exec "$a" iptables -w 5 -I FORWARD 1 -j ACCEPT
mesh_hooks(){ ip netns exec "$a" python3 - "$REPO/network/mesh-sync.py" <<'PY'
import importlib.util,sys
spec=importlib.util.spec_from_file_location("mesh",sys.argv[1])
mesh=importlib.util.module_from_spec(spec);spec.loader.exec_module(mesh)
mesh.verify_hooks()
PY
}
if mesh_hooks;then echo 'shadowed peer hook accepted';exit 1;fi
apply "$a" a "$tmp/a-v2"
mesh_hooks
ip netns exec "$a" iptables -w 5 -C FORWARD -j ACCEPT
# Preservation was proved. Remove only the earlier test-owned foreign
# ACCEPT, so it cannot mask the restrictive direct and Service tests.
ip netns exec "$a" iptables -w 5 -D FORWARD -j ACCEPT
request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP'
request "$pb" 10.244.1.2 | grep -Fxq 'node-b real HTTP'
echo 'PASS: exact bidirectional encrypted peer traffic under both restrictive FORWARD DROP policies'
# Prove actual encrypted peer handshake and transferred bytes.
ip netns exec "$a" wg show bloodwg0 latest-handshakes | awk '$2>0 {ok=1} END {exit !ok}'
ip netns exec "$b" wg show bloodwg0 transfer | awk '$2>0 && $3>0 {ok=1} END {exit !ok}'
# Actual monotonic kernel peer lease: routes/interface/iptables can be
# applied, but no direct peer traffic before the independent timed grant.
# Mechanism-only fixture uses a bounded monotonic deadline. Actual worker
# tests exercise authenticated server ACK integration separately.
lease_gate(){
  local namespace=$1 op=$2; shift 2
  ip netns exec "$namespace" python3 - "$REPO/network/mesh-lease-kernel.py" "$op" "$@" <<'PY'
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
lease_gate "$a" close;lease_gate "$b" close
if request "$pa" 10.244.2.2 >/dev/null 2>&1;then echo 'direct traffic before kernel grant';exit 1;fi
lease_gate "$a" arm 12;lease_gate "$b" arm 12
request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP'
request "$pb" 10.244.1.2 | grep -Fxq 'node-b real HTTP'
sleep 3
# Renew using one atomic transaction while traffic is still active. Kill
# the actual process that armed node A, without running any cleanup handler.
ip netns exec "$a" python3 -c 'import importlib.util,sys,time,pathlib
spec=importlib.util.spec_from_file_location("kernel",sys.argv[1]);k=importlib.util.module_from_spec(spec);spec.loader.exec_module(k)
k.arm(time.monotonic_ns()+10*k.SECOND);pathlib.Path(sys.argv[2]).touch();time.sleep(120)' "$REPO/network/mesh-lease-kernel.py" "$tmp/lease-armed" & lease_owner=$!;pids+=("$lease_owner")
for _ in {1..30};do [[ -f "$tmp/lease-armed" ]] && break;sleep .1;done
[[ -f "$tmp/lease-armed" ]]
lease_gate "$b" arm 10
lease_gate "$a" active;lease_gate "$b" active
request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP'
kill -KILL "$lease_owner"; wait "$lease_owner" || true
sleep 8
lease_gate "$a" inactive;lease_gate "$b" inactive
if request "$pa" 10.244.2.2 >/dev/null 2>&1 || request "$pb" 10.244.1.2 >/dev/null 2>&1;then echo 'expired kernel peer lease allowed direct traffic';exit 1;fi
ip -n "$a" route show 10.244.2.0/24 | grep -q 'dev bloodwg0'
ip -n "$b" route show 10.244.1.0/24 | grep -q 'dev bloodwg0'
lease_gate "$a" arm 10;lease_gate "$b" arm 10
request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP'
lease_gate "$a" close;lease_gate "$b" close
if request "$pa" 10.244.2.2 >/dev/null 2>&1;then echo 'withdrawn kernel peer lease allowed traffic';exit 1;fi
# Delete only test-owned table inside private disposable netns.
for namespace in "$a" "$b";do
  ip netns exec "$namespace" nft delete table inet bloodk8s_peer_lease_v1
  ip netns exec "$namespace" nft delete table inet bloodk8s_local_lease_v1
done
echo 'PASS: kernel direct peer lease initial deny, real traffic, renewal, userland exit/SIGKILL expiry, exact recovery and withdrawal'
# Real ClusterIP and headless DNS using the cross-node explicit binding
# transport. These are actual namespace backends, not a Kubernetes worker E2E.
[[ -n ${BLOODK8S_MESH_COREDNS:-} && -x $BLOODK8S_MESH_COREDNS ]] || { echo "Pinned CoreDNS required for mesh Service transport";exit 1; }
  mesh_receipt="$tmp/state-a/receipt.json"
  mesh_digest=$(jq -er .digest "$mesh_receipt")
  jq -n --arg digest "$mesh_digest" --argjson expires "$(( $(date +%s)+30 ))"     '{clusterID:("c"*64),meshGeneration:2,stateRevision:2,expiresAt:$expires,local:{nodeUID:"uid-a",epoch:("a"*64),podCIDR:"10.244.1.0/24"},meshReceiptDigest:$digest,
      podBindings:[{nodeUID:"uid-b",epoch:("b"*64),podUID:"pod-b",sandboxID:("d"*64),ip:"10.244.2.2"}],
      services:[{name:"web",namespace:"default",clusterIP:"10.96.0.2",ports:[{protocol:"TCP",port:80,endpoints:[{ip:"10.244.2.2",port:8080}]}]}],
      headlessServices:[{name:"headless",namespace:"default",addresses:[{ip:"10.244.2.2",hostname:"server"}],srv:[{ip:"10.244.2.2",hostname:"server",name:"http",protocol:"TCP",port:8080}]}]}' > "$tmp/svc-plan"
  chmod 600 "$tmp/svc-plan"
  mesh_service(){ ip netns exec "$a" python3 "$REPO/network/mesh-service-sync.py" "$@" --state-dir "$tmp/service-a"; }
  mesh_service "$tmp/svc-plan" --mesh-state "$tmp/state-a"
  jq -e '.applied and .stateRevision==2' "$tmp/service-a/receipt.json"
  cat > "$tmp/Corefile" <<DNS
cluster.local:53 {
    bind 10.244.1.1
    file $tmp/service-a/db.cluster.local cluster.local {
        reload 1s
    }
    errors
}
DNS
  ip netns exec "$a" "$BLOODK8S_MESH_COREDNS" -conf "$tmp/Corefile" > "$tmp/dns.log" 2>&1 & dns_pid=$!;pids+=("$dns_pid")
  dns(){ ip netns exec "$pa" dig +short +time=1 +tries=1 @10.244.1.1 "$1" "$2"; }
  vip(){ ip netns exec "$pa" curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 http://10.96.0.2/; }
  for _ in {1..15};do if dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2;then break;fi;sleep .3;done
  dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2
  dns headless.default.svc.cluster.local A | grep -Fxq 10.244.2.2
  dns _http._tcp.headless.default.svc.cluster.local SRV | grep -Fq '8080 server.headless.default.svc.cluster.local.'
  vip | grep -Fxq 'node-b real HTTP'
  tail -1 "$tmp/http-b" | grep -Fq '10.244.1.2'
  # Invalid endpoint without exact observed binding and stale RV are refused.
  jq '.services[0].ports[0].endpoints[0].ip="10.244.2.3"' "$tmp/svc-plan" > "$tmp/svc-bad"
  chmod 600 "$tmp/svc-bad"
  if mesh_service "$tmp/svc-bad" --mesh-state "$tmp/state-a";then echo 'unbound endpoint accepted';exit 1;fi
  jq '.stateRevision=1' "$tmp/svc-plan" > "$tmp/svc-stale"
  chmod 600 "$tmp/svc-stale"
  if mesh_service "$tmp/svc-stale" --mesh-state "$tmp/state-a";then echo 'stale service revision accepted';exit 1;fi
  vip | grep -Fxq 'node-b real HTTP'
  mesh_service --quarantine
  if vip >/dev/null 2>&1;then echo 'quarantined service still accessible';exit 1;fi
  jq --argjson expires "$(( $(date +%s)+30 ))" '.stateRevision=3|.expiresAt=$expires' "$tmp/svc-plan" > "$tmp/svc-recover"
  chmod 600 "$tmp/svc-recover"
  mesh_service "$tmp/svc-recover" --mesh-state "$tmp/state-a"
  vip | grep -Fxq 'node-b real HTTP'
  jq --argjson expires "$(( $(date +%s)+30 ))" '.stateRevision=4|.expiresAt=$expires|.services=[]|.headlessServices=[]' "$tmp/svc-plan" > "$tmp/svc-delete"
  chmod 600 "$tmp/svc-delete"
  mesh_service "$tmp/svc-delete" --mesh-state "$tmp/state-a"
  if vip >/dev/null 2>&1;then echo 'deleted service still accessible';exit 1;fi
  nx(){ ip netns exec "$pa" dig +time=1 +tries=1 @10.244.1.1 web.default.svc.cluster.local A | grep -q 'status: NXDOMAIN'; }
  for _ in {1..20};do if nx;then break;fi;sleep .3;done
  nx
  echo 'PASS: actual cross-node ClusterIP DNAT preserves source, real CoreDNS A/SRV, exact binding validation, quarantine and deletion under both restrictive FORWARD DROP policies'
  # Test dedicated worker Service/DNS supervisor using actual current mesh,
  # existing durable Service state and real authenticated-plan-format spool.
  # The fixture operates ONLY in the private netns, no production bypass.
  kill "$dns_pid";wait "$dns_pid" 2>/dev/null || true
  install -m 0755 "$BLOODK8S_MESH_COREDNS" "$tmp/worker-coredns"
  install -d -m 0700 "$tmp/worker-a"
  spool="$tmp/worker-a/service-plan.json"
  fresh_plan(){
    local revision=$1 deadline=$(( $(date +%s)+12 ))
    jq --argjson rv "$revision" --argjson expires "$deadline" '.stateRevision=$rv|.expiresAt=$expires' "$tmp/svc-plan" > "$tmp/worker-a/next"
    chmod 600 "$tmp/worker-a/next"
  }
  fixture(){ ip netns exec "$a" python3 "$REPO/tests/e2e/worker-services-fixture.py" "$1" "$tmp/state-a" "$tmp/service-a" "$spool" "$tmp/worker-coredns"; }
  wait_worker(){
    local revision=$1
    for _ in {1..40};do
      if fixture verify 2>/dev/null | jq -e --argjson rv "$revision" '.applied and .dnsReady and .stateRevision==$rv and .dnsGateway=="10.244.1.1" and (.podBindings|length)==1' > /dev/null;then return 0;fi
      sleep .2
    done
    cat "$tmp/worker-watch.log" >&2; return 1
  }
  fresh_plan 5
  ip netns exec "$a" python3 "$REPO/tests/e2e/worker-services-fixture.py" watch "$tmp/state-a" "$tmp/service-a" "$spool" "$tmp/worker-coredns" > "$tmp/worker-watch.log" 2>&1 & watch_pid=$!;pids+=("$watch_pid")
  for _ in {1..30};do [[ -f "$tmp/service-a/watcher.json" ]] && break;sleep .1;done
  fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==5'
  wait_worker 5
  vip | grep -Fxq 'node-b real HTTP'
  dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2
  # Exact semantic lease renewal retains owned CoreDNS and SOA serial,
  # with real VIP/DNS continuously reachable while kernel expiry extends.
  dns_pid_token=$(jq -c . "$tmp/service-a/dns-process.json")
  old_serial=$(jq -er .zoneSerial "$tmp/service-a/worker-services.json")
  old_deadline=$(jq -er .expiresAt "$spool")
  sleep 1
  fresh_plan 6
  (
    for _ in {1..12};do
      vip | grep -Fxq 'node-b real HTTP'
      dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2
      sleep .1
    done
  ) & renewal_probe=$!;pids+=("$renewal_probe")
  fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==6'
  wait_worker 6
  wait "$renewal_probe"
  [[ $(jq -c . "$tmp/service-a/dns-process.json") == "$dns_pid_token" ]]
  [[ $(jq -er .zoneSerial "$tmp/service-a/worker-services.json") == "$old_serial" ]]
  [[ $(jq -er .expiresAt "$spool") -gt "$old_deadline" ]]
  dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2
  # Explicit withdrawal closes actual firewall/DNS and leaves live watcher.
  fixture withdraw
  kill -0 "$watch_pid"
  [[ ! -e "$spool" ]]
  if vip >/dev/null 2>&1;then echo 'withdrawn worker Service still accessible';exit 1;fi
  fresh_plan 7
  fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==7'
  wait_worker 7
  # Expiry without a renewed spool automatically withdraws Service/DNS,
  # including live conntrack; stale file cannot replay.
  deadline=$(jq -er .expiresAt "$spool")
  remain=$(( deadline-$(date +%s)+2 ));if (( remain>0 ));then sleep "$remain";fi
  if vip >/dev/null 2>&1;then echo 'expired worker Service still accessible';exit 1;fi
  if dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2;then echo 'expired worker DNS still serves stale record';exit 1;fi
  jq -e '.applied==false and .dnsReady==false and .stateRevision==7' "$tmp/service-a/worker-services.json"
  fresh_plan 8
  fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==8'
  wait_worker 8
  vip | grep -Fxq 'node-b real HTTP'
  # Kill supervisor itself without cleanup; kernel deadline and child
  # parent-death fence must prevent stale VIP/DNS even after crash.
  deadline=$(jq -er .expiresAt "$spool")
  kill -KILL "$watch_pid"; wait "$watch_pid" 2>/dev/null || true
  remain=$(( deadline-$(date +%s)+2 ));if (( remain>0 ));then sleep "$remain";fi
  if vip >/dev/null 2>&1;then echo 'kernel expiry failed after supervisor crash';exit 1;fi
  if dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2;then echo 'DNS survived expired crashed supervisor';exit 1;fi
  if fixture verify > /dev/null 2>&1;then echo 'crashed supervisor proof accepted';exit 1;fi
  # On restart the stale spool cannot reauthorize old Service state.
  ip netns exec "$a" python3 "$REPO/tests/e2e/worker-services-fixture.py" watch "$tmp/state-a" "$tmp/service-a" "$spool" "$tmp/worker-coredns" >> "$tmp/worker-watch.log" 2>&1 & watch_pid=$!;pids+=("$watch_pid")
  sleep .7
  if fixture verify > /dev/null 2>&1;then echo 'stale plan replayed after restart';exit 1;fi
  fresh_plan 9
  fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==9'
  wait_worker 9
  vip | grep -Fxq 'node-b real HTTP'
  fixture quarantine
  wait "$watch_pid"
  jq -e '.applied==false and .dnsReady==false and  .stateRevision==9' "$tmp/service-a/worker-services.json"
  if vip >/dev/null 2>&1;then echo 'quarantined supervisor Service still accessible';exit 1;fi
  echo 'PASS: real dedicated CoreDNS + Service worker proof, lease expiry, crash-time kernel deadline, no stale replay, exact recovery, renewal, withdrawal and quarantine'

# Spoofed source CIDR must not transit from a local node into a remote Pod.
ip -n "$pa" addr add 10.244.3.2/32 dev pod0
if ip netns exec "$pa" curl --noproxy '*' --interface 10.244.3.2 -fsS --connect-timeout 1 --max-time 2 http://10.244.2.2:8080/ > /dev/null 2>&1; then
  echo 'spoofed Pod CIDR reached remote node' >&2;exit 1
fi
ip -n "$pa" addr del 10.244.3.2/32 dev pod0
# A losing worker can explicitly quarantine its own WireGuard interface
# while retaining the generation floor. A fresh exact plan recovers.
ip netns exec "$a" python3 "$REPO/network/mesh-sync.py" --quarantine --state-dir "$tmp/state-a"
jq -e '.applied==false and .generation==2' "$tmp/state-a/receipt.json"
if request "$pa" 10.244.2.2 >/dev/null 2>&1;then echo 'quarantined worker still forwards';exit 1;fi
apply "$a" a "$tmp/a-v2"
request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP'
# Same generation cannot change content.
plan "$one" '[]' 2 > "$tmp/a-conflict"
if apply "$a" a "$tmp/a-conflict";then echo 'conflicting generation accepted';exit 1;fi
request "$pa" 10.244.2.2 | grep -Fxq 'node-b real HTTP'
# Retirement removes the cryptographic peer and route; the pool blackhole
# prevents the removed node CIDR leaking to an underlay/default route.
plan "$one" '[]' 3 > "$tmp/a-v3"
apply "$a" a "$tmp/a-v3"
[[ -z $(ip netns exec "$a" wg show bloodwg0 peers) ]]
[[ -z $(ip -n "$a" route show 10.244.2.0/24) ]]
ip -n "$a" route show 10.244.0.0/16 | grep -q blackhole
if request "$pa" 10.244.2.2 >/dev/null 2>&1;then echo 'retired peer remains reachable';exit 1;fi
if request "$pb" 10.244.1.2 >/dev/null 2>&1;then echo 'retired peer still authenticates';exit 1;fi
if apply "$a" a "$tmp/a-v2";then echo 'stale generation accepted';exit 1;fi
plan "$one" "[$two]" 4 > "$tmp/a-retired"
if apply "$a" a "$tmp/a-retired";then echo 'retired exact peer resurrected';exit 1;fi
reused=$(jq '.nodeUID="uid-new"|.epoch=("d"*64)' <<< "$two")
plan "$one" "[$reused]" 4 > "$tmp/a-reuse"
if apply "$a" a "$tmp/a-reuse";then echo 'retired CIDR/key reused';exit 1;fi
jq -e '.applied and .generation==3 and (.peers|length)==0' "$tmp/state-a/receipt.json"
echo 'PASS: real per-node routed encrypted Pod traffic, spoof denial, peer retirement and durable anti-rollback'

# Real single-worker/no-peer bootstrap shape used by native reserve-before-
# start. A verified reserved local binding with no Ready endpoint must still
# obtain exact DNS/Service proof (VIP resolves but cannot forward). Ready
# update then enables actual same-bridge hairpin HTTP. No fake CRI status is
# injected: this is privileged dataplane mechanism acceptance only.
# Match real worker bridge-nf setting. Remove only the exact foreign
# ACCEPT inserted earlier by this disposable precedence fixture, then
# prove the same ready local Service with ACCEPT and restrictive DROP
# policies, without changing any real host table.
ip -n "$a" link set dev blood0 type bridge nf_call_iptables 1
ip netns exec "$a" unshare --mount --propagation private sh -c 'mount -t sysfs sysfs /sys; test "$(cat /sys/class/net/blood0/bridge/nf_call_iptables)" = 1'
# The earlier foreign ACCEPT was removed after its preservation check.
# Deliberately restore this *private fixture* baseline before rechecking
# local br_netfilter/ACCEPT then DROP, as previously accepted.
ip netns exec "$a" iptables -w 5 -P FORWARD ACCEPT
hairpin_evidence(){
  ip netns exec "$a" iptables -w 5 -nvxL FORWARD
  ip netns exec "$a" iptables -w 5 -nvxL BLOODK8S-MESH-FENCE
  ip netns exec "$a" iptables -w 5 -nvxL BLOODK8S-MESH-BLOCK
  ip netns exec "$a" iptables -w 5 -t nat -nvxL BLOODK8S-MESH-SVC
  ip netns exec "$a" iptables -w 5 -t nat -nvxL BLOODK8S-MESH-SNAT
  ip netns exec "$a" conntrack -L -p tcp --orig-dst 10.96.0.2 || true
}
ip -n "$a" link set dev vp-1 type bridge_slave hairpin on
echo 'node-a local HTTP' > "$tmp/web/index.html"
local_digest=$(jq -er .digest "$tmp/state-a/receipt.json")
local_plan(){
  local revision=$1 ready=$2 deadline=$(( $(date +%s)+15 ))
  jq -n --arg digest "$local_digest" --argjson revision "$revision" --argjson ready "$ready" --argjson expires "$deadline"     '{clusterID:("c"*64),meshGeneration:3,stateRevision:$revision,expiresAt:$expires,
     local:{nodeUID:"uid-a",epoch:("a"*64),podCIDR:"10.244.1.0/24"},meshReceiptDigest:$digest,
     podBindings:[{nodeUID:"uid-a",epoch:("a"*64),podUID:"pod-a",sandboxID:("e"*64),ip:"10.244.1.2"}],
     services:[{name:"web",namespace:"default",clusterIP:"10.96.0.2",ports:[{protocol:"TCP",port:80,endpoints:(if $ready then [{ip:"10.244.1.2",port:8080}] else [] end)}]}],headlessServices:[]}' > "$tmp/worker-a/next"
  chmod 600 "$tmp/worker-a/next"
}
ip netns exec "$a" python3 "$REPO/tests/e2e/worker-services-fixture.py" watch "$tmp/state-a" "$tmp/service-a" "$spool" "$tmp/worker-coredns" >> "$tmp/worker-watch.log" 2>&1 & watch_pid=$!;pids+=("$watch_pid")
for _ in {1..30};do [[ -f "$tmp/service-a/watcher.json" ]] && break;sleep .1;done
local_plan 10 false
fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==10 and .meshGeneration==3 and .podBindings==[{nodeUID:"uid-a",epoch:("a"*64),podUID:"pod-a",sandboxID:("e"*64),ip:"10.244.1.2"}]'
wait_worker 10
dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2
if vip >/dev/null 2>&1;then echo 'reserved-only Service unexpectedly forwards';exit 1;fi
local_plan 11 true
fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==11 and .meshGeneration==3'
wait_worker 11
if ! vip | grep -Fxq 'node-a local HTTP';then
  echo 'FAIL: real no-peer hairpin with br_netfilter and baseline ACCEPT policy';hairpin_evidence;exit 1
fi
echo 'PASS: real no-peer hairpin with br_netfilter and baseline ACCEPT policy'
dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2
# Restrictive default is common on Linux workers with a system Docker
# firewall. Dedicated local Service traffic must still work without
# weakening policy or unrelated rules.
ip netns exec "$a" iptables -w 5 -P FORWARD DROP
if ! vip | grep -Fxq 'node-a local HTTP';then
  echo 'FAIL: exact current local Service under restrictive FORWARD DROP';hairpin_evidence;exit 1
fi
hairpin_evidence
echo 'PASS: real same-worker local Service under restrictive FORWARD DROP'
# A foreign earlier NAT RETURN cannot count as exact proof. A fresh plan
# repairs only its own hook, while the foreign rule remains present.
ip netns exec "$a" iptables -w 5 -t nat -I PREROUTING 1 -i blood0 -j RETURN
if fixture verify;then echo 'shadowed Service hook accepted';exit 1;fi
local_plan 12 true
fixture apply < "$tmp/worker-a/next" | jq -e '.applied and .dnsReady and .stateRevision==12'
wait_worker 12
ip netns exec "$a" iptables -w 5 -t nat -C PREROUTING -i blood0 -j RETURN
vip | grep -Fxq 'node-a local HTTP'
dns web.default.svc.cluster.local A | grep -Fxq 10.96.0.2
fixture quarantine
wait "$watch_pid"
if vip >/dev/null 2>&1;then echo 'single-worker quarantined Service still accessible';exit 1;fi
echo 'PASS: real no-peer reserve-before-start Service/DNS proof, no Ready endpoint denied, actual same-worker hairpin ClusterIP and quarantine'
