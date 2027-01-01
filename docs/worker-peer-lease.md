# Independent worker peer-traffic lease

A dedicated remote Linux worker requires `nftables` in addition to the
WireGuard and CNI toolchain. The worker installs only the fixed owned
`inet bloodk8s_peer_lease_v1` table. Its forward hook affects packets with
`bloodwg0` as ingress or egress; unrelated interfaces and host tables are
left untouched. The existing exact mesh peer/CIDR rules remain required.

Before applying a new mesh generation the timed interface membership is
empty. Verified bridge, route, WireGuard and CNI state may be reported to
the native control plane without opening direct Pod-to-Pod peer traffic.
Only an exact authenticated native ACK, after its actual applied mesh
receipt is checked, arms the timed membership. The deadline is derived
from the existing monotonic ACK-start clock, rounded down to seconds and
reduced further by the bounded netlink transaction budget. Renewals replace
the member atomically. The Linux kernel expires it without any userland
watchdog, process, wall-clock timestamp or cleanup handler. Workload-start
checks additionally require current timed membership. Quarantine empties
it before stopping the dedicated Service/DNS mechanism and WireGuard.

The adapter rejects an unexpected table/chain/set/rule shape instead of
adopting it. A dedicated worker must not have foreign forwarding flowtable
offload or an operator policy bypassing the kernel forwarding path. It does
not defend against a malicious host root changing kernel policy, as host
root is trusted. Real privileged acceptance is required; `mesh-transport.sh`
checks pre-grant denial, direct traffic, renewal, expiry after actual grant
process SIGKILL, route retention, renewed traffic and withdrawal.
