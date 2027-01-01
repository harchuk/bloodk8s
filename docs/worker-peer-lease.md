# Independent worker peer and local Pod-traffic leases

A dedicated remote Linux worker requires `nftables` in addition to the
WireGuard and CNI toolchain. The worker installs only the fixed owned
`inet bloodk8s_peer_lease_v1` and `inet bloodk8s_local_lease_v1` tables.
The former affects packets with `bloodwg0` as ingress or egress; the latter
affects only `blood0`→`blood0` forwarding. Unrelated interfaces and host
tables are untouched. Exact authenticated peer and same-bridge CNI/CIDR
rules remain required.

Before applying a new mesh generation both timed interface memberships are
empty. Verified bridge, route, WireGuard and CNI state may be reported to
the native control plane without opening direct Pod-to-Pod peer traffic.
Only an exact authenticated native ACK, after its actual applied mesh
receipt is checked, arms both timed memberships atomically. The deadline is derived
from the existing monotonic ACK-start clock, rounded down to seconds and
reduced further by the bounded netlink transaction budget. Renewals replace
both members in one netlink transaction. The Linux kernel expires it without any userland
watchdog, process, wall-clock timestamp or cleanup handler. Workload-start
checks additionally require both current timed memberships. Quarantine empties
both atomically before stopping the dedicated Service/DNS mechanism and WireGuard.

The adapter rejects an unexpected table/chain/set/rule shape instead of
adopting it. A dedicated worker must not have foreign forwarding flowtable
offload or an operator policy bypassing the kernel forwarding path. It does
not defend against a malicious host root changing kernel policy, as host
root is trusted. Real privileged acceptance is required; `mesh-transport.sh`
checks peer pre-grant denial, encrypted traffic, renewal, expiry after
actual grant process SIGKILL, route retention, renewed traffic and
withdrawal. The dynamic `cni-guard-transport.sh` fixture independently
checks two actual guarded CNI veth Pods under restrictive host forwarding:
raw local pre-grant denial, direct HTTP, kernel expiry with actual CNI and
mesh still intact, recovery and atomic withdrawal. A local raw permission
requires exact same-bridge interface/CIDR and valid non-DNAT connection
state; Service translations still require their separate exact leased tuple.
