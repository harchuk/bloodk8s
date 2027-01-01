# Multi-node network attachment and encrypted transport

This is an isolated network prerequisite, not a multi-node Kubernetes
activation or an HA acceptance claim. The current single-node CNI/CRI gate
remains unchanged and does not schedule remote workloads.

## Native authority and lifecycle

`bloodk8s.mesh` owns an internal monotonic ledger with cluster identity,
generation, and permanent attachment tombstones. A row binds Node name/UID,
authenticated enrollment UID and generation, session epoch, operator-approved
underlay IPv4/UDP port and WireGuard public key to an allocated Pod CIDR.

* `10.244.0.0/24` is reserved for the existing single-node network; distinct
  `10.244.1.0/24` through `10.244.254.0/24` are capacity-limited attachments.
* Native allocation requires exact expected generation and rejects overlapping
  active node names/endpoints/enrollments, duplicate historical UID, epoch,
  key, or non-monotonic enrollment generation. Identical current allocation
  retry is idempotent. CIDRs are never reclaimed, even after retirement; no
  silent garbage collection. Exhaustion is explicit.
* Native encode/decode is strict and includes tombstones; a controller must
  store this single internal object via the existing fenced etcd store CAS
  with expected logical revision and active writer lease. Do not reconstruct
  from Node or client-supplied Pod status. Node `spec.podCIDR(s)` publication
  must follow that committed record, never precede it.
* The worker's local network session is distinct from the control-plane
  writer epoch. A signed/authenticated worker protocol must provision private
  keys locally and send only public keys. Enrollment authorizes transport
  addresses; an observed heartbeat alone cannot prove mesh readiness.
* Retirement is exact identity/generation; new allocation at reused hostname
  or underlay address needs a new Node UID, epoch, WG key, CIDR, and current
  enrollment generation. Other workers must apply the newer generation to
  withdraw old peers. No scheduling/activation until actual worker ACK and
  fenced leases are verified. Stale workers losing lease must call
  quarantine, stop CRI mutations, and report no readiness.

## Narrow transport

`network/mesh-sync.py` accepts a root-only canonical plan prepared by Blood.
It performs no Kubernetes decisions. It checks actual local bridge gateway
and assigned host underlay IP, verifies possession of private key against
expected WG public key, refuses unrelated existing interfaces/overlapping
host routes, and installs a dedicated aliased `bloodwg0` interface.

WireGuard AllowedIPs authenticate the remote node CIDR to its unique public
key. Dedicated scoped firewall hooks only match WG traffic, restrict path
between actual local bridge and explicitly configured remote Pod CIDRs, and
do not add broad host ACCEPT rules. Local host-to/from-mesh data traffic is
blocked; host policy for underlay UDP must be separately configured. Normal
host traffic is not changed. Route protocol 242 and metric 42760 are reserved
on the dedicated worker. An owned pool blackhole stops removed CIDRs from
falling through to the host default route. No host-wide flush or route replace.

The root-only receipt durably records exact digest, generation, local
identity and prior peer tombstones before modifying the link. Lower
generations, conflicting same-generation plans, foreign worker identity and
retired peers fail. Interface is down and mesh firewall closed during updates,
actual peer allowed-ips are verified before opening, and partial failure never
returns a successful applied receipt. Explicit quarantine brings down the
owned link without clearing the generation floor. Only a freshly authenticated
worker protocol may invoke re-apply; the adapter does not manufacture leases
or authorize plans by itself.

## Real acceptance

Separate privileged Linux CI uses private namespaces with two actual virtual
nodes, independent bridges and real Pod namespaces plus encrypted WireGuard
traffic. It checks direct HTTP in both directions, kernel handshake and
transfer counters, source CIDR spoof rejection, unchanged underlay routes,
explicit quarantine/recovery, peer retirement, stale generation refusal,
conflicting generation and old CIDR/key refusal. Local environments without
CAP_NET_ADMIN cannot pass this test.

Future activation still requires dynamic CNI bridge CIDR and per-Pod
anti-spoof receipts (current single-node guard is intentionally not extended
by this patch), authenticated worker lifecycle, cross-node CRI and Service
DNAT/DNS, verified remote Pod identities for network policy, local storage
topology, bounded lease expiry and real rolling multi-node E2E. Until then
there is no advertised cross-node workload scheduling or NetworkPolicy
enforcement claim.
