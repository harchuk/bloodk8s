# Single-node ingress policy design

This work prepares a native Blood ingress planner and a Linux IPv4 rule transport.
It does **not** advertise the Kubernetes NetworkPolicy API or claim full network
policy support until admission, reconciliation and privileged API-to-runtime
acceptance are complete.

## Semantics

* Select Pods in the policy's Namespace with `podSelector.matchLabels` (including
  an empty selector). Isolated destination Pods deny unmatched new connections.
  All selecting policies are additive, as are ingress rules, peers and ports.
* Peer selectors support same-Namespace Pod labels, namespace labels, or both
  selectors together. Empty selectors match the corresponding population.
  An omitted or empty `from` permits all sources; omitted or empty `ports`
  permits all ports. Explicit ports are integers 1–65535 and TCP (default) or UDP.
* Reject unsupported fields, explicit nulls, egress, `ipBlock`, expressions,
  named ports, ranges, SCTP and empty peer objects. This is an intentionally
  conservative subset, not broad Kubernetes compatibility.
* The planner consumes observed Pod IPv4 addresses, including not-Ready Pods,
  and actual Namespace metadata. It returns an isolated-destination list of
  explicit {sourceIP, protocol, port} tuples; null denotes a wildcard. Duplicate
  Pod IPs, invalid stored policy specifications and excessive rule expansion
  cause planning to fail rather than producing a permissive result.

## Transport and limitations

`network/service-sync.py` validates exact tuples and renders
`BLOODK8S-INGRESS` before the broad Pod forwarding allow. IPv4 FORWARD sees
same-bridge traffic only when br_netfilter is activated and the bridge's
`nf_call_iptables` flag is set. Runtime setup checks that dedicated bridge flag;
the adapter also refuses to apply rules with the flag disabled. DNAT happens
before filtering and hairpin MASQUERADE afterwards, so port matching is against
the backend and the original source IPv4 address is available. Existing
ESTABLISHED/RELATED flows are retained; node OUTPUT and INPUT are not subject to
Pod ingress selection. No IPv6 policy, egress policy, host isolation, or
protection from a compromised host is claimed. Source-IP matching also must not
be treated as a hard multi-tenant boundary without CNI anti-spoof enforcement.

Kernel rules alone do not solve policy installation races: newly allocated or
reused IPs must be quarantined before workload traffic, and only released after
a successful desired-snapshot application. Reconciliation failures must not
leave new workloads with permissive rules. Plan publication, address ownership,
admission and readiness must be coordinated before exposing the API.

References: [Kubernetes NetworkPolicy semantics](https://kubernetes.io/docs/concepts/services-networking/network-policies/);
[Linux bridge netfilter](https://docs.kernel.org/networking/bridge.html).

## Integration checklist (not implemented by the transport)

1. Register `networking.k8s.io/v1` discovery, namespaced CRUD/watch and schema,
   resource naming, namespace deletion constraints, RBAC, backups/restore,
   namespace selectors and kubectl table behavior. Use
   `bloodk8s.networkpolicy.valid(spec)` for create AND merged update admission.
2. Ensure the immutable namespace-name label is reflected in stored metadata,
   and that user-writable fields cannot spoof Pod addresses or namespace identity.
3. Reconcile from a consistent snapshot (Namespaces, Pods, NetworkPolicies).
   Use `bloodk8s.networkpolicy.plan(...)`. Transport exact output in the
   `ingressPolicies` member of the existing Service snapshot; never publish a
   missing/empty member as a fallback when planning fails.
4. Implement IP allocation and reuse quarantine, health and ordering gates.
   Current `kubelet.reconcile` creates a sandbox and then starts containers in
   one pass, while the Services stage runs afterwards. Split reconciliation
   into sandbox allocation (persist observed IP and sandbox ID but do not start
   workloads), ingress publication (install complete revision and record ACK),
   then workload startup (only for matching acknowledged sandbox identity and
   revision). Remove old workloads before address release; keep unknown IPs
   quarantined in the dedicated bridge filter. On startup, reconcile previously
   running sandboxes before allowing new traffic. Verify that losing bridge
   filtering or failing rule publication cannot be mistaken for success;
   define operational recovery for existing workloads and fail closed when
   policy planning cannot produce a complete snapshot.
5. Run the real isolated bridge transport test (no false pass on connection
   refusal). Then add privileged, real containerd/CNI kubectl E2E: create
   namespace-wide deny, allow a same-namespace client via numeric port, deny
   a different label through direct Pod IP and ClusterIP, add a namespace-label
   peer, mutate labels, delete policy, restart control plane, recycle address.
   Exercise UDP, additive policies and default deny. Check drop counters, real
   application response and successful connectivity before/after applying policy.
6. Only after API-to-runtime E2E succeeds advertise the supported subset.
