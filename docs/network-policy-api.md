# Guarded IPv4 NetworkPolicy API

NetworkPolicy discovery and REST are enabled only on a correctly configured
fresh guarded runtime after an actual successful guarded publication on this
native process. The activation proof is intentionally held in memory, not
restored from a cache. The API verifies the fixed installed CNI guard/verifier
and receipt directory, root-owned activation marker, exact CNI chain, and the
current operation's runtime ownership before mutation. An unguarded server,
missing marker, invalid chain, or failed initial verification returns 404 for
the group/resource/OpenAPI routes and does not advertise them in discovery.
After a verified activation, a later publication failure makes the runtime
unready and prevents new workload starts, but policy reads, updates and
deletes remain reachable for operator recovery as long as the guarded mode
and ownership remain valid.

The supported subset of `networking.k8s.io/v1` consists of namespaced
NetworkPolicy create, get, list (including all namespaces for admin), watch,
replace, JSON merge patch, supported strategic merge patch (lists replace),
and delete. The native server stores the desired object durably and reconciles
it through the native ingress/egress planner and CNI/dataplane gate.
As in Kubernetes, policy publication is reconciled rather than synchronous
with the REST response; the successful gate/current sandbox identity controls
workload start. Existing same-identity established flows are retained; reused
IP identities are fenced through quarantine and conntrack replacement.

* Independent IPv4 ingress and egress: required `podSelector`; explicitly
  specify `policyTypes: [Ingress]`, `[Egress]` or both. Omitted defaults to
  Ingress plus Egress when the egress list is nonempty. For an isolated
  direction an empty/missing rule list is default deny. Rules for undeclared
  directions are rejected, including implicit empty egress without Egress.
  Both directions of a new Pod-to-Pod session must permit the flow.
* Label selectors support exact `matchLabels` (including empty selector).
  Peer supports podSelector, namespaceSelector, or both. Without a namespace
  selector, Pod selection is in the policy's own namespace. Empty/missing
  peer and port arrays permit all sources or destinations/ports in that rule.
  The egress peer uses `to`; wildcard destination permits external IPv4,
  selector peers permit only observed Pods. Multiple
  selecting policies and rules are additive.
* Numeric destination ports 1–65535; TCP (default) and UDP. Port matching is
  against the final backend after Service DNAT.
* matchExpressions, ipBlock, named ports, SCTP, endPort/ranges,
  unknown fields, explicit null members and NetworkPolicy status are rejected.
  Namespace's canonical `kubernetes.io/metadata.name` label is server-owned
  and immutable, normalized for legacy objects.
* Policy create is bounded to 256 policies cluster-wide; each supported array
  and selector map has a bounded cardinality. A prospective rule plan against
  currently acknowledged sandbox identities is checked before write, and
  over-budget writes are rejected. During an unavailable gate, new policy
  creation is blocked; corrective valid updates/deletes can restore
  reconciliation. New sandbox growth still must fit the rule budget; planning
  failure quarantines rather than silently broadening access.
* Scoped RBAC principals require explicit role/verb permissions for
  NetworkPolicy in their Namespace; no implicit cluster-wide permissions.
  Historical watch streams, audit records and OpenAPI schemas honor the
  activated group. Node-local traffic (including CoreDNS) remains exempt from policy selection;
  do not interpret this subset as a complete multi-tenant platform.

Acceptance is actual privileged CNI/containerd API E2E, not mocked status
or synthetic ACK: guarded runtime must first pass live receipt failure,
adapter failure, no-workload-start, readiness 503 and recovery tests. The
NetworkPolicy suite then creates actual HTTP workloads in separate namespaces,
tests direct IP and ClusterIP default denial, additive allow, combined
namespace/pod labels, updates, backend-port restrictions, unsupported input,
watch and deletion restoring real networking. The separate dual-direction
transport and API acceptance exercise ingress-only, egress-only, both and
neither permitting fresh direct and post-DNAT flows. The runtime reserves connmark bit
`0x20000000` on the dedicated host. Do not assign that bit to unrelated
firewall rules. Only packets admitted by both policies set it, preserving
other mark bits; unknown IPs are quarantined first, and unmarked established
reverse packets cannot turn a denied initial packet into an admitted flow.
No RELATED exception is used for helper-created conntrack sessions. The unguarded API-only
integration checks negative discovery/OpenAPI and exact HTTP 404 on list and
create. Unsupported typed protobuf clients are not assumed compatible until
their resource transport passes separate real tests.
