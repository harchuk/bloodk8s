# Cross-node Service and DNS transport prerequisite

No runtime activation or Kubernetes conformance claim: this mechanism is
not called by the API-only HA control plane or existing single-node kubelet.
The independent authenticated mesh GET/ACK and worker CRI/CNI lifecycle must
be complete before exposing any cross-node workloads.

The native Blood `mesh_services.prepare` consumes a committed mesh ledger,
exact active local attachment, observed state revision, fresh short worker
lease acknowledgements (maximum 30 seconds), and concrete authenticated
CRI sandbox observations tied to Node UID/enrollment/session epoch and the
currently acknowledged mesh generation. Proofs contain Pod UID/name/namespace,
actual sandbox ID, assigned IP, readiness and observation sequence/time.
Only the verified remote-runtime protocol may construct them; a heartbeat
or persisted Kubernetes Pod status alone is never accepted as proof. Old
or missing remote node acknowledgements omit all of that node's endpoints.
An invalid Pod binding, duplicate sandbox/IP/UID, mismatched CIDR or active
NetworkPolicy refuses the plan. Multi-node policy is not implemented by
silently applying single-node rules to remote traffic.

The planner projects only freshly observed Ready Pods, uses the same native
Service selector/targetPort/headless hostname logic as single-node, and
returns exact `verified_pods` for later Endpoint/EndpointSlice reconciliation
plus an explicit adapter plan:
`clusterID, meshGeneration, stateRevision, expiresAt, local,
meshReceiptDigest, podBindings, services, headlessServices`.
Expiry is the minimum valid lease/observation deadline. The local
meshReceiptDigest is SHA256 of canonical plan JSON, exactly as recorded by
the actual diagnostic transport. Native session/lease checks must also be
performed by the controlling worker when obtaining a new snapshot.

`mesh-service-sync.py` validates the private applied mesh receipt, actual
owned WireGuard interface and peer AllowedIPs under the mesh lock, and binds
every concrete endpoint to an exact verified Pod identity in the local or
current peer CIDR. It installs dedicated ClusterIP DNAT only for the local
bridge's traffic and preserves real source addresses on cross-node paths.
Same-bridge DNAT uses narrowly scoped hairpin masquerade. An unresolved VIP
cannot leak to the underlay. It atomically renders A/SRV records with the
local node's gateway as DNS server. No host-wide ACCEPT or route changes
are performed.

State is root-only and monotonic by state revision. Before plan replacement
a dedicated conntrack DNAT quarantine blocks old translated sessions;
identity/IP and Service VIP changes purge corresponding tuples, including
after retry of an interrupted publication. Expired input, conflicting same
revision, stale generation, unbound backend or foreign local identity is
refused. Explicit quarantine empties NAT/DNS and keeps translated flows
blocked. The worker **must quarantine this Service state on lease loss,
before changing mesh generation or identity, and after any crash before
re-authorizing workloads**; the adapter does not supply a stand-alone lease
watchdog or claim to enforce expiry after process exit. Existing single-node
Service programming must not run alongside this mechanism on a worker.

Privileged mesh CI runs actual routed encrypted Pod HTTP between distinct
CIDRs and real ClusterIP DNAT to a backend on the remote node, verifies the
server receives the original source Pod IP, and runs checksum-pinned CoreDNS
on the assigned local gateway to resolve Service A and headless A/SRV. It
tests stale revision/unbound endpoint rejection, quarantine, recovery, and
deletion with real DNS NXDOMAIN. The fixture uses actual private namespace
endpoints; it is not a multi-node CRI/API cluster test.
