# Authenticated mesh plan delivery and bounded ACK lease

The internal mesh protocol delivers a plan for an **already assigned** exact node attachment. It is separate from enrollment, actual runtime/CNI readiness and workload execution. It does not allocate a CIDR, publish a Kubernetes Node, or mark any node Ready. It uses the same dedicated node mTLS certificate, enrolled fingerprint/generation, and native request-authenticated local bridge as [node identity](node-identity.md). There is no shared worker/admin bearer token.

## Exact protocol

Given a current registered node, current enrolled identity and fresh heartbeat, the worker requests:

```
GET /internal/v1/nodes/{name}/session/{epoch}/mesh-plan
```

The response contains `plan` (the exact canonical mesh ledger plan accepted by `mesh-sync.py`), `receiptDigest` (SHA-256 of sorted compact ASCII JSON of that plan), `nodeUID`, `enrollmentUid`, `enrollmentGeneration`, `epoch`, `ackSequence` and `maxLeaseSeconds` (30). It does **not** grant or extend a lease. The worker must apply the exact plan using the real guarded host transport, inspect the actual root-only receipt and refuse if the digest, local identity, generation or applied status differ. Quarantine on any failed application, stale generation, lost session, failed renewal or lease expiry; never reuse a prior receipt after its generation changes.

Only then send an exact JSON receipt claim:

```
POST /internal/v1/nodes/{name}/session/{epoch}/mesh-plan/ack
Content-Type: application/json
```

```json
{"nodeUID":"example-node-uid","enrollmentUid":"example-enrollment-uid","enrollmentGeneration":1,"epoch":"<64 lower-case hex>","clusterID":"<64 lower-case hex>","meshGeneration":2,"receiptDigest":"<64 lower-case hex>","sequence":1,"applied":true}
```

The server compares every field against the **same durable snapshot**, including current Node UID, active enrollment, session epoch, transport tuple, ledger generation and exact receipt digest. All unretired peer attachments must still match their own durable enrolled identity/session and fresh heartbeat. It refuses expired or regressed clock, stale generations, superseded registrations, revoked/replaced peers, forged fields, sequence replays or gaps. The control-plane's actual linearizable etcd writer lease is checked when remote storage is enabled, before returning plans and before ACK commit. Initial ACK and renewals use a global snapshot-revision and object UID/RV/absence CAS plus the existing writer epoch/lease fencing. A changed dependency cannot result in a stale lease commit. Duplicate POST never extends a lease; GET the current plan again to obtain `ackSequence` if a response was lost. Sequence remains monotonic across generations of the same attachment, resets only for a new Node UID/epoch and enrolled attachment generation. Durable sequence floor is not deletable.

A successful ACK returns the committed identity, plan digest/generation, sequence, server-generated `observedUnixSeconds`, `leaseUntilUnixSeconds` and remaining `leaseSeconds`. No client wall-clock value is accepted. Maximum lease is 30 seconds, capped at the earliest active peer heartbeat deadline. Worker local timers should conservatively subtract measured request round-trip from the returned remaining lease before converting to a monotonic deadline. If the control plane cannot renew an ACK, the host must quarantine and refuse CRI mutations before that deadline, even when API access is lost. Revocation or a changed ledger invalidates every previous lease against the new snapshot immediately; an isolated peer still has its old bounded local deadline, so it must enforce fail-closed expiry itself.

A revoked or stale active peer prevents further lease issuance until the control plane explicitly retires that ledger row through the fenced monotonic allocator. This is intentionally conservative: no silent peer removal, CIDR/key reuse or accidental data-path continuation on partial state. The new generation supplies a changed digest and requires re-application and ACK. The native `mesh_protocol.current_ack(snapshot,name,now)` verifies current lease, peer freshness, all durable identity proofs and plan digest against the exact observed snapshot; consumers must not trust cached ACKs or inspect expiry in isolation.

## Scope and verification

The ACK is an authenticated **worker's reported receipt**, not cryptographic attestation of arbitrary remote host state. An enrolled node might lie about its own host; this first protocol does not treat the report as Kubernetes Ready, actual CNI success, route attestation or authorization to start containers. The subsequent real worker activation must verify the actual guarded CNI/runtime, apply the kernel WireGuard plan and enforce its local lease against real operations. This protocol's tests deliberately use isolated, NotReady fixture Nodes and a durable allocation ledger, not fabricated runtime status. The real WireGuard/CNI transport has its independent privileged integration suite.

`tests/mesh-protocol-live.py` drives the actual native TLS endpoint, checks Python-independent canonical digests, wrong/missing certificates, cross-node isolation, forged local bridge, exact identity and receipt fields, durable lease/sequence restart, stale heartbeat, revoked peer, ledger retirement, old plan/digest/replay refusal, and that ACKs never create a Ready Node. Unit tests cover the native CAS boundary, expiration, revocation and sequence-floor invariants. Internal ACK records are ordinary durable logical metadata, not publicly discoverable API objects or bearer material; audit captures route/actor/status only, never HMAC, secret or receipt body.

The native storage writer also independently validates every proposed ACK against the exact pre-write snapshot, before the global CAS; an internal caller cannot manufacture a different digest or longer lease. Plain/legacy backup parsing validates ACK record shape and monotonic retained transitions (including deletion refusal), while encrypted native recovery validates the same logical record invariants. Historical expired ACKs are preserved, never treated as current leases.

### Disaster recovery activation gate (required before remote workload execution)

Normal active/passive failover within the same live fenced store may preserve a short ACK lease through its original deadline. Restoring a backup into a new, independent etcd deployment is **not** normal failover: a sufficiently recent snapshot can contain an apparently unexpired historical node session/ACK while its physical worker belongs to the old deployment. The recovery workflow must therefore establish a new explicit deployment/recovery generation, deny all restored worker session and mesh mutation leases, and require operator-authorized re-enrollment plus a fresh registration and guarded mesh application before remote execution. This gate must preserve the logical Kubernetes object UID/resourceVersion history and historical ACK records; it must not silently delete history, reuse old CIDRs/keys, or treat a restored receipt as fresh. It is a prerequisite for enabling actual remote mutations, not yet an implemented recovery-wide authorization gate. The currently delivered protocol cannot activate remote CRI workloads.

## Automatic remote Node and CIDR lifecycle

Complete operator-approved transport enrollment plus a fresh authenticated
heartbeat now materializes a cordoned Kubernetes Node with a server-assigned
stable UID. Registration alone and transport-less diagnostic enrollment do
not create Nodes or CIDRs. Capacity reflects reported worker observations;
certificate fingerprint, registration nonce and transport credentials are
not exposed in the Node.

The controller initializes its durable random-ID mesh ledger once, and
reconciles exact Node identity, allocated CIDR and host prerequisites under
whole-snapshot revision CAS and the active-writer fence. It never reuses
retired CIDRs or transport keys, rejects collisions, and bounds each tick.
Node Ready remains False, unschedulable remains true and allocatable
remains zero even when a fresh reported CRI and guarded mesh ACK satisfy
host prerequisites. This is not remote workload readiness or attestation.

A stale heartbeat makes the Node Unknown but does not retire its CIDR.
Explicit enrollment revocation/rotation or epoch replacement fences the
old Node. The exact attachment is retired only after the prior mesh ACK
lease expires; Node UID, historical CIDR and workload bindings remain.
A new epoch cannot silently adopt the former Node or Pods. This fences
network identity, not container runtime ownership or eviction. Same-name
rejoin requires an explicit future safe retirement/ownership procedure.

The mTLS protocol test now verifies automatic Node/ledger creation,
restart, revocation, permanent CIDR non-reuse and epoch fencing via the
native API without seeding Node or ledger fixtures. Reported ACK fixtures
cannot activate Node Ready and do not prove remote container execution.

## Guarded execution capability

The exact node-authenticated execution-capability GET/POST route returns
the durable sequence floor and accepts the next report only. It verifies
current mesh ACK, actual worker owner/Service-DNS proof, complete assignment
identity and executable spec digest, and actual runtime inventory counts.
The API reconstructs the current canonical Service projection (allowing
only prior state revision and bounded expiry), then commits under exact
global revision CAS. The short lease (at most ten seconds) ends on any
identity, mesh, desired Service, or assignment difference. Internal
capability records are not exposed through Kubernetes CRUD.

BLOODK8S_REMOTE_HEALTH_BOOTSTRAP=1 is a private, default-off operator gate
for a single fixed kube-system health Pod, pinned by Linux amd64 OCI digest.
The Node's fresh guarded host prerequisites authorize creation, never
ordinary scheduling. The probe's actual guarded reservation permits
Service/DNS bootstrap; its fresh real Running/Ready observation is required
for capability. The Node's exact UID/epoch owner, marker, name and restricted
spec are immutable and protected from ordinary API/template injection or
deletion. A user collision is never adopted. A fenced worker retains its
historical probe until actual runtime cleanup acknowledgement; no old
ownership is silently transferred. Probe resources are explicit, and it
is excluded from user Service endpoints.

Capability is distinct from Node Ready. By default, Nodes remain cordoned
and zero allocatable. The controlled remote application lifecycle and
protected health qualification have passed real CRI/CNI tests. An explicit
qualification operator may set both BLOODK8S_REMOTE_HEALTH_BOOTSTRAP=1
and BLOODK8S_REMOTE_SCHEDULING=1 to admit only supported Always-restart
workloads, subject to exact current and two-second future lease proofs,
resource limits, and global snapshot CAS. HA requires fresh explicit
`ha-runtime-bound` configuration and the same immutable policy and flags
on every candidate. The opt-in automatically cordons a Node and clears allocatable
on expiry or loss; default behavior is unchanged. Real automatic scheduling
and separate VM acceptance are required before broader deployment claims.

Enrollment and session records retain permanent generation/sequence history.
Every grant/rotation/revocation and registration/heartbeat mutation is
conditionally committed against the exact authenticated, linearizable
snapshot with its UID, resourceVersion and global revision. Storage validates
record shape, active principal/transport uniqueness, initial state, monotonic
transitions and retained journal continuity; generic writes and deletion of
identity floors are refused. Ordinary assignment reads revalidate the
certificate enrollment, exact epoch and fresh heartbeat against the same
snapshot supplying the payload. A stale/cross-writer request must refetch or
be denied; it cannot overwrite a newer generation or observation.


For HA candidates, the two remote flags are accepted only with an explicitly
fresh ha-runtime-bound prefix and matching durable config policy; legacy
ha-api-only defaults off/off. See [HA runtime policy](ha-runtime-policy-design.md).
Standalone qualification retains its separate established flags.
