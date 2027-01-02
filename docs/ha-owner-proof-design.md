# Explicit linearizable owner proof

The pinned etcd v3.6.18 source classifies a transaction as serializable when
its success and failure branches contain only serializable ranges. Empty
branches pass that check vacuously. The server does not invoke its explicit
linearizable-read barrier for such a transaction. See
[IsTxnSerializable](https://github.com/etcd-io/etcd/blob/v3.6.18/server/etcdserver/txn/txn.go)
and [Txn](https://github.com/etcd-io/etcd/blob/v3.6.18/server/etcdserver/v3_server.go).
Authenticated scoped requests already perform a fresh Authenticate, which
includes a quorum barrier; this finding does not establish a stale successful
proof in the currently authenticated HA profile.

The owner proof gives the same exact epoch/lease/policy compare transaction an
explicit nonserializable, keys-only single-root Range on the success branch.
A strict response check requires one item, the exact initialized storage root,
no value, no lease and consistent positive MVCC metadata. Bound policy pins
remain enforced, including immutable records format MOD. The pinned
[gateway marshaler](https://github.com/etcd-io/etcd/blob/v3.6.18/server/embed/serve.go)
uses EmitUnpopulated=false; default false/empty/unleased fields may be omitted
but explicit null is invalid. The upstream transaction range implementation
sets the nested revision and clears keys-only values; a present nonzero
nested cluster ID must agree with the already verified outer cluster pin.
No additional
round trip, credential cache, storage snapshot scan, write retry, new writer
or change to the mutation CAS. Failed or malformed proof remains fail closed.

The storage root exists before any valid owner is saved: fresh snapshot claim
atomically creates the snapshot and leased epoch; records claim atomically
creates format, logical revision and leased epoch. Existing claims compare
the initialized root and publish owner state only after successful CAS. This
also holds for legacy initialized layouts. Empty bootstrap never invokes the
new root proof. Native owner checks require the saved owner and unblocked
backend. The existing pre-renew root existence guard stays in place.

Historical compare-empty profiling remains reproducible through an explicit
legacy shape, without silently relabeling older evidence. The exact
[b6c9d4 acceptance](https://github.com/harchuk/bloodk8s/actions/runs/53294142820)
passed all four jobs: pinned native tests, actual no-auth quorum loss and
scoped lease checks, both initialized legacy layouts, HA metrics fault
accounting, and both encrypted bound layouts' policy ABA, leased-root
fencing, active/passive partition, and mesh authorization/expiry. The
[sanitized result](benchmarks/ha-linearizable-owner-proof-20270102.json)
retains actual job/summary and artifact digests. Partition had nine
acknowledged writes in each layout, zero lost and zero duplicate events;
one uncertain snapshot request did not commit. This is control-plane
authority qualification, not workload runtime HA or a performance SLA.

## Deferred read-only lane prerequisite

A future bounded read-only lane must never write, renew, grant, publish
fences or hold cross-request credentials. A request-local fully validated
snapshot must retain its physical cluster-wide MVCC revision from the same
transaction. Reactor publication would require a fresh explicit linearizable
owner/root proof and the same physical revision, exact local epoch/pending
state and renewed authentication checks. A global revision mismatch denies
publication even if the logical resource revision is unchanged. This can
reduce availability under unrelated writes and requires measurement.

The pinned Exchange on-send hook can mutate response headers but cannot
safely remove a protected response body. Do not implement revocation by
stamping an error status over an already prepared body. A separate bounded
WorkerLane drain that owns and can replace the complete outcome before
serialization must be proved first, including closed/reused connection IDs,
bounded pending results, and fair reactor scheduling. Node-private routes
also need final exact enrollment/session/peer proof and wall-clock expiry;
they are not assumed eligible. No read-lane change is included here.
