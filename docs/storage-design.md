# Durable store: transition to quorum storage

## Current verified contract and limits

The local Blood implementation reads and parses the entire snapshot for every
get, list, revision check and mutation. Record lookup is linear in the number
of objects. Writes encode and atomically replace the entire object set and up
to 2048 watch events, with stable file and parent-directory flush. This makes
read cost O(snapshot bytes), write amplification O(snapshot bytes) per commit,
and serial reconciliation loops multiply that cost by resource count. Journal
length is bounded by events, not bytes. Current verification checks snapshot shape, revisions, journal continuity,
resource identifiers and SHA-256 of the versioned snapshot payload; it detects
accidental payload corruption but does not authenticate arbitrary object
changes against a writer with disk access. A missing
initialized snapshot fails closed; loss of the entire state directory is not
detectable by the marker. First initialization writes the snapshot and marker
separately, so a crash between them can leave an unmarked snapshot. Offline
backup adds hashes and optional encryption but does not encrypt the live store
or change its write complexity. No measured throughput or power-loss SLA is
claimed.

Before replacing the store, add reproducible native workload benchmarks with
100/1,000/10,000 objects and different object sizes, record fsync latency and
RSS, scale reconciliation and watch fan-out, and run kill/restart and disk-full
injection at each commit boundary. The v2 single-file checksum envelope uses stable atomic publication and
validated legacy decoding; see [snapshot format](snapshot-format.md).
Do not introduce a separately committed checksum sidecar.

## Per-object quorum design (proposed)

A bounded optional [single-writer etcd snapshot store](etcd-snapshot-store.md)
and [records-v1 backend](etcd-records-store.md) are implemented. The latter
commits per-record writes and a logical journal atomically but still reads
the full bounded view. This section specifies the subsequent indexed,
multi-writer design.

Use an explicitly configured, independently operated three-member etcd cluster
with mutually authenticated transport. A small, pinned adapter may implement
official etcd v3 transport only; Blood remains responsible for resource
validation, revisions, transaction intent, reconciliation and authorization.
No Kubernetes components are embedded. Require a local/remote backend choice
at startup and fail closed if configured etcd is unreachable; never fall
back to local state after a network fault.

Use an isolated cluster-specific prefix with:

- `/meta/revision`: logical API revision, kept separate from etcd's internal revision.
- `/resources/<group>/<kind>/<scope>/<name>`: individual resource JSON records.
- `/journal/<20-digit logical-revision>`: immutable watch event, previous value
  included where required. The journal watermark and bounded retention are
  part of the logical contract.
- `/meta/schema`, `/meta/cluster-id`, and a write-fencing epoch.
- A narrowly scoped transaction-intent record for idempotency during an
  ambiguous acknowledgement.

Keep existing resourceVersions during migration. For each successful mutation,
Blood reads the current object and logical revision using linearizable
operations, constructs the new object metadata and watch event, and performs
one etcd transaction comparing the read revisions and writer epoch; atomically
update/delete the object, advance logical revision, insert the event and remove
the oldest compacted event. Retry a conflict only with bounded backoff and
revalidate client preconditions. Do not increment for no-op changes. Generate
new resource UIDs independently of revision after migration and preserve old
ones. This avoids identity reuse after a restore. A transport deadline may
mean the transaction actually committed: look up its unique intent before any
retry, and preserve enough intent history for the retry window. Refuse
ambiguous success when commit evidence cannot be recovered.

For consistent LIST + watch start, read the logical revision and all selected
records using one linearizable transaction or fixed etcd snapshot revision.
Paginate at that same revision. Read the journal from the requested logical
resourceVersion and continue from the associated etcd revision, deduplicating
by logical event revision. Do not translate raw etcd revision numbers into
API resourceVersions: bootstrap, unrelated metadata and transactions can move
etcd's internal revision independently. Detect gaps and expired history and
return 410/relist rather than silently skip. Bound queues and bytes. Use etcd
compaction with an explicit history window independent of the logical journal.
See the [official etcd API](https://etcd.io/docs/v3.6/learning/api/) and
[consistency guarantees](https://etcd.io/docs/v3.6/learning/api_guarantees/).

The write epoch is generated through a compare-and-swap and checked in every
mutation, but a quorum lease by itself does not fence a stale process from
calling CRI. Keep a single dedicated node agent per node with authenticated
ownership, explicit fencing and idempotent desired-state operation IDs. Test
stale leaders and runtime side effects before enabling multiple control planes.

## Migration gates

1. Create native storage contract tests shared by the local implementation and
   future real etcd backend. Pin etcd/client versions and verify a real
   three-member cluster, TLS, transaction comparisons and watch/relist.
2. Offline export and validate an existing initialized snapshot. Stage
   import into a distinct unused prefix; stream bounded chunks (no single giant
   txn), preserve IDs, revisions and journal; compare canonical content,
   counts and history. Validate before atomically publishing the active
   prefix under a single CAS. Reject import into occupied cluster namespace.
   Retain original local state and a tested recovery procedure.
3. Add individual-resource and watch integration, fencing, bounded retries,
   transaction ambiguity handling and fault injection. Disconnect majority,
   kill leaders and race conflicting clients: demonstrate acknowledged
   mutations survive, no resourceVersions are lost or duplicated, and stale
   writers cannot perform runtime side effects.
4. Operate an independent etcd encrypted-at-rest/backup policy and test restore
   after a complete cluster loss. Restore into clean isolated runtime;
   explicitly fence stale client caches and advance the revision epoch.
5. Publish measured scale, RTO/RPO, fault-injection and failover evidence before
   claiming HA or production storage support.

No indexed multi-writer backend, migration code, live-store encryption, or HA capability
is claimed by this design. Encryption of offline backups is a separate
implemented improvement.


The independent [etcd transport feasibility suite](https://github.com/harchuk/bloodk8s/blob/main/adapter/etcd/README.md)
now exercises a real three-member quorum, mTLS client transport, CAS,
watch compaction and verified recovery after leader and quorum failure.
This is a transport prerequisite, not a completed distributed Blood
storage backend or production HA claim.
