# Optional per-record etcd storage (records-v1)

This is a distinct single-writer storage format for the optional etcd backend.
The default is still the checksummed local snapshot, and the original
`snapshot-v2` remote mode remains valid. Set `"storage_format":"records-v1"`
in a private `etcd.config.json` only on a fresh control-plane state directory
and unused logical prefix. See [etcd configuration](etcd-snapshot-store.md)
for mTLS, server-side prefix ACLs, auth file, cluster ID and explicit
initialization. This implementation does not migrate or reinterpret local or
remote snapshot state. The sticky local backend marker distinguishes the two
remote formats. Both startup paths inspect and compare the opposing layout;
an occupied or incompletely initialized prefix is not silently reset.
Transfer requires a separately validated data migration (not yet implemented).

## Storage layout

Within `/bloodk8s/<cluster>/`:

- `writer-epoch`: shared random writer fencing value atomically associated
  with a real etcd lease, preventing simultaneous writer ownership in either
  layout. Expiry removes only this key, not durable records/journal.
  See [writer leases](etcd-writer-lease.md).
- `records-v1/format`: immutable format identifier
  `bloodk8s-records-v1`.
- `records-v1/revision`: canonical decimal Blood logical resourceVersion.
- `records-v1/objects/<kind>/<namespace>/<name>`: each component independently
  base64url encoded without padding, avoiding delimiter ambiguity; each
  object contains a versioned SHA-256 envelope around its native Record JSON.
- `records-v1/journal/<20-digit zero-padded logical RV>`: independently
  checksummed native Event JSON, including the prior object when applicable.

The etcd transport remains narrow: a single real linearizable transaction
reads the format/epoch/revision and bounded object/journal ranges, and Blood
decodes the envelopes and validates their keys, record metadata, journal
continuity and current state. Range truncation, duplicate identities or
mismatched checksums fail closed. Etcd's internal revision is used only as a
CAS token; Kubernetes-visible resourceVersion and UID remain native Blood data.

A mutation publishes one changed object (or delete), one new journal event
and the global logical revision in **one** etcd transaction. It compares
global revision mod-revision, format mod-revision, the writer epoch and lease
association, target object mod-revision or absence, new journal key absence,
and opposing layout
absence. Once history reaches 2048 events it also compares/deletes the oldest
event in the same transaction. No-op updates do not advance the logical RV.
Unrelated records are not rewritten. A failed/ambiguous transaction retains
the existing durable local pending marker and blocks further storage access
until authoritative restart/reclaim; there is no blind retry.

## Bounds and remaining work

Current bounds: 1024 current records, 2048 retained events, 128 KiB per
encoded object/event and 3 MiB total raw encoded object/event data. The full
logical view is still read on each operation, through the bounded transport,
and used by the existing serial native API and controllers. Individual
writes reduce data amplification, but **do not remove aggregate read cost**.
This implementation has no per-object indexed query path, shared watch cache,
automatic retry or HA leader election. Only one dedicated control plane and
runtime may operate a cluster; etcd fencing checks storage mutations, not
stale CRI/CNI calls. Snapshot-v2 and records-v1 each require their own
independent backup/restore/migration procedure; local backup refuses both.
No production throughput, multi-writer, RTO/RPO or live-volume recovery
claim is implied.

The native snapshot structural validation now rejects duplicate live keys
and UIDs, namespaced metadata mismatch, invalid prior event identity or
revision, retained latest events inconsistent with materialized objects, and
missing nondeleted latest objects. This applies to legacy/local, snapshot-v2
and per-record materialized views. The original writer always included the
prior object for MODIFIED/DELETED.

## Verification

Use the pinned disposable etcd installer, built native binaries and standard
kubectl in an API-only environment without a real runtime socket:

```sh
bash scripts/install-etcd-test.sh
python3 tests/etcd-records-api-live.py
```

The test checks native CRUD, watch replay, restart preserving UID/RV,
independent digest verification and unchanged unrelated record modification
revisions, stale writer rejection, distinct format refusal, and the native
journal compaction boundary. It fills an offline synthetic contiguous
2048-event fixture through real etcd transactions solely to reach that
boundary efficiently; the next actual native API mutation must compact and
commit atomically. It does not mock the backend or simulate successful
container operations.
