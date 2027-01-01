# Offline encrypted etcd logical escrow and recovery

This procedure is for the native encrypted remote backends
(`storage_encryption: "aead-v1"`, either `snapshot-v2` or `records-v1`).
It exports Kubernetes logical state, not an etcd disk image or a VM backup.
It preserves current records, UID, logical resourceVersion, and the complete
retained watch journal (including previous/deleted Secret and ConfigMap values). Treat the encrypted escrow as highly sensitive: its contents include usable Secret material. It does **not**
copy the runtime, node filesystem, CNI state, local/PV data, API credentials,
etcd credentials, lease IDs, keyring, or host identity. Back those up and
fence old workload hosts separately.

## Export

Stop the source API and wait for its real etcd writer lease to be revoked
or expire. The operator command acquires the existing nonblocking state,
TLS, and reader locks. It refuses an active local writer, pending transaction
or rotation, malformed state, wrong key, or an active epoch from another
state directory. Blood obtains the whole logical snapshot and absence of an
epoch in **one linearizable etcd read transaction**. Its actual etcd header
revision is included in the escrow. A new writer can start after that read
without changing the already captured point-in-time snapshot; do not confuse
this export with a permanent write freeze.

Create an independent RSA escrow key/certificate in a protected location
outside cluster state (not the API TLS, etcd client or etcd CA key), and
retain the private key separately from the backup. The source and destination
control planes do not need that private key to operate.

```sh
python3 scripts/remote-backup.py --state-dir /var/lib/bloodk8s/control-plane \
  backup /secure-backups/cluster.cms --encrypt-to /secure-escrow/recovery.crt
```

The output is mode-0600 CMS AuthEnvelopedData using AES-256-GCM and
RSA-OAEP SHA-256; no plaintext bundle is written or printed.
The native internal export only emits to a pipe, and only the authenticated
CMS wrapping is published atomically without overwrite. Store its printed
source cluster name/etcd cluster ID/physical etcd revision/logical revision/
layout as a separate recovery manifest. The encrypted bundle includes the
same metadata and a checksummed logical snapshot. Single-mode exports use
logical escrow v1; API-only HA exports use a distinct v2 envelope with the
source durable shared API policy digest, encrypted inside CMS and never printed. Preserve the original
file's provenance: authenticated recipient encryption is not a signer
signature; an attacker with the recipient public certificate could create
another valid CMS. Keep trusted copies/digests and verify the expected
source identity and revision. Do not expose the escrow key or bundle to
general application logs or public repositories.

## Restore into another identity

Provision a fresh etcd cluster with its own verified cluster ID, TLS and
prefix credentials, or an entirely new empty prefix in an existing
dedicated cluster. Configure a new mode-0700 control-plane state directory
with the same storage layout and explicit `"storage_encryption":"aead-v1"`.
Use a new independently generated storage keyring, not the source keyring.
To provision it, set `initialize:true` on the fresh destination config and
run `scripts/storage-keys.py --state-dir NEW init-remote`; then deliberately
set `initialize:false` **before** running recovery. This prevents startup
from treating an empty or failed target as a brand-new cluster. Never point
the destination at the exact source cluster ID and prefix.

```sh
python3 scripts/remote-backup.py --state-dir /secure-state/new \
  restore /secure-backups/cluster.cms \
  --recipient-cert /secure-escrow/recovery.crt \
  --decrypt-with /secure-escrow/recovery.key \
  --expect-source-cluster source-name \
  --expect-source-cluster-id 123456789 \
  --expect-logical-revision 42
```

Use the actual printed source ID and logical revision. For encrypted PEM
keys, supply `--key-pass-file` pointing to a private passphrase file; the
passphrase is passed using a descriptor. The operator command validates
authenticated CMS and the explicit expected source identity/revision.
Blood validates the logical snapshot, checks the destination's new and
distinct identity, reseals all values using the destination keyring and
destination cluster/prefix/key authenticated context, and commits one
atomic transaction conditioned on **absence of every key in the entire
destination prefix**. It holds a temporary real etcd writer lease through
authoritative exact readback, and revokes the lease before reporting
success. API startup must follow only after verification and independent
host/workload fencing. Ordinary v1 recovery preserves compatible local
Node/Pod records, but refuses all current or retained historical remote
worker identities, mesh state and remote Pod bindings. Such a backup can be
kept as encrypted evidence; no new prefix may reactivate it before a
separate explicit physical fencing and worker re-enrollment protocol.

## API-only HA disaster recovery

An explicit `restore-ha` accepts only a policy-bound HA v2 escrow from an
**independent actual etcd cluster ID**, not merely another prefix. The
destination must be encrypted and use the same storage layout. Ordinary
single-mode restore refuses HA v2, and HA restore refuses ordinary or
pre-policy-binding v1. Obtain a fresh HA v2 export from the original source
before attempting recovery. Earlier v1 envelopes did **not** encode source
mode. The ordinary restore path retains v1 compatibility and cannot infer
legacy source mode from it; never treat a legacy HA-source v1 artifact as
ordinary single-mode escrow.

Recover a bounded API-only cluster whose current objects and every retained
journal value are safe logical state: namespaces, ConfigMaps, Secrets, RBAC,
NetworkPolicies, StorageClasses, ordinary ClusterIP Services, and unassigned
Pending Pods and their Deployment/ReplicaSet desired templates. Any Node,
worker enrollment/session/capability, mesh ledger/ACK, endpoint projection,
runtime observation/status, assigned Pod, persistent volume/claim, job,
CronJob, DaemonSet, StatefulSet, host volume or unsupported record/history
is rejected. This is deliberately conservative: never erase tombstones,
rewrite UIDs, suppress historical events or reset node assignments to make
a runtime-bearing cluster pass. Whole cluster worker/volume DR requires a
separate coordinated generation, physical fencing and re-enrollment protocol.

Prepare two fresh mode-0700 state directories and independent etcd prefix
credentials and unique API TLS identities. Stage a new storage keyring in
the restore directory using the initialize:true key utility only (do not
launch the API). Set initialize:false in both configurations, select the
same destination cluster/mode/layout/encryption and exact new keyring,
and provision the same **new** API policy using the offline HA shared
credential helper. Regenerate **all** API admin/reader/probe credentials and
the storage keyring; do not copy any source token. The authenticated escrow
checks the aggregate source policy digest differs from the destination. This
does not prove individual credential disjointness if an operator manually
reuses a token while changing the rest of the policy.
Require both candidates offline and ensure other principals cannot write
the destination prefix. See [control-plane HA](control-plane-ha.md).

```sh
python3 scripts/remote-backup.py --state-dir /secure-state/restore \
  restore-ha /secure-backups/cluster.cms \
  --standby-state /secure-state/fresh-standby \
  --recipient-cert /secure-escrow/recovery.crt \
  --decrypt-with /secure-escrow/recovery.key \
  --expect-source-cluster source-name \
  --expect-source-cluster-id 123456789 \
  --expect-logical-revision 42
```

The operator wrapper locks both state directories in canonical order
(state, TLS, reader locks), verifies shared policy/keyring and independent
escrow recipient, and denies stale credentials or pending identity changes.
Native Blood validates source mode/digest and destination logical safety,
then atomically publishes encrypted data, durable HA mode, nonleased shared
policy digest and its temporary verification epoch. Actual exact readback
is required before revoking the temporary lease. On success the restore
directory itself is ineligible to become active (it previously held the
verification owner). Start the fresh exact-policy standby. It acquires a
new real writer epoch; verify existing UID/RV and retained watch replay
before adding fresh redundant candidates. The actual acceptance drill verifies the old source admin credential is
refused when all destination credentials are newly generated. Use the same uncertain-commit recovery rules
below; never remove owner markers or reuse a populated destination.

### Deliberate capacity boundary

Only one atomic restore transaction is implemented. For `records-v1`,
at most **120 durable put operations** including format/revision (and hence
at most 118 current records plus retained events in single mode, or
116 in HA with its two additional durable identity keys) fit this restoration
path; a temporary writer epoch adds one operation. The entire encoded
request including its lease must fit **1 MiB**; established per-item and
aggregate storage bounds also apply. Snapshot-v2 uses its existing encrypted
snapshot limit and the same request ceiling. The source export is bounded
at 16 MiB. These limits are checked before local backend publication or a
remote data transaction. Larger valid backups can be retained securely,
but this tool will refuse to restore them rather than create a partially
published cluster. Run an independent restore drill within these limits;
large-history staging/finalization and volume-level DR remain separate work.

An existing destination prefix is never overwritten, even when using a
different local state directory. On a known refusal, preserve the state
and choose a new target. An uncertain committed transaction leaves a sticky
backend/transaction marker and possibly a temporary lease. Do not remove
markers, retry blindly, use `initialize:true`, or start a second control
plane. After the lease has expired or been safely released, verify the
authoritative remote data under the offline state lock with the native
`--verify-encrypted-remote` operator helper, compare with the trusted
escrow identity/history, and only then decide recovery. No merge, overwrite,
automatic migration, or cross-host runtime failover is supported.

CI exercises actual source and independent destination three-member etcd clusters, with the source quorum stopped entirely during recovery,
standard kubectl CRUD/watch, retained deleted history, different keyrings
and authenticated storage contexts, active local/remote writers, independent
recipients, damaged CMS, wrong expected source revision, duplicate/nonempty
destinations and explicit oversized records restore refusal.
