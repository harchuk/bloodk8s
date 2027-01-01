# Optional etcd snapshot storage

The remote config defaults to `storage_format: "snapshot-v2"`. The distinct
[records-v1 backend](etcd-records-store.md) uses individual record/journal
mutations; the two layouts cannot be silently converted.

The native Blood API can use an explicitly configured remote etcd cluster
instead of its default local snapshot. This is a single-writer, bounded
snapshot backend, not a per-object distributed store or an HA control plane.
The normal local backend remains unchanged by default.

## Dedicated configuration

Use a fresh, owner-only (0700) control-plane state directory. Do not point
this backend at an existing local cluster: it refuses local snapshot/marker
files and does not automatically migrate local state. Use only a **dedicated**
etcd cluster; the JSON gateway transport requires explicit server-verified
mTLS. Configure server-side authentication and a unique scoped account with
read/write permission only on `/bloodk8s/<cluster>/`, including the trailing
slash. Peer security, data-at-rest policy, workload fencing and etcd backups
remain separate operational gates.

Create `etcd.config.json` (owned by the control-plane user, mode 0600) in the
control-plane state directory. Paths below are examples, must be absolute,
and gateway must be the checked-in `adapter/etcd/gateway.py` from the same
trusted installation. Never embed credentials in the endpoint or config.

```json
{
  "endpoint": "https://etcd.example:2379",
  "ca": "/etc/bloodk8s/etcd/ca.crt",
  "certificate": "/etc/bloodk8s/etcd/client.crt",
  "private_key": "/etc/bloodk8s/etcd/client.key",
  "gateway": "/opt/bloodk8s/adapter/etcd/gateway.py",
  "cluster": "my-dedicated-cluster",
  "etcd_cluster_id": "<actual decimal etcd header.cluster_id>",
  "initialize": true,
  "auth_file": "/etc/bloodk8s/etcd/private-auth.json",
  "lease_ttl_seconds": 300
}
```

Obtain the actual etcd cluster ID independently with the authorized etcdctl
endpoint status response. This pins the cluster identity on each transaction.
The TLS private key must be 0400/0600, caller owned, separate from API TLS.
The logical cluster name is a lowercase DNS label. The optional `auth_file`
is a separately provisioned caller-owned 0400/0600 JSON credential file
(`{"username":"<scoped user>","password":"<private password>"}`). For
auth-enabled etcd v3.6.18, provision a CA-signed clientAuth certificate
without CommonName for this JSON gateway. The transport performs real token
authentication over the verified mTLS connection per operation; see the
[server-side permission setup](https://github.com/harchuk/bloodk8s/blob/main/adapter/etcd/README.md#server-side-prefix-permissions).
An authenticated startup publishes a sticky `etcd.auth-required` marker:
removing the auth-file option is refused on all later access. The prior
mTLS-only behavior remains for isolated test environments but does not
enforce prefix roles. Do not use it for production or shared data.

Use `initialize:true` only for initial creation in a completely unused etcd
prefix and fresh state directory. Running with an already initialized prefix
and a fresh state directory requires deliberate `initialize:false` on a
stopped, clean dedicated runtime. A backend marker is published before the
first remote read; on failure, the marker blocks local fallback. If the
first configuration/transaction fails and both remote keys remain absent,
do not delete the marker until an operator has independently proved this was
an unused prefix and there are no acknowledged objects to recover. A missing
remote snapshot after initialization always fails closed. On normal restart
the marker stays, and the original initialization flag does not cause reset.

Start only through `scripts/run.sh` (single host lock). For an existing remote
cluster, stop the previous control plane and runtime before a deliberate
operator transfer. Never run two control planes concurrently: the storage
epoch fences writes, but cannot fence an old process's CRI/CNI side effects.

## Semantics and limits

- Each remote key prefix `/bloodk8s/<cluster>/` has two keys: `snapshot` (the
  existing checksummed native snapshot v2 envelope), and leased
  `writer-epoch`. The durable snapshot survives expiration of writer ownership.
- Blood uses a linearizable two-range etcd transaction to read them together.
  It validates the expected cluster ID, digest and existing Kubernetes
  logical revision/journal shape. On startup, create both keys atomically
  if explicitly initializing an unused prefix, or claim a new cryptographically
  random lease-backed writer epoch by comparing snapshot/epoch revisions.
  Live ownership is never preempted. See [writer leases](etcd-writer-lease.md)
  for expiry, guarded release, same-state migration and runtime limits.
- All native reads require the local process's writer epoch. A mutation
  commits the complete new snapshot with one etcd transaction comparing both
  the observed snapshot mod revision and the expected writer epoch value
  plus its associated lease ID.
  Logical resourceVersions, UIDs and journal remain Blood's data: etcd's
  revision never appears as the Kubernetes resourceVersion.
- A durable local pending marker is written before each mutating transaction.
  A confirmed success or conflict clears it. Any transport failure, malformed
  response, unexpected cluster identity or lost acknowledgement leaves the
  pending marker; subsequent storage access is denied until a controlled restart
  reads the authoritative remote snapshot and claims a new available lease
  (or waits for the old lease to expire; no live lease preemption). No blind
  automatic retry, no synthesized success, no local fallback.
- `cluster.backend` pins logical prefix and etcd cluster identity. Configuration
  loss does not silently create a local cluster. The local writer token and
  pending marker are operational state, not Kubernetes objects.
- Each operation currently launches a short-lived transport process and makes
  a real HTTPS transaction. Envelope size is capped at 768 KiB so it fits the
  default etcd and gateway request constraints. The 2048-event journal remains
  inside that bound; large values or long history can exhaust it and writes
  will fail closed. This is intentionally a small-cluster feasibility backend.
  No per-object indexing, bulk migration, throughput or RPO/RTO SLA is claimed.
- The existing local backup command refuses this mode; an independent etcd
  snapshot/restore procedure must be tested before production use. The remote
  store does not encrypt live resources and no automatic runtime cleanup or
  multi-writer HA is provided.

## Verification

```sh
bash scripts/install-etcd-test.sh
# Requires built native binaries and pinned kubectl, no real runtime socket.
python3 tests/etcd-api-live.py
python3 tests/etcd-rbac-api-live.py
```

The test launches real disposable etcd members, then the actual native API and
TLS adapter on loopback, using standard kubectl. It checks remote CRUD,
checksummed persistence, restart UID/RV and API watch replay, stale writer
epoch rejection, a real committed mutation with its acknowledgement
deliberately dropped (failure injection, not a mock store), subsequent
pending-state denial and recovery on restart, quorum loss, and refusal of
local fallback. The authenticated variant additionally checks native kubectl
persistence with a scoped account, credential omission refusal and a
forbidden cluster prefix denied by actual etcd ACLs. See [transport design](https://github.com/harchuk/bloodk8s/blob/main/adapter/etcd/README.md) and
[per-object migration gates](storage-design.md).
