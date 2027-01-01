# etcd writer ownership and leases

Both explicit remote storage formats now acquire a real etcd lease and publish
its association with the random writer epoch in the same CAS transaction that
initializes or claims the durable store. Etcd, not a local clock, expires the
lease and removes only the epoch key. The snapshot or records and logical
journal remain durable independently of leadership.

## Ownership protocol

- Configure `lease_ttl_seconds` in the private remote config (default 300,
  supported 5–300; short TTL is useful only for testing). A long enough TTL
  must cover actual runtime and storage deadlines; a paused or partitioned
  process must not keep ownership.
- Startup reads durable metadata and any current epoch in one linearizable
  transaction. An active leased epoch is never automatically preempted, even
  by a second directory pointing to the same dedicated cluster. Once epoch
  is absent, a deliberate startup may grant a new lease and atomically compare
  durable revisions and epoch absence, then attach the new epoch to its lease.
  Competing claims can grant separate leases but only one CAS succeeds; an
  unused lease is revoked best effort or expires unused.
- The local private `etcd.lease` and `etcd.writer` files record the successful
  ownership association. Every remote read/mutation performs a real lease
  keepalive (positive TTL and exact ID required), then checks epoch value and
  lease association or atomically compares them on its transaction. The
  current epoch is never reclaimed automatically in a live process after
  ownership loss. No local fallback, no guessed TTL and no automatic retry
  of an ambiguous mutation.
- The durable pending marker still fences unknown transaction acknowledgement.
  Authoritative restart is allowed only after another live owner is absent.
  Local/remote layout and authentication markers remain enforced.
- The transport launches a short-lived authenticated process for each lease
  renewal and storage transaction. This is intentionally a bounded
  single-writer implementation, with extra RPC/auth overhead. A long-lived
  heartbeat path and indexed queries need separate performance/availability
  verification.

## Shutdown, crash and controlled transfer

The supported supervisor stops the native process and TLS adapter while its
exclusive host flock is still held. Only if that execution acquired a new
local lease, it invokes the same native binary in private state directory
with `--release-etcd-writer`. The native helper reads the authoritative epoch
and revokes only if token AND attached lease ID equal the saved owner. A
failed competing startup cannot revoke the prior owner's lease. If shutdown
occurs without quorum or is killed, the lease is not forcibly reclaimed;
wait for real expiry. After verifying the prior process and runtime are
stopped and quorum has returned, an operator can explicitly release its
matching lease under the same host lock before a controlled restart:

```sh
cd /var/lib/bloodk8s/control-plane
sudo flock -n -F cluster.lock /opt/bloodk8s/current/bin/bloodk8s --release-etcd-writer
```

Do not edit/delete the etcd epoch key or local lease marker to bypass an
active owner. Existing releases wrote an unleased epoch. An upgrade can
adopt it only on the same locked state directory when the stored local epoch
matches and no local lease marker exists. A foreign or unrecognized unleased
epoch is deliberately refused; investigate and use a validated offline
recovery procedure instead. This preserves previous remote cluster data
without permissive preemption.

## Exact boundary

This is storage ownership, **not automatic runtime failover or control-plane
HA**. A paused/stale writer cannot mutate etcd through the checked lease CAS,
but etcd cannot fence its already issued CRI/CNI side effects or guarantee
that old containers/DNS/routes stopped. Before starting a replacement on
another host, explicitly stop/fence the previous runtime and control plane.
Never configure an automatic competing runtime restart. Unique node
credentials, runtime fencing, replicated control-plane clients, peer security,
lease heartbeat latency/soak tests and operational recovery gates remain.

The independent real three-member mTLS/ACL fixture tests competing lease CAS,
keepalive/TTL, foreign-prefix TTL/renewal/revoke denial, actual expiry, stale lease CAS
denial and explicit reacquire/revoke while durable data survive. The native
API fixture tests competing server refusal, paused-process expiry and API
denial, deliberate restart retaining UID/RV, graceful release, and legacy
same-directory upgrade for both storage modes. These are process/network
integration tests, not physical power-loss or runtime fencing evidence.
