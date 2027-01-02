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
  ownership association. Every remote read checks epoch value and its lease
  association in the same actual linearizable data transaction; writes and
  external runtime mutations perform a fresh real keepalive and compare both
  in their transaction. The independently paced heartbeat renews and verifies
  the current epoch even when there are no writes. The current epoch is
  never reclaimed automatically in a live process after
  ownership loss. No local fallback, no guessed TTL and no automatic retry
  of an ambiguous mutation.
- The durable pending marker still fences unknown transaction acknowledgement.
  Authoritative restart is allowed only after another live owner is absent.
  Local/remote layout and authentication markers remain enforced.
- The transport launches a short-lived authenticated process for each lease
  renewal and storage transaction. This is intentionally a bounded
  single-writer implementation, with RPC/auth overhead. Explicit heartbeat
  removes per-read keepalive subprocess churn; persistent transport
  connections and indexed queries need separate performance verification.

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

## Explicit heartbeat and read path

Ordinary remote reads no longer renew the lease on every storage call. They
first load and validate the private local owner/backend identity (including
the uncertain-commit marker), then obtain the current data and its writer
epoch/lease in the **same actual linearizable etcd transaction**. A read
fails if the epoch value or lease ID is absent or differs; local identity
alone is not authorization. Writes and every new external CRI/CNI mutation
still require a fresh real keepalive and their existing epoch+lease CAS.

The paced native reactor explicitly renews and verifies its real writer
ownership independently of reads and no-op puts. At a stage boundary, when
a monotonic heartbeat is due, it performs an exact pre-renew authority proof,
one actual lease keepalive and an exact post-renew authority proof, then
allows the API breathing interval
before the pending stage. Each authority proof uses the exact epoch/lease
compares and an explicit bounded nonserializable keys-only storage-root
range; see [proof semantics and qualification](ha-owner-proof-design.md).
The interval is TTL/3 clamped to 1–5 seconds.
Heartbeat failure is a typed failed stage/cycle prerequisite: later runtime
mutations do not run, and neither reads nor heartbeat can acquire a new
lease or fall back to local storage. Another operator cannot claim while
the current epoch is leased. A long blocking stage exceeding the lease TTL
can still expire ownership; this is fail-closed by design, and short TTLs
must not be selected for workloads with longer blocking operations.
There is no concurrent or separate heartbeat daemon granting a stale
process indefinite ownership.

The real remote lease fixture now proves >2 configured TTLs of idle
operation with unchanged logical revision and epoch, actual explicit
keepalive+fence pairs, no per-read renewals in that interval, a new actual
write with fresh keepalive, then paused native process expiry, read/write
refusal and explicit restart without UID/RV loss, in both storage layouts.

Measured in the disposable three-member mTLS integration fixture (not an
SLA): snapshot-v2 recorded 152 reads and 5 explicit renew/fence pairs;
records-v1 recorded 115 reads and 4 pairs, with no logical writes during
the idle >2 TTL window. The authenticated concurrent read/write fixture
completed 57 requests (p50 1.184s, p95 7.017s, max 8.309s) within the
existing request deadlines. Earlier paced-only fixture recorded 53
requests (p50 2.538s, p95 13.522s, max 14.609s); run counts vary with
the background reader, so these are observational, not a matched SLA.
