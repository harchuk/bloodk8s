# Optional indexed ordinary desired-state HA controller profile

**Default off.** Only the reduced API-only 2+2 workload is matched-qualified:
[actual CI 53292670466](https://github.com/harchuk/bloodk8s/actions/runs/53292670466)
on `602e480` passed both layouts and both modes. Full-range idle gateway
transactions fell by approximately 30% in each measured pair, with lower
successful controller pass mean and sampled GET p95. All exact normal
scale/rolling/Recreate/cascade checks passed. See the
[full reduced measurement](benchmarks/indexed-ordinary-small-20270102.md).

The exact integrated-source repeat at `5f665ca` passed
[manual run 53294342910](https://github.com/harchuk/bloodk8s/actions/runs/53294342910)
(all three jobs). Both reduced matched pairs independently retained exact
normal operations and unchanged leased ownership: full-range counts
238->166 (records), 198->138 (snapshot); mean controller duration fell
32.45% and 31.88%, sampled GET p95 31.97% and 38.56%. Full standard
[CI 53294334707](https://github.com/harchuk/bloodk8s/actions/runs/53294334707)
initially passed 44/45 jobs; snapshot HA DR failed an unexplained source
`kubectl get replicasets` before backup (stderr unavailable). The same
exact failed gate passed one unchanged retry, job 165051338560, with
independent encrypted recovery and exact UID/RV/watch. Retain the initial
failure; this does not prove broad reliability. See
[combined repeat evidence](benchmarks/indexed-ordinary-combined-5f665ca.json).
The subsequent explicit linearizable keys-only owner proof changes the
gateway trace shape; the manual fixture now separates this bounded root
proof count from payload full-range reads. Historical measurements are
unchanged and refer only to the exact prior binaries.

The actual post-owner-proof [run 53296934553](https://github.com/harchuk/bloodk8s/actions/runs/53296934553)
on `720df6c` passed all three jobs (both layouts, both modes) on the same
native binary. Each pair had six GET200 and six successful controller
passes, unchanged actual leased owner, exact normal-operation fallback
checks. Full payload read transactions were 198->138 (-30.3%) in both
layouts; the separate bounded owner-root proofs were exactly 12->12
in each pair, not reduced or counted as full reads. Mean controller duration
fell 29.27% (records) and 32.43% (snapshot); sampled GET p95 fell 35.75% and
39.26%. Cascade convergence again increased slightly in both profiles.
[Exact third reduced measurement](benchmarks/indexed-ordinary-linear-proof-720df6c.json).
All earlier large-workload failures remain; no default activation, larger
workload, runtime or general performance qualification follows.

**The larger 8+8 workload remains unqualified:** both OFF profiles failed
at initial HTTP 503, the ON records profile failed rolling HTTP 503, and
only the ON snapshot profile completed. See the
[unaltered historical evidence](benchmarks/indexed-ordinary-high-load-20270102.json).
This is not a runtime, worker, HA failover, broad scaling or production SLA
qualification. The prior generalized single-action driver is not included.

## Exact useful subset and activation

Set `BLOODK8S_INDEXED_ORDINARY_CONTROLLER=1` on the isolated native HA
API process to select the candidate. Any other or absent value stays
off. Sample once in the first active HA controller callback, with one
diagnostic marker; no repeated environment subprocess per tick.
Standalone and default HA continue the original code. This is a local
performance profile, not a runtime authority or storage mode. It does
not change any auth, lease TTL, storage format or worker proof.

The same original single synchronous authority callback executes
actual expiry, remote lifecycle and Cron before workload orchestration.
The candidate only specializes the desired-state Deployment and
ReplicaSet pair. All Job/DaemonSet/StatefulSet/local-volume/scheduler/
status stages retain the original order and implementations.
No concurrent writer, actor, time budget change or additional
controller family pacing.

### Ordinary Deployment phase

One current fully validated store observation becomes a request-local
index of exact workload key and child positions keyed by owner
kind/namespace/UID. No payload cache or cross-callback reuse. Existing
owner-name lookup and UID/namespace checks, full template equality,
desired replica count, name collision rules and object constructors
remain shared.

Before **any** candidate mutation, require:
- canonical supported workload record identity (otherwise full legacy
  phase);
- no orphan ReplicaSet, no duplicate/mismatching/deleted owned set;
- every undeleted Deployment uses ordinary nonrolling behavior.
  Rolling and Recreate old-set removal remain the original full
  implementation, even if another earlier ordinary owner could progress.

For an eligible parent, create an absent matching ReplicaSet with the
same current global-revision-derived name and target, or resize the
existing matching ReplicaSet's target. Copy exact existing metadata;
the store retains generation, UID and normal RV behavior. A target
reduction is only a desired-state spec update: it does not remove or
select Pods. No time-dependent Ready or capability decision.

### Ordinary ReplicaSet phase

Again a current full observation and whole-phase eligibility before
any candidate write: no orphan or cleanup-pending Pod, no owned
terminal/deleted Pod, and each active owner's current child count
at most the desired target. Otherwise use unchanged legacy phase
before writing anything. No Ready classification: at count <= target
all current children would be kept regardless of the original
ready/unready grouping. Create the exact deficit in original owner
materialization order, maximum 16 successful creations per ReplicaSet
per invocation. Use original Pending Pod constructor and existing name
collision semantics. No removal or placement decision is performed
here. Downscale excess, terminal/deleted/cleanup and orphan removal
stay entirely legacy.

### Actual commit and fallback semantics

Read-only no-op owners share one validated observation within the same
serial callback. Every actual create/update uses existing
`put_if_absent_at_revision` or `put_if_version_at_revision`: these
perform a fresh authoritative observation and existing actual
global/object/physical owner/epoch/lease CAS. After an acknowledged
ordinary mutation discard old indexed view, read current state, require
exact next logical RV and revalidate whole phase eligibility. An
unexpected post-write observation or exact compare conflict defers
the controller pass without restarting legacy mid-phase. Existing
typed I/O/parse/commit failures still propagate. No new auth/grant
behavior or time proof.

A completed ordinary ReplicaSet pass has the same meaning as old
controller cap: its bounded normal actions completed, not that every
desired runtime workload is Running or all deficits converged.
The explicit conservative subset avoids the time-sensitive
precommit blocker of the held generalized driver. Actual measurements
may still show that whole-observation/actuation cost dominates; do not
claim speed or lower tail latency before qualification.

## Test plan

Six added deterministic native tests passed in the isolated candidate,
including the full local native suite (258/258 before CI) and the actual
same-source CI build:
- exact opt-in parser;
- full deterministic MemFs object/journal equivalence through two
  initial owners, idle/no-op, scale-up, scale-down legacy fallback,
  Recreate fallback, owner deletion;
- whole Deployment fallback on rolling despite earlier ordinary work;
- whole ReplicaSet fallback on terminal/excess despite earlier deficit;
- per-ReplicaSet cap 16/17 and no extra logical event;
- exact global compare conflict and changed post-write observation.

Dedicated workflow `.github/workflows/indexed-controller-profile.yml`
runs only by explicit manual dispatch. Select reduced 2+2 (default)
or larger 8+8 as a distinct measurement; neither activates the profile in
ordinary operation. It builds exact pinned native and Go artifacts, runs full existing suite,
records hashes, and runs same-binary off/on paired profile in each
encrypted bound layout (records-v1 and snapshot-v2). No deployment or
release. Each normal-load run creates its own disposable actual
three-member etcd and one actual active native HA API under explicit
health=false/scheduling=false policy. There is no real worker/runtime
socket, no synthetic Ready or failover claim. It compares:
- two ordinary Deployments with two direct stable ReplicaSets, or explicitly
  select eight of each to repeat the separate unqualified load;
- six identical ordinary GETs during established no-op state, with
  actual controller success counts/durations and exact sanitized
  full-range gateway trace. Same wrapper overhead both modes; mixed
  full-range counts include actual API reads, not pure controller-only;
- ordinary stock-kubectl scale-up and direct ReplicaSet scale-up;
- scale-down excess fallback, Recreate and actual Pending-only
  RollingUpdate fallback, then exact owner deletion/cascade;
- real owner stable; exact desired relationships, UID retention and
  actual Pending/unassigned Pod state throughout normal operation.

Terminal fallback is covered by deterministic native tests only in this
candidate: no runtime is started to fabricate terminal/Ready. Existing
real runtime regression gates remain separate. Both modes use the same
new normal-operation convergence deadline and request bounds. Do not
compare this fixture to the earlier 45-second worker startup gate.
The current normal-operation fixture reports first unexpected API failure
with bounded fixed method/route/status classifications and after-failure
owner/leader/metrics observations; no write retry or deadline extension.
The source remains default off. A combined-source native and API regression
is required before a published release, and a controlled multi-VM qualification
is required separately before making runtime or HA claims.

### Health-only startup is not the measured ordinary workload

A valid fixed Node-owned health Pod has no ReplicaSet controller reference.
The exact ordinary pair therefore ignores it and does not fall back solely
because of Node ownership; with no ordinary owners, both phases complete
without a write (two fully validated reads). An unsupported cleanup-pending
Pod still forces the original ReplicaSet fallback. The unchanged workload
tail and expiry/remote lifecycle are still invoked. This limited scan saving
is not established as a remedy for pre-CRI QEMU starvation. The independent
health-only-workload skip and early desired health bootstrap proposals need
their own qualification. No default activation is proposed.
