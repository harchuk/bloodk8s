# Quiet local scale pair: controller work-flag candidate

The candidate is **not shipped or recommended for merge** based on
this single mixed-workload pair. The preceding [contested trial](scale-local-bafdf92.md)
was excluded from comparisons. This pair ran sequentially on the same
disposable host with no overlapping heavyweight native build or etcd
fixture (read-only coordination/CI was allowed). Both used exact native
baseline `bafdf929cbddc49fae4cc9a0f44ea5309ab5d744`, the same port-only
standalone bind/log substitution 18117, identical TLS and CRI artifacts,
and the same actual API fixture. The candidate also reused the existing
validated HA work-family flags in the standalone Controller, without
running remote endpoint projection or changing the local Services stage.

The exact native source-diff hashes, artifact SHA-256s, per-stage
measurements, resource sampling and status counts are preserved in
[baseline](local-scale-quiet-baseline-20270101.json) and
[candidate](local-scale-quiet-candidate-20270101.json). No synthetic
datastore seeding, runtime readiness or production SLA.

**Correctness:** all 1,000 ConfigMaps received HTTP 201 in both variants;
each target had exact read-back inventory and successful stock kubectl
list; all 24 concurrent list/get/page operations and four patches at each
scale completed; the two real watches each delivered four matching,
ordered unique events without loss/duplication. The actual controller
created two and then three owned Pending Pods, and cascade deletion
removed the exact owned descendants in both. The candidate passed pinned
native typecheck and 209/209 native tests.

| Actual result | Baseline 100 | Candidate 100 | Baseline 1,000 | Candidate 1,000 |
|---|---:|---:|---:|---:|
| Seed create wall (100, then 900) | 0.946s | 0.911s | 84.222s | 71.285s |
| Create p95 | 71ms | 72ms | 1,016ms | 600ms |
| Full LIST p95 | 47ms | 52ms | 466ms | 945ms |
| Named GET p95 | 51ms | 38ms | 1,152ms | 645ms |
| First page p95 | 51ms | 53ms | 1,148ms | 667ms |
| PATCH p95 | 53ms | 53ms | 1,161ms | 1,056ms |
| Mixed read/watch wall | 0.226s | 0.216s | 2.854s | 3.594s |
| Watch event max | 67ms | 62ms | 1,245ms | 1,163ms |
| Native successful GET mean | 4.00ms | 3.69ms | 30.34ms | 45.36ms |
| TLS successful GET mean | 19.26ms | 22.35ms | 326.35ms | 413.75ms |
| Completed controller stage mean | 168ms | 160ms | 1,150ms | 1,103ms |
| Controller convergence: two Pods | 282ms | 344ms | 1,376ms | 3,769ms |
| Controller convergence: scale to three | 1,374ms | 1,328ms | 2,427ms | 2,650ms |
| Controller cascade cleanup | 1,334ms | 1,200ms | 2,200ms | 2,305ms |
| Stock kubectl full LIST | 266ms | 143ms | 343ms | 511ms |
| Native stage CPU observed | 1.56s | 1.40s | 88.39s | 76.52s |
| Native peak sampled RSS | 6.92MB | 6.89MB | 25.99MB | 25.94MB |
| Durable snapshot bytes | 182,498 | 182,496 | 1,473,926 | 1,473,904 |

The candidate's 1,000-object second seed took 15.4% less wall time
and the stage consumed 13.4% less native process CPU. Some
successful-only p95s decreased, yet full list and sustained mixed
wall time increased, TLS/native GET means increased, and observed
initial active workload convergence lengthened. The controller
histogram includes both passive and active workload operations (four
versus five successful stage samples at 1,000); each individual mixed
read category has only eight samples. The result does not isolate the
passive optimization's effect or support a general speedup claim.

## Next acceptance design (not implemented)

Before considering the candidate, perform at least two matched trials
per variant, alternate order, and keep the exact actual inventory and
same pinned source/adapter binaries:

1. Seed actual ConfigMaps and verify exact UID landscape, without any
   workload. Measure 30 seconds of idle controller CPU, actual stage count
   and duration deltas at each scale.
2. Measure a separate 60-second passive phase with fixed read mix and
   two idle watches, exact operation counts and controlled patches.
   Record API and controller histograms immediately before/after that
   phase, not after creating the Deployment.
3. Measure nonpassive controller create/scale/cascade independently to
   detect added snapshot read cost on active workloads. Predeclare both
   passive improvement and nonpassive no-regression bounds; do not
   cherry-pick successful-only percentiles or ignore timeouts.

A related HA optimization to evaluate separately is a bounded
**revision-only proof for caught-up watches**, not a plaintext snapshot
cache. Today every watch pull validates a full snapshot. A candidate
could retain only the MVCC revision of the last fully validated
snapshot and watch cursor. Every idle pull would still require a real
linearizable etcd transaction comparing actual owner epoch/lease,
durable mode and client policy, reading the current logical revision
key and validating the actual cluster identity/response revision.
Only when both revisions are unchanged and no buffered events are
pending could it return `Wait` after current credential checks. No
old events or resource values would be served from that marker.
On change, full validated snapshot replay; on proof failure, deny.
etcd's [cluster-wide revision](https://etcd.io/docs/v3.6/learning/api/)
and [linearizability guarantee](https://etcd.io/docs/v3.6/learning/api_guarantees/)
must underlie the protocol. Tests would need genuine data tamper with
unchanged logical RV, policy/credential revocation, lease/partition
failure, ambiguous ACK, and exact no-loss watch replay. The idea
requires independent security review and benchmark evidence, and is
not implemented here. A cross-request plaintext cache would extend
Secret lifetime in memory and needs a separate threat model.

For ordinary request handlers, prefer reusing one freshly validated
snapshot within read-only computations of a single operation rather
than repeatedly reading it. Never carry an observation across a
mutation unless the same exact durable CAS proves the new validated
revision. No speculative caching or weakened fencing is justified by
the current measurement.
