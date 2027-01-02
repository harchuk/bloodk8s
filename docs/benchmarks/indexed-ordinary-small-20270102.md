# Indexed ordinary controller: reduced normal-workload evidence

**Scope:** an isolated default-off candidate, not production qualification.
Actual GitHub Actions [run 53292670466](https://github.com/harchuk/bloodk8s/actions/runs/53292670466)
on commit `602e480ede5b37cd7cb096530987594c2d577ea2`. All three jobs green:
[build](https://github.com/harchuk/bloodk8s/actions/runs/53292670466/job/165040436765),
[records](https://github.com/harchuk/bloodk8s/actions/runs/53292670466/job/165041225749)
and [snapshot](https://github.com/harchuk/bloodk8s/actions/runs/53292670466/job/165041225760).
Four fresh actual three-member scoped encrypted etcd clusters, one active
TLS API each, explicitly bound runtime policy off/off. Same native SHA256
`8eccde795a17c80ec7a41f73973cb1463d8dbaf1c93c0f751f3f2650c1d5c7e1`.
No container runtime or node-agent availability claimed.

Each mode used two Deployments, two direct ReplicaSets, two initial owned
Pending unassigned Pods, stock kubectl scaling and legacy fallback scenarios.
All four actual profiles kept the same leased owner, six idle GETs returned
200, six controller passes succeeded and zero failed.

| Metric (off -> on) | records-v1 | snapshot-v2 |
|---|---:|---:|
| Mixed idle full-range gateway transactions | 199 -> 139 (-30.2%) | 197 -> 138 (-29.9%) |
| Total idle gateway calls | 217 -> 157 | 215 -> 156 |
| Mean successful controller pass | 5.607 -> 3.628 s (-35.3%) | 6.355 -> 4.256 s (-33.0%) |
| Idle GET p95 | 4.570 -> 2.626 s (-42.5%) | 5.362 -> 3.190 s (-40.5%) |
| Seed including initial convergence | 31.191 -> 24.560 s | 33.574 -> 28.871 s |
| Scale-up convergence | 11.900 -> 9.440 s | 13.745 -> 10.893 s |
| Scale-down fallback | 11.706 -> 11.209 s | 12.976 -> 12.438 s |
| Recreate fallback | 23.099 -> 17.956 s | 23.608 -> 21.349 s |
| Pending-only rolling fallback | 13.854 -> 11.531 s | 15.819 -> 13.774 s |
| Exact owner cascade | 9.759 -> 9.978 s | 11.100 -> 11.419 s |

All actual inventories, retained Pod IDs on scale-up/down, Recreate identity
replacement, old rolling ReplicaSet retention and cascades passed. The mixed
range count includes API reads and same trace-wrapper overhead; six samples
per profile are not a statistical latency SLA. Cascade was slightly slower in
both candidate profiles. Full sanitized reports and exact unrounded comparison
are in [indexed-ordinary-small-20270102.json](indexed-ordinary-small-20270102.json).

## Integrated repeat measurement

Actual combined source `5f665ca`, [manual run 53294342910](https://github.com/harchuk/bloodk8s/actions/runs/53294342910)
passed both modes/layouts on the same native artifact. The repeated narrower
measurement confirms approximate scan reduction: records 238->166 (-30.25%),
snapshot 198->138 (-30.30%). Controller mean 4.555->3.077 s and 6.017->4.099 s;
sampled GET p95 4.723->3.213 s and 4.977->3.058 s. Cascades were again slightly
slower on both candidate profiles; all exact normal checks and leased owner
identity completed. [Precise repeat and standard-suite history](indexed-ordinary-combined-5f665ca.json).
Standard full CI 53294334707 initially passed 44/45; snapshot DR failed a
pre-backup source GET with unknown cause and passed one unchanged diagnostic
retry (job 165051338560). Do not silently relabel the first attempt green.
The latest linearizable bounded root-proof change is a separate implementation
change; future manual trace counts distinguish that proof from data reads.
No post-owner-proof measurement is claimed here.

## Previous high-load result remains unqualified

[Run 53291343815](https://github.com/harchuk/bloodk8s/actions/runs/53291343815)
used eight Deployments and eight direct ReplicaSets. Both OFF profiles failed
during initial admission HTTP 503; ON records reached rolling fallback and
failed HTTP 503; ON snapshot passed the whole sequence. No matched high-load
improvement is established. The first invalid fixture
[run 53290676165](https://github.com/harchuk/bloodk8s/actions/runs/53290676165)
failed all four profiles before liveness because it omitted real offline
shared-policy provisioning. The corrected candidate did not change product
source or deadlines.

## Proposed next qualification (not yet activated)

Source rebase must retain default OFF and opt-in only inside the serial HA
controller. Entire unsupported phases fall back before writing, after a
candidate write unsupported/change/conflict means defer rather than restart a
phase; each mutation uses the existing exact fresh global/object/owner CAS.
Retain prior native and actual fallback tests. Review concurrent source
changes and build/check all native tests on the combined exact source before
any active qualification.

The exact protected Node-owned health-only startup has no ordinary owners:
the candidate pair can complete without mutation but still performs two
validated reads and the same workload tail. This is not a demonstrated
pre-CRI starvation/latency remedy. Qualify the separate health-only-workload
skip and early desired-health bootstrap independently before composing a
controlled multi-VM experiment.

For a later dedicated controlled QEMU candidate branch, use explicit
`BLOODK8S_INDEXED_ORDINARY_CONTROLLER=1` on both HA candidates only,
same worker/runtime/HA policy, network, lease/clock and bounded test
deadlines as the current baseline fixture; no default or production setting
changes. Compare actual startup-first inventory, health acknowledgements,
worker Ready and real CRI/Service/DNS, and completed failover/reauthorization
where the existing full fixture requires them. Record exact native/worker/TLS
hashes and permitted sanitized stage counts even on failure. Do not use this
API-only 2+2 result as worker/mesh/CRI or HA evidence. Rejected fixed-one and
adaptive candidates stay held. If the combined or QEMU qualification does
not pass, do not activate by default or claim full production readiness.
