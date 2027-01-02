# Held bound HA exact-commit proof fusion

**HOLD, not enabled on main.** The candidate folds the post-renew
ownership probe into an already exact guarded data-mutation CAS;
the same fresh full storage observation, scoped authentication,
pre-renew proof, actual keepalive, physical compare and pending
protocol remain. A definitive physical CAS false conservatively
retains pending/fences even if a later owner proof succeeds.
Legacy and ordinary standalone paths remain unchanged.

## Actual safety evidence

Candidate `54999967c8fcb59bcdc0a4695a04406a8eed1a1a`,
[CI run 53287029448](https://github.com/harchuk/bloodk8s/actions/runs/53287029448),
build job 165022712532 (243 native tests, full pinned build/tests),
actual snapshot-v2 job 165023587676 and records-v1 job 165023587681
all passed. [Sanitized exact safety summaries](ha-exact-commit-safety-20270102.json)
preserve all 20 genuine case results, including eight new cases per
layout and the existing bound policy and leased-root cases. New
tests exercised actual contiguous pre-proof + positive keepalive
and same authority compare/root MOD in the single actual CAS,
ordinary stale conflict/no-op, policy MOD ABA, physical target MOD,
restored owner before failure response, foreign lease survival,
real revocation, real TTL5 expiry, and actual committed ACK loss.
Both layout expiry tests observed definitive failed CAS rather
than timeout. Exact eligible takeover, preserved UID/RV/watch
and stale former-active restart refusal were verified; no
workload runtime or SLA is claimed. An initial run failed before
any real cluster/native operation because the test certificate
parent directory was missing; the correction changed only the
fixture, not product source.

## Measured paired result (same host, no other heavy work)

[Raw sanitized trial data](ha-exact-commit-measurement-20270102.json).
Exact baseline `d0bf2ec`; candidate source as above, native diff
SHA-256 `a54114774f0e2ad56628db5e30157a74aaa41d179f6b04829d48d59907b4d6d2`.
Both reused identical baseline worker/CRI/TLS artifacts. No stronger
lease, deadline, forced claim, cached auth, retry or runtime socket.
Run order: startup records baseline/candidate, startup snapshot
candidate/baseline, then in the same counterbalanced layout order
the four direct micro scenarios.

### Startup-first, two real heartbeat-only workers

All four failed original 45s qualification. Both worker processes
remained alive and the genuine owner remained stable; this is
partial startup progress, not a workload activation result.
The original 5s request deadline and serialized probe lane were
unchanged. No trace wrapper was used for this profile.

| Result | records baseline | records candidate | snapshot baseline | snapshot candidate |
|---|---:|---:|---:|---:|
| First actual heartbeat ACK A (s) | 10.404 | 10.725 | 8.730 | 8.357 |
| First actual heartbeat ACK B (s) | 12.234 | 9.052 | 7.232 | 6.847 |
| Both actual CIDRs (s) | 45.651 | 26.706 | 26.461 | 23.800 |
| Both authorized mesh plans (s) | 44.720 | 34.745 | 35.865 | 44.742 |
| ACK counts A/B | 2/1 | 2/2 | 2/3 | 4/2 |
| Leader requests recovered HTTP200 | 9/12 | 8/12 | 5/11 | 8/12 |
| Both session sequences >=3 | no | no | no | no |

The records baseline CIDR observation completed after the nominal
45s window as an in-flight probe finished; it is not a pass.

### Controlled sequential direct commit micro

Each actual scenario passed 24/24 named namespace updates on real
private 3-member scoped encrypted etcd and two bound HA replicas,
with stable actual owner, exact UID/RV/watch ordering, one physical
CAS per acknowledged change and no pending marker. All requests
used unchanged 5s deadline; no client retries or parallel mutations.
The timing-only wrapper retains no raw request/content/credential
and adds process overhead identically to both variants. It records
genuine gateway success and operation classes. Gateway count is the
exact suffix of a verified mutation, not a synthetic assumed metric;
each such invocation requires fresh scoped Authenticate under the
unchanged gateway.

| Layout | baseline p50 ms | candidate p50 ms | baseline p95 ms | candidate p95 ms | exact gateway invocations |
|---|---:|---:|---:|---:|---:|
| records-v1 | 2522.619 | 2260.588 | 3435.556 | 3423.897 | 96 → 72 |
| snapshot-v2 | 2011.772 | 2364.015 | 2582.557 | 3407.873 | 96 → 72 |

Both remove 24 actual post-owner probes, one fresh authenticated
invocation per commit. Records p50 −10.39%, p95 −0.34% (flat),
max +0.60%; snapshot p50 +17.51%, p95 +31.96%, max +5.11%.
Actual gateway-count improvement did not yield a general latency
or startup qualification win. Keep the candidate unmerged,
do not tune deadlines or retry the failed startup matrix to
manufacture a pass. A separate controlled pending-publication
fail-stop gate was drafted but not run; it is not claimed.

## Reproduce the exact scoped experiment

The source commit is held on the candidate branch; no candidate
production source is applied by these benchmark files. Use exact
disposable source/binaries, not main's newer artifacts. The
startup runner is copied from the existing startup-first runner
with layout parameter and result label only. Copy
`tests/ha-exact-commit-startup.py` and
`tests/ha-exact-commit-micro.py` into both isolated checkout
`tests/` directories. The micro runner checks the precise measured
binary hashes so an artifact mismatch is refused (a fresh build
with different hash is a new trial, not the original evidence).

| Artifact | SHA-256 |
|---|---|
| baseline native | 58bd252b95afaaef99e8629b4085773182f35a531130edeb6bbe0c4589baa755 |
| candidate native | 1a8384f80287225ddb09bb4a0ca7e4af0f91aef82090008b9be4e734f109d293 |
| shared worker | bc04140119309b5db0160a3d2c02c323f4fed0b19aa1ac14c66e5aa59b9e2b65 |
| shared CRI | d952099899d742116aebaba9fc8bd1b12d3a5000779be86a1b8363b679c61d72 |
| shared TLS | ff3391d7a108ea8fef5b3de4c3e0e9bdd25a88160c5f9487da22d6512bc9b0cb |

Use pinned verified etcd 3.6.18 and kubectl v1.30.0, private
disk-backed fixture states, no configured runtime socket and no
competing tests. Run each variant/layout serially in the order above
with appropriate exact binaries. Example commands:

    BLOODK8S_HA_TEST_DISPOSABLE=1 \
      BLOODK8S_ETCD_TEST_DIR=/private/pinned-etcd \
      KUBECTL=/private/pinned-kubectl \
      python3 tests/ha-exact-commit-startup.py --layout records-v1 --label exact-commit-baseline-records-v1 --seconds 45

    BLOODK8S_HA_TEST_DISPOSABLE=1 \
      BLOODK8S_ETCD_TEST_DIR=/private/pinned-etcd \
      KUBECTL=/private/pinned-kubectl \
      python3 tests/ha-exact-commit-micro.py --layout records-v1 --variant baseline

Each case emits its observed result and returns nonzero on failed
qualification; preserve those partial outcomes rather than rerun
or omit them. Only the isolated synthetic cluster is affected.
