# Matched HA ConfigMap admission trial and gateway phase diagnosis

Actual reports: [baseline 100](configmap-admission-baseline-3916b1d.json),
[candidate 100](configmap-admission-candidate-3916b1d.json),
[exact measured native patch](configmap-admission-native-patch-3916b1d.json),
[independent real gateway phase profile](gateway-phases-3916b1d.json).

## Scope

Both consecutive, quiet runs used the same native base
`3916b1d80c6309ff6489d7c6932b92b1e2a245b7`, same actual Go TLS/CRI
adapters (SHA-256 in reports), native Blood 0.0.29, two real HA API
replicas, three real mTLS/scoped etcd 3.6.18 members, AES authenticated
encrypted records-v1, same default 300 s owner lease, four parallel
TLS seed/read clients and two watchers. Target 100 real ConfigMaps,
300 s seed admission budget, 25 s requests, stock kubectl v1.30.0,
dynamic ports. No direct datastore seeding or runtime/container claim.
The gateway trace includes one extra instrumentation subprocess per
invocation in both matched runs. No other heavy builds/etcd fixtures
ran during the pair. This is a single A/B sample, not a general SLA.

The tested candidate used one validated request-local Namespace/prior
ConfigMap admission observation, retaining the existing fresh authoritative
commit observation. It binds create to absent target+exact admitted
global revision and update to exact prior UID/RV+global revision using
existing conditional put operations; drift returns 409. No shared cache
or changed storage, mTLS, epoch/lease, journal, or encryption guards.
Native check/test/build passed (226/226 tests including simulated
intervening actual store operations, no-event rejection and fresh
positive commit). Real standalone TLS integration exited 0 with 46
PASS lines, including actual rejected create/update requests preserving
ConfigMap state, SSA, watch, persistence, and guarded protobuf paths.
The later Service SSA source rebase is separate from this measured
native patch and requires combined regression before integration.

## Measured results

| Measurement | Baseline | Candidate |
|---|---:|---:|
| Actual created / acknowledged | 100/100 | 100/100 |
| Exact UID inventory | 100 | 100 |
| Seed elapsed, seconds | 132.773 | 119.508 |
| Seed acknowledged creates/s | 0.753 | 0.837 |
| Create p95, ms | 7559.647 | 5838.943 |
| Actual full-range calls during seed | 311 | 214 |
| Full-range seed response bytes | 61495162 | 42094334 |
| Active gateway summed wall during seed, seconds | 107.667 | 96.033 |
| Named GET p95, ms | 3695.970 | 3985.222 |
| Full LIST p95, ms | 4506.728 | 4208.338 |
| First-page LIST p95, ms | 3895.891 | 4344.490 |
| Patch p95, ms | 3998.419 | 4380.235 |
| Mixed wall, seconds | 17.784 | 18.193 |
| Pending controller 2→3/cascade, ms | 11675/10627/12648 | 14146/12599/13361 |
| Active native process peak sampled RSS, bytes | 8552448 | 8220672 |

Both passed all eight qualification checks: 100/100 create ACK, exact
inventory without missing/ambiguous resources, 24/24 parallel reads,
4/4 patch ACK, 2 watches × 4 ordered matching acknowledgements,
Pending workload controller 2→3/cascade, stock kubectl inventory, and
same actual leased owner with active 200/standby 503. No traced gateway
call failed. The targeted create/range results improve: seed elapsed
−10.0%, create p95 −22.8%, actual full-range calls −31.2%, full-range
bytes −31.5%. This is **not a broad speed improvement**: mixed GET,
page, patch and controller convergence times were higher, while full
LIST was lower. The changed code only targets ConfigMap write admission;
one pair does not establish causal effects on other paths.

## Independent transport phase profile

Separate actual small fixture on the untouched baseline: 8 ConfigMap
create acknowledgements, 12 named GET acknowledgements, real leader
proof and stable actual leased owner. Timing-only instrumentation wraps
the existing gateway functions, no response substitution or credential
retention. 100 actual active gateway calls and 14 standby calls, all
successful. The profile excludes native decoding/decryption, Python
interpreter startup, and per-stage reactor wait; script timing includes
module loading. Inclusive and nested measurements overlap, and medians
are reported separately (do not subtract aggregate medians).

| Active operation | Count | Execute p50 | Auth inclusive p50 | Auth excluding nested connect p50 | TLS connect p50 | Execute excluding nested auth p50 |
|---|---:|---:|---:|---:|---:|---:|
| Full eight-range txn | 59 | 86.247 ms | 83.473 ms | 77.323 ms | 5.838 ms | 2.799 ms |
| Compare-only txn | 9 | 92.614 ms | 91.334 ms | 83.598 ms | 6.763 ms | 1.341 ms |
| Lease keepalive | 16 | 82.185 ms | 80.944 ms | 74.548 ms | 5.366 ms | 1.095 ms |

Under this small real fixture, new password authentication dominates
each gateway execution, even owner-only compares. Avoid redundant
authenticated calls before considering a long-lived transport. The
separate worker critical path and serial callback batching need their
own actual tests; this is not a measurement of remote-worker lease
latency. A future persistent transport must preserve actual mTLS,
credential/role revocation, epoch/lease/mode integrity and the rule
never to retry a possibly committed write. No token cache or such
transport is enabled by this trial.

## Reproduce the exact paired native experiment

Use the pinned committed baseline and exact native diff from the
[patch descriptor](configmap-admission-native-patch-3916b1d.json);
build with pinned Blood and exact adapters. The benchmark runner
accepts only clean baseline native source or this candidate's exact
provided SHA-256 and only `src/api.blood` changed. Copy the runner
from current source into disposable checkouts. Example after capturing
baseline (private dirs and verified binaries required):

```bash
python3 -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1]))["native_patch_utf8"])' /private/native-patch.json | git apply
# Build only native API and keep identical verified adapters.
BLOODK8S_SCALE_BENCH_DISPOSABLE=1 \
BLOODK8S_ETCD_TEST_DIR=/private/pinned-etcd \
BLOODK8S_ETCD_TEST_TMPDIR=/private/disposable-state \
KUBECTL=/private/pinned-kubectl \
  python3 scripts/benchmark-scale.py --mode ha-records --targets 100 \
  --seed-budget 300 --source-commit 3916b1d80c6309ff6489d7c6932b92b1e2a245b7 \
  --source-variant configmap-admission \
  --candidate-native-diff-sha256 aa88a623de4db43e0ee83002690f93ccd28ed349412f8d586e8acacb7a261c95
```

For the clean baseline omit the last two options. Actual phase profiling
uses `BLOODK8S_GATEWAY_PROFILE_DISPOSABLE=1` and
`python3 scripts/benchmark-gateway-phases.py` on the clean baseline with
the same pinned etcd/kubectl variables. All state is disposable and
removed at exit. Require the JSON report status and exact qualification
checks rather than an exit code alone.

## Combined-source regression (not another performance measurement)

On committed base `fd1ae4e` (including the bound runtime policy and
single-request HA TLS adapter), the rebased ConfigMap source and live
test diff SHA-256 was
`a7d46cde066b389e1e5634194f9a9c7eaa6aa6b4018d5410b960210afcaa4fa7`.
The pinned Blood 0.0.29 check passed, all 238 native tests passed,
and the full pinned Go 1.26.12/Blood build succeeded. Artifact hashes:

| Executable | SHA-256 |
|---|---|
| bloodk8s | a7163c649212c87d59ff50124f96f57053632baa6e9018c95b07a45ba9e25ca1 |
| bloodk8s-worker | 9e5485337e479ab68e8905e1c1304d8ef9f8227ca0f5c75aa4e5b568d5280a69 |
| blood-cri | d952099899d742116aebaba9fc8bd1b12d3a5000779be86a1b8363b679c61d72 |
| blood-tls | 8825d79c34b74b342b516bf2f915110bcfe002280e92e16605be3d4a556817ef |

The focused real TLS/kubectl v1.30.0 regression reused the initial
server setup and cleanup from `tests/integration-api.sh`, executing
`tests/configmap-api.sh`, `tests/ssa-live.sh` and
`tests/service-ssa-live.sh` before stopping/restarting that server,
then executing the same three with their `after-restart` argument.
All seven PASS summaries and exit 0 were observed:

- ConfigMap CRUD, discovery, watch, namespace isolation, strict admission.
- ConfigMap SSA create, no-op, conflict/force, field ownership,
  immutable data, RBAC.
- Service SSA atomic selector, associative port/protocol pruning,
  conflict/force, Update ownership, headless and allocated identity,
  RBAC.
- ConfigMap unchanged after restart.
- ConfigMap SSA durable ownership and conflict after restart.
- Service SSA durable ownership, headless/allocated identity and
  conflict after restart.
- Focused suite complete, with owned server stopped and loopback
  listeners closed.

The runtime socket was deliberately absent, and all state was
disposable. This is an API/persistence regression, not HA timing,
container-runtime acceptance or another comparative latency result.
The paired performance data above remains specific to its original
3916b1d baseline and candidate.
