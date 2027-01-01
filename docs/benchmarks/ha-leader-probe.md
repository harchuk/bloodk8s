# HA leader probe: bounded authority proof

A matched disposable Linux amd64 experiment used two real HA-only API
processes and three authenticated, mTLS etcd 3.6.18 members with encrypted
records-v1 data. The fixture included 12 ConfigMaps with 1 KiB payloads,
a stock kubectl 1.30.0 and independently scoped datastore identities.
The compiled native sources differed only in `src/etcd_store.blood`
and `src/ha.blood`; both adapter binaries were identical. See exact
artifact hashes in the [sanitized evidence](ha-leader-probe-20270101.json).
The real gateway was forwarded unmodified through a local measurement
wrapper that recorded only operation counts and fixed authority-key
categories. No request data, key values, secrets or credentials are in
the evidence.

| Actual measured result | Full read | Bounded compare |
|---|---:|---:|
| Exactly isolated authority transactions inspected | 3 | 3 |
| Full-range operations per isolated leader probe | 8 | 0 |
| Exact authority comparisons per isolated leader probe | 0 | 6 |
| Write/delete operations per isolated leader probe | 0 | 0 |
| Isolated probe success | 5/5 | 4/5 |
| Isolated successful probe p95 | 4.582s | 0.424s |
| Mixed active probe success (5s client deadline) | 5/6 | 5/6 |
| Mixed successful active probe p95 | 4.162s | 4.312s |
| Mixed standby probe rejection (503) | 6/6 | 6/6 |
| Concurrent ordinary API reads succeeded | 12/12 | 12/12 |
| Successful ordinary API read p95 | 5.333s | 5.322s |
| Acknowledged stock kubectl label writes | 3/3 | 3/3 |

Both variants preserved all acknowledged writes and ordinary resource
reads still used an actual eight-range transaction. Each bounded probe
compared exact epoch, mode and client-policy values and their lease
identities, with an empty success branch. No keepalive or data transfer
occurred in the isolated bounded proof. Both variants denied leadership
after the active process's real datastore transport was cut; the process
remained live.

**The availability bottleneck remains.** A non-response (status code
`0`, the fixture's transport-error category) occurred in each mixed
trial under the same five-second HTTP timeout. Bounded proof reduces
the amount of remote state fetched and validated; it did not improve
mixed health availability in this run. Never interpret successful-only
percentiles without the separate timeout counts. This small experiment
has no statistical confidence or runtime/HAProxy SLA. It does not
establish full HA convergence or fix serial reactor starvation. The
three-second gap between completed probes is an equal test schedule,
not an assertion of matching HAProxy's exact scheduler.

Reproduce from two isolated source/artifact directories (the pre-proof
baseline and the otherwise-identical bounded-proof change), without an
existing local container runtime, using the pinned etcd tools and verified
kubectl. Copy the same runner and HA fixture into both source directories.
Do not run the two fixtures or heavyweight builds concurrently:

```sh
BLOODK8S_HA_TEST_DISPOSABLE=1 \
  BLOODK8S_ETCD_TEST_DIR=/path/to/pinned/etcd-tools \
  BLOODK8S_ETCD_TEST_TMPDIR=/path/to/private/scratch \
  KUBECTL=/path/to/verified/kubectl-1.30.0 \
  python3 tests/ha-leader-probe-profile.py --variant full-data-read
# Repeat with --variant bounded-proof on the matching updated binary.
```

The experiment creates and removes its own private scoped datastore,
credentials and loopback listeners. Tests check real TLS responses,
gateway operation shapes and data read-back. The `status=completed`
marker only means the experiment finished: consult status counts and
operation outcomes, not that marker, for availability.
