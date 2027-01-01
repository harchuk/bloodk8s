# HA controller fast-path matched profile

A second matched experiment compared the bounded authority-proof baseline
with the API-only controller fast path on an otherwise identical native
source baseline (0c83098 plus the bounded proof). Both used identical TLS
and CRI adapter binaries, the same 12 encrypted 1 KiB ConfigMaps, two
genuine TLS API processes and fresh real three-member scoped-auth etcd
3.6.18 clusters. Stock kubectl was v1.30.0. No runtime and no concurrent
heavyweight builds or other datastore fixtures. See exact artifact hashes
and sanitized raw measurements in [the raw evidence](ha-controller-fast-20270101.json).

| Actual measured result | Proof-only | Controller fast |
|---|---:|---:|
| Isolated leader probe success | 8/8 | 4/4 |
| Isolated successful probe p95 | 4.992 s | 0.351 s |
| Mixed active probe success, 5s deadline | 5/6 | 6/6 |
| Mixed successful active probe p95 | 3.865 s | 1.283 s |
| Mixed standby responses 503 | 6/6 | 6/6 |
| Concurrent ordinary API reads succeeded | 12/12 | 12/12 |
| Successful ordinary API read p95 | 5.571 s | 1.234 s |
| Stock kubectl discovery (get nodes) | 7.767 s | 2.733 s |
| Acknowledged stock kubectl label updates | 3/3 | 3/3 |
| Maximum label update latency | 7.352 s | 1.221 s |
| Mixed gateway transactions with data ranges | 129 | 37 |
| Mixed phase wall time | 30.569 s | 17.469 s |

Each isolated proof was an actual six-condition epoch, mode and policy
compare-only transaction, no data retrieval or write; ordinary resource
reads in both variants still performed eight real data ranges. A real
transport cut denied old leadership in both variants.

After the timed phase (not included in its results), each native API
reported actual completed reconciliation counts:

| Component | Proof-only | Controller fast |
|---|---:|---:|
| Controller | 8 | 22 |
| Runtime cycle | 7 | 0 |
| Node | 8 | 0 |
| Kubelet | 7 | 0 |
| Services | 7 | 0 |

API-only HA now records no local-runtime stage as executed. Both
variants then used standard kubectl to create a Deployment; the actual
controller produced one owned ReplicaSet and two owned Pending Pods
with no node assignment, and subsequent deletion removed the exact
descendants. The fast-path decision therefore did not suppress genuine
desired-workload controller behavior.

This is a single small matched run, not a statistically established
performance or availability guarantee. Counts of successful responses
and nonresponses are reported separately. Real HAProxy failover has a
separate acceptance test; the health workload here is direct TLS, with
equal 3s gaps and 5s deadlines. There is no runtime HA or Kubernetes
performance superiority claim.

Use the runner described in [bounded authority proof](ha-leader-probe.md)
with `--variant bounded-proof --controller-stage-mode baseline` and
`--variant bounded-proof --controller-stage-mode fast`, respectively,
on the exact paired source/artifact directories. The two added options
include the safe disposable post-timing controller check; they do not
change the measured phase.
