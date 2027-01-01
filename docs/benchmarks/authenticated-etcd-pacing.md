# Authenticated etcd API latency: serial stage pacing

One matched disposable experiment, Linux amd64, three real etcd v3.6.18
members with mTLS and password auth scoped to the fixture cluster prefix;
no container runtime and no existing cluster. Baseline native Blood source
`ab34f7c525620ea55cdb3badaa2d706bf867d794`; comparison uses the same source
with the new monotonic one-stage-per-callback ticker (200 ms minimum
post-stage gap) and an unrelated workload admission fix not exercised by
this profile. Both used identical TLS metrics timeout-query support,
stock kubectl v1.30.0, shared fixture scripts, fresh authenticated etcd
clusters and isolated loopback-only 18095/16495 listener substitutions.

| Observed measure | Before | Paced |
|---|---:|---:|
| Successful namespace label updates (4 attempts) | 0/4 | 4/4 |
| Namespace label process maximum | 32.05 s (timeout) | 12.37 s |
| Concurrent namespace list p95 (8 samples) | 24.17 s | 9.17 s |
| Concurrent `/livez` p95 (8 samples) | 24.27 s | 9.23 s |
| Metrics scrape wall time (1 sample) | 23.53 s | 9.27 s |
| TLS successful GET handler mean | 14.48 s | 2.60 s |
| Native successful GET handler mean | 76 ms | 179 ms |
| Controller stage mean | 9.40 s | 8.67 s |
| Completed failed-runtime cycle mean | 12.40 s | 13.89 s |

The unchanged kubectl client deadline was 25 s, process deadline 32 s.
Baseline all four writes timed out; paced all four writes were independently
read back and validated. No local state fallback. The controller stage
still dominates the measured cycle; pacing restores API turns but does not
make the expensive stage nonblocking. Cycle duration includes inter-stage
gaps after pacing and is not directly a throughput metric. The TLS 5xx
samples include startup/read retries; they are not hidden or equated with
kubectl operation failures. This small single-host test does not establish
production latency, high availability, runtime scaling, or an SLA.

Raw evidence: [before](ab34-etcd-before-pacing.json),
[after](ab34-etcd-after-pacing.json).

To reproduce on a **disposable** host with no CRI socket or competing local
API, use the exact matching committed source, pinned toolchain/kubectl and
etcd binaries. The runner creates a fresh three-member etcd cluster and
fresh private credentials, then removes them, with no external endpoint:

```sh
bash scripts/build.sh
bash scripts/install-etcd-test.sh
mkdir -p .deps/profile-tmp
BLOODK8S_ETCD_PROFILE_DISPOSABLE=1 \
  BLOODK8S_ETCD_TEST_DIR="$PWD/.deps/etcd" \
  BLOODK8S_ETCD_TEST_TMPDIR="$PWD/.deps/profile-tmp" \
  KUBECTL=/path/to/verified/kubectl-1.30.0 \
  python3 scripts/profile-etcd-api.py > result.json
```

The runner uses original fixture loopback ports 8080/6443; this measured
experiment used alternate port-only substitutions consistently in native,
TLS proxy, kubeconfig and API fixture to avoid other tests. Check the
`errors` array before drawing a conclusion. Repeat with an identical host,
workload, source and no competing etcd or compiler processes. Compare
histograms and actual operations, not just averages or process size.


## Explicit heartbeat and read-RPC optimization

A subsequent matched trial on the same isolated paced baseline added only
the verified heartbeat patch (owner identity retained on reads, actual
linearizable leased-epoch proof still mandatory; explicit monotonic
heartbeat, fresh lease renewal unchanged on mutations and runtime side
effects). Same real three-member authenticated snapshot backend, same
workload, kubectl deadlines, port substitutions and native binaries built
without overlapping heavyweight compilation during this trial.

| Observed measure | Before pacing | Paced | Paced + heartbeat |
|---|---:|---:|---:|
| Acknowledged label updates | 0/4 (timeout) | 4/4 | 4/4 |
| Label wall max/p95 | 32.05 s (timeout) | 12.37 s | 6.03 s |
| Concurrent list p95 (8 samples) | 24.17 s | 9.17 s | 1.43 s |
| Concurrent `/livez` p95 (8 samples) | 24.27 s | 9.23 s | 4.36 s |
| Metrics scrape (1 sample) | 23.53 s | 9.27 s | 0.324 s |
| TLS successful GET handler mean | 14.48 s | 2.60 s | 0.821 s |
| Native successful GET handler mean | 76 ms | 179 ms | 87 ms |
| Controller stage mean | 9.40 s | 8.67 s | 4.22 s |
| Failed-runtime cycle wall mean | 12.40 s | 13.89 s | 8.49 s |

The heartbeat trial had **zero client-operation errors** and verified all
label changes. The durable snapshot size was exactly the same as the paced
trial (9,079 bytes). Successful read TLS mean decreased another 68%;
controller stage mean decreased 51%. The heartbeat run observed only two
completed cycles and eight list/read samples; these are evidence of this
particular matched experiment, not statistically established production
performance. Startup and client retry 5xx remain in raw evidence; don't
interpret their counts as lost acknowledged operations. This profile
was API-only with no CRI socket, not a runtime scale or failover benchmark.

Raw third trial: [after heartbeat](ab34-etcd-after-heartbeat.json).
