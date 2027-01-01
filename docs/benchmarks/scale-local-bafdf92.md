# Actual local API scaling, 100 to 1,000 ConfigMaps

This is an observed **contention-affected** disposable Linux amd64 run
at exact committed `bafdf929cbddc49fae4cc9a0f44ea5309ab5d744`.
The native binary was built using pinned Blood 0.0.29 / Go 1.26.12,
with only its standalone listener and log changed from 8080 to 18117.
The unchanged TLS adapter used supported explicit loopback arguments
16517/18117. See artifact hashes and host limits in the
[raw evidence](scale-local-bafdf92-20270101.json).
No runtime, production SLA or comparison to Kubernetes is asserted.

Four actual parallel TLS clients created distinct ConfigMaps using
the native API; the first target was 100, then 900 more. Every object
was read back by exact identity. No bundled synthetic snapshot or
direct datastore seeding. At each scale, four parallel readers each
performed two full-list, two named-GET and two first-page operations,
two real streaming watches consumed four actual patches, and the
actual controller created two then three Pending owned Pods and
deleted all its descendants.

| Observed measure | 100 objects | 1,000 objects |
| --- | ---: | ---: |
| Exact inventory | 100/100 | 1,000/1,000 |
| New create HTTP 201 | 96/100 | 900/900 |
| Create transport timeouts | 4 | 0 |
| Create wall time | 32.244s | 124.768s |
| Successful GET p95 (8) | 453ms | 1,245ms |
| Successful full list p95 (8) | 652ms | 1,245ms |
| Successful first page p95 (8) | 380ms | 595ms |
| Native successful GET handler mean (50 observations) | 8.79ms | 33.59ms |
| TLS successful GET handler mean (50 observations) | 108.53ms | 345.36ms |
| Real controller stage mean (4 successes) | 298ms | 1,245ms |
| Watch event latency max (two streams, four events each) | 321ms | 1,404ms |
| Controller: two Pending Pods observed | 764ms | 2,168ms |
| Controller: three Pending Pods observed | 1,609ms | 2,703ms |
| Controller: cascade completion | 1,251ms | 2,306ms |
| Durable local snapshot bytes | 182,504 | 1,473,874 |
| Native peak sampled RSS | 6.57 MB | 25.31 MB |
| Stock kubectl full list | process timeout | 1,000 verified, 515ms |

Both stages completed all 24 concurrent reads, four actual patches,
and both watchers received four unique ordered matching events
with no missing acknowledged event, and real controller convergence
and cascade cleanup. Four first-stage transport timeouts were
subsequently observed committed (not acknowledged), resulting in
996 verified HTTP-acknowledged identities and four observed identities
without acknowledgement at final inventory. Do not treat a timeout as
a non-committed write.

**Caveat:** an unrelated concurrent native test/build on this same
shared host was killed with exit 137 during the first seed stage.
The recorded run is partial as the 100-object stock-kubectl invocation
timed out. Later 1,000-object operations completed. These observations
motivate profiling repeated snapshot reads/controller work; the
latencies are not a clean matched characterization, and they do not
establish a production limit or SLA. A quiet matched trial is needed
for causal performance claims.

Reproduce using an isolated fresh checkout of the exact commit and the
same port-only substitutions shown in the benchmark prerequisites:
```sh
# In an isolated checkout, substitute only native standalone bind/log:
# http.serve_exchange(8080, -> http.serve_exchange(18117,
# 127.0.0.1:8080 -> 127.0.0.1:18117
bash scripts/build.sh
BLOODK8S_SCALE_BENCH_DISPOSABLE=1 \
  BLOODK8S_ETCD_TEST_TMPDIR=/path/to/private/scratch \
  KUBECTL=/path/to/verified/kubectl-1.30.0 \
  python3 scripts/benchmark-scale.py --mode local --targets 100 1000 \
    --seed-budget 300 --source-commit bafdf929cbddc49fae4cc9a0f44ea5309ab5d744
```

For long trials use an isolated `--checkpoint-file PATH` and `--stop-file
PATH` (create the stop marker when needed). The runner stops enqueuing new
requests, verifies real inventory and cleans up its own processes. Stage
RSS/CPU sampling is scoped to the named native and TLS processes, not
whole-host RAM or transient child processes. Kernel HWM is cumulative for
the life of the measured process.
