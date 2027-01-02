# HA cooperative controller slice: controlled actual gate rejected

2027-01-02 UTC, exact public baseline `d0bf2ec`; isolated adaptive
candidate patch SHA-256 `409e979676d1ee7ce7afc6864ce281a99f08e4bb04c3fc7e5fb3d8c417c1585a`.
Native candidate check/build passed, 249/249 native tests passed (68 executed,
181 cached in final test after one corrected synthetic identity fixture).

Both measured runs used the identical startup-first serialized-status fixture,
45s existing cutoff, three real scoped encrypted records-v1 etcd members,
two native HA APIs, two actual mTLS heartbeat-only workers, explicit
health-bootstrap=true / remote-scheduling=false. Both used the same worker,
TLS and CRI binaries. The runtime socket was intentionally absent; the
benchmark does not assert CRI, real mesh application, Ready or workload HA.

| Actual measured outcome | Current d0bf2ec baseline (previously RBAC-qualified artifact) | Adaptive slice |
|---|---:|---:|
| First heartbeat ACK worker A / B | 8.490 / 10.279 s | 8.937 / 10.590 s |
| Native worker ACK counters A / B | 1 / 3 | 2 / 3 |
| Both session sequences >=3 observed | not reached | 45.007 s |
| Both distinct cordoned Node CIDRs | 42.461 s | not reached |
| Both authorized mesh plans | 40.103 s | not reached |
| Leader health non-200/timeout | 6/11 | 7/10 |
| Leader p95 | 5.014 s | 5.024 s |
| Node list p95 | 5.014 s | 2.873 s |
| Same actual owner and both worker processes alive | yes | yes |
| Actual fixture qualification | **FAIL** | **FAIL** |

Current baseline itself did not qualify (unlike an earlier different source
artifact). Candidate did better on some private probes but failed the
dependent allocation/plan convergence prerequisite. **Hold candidate**;
pure/native invariants do not establish runtime readiness or a latency
improvement. High-load comparison was not attempted after this controlled
prerequisite failed. No timeout/TTL adjusted; no result converted to a pass.

Independent static review also flags sampled wall-time reuse through the
expiry and remote sweeps into Cron: a future candidate must re-sample
wall/floor immediately before remote/dependent work, recheck safety or
defer if a second boundary crossed, and pass fresh Cron wall. No actual
authority bypass was demonstrated. Do not merge this held source.

Raw sanitized measures, exact artifact/fixture hashes and scopes:
[ha-adaptive-slice-20270102.json](ha-adaptive-slice-20270102.json).
