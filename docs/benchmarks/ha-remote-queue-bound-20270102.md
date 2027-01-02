# Bound HA remote control-plane queue: one-mutation candidate held

[Raw results](ha-remote-queue-bound-20270102.json) · [Unapplied candidate
patch bytes (base64 JSON)](ha-remote-queue-bound-candidate.json). No runtime/network readiness,
Kubernetes conformance, capacity limit, or SLA follows from these
measurements.

Two genuine Blood heartbeat-only worker processes used independent mTLS
identities and private state against two actual TLS HA API replicas and
three encrypted records-v1 etcd 3.6.18 members with scoped credentials.
The control-plane policy is bound: health bootstrap on, scheduling off;
the real CRI socket was absent. Workers must remain cordoned with zero
allocatable Pods. No fake runtime observation or ACK was supplied. The
candidate changes the HA remote reconciliation mutation budget from 16
to 1; standalone remains 16, and owner/epoch/resourceVersion CAS and
durable runtime policy remain unchanged. Native candidate tests: 235/235
(64 executed, 171 cached).

Exact native baseline SHA-256 `041a22eacf0548e2526bb0706aa48a2676fdc1fd1b07ba6fa0574d30974ff9f2`;
candidate `df8ef07beafb3eb91113b48857e60d9904e2c0cac1134fc212bccabd840fc3a7`.
Both used the same Blood worker, CRI adapter and TLS proxy artifacts
(full hashes in the raw report), and identical fixtures per pair.
Each run had a fixed 45 s observation window on the same quiet local
execution host, independently provisioned disposable HA state.

## High concurrent probe load (partial)

Six probe lanes began before the two actual workers started. Neither
run qualified. The baseline workers exited without an acknowledged
heartbeat; both candidate workers stayed alive with two actual heartbeat
ACKs each, but neither run materialized two distinct Node CIDRs or both
complete mesh plans. The actual owner remained unchanged on both.

| Measurement | Baseline 16 | Candidate 1 |
|---|---:|---:|
| Leader probe HTTP 200 / attempts | 10/13 | 3/11 |
| Leader probe mean, ms | 3605.60 | 4431.64 |
| Leader probe p95, ms | 5011.82 | 5009.74 |
| Actual heartbeat ACKs (A/B) | 0/0 | 2/2 |
| Both CIDRs + plans inside 45 s | No | No |

This is measured overload evidence, not a passing test.

## Matched startup-first controlled load

Both actual workers started first, with bounded real restart-on-failure.
The leader probe ran every 3 s; one serialized status read lane began only
after both first actual heartbeat ACKs. No worker restarted in either
run. Both preserved the actual HA owner. The baseline qualified; the
candidate did not.

| Measurement | Baseline 16 | Candidate 1 |
|---|---:|---:|
| First actual heartbeat A/B, ms | 9672 / 7988 | 8131 / 9792 |
| Both distinct cordoned Node CIDRs, ms | 25133 | Not reached |
| Both authorized complete mesh plans, ms | 30792 | Not reached |
| Both actual session sequences ≥3, ms | 43990 | 41629 |
| Leader probe HTTP 200 / attempts | 10/13 | 11/13 |
| Leader probe mean, ms | 2576.64 | 2899.00 |
| Leader probe p95, ms | 5010.55 | 5007.63 |
| Nodes GET mean, ms | 1179.76 | 2165.99 |
| Qualification | Pass | **Fail** |

Lower offered load let the baseline converge; it is not an implementation
speedup. One mutation per HA callback did not meet the matched
convergence bound, and its small change in timeout counts does not
establish a latency benefit. **Keep this candidate unapplied.**
The next target is real authenticated gateway/owner-proof overhead,
not longer leases or weaker worker/network authority.

## Reproduction

On a disposable Linux amd64 environment with the pinned Blood compiler,
etcd and adapters, start from the bound runtime-policy source and build
the exact baseline. In a separate checkout only, extract and verify the
original measured patch bytes from the linked JSON. The base64 representation
preserves the exact original diff, including single-space blank context
lines, without extending the release evidence file allowlist. Its SHA-256
matches `candidatePatchSha256` in the raw benchmark results. The previously
tracked plain patch normalized two blank context lines; the evidence
below restores the original measured bytes, not a replacement benchmark.

From that isolated candidate checkout (never an existing cluster), use
the verified patch and build the candidate API. Reuse the same worker and
adapter binaries:

```sh
export CANDIDATE_PATCH="$(mktemp -t bloodk8s-held-candidate.XXXXXX)"
python3 - <<'PYTHON'
import base64, hashlib, json, os
from pathlib import Path
evidence = Path("docs/benchmarks")
candidate = json.loads((evidence / "ha-remote-queue-bound-candidate.json").read_text())
result = json.loads((evidence / "ha-remote-queue-bound-20270102.json").read_text())
patch = base64.b64decode(candidate["patchBase64"], validate=True)
assert candidate["disposition"] == "held-unapplied"
assert candidate["encoding"] == "base64"
assert len(patch) == candidate["patchBytes"]
assert hashlib.sha256(patch).hexdigest() == candidate["patchSha256"] == result["candidatePatchSha256"]
Path(os.environ["CANDIDATE_PATCH"]).write_bytes(patch)
PYTHON
git apply --check "$CANDIDATE_PATCH"
# Only in an isolated checkout at the measured bound-policy baseline:
git apply "$CANDIDATE_PATCH"
```

The candidate remains unapplied in the released source. Run the same
benchmark commands against baseline and candidate as separate trials:

```sh
python3 tests/ha-remote-queue-live.py --label baseline-high --seconds 45
python3 tests/ha-remote-queue-startup-live.py --label baseline-startup --seconds 45
# repeat identical commands against the isolated candidate with distinct labels
```

Fixtures provision fresh scoped etcd, TLS identities and private worker
state, refuse an existing dedicated CRI socket, and clean up their own
processes. Run each trial serially, without overlapping native
compilation or other real etcd fixtures. Raw output preserves partial
results on failure. Do not report success from this benchmark unless the
fixture actually exits successfully.
