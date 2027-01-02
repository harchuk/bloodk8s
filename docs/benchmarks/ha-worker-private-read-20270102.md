# Bound HA private worker path: request-local read reuse candidate held

[Sanitized exact results](ha-worker-private-read-20270102.json) · [Unapplied candidate and historical fixture bytes](ha-worker-private-read-candidate.json).

**Do not activate this candidate.** Both matched two-worker layouts failed the actual steady sequence with the existing five-second worker HTTP timeout. One isolated worker completed two rounds, but its independent negative-control identity registration timed out; remote authorization/fencing and exact request-local attribution remain unqualified. This is not evidence of multi-node readiness, runtime availability, an SLA, or Kubernetes conformance.

## Exact artifact and method

Pinned Blood 0.0.29, base `5f400cde1a74ba105c1fe6e7386fc8608fe5b6bb`. Candidate makes only the request-local changes to `node_agent.blood` and `mesh_protocol.blood`: authenticated identity and admission share one freshly validated durable snapshot; mesh-plan retrieval uses compare-only early ownership proof but retains its final real lease renewal with pre/post policy proof. Fresh conditional writes, exact global/object revision, owner/lease/policy fencing and audit remain unchanged. No stale state cache or speculative grant. Candidate native check/build and 234/234 tests passed.

Exact native baseline SHA-256 `041a22eacf0548e2526bb0706aa48a2676fdc1fd1b07ba6fa0574d30974ff9f2`; candidate `aae2e502e81695660eacf020621a412afb599e17c5c799467e9f56adb6daa023`. Common TLS, CRI and worker binary digests are in the results. Actual three-member etcd 3.6.18, encrypted records-v1 or snapshot-v2, distinct mTLS identities, a real HA writer and an offline credential-policy provisioned peer. Bound policy is health-bootstrap on, remote scheduling off. The protocol fixture submits heartbeat observations and mesh-ACK claims; it does not use a worker daemon or execute CRI/CNI. Nodes were explicitly verified cordoned and non-Ready. This is a control-plane-path measurement, not an actual host network/runtime test.

The first records-v1 attempts failed before liveness because the offline shared-policy peer was not provisioned; those failed attempts are preserved. Corrected runs use the same peer setup and offered sequence for both variants. The actual TLS timeout remains five seconds. A heartbeat without known outcome is recovered from the actual session or skipped, never blindly replayed. Status `0` in the trace denotes transport absence/timeout, not an HTTP response.

## Operation shape

The static bound-path count (all actual lease pre/post runtime-policy checks preserved):

| Route | Baseline scans/renew/compare/CAS | Candidate scans/renew/compare/CAS | Total |
|---|---|---|---|
| Heartbeat | 4/1/2/1 | 3/1/2/1 | 8 → 7 |
| Mesh GET | 3/2/4/0 | 2/1/3/0 | 9 → 6 |
| Mesh ACK | 4/3/6/1 | 3/3/6/1 | 14 → 13 |
| Full cycle | 11/6/12/2 | 8/5/11/2 | 31 → 26 |

These counts are the source-derived expected operation shape, not instrumentation attributed to one request. The independent gateway wrapper records only fixed operation categories/counts and wall-clock intervals; background controller activity can occur within a measured interval. The trace wrapper launches the exact gateway in one additional Python subprocess per invocation (same for both variants); absolute wall times can therefore include instrumentation overhead absent from ordinary deployment. Uninstrumented actual two-worker success at the same five-second timeout is a prerequisite before comparing traced shapes. An exact baseline heartbeat (four reads, one renewal, two compares, one mutation) was observed in both layouts. No exact ordered candidate interval was observed. Some successful candidate intervals contained the expected reduced full-read count, but additional concurrent activity prevents a causal claim about per-request timing.

## Actual matched results (failed qualification)

| Layout | Variant | Steady heartbeat 200 | Steady GET 200 | Steady ACK 200 | ACK timeouts | Successful ACK wall time |
|---|---|---:|---:|---:|---:|---:|
| records-v1 | baseline | 2 | 2 | 1 | 1 | 4978.638 ms |
| records-v1 | candidate | 2 | 2 | 1 | 1 | 4829.184 ms |
| snapshot-v2 | baseline | 2 | 2 | 1 | 1 | 4475.369 ms |
| snapshot-v2 | candidate | 3 | 3 | 1 | 2 | 4088.351 ms |

Both layouts registered both identities and materialized distinct mesh plans. Only worker A obtained an acknowledged mesh lease; worker B did not. Every matched run failed the explicit two-worker steady gate; samples, including denied/timeout/skipped operations, are retained. Single successful ACK timings per variant are not a statistically meaningful performance comparison. Later worker heartbeat recoveries or plan requests also failed. No stable two-worker availability or latency gain established.

One-worker direct records-v1 candidate isolation completed two actual heartbeat/GET/ACK rounds: heartbeat 2451.118/2417.643 ms, GET 2013.476/4803.202 ms, ACK 3711.689/4364.978 ms. Both heartbeat and ACK intervals contained three full reads, but with overlapping controller operations. Both ACKs returned exact epoch/receipt/sequence/bounded TTL. An earlier bootstrap heartbeat timed out. An additional independent mTLS identity's registration then timed out during the negative-control phase, preventing the remote foreign-writer/expiry/revocation proof. Do not characterize this run as a passed HA profile.

## Local candidate regressions

On the same exact candidate native/TLS binaries, three separate real local API fixtures passed: concurrency of four batches of eight same-sequence requests (zero stale-generation writes after fence), scoped mesh sequence/restart/retire/revoke/expiry and no Node UID transfer, worker certificate expiry on extant TLS/reconnect and rotation/unsafe bridge-path refusal. These validate local security paths, not the HA remote negative gate.

## Reproduction and next gate

Run the fixture only on disposable isolated Linux state with no existing runtime socket. On the pinned base, build with the repository's pinned tools. The historical matched fixture source and candidate patch are provided as **unapplied** base64 bytes in the companion JSON with SHA-256 digests; decode only to separate disposable checkouts, verify hashes, and apply the patch only to the candidate checkout. Use identical TLS/CRI artifacts and the repository's etcd fixture setup. Run `BLOODK8S_HA_TEST_DISPOSABLE=1 python3 tests/ha-worker-private-profile.py --variant baseline --layout records-v1 --runtime-bound` in baseline and corresponding `--variant candidate` in candidate; repeat for `snapshot-v2`. The current test-only fixture additionally supports `--isolated-one-worker` and an optional actual TLS response-loss gate `--ack-loss` (not qualified here).

The next source-only hypothesis removes two redundant early ACK renewal triplets while retaining the authoritative final mutation's fresh observation, exact revision/identity CAS, real owner pre-proof/renew/post-proof and final wall-clock grant bounds. Static candidate cycle would be 20 calls. A stricter final GET wall check rejects an expired/backward heartbeat window after the real ownership renewal, with no extra etcd call. A controlled actual delay of a successful final owner comparison and exact freshness-specific 503 is prepared as a separate fixture, not yet run. This follow-up is not built or active. Required future acceptance: actual lost ACK delivery with exactly one committed sequence and no blind replay, rejected stale/expired/revoked identity/epoch/receipt, actual foreign-owner fencing and no mutation from invalid requests, then stable matched both-layout measurements. Keep all authority and durable runtime-policy gates intact. Actual QEMU multi-host acceptance remains independent.
