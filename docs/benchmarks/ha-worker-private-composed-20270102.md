# Composed private worker path: uninstrumented HA control-plane gate held

[Sanitized exact results](ha-worker-private-composed-20270102.json) · [Unapplied exact source/test fixture artifact](ha-worker-private-composed-candidate.json).

**Not qualified for activation.** On exact `d0bf2ec` Cluster RBAC and bound HA runtime policy, both matched uninstrumented records-v1 variants failed the unchanged five-second steady worker protocol gate. The previously held request-local identity snapshot reuse is combined with removal of two redundant early ACK renewal triplets; the final mutation still freshly observes global/object revision, validates the exact enrollment/plan, and performs actual pre-renew/renew/post-proof plus exact owner/lease/policy/global/object CAS. The final GET retains its real renewal and rejects a backwards or expired heartbeat wall window before returning the plan. No stale cache, new retry, changed timeout or role relaxation.

Exact baseline native SHA-256 `58bd252b95afaaef99e8629b4085773182f35a531130edeb6bbe0c4589baa755`; composed `dc4ac1bbaf7b7d6d9a71bbf4d4c4847941d3ea6ed8c818bd618a5a3aec026fc0`. Native source comparison baseline matches every tracked native source, adapter, package/build file of `d0bf2ec`, candidate differs only `node_agent.blood` and `mesh_protocol.blood`. Common actual TLS one-request proxy and CRI binary digests in JSON. Candidate `blood check`, 243/243 native tests and pinned build passed. No worker daemon or CRI/CNI executes in this protocol fixture. Both actual mTLS identities submit synthetic protocol observations only; nodes stay cordoned and non-Ready. Actual disposable encrypted 3-member etcd, one active HA replica and offline shared-policy provisioning peer. This is not a two-VM workload or availability acceptance.

## Uninstrumented records-v1 matched result

Ordinary direct gateway, no shape-trace subprocess. All 24 offered steady operations (4 rounds × 2 identities × heartbeat/GET/ACK) were required to succeed with no timeout/denial/unresolved skip. The fixture preserves each actual result rather than filling in unknown outcomes.

| Actual steady operation | Baseline | Composed |
|---|---:|---:|
| Heartbeat HTTP 200 | 5 | 5 |
| Mesh GET HTTP 200 | 4 | 2 |
| Mesh ACK HTTP 200 | 1 | 1 |
| Mesh ACK transport timeout | 3 | 1 |
| Unresolved heartbeat skips | 2 | 3 |
| Successful ACK wall time | 3305.147 ms | 2596.353 ms |

Both registered both identities. Worker B obtained no successful ACK in either run; candidate B's plan GET timed out before an ACK could be attempted. One individual faster ACK does not establish causal or stable benefit. Both failed the steady gate, and the subsequent full remote negative/fencing/actual lost-response gate was not reached. Earlier traced failures were not solely instrumentation overhead. Do not repeat the full snapshot pair as a performance claim: it was intentionally not rerun after this failed records qualification. Static source-derived operation count remains 31→20 per complete bound cycle only, not measured here as per-request attribution.

## Isolated real expiry-at-return refusal (partial)

A separate single-worker traced records fixture reached the strict response window fault. On attempt 2 the actual final bound owner comparison succeeded before the genuine heartbeat deadline; its real unchanged response was delayed 1323.922 ms across expiry. The same mTLS GET returned the new fixed freshness-specific 503 (`Mesh plan freshness unavailable before response`), not generic owner failure or transport timeout. This verifies the specific late-plan refusal mechanism; attempt 1 did not observe the exact delay proof.

The fixture still exited 1 at fresh-recovery equality. Its earlier second ACK timed out, so the comparison against the last *received* ACK response may be an invalid assumption about the committed sequence; an unknown prior commit is possible, not proven. A source-only test correction obtains the actual durable ACK sequence/receipt by fresh GET before arming the expiry fault, does not replay uncertain ACK, and reports recovery status/match separately. That corrected fixture has not been rerun. Do not claim full expiry recovery, remote scope/fencing, or lost-ACK acceptance.

Three separate local real mTLS regressions on the exact composed candidate passed: concurrent same-sequence identity/revoke/rotation with zero stale-generation writes; exact mesh ACK/restart/revoke/retire/stale heartbeat/UID scope; certificate expiry/rotation/unsafe bridge path refusal. These are local security gates, not the missing remote availability and fencing acceptance.

Next qualification is a separately reviewed combined source path and actual multi-VM QEMU acceptance. No active performance change or safety shortcut follows from this evidence.
