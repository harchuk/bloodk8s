# HA exact mutation CAS as the post-renew owner proof (held candidate)

Source baseline: `d0bf2ec`. **Uncompiled source candidate and required
actual qualification plan; not enabled or merged.** This is a mutation-only
alternative that removes one separately authenticated compare call when a
real data commit can itself establish the same authority. It is not a
snapshot cache, token cache, auth policy change, parallel writer, batch
controller change or weaker read.

## Proof obligation

In this single serial native reactor, the existing fresh full store
observation, decryption, format/metadata/history validation, admission,
expected logical RV/UID/absence and record/event construction remain
unchanged. The durable remote storage and actual physical CAS are still
authoritative. A metadata-only read, local revision or successful prior
authentication does not stand in for an observation.

Pinned etcd v3.6 transaction semantics:
[API guarantees](https://etcd.io/docs/v3.6/learning/api_guarantees/),
[Txn API](https://etcd.io/docs/v3.6/learning/api/).
A flat Txn compares and publishes atomically; a failed compare with an
empty failure branch has no mutation. Network failure can hide the actual
commit result, so it cannot authorize an automatic replay. No nested
transaction or retry mechanism is introduced.

Both current mutation plans already contain the same epoch VALUE+LEASE,
mode/auth digest and bound runtime pin comparisons as the standalone
post-renew proof. They additionally compare a positive physical data
root MOD (snapshot or immutable records format). In records-v1 the
unchanged plan also compares observed logical revision key MOD, format
MOD, absence of the other layout and new journal key, exact target
absence/MOD and oldest journal MOD when compacting. Atomic success
publishes exactly the existing object/event/logical revision operations.
In snapshot-v2 the unchanged exact snapshot MOD guards the whole
encrypted snapshot including journal. Bound mode compares the exact
unleased runtime/mode/policy create/mod anchors and root creation/lease
(and format MOD for records). The candidate is restricted to bound mode and checks the identical
authority comparisons and root MOD in the prepared request before
performing the renewal.

Sequence for bound HA data commit only:

1. Fully observe the authoritative storage as before. Construct and
   validate the exact commit request before any renewal. A failed
   serialization, capacity, entropy or storage admission check does not
   start a new lease operation.
2. Verify local owner marker, exact epoch/lease and pin prerequisites;
   issue the same live pre-renew proof with data-root VERSION>0 and
   fresh scoped password authentication, then the same real keepalive.
   Failure fences through the existing path.
3. Create durable pending; failure to publish it after renewal
   fail-stops. Submit this *same prepared request* synchronously once,
   with a new actual mTLS connection and fresh Authenticate as before.
4. Only a canonical genuine cluster/revision and exact validated success
   response means post-renew authority plus mutation were both proved
   at the same linearization point; clear pending. No extra read or
   cached proof serves future requests.
5. A definitive physical compare false leaves pending forever on this
   local former-active state. Execute existing conflict owner proof
   for failure diagnostics, then fence/release only exact old owned
   epoch/lease even if a later proof sees externally restored values.
   Never clear pending on false. Unknown/timeout/malformed outcomes
   retain pending and do not retry; existing active request guard,
   leader probe and heartbeat fencing reject further authority.

The legacy HA and ordinary standalone/non-HA etcd paths, heartbeat pre/renew/post,
leaderz, explicit external runtime/worker owner assertion,
store reads and standby promotion remain unchanged. This does not
repair unrelated out-of-band raw writes by an administrator with
etcd authority; the current records CAS guards the physical keys it
modifies and its existing revision/format anchors. A corresponding
physical corruption before an observation continues to fail closed
through full reads. Do not broaden claims to arbitrary root compromise
or merely compare a logical revision as a cache substitute.

## Availability and recovery

A normal stale client UID/RV/absent/global conditional conflict is
detected before any physical commit, and no-op remains unchanged.
In the supported one serial writer model a definitive backend CAS false
signals actual physical state drift or authority loss. Conservatively
fencing even if an immediate owner proof later succeeds is a deliberate
availability tradeoff. This is stronger than the existing behavior and
must be evaluated; it must not be silently represented as normal
client conflict retry. Never use this code with concurrently publishing
local actors.

The supported recovery for a former active (including a definitively
uncommitted failure) is the documented fresh standby/escrowed keyring and
exact shared API policy in [control-plane HA](control-plane-ha.md), not
deleting its pending or writer files. If the durable bound storage policy
has been tampered (same-value MOD ABA), a replacement must also refuse;
it is not an authorization to rewrite immutable pins. If an old lease is
absent and durable state/policy are intact, a fresh eligible standby can
claim and reconstruct actual acknowledged state. Never infer successful
recovery, or that a request failed to commit, from the client error
alone.

## Required actual gates (not executed)

Run only in private disposable real pinned etcd 3.6.18 with three
members, two scoped real TLS native HA replicas, encrypted storage,
pinned toolchain/clients; explicitly test both snapshot-v2 and records-v1
bound policy. Reuse the independent actual HA fault helpers in
`tests/ha-runtime-policy-live.py`, `tests/ha-api-failover-live.py` and
`tests/ha-ambiguous-ack-live.py`. Keep current full ordinary native test
suite and exact heartbeat/ownership sequence assertions unchanged.

Before a fault, create an anchor via stock kubectl, capture exact
namespace UID/RV, watch replay and full authoritative physical key/value/
create/mod/lease vector. Ensure strict current metadata validation
passes. Isolate each fault in its own fresh prefix. Gateway wrapper
forwards all requests to the real unchanged gateway; it may only
capture operation types, comparison key/classes, actual signed
positive keepalive acknowledgement and genuine transaction result,
never tokens/plaintext. Inject faults only when the next actual
mutation CAS request for the designated synthetic operation is
intercepted (that is after the actual keepalive), not at a random
controller tick. Assert the exact preceding live preproof+positive
renewal and no standalone successful postprobe between renewal and
that CAS. A wrapper must forward the actual CAS unchanged after
injection except when intentionally dropping its real committed ACK.

1. Positive create/update/delete with exact current state, watch and
   native physical revision persistence; exactly one less actual
   authenticated invocation per committed change. Same user-side
   authentication/RBAC/revocation and root pending behavior as
   baseline, plus ordinary standalone/heartbeat exact 3-step trace.
   Stale logical UID/RV conflict and no-op leave RV/journal unchanged
   with no physical commit or new sticky fence.
2. Bound mode/policy/runtime same-value put after actual keepalive,
   before real commit, physically changes MOD with unchanged bytes.
   Expect mutation CAS false, no object or logical journal publication,
   pending sticky, former active probe and mutations refused even
   after restoring bytes and flags. Correct fresh candidate also
   cannot adopt broken bound immutable pins; no destructive repairs.
3. Real old lease revoke after keepalive and before actual CAS.
   Require CAS false, no mutation, pending and old fencing.
   When durable state remains intact, exact fresh standby claims
   and reads original UID/RV/watch history and can make a new unique
   real write. Former-active restart remains fenced. Separate
   foreign-lease injection must show release does not revoke another
   owner's lease: observe that actual foreign lease survives old
   cleanup, remove only by fixture administration, then normal
   owner-free takeover.
4. Actual expiry without simulated lease status. TTL5 (minimum
   supported) fixture: delay actual positive keepalive ACK delivery
   by a bounded amount within native 5s per-request timeout, then
   hold the already-intercepted next real CAS until a genuine
   linearizable observation proves epoch absent. The combined
   keepalive+CAS delay crosses real TTL without falsifying response.
   If either subprocess deadline is exceeded, record this as an
   ambiguous pending-fence test, NOT a definitive failed CAS pass.
   Repeat only with explicitly measured timings and unchanged
   production limits. Verify no stale write and takeover. Lease
   revoke above remains the deterministic gap acceptance.
5. Object-only physical target same-value put after renew (and
   analogous snapshot ciphertext root same-value put): exact
   observed MOD changed without logical revision change; CAS false
   and no object/journal publication beyond fixture mutation.
   For records also exercise changed/foreign leased target,
   impossible create/mod metadata and old journal compaction key
   tamper using the maintained strict metadata tests. Wrong metadata
   observed prior to planning must fail before mutation; never
   normalize it. Stable owner proof succeeding *after* a failed CAS
   must not clear pending. Test restore of original bytes/normal
   scope before follow-up proof and verify old lease release and
   fresh standby takeover only if actual full state remains valid.
6. Real committed mutation ACK loss: the wrapper drops only a
   successful actual CAS response for exact synthetic target, after
   witnessing current object and logical event/revision in etcd.
   For snapshot-v2 witness real snapshot key modification then verify
   target and journal using eventual genuine fresh replica/native
   decoding (not a guessed plaintext). Expect exactly one submission,
   no repeat/duplicate event, pending and stale-owner refusal. Fresh
   standby after actual lease loss must read exact acknowledged prefix
   and one committed ambiguous target with its actual UID/RV/watch.
7. Plan/entropy/size error before renewal must not expose renewed
   owner; pending publication failure after successful renewal
   must fail-stop before CAS. Fault-inject on disposable local
   state only, validate no storage mutation and old writer cannot
   claim after restart. Malformed/unknown response or noncanonical
   header revision cannot clear pending.

Only after all actual safety gates, run a paired bounded comparable
HA workload on the same source and layout with unchanged TLS/TTL and
clients. Measure actual fresh auth/compare/keepalive/CAS counts,
request p50/p95, controller convergence, leader probe availability
and remote worker lease/ACK timings. The predicted savings is one
fresh gateway Authenticate + compare per successful mutation, not
a guaranteed throughput or SLA improvement. Keep the candidate held
on any unsafe divergence, false acknowledgement, unqualified gap
fault or degraded operational result.

The held branch acceptance workflow is
`.github/workflows/ha-exact-commit-candidate.yml`; it runs only on
`candidate/ha-exact-commit-20270102` with exact pinned build/test and
checksum-verified independent records/snapshot jobs. The dedicated
actual fixture implements positive/stale/no-op, policy/target ABA,
temporary owner restoration, foreign lease, lease revoke/expiry and
committed-ACK-loss cases. It asserts actual compare/renew trace and
physical vector before/after, and native recovery/UID/RV/watch.
The fixture source is syntax-checked but has **not** run. Separate
plan/pending publication fault, strict record metadata and measured
operational gates above remain required. Run a single private
case using:

    BLOODK8S_HA_TEST_DISPOSABLE=1 \
      python3 tests/ha-exact-commit-live.py --layout records-v1 --fault revoke

Do not interpret a candidate CI failure as production acceptance.

Local pinned native check subsequently passed, all 243 native tests
passed and the full pinned compiler/Go build succeeded. This is
compile/unit evidence only; no local actual fault run or performance
measurement was performed.
