# HA remote runtime policy binding: contract and acceptance

Scope: fresh explicit bound-mode implementation with isolated actual acceptance. Legacy
offline conversion remains deliberately unavailable; no automatic transition
from old prefixes. A bound API-only policy test is not actual worker runtime
readiness or whole-worker disaster recovery evidence. Keep normal defaults
legacy off/off; enable only with the documented explicit new mode and actual
qualification.

## Problem and scope

The existing native HA lease/mode and shared API credential digest are durable
and checked by both layouts, but health bootstrap and remote scheduling
previously read per-process environment flags independently:
BLOODK8S_REMOTE_HEALTH_BOOTSTRAP and BLOODK8S_REMOTE_SCHEDULING.

Two otherwise identical HA candidates can disagree after failover, and the
current persisted mode/auth digest does not distinguish those differences.
Health bootstrap authorizes protected health workload construction; remote
scheduling authorizes supported user workload placement after actual worker
readiness and mesh proofs. Neither flag may be inferred from the other or
from a responding HTTP endpoint. The bound policy is independent of the
immutable cluster incarnation/whole-worker disaster recovery design. It
does not authorize stale worker identities or broaden supported runtime
features.

## Compatibility and explicit mode

Keep existing control-plane config mode ha-api-only and its durable marker
bloodk8s-control-plane-ha-api-only-v1 as **legacy off** under the new binary.
For such a prefix, the new runtime-policy key must be absent, the candidate
must not configure a bound policy, and both local flags must be unset or zero.
Any nonzero/invalid flag or unexpected key refuses startup/ownership; there
is no silent default/migration for a previously opt-in-but-unbound state.
A legacy prefix carrying remote transport or execution-bearing worker history
requires a separate operator-fenced migration design and is refused. Identity-only
enrollment/session without transport remains compatible.

Explicit new mode ha-runtime-bound uses a different durable mode value
bloodk8s-control-plane-ha-runtime-policy-v2. Using a new mode value is
important: older binaries already compare the exact previous mode and
therefore cannot legitimately claim the new prefix even if they ignore a
new key. Revoke old datastore writer principals and retire old binaries
before enabling the mode; no software comparison defends against an
uncooperative actor with raw write access.

A nonleased small native metadata key at the exact configured prefix,
control-plane-runtime-policy, stores canonical byte content:

    bloodk8s-ha-remote-runtime-policy-v1
    health-bootstrap=1
    remote-scheduling=0

Canonical forms only: off/off, on/off, on/on. Scheduling without bootstrap
is invalid. The native config parser requires explicit structured policy in
the new mode and disallows it in legacy mode. Both process flags must match
it independently. Distinguish actual missing flag from failed process
environment read; only unset or exact zero/one is allowed. Reject malformed,
empty, aliased or scheduling-only values rather than silently treating them
as disabled. For HA, native controller/scheduler consumes the validated
config policy, not mutable per-candidate ambient interpretation. Startup
checks the inherited flags against it before any role marker or claim,
including direct native --ha-api (not just shell launcher). Existing
standalone behavior remains separate and unchanged by this proposal.

In fresh state config set control_plane_mode to ha-runtime-bound and
ha_remote_runtime_policy to an object with exact boolean keys
health_bootstrap and remote_scheduling. Match inherited flags on all
candidates (1/0); the existing ha-auth-provision helper checks identical
mode/policy/keyring and separate datastore credentials. No legacy prefix
migration or in-place policy change is implemented.

Fresh explicit opt-in initializes storage, durable new mode, shared API auth
policy and runtime policy together with leased initial writer epoch, in one
atomic prefix-absent CAS. Fresh legacy init remains off and writes no runtime
key. Presence or absence is part of the invariant, not a default inserted
on reads. This policy is immutable once bound in this first slice; future
enable/disable/rotation requires separate coordinated quiescence and
fencing design. Do not change runtime features by local environment toggles.

## Implemented actual storage and ownership gates

Add the expected runtime policy to typed native config and versioned local
backend identity. New bound mode must use freshly provisioned matched
candidate states (same new mode/runtime policy, shared API credential
policy and storage keyring, independently scoped datastore/TLS identity).
Do not rewrite the old local mode marker to make it restart.

Extend BOTH records-v1 and snapshot-v2 actual linearizable inspect
transactions with one exact runtime-policy range. Validate against actual
etcd response cluster ID, exact configured prefix and storage layout, initialized state,
durable mode and auth digest. A bound value must have lease zero, matching
canonical bytes and nonzero mod revision; regardless of owner presence,
missing, malformed, leased or mismatched policy fails closed. An
uninitialized view requires all these keys and epoch absent; final fresh
claim also compares absence of every key in prefix.

Extend existing mode_compares(c) at every write/claim/prove/owner refresh:
* legacy and single mode compare runtime-policy key absent;
* bound HA compares exact required value and lease == 0 alongside the new
  mode and current auth digest. No inferred matching from local flags.
* Include same key in cheap standby ownership observation and bounded
  leaderz proof; no cached leadership or status-only admission.
* All new mutation CAS and actual owner reads use these compares. On drift,
  refuse resource requests, leaderz readiness/claims and reconciliation,
  including new CRI/CNI/worker mutation paths. Do not keep renewing an
  invalid owner merely because local lease exists; preproof, one actual
  keepalive, postproof before returning mutating authority. The keepalive
  service is a separate RPC, so a drift between preproof and keepalive can
  permit one bounded renewal, not zero by construction. Failure leaves
  durable pending/fence and releases only the exact still-owned old epoch/
  lease where possible; no repeated renewal or mutation. All commits retain
  exact compares. Direct leader health uses the exact authority compares and
  a bounded nonserializable keys-only root range without lease renewal.
  See [linearizable owner proof](ha-owner-proof-design.md).
* Bound immutable mode/runtime/auth create and mod revisions are pinned to the
  actual initial storage root creation revision (format key in records-v1,
  snapshot root in snapshot-v2). Each actual full read verifies all anchors.
  Candidate persists owner-only ha-runtime-policy.revision from genuine
  anchored observation and all owner/commit/renew proofs compare the exact
  pin to mode/runtime/auth create+mod and nonleased root create (records format root also immutable mod). Same-value ABA of policy
  with intact data root fails even a fresh candidate. Arbitrary trusted raw
  rewrite of every root key by an attacker is outside this trust model.
* Off policy permits identity-only enroll/session, not transport-bearing
  registration, actual runtime/capability/mesh/log/workload grants or remote
  reconciliation. Existing remote Node/assignment/transport/runtime history
  refuses promotion or data admission; old workload-bearing legacy prefix
  requires separate fencing. Empty endpoint projections remain compatible.
* Revisit any transport/watch/metrics path that currently bypasses mode
  validation, without relaxing auth or actual owner proof. Liveness may
  remain available without claiming readiness. No synthetic Ready or
  assignment on mismatch.

Extend all offline credential rotation, backup, restore and key migration
gates to account for runtime-policy identity. Existing escrow v2 attests
source shared API policy, not this new mode/policy. Until a versioned
authentic escrow/migration contract is designed, explicitly refuse bound
mode in old backup/restore helpers rather than silently downgrade into
legacy off or bypass the policy. Existing legacy escrow behavior unchanged.
No worker-history DR activation here.

## Offline legacy opt-in

Future design only: a separate explicit operator action (not implemented,
not an automatic initialization path) may bind an existing legacy HA prefix to a positive allowed policy only
while the source has no remote-worker-bound current OR retained previous
history and no actual owner. Independently verify positive operator
inventory that no older/compacted worker identity, running remote host or
unreconciled runtime authority exists. Missing evidence is a refusal, not
absence. A previously workload-bearing prefix requires separate external
fencing/reconciliation design.

1. Stop/independently fence all old API candidates and revoke their write
   principals. Hold original and new candidate state/TLS/credential locks
   in canonical order; verify exact shared policy/keyring, new immutable
   mode declaration and intended flags on all new candidates. Do not reuse
   active candidate role/backend/owner markers.
2. Real linearizable source snapshot read under legacy config verifies
   durable mode/auth policy, absent runtime key and absent owner, checked
   etcd cluster/prefix. Validate all source current records and retained
   previous/event records with worker_restore.safe or stronger HA-specific
   predicate; no hidden remote assignments/mesh/worker evidence.
3. Persist a private migration intent binding exact source identity, target
   canonical policy, auth digest and expected source logical/data revision.
   No token in logs. Using scoped offline operator credentials, one actual
   CAS compares old mode+lease 0, current auth digest+lease 0, absent runtime
   key and epoch, exact observed storage versions/data identity; puts new
   durable mode and runtime-policy key atomically. Never change logical
   records, UIDs, RV, journal or keyring.
4. On lost/uncertain ACK retain sticky intent; actual exact readback of
   new mode+policy, unchanged authoritative data and no owner is required
   before clearing it. Idempotent exact-intent resume is safe; conflicting
   intent/prefix/owner/data fails closed. No blind reapplication.
5. Start freshly provisioned matched candidates only after verified
   completion. Older legacy mode and wrong local policy candidates cannot
   acquire even when no epoch exists. No rollback to old mode, no stale
   marker removal, no automatic runtime activation beyond explicit flags
   and existing actual proof-based worker rules.

## Pure module boundary

src/ha_runtime_policy.blood defines three exact canonical policies, strict
local flag parser, explicit old/new mode and expected runtime-key requirement,
validated source configuration, observed mode/auth/runtime tuple checking,
fresh/owner-absent consideration and offline legacy migration *tuple*
comparison. All helpers are pure; no actual etcd request or boot fence.
The integrated storage path must obtain genuine linearizable ranges/cluster identity,
actual epoch/lease, full snapshot and physical/authorization evidence in
the same relevant CAS. A fabricated observation cannot be treated as proof.

## Actual acceptance and remaining qualification (both encrypted layouts)

The isolated policy fixture uses genuine three-member mTLS authenticated etcd,
separate actual TLS native candidates with distinct state dirs and datastore credentials but
exact shared API policy/keyring, no inherited runtime state. Test actual
owner key and full prefix vectors, not mock epochs or local role only.

1. Legacy old prefix, both local flags unset/zero, retains real standard API
   CRUD/watch/leadership. Set one local flag on another legacy candidate:
   startup refuses before claim/role and no mutation. Inject unexpected
   runtime key with old mode (synthetic fixture only): leader/data/drift
   checks fail closed, no silently accepted default.
2. Fresh bound prefix publishes mode/auth/runtime+format/data/epoch in one
   actual transaction with runtime key nonleased. Both exact flags/keys
   accepted; invalid scheduling-only config/flag, malformed env, and
   bound candidate with different local policy refused. Include two distinct
   mismatches: same config but one flag drift, and internally matching
   different config+flags versus actual durable policy. Wrong candidate
   remains unavailable even after valid owner killed and actual lease absent;
   it does not claim epoch or mutate vectors.
3. Exact-policy standby takeover after actual SIGKILL and transport
   partition/expiry, same durable policy, exact acknowledged Namespace UID/RV
   and watch history, stale former active fenced. Separate negative lease
   corruption or missing/changed policy key via fixture admin proves actual
   owner health drops, writes denied and invalid lease not renewed.
4. Real legacy offline migration, source anchor and retained journal, no
   remote history. Actual one two-key CAS and physical vector proves only
   mode/runtime key changed, both nonleased, no logical RV movement.
   Real committed ACK-loss resume exact intent and idempotence. Old binary
   with legacy mode sentinel fails, wrong new candidate denied, exact
   candidate takes over and writes. Test active writer and legacy prefix
   with real revoked enrollment/worker history refused before mutation.
5. Separate privileged disposable-worker acceptance, not just API election:
   bootstrap-only admits only actual protected health workload, node remains
   cordoned for ordinary users; full policy permits supported user workloads
   only after real CRI/CNI/mesh/health proofs. Force matching HA takeover
   while workloads exist and prove no policy drift, synthetic Ready, stale
   scheduling, duplicate/alien runtime authority or traffic grant. Use
   actual multi-host worker acceptance for wider runtime claims.

Retain default-off legacy compatibility and all existing HA/worker fence
acceptance. No production opt-in until the implementation and genuine
acceptance pass.

## Verified isolated results (2027-01-02)

The native policy artifact passed `blood check`, 229/229 native unit tests,
and all six actual three-member encrypted etcd cases: records-v1 and snapshot-v2
each passed distinct old/new candidate policy mismatch, exact takeover and
acknowledged UID/RV/watch recovery, real same-value revision ABA between
preproof and keepalive, legacy identity-only compatibility versus genuine
old-version transport history, and foreign storage-root lease fencing. The
foreign lease remains intact while the former owner is fenced permanently,
including native resource mutation denial and same-state restart.

[Sanitized exact artifact/fixture evidence](benchmarks/ha-runtime-policy-20270102.json)
contains all six results and the test correction history. No actual worker
execution, whole-worker recovery, or two-host runtime qualification is inferred
from this policy-only fixture. Fresh explicit bound mode is required before
the separate privileged multi-VM gate; legacy prefixes cannot opt in via flags.
