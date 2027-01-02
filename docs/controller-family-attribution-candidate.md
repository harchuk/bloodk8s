# Held controller family attribution candidate

The third qualified reduced 2+2 profile measured 138 full payload gateway
transactions across six successful idle controller passes (23 mixed per
completed pass), approximately 4.1 s mean controller duration. The larger
8+8 profile remains unqualified: baseline seed HTTP503 in both layouts and
records candidate rolling HTTP503. Neither failure has a precise native or
transport reason retained. Do not infer a remedy for high load from the
small pair.

Static source inspection suggests a concrete next target to *measure*:
`reconcile_after_pair` always invokes Job (three list observations),
DaemonSet (three reconcile plus three refresh), and StatefulSet (two plus
two), even when no relevant workload/ledger/child owner exists. That is
13 unconditional storage observations in the ordinary-only case, before
the scheduler and ordinary status tail. These counts are derived from
source, not actual attribution; the mixed 23 includes API work and unknown
interval alignment. The scheduler also reads once initially and once per
unassigned nonterminal Pod, including steady unschedulable Pods. Confirm
their actual costs and growth before proposing any behavioral optimization.

## Instrumentation-only experiment

The explicit diagnostic candidate environment
`BLOODK8S_CONTROLLER_FAMILY_TRACE=1` (sampled only at first active HA
controller callback) selects a diagnostic wrapper that invokes the same
existing family functions in the same serial order, with no extra
observation, skipped operation, changed authority/CAS/lease, scheduling
decision or retry. Default and standalone product paths remain unchanged.
The ordinary indexed profile remains independently default off; the
profiled wrapper preserves its same phase-wide fallback and partial defer.
Typed errors still propagate; an interrupted family lacks its end marker.
No capability, credential, resource name/UID, response data or arbitrary
label is emitted. Fixed enum labels and monotonic timestamps are written
only to the disposable private process log.

The pinned Blood e81cbcb implementation [Clock.Live.now](https://github.com/anomalyco/blood/blob/e81cbcb1b714fe58b5f7105029795fb684385674/std/sys.blood)
calls [std.rt.monotonic_ns](https://github.com/anomalyco/blood/blob/e81cbcb1b714fe58b5f7105029795fb684385674/std/rt/sys.blood)
on Linux using CLOCK_MONOTONIC; Python gateway fixture uses
`time.monotonic_ns()` in the same host/time namespace. The parser requires
a positive consistent host bracket and nonoverlapping fixed spans and
does not alter or infer timestamps. Only gateway calls wholly contained by
a unique complete family interval are counted for that family. Partial
boundary or aborted spans are not attributed; other calls stay explicitly
unattributed. Exact bound-layout full payload observations require an unconditioned
six-range (snapshot-v2) or nine-range (records-v1) transaction. Smaller
or compare-constrained ranges, bounded owner proof, mutations, lease
renewals and nonzero return codes are separately counted. Overlapping
gateway intervals invalidate attribution; log and trace byte/row caps
prevent unbounded analysis.
No raw traces or precise timestamps are exported; only per-family aggregate
interval count, wall duration and actual gateway shape counts. Parser
validity gates measured qualification, not runtime operation.

## Actual fixture and limits

The isolated candidate workflow builds exact pinned native source and Go
artifacts once and runs native unit tests plus pure attribution parser tests.
Each actual layout then performs fresh scoped real encrypted three-member
etcd and one TLS active HA control plane (runtime policy explicitly off/off)
at three separate matched sizes: 2, 4, then 8 Deployments plus the same
number of direct zero-target ReplicaSets. At each size both profile flags
use the same exact binaries and tracing overhead. Same six idle reads,
same 25 s API and 120 s convergence deadlines, existing lease TTL and
exact normal scale/Recreate/rolling/cascade checks. Each case stops at
first unexpected API or operation failure; measure the same-size partner
only, and stop larger sizes on first incomplete pair. CI job allotted time
covers multiple independent cases without loosening any per-case deadline.
This is an attributed measurement ladder, not an unchanged repeat of the
previous unqualified larger pair.

At the initial-convergence and idle intervals, report actual per-family
operations, elapsed wall time, completed spans, boundary/incomplete spans
and unattributed calls; retain whole-profile partial measurement on failure.
No CRI socket or worker is started, so no Ready, runtime or HA failover
claim. Compare only qualified same-size paired results; report first
failure, stage/status/owner evidence and exact acknowledged work otherwise.

If measured empty-family costs are substantial, evaluate a separately held
conservative all-or-nothing skip of the empty Job/DaemonSet/StatefulSet
group from one fresh post-pair observation. Require no relevant records
including Job ledger and no corresponding Pod controller owners (even
orphans); malformed or unknown shapes fall back. Preserve scheduler and
ordinary status tail, active family GC and all exact existing authority.
Do not implement or activate that behavioral change here. A second
no-op-only scheduler optimization is separate and requires actual evidence
and time/volume/placement-safe equivalence. No default profile or production
performance claim is authorized by this instrumentation.
