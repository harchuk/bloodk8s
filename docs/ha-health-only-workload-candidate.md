# Held exact health-only HA workload flag

A normal generic workload loop performs repeated full store reads even when a
protected Node-owned health Pod is the only Pod. The Node health identity
already has an exact fixed assigned specification, a single Node controller
reference and no volumes. The generic Deployment, ReplicaSet, Job, DaemonSet
and StatefulSet loops only collect their own children/ledgers, the scheduler
only binds unassigned Pods, and HA does not provision local volumes.

This candidate omits only the generic workload family for a record with an
exact protected identity, matching current managed Node UID/session epoch,
recognized nonterminal status, nondeleted metadata and exact record name and
namespace. Unknown or malformed records, every ordinary Pod, every other
workload or ledger and every relevant volume still enable work. The expiry,
remote lifecycle, cron, endpoint and actual mutation/owner paths do not
change. Work flags are not runtime authorization and never declare readiness.
If the independent remote stage prepares a health Pod during the same tick,
the previous validated flag already permits omitting generic workloads; the
remote stage is responsible for health provisioning. Existing observation
expiry is deliberately left untouched.

The proposed disposable rootful workflow uses an exact baseline controller
source from 8b13b077edb1cbbfb1b76e53e38e1a56e2c366fa and candidate source with otherwise identical fixture and
toolchain. Both layouts and variants require actual kernel mesh receipt and
renewed native ACK, a genuinely controller-created protected Pod (no state
seeding), and a bounded 12-second health-only interval with actual controller
histogram deltas and full gateway scan counts. The latter are whole interval
counts, not request attribution. A normal real API-created Deployment must
then create exactly one real ReplicaSet and pending unassigned Pod and
cascade remove them without changing the protected health UID. The fixture
keeps the existing remote scheduling-off policy and current request/lease
deadlines. No runtime success, Pod Running status, or resource readiness is
manufactured. If the existing pre-CRI enrollment problem recurs the
candidate remains held.

The independent GitHub-hosted VMs provide identical configured runner type,
not proven identical hardware/load. Keep raw per-layout/variant measurements
and never infer an apples-to-apples latency win from a partial interval or
failed qualification. A subsequent controlled same-host clean pair would be
necessary for a quantitative performance claim. No activation or reported
production HA qualification accompanies this source proposal.
