# Separate Linux worker VM acceptance

The manually dispatched **Separate Linux VM worker HA acceptance** CI uses
two separately booted Ubuntu 24.04 amd64 guests, each with a distinct kernel
boot ID, private disk, dedicated containerd, guarded dynamic CNI/WireGuard
and CoreDNS. It requires real rootful QEMU networking on a **disposable**
Linux CI runner. It does not reuse or change the host containerd, existing
network interfaces, host firewall or default route. The workflow requests
KVM only if the existing device is usable and an actual paused QEMU QMP
probe confirms KVM present and enabled; otherwise it explicitly falls
back to TCG (2 vCPU and 2 GiB per guest). Neither proves distinct physical hosts.

Pinned artifacts:
- Ubuntu cloud image release 20261017, the official
  [SHA256SUMS](https://cloud-images.ubuntu.com/releases/noble/release-20261017/SHA256SUMS),
  exact amd64 QCOW2 digest `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`.
- [containerd v2.4.2](https://github.com/containerd/containerd/releases/tag/v2.4.2)
  verified Linux amd64 release archive and
  [runc v1.3.4](https://github.com/opencontainers/runc/releases/tag/v1.3.4)
  verified Linux amd64 binary. Guest verifies actual installed versions.
- Existing pinned CNI plugins, CoreDNS, etcd, HAProxy and Blood compiler.
- Actual tested worker binaries copied from the exact source build; their
  SHA-256 checks run independently in both guests.
- The BusyBox Linux amd64 OCI manifest is
  `sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f`
  (Docker Hub Registry v2, library/busybox:1.36.1).

The control-plane fixture starts three real mutually authenticated encrypted
etcd members and two actual native HA API replicas with distinct pinned TLS
certificates and a shared client policy. The existing active-only HAProxy
passthrough mechanism receives connections on the isolated private bridge.
Both guest workers use real mTLS enrollment, real automatic Node/mesh
allocation, actual health/runtime capability proof and the native scheduler.
No Node or Pod state is seeded in this suite.

Acceptance requires:
1. Both separately booted worker VMs become genuinely Ready and schedulable.
2. Standard kubectl creates a two-replica Deployment and Service. The
   scheduler assigns the two actual workload Pods to different guests.
3. Real containerd IDs/status and cross-VM Pod HTTP, ClusterIP HTTP and
   in-Pod Service DNS work in both directions.
4. Kill the real active control-plane process, observe a different real
   etcd writer, reconnect both workers through the stable TLS LB, preserve
   acknowledged Pod UIDs and restore actual Service traffic.
5. Kill one entire guest VM; its Node becomes unschedulable and its already
   assigned Pod must not be silently moved or duplicated on the survivor
   without explicit fencing authorization.

This is deliberately a separate, bounded integration fixture. It requires
the remote health, capability and actual scheduler activation gates to be
implemented and verified before it can pass. A successful run demonstrates
separate Linux kernels/worker runtime states on the same CI physical host,
not an independent physical-host, availability-zone, storage-network or
long-duration HA certification. Do not claim success until the actual
workflow passes, and do not publish private fixture credentials or state.

## Earlier actual qualification: pre-ACK transport failure

[Exact workflow run 53279326896](https://github.com/harchuk/bloodk8s/actions/runs/53279326896)
at `121c9eb9241aad121d19811e4beb76572b84d36d` failed the initial
two-worker Ready gate (303 s), despite actual QMP-enabled KVM and two
independently booted Linux guests. SSH boot gates passed in 19/18 s, pinned
runtime setup passed, and the initial actual active-only LB gate passed.
Both worker registrations materialized distinct Node CIDRs with actual
runtime/network observations true. No worker became genuinely Ready;
the workload-placement, cross-VM Service/DNS and actual owner-failover
steps were not reached.

[Sanitized actual stage measurements](benchmarks/two-linux-vm-pre-ack-121c9eb-20270102.json)
retain the explicit failure: three actual mesh-plan HTTP200 replies;
all three actual host apply operations completed (359–484 ms), followed
by successful clock begin and ACK-start. The three mesh ACK operations
returned transport failure or HTTP503; **zero HTTP200 ACKs, zero server
TTL, zero clock confirmation, zero watcher start, and zero lease-expired
diagnostic** were observed. Prior-active renewal was not reached.

The actual stable LB recorded 22 health-down transitions at approximately
5 s and 23 health-up transitions. Direct Node list requests through the
stable TLS endpoint included 13 HTTP200, 13 HTTP503, twelve remote
disconnects and one timeout. Native worker heartbeat-recovery requests
returned HTTP503 eleven times. These are measured transport/queue
failures, not a reason to extend worker lease deadlines or claim a
renewal fix. The bounded native log showed an active role, not continuous
attestation of etcd ownership at every transition. Runtime HA remains
unqualified; the next gate is actual timely authenticated control-plane
requests and mesh ACKs under the same real bound-policy setup.

## Earlier actual qualification: mesh ACK reached, runtime gate not reached

[Exact workflow run 53282412710](https://github.com/harchuk/bloodk8s/actions/runs/53282412710)
at `fd1ae4e5a07962ae9bdbcd7ede5f88b8bb93c91b` used the coupled HA
single-request TLS/LB transport and again booted two actual QMP KVM Linux
VMs (SSH 16 s each), pinned runtime and initial active-only bound-policy API.
The initial two-Ready gate still **failed after 301 s** (33 attempts).
The final actual status of both Nodes was current guarded mesh ACK and
observed runtime/host prerequisites true, but execution capability false,
Ready false, cordoned, zero allocatable Pods. Both server-created protected
health Pods remained Pending, without Pod IP or sandbox proof.

[Sanitized actual stage measurements](benchmarks/two-linux-vm-post-ack-fd1ae4e-20270102.json)
show seven real mesh ACK HTTP200 replies (A4/B3), seven actual clock-confirm
and watcher-identity grants, server lease TTL 20–24 s and local remaining
lease approximately 14–19 s. All 20 host applications succeeded (302–451 ms),
as did the one actual unchanged-digest host verification (142 ms).
However, nine mesh ACK requests failed at approximately the native 5 s
transport deadline, and five returned HTTP503. The HAProxy log recorded
14 health-down and 15 health-up events; each health-down check lasted
5002–5004 ms. The actual Node status probes included 23 HTTP200 (mean
3531 ms, max 7441 ms), four HTTP503, and six 8 s timeouts.

The full guest serial logs contain no `RunPodSandbox` invocation. Worker A
selected a real assignment, followed by an unavailable/invalid exact runtime
spec at guest monotonic 119.831 s, and a later unavailable current exact
workload check at 358.308 s; worker B reported six unavailable complete
assignment lists. Thus the observed blocker is before actual CRI sandbox
creation; no CNI rejection was observed. The record does not identify a
specific server response for every unavailable runtime-spec request.
One unchanged-digest renewal ended on actual HTTP503 (57 ms), while the
previous active lease still had time remaining; neither a local active-mesh
gate denial nor a lease-expired reason was recorded. A prior-active clock
continuity change is not qualified by this evidence. No lease deadlines
were extended. Actual two-VM workload placement, cross-VM Service/DNS and
subsequent owner failover were not reached. Runtime HA remains unqualified.

## Earlier isolated qualification: ACK/workload candidate still not Ready

[Exact workflow run 53284470811](https://github.com/harchuk/bloodk8s/actions/runs/53284470811)
at `e29b0714d08be2e2ec9eb07e53310711fbddbc0a` evaluated an isolated
candidate branch, **not a default-main change**. Native exact build/tests,
QMP KVM and two distinct real Linux guest boots (SSH 16 s each), pinned
runtime and initial active-only bound-policy LB passed. The two-Ready gate
failed after 308 s (34 attempts). Both protected health Pods were Pending
without IP or sandbox proof; neither VM was Ready/allocatable. Later workload
placement, cross-VM Service/DNS and owner failover were not reached.

[Sanitized stage evidence](benchmarks/two-linux-vm-ack-workload-e29b071-20270102.json)
shows nine genuine mesh ACK HTTP200 replies, up from seven in `fd1ae4e`,
and two HTTP0 / one HTTP503 ACK outcomes, down from nine/five. But only seven
clock-confirm/watcher grants actually succeeded, unchanged: two real
HTTP200 ACKs carried a short 9 s and 7 s server TTL and clock-confirm refused.
The local successful grants had approximately 9.4–19.8 s remaining; there
were two actual active lease expiries and five runtime local mesh-gate
unavailable observations. All twelve actual host applies succeeded; no
same-digest host-verify renewal was observed. This does not qualify a
prior-active/pending-successor continuity behavior change.

The new fixed workload HTTP diagnostics recorded twelve assignment list
HTTP200 replies (A six, mean 3509 ms; B six, mean 1335 ms), eight HTTP0
outcomes at 5080–5148 ms, and six HTTP503 at 73–88 ms. One actual
runtime-spec request timed out (5068 ms, HTTP0 at guest monotonic 298.487 s).
A separate selection on VM A followed a 3765 ms successful LIST at 338.182 s;
its lease expired at 341.598 s before a runtime-spec reply was reported.
No runtime-spec HTTP409, named GET or reserve-authority result was logged;
no `RunPodSandbox` invocation or CNI rejection was observed. Thus the
observed blocker is still authenticated request/lease availability before
actual container creation, not the separate CNI host-MAC issue.

The stable LB logged 15 health-down and 16 health-up events (health-down
checks 5001–5005 ms). Node status GETs: 26 HTTP200 (mean 4248 ms, max 8003 ms),
six fallback HTTP503 and two 8 s timeouts. These failed measurements do not
qualify the isolated candidate or any broad performance claim. The previous
and current failures retain real deadline/epoch/owner/storage fences; no
lease or timeout was widened. Runtime HA remains unqualified.

## Latest exact main qualification: Service-negative change does not qualify HA

[Exact workflow run 53286942833](https://github.com/harchuk/bloodk8s/actions/runs/53286942833)
at public main `26c59b508c11b00a069bfc75040a0a1405f6e3b4` included the
separately qualified CNI host-MAC guard, authenticated Service-plan negative
path and retained mark retry (not later closure or rate guard changes).
Exact native build, actual QMP KVM and both independent Linux guests
(SSH 16 s each), pinned runtime and initial bound active-only LB passed.
The first two-Ready gate failed after 308 s (34 attempts). Both final Nodes
had observed runtime/network prerequisites but no current mesh lease or
execution capability, Ready false, cordoned and zero allocatable Pods.
Both actual protected health Pods remained Pending, no IP or sandbox proof.
No scheduled workload placement, cross-VM Service/DNS or owner failover ran.

[Sanitized actual stage evidence](benchmarks/two-linux-vm-main-26c59b5-20270102.json)
contains five genuine mesh ACK HTTP200 replies (A2/B3), four confirmed local
watcher grants, one 9 s short-server-TTL clock-confirm refusal. The earlier
`fd1ae4e` and isolated `e29b071` had seven actual grants each. Successful
main local grant remaining time was approximately 12.4–18.2 s. There were two
ACK HTTP0 and three HTTP503, but **twenty mesh-plan HTTP0** (5061–5086 ms),
compared with one in `fd1ae4e` and six in `e29b071`. Ten mesh-plan HTTP200
and ten actual host-apply successes; no unchanged-digest host verification.
No lease-expired supervisor reason was logged, and one local runtime mesh
gate was unavailable. The prior-active/pending-successor local renewal
behavior therefore remains unqualified.

The worker logs contain eight unavailable complete assignment lists, five
Service-plan HTTP503 and three HTTP0, no actual `RunPodSandbox` invocation
or CNI host-MAC rejection. The separately qualified no-reservation Service
negative path removes needless renewal for denied requests, but fewer
actual grants also reduced the number of downstream opportunities in this
run; its smaller observed count of denied Service-plan requests is not a
matched performance comparison. The dominant observed failure moved back
to mesh-plan request transport before CRI. There was no runtime placement
or positive multi-VM networking opportunity in this run.

The stable LB logged eleven health-down and twelve health-up transitions
(5002–5004 ms health-down checks). Node list: 24 HTTP200 (mean 5014.5 ms,
max 7971 ms), nine fallback503, one approximately 8 s timeout. These
independent real attempts do not establish a speed improvement or qualify
HA. No deadlines or leases were extended; current owner, epoch and workload
authorization fences remain required. Further matched actual request-path
and storage proof measurements are necessary before another behavior change.

## Exact main qualification after mesh GET optimization

[Exact workflow run 53289320359](https://github.com/harchuk/bloodk8s/actions/runs/53289320359)
at main `d9ef7c2382edce700ef11818e22ee23ec7c4ad2d` included independently
qualified mesh-plan GET snapshot reuse and SelfSubjectAccessReview. The
pinned build, real QMP KVM, two separate Linux systemd guests (SSH A 21 s,
B 20 s), pinned runtimes and initial active-only HA LB passed. The
initial two-Ready gate still failed at 300 s (32 attempts); no ordinary
placement, cross-VM Service/DNS or control-plane failover ran. Both Nodes
reported runtime/network availability but were cordoned with zero
allocatable Pods and no current mesh lease or capability at the final
observation. Worker B's protected health Pod was observed Pending at
32 s; both health Pods were observed Pending without IP or actual proof
from 174 through 245 s. The final Pod read was unavailable, not proof
that the Pods were absent.

[Sanitized actual stage evidence](benchmarks/two-linux-vm-main-d9ef7c2-20270102.json)
records eleven mesh-plan HTTP0 outcomes (5081–5108 ms), seven HTTP200,
two HTTP403 and four HTTP503. The previous `26c59b5` run had twenty
HTTP0 and ten HTTP200; these are independent attempts, not a matched
latency experiment. There were only three ACK200 replies (A two, B one)
and two actual clock-confirmed watcher grants, compared with five/four
on `26c59b5` and seven grants each on `fd1ae4e` and `e29b071`.
A's 9 s server TTL was refused; the 10 s TTL was confirmed with only
5.768 s of initial local time remaining. Service503 and a complete
assignment-list failure preceded a real lease expiry. B's 24 s TTL
was confirmed with 17.759 s remaining; two assignment scans contained
no selectable rows, then Service503/HTTP0 and a list failure. Its actual
same-digest host verification took 198 ms; the next ACK returned503
in 147 ms, not a successor grant. There were three ACK HTTP0 and one
ACK503 in total. Six actual host applies succeeded. There was no
`RunPodSandbox` or host-MAC mismatch. Thus reducing one GET path
did not establish enough end-to-end authorized runtime opportunities.

The LB logged fourteen health-down and fourteen health-up transitions
(health-down 5003–5005 ms). Node reads recorded fifteen HTTP200
(mean 4104.5 ms, max 7986 ms), nine fast fallback503 and eight
approximately 8 s timeouts. These results do not qualify a local
renewal-continuity change, broad optimization or runtime HA. No lease,
request deadline or ownership fence was relaxed. Another exact VM run
requires an independently qualified reduction of the measured control
plane bottleneck, not an unchanged retry or a wider timeout.

The separate held [HA expiry work-flag candidate](benchmarks/ha-expiry-work-flag-20270102.md)
passed native build/tests but both actual single-worker bound rootful
health gates failed before eligible Running/observation expiry,
with real mesh ACK/heartbeat timeouts. It remains unmerged.

## Integrated early health and observer qualification: remaining pre-CRI bottleneck

[Exact real VM workflow run 53296574597](https://github.com/harchuk/bloodk8s/actions/runs/53296574597)
uses trigger-only branch commit `7a33843c8960751f520feac48c67a962ab11ac2b`,
with identical product source to main `8740ea084f66c1c06145fa89de088843e80877e5`.
It includes the independently qualified early protected desired reservation,
strict linear owner proof and empty-inventory observer skip. Optional ordinary
controller acceleration was not enabled. The exact build, real QMP KVM, both
independent Linux guests (SSH A 20 s, B 19 s), pinned runtimes and initial
active-only LB passed. Initial two-Ready still failed at 300 s (32 attempts);
no ordinary placement, cross-VM Service/DNS or control-plane failover ran.
A's protected health Pod was observed Pending at 36 s; both were observed
Pending without IP or actual proof at 168, 199 and 233 s. Final Pod read
was unavailable; final Nodes both had zero allocatable Pods, were cordoned
and lacked current mesh lease or execution capability.

[Sanitized full serial-log stage evidence](benchmarks/two-linux-vm-integrated-8740ea0-20270102.json)
records fourteen mesh-plan HTTP0 (A six/B eight, 5078–5114 ms), seven
HTTP200 and six HTTP503; twenty-six heartbeat200 and three heartbeat
HTTP0. Three actual ACK200 remain, but only two locally confirmed watcher
grants, both on A. B's HTTP200 took 4965 ms and failed its native ACK
validation before TTL/clock-confirm; its later ACK attempts were two HTTP0
and one HTTP503. The exact validation reason was not recorded. A's first
15 s server TTL yielded 10.707 s initial local grant; first mutation LIST
had zero selectable rows, then assignment LIST unavailable and Service503/0.
There was a real pending-phase lease expiry. A's second 21 s TTL yielded
15.437 s initial local grant; actual heartbeat503 and recovery503 caused
its supervisor to exit after about five seconds, before the prior deadline.
No newer grant or continued fresh authority was established.

The observer genuinely skipped six empty sandbox inventory passes (three
in each active window on A), removing those assignment reads without
changing runtime authority. But no actual selected workload or
`RunPodSandbox` was observed, and there was no CNI host-MAC rejection.
The early reservation and empty observer changes therefore did not qualify
the complete HA runtime path. The LB logged fourteen health-down and
fifteen health-up events (down checks 5002–5004 ms). Node list probes:
22 HTTP200 (mean 4155.6 ms, max 7917 ms), five fallback503, and five
approximately eight-second timeouts. Compared with `d9ef7c2`, fourteen
mesh-plan timeouts versus eleven, three ACK200 and two actual grants
unchanged, despite individual scope optimizations. These are independent
actual attempts, not matched performance attribution. No request deadline,
ownership proof or lease duration was widened. Further measured changes
to the authenticated request/queue path are needed before repeating full
VM qualification.
