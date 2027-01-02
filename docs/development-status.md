# Development status — 2027-01-02

Development is paused at the owner's request. The product source is frozen at
[dcbbbbf](https://github.com/harchuk/bloodk8s/commit/dcbbbbfc0e585966118b5e48dfd290552c0ac509).
This checkpoint changes documentation only; unfinished code stays on archive
or candidate branches. No stable production release or Kubernetes conformance
certification is claimed. Use a disposable dedicated Linux VM, not production
infrastructure.

## Verified baseline

| Area | Evidence and scope |
|---|---|
| Single-node API and runtime | Native Blood API, real containerd/CRI, CNI, CoreDNS, workloads, persistence, standard kubectl operations in the documented subset. [Validation](validation.md). |
| Canonical CI | [aa2e7f2: 49/49](https://github.com/harchuk/bloodk8s/actions/runs/53296898365); latest unchanged product source [dcbbbbf: 48/49](https://github.com/harchuk/bloodk8s/actions/runs/53298139462). The one dc failure was actual BusyBox image pull throttling (22 Docker Hub HTTP 429 responses; no successful start). Previous snapshot/retained-log availability failures remain recorded separately; this is not proof of production availability. |
| Release packaging | [dcbbbbf: 7/7](https://github.com/harchuk/bloodk8s/actions/runs/53298139704), independently rebuilt archive and signed attestation. [Packaging](release-packaging.md). |
| Etcd/API HA | Actual three-member etcd, both bound encrypted storage layouts, live owner fencing/partition and no lost acknowledged writes in tested cases. Full distributed workload takeover is not qualified. [Owner proof](ha-owner-proof-design.md). |
| Server dry-run | [dcbbbbf: 8/8](https://github.com/harchuk/bloodk8s/actions/runs/53298139438), actual both storage layouts, encryption, Kubernetes clients, strict no-write and lease-revocation scenarios. [Evidence](benchmarks/remote-dry-run-convergence-20270102.json). |
| Optional indexed controller | [720df6c: 3/3](https://github.com/harchuk/bloodk8s/actions/runs/53296934553), reduced 2+2 workload: both layouts 198→138 full payload reads, bounded owner proofs 12→12, mean reconciliation improved 29–32%. Default off. Larger workload and runtime HA remain unqualified. [Evidence](benchmarks/indexed-ordinary-linear-proof-720df6c.json). |

## Unclosed release gates

1. **Multi-VM runtime HA.** [Integrated two-VM acceptance](https://github.com/harchuk/bloodk8s/actions/runs/53296574597) failed initial readiness: both Linux guests enrolled but protected health Pods remained Pending; zero observed RunPodSandbox calls in that run. No cross-VM workload, service/DNS or failover acceptance followed. Read/lease contention remains a blocker; do not extend deadlines blindly. [Evidence](benchmarks/two-linux-vm-integrated-8740ea0-20270102.json).
2. **Host hard-power recovery.** [Direct CRI integrity test](https://github.com/harchuk/bloodk8s/actions/runs/53298852088) proved that a committed overlay pause executable changed from 735,760 bytes to zero after a real same-disk VM power cut despite valid OCI content. A fresh dedicated runtime with the supported image_pull_with_sync_fs setting then preserved all bytes and kept the direct sandbox Ready through a 30-second observation ([actual mitigation](https://github.com/harchuk/bloodk8s/actions/runs/53299508203)). This setting is **not integrated into main**. Whole-cluster recovery under actual workload, compatibility and remediation of previously damaged cache are still open. [Evidence](benchmarks/local-guarded-ipam-add-durability-20270102.json).
3. **Runtime/API availability under load.** Snapshot-v2 has intermittent observed transport/heartbeat recovery failures under background reconciler work; the tested denial/expiry checks remained fail-closed. The optional small ordinary-controller profile does not establish a large-load or HA service-level objective.
4. **Remaining production scope.** Full standard API/conformance, workload identity, large-scale performance, end-to-end availability, upgrade/operation qualifications are governed by the [roadmap](roadmap.md). Do not infer completion from an API-only or transport-only test.

## Preserved, not activated

| Work | State at pause |
|---|---|
| Fresh guarded runtime sync-fs profile and full host-power recovery fixture | [Archive source](https://github.com/harchuk/bloodk8s/tree/archive/20270102-host-power-recovery-wip) — incomplete review, pure tests only; no full KVM qualification or main merge. No existing-state repair is included. |
| Assignment LIST read reduction | [Candidate c96f770](https://github.com/harchuk/bloodk8s/actions/runs/53299703837): real both-layout exact 4→2 payload reads, unchanged state, two build and two rootful tests passed; four bound cases failed a malformed-request fixture before expiry/owner-loss qualification. Not merged. |
| Per-family controller measurements | [Candidate 478c106](https://github.com/harchuk/bloodk8s/actions/runs/53299091161): build succeeded; both real ladder jobs still running at checkpoint. No completed attribution, large-load claim or production optimization. |
| Guarded Pull transport | [Synthetic loopback fixture](https://github.com/harchuk/bloodk8s/actions/runs/53299849662): real sockets and 258/258 native tests, bounded ticket and pre-consume invalidation verified; not real etcd authority or an API route. [Evidence](benchmarks/guarded-pull-transport-20270102.md). |
| Split read/control pool prototype | [Archive source](https://github.com/harchuk/bloodk8s/tree/archive/20270102-split-pull-wip) — uncompiled source draft, no socket harness or activation. |

Resume only after the owner reopens development. Start with the unqualified
host recovery fixture and a measured, fail-closed solution to control-plane
queue contention; do not merge archive branches wholesale.
