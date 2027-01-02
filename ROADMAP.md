# Production readiness roadmap

Goal: a secure, reliable, independently implemented Kubernetes-compatible
orchestrator in Blood, with reproducible release evidence. The release gates
below are ordered by dependencies and risk; independent work can proceed in
parallel. A checkbox denotes verified evidence, not simply merged code.

## HA critical path (current release priority)

The availability goal includes the control plane and actual node agents, not
merely an etcd quorum. Workstreams proceed in parallel with strict gates:

- [x] Real three-member etcd transport/quorum, authenticated storage, epoch
  fencing, encrypted snapshots/records and independent cross-cluster DR; explicit
  idle lease heartbeat with every read still verifying linearizable epoch/lease.
- [x] Active/passive API-only control-plane election, exact active-only readiness,
  real leader SIGKILL and transport partition/heal, stable resource UID/RV/watch,
  former writer and stale restart fencing, shared client policy (both encrypted
  etcd layouts, four actual local three-member scenarios and CI 53139851567 all four matrix jobs passed).
- [x] Actual records-v1 committed-but-unacknowledged mutation HA test: exact
  object/journal commit, lost response, old writer fenced, one recovered
  ambiguous object, retry conflict, no acknowledged loss/duplicate.
- [x] Durable shared-auth policy digest, atomic fresh initialization and
  offline migration of both encrypted formats: actual mismatch refusal,
  complete prior vector unchanged, exact-policy replica takeover.
- [x] Real combined HAProxy plus two native Blood control planes with three
  authenticated encrypted records-v1 etcd members: stable kubeconfig, actual
  mTLS session continuity, SIGKILL, native stale fencing, no acknowledged loss.
- [x] Coordinated offline shared-auth policy rotation in both encrypted
  formats, actual committed policy CAS ACK loss/resume, TLS/API/backup pending
  guards, old client/candidate denial, exact UID/RV/watch and escrow recovery.
- [x] Immutable fresh HA runtime policy binding on both encrypted layouts:
  actual drifted/older candidate refusal, acknowledged UID/RV/watch continuity,
  same-value ABA in the real renewal gap, foreign-root lease fencing, and
  genuine legacy transport-history refusal. Isolated policy-only acceptance;
  separate actual worker readiness/VM gates and versioned migration remain.
- [ ] Combined snapshot-v2 LB CI, snapshot-v2 ambiguous ACK, repeated multi-host load tests.
  No standby or stale runtime mutations; no same-node runtime takeover claim.
- [x] Dedicated node-agent CA, enrollment and scoped mTLS identity, durable
  registration/session epoch and heartbeat sequence, replay and cross-node
  denial; actual two-cert TLS.
- [x] Assigned-workload identity projection and fenced Pending/Unknown reports,
  exact UID/RV/epoch/sequence, actual two-cert isolation and restart. No private PodSpec or secret data.
- [x] Separate native worker heartbeat, actual procfs and CRI Status, persisted session/retry, mTLS transport and packaged worker. Observations are not scheduling readiness.
- [ ] Authenticated worker runtime observations and genuine node readiness,
  executable workload delivery and fenced runtime mutations.
- [ ] Multi-node scheduling with real registered node capacity, taints,
  selectors, reservations, deterministic placement and isolated binding/status.
- [x] Native monotonic node CIDR ledger and WireGuard mesh transport isolated; real encrypted cross-node private namespace traffic, anti-spoof, retirement, and dynamic CNI guard CI 53137107419 / 53137107379. Durable ledger CAS against exact node identity and global revision; not whole-cluster activation.
- [x] Actual isolated cross-node ClusterIP with preserved source address and pinned CoreDNS A/SRV, stale generation/expiry quarantine and deletion (CI 53138416207); independent mesh authorization/ACK protocol with native two-cert TLS. No workload activation.
- [ ] Actual separate node agents and multi-node CNI/Service/DNS, partition
  and IP ownership/fencing safety; workload recovery after node loss.
- [ ] Real multi-machine end-to-end, repeated leader/etcd/node failures under
  load, compare with upstream Kubernetes on identical workloads, publish tested
  availability/performance limits, operator runbooks and release artifacts.

## P0 — Reliable single-node cluster

- [x] Pin and checksum Blood v0.0.29; verify native execution and the required
  filesystem, process, JSON and TCP capabilities.
- [x] Build the Blood control plane and narrow CRI transport; pass the unit
  and protocol suite and real kubectl API/watch/persistence integration.
- [x] Verify dedicated containerd 2.4.2 CRI v1 readiness, CNI preparation,
  actual CoreDNS and Node Ready on Ubuntu CI.
- [x] Create a Deployment with two real nginx containers; Pod IPs and Running
  status match CRI; kubectl logs read actual output on Ubuntu CI.
- [x] Verify deleted Pod replacement, restartPolicy behavior, CPU/RAM
  admission and replica scale-up against the actual runtime.
- [x] Verify actual replica scale-down, removed Service DNAT endpoint and Deployment runtime cleanup.
- [x] Verify final probe sandbox/container reclamation.
- [x] Actual dedicated CNI IPAM allocation files reclaimed (CI 53132639082).
- [x] Actual Pod-to-Pod and ClusterIP HTTP, Service DNS and host-rule drift repair passed.
- [x] Actual negative DNS after Service removal (authoritative NXDOMAIN), probe cleanup.
- [x] Restart the control plane with real workloads; preserve resource UIDs and Service/DNS functionality.
- [ ] Actual runtime recovery through forced process kill and orphan/IP leak checks.
- [x] Verify deletion of Deployment-owned real sandboxes, containers, Pods and ReplicaSets; unrelated probe survives.
- [x] Final CNI allocation leak assertion passed (CI 53132639082); expanded failures remain separate gates.
- [x] Actual absent-image failure preserves Pending, backs off, reports error and reclaims sandbox; healthy Pods remain Running.
- [x] Actual CoreDNS outage/recovery and owned DNAT drift failure injection.
- [x] Actual inaccessible CRI pause/recovery and guarded network application refusal/recovery (CI 53132639082 and 53133812439). Additional host crash and multi-node recovery remain gates.

**Gate:** all required E2E steps run and pass on an unmodified kubectl client
and real CRI/CNI infrastructure. Link logs and the tested commit in
[validation evidence](docs/validation.md). No mocks or skipped runtime checks
substitute for the actual acceptance run.

## P1 — Secure API and host boundary

- [x] Local TLS 1.3 transport with pinned certificate and private administrator token; real HTTPS kubectl, rejection of missing/wrong/duplicate auth and streaming watch tested locally.

- [x] Offline pinned TLS certificate rotation, expiry check and crash-resume; real old/new kubeconfig trust transition.
- [ ] HTTPS listener with explicit bind configuration, CA lifecycle and a kubeconfig that verifies cluster CA; no insecure public listener.
- [x] Named user/automation/monitoring credential rotation, expiry, revocation of existing watch streams, offline admin rotation.
- [ ] Authenticated node identities, short-lived service-account token issuance, full RBAC and central identity integration.
- [x] Dedicated revocable metrics-only credential, no access to Kubernetes API resources.
- [x] Local independently revocable namespace reader credentials; real TLS kubectl get/list/watch isolation and denied writes verified.
- [x] Namespaced Roles and RoleBindings with exact group/resource/verb authorization; real kubectl grants, revocation and denial tested.
- [ ] Complete Kubernetes RBAC: cluster roles/bindings, subjects, wildcards,
  scoped logs, exec and subresources; deny by default.
- [x] Strict server-side admission for supported fields, immutable fields, resource quantities and ports; negative API tests pass even with client validation disabled.
- [x] Native restrictive securityContext mapping: explicit nonroot UID/GID, noNewPrivs, read-only rootfs, drop ALL and RuntimeDefault seccomp; actual API/wire tests.
- [x] Actual kernel UID/GID, noNewPrivs, all capabilities dropped, seccomp filter and read-only root filesystem.
- [ ] Nonroot defaults, service-account tokens, image trust and expanded constrained workload policies.
- [x] Bounded durable structured mutation and denial audit with redaction, mode validation and fail-closed mutation guard.
- [x] Native AES-256-GCM authenticated encryption codec, private key provisioning/rotation, tamper and wrong-key restart fixture.
- [x] Downgrade-resistant encrypted local snapshot v3 with offline activation/migration, actual API/UID/RV/watch continuity, wrong key/tamper/downgrade refusal.
- [x] Independent encrypted local CMS backup/restore with native AEAD verification, real restored API identity/revision/watch, wrong recipient/tamper refusal.
- [x] Explicit encrypted etcd snapshot-v2 and records-v1 with authenticated per-key data/journal envelopes; actual 3-member create/watch/restart, escrow recovery, rotation and downgrade/tamper refusal.
- [x] Opaque Secret API gated by encrypted storage, actual local and both remote layout CRUD/watch/RBAC/immutability and plaintext refusal tests.
- [x] Independent authenticated CMS remote escrow and recovery across distinct real etcd cluster IDs/keyrings; preserves current and retained Secret history; bounded atomic records restore.
- [ ] Least-privilege node process and restricted CRI/storage sockets.
- [x] Bounded TLS/native request size, active connections, body and watch limits; real 24-stream saturation and recovery.
- [ ] Per-principal rate controls and broader untrusted-input/load/fuzz validation.

**Gate:** negative E2E tests prove authentication/authorization isolation,
including namespaced resources, logs and watches; certificate rotation and
expiry are tested; secret and token values never appear in diagnostics.
Publish threat model and remediation process. No external API exposure before
this gate passes.

## P2 — API and workload interoperability

- [x] OpenAPI v2 JSON and protobuf for the supported subset; standard kubectl manifest creation and explain validated locally.
- [x] OpenAPI v3 JSON discovery and per-group hashed schemas; actual kubectl explain through v3.
- [x] Exact decimal/binary/exponent resource quantity conversion with conservative integer accounting and input bounds.
- [ ] Comprehensive status/error contracts, defaulting and OpenAPI v3 protobuf.
- [x] Native LIST/WATCH label and field filtering with selector transitions and malformed input rejection.
- [x] Consistent current-revision pagination with signed continuation, expiration and real kubectl 409 conflict checks.
- [x] Truthful watch bookmarks, explicit timeout, cancellation and 410/relist behavior through actual TLS streaming.
- [ ] Expanded historical revision replay and scalable watch fan-out.
- [x] Real kubectl client-side apply with supported keyed strategic merge patch, stable generation and explicit directive rejection.
- [x] Strict DeleteOptions, stale UID/resourceVersion protection and explicit unsupported grace/orphan/foreground rejection.
- [x] ConfigMap-only server-side apply with durable field ownership, conflicts/force, shared ownership and deletion/pruning; actual kubectl 1.30 and 1.38.
- [x] Bounded Deployment SSA for associative container membership, typed fields, conflicts, force and scale ownership, actual kubectl TLS/restart; rejects unsupported live fields.
- [x] Bounded Service SSA with atomic selector, associative port/protocol ownership, immutable allocated/headless VIP, exact snapshot admission/RBAC/CAS and restart; actual kubectl v1.30 TLS and checksum-pinned Helm client-template GitOps smoke passed. Actual rootful SSA-driven endpoint and TCP ClusterIP HTTP traffic withdrawal/restoration with unchanged VIP passed CI 53276752677/job 164990856783; full TLS API/restart job 164990856906 passed.
- [ ] Wider server-side apply (remaining workload/list semantics), finalizers/deletion propagation,
  remaining multi-container semantics and termination grace periods.
- [x] Explicit Deployment RollingUpdate subset (one surge, zero unavailable); native, real API and actual containerd rollout tests passed.
- [x] Namespaced text ConfigMaps CRUD/watch, immutable and RBAC; native required/optional env key resolution.
- [x] Native batch/v1 Jobs with bounded completion/parallelism, retries and durable terminal accounting; real kubectl API tests.
- [x] Native batch/v1 CronJobs, bounded numeric UTC schedules and actual wall-clock launch/restart/RBAC tests.
- [x] Native single-node DaemonSets, strict placement and recreate update, real TLS kubectl CRUD/watch/RBAC/UID persistence. Privileged runtime acceptance passed CI 53132639082.
- [x] Headless Service selection, IPv4 A/SRV and stable explicit peer DNS, actual CoreDNS wire/reload tested; runtime hostname/traffic acceptance pending.
- [x] Native StatefulSet ordinal and stable headless identity subset, OrderedReady/Parallel, RollingUpdate/OnDelete, scale and restart persistence, actual TLS kubectl; privileged CRI/DNS acceptance pending.
- [x] Native Retain-only local PV/PVC lifecycle, storage class, dedicated filesystem provisioning, safe CRI mount reference; actual native API and filesystem/CRI wire tests passed, privileged persistence acceptance pending.
- [x] Retained per-ordinal StatefulSet volumeClaimTemplates, immutable slot ownership, real TLS kubectl scale/restart/deletion and scoped PVC RBAC; privileged persistence acceptance pending.
- [x] Authorized required Secret env refs, server-owned provenance, runtime revalidation, CRI stdin and redacted errors; actual native TLS + Go wire, privileged E2E pending.
- [ ] Complete Deployment rollout/rollback, remaining StatefulSet volume semantics, additional Secret consumers, service accounts,
  volumes and supported storage lifecycle.
- [x] Strict Kubernetes protobuf request transport via official pinned API serializers; real TLS native admission remains authoritative.
- [x] Actual checksum-pinned kubectl matrix: 1.30/1.36/1.37/1.38 each 20/20; full strict CI matrix passed 53133341046. Expanded strict matrix including Service SSA and unsupported Job Apply denial passed 22/22 for each in 53277334153.
- [ ] Helm/GitOps and wider client library compatibility.
- [ ] Evaluate CRDs and admission extension mechanisms after the core API
  and security invariants are stable.

**Gate:** execute documented create/apply/patch/get/watch/delete workflows
and rolling updates with supported clients; test conflicts and invalid
inputs against the declared contract. Publish the supported objects,
operations and versions; do not claim untested Kubernetes conformance.

## P2 — Scheduling, reconciliation and runtime fidelity

- [x] Native single-node nodeSelector and NoSchedule taint/toleration matching, fail-closed node policy and real admission tests.
- [x] CPU/memory request fit and actual kernel cgroup resource-limit enforcement.
- [ ] QoS, node reservations, topology, affinity and bin-packing policies.
- [x] Bounded CRI request deadlines and process-local sandbox/container creation backoff.
- [ ] Native worker queues, per-object coordination and idempotent ownership;
  cancel obsolete tasks and bound concurrent work.
- [x] Native log query validation, bounded CRI tail and RFC3339Nano timestamps; real TLS API/wire tests.
- [ ] Runtime lifecycle for all supported workload specifications, graceful
  shutdown, remaining probe types, image caching/GC, eviction and disk pressure.
- [x] Bounded exec readiness/liveness semantics, native tests and genuine CRI wire test; actual runtime acceptance pending.
- [ ] Formalize lifecycle, resource accounting and ownership invariants in
  executable property and state-transition tests; verify crash windows and
  stale/duplicate events rather than assuming typed effects prove correctness.

**Gate:** workload identity and capacity accounting remain correct through
concurrent scheduling, repeated failures and reconciliation; actual status
must be derived from runtime observations. No resource leaks on replacement,
scale-down, eviction or deletion.

## P3 — Durable cluster state and HA

- [x] Fail closed on missing initialized snapshots, malformed state and invalid watch revisions; native/API restart checks passed locally.

- [x] Versioned native SHA-256 snapshot format, atomic publication, legacy migration and crash/restart/corruption checks.
- [ ] Quorum storage consistency, revisions, compaction and recovery contract.
- [x] Real three-member etcd transport feasibility: mTLS, transactional CAS, watch/compaction, leader failure and quorum recovery.
- [x] Optional real etcd snapshot CAS backend: native logical revision/watch, writer fencing, lost-ACK fail-closed recovery, no local fallback.
- [x] Actual etcd server-side per-prefix ACL isolation over mTLS and private credentials; denied cross-prefix operations and real native API integration.
- [x] Optional etcd records-v1: per-object/journal/logical revision CAS, real 2048-event compaction and fencing.
- [ ] Indexed and paged quorum reads, scalable multi-writer transactions and expanded history.
- [x] Lease-backed single storage writer, actual competitor refusal, lease expiry, stale-process fencing and graceful revoke in both etcd modes.
- [ ] Separate replicated API servers, node agents, runtime fencing, authenticated registration and heartbeat; no automatic takeover yet.
- [x] Offline local control-plane backup/restore, verified native API object recovery.
- [x] Authenticated encrypted offline backup with independent OpenSSL recovery and tamper rejection.
- [x] Dedicated host runtime ownership lock and fresh per-mutation lease fence, verified lock and etcd tests; privileged competing-runtime refusal verified CI 53132639082.
- [x] Bounded atomic write-fenced point-in-time remote backup/recovery across actual independent etcd cluster identities.
- [ ] Unbounded/history-scale restore strategy, storage schema migrations and persistent volume recovery.
- [ ] Add safe rolling updates and mixed-version compatibility policy;
  preserve workload identity during member and leader replacement.

**Gate:** demonstrate at least a three-member control plane; one member or
leader can fail without losing acknowledged writes or allowing two active
leaders. Exercise backup/restore, power loss and network partitions. Define
and measure recovery-time and recovery-point objectives.

## P3 — Multi-node networking and storage

- [ ] Node network allocation, interoperable CNI lifecycle and safe IPAM
  across nodes; validate address conflicts and reclaim allocations on failure.
- [x] Durable native read-only Endpoints and discovery/v1 EndpointSlice views from real ready Pod selectors; actual API/watch tests.
- [x] Native ingress-only NetworkPolicy planner, live CRI identity/quarantine publication gate model and explicit bridge filtering transport.
- [x] Native fresh-CRI quarantine ACK model and isolated per-veth anti-spoof/IPv6 guard mechanism tested on actual Linux CNI bridge (CI 53132639161); not default active CNI.
- [x] UID/sandbox/IP-bound quarantine and guarded conntrack cleanup before IP reuse, native and renderer tests, plus privileged UDP direct/Service DNAT IP-reuse transport (CI 53132639115).
- [x] Guarded runtime connects quarantine to native Pod create/start in explicitly enabled fresh installation; actual guarded CRI, receipt loss, bridge publication failure and recovery passed CI 53133812439.
- [x] Guarded ingress-only NetworkPolicy API with admission, RBAC/watch and hidden unguarded discovery; actual unguarded refusal verified.
- [x] Actual guarded ingress NetworkPolicy API and dataplane E2E (CI 53137440772, guarded-runtime): default deny, additive/cross-namespace, direct/ClusterIP and exact watch.
- [x] Actual dual-direction NetworkPolicy transport (CI 53138416190): ingress/egress, direct/post-DNAT, conntrack identity, external wildcard.
- [x] Full privileged guarded single-node egress API and guard-loss/recovery acceptance (CI 53138416243, guarded-runtime).
- [ ] Additional selectors, multi-node policy and scale.
- [ ] Service types, ingress/gateway integration, external load balancing,
  secure node-to-node communication and egress controls.
- [ ] PersistentVolume, PersistentVolumeClaim, StorageClass and a narrow CSI
  integration; test attach/detach, data persistence and reclaim semantics.

**Gate:** multi-node cross-network traffic, failover, address reuse, policy
isolation and persistent storage survive node and network faults. Test
multiple supported CNI/storage integrations without embedding another
orchestrator.

## P4 — Operations, release engineering and performance

- [x] Native Prometheus aggregate state endpoint; actual kubectl metrics verified for scaled and deleted workloads.
- [x] Reconciliation freshness and bounded component error metrics with structured logs.

- [x] Prometheus alert rules, secure scrape example and operator runbook with 10 PromQL scenarios checked by promtool.
- [x] Native component-aware readiness, actual bounded CoreDNS probe and store/cycle/dataplane freshness, process-only liveness.
- [x] Bounded native API/TLS request latency and reconciliation histograms, real promtool exposition lint, Grafana dashboard, 19,866 real request benchmark observations.
- [ ] Real queue depth once asynchronous queues exist, trace context and resource pressure metrics.
- [x] Pinned release-candidate packaging, normalized archives, SHA-256, CycloneDX SBOM and same-host byte reproducibility.
- [x] Supported Go 1.26.12 and updated gRPC/x/net; actual source and both rebuilt binary govulncheck scans clean at recorded database revision.
- [x] Exact CI release-candidate vulnerability scan and GitHub OIDC provenance attestation (run 53131176460).
- [ ] Signed stable release policy, cross-host reproducibility and Blood/runtime audit.
- [x] Foreground supervised systemd units with runtime, DNS and API readiness; verified unit syntax and real API health checks.
- [x] Real packaged systemd acceptance on fresh Ubuntu amd64: containerd/DNS startup, identity-preserving API restart, cleanup, cold target restart and stop (CI 53131176460).
- [ ] Supported Linux/runtime version matrix and upgrade/rollback/uninstall results.
- [ ] CI gates: unit/property tests, real protocol integration, privileged
  single- and multi-node E2E, failure/chaos suites, security checks and
  release regression tests; no test disabling to produce a green release.
- [x] Repeatable API-only throughput/latency, watch fan-out and RSS/snapshot measurements with actual native process.
- [ ] Define and measure workload scale, scheduling latency, API throughput,
  watch fan-out, reconciliation latency and memory use; soak-test with
  simultaneous deployments, failures and upgrades.
- [ ] Publish operator runbooks, known limitations, support matrix,
  vulnerability disclosure rules and reproducible release evidence.

**Production release gate:** all applicable gates above are green on a
supported clean environment, the threat model and operational recovery
procedures have been reviewed, and the compatibility and performance claims
are backed by reproducible results. Maintain the pinned Blood compiler until
an intentional, tested upgrade; do not claim formal verification or security
properties beyond demonstrated evidence.
