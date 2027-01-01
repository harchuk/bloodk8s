# Validation evidence

Development date: 2027-01-01 (UTC). Linux amd64, Blood 0.0.29, clang 19.1.7.
All claims below distinguish native/protocol tests from real container execution.

| Evidence | Result |
| --- | --- |
| Native Blood compiler, dependencies locked to release | Pass |
| Native Blood control-plane build | Pass |
| Blood unit tests, including scheduler resource-fit property, store/controller, node/Service and watch suites | Pass (110 local native tests including scheduler, snapshot integrity, scoped auth, RBAC, admission, selectors, metrics and runtime status) |
| Go CRI transport compilation and protocol tests | 7 passed; Unix socket integration skipped in restricted executor (EPERM) |
| Network Python unit tests | 6 passed |
| Official checksum-verified CoreDNS 1.12.4 actual UDP DNS query and zone reload/deletion | Pass |
| Unmodified checksum-verified kubectl v1.30.0, actual loopback Blood HTTP server: nodes/namespaces, Deployment create (2 Pending Pods), scale (3 Pending Pods), Service expose/list, cascade delete; UID, replica count and ClusterIP continuity across API restart | Pass with runtime absent; no claim that Pods ran |
| Live HTTP watch from a persisted resourceVersion, concurrent namespace create/patch/delete while stream is open | Pass; ADDED/MODIFIED/DELETED with increasing revisions |
| Native OpenAPI v2 JSON/protobuf and v3 JSON, strict manifest creation and explain via real kubectl | Actual v3 explain trace, content-hash/refs and negotiation; v2 unknown fields rejected |
| TLS 1.3, pinned kubeconfig, bearer auth, negative cases and streaming watch | Pass locally; namespace reader isolation, but no complete Kubernetes RBAC API |
| Metrics aggregate state and snapshot corruption/missing-state protection | Pass locally; real kubectl scale/cleanup and restart/watch |
| Offline state recovery, reader policy preservation and live-backup refusal | Pass, 18 Python tests and genuine kubectl restored UID/RV |
| Strict server admission, denial of unsupported fields, scoped readers and reconciliation telemetry | Pass in real HTTPS kubectl integration |
| Dedicated containerd 2.4.2 CRI RuntimeReady/NetworkReady, Node Ready, CNI setup and CoreDNS smoke | Pass on Ubuntu runner; [CI 53123484887](https://github.com/harchuk/bloodk8s/actions/runs/53123484887) |
| Real containerd sandbox/image/container execution, IPs and logs; replacement, restart after process kill, 3 replicas and CPU/RAM rejection | Pass in [CI 53124934901](https://github.com/harchuk/bloodk8s/actions/runs/53124934901); the later HTTP probe failed, full suite pending |
| Native Endpoints/EndpointSlices | Actual kubectl read-only discovery/list/watch and cleanup API tests; actual Ready Pod IP/UID parity and selector removal/restore passed in CI 53129139498 |
| Native batch/v1 CronJobs | Actual UTC-minute schedule and generated native Job, no duplicate on restart, strict RBAC/validation/watch/GC; CRI execution gate pending |
| Native batch/v1 Jobs | Actual kubectl create/list/watch/scale pause-resume, UID ownership, durable state/GC and negative RBAC; actual runtime completion gate pending |
| Native ConfigMaps and configMapKeyRef | Real kubectl CRUD/watch/RBAC/immutable/restart passed; actual required/optional/empty env, namespace isolation, replacement container and cleanup passed in CI 53129139498 |
| Single-node placement | Native label/taint property tests and actual kubectl strict admission / host policy lifecycle pass; real CRI scheduling/taint/selector scenario passed in [CI 53127725476](https://github.com/harchuk/bloodk8s/actions/runs/53127725476); actual kernel cgroup enforces 500m CPU and 64Mi memory |
| Native client-side apply | Actual standard kubectl create/update/repeat/delete, live-only env preservation, stable generation, stale 409 and unsupported directive rejection |
| Deployment bounded SSA | Actual native TLS kubectl create/no-op, associative container membership/independent image/args, force/share/prune, immutable selector, unsupported spec, scale transfer and RBAC/create/restart; full workload SSA not claimed |
| ConfigMap-only server-side apply | Actual native TLS kubectl 1.30 full create/no-op, field ownership/conflict/force, shared/omitted pruning, Update transfer, invalid/immutable/RBAC rejection, durable restart conflict; 1.38 actual core SSA scenario passed; strict matrix expanded |
| Watch bookmarks and relist | Actual TLS initial ADDED before progress bookmarks, timeout, cancellation/reuse, 410 on compacted fixture and relist/reconnect passed |
| Strict DeleteOptions | Actual TLS kubectl stale UID/RV 409, malformed/unsupported options 422, no mutation; standard default/force delete works |
| Exact resource quantities | Native integer decimal digits/BinarySI/exponent, fractional-ceil and overflow tests; actual cgroup limits previously verified |
| Downgrade-resistant encrypted local snapshot | Actual TLS kubectl migration interrupted before/after publication, ConfigMap UID/RV/watch history preserved; restart/key rotation, tamper/wrong/missing key/plaintext downgrade refused; offline CMS backup/restore with independent recipient verified separately |
| Encrypted local backup/restore | Real independent CMS recipient, inner AEAD and logical validation, restored API object UID/RV/data/watch history and subsequent encrypted mutation; refuses running cluster, wrong recipient, corrupted outer/inner ciphertext and plaintext export |
| Typed gated protobuf requests | Actual TLS Secret wire/modern kubectl and DaemonSet/StatefulSet zero-default, nonzero/extra status and unknown nested rejection; disabled Secret/NP 404, positive guarded NetworkPolicy wire CI pending |
| Native authenticated encryption codec | Real separate-process synthetic Secret/journal ciphertext persistence, tamper/wrong key/context/mode and key rotation test; activated encrypted local storage now uses this codec |
| Secret API | Native TLS and kubectl encrypted local and actual three-member snapshot-v2/records-v1 CRUD/LIST/WATCH with plaintext denial, ciphertext-only records/history; explicit local RBAC, revocation, strict immutable and no unsupported workload consumption |
| Dedicated local PV/PVC | Actual native kubectl StorageClass/PVC/PV API, Pending when runtime unavailable, strict admission, in-use conflict and restart UID; actual filesystem ownership/symlink and exact CRI wire tests, privileged file persistence/read-only/Retain acceptance pending |
| StatefulSet ordinal PVC | Actual native TLS kubectl collision refusal, exact per-ordinal mounts, protected provenance, scoped RBAC/watch, immutable templates Retain policy, stable claim UID scale/restart/cascade; privileged persistence acceptance pending |
| Secret env consumers | Actual native TLS authorization, cross-namespace and provenance forgery refusal, controller propagation, revoked permission, no plaintext storage; Go actual CRI wire incl empty/binary rejection, stdin and redaction; privileged runtime E2E pending |
| Native StatefulSet | Native 123/123 isolated test suite; actual TLS kubectl verifies ordered/parallel, stable names and UIDs, scale, protected labels, watch and RBAC, deletion recovery and cascade; privileged CRI/hostname/DNS acceptance pending |
| Headless Service DNS | Real pinned CoreDNS A/SRV, distinct stable peer names, reload and departed peer NXDOMAIN; actual CRI hostname and peer traffic acceptance pending |
| Native DaemonSet | Actual TLS kubectl CRUD/watch/RBAC, node selector/taints, replacement UID, restart identity and cascade; unrelated Pod collision not adopted; privileged CRI acceptance passed in CI 53132639082 (real placement, replacement, NoSchedule and removal) |
| Runtime ownership fence | Kernel flock and real etcd compare guard; fresh lease check before CRI/CNI mutations, second-owner privileged refusal continued actual workload reconciliation in CI 53132639082 |
| Quarantined IP reuse | UID/sandbox/IP binding and conntrack orig/reply purge tests; actual privileged UDP direct/Service DNAT IP reuse passed in CI 53132639115 |
| Native log tail/timestamps | Go1.26 CRI physical log framing, bounded read, actual TLS options/OpenAPI and unavailable-runtime rejection; actual BusyBox CRI stdout/stderr, tail/timestamps and cleanup passed in CI 53132639082 |
| Kubectl maintained-version matrix | Real pinned v1.30.0, v1.36.8, v1.37.4 and v1.38.0 each 20/20 with strict typed protobuf transport, native auth/strict admission, rejected requests leave no objects; all four strict CI jobs passed [53133341046](https://github.com/harchuk/bloodk8s/actions/runs/53133341046) |
| Native optimistic update conflicts and current-revision LIST pagination | Real TLS kubectl JSON and Table chunking, expired/tampered cursors, exact revision and stale Scale/PUT/PATCH tests passed |
| Bounded structured API audit | Real mutation/denial, redaction, rollover and fail-closed permission checks passed in combined native TLS integration |
| Native Roles/RoleBindings, grants, revocation and namespace isolation | Pass via real TLS kubectl; cluster-wide RBAC remains unsupported |
| Native label selectors and LIST/WATCH entry/exit transitions | Pass via actual TLS kubectl integration and streaming watch |
| Offline authenticated encryption and recovery | 22 Python tests, including independent OpenSSL decryption, tamper and wrong-key rejection, pending TLS rotation refusal |
| Real etcd transport quorum test | Three etcd 3.6.18 members; independently rerun on local disposable loopback; mTLS, concurrent CAS, actual watch/compaction, leader kill, quorum loss and recovery passed ([CI 53127262815](https://github.com/harchuk/bloodk8s/actions/runs/53127262815)); transport verified independently |
| Real etcd scoped authentication | Three-member ACL test, cross-prefix range/write/watch and mixed transaction refusal; native scoped kubectl persistence and auth config loss fail-closed |
| Cross-cluster encrypted etcd escrow | Actual source and independent destination 3-member clusters in both layouts, source fully stopped during recovery, new etcd ID/keyring, exact current/deleted Secret/ConfigMap UID/RV/watch history, actual physical revision, writer fencing, authenticated CMS tamper/wrong recipient/duplicate/nonempty destination refusal and bounded-record oversized atomic refusal |
| Encrypted etcd snapshot-v2 and records-v1 | Actual 3-member etcd, native kubectl CRUD/watch/restart UID/RV, ciphertext-only objects/journal, wrong/missing key refusal, downgrade, tamper/cross-prefix rejection, escrowed keyring recovery on original cluster identity and offline rotation; no plaintext prefix migration |
| Lease-backed etcd writer | Actual native competing-process refusal, expiry/resume fenced, restart UID/RV, graceful revoke in snapshot/records modes; no runtime HA |
| Multi-node mesh transport | Real private Linux namespaces and WireGuard encrypted Pod traffic, handshake/counters, spoof denial, quarantine/recovery and stale generation rejection verified in CI 53136833608. Peer retirement exposed a link-down route-removal race; corrected exact route reread, full rerun required. Dynamic guarded CIDR proof and legacy isolation added, privileged acceptance pending. |
| Guarded runtime activation | Real dedicated containerd/CNI and HTTP direct/ClusterIP/DNS; missing guard receipt or bridge publication failure produces HTTP503 with allocated sandbox and no workload container; successful ACK permits start and network recovery ([CI 53133812439](https://github.com/harchuk/bloodk8s/actions/runs/53133812439)) |
| CNI veth anti-spoof guard | Real isolated CNI bridge guard passed [CI 53132639161](https://github.com/harchuk/bloodk8s/actions/runs/53132639161); no default activation |
| Guarded ingress NetworkPolicy API | Native planner/validation and actual unguarded discovery/OpenAPI/GET/POST/watch refusal; actual guarded runtime activation verified separately, full policy API dataplane enforcement CI pending |
| Native NetworkPolicy planner/transport | Native planner and quarantine lifecycle (fresh CRI UID/IP/sandbox, matching ACK) tests; 10 Python renderer cases; actual direct and Service DNAT bridge transport passed in [CI 53131176431](https://github.com/harchuk/bloodk8s/actions/runs/53131176431); no API/enforcement activation yet |
| Native optional etcd records-v1 | Actual kubectl CRUD/watch/restart/fencing, unchanged record revisions, independent 2048-event fixture with actual native RV2049/RV2050 atomic compaction/delete; bounded single writer |
| Native optional etcd snapshot-backed API | Actual kubectl CRUD/watch/restart, stale epoch rejection, committed lost acknowledgement fail-closed/recovery, quorum and configuration loss; bounded single-writer mode, not HA |
| Native SHA-256 snapshot migration and corruption protection | Actual SIGKILL/restart and backup/restore preserve UID and revision; reject altered payload and legacy downgrade |
| Restrictive workload securityContext | Native admission and real kubectl negative cases, CRI v1 wire mapping; actual kernel UID/GID, noNewPrivs, zero capabilities, seccomp and read-only rootfs passed in [CI 53129139498](https://github.com/harchuk/bloodk8s/actions/runs/53129139498) |
| TLS/native transport exhaustion limits | Real 24 TLS watch streams and 25th 429, other API available, slot released on disconnect; 413/431/414/415, stream and deadline tests pass |
| API-only benchmark | At b01b7d5, 100 mutations and 200 ordered watch deliveries, 10s mixed-read soak 1028 requests/s p95 7.17ms on measured host; not runtime/SLA |
| Named and administrator credential lifecycle | Real TLS old-token and watch revocation, expiry, scoped new credentials and offline admin rotation retain identities/state; full independent real TLS suite passed |
| TLS rotation | 5 real OpenSSL tests plus TLS kubectl trust transition; old pin rejected, UID and tokens preserved |
| Exec readiness/liveness probes | Native thresholds, timing, failure/unknown distinctions and real CRI ExecSync wire tests, actual kubectl strict admission; privileged containerd lifecycle E2E pending |
| Native mixed-container lifecycle | Unit checks distinguish Running vs Ready, terminal phases and Always/OnFailure/Never restart policy; actual running+terminal mixed state, both terminal Never, no recreation and sandbox cleanup passed in CI 53129139498 |
| CRI retry/deadline | Native retry/backoff, gRPC deadline cancellation, real unavailable-image Pending/backoff and sandbox cleanup passed in CI 53127022032 |
| Dedicated monitoring credential | Real TLS kubectl and HTTP, scope denial and revocation passed |
| Go dependency security | Upgraded Go 1.26.12, gRPC 1.83.2, x/net 0.64.0; actual govulncheck v1.11.0 source and both rebuilt binaries returned no findings (DB updated 2026-12-16); exact CI artifact gate passed in run 53131176460 |
| Release packaging | Two isolated fresh builds on one host produced identical archives, manifest and SBOM; actual official CycloneDX schema, trusted binary smoke passed. [CI 53127725409](https://github.com/harchuk/bloodk8s/actions/runs/53127725409) succeeded; no tagged release |
| Native component readiness | Real pinned TLS 503 on unavailable CRI/store, 401/403 scopes, process-only livez200; actual CoreDNS native UDP probe validates listener; healthy→DNS outage 503→recovery 200 and isolated image error readiness passed in [CI 53129361033](https://github.com/harchuk/bloodk8s/actions/runs/53129361033) |
| Systemd service templates | Unit syntax and real API-only readiness/liveness verified. [Packaged systemd CI 53129834580](https://github.com/harchuk/bloodk8s/actions/runs/53129834580) installed and started actual release, two nginx, Service DNS/HTTP, same runtime identities after API unit restart, cleanup passed; cold stop classification corrected; [CI 53131176460](https://github.com/harchuk/bloodk8s/actions/runs/53131176460) full cold start/stop, package/release scan and provenance attestation all passed |
| Explicit RollingUpdate 1/0 | Native controller, real API stalled-rollout tests and actual bounded-surge image replacement passed in CI 53127022032 |
| Prometheus operator alert rules | Upstream promtool 3.5.0; 8 alert rules and 10 simulated PromQL scenarios passed ([CI 53127021854](https://github.com/harchuk/bloodk8s/actions/runs/53127021854)) |
| Pod-to-Pod and ClusterIP routing | CI 53126422596 actual nginx access/error logs confirm requests arrive; nginx worker filesystem EACCES returns 403 even on loopback. Containerd v2.4.2 [overlay snapshotter](https://github.com/containerd/containerd/blob/v2.4.2/plugins/snapshots/overlay/overlay.go) creates its active fs with mode 0755 subject to inherited umask; prior 0077 could make rootfs inaccessible to non-root. Corrective containerd-only 0022 umask produced mode 0755 root and successful default nginx loopback marker in CI 53127262803, actual HTTP 200 and exact marker in [CI 53127022032](https://github.com/harchuk/bloodk8s/actions/runs/53127022032); assertion also captured wget stderr through crictl, corrected separately. [CI 53127587931](https://github.com/harchuk/bloodk8s/actions/runs/53127587931) confirms Pod-to-Pod HTTP, ClusterIP, DNS resolution and HTTP by name, forced DNAT repair, restart with all Pod UIDs preserved, scale-down and cleanup. Negative DNS authoritative NXDOMAIN, probe cleanup passed in CI 53129139498; final additional CNI file-leak check used the wrong dataDir, corrected separately |
| Full privileged single-node E2E on fresh Ubuntu Linux amd64 runner | **Passed for 5e01176** in [CI 53132639082](https://github.com/harchuk/bloodk8s/actions/runs/53132639082): runtime daemon pause publishes Node NotReady and Pod Unknown, recovery, actual CNI IP allocation cleanup and all required lifecycle/network scenarios. Expanded 3524f95 probes, headless and guarded acceptance running separately. |

The development executor has no containerd socket, CAP_NET_ADMIN or permission
for Unix-socket/netlink operations needed by containerd/CNI. Do not interpret
the successful API smoke, unit tests or DNS-only demonstration as a completed release gate.

Run `scripts/test.sh`, the unprivileged integration scripts and
`tests/e2e/run.sh` on the dedicated fresh CI runner. The E2E must pass real
CRI/container status, logs, pod replacement/restart, scaling, ClusterIP,
DNS, persistence and cleanup before announcing a working release.
