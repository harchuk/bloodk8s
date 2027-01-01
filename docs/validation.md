# Validation evidence

Development date: 2027-01-01 (UTC). Linux amd64, Blood 0.0.29, clang 19.1.7.
All claims below distinguish native/protocol tests from real container execution.

| Evidence | Result |
| --- | --- |
| Native Blood compiler, dependencies locked to release | Pass |
| Native Blood control-plane build | Pass |
| Blood unit tests, including scheduler resource-fit property, store/controller, node/Service and watch suites | Pass (38 local tests including scheduler, snapshot integrity, scoped auth, admission and metrics) |
| Go CRI transport compilation and protocol tests | 7 passed; Unix socket integration skipped in restricted executor (EPERM) |
| Network Python unit tests | 5 passed |
| Official checksum-verified CoreDNS 1.12.4 actual UDP DNS query and zone reload/deletion | Pass |
| Unmodified checksum-verified kubectl v1.30.0, actual loopback Blood HTTP server: nodes/namespaces, Deployment create (2 Pending Pods), scale (3 Pending Pods), Service expose/list, cascade delete; UID, replica count and ClusterIP continuity across API restart | Pass with runtime absent; no claim that Pods ran |
| Live HTTP watch from a persisted resourceVersion, concurrent namespace create/patch/delete while stream is open | Pass; ADDED/MODIFIED/DELETED with increasing revisions |
| Native OpenAPI v2 JSON/protobuf, strict manifest creation and explain via real kubectl | Pass locally, unknown fields rejected |
| TLS 1.3, pinned kubeconfig, bearer auth, negative cases and streaming watch | Pass locally; namespace reader isolation, but no complete Kubernetes RBAC API |
| Metrics aggregate state and snapshot corruption/missing-state protection | Pass locally; real kubectl scale/cleanup and restart/watch |
| Offline state recovery, reader policy preservation and live-backup refusal | Pass, 12 Python tests and genuine kubectl restored UID/RV |
| Strict server admission, denial of unsupported fields, scoped readers and reconciliation telemetry | Pass in real HTTPS kubectl integration |
| Dedicated containerd 2.4.2 CRI RuntimeReady/NetworkReady, Node Ready, CNI setup and CoreDNS smoke | Pass on Ubuntu runner; [CI 53123484887](https://github.com/harchuk/bloodk8s/actions/runs/53123484887) |
| Real containerd sandbox/image/container execution, restarts, Pod-to-Pod and ClusterIP forwarding | Full acceptance pending; no passing end-to-end run recorded in this evidence snapshot |
| Full privileged single-node E2E on fresh Ubuntu Linux amd64 runner | **Pending** |

The development executor has no containerd socket, CAP_NET_ADMIN or permission
for Unix-socket/netlink operations needed by containerd/CNI. Do not interpret
the successful API smoke, unit tests or DNS-only demonstration as a completed release gate.

Run `scripts/test.sh`, the unprivileged integration scripts and
`tests/e2e/run.sh` on the dedicated fresh CI runner. The E2E must pass real
CRI/container status, logs, pod replacement/restart, scaling, ClusterIP,
DNS, persistence and cleanup before announcing a working release.
