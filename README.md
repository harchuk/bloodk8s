# bloodk8s

An independent Kubernetes-compatible container orchestrator written in [Blood](https://github.com/anomalyco/blood). The control plane is built from scratch; it does not embed Kubernetes, K3s or another orchestrator.

[Documentation & operator manual](https://bloodk8s.readthedocs.io/en/latest/) · [Roadmap](ROADMAP.md) · [CI](https://github.com/harchuk/bloodk8s/actions)

**Release status (2027-01-02):** development is paused. The current source is not qualified for production; see the [frozen development checkpoint](docs/development-status.md) for verified functionality, actual failures and remaining release gates. The current single-node implementation has verified native compilation, kubectl discovery/CRUD/scale, live watch, and persistent API state on Linux amd64. CI has also verified actual containerd CRI readiness and CoreDNS on a dedicated runner. Full container lifecycle and networking acceptance results are tracked in [validation evidence](docs/validation.md). The production release gates are in [ROADMAP.md](ROADMAP.md).

## Scope

The tested single-node implementation includes Kubernetes core, apps and batch API subsets, durable local and authenticated etcd storage, replica reconciliation, CPU/RAM-aware scheduling, CRI lifecycle management, CNI networking and ClusterIP/DNS. The separately packaged native worker now authenticates with per-node mTLS and inspects scoped runtime assignments; real multi-node transport and service/DNS prerequisites are tested independently, with remote container execution and scheduling still gated. The target is reliable operation across multiple production nodes, with secure access, durable state and Kubernetes interoperability. Compatibility is currently limited to the documented and tested API operations; no Kubernetes conformance certification is claimed.

## Quick start

Use a **disposable Linux amd64 VM** with root access, cgroups, internet access, unused loopback ports 8080 and 6443, and no conflicting routes for `10.244.0.0/24` and `10.96.0.0/24`. Do not run this on a production machine or a shared Kubernetes node: the runtime setup changes networking and starts privileged daemons.

Install prerequisites (Ubuntu 24.04 is the CI target; Go 1.26.12 must be available on PATH):

```sh
sudo apt-get update
sudo apt-get install -y clang lld curl ca-certificates git openssl
git clone https://github.com/harchuk/bloodk8s.git
cd bloodk8s
bash scripts/install-blood.sh
export BLOOD_TOOLCHAIN=local
bash scripts/build.sh
bash scripts/test.sh
sudo bash scripts/setup-runtime.sh
```

In one terminal, start the control plane:

```sh
sudo bash scripts/run.sh
```

In a second terminal, create a dedicated kubeconfig. Use this kubeconfig only for the dedicated bloodk8s instance.

```sh
umask 077
sudo bash scripts/kubeconfig.sh > ./kubeconfig
export KUBECONFIG="$PWD/kubeconfig"
kubectl version --client
kubectl get nodes
kubectl get namespaces
```

The target acceptance sequence, once the server is available, is:

```sh
kubectl create deployment nginx --image=nginx --replicas=2
kubectl get pods
kubectl logs deployment/nginx
kubectl scale deployment nginx --replicas=3
kubectl expose deployment nginx --port=80
kubectl get services
kubectl delete deployment nginx
```

Use kubectl v1.30.0 as the compatibility baseline; maintained clients v1.36.8, v1.37.4 and v1.38.0 also pass the documented strict API subset. OpenAPI v2 JSON/protobuf and v3 JSON schemas describe supported resources; standard kubectl manifest creation and explain use them. Server admission remains authoritative; bounded Server-Side Apply and managed fields are supported for text ConfigMaps, a bounded Deployment subset and [Services](docs/client-side-apply.md#bounded-service-server-side-apply). The Service profile passed actual strict kubectl v1.30/v1.36/v1.37/v1.38 API tests (22/22 each), with additional v1.30 TLS/restart coverage and actual rootful ClusterIP HTTP/endpoint withdrawal and restoration; broader workload SSA remains pending. The client API uses TLS 1.3 at `https://127.0.0.1:6443` with a pinned certificate and private administrator/namespace-reader bearer credentials. The native Blood backend on loopback port 8080 also requires the token. Full Kubernetes RBAC API and production PKI remain release gates; keep both ports isolated. See [local API authentication](docs/local-auth.md).

Stop the foreground control plane with Ctrl-C, then run:

```sh
sudo bash scripts/setup-runtime.sh stop
```

Persistent cluster data lives in `/var/lib/bloodk8s`; stopping is not a reset.

## Testing

```sh
bash scripts/test.sh                 # native/unit and adapter tests
sudo bash scripts/setup-runtime.sh
sudo env BLOODK8S_E2E_DISPOSABLE=1 bash tests/e2e/run.sh
sudo bash scripts/setup-runtime.sh stop
```

The end-to-end suite runs real containers and explicitly fails when required
runtime/network functionality is absent. The CI workflow builds once and independently verifies the exact same binaries in fresh API-only, etcd and privileged runtime jobs. The CI workflow builds the pinned
compiler target, tests code and runs the privileged suite on a fresh Ubuntu
runner. See [E2E setup](tests/e2e/README.md) for diagnostics and restrictions.
A populated suite or an in-memory protocol test does not by itself establish
successful cluster operation.

## Design and participation

- [Architecture](ARCHITECTURE.md)
- [Roadmap and release gate](ROADMAP.md)
- [Compiler evidence](docs/compiler.md)
- [Validation evidence and outstanding E2E gates](docs/validation.md)
- [API contract](docs/kubectl-contract.md)
- [Pod logs and supported options](docs/pod-logs.md)
- [Exec readiness and liveness probes](docs/exec-probes.md)
- [Actual kubectl compatibility matrix](docs/kubectl-matrix.md)
- [Kubernetes protobuf request transport](docs/protobuf-transport.md)
- [OpenAPI v2/v3 compatibility](docs/openapi.md)
- [Capability-gated schemas](docs/openapi-gates.md)
- [Deployment rolling updates](docs/rolling-update.md)
- [Batch Jobs and completion semantics](docs/jobs.md)
- [CronJobs and schedule semantics](docs/cronjobs.md)
- [DaemonSets and node placement](docs/daemonsets.md)
- [StatefulSets and stable identity](docs/statefulsets.md)
- [ConfigMaps and container environment](docs/configmaps.md)
- [Secrets and encrypted state](docs/secrets.md)
- [Service Endpoints and EndpointSlices](docs/endpoints.md)
- [Headless Services](docs/headless-services.md)
- [Node labels, selectors and NoSchedule placement](docs/node-placement.md)
- [Live watch semantics](docs/watch.md)
- [Offline state backup and recovery](docs/state-recovery.md)
- [Checksummed snapshot format](docs/snapshot-format.md)
- [Authenticated encryption codec and key lifecycle](docs/storage-encryption.md)
- [Storage and HA design](docs/storage-design.md)
- [Retained local PV/PVC storage](docs/local-volumes.md)
- [Verified etcd transport](adapter/etcd/README.md)
- [Optional etcd-backed snapshot store](docs/etcd-snapshot-store.md)
- [Optional etcd per-record storage](docs/etcd-records-store.md)
- [Lease-backed etcd writer ownership](docs/etcd-writer-lease.md)
- [Active/passive API-only control plane](docs/control-plane-ha.md)
- [Optional indexed ordinary HA controller profile (default off; reduced-workload evidence only)](docs/indexed-ordinary-controller-candidate.md)
- [Independent encrypted etcd recovery](docs/etcd-recovery.md)
- [Dedicated host runtime ownership](docs/runtime-owner.md)
- [Network policy planner and transport design](docs/network-policy-design.md)
- [Guarded ingress NetworkPolicy API](docs/network-policy-api.md)
- [CNI veth identity and anti-spoof guard](docs/cni-veth-guard.md)
- [Guarded runtime](docs/guarded-runtime.md)
- [Guarded activation](docs/guarded-activation.md)
- [Guarded IP reuse](docs/network-ip-reuse.md)
- [Metrics](docs/metrics.md)
- [Component health and readiness](docs/readiness.md)
- [Monitoring and alerting](monitoring/README.md)
- [Systemd installation and operations](docs/systemd-operations.md)
- [Release candidate packaging, checksums and SBOM](docs/release-packaging.md)
- [Dependency security and provenance](docs/supply-chain.md)
- [Local TLS, credential rotation and expiry](docs/local-auth.md)
- [Dedicated node mTLS identity](docs/node-identity.md)
- [Node-scoped workload protocol](docs/node-workloads.md)
- [Bounded API audit trail](docs/audit.md)
- [Transport limits](docs/transport-limits.md)
- [Restrictive workload security contexts](docs/workload-security.md)
- [Real API benchmark](docs/api-benchmark.md)
- [Pagination and optimistic updates](docs/pagination.md)
- [Delete preconditions and supported options](docs/delete-options.md)
- [kubectl client-side apply](docs/client-side-apply.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

Licensed under [Apache-2.0](LICENSE). Blood and other dependencies retain
their own licenses.
