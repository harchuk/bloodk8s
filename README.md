# bloodk8s

An experimental, independent Kubernetes-compatible single-node orchestrator written in [Blood](https://github.com/anomalyco/blood). The control plane is built from scratch; it does not embed Kubernetes, K3s or another orchestrator.

**Development status: experimental, not a verified MVP.** The pinned native compiler, native control plane, real kubectl discovery/CRUD/scale/Service API and live HTTP watch have been verified on Linux amd64 with the runtime intentionally unavailable. The API correctly reports NotReady/Pending in that environment. A genuine containerd-backed end-to-end test run is required before claiming the cluster works.

## Scope

The initial target is a local lab cluster with the Kubernetes core/v1 and apps/v1 JSON API subset exercised by kubectl v1.30, durable local state, replica reconciliation, CPU/RAM-aware scheduling, CRI lifecycle management, CNI networking and basic ClusterIP/DNS. The project is not Kubernetes-conformant. No compatibility is promised beyond tested operations. Production use is out of scope.

## Quick start

Use a **disposable Linux amd64 VM** with root access, cgroups, internet access, an unused loopback port 8080, and no conflicting routes for `10.244.0.0/24` and `10.96.0.0/24`. Do not run this on a production machine or a shared Kubernetes node: the runtime setup changes networking and starts privileged daemons.

Install prerequisites (Ubuntu 24.04 is the CI target; Go 1.24 or newer must be available on PATH):

```sh
sudo apt-get update
sudo apt-get install -y clang lld curl ca-certificates git
git clone https://github.com/harchuk/bloodk8s.git
cd bloodk8s
bash scripts/install-blood.sh
export BLOOD_TOOLCHAIN=local
bash scripts/build.sh
bash scripts/test.sh
sudo bash scripts/setup-runtime.sh
```

In one terminal, start the experimental control plane:

```sh
sudo bash scripts/run.sh
```

In a second terminal, create a dedicated kubeconfig. Never use this kubeconfig for a real Kubernetes cluster.

```sh
umask 077
bash scripts/kubeconfig.sh > ./kubeconfig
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

Use kubectl v1.30.0 as the compatibility baseline. OpenAPI schema publication is not implemented yet: use `kubectl create --validate=false -f manifest.yaml` for supported manifest objects; server-side validation still runs. The API listens on `127.0.0.1:8080`, uses plaintext HTTP and has no authentication. Keep it isolated.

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
runtime/network functionality is absent. The CI workflow builds the pinned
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
- [Live watch semantics](docs/watch.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

Licensed under [Apache-2.0](LICENSE). Blood and other dependencies retain
their own licenses.
