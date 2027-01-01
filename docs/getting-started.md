# Getting Started

!!! warning "Dedicated machine required"
    Use a disposable Linux amd64 VM. The runtime setup modifies forwarding, iptables and network interfaces; never install it on an existing Kubernetes node or a shared production workload host. Reserve loopback ports 8080/6443 and non-conflicting CIDRs `10.244.0.0/24` and `10.96.0.0/24`.

## Build and start

Use Ubuntu 24.04 (the CI target), root access, cgroups, internet access, and Go 1.26.12 on PATH. Install kubectl v1.30.0, the declared baseline, using the verified [client matrix](kubectl-matrix.md).

```bash
sudo apt-get update
sudo apt-get install -y clang lld curl ca-certificates git openssl
git clone https://github.com/harchuk/bloodk8s.git
cd bloodk8s
bash scripts/install-blood.sh
export BLOOD_TOOLCHAIN=local
bash scripts/build.sh
bash scripts/test.sh
sudo bash scripts/setup-runtime.sh
sudo bash scripts/run.sh
```

The last command runs the control plane in the foreground. In a separate terminal in the same checkout:

```bash
umask 077
sudo bash scripts/kubeconfig.sh > ./kubeconfig
export KUBECONFIG="$PWD/kubeconfig"
kubectl get nodes
kubectl get namespaces
```

Keep this kubeconfig private and dedicated to bloodk8s. The Node must report `Ready` before scheduling normal workloads. If it does not, read [Troubleshooting](troubleshooting.md).

## Run a workload

```bash
kubectl create deployment nginx --image=nginx --replicas=2
kubectl get deployment nginx
kubectl get pods -l app=nginx -w
```

Once the Pods are actually Running, in another terminal using the same kubeconfig:

```bash
kubectl logs deployment/nginx
kubectl scale deployment nginx --replicas=3
kubectl expose deployment nginx --port=80
kubectl get services
kubectl get endpointslices
```

`Running` and readiness are derived from observed runtime state. Check the real [runtime and network verification](validation.md) rather than assuming that creation succeeded.

## Clean up

```bash
kubectl delete service nginx
kubectl delete deployment nginx
kubectl get pods -l app=nginx
```

Wait for reconciliation and runtime cleanup. Stop the foreground API with Ctrl-C, then `sudo bash scripts/setup-runtime.sh stop`. Stopping the control plane does not erase persistent state and does not itself guarantee that every existing workload has terminated.

For persistent supervised operation, follow the [systemd installation guide](systemd-operations.md). For backup, read [State recovery](state-recovery.md) first.
