# Independent single-node resource and workload comparison

No measured superiority over Kubernetes or K3s is claimed. Bloodk8s
implements a smaller API and feature set. A smaller binary, local process
or idle RSS is not by itself a fair comparison against an orchestrator.
The existing API-only benchmark is intentionally not a Kubernetes comparison.

## Matched profiles and setup

Use three or more independent trials per profile on freshly provisioned,
exclusive Linux amd64 VMs with the **same** vCPU, RAM, CPU model, kernel,
filesystem, disk class, OCI runtime versions, cgroup v2 configuration,
network policy, and no competing jobs. Alternate the run order. Record
the exact server release/commit, verify compiler/binary/image checksums,
and use the **same** verified standard kubectl and crictl versions.
Use identical local `containerd`/runc binaries/configuration, pre-pulled
OCI image digests (not moving tags), CPU/memory requests, namespace and
workload. Capture configuration differences in the trial report; do not
exclude CPU or memory used by an essential service because it runs outside
one executable. Keep all TLS and authentication checks enabled.

* **Bloodk8s:** packaged single-host systemd deployment, local persistent
  storage, dedicated containerd, network and DNS services. Include native
  API, Go TLS proxy, runtime, DNS and all active infrastructure services.
* **K3s:** single server with its agent, local database, same external
  containerd configured with `--container-runtime-endpoint`; exclude only
  non-common optional add-ons such as Traefik, ServiceLB, metrics-server,
  local-storage when that feature isn't under test. Retain functioning
  DNS, Pod networking, Service routing, scheduler and controllers. If
  matching external CNI configuration is possible, use `--flannel-backend=none`
  and provision that CNI explicitly. Otherwise report the network-stack
  difference, don't claim identical data planes. Follow the official
  [server options](https://docs.k3s.io/cli/server) and
  [network configuration](https://docs.k3s.io/networking/basic-network-options).
* **Upstream Kubernetes:** one kubeadm control-plane node with the workload
  scheduling taint removed only on this disposable node; explicit external
  CRI socket, matching containerd, functional installed CNI and DNS. Include
  kube-apiserver, etcd, controller manager, scheduler, kubelet, kube-proxy,
  runtime and DNS cgroups. See official
  [kubeadm configuration](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/).

Local snapshot vs SQLite vs single-member etcd are intentionally different
implementations. Report the backend and the supported-feature inventory;
measure the **common functional subset**, not overall Kubernetes parity.
Measure host resource limits equivalently; mandatory component caps (e.g.
DNS deployment resources) must be stated when they differ. Do not run
multiple profiles on the same live host or mix GitHub-hosted hardware
classes. Cold image pulls, installation time and distributed HA are separate
experiments from this warm-image local-storage benchmark.

## Opt-in actual measurement runner

`scripts/compare-single-node.py` works on a pre-provisioned real cluster,
not a simulated API. It requires root, explicit loopback TLS kubeconfig,
local dedicated CRI socket, one Ready node, no existing user workload,
pre-pulled nginx-compatible and BusyBox-compatible image **digests** (`imagePullPolicy: Never`), and
explicit disjoint cgroup v2 and state directory scopes. No kubeconfig
credentials, token, endpoint path, runtime socket path or filesystem path
are persisted in results. The script does not install cluster software.
It generates and removes only its own unique namespace, verifies real CRI
running container IDs, and checks namespace, all fixture containers and
sandboxes disappear after cleanup. Any failure exits nonzero and records
failed status rather than a completed trial. Do not invoke the runner on
a production, shared or existing developer cluster.

Inspect the dedicated service cgroups first (read-only):

```sh
systemctl show --property=ControlGroup --value bloodk8s-api.service
systemctl show --property=ControlGroup --value bloodk8s-containerd.service
systemctl show --property=ControlGroup --value bloodk8s-dns.service
# K3s: use k3s.service, dedicated containerd, and actual DNS/infrastructure Pod cgroups.
# kubeadm: use non-overlapping control plane static-Pod and system service cgroups.
```

Example after independently verifying the scopes, images and versions:

```sh
sudo env BLOODK8S_COMPARISON_DISPOSABLE=1 \
  python3 scripts/compare-single-node.py --profile bloodk8s --trial 1 \
  --kubeconfig /path/to/private/local/kubeconfig \
  --kubectl /path/to/pinned/kubectl --crictl /path/to/pinned/crictl \
  --runtime unix:///run/bloodk8s/containerd.sock \
  --web-image "$VERIFIED_NGINX_DIGEST_REFERENCE" \
  --probe-image "$VERIFIED_BUSYBOX_DIGEST_REFERENCE" \
  --cgroup control=/system.slice/bloodk8s-api.service \
  --cgroup runtime=/system.slice/bloodk8s-containerd.service \
  --cgroup dns=/system.slice/bloodk8s-dns.service \
  --state-dir control=/var/lib/bloodk8s/control-plane \
  --state-dir runtime=/var/lib/bloodk8s/containerd \
  --restart --output bloodk8s-trial-1.json
```

The state paths above are examples; use your actual independent dedicated
paths. Add additional disjoint `--cgroup <role>=<cgroup>` or `--state-dir`
roles for all active required infrastructure (including etcd for kubeadm).
The runner rejects overlapping paths instead of double-counting a parent
and its child, and checks actual CRI PIDs against their Linux cgroup paths to
refuse accidentally charging application workload cgroups as infrastructure. Use `--restart` only on an explicitly disposable cluster:
it restarts only `bloodk8s-api.service` or `k3s.service` and verifies the unit
is the measured control cgroup. External containerd is retained. Upstream
kubeadm static-Pod recovery must be a separately controlled experiment;
restarting kubelet alone is not an API restart equivalent.

For each trial the runner measures:

* idle and fixed-window mixed-load cgroup memory (`memory.current`,
  anon/file breakdown), CPU usage, process counts and PSS when all process
  values were readable; application workload cgroups excluded from the measured
  infrastructure set by actual CRI PID verification;
* actual create/label/read/delete ConfigMap round-trips alongside parallel
  standard kubectl Deployment reads; per-operation wall-time p50/p95/p99,
  read rate, not server-only latency or raw request QPS;
* desired Deployment create to one actual Ready Pod, scale to four (or
  identical bounded replica count), real running CRI IDs, Service-name DNS
  and HTTP from a real probe Pod;
* allocated disk bytes (same filesystem `du`) before/load/after namespace
  cleanup, and optional controlled API service restart to actual Ready
  and successful HTTP/DNS; recorded Pod and CRI identity preservation.

Repeat fresh, identical profiles at least three times. Do not use the same
state directories for different orchestrators. Use the summary only when
all trials completed, runtime/workload/host/client versions match, and
feature differences and cgroup caps are separately documented:

```sh
python3 scripts/compare-single-node-results.py \
  bloodk8s-trial-{1,2,3}.json k3s-trial-{1,2,3}.json > comparison.json
```

The summary uses medians of **trial-level** p95, not pooled p95; cgroup
memory includes charged page cache, not equivalent to summed process RSS.
CPU values are measured core-equivalents over the sample interval. Peak
within a fixed window is not a whole-run maximum. A failed trial is
meaningful availability evidence: investigate and publish it separately,
never silently omit it from a favorable chart. This runner is ready for
opt-in rootful experiments; it has not yet run a cross-orchestrator trial.

## Separate future acceptance experiments

1. **Cold startup:** fixed fresh VM snapshot/runtime and a precisely defined
   boundary (start of orchestrator service to verified Ready/API plus
   DNS/Service request); monitor independent monotonic wall time. Compare
   installation time separately, do not mix image download and warm startup.
2. **Recovery/HA:** only after Bloodk8s has genuine redundant control-plane
   ownership and safe takeover, compare three identically provisioned
   server nodes with the same actual datastore durability/topology and
   independent workload/test client. Terminate only the current real leader
   on each disposable cluster; measure from failure to verified successful
   API mutation and Service traffic, lost acknowledged writes, duplicate
   containers, stale-writer rejection, watch continuity and restored quorum.
   Repeat actual network partition and restart tests separately. A
   single-node process restart or external etcd quorum is not HA.
3. **Larger workload:** run identical replica/object counts, image digests,
   request mix and time limits. Publish repeated trial data, convergence,
   errors and disk growth, not a throughput number from an API-only test.
