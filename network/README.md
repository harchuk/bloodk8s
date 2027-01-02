# Single-node network dataplane

This is a privileged Linux amd64 development-cluster dataplane, not a CNI
implementation or a replacement control plane. The runtime invokes the official
CNI bridge and host-local IPAM plugins. Blood chooses the Services, ClusterIPs,
ports and ready Pod endpoints; the Python tool translates the supplied desired
snapshot into kernel rules and an authoritative DNS zone. It does not read API
objects or implement endpoint selection.

## Setup

On an isolated Ubuntu/Debian VM with working cgroups, namespaces, netfilter and
container image access:

```sh
sudo ./scripts/setup-runtime.sh
```

The script uses containerd 1.7+/2.x and runc supplied by the OS (installs missing
packages using apt), pins CNI plugins v1.7.1, CoreDNS v1.12.4, and downloads
kubectl v1.30.0 and crictl v1.32.0 only if missing. SHA256 is checked against pinned
upstream release values. It uses a **separate containerd daemon**, root and
state directory, not the host containerd config or socket.

* CRI socket: `unix:///run/bloodk8s/containerd.sock`
* CNI bridge: `blood0`, Pod range `10.244.0.0/24`, gateway/DNS `10.244.0.1`
* ClusterIP range: `10.96.0.0/24` (allocate addresses .1–.254)
* DNS suffix: `cluster.local`
* Persistent runtime directory: `/var/lib/bloodk8s/containerd`
* Network state, daemon logs, zone: `/var/lib/bloodk8s/network`
* Runtime state/socket and PID files: `/run/bloodk8s`

`setup-runtime.sh install` only installs dependencies; `start` configures and
starts the dedicated runtime and DNS. `stop` stops the two dedicated daemons
without deleting workloads, persistent state, bridge, or firewall rules.
Restarting recreates the daemons and reapplies the most recently successful
service snapshot. Use a fresh VM for destructive teardown.

Do not run this on an existing cluster. The script enables IPv4 forwarding,
creates a dedicated bridge and installs namespaced netfilter hooks; the service
and pod CIDRs must not overlap with existing networks. The default Pod-to-Pod
and outbound network is unrestricted (no NetworkPolicy). The runtime's CRI
socket must remain private, and CoreDNS is bound only to the bridge address.
CoreDNS's default forwarding uses the host resolvers.

## Local guarded ADD durability

When the standalone installer configures the guarded profile, it enables
`durableIPAM: true` in the installed local CNI guard. Pinned host-local
v1.7.1 writes the owner record and closes it without a durability barrier.
Before publishing the guard receipt the local ADD path acquires the existing
host-local flock, verifies the exact owned subnet IP/sandbox ID/interface
and root-owned allocation record, fsyncs that file and parent directory
chain, rechecks actual veth/namespace/MAC/IP/filter identity, and publishes
the durable receipt while still holding the lock. Missing, malformed, foreign,
changed or inaccessible records fail closed; this never creates, rewrites or
removes an IPAM allocation. CHECK and DEL do not perform this sync or repair.

This addresses only successful local guarded ADD. A power cut before guard
completion, old corrupt/empty allocations, orphan reclamation, dynamic worker
IPAM and whole-host/runtime recovery require separate verification. An actual
isolated KVM same-disk reboot sampled intact local owner files after this
change but still failed runtime readiness; see the [validation evidence](../docs/validation.md).

## CRI integration

The control plane must supply a `PodSandboxConfig.dnsConfig` when using CRI
RunPodSandbox. Example protobuf JSON for a Pod in namespace default:

```json
{"servers":["10.244.0.1"],"searches":["default.svc.cluster.local","svc.cluster.local","cluster.local"],"options":["ndots:5"]}
```

The real Pod sandbox IP returned by CRI PodSandboxStatus is used for PodStatus
and as an eligible Service endpoint only when the control plane determines it
is ready. Creating a Pod object alone does not add an endpoint.

## Applying desired Services

The Blood reconciler calls the following command **with a complete snapshot**
when Services/ready Pod endpoints change and on control-plane startup. The
helper is idempotent; it does not decide which Pods are ready.

```sh
sudo python3 network/service-sync.py - <<'JSON'
{"services":[
  {"namespace":"default","name":"nginx","clusterIP":"10.96.0.10","ports":[
    {"protocol":"TCP","port":80,"endpoints":[
      {"ip":"10.244.0.2","port":80},
      {"ip":"10.244.0.3","port":80}
    ]}
  ]}
]}
JSON
```

An empty snapshot `{"services":[]}` removes all previously configured
bloodk8s Services and DNS records. The script exits nonzero on invalid input or
iptables failure; the caller must not treat that as successful network sync.
Use `--dry-run` to print generated rules and DNS without mutating any state.

The implementation uses dedicated `BLOODK8S-*` chains in iptables:
destination NAT for host and Pod requests to ClusterIP, probability rules for
uniform selection across supplied endpoints per connection, and source NAT
for Pod-to-Pod Service traffic to preserve return-path symmetry (including
hairpin requests). The filter chain rejects unresolved VIP traffic. Existing
connections can retain earlier mappings until conntrack expires; endpoint
removal changes only new connections. Only the dedicated chains are flushed.
The zone is atomically rewritten only when DNS records change, with a bumped SOA
serial; CoreDNS's file plugin reloads within its configured one-second polling
interval. DNS records exist for allocated Services even if no ready endpoints.
The last successful desired snapshot is stored atomically for restart recovery.

Current scope: IPv4, ClusterIP TCP/UDP, A records using
`service.namespace.svc.cluster.local`, Pod search suffixes, EndpointSlices,
and selector-backed headless Service A/SRV and explicit peer names. The headless
DNS transport is verified independently; privileged container hostname/traffic
acceptance is tracked separately. Not covered: NodePort, LoadBalancer, external IPs,
IPv6, general NetworkPolicy, transparent source-IP preservation, arbitrary Pod DNS,
multi-node routing, or multi-tenant firewall isolation. Host network clients
need a default route or valid initial route towards the service CIDR to reach
the OUTPUT DNAT path.

## Verification

```sh
python3 -B -m unittest discover -s network -p 'test_*.py'
bash -n scripts/setup-runtime.sh
# After dependency installation, no network privileges needed:
python3 -B network/smoke-coredns.py /usr/local/lib/bloodk8s/bin/coredns
```

These tests validate rules, distribution probabilities, endpoint input
validation, removal and DNS serial changes. They **do not prove** real container
networking. A real, unprivileged CoreDNS v1.12.4 smoke test was also executed on Linux amd64:
resolved nginx.default.svc.cluster.local to 10.96.0.10 over UDP, then
rewrote the zone and verified NXDOMAIN after live reload.
The integration acceptance test must use the actual kernel,
containerd and CoreDNS in a privileged Linux VM, and check actual requests
from Pods to a ClusterIP and DNS resolution. On the development executor
(UID 1000, no host capabilities), an isolated user/network namespace could be
created but `ip link add ... type bridge` failed with
`Cannot open netlink socket: Operation not permitted`; the privileged
network smoke test cannot be executed there.

Upstream specifications and implementation contracts:

* [CNI specification](https://github.com/containernetworking/cni/blob/main/SPEC.md)
* [CNI bridge](https://www.cni.dev/plugins/current/main/bridge/),
  [host-local IPAM](https://www.cni.dev/plugins/current/ipam/host-local/)
* [containerd CRI configuration](https://github.com/containerd/containerd/blob/main/docs/cri/config.md)
* [Kubernetes DNS for Services and Pods](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/)
* [CoreDNS file plugin](https://coredns.io/plugins/file/)
