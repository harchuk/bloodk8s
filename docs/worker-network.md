# Dedicated worker runtime and dynamic networking

A remote worker requires a dedicated Linux amd64 VM with root, containerd,
netlink, bridge netfilter, WireGuard and conntrack capabilities. Do not run
these commands on an existing Kubernetes node or control-plane host. The
legacy single-host runtime and fixed 10.244.0.0/24 CNI must not be installed
on a remote worker. No existing host network or runtime is adopted.

```sh
sudo env BLOODK8S_WORKER_HOST=1 bash scripts/setup-worker-runtime.sh install
sudo env BLOODK8S_WORKER_HOST=1 bash scripts/setup-worker-runtime.sh prepare
sudo install -m 0644 packaging/systemd/bloodk8s-worker-containerd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bloodk8s-worker-containerd.service
```

For a source checkout use the foreground and ready commands with a dedicated
systemd unit instead of the release unit's fixed /opt installation path.
The runtime starts with an empty CNI directory, so RuntimeReady must not be
confused with network readiness and cannot authorize a workload.

The worker-side application mechanism accepts only an exact mesh plan. It
must be invoked under the real runtime-owner lock (runtime-guard.py launch)
by an authenticated worker that holds the assigned WireGuard private key.
The operator must provision that key as a root-only 0600 regular file.
The key never appears in command output or API payloads.

The mechanism validates the plan and existing node identity, creates the
owned bridge using the assigned /24 gateway, configures WireGuard,
installs the exact guarded CNI configuration, disables bridge IP masquerade
to preserve cross-node source addresses, and confirms actual CRI,
bridge, route, firewall, WireGuard and receipt state. It produces a bounded
receipt proof, not an authenticated ACK. It refuses unrelated host
interfaces/routes, mismatched identities, stale generations, or existing
unowned runtime state. No Kubernetes scheduling, Ready or status claims are
made by this helper.

Before changing a generation or revoking a lease, the worker must quarantine
existing Service/DNS publication and then the mesh. The helper preserves
receipt generations and identity on quarantine; it cannot migrate a worker
to another node/epoch. Recovery of existing sandboxes across enrollment
changes requires explicit operator fencing and migration. The mechanism
alone does not renew leases, authorize CRI workload execution, start
CoreDNS, or make a remote Node schedulable.

The separate worker-network-runtime CI job runs this mechanism on a fresh
rootful disposable Linux VM, launches a real containerd sandbox with dynamic
guarded CNI, verifies the guard receipt and actual container logs and checks
CRI/IPAM cleanup and quarantine. This fixture validates host mechanisms, not
the full authenticated multi-worker control-plane lifecycle.

## Authenticated leased mesh mode

The native worker's explicit `--mesh` option requires the dedicated worker
runtime and private WireGuard key (`BLOODK8S_WORKER_WIREGUARD_KEY`, absolute
canonical path). It reads the exact authenticated mesh plan, checks the
session and canonical plan digest, invokes the real host apply/verify
mechanism and sends a short-lived exact ACK only after that mechanism has
verified the actual host receipt. The root-only launcher supervises the
native worker under the same exclusive runtime-owner lock.

The independent monotonic watchdog withdraws the network if the native
process exits/hangs or the acknowledged lease expires. A lease renewal is
bounded from the local ACK request start, minus two seconds, and never
extends an old authorization before the new ACK is validated. On restart the
previous host configuration is quarantined; no persisted lease is reused.
The watchdog kills the worker process group before withdrawing publication
and the mesh. An operator/service manager must restart or quarantine if the
whole watchdog service itself is killed. This mode does not launch or start
Pods, make remote Nodes Ready or enable their scheduling.

## Guarded assigned-runtime executor

The explicit `--mesh --execute-assigned` path starts separate supervised
native reconciliation, observation, and Service/DNS loops after an actual
mesh receipt and active bounded ACK lease. Every CRI operation is gated by
the current exact assignment, the same worker session and mesh digest, a
conservative monotonic lease deadline, and current actual CNI/Service proofs.
A slow image pull does not block heartbeat/lease renewal. Expiry or child
failure stops the process group and quarantines the data path.

The observation-only lane avoids a complete assignment read for a single
pass if the actual dedicated CRI, after the current active mesh gate, returns
a successful unfiltered `ListPodSandbox` with an exact empty inventory.
No sandbox exists to report at that observation. Failed, malformed,
ambiguous or nonempty responses retain the ordinary complete LIST path.
The skip never advances the observation cursor or provides authority to
reserve, garbage-collect, start, update, or report a workload. The mutation
lane's complete assignment/GC checks and every live runtime, mesh, CNI and
Service proof remain unchanged. A concurrently created sandbox is observed
on the next ordinary observation tick.

[Exact paired rootful qualification run 53295474856](https://github.com/harchuk/bloodk8s/actions/runs/53295474856)
on `a7e8db3` passed both native builds and both actual worker profiles.
A seven-second real empty-inventory window withheld only the mutation
lane's LIST before transmission: baseline started four observer requests
and received three successful LISTs; candidate started none and verified
three actual empty-inventory skips. Both then produced a genuine accepted
observer runtime status for the real sandbox, Running health application,
CNI receipt, capability and loss quarantine. See
[sanitized measured evidence](benchmarks/observer-empty-inventory-20270102.json).
The jobs ran on distinct hosted VMs, so this qualifies removal of useless
reads in that exact empty scope, not a latency improvement, SLA or full
multi-VM HA.

This path is not enabled by default and does not by itself create
scheduling-ready nodes. The independent [guarded placement](node-placement.md)
opt-in also requires a current actual protected health sandbox, mesh and
Service/DNS proofs, complete assignment inventory and conservative lease
margin.

## Current remote container logs

An explicitly executing worker may additionally set
`BLOODK8S_REMOTE_LOGS=1` before starting the supervised
`--mesh --execute-assigned` path. Only that combination starts the separate
log-read child; the same host owner and watchdog fence it on failure.

The standard namespaced `pods/log` subresource accepts `get` permission
separately from `pods/get`. Existing ordinary Pod readers do not receive log
access. A Role may grant the exact resource and verb:

```yaml
apiGroups: [""]
resources: ["pods/log"]
verbs: ["get"]
```

Use ordinary `kubectl logs`, container selection, `--tail` and
`--timestamps`. Remote reads are bounded to 64 KiB of valid UTF-8 for the
exact current actual container attempt; oversized/unavailable reads fail
explicitly rather than silently truncate or return a fake empty success.
For a still-existing terminal Pod, the same endpoint can read the exact
final exited attempt while cleanup is pending or its verified root-private
raw CRI snapshot after cleanup. The worker checks the immutable retained
SHA-256/length descriptor, exact Pod/node/session/attempt identity, current
mesh and local authority, and actual absence of its CRI/CNI resources before
using a retained file. The API authorizes a retained read for at most seven
days after its committed cleanup ACK, and the worker also expires the local
snapshot seven days after its own completion mark. The cutoff is enforced at
worker/server response finalization, not the eventual network arrival time.
No reads after Pod deletion
or a new worker epoch. Bounded
truncated snapshots do not satisfy a full read; a positive tail requires
proven CRI record alignment and enough complete retained records. As with
the live CRI decoder, tail counts complete CRI frames, including partial-line
frames; it is not a guarantee of a whole logical application line. Invalid
UTF-8 is refused rather than substituted. Unavailable,
expired, corrupt or insufficient retained data fails explicitly. The
standard response remains limited to 64 KiB. Follow and previous container
attempts are not supported.

The native API keeps at most four ephemeral reverse requests (two per node,
one per actor), each with a 20-second deadline. Its bounded WorkerLane
defers the HTTP response until the actual result or explicit failure, while
the reactor continues serving authenticated node polls and other requests.
Both sides recheck the exact Pod UID, container identity/attempt, node
epoch, current mesh lease and authority; the worker also checks its local
execution guard, and the API rechecks
the requesting credential and namespace RBAC before handing off bytes.
No log content enters server storage or the metadata-only serialized audit
journal. A leader change can fail an in-flight read; retry against the new
leader. This bounded protocol is not a log aggregation or streaming API.
