# Architecture

## Boundary and execution model

bloodk8s targets one Linux amd64 machine. The primary process is a native
Blood executable; it owns API semantics, the desired and observed state,
workload relationships, resource allocation, placement policies, and
reconciliation. Mechanism adapters delegate to existing operating-system
and industry standard interfaces, not to another orchestrator.

```mermaid
flowchart TD
    K[kubectl / JSON HTTP] --> A[Blood API]
    A --> S[Blood durable store]
    C[Blood controller manager] <--> S
    P[Blood scheduler] <--> S
    L[Blood kubelet] <--> S
    L --> R[CRI protobuf transport]
    R --> D[Dedicated containerd]
    D --> O[runc / OCI]
    D --> N[CNI bridge and host-local IPAM]
    S --> V[Blood Service endpoint selection]
    V --> M[Network mechanism adapter]
    M --> I[iptables ClusterIP]
    M --> DNS[CoreDNS zone]
    O --> N
```

The initial implementation deliberately favors a simple single-writer model
over distributed consensus. A local file lock prevents two control-plane
processes from writing the same state. Reconciliation should be repeatable;
transient runtime failures must not be treated as successful state changes.

## Modules and responsibilities

| Component | Responsibility |
|---|---|
| API | Core/v1 and apps/v1 discovery; namespaced and cluster-scoped JSON CRUD, status, watch, scale and logs as supported by the declared API contract. |
| `src/watch.blood` | Persistent journal replay and live HTTP/1.1 chunked watch using native Blood Exchange and nonblocking PullStep.Wait. |
| `src/store.blood` | Persistent snapshot, resource identity, monotonically increasing resource versions, bounded event history. Durable writes are delegated to Blood's file-system service. |
| `src/scheduler.blood` | Single-node placement and CPU/memory admission, based on resource requests and allocated capacity. |
| `src/controller.blood` | Deployment → ReplicaSet → Pod ownership, desired replica reconciliation and owner-based cleanup. |
| `src/kubelet.blood` | Build CRI requests, reconcile desired container lifecycle with status from containerd, restart policy and logs. |
| `src/node.blood` | Linux procfs resource capacity and real CRI runtime/network readiness. |
| `src/services.blood` | Blood allocates ClusterIP, selects ready eligible endpoints and writes a desired endpoint snapshot. |
| `adapter/cri/` | Narrow Go protobuf/Unix-socket transport to [CRI v1](https://github.com/kubernetes/cri-api/tree/v0.32.0/pkg/apis/runtime/v1); no scheduling or controller logic. |
| `network/service-sync.py` | Validates and applies the already-computed network snapshot to Linux iptables and the DNS zone. It is not a policy engine. |
| `network/` and runtime setup | Dedicated containerd daemon, runc, [CNI](https://www.cni.dev/docs/spec/), bridge, host-local address management and CoreDNS. |

The CRI adapter exists because a verified generated gRPC protobuf transport
is preferable to inventing protocol compatibility. Its Go dependencies do
not include any Kubernetes control-plane implementation. The network
adapter is limited to validated OS calls. See their source for exact
interfaces.

## State and runtime invariants

These are intended invariants; actual satisfaction must be checked by the
release E2E gate:

1. Persist desired changes and resource identity before reporting success.
   On restart, restore that state and reconcile with actual runtime objects.
2. A Pod's identity and its owning ReplicaSet's UID determine lifecycle
   ownership; label matches alone must not authorize destruction.
3. Allocate resources only where requests fit available capacity and do
   not schedule a replacement into a phantom allocation.
4. Report Running only when real CRI container/sandbox status supports it.
   An accepted CreateContainer or a pulled image is not Running.
5. A restarted container and a replaced Pod are distinct lifecycle events.
   Cleanup goes through CRI stop/remove; deletion cannot imply cleanup
   succeeded when runtime calls fail.
6. Service endpoints are derived from real eligible Pod IPs and readiness.
   Network application is separate from endpoint policy.
7. Runtime and network operations must be scoped to the dedicated instance.
   Reject unsupported inputs rather than silently pretending Kubernetes
   semantics are available.

Blood's typed `needs` and `fails` services express host capabilities and
failure boundaries. Concurrency and formal state-model verification are
useful next steps, but the language's availability does not itself establish
the invariants above.

## Network and persistence

The development configuration uses a CNI bridge on `10.244.0.0/24` with
gateway/DNS `10.244.0.1`; ClusterIP allocation uses `10.96.0.0/24`.
Network adapters operate on separate bloodk8s-owned chains and a DNS zone
for `cluster.local`. A local DNS forwarder handles external names.
The VM must not already route those CIDRs.

State is local to `BLOODK8S_STATE_DIR` (default
`/var/lib/bloodk8s/control-plane`); containerd has its own dedicated
state and socket. API, runtime and network recovery cannot be one atomic
transaction, so process restart reconciliation must repair intermediate
states. No HA, distributed storage, multi-node overlay or migration
compatibility is promised.

## Standards and explicit limits

- [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/)
- [Kubernetes v1 API reference](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.30/)
- [OCI runtime specification](https://github.com/opencontainers/runtime-spec)
- [CNI specification](https://www.cni.dev/docs/spec/)

Compatibility is scoped to a JSON subset and tested kubectl commands,
not full Kubernetes semantics, protobuf negotiation, the entire OpenAPI
surface, CRDs, admission webhooks, Helm, server-side apply, advanced
controllers, multi-tenancy or network policies. Security is not suitable
for production. See [SECURITY.md](SECURITY.md) and
[ROADMAP.md](ROADMAP.md).
