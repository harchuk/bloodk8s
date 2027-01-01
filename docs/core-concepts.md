# Core Concepts

| Object | Meaning |
| --- | --- |
| Namespace | API and authorization scope for namespaced resources. |
| Node | Observed machine capacity, readiness and placement policy. |
| Pod | Desired container group managed through the real CRI runtime. |
| Deployment / ReplicaSet | Desired replica count, template ownership and reconciliation. |
| DaemonSet | Node-selected workload with one eligible local Pod. |
| Job / CronJob | Bounded completion workloads and scheduled creation. |
| ConfigMap | Namespaced configuration used through supported environment references. |
| Service / EndpointSlice | Stable service address and observed backend identities. |

## Desired versus observed state

API writes persist a revisioned desired state. The scheduler assigns eligible Pods, controllers keep owned workloads reconciled, and the kubelet observes the runtime before publishing status. A successful API create is not proof a container started. Resource versions and UID identity keep stale operations from silently mutating a replacement.

## Data path

```text
kubectl -> TLS -> Blood API -> durable store
                                |        |
                          controllers   scheduler
                                |        |
                              kubelet -> CRI -> containerd -> runc
                                |
                          Service reconciliation -> CNI / CoreDNS
```

See [architecture](architecture.md), [watch semantics](watch.md), and [storage design](storage-design.md) for implementation invariants, limits, and planned evolution.
