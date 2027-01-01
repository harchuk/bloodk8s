# Local-node daemon workloads

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: collector
spec:
  selector:
    matchLabels:
      app: collector
  template:
    metadata:
      labels:
        app: collector
    spec:
      containers:
      - name: probe
        image: busybox:1.36.1
        command: ["sh", "-c", "echo collector; sleep 3600"]
```

```sh
kubectl create -f collector.yaml
kubectl get ds collector
kubectl get pods -l app=collector
kubectl patch ds collector --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"probe","image":"busybox:latest"}]}}}}'
kubectl delete ds collector
```

Native `apps/v1 DaemonSet` supports namespaced discovery, CRUD/list/watch,
durable state, OpenAPI v2/v3 and explicit namespaced RBAC. A controller creates
one desired daemon Pod for the registered local node `bloodk8s`, provided the
template's exact nodeSelector and supported NoSchedule tolerations match.
It pins the generated Pod to the reserved hostname label. The ordinary
scheduler, not the controller, owns binding and CPU/RAM, pod count,
Ready and cordon admission. An eligible NotReady node can have an unbound
Pending daemon; it cannot acquire a fabricated Running status.

The controller uses immutable UID owner references, a name fingerprint of
the node identity and template revision, and collision-safe revision suffixes.
It never adopts an unrelated Pod simply because selector labels match.
Deleting a daemon Pod prompts replacement. Label changes that no longer match
the selector remove it; newly added untolerated NoSchedule taints prevent
new placement but do not evict an already-bound daemon. Such a retained
daemon is reported as misscheduled, and its template update waits until the
node becomes eligible again. Cordon blocks new bindings through the scheduler
without evicting existing daemons.

The supported update strategy is the single-node zero-surge form of
`RollingUpdate` (default, fixed numeric maxUnavailable 1 and maxSurge 0).
A changed template removes the old desired Pod before requesting a replacement,
leaving one reconciliation tick for ordinary runtime cleanup. It does not
promise zero downtime or exactly-once running instances if external runtime
cleanup fails; desired-state reconciliation and real CRI cleanup retries
continue. The workload selector is immutable. Status is controller-owned:
desired count comes from node eligibility; current/updated counts from bound
owned Pods; Ready/available counts require genuine Running container identities
and observed readiness. No manual replica count is accepted.

Deleting the DaemonSet removes owned Pods and the kubelet removes actual CRI
sandboxes and containers. This single-node implementation does not claim
multi-node DaemonSet scheduling, HA, OnDelete strategy, surge/percentage
budgets, minReadySeconds, revisionHistoryLimit or automatic DaemonSet-only
toleration injection. Unsupported fields fail admission.

Reference: [Kubernetes DaemonSet](https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/).
