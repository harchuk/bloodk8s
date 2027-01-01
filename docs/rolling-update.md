# Deployment rolling update contract

The native controller supports the legacy default Recreate behavior and an
explicit conservative RollingUpdate strategy:

```yaml
spec:
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
```

This is intentionally different from the Kubernetes default RollingUpdate
budget (25% maxSurge and 25% maxUnavailable). Other rolling budgets and
percentages are rejected instead of silently ignored.

A changed Pod template creates an owned ReplicaSet with a distinct durable
UID and a diagnostic `bloodk8s.io/template-sha256` annotation. Ownership uses
the Deployment UID, not labels or hash; template comparison uses the complete
template, not a truncated hash. While a previous revision exists, the
controller permits one additional requested Pod and waits for actual
observed readiness before retiring ready old Pods. When the desired revision
is ready, earlier ReplicaSets and their Pods are removed, and the kubelet
cleans up orphaned runtime sandboxes. A failing new revision or insufficient
node capacity may stall safely. Reapply the previous complete template while
its ReplicaSet still exists to reuse it. Historical rollout undo, arbitrary
budgets, progress deadlines, application-level readiness probes, and
revision-history retention are not yet implemented.

Replica counts represent actual API Pod state; updatedReplicas counts only
Pods owned by ReplicaSets of the current complete template. Ready requires
the observed running phase, matching per-container readiness and no false
Ready condition. These are runtime readiness signals, not application health
checks. Unit tests exercise planner transitions with controlled observations;
the integration test intentionally has no runtime and verifies a stalled
rollout has no invented readiness. The Linux container E2E exercises actual
image replacement and real CRI state.
