# Workload controllers and scheduler

The implementation is in native Blood modules `src/controller.blood` and
`src/scheduler.blood`. The API and reconciliation loop share one durable store
and operate as a single writer. Controller ticks execute in this order:

1. Reconcile Deployments to a current, UID-owned ReplicaSet; update replica count
   and remove obsolete owned sets.
2. Garbage-collect ReplicaSet-owned Pods whose owner no longer exists. Match the
   controller owner UID and namespace, not merely a label or resource name.
3. Count nonterminal replica Pods; remove surplus or terminal ones and create
   missing ones. New names are based on durable store revisions, checked for
   collisions. Create at most sixteen Pods per ReplicaSet in a pass to bound
   each tick; subsequent passes keep reconciling.
4. Select Ready, schedulable Nodes whose allocatable CPU, memory and Pod count can admit
   the next Pod, with exact matching nodeSelector labels and no untolerated NoSchedule taints. Reservations include already-assigned nonterminal Pods, even
   if not yet Running, and are reread after each binding.
5. Recalculate ReplicaSet and Deployment replica/ready/available counts from
   observed Pod status. No controller path writes a Running status.

A newly created replica is Pending. Kubelet alone determines the actual runtime
state, and cleans up runtime resources when their managed Pod UID disappears.
The store assigns identity and resource versions. The scheduler's pure resource
admission rule has a Blood postcondition and property-based tests.

## Current boundaries

- Single-node capacity accounting, exact nodeSelector and NoSchedule taint/toleration matching;
  see [node placement policy](node-placement.md). No affinity, NoExecute eviction, PreferNoSchedule
  soft scoring, priority/preemption, topology spreading, extended resources or volume scheduling.
- Resource requests use CPU millicores and memory bytes. Common decimal and
  binary Kubernetes quantities are accounted conservatively at integer units;
  malformed or implausibly large quantities remain unscheduled. Limits are
  used as defaults for missing container requests. Sequential init containers
  contribute their maximum requests and Pod overhead is included; restartable
  init sidecars are rejected by the scheduler. This does not claim that every
  init/sidecar runtime behavior is implemented.
- Deployment template changes use a Recreate strategy rather than Kubernetes
  rolling updates; there is no surge/unavailable rollout planning.
- Availability uses real readiness without a configurable minReadySeconds
  stabilization period. No formal verification of the entire distributed
  system is claimed.

Unit and in-memory store integration tests are embedded in the Blood modules.
Real runtime E2E tests remain the separate gate for claiming a working cluster.


Resource quantities use bounded exact decimal digits rather than binary
floating-point multiplication. Supported nonnegative DecimalSI, BinarySI and
decimal-exponent strings round upward to whole bytes or millicores (legacy
uppercase K is accepted for compatibility). Inputs are limited to 256 bytes,
exponents to ±1000 and the resulting whole value to 2^53−1. Unsupported or
out-of-range inputs are rejected, never clamped into available capacity.
The exact integer conversion is based on the upstream
[Kubernetes Quantity grammar](https://github.com/kubernetes/apimachinery/blob/master/pkg/api/resource/quantity.go).
