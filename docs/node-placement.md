# Local node placement

bloodk8s supports exact Pod `spec.nodeSelector` label matching, `NoSchedule`
taints, and matching Pod tolerations on its single managed Node. Requests
must also fit actual allocatable CPU, memory and Pod count. An unschedulable
or NotReady node cannot receive new workloads.

## Configure the local node

The Node resource remains read-only over the API. A host administrator
manages the placement policy in the private `BLOODK8S_STATE_DIR` directory
(default `/var/lib/bloodk8s/control-plane`), using an atomic replacement of
`node-placement.json`. For example, with the default state directory and
appropriate local privileges:

```sh
state=/var/lib/bloodk8s/control-plane
umask 077
temporary="$(mktemp "$state/.placement.XXXXXX")"
cat >"$temporary" <<'JSON'
{
  "labels": {"example.org/pool": "batch"},
  "taints": [{"key": "example.org/pool", "value": "batch", "effect": "NoSchedule"}],
  "unschedulable": false
}
JSON
mv "$temporary" "$state/node-placement.json"
kubectl get node bloodk8s -o yaml
```

The native node reconciler validates this policy each tick. Additional labels
replace prior operator labels, while `kubernetes.io/os`, `kubernetes.io/arch`
and `kubernetes.io/hostname` remain server-owned. The only supported taint
effect is `NoSchedule`; duplicate taint keys are rejected. Set
`unschedulable: true` to prevent new placements. A malformed or unreadable
configuration marks the Node NotReady with `InvalidNodePlacementConfig` and
cordons it while retaining the last applied taints and labels. The effective
policy is persisted in cluster state; removing the file does **not** remove
applied restrictions. To clear the operator policy, atomically replace the
file with `{}` and wait until the Node reports its default labels, empty
taints and `unschedulable: false`. A valid policy takes precedence over restored
Node state if present; preserve the file separately if it is managed by local
configuration tooling.

## Request a placement

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: batch-work
spec:
  nodeSelector:
    example.org/pool: batch
  tolerations:
    - key: example.org/pool
      operator: Equal
      value: batch
      effect: NoSchedule
  containers:
    - name: worker
      image: docker.io/library/busybox:1.36.1
      command: ["sleep", "3600"]
```

The same fields are supported in a Deployment or ReplicaSet Pod template.
Every selector entry must match a Node label, and every NoSchedule taint
must be tolerated. `Equal` is the default operator; it compares key and
value. `Exists` ignores the value; with an empty key it matches any key.
Omitting the effect matches any supported effect (currently only NoSchedule).
Unsupported effects, operators, malformed keys/values, `tolerationSeconds`
and unsupported affinity fields are rejected during server admission even
when a caller bypasses OpenAPI validation. A well-formed Pod that cannot
be placed remains Pending with `PodScheduled=False/Unschedulable` and no
sandbox. NoSchedule never evicts Pods already bound to the node.

## Limits and tests

This is not distributed placement: only one managed Node exists. Affinity,
soft taint scoring, NoExecute eviction, priority/preemption and topology
spreading remain future work. The native unit/property suite checks exact
matching, all-taints coverage, wrong values, malformed policy and retention
of persisted restrictions; the real kubectl API-only test exercises
admission and policy updates. Privileged `tests/e2e/placement.sh` checks a
Ready node, verifies that mismatching Pods never get a CRI sandbox, and
checks a matching Pod against an actual Running container; the E2E runner
also verifies NoSchedule does not evict that existing Pod. Runtime acceptance
depends on the CI result, not merely presence of this script.

## Explicit guarded remote placement

Normal startup does not schedule to remote workers. To qualify the bounded
remote Always-workload profile, explicitly configure both:

```sh
BLOODK8S_REMOTE_HEALTH_BOOTSTRAP=1
BLOODK8S_REMOTE_SCHEDULING=1
```

Set these on the control-plane process environment, not on an ordinary Pod.
For HA, both flags also require fresh explicit `ha-runtime-bound` configuration
with matching `ha_remote_runtime_policy` on every candidate. The separately
persisted policy is immutable; legacy `ha-api-only` prefixes remain off/off.
Workers must complete explicit root-owned mesh and assigned-runtime setup as
described in [worker networking](worker-network.md).

The opt-in protected health bootstrap may pre-materialize a desired-only
`Pending` Pod after a fresh exact enrolled worker reports runtime/network
availability and its active nonretired mesh attachment has been durably
allocated. Current eligible peer allocations converge first. No mesh ACK is
invented: this immutable Node-owned reservation does not authorize a sandbox,
Service lease, capacity, or Ready. The worker sees the reservation in the
complete assignment LIST, but its protected runtime-spec requires a genuine
current guarded mesh ACK and host prerequisites. The worker still checks its
supervised local mesh lease and actual host proof before CRI; readiness still
requires the observed health container, guarded CNI and Service/DNS. A clean
worker with CNI not yet configured cannot meet the runtime/network report
condition; this pre-reservation is particularly useful after actual host apply
followed by an unsuccessful ACK attempt.

The [exact qualification run 53293716952](https://github.com/harchuk/bloodk8s/actions/runs/53293716952)
on `4e9910b` passed all six jobs after retrying a dependency download reset and
a post-revoke read timeout. Actual isolated native worker qualification
withheld the first ACK request before transmission after genuine host apply,
verified closed kernel gates and no CRI workloads, then obtained an actual
native heartbeat. The protected desired Pod existed before ACK, remained
Pending, and its executable payload and Service lease were denied. The first
actual ACK retained the exact Pod UID and resourceVersion; an actual
supervised execution subsequently produced a real Running health application,
CNI receipt, capability, and quarantine/revocation denial. The two bound
encrypted etcd layouts independently verified the reported-only protocol
denials, including an unacknowledged runtime report, wrong identity/epoch,
heartbeat expiry and revoked enrollment, without any actual CRI/ACK. See
[sanitized evidence](benchmarks/early-health-reservation-20270102.json).
This does not qualify full multi-VM runtime HA or a general latency gain.

A remote Node is only Ready and allocatable while its exact current
authenticated enrollment/session, guarded mesh lease, protected real health
sandbox, Service/DNS receipt and execution-capability inventory are valid.
Both Node readiness and scheduling require a conservative two-second lease
margin. A heartbeat alone is not readiness. The scheduler repeats that proof
against the same current snapshot immediately before the global revision CAS,
including resource reservations, Pod UID/RV and exact Node UID/session epoch.

Only the documented executable remote Pod subset with `restartPolicy: Always`
(or the default) is eligible. Local PVCs and unsupported remote spec fields
remain ineligible for remote placement. Loss of the current proof cordons the
Node and zeroes allocatable values for new placements; stopping opt-in does
not silently evict, transfer or reassign an older worker's workloads. Finite
workloads, terminal retention and fenced lost-worker recovery are separate
gates. The manually dispatched GitHub Actions `multi-vm-ha.yml` qualification
exercises the explicit opt-in path.


For HA candidates, the two remote flags are accepted only with an explicitly
fresh ha-runtime-bound prefix and matching durable config policy; legacy
ha-api-only defaults off/off. See [HA runtime policy](ha-runtime-policy-design.md).
Standalone qualification retains its separate established flags.
