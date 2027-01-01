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
