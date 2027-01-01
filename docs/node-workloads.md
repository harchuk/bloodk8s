# Node-scoped workload assignment protocol

The private, authenticated node protocol exposes only the identities of
already-assigned Pods. It does **not** currently distribute executable
runtime specifications or establish remote container/network readiness.
See [node identity](node-identity.md) for the dedicated mTLS enrollment and
heartbeat protocol.

A verified node certificate, current enrollment UID/generation/fingerprint,
and exact registered session epoch are required. A server-received
heartbeat must be no more than 30 seconds old; a missing heartbeat,
future timestamp, stale epoch or unavailable identity is denied. The
built-in local runtime does not use this remote protocol.

## Read assignments

```
GET /internal/v1/nodes/{node}/session/{epoch}/workloads
GET /internal/v1/nodes/{node}/session/{epoch}/workloads/{namespace}/{pod}
```

Each Pod must have matching `spec.nodeName`, server-owned Node UID and
binding epoch. The node receives only name, namespace, Pod UID,
resourceVersion, binding identity, declared container names, previous report
sequence and whether the assignment is being deleted. No PodSpec, image,
command, arguments, annotations, environment variables, Secret references
or values, volumes or other workload data are returned. A different
node's Pod and an absent Pod have the same 404 response. The list has an
explicit 256-item/128-KiB response bound and never silently truncates.
The response marks `runtimeSpecAvailable: false`.

Re-registration creates a new epoch. Existing old-epoch Pods are **not**
silently transferred. A future safe reassignment protocol must explicitly
fence the previous runtime before transferring ownership.

## Report observations

```
POST /internal/v1/nodes/{node}/session/{epoch}/workloads/{namespace}/{pod}/status
Content-Type: application/json
```

Example, for an already-bound Pod:

```json
{
  "uid": "bloodk8s-123",
  "resourceVersion": "123",
  "sequence": 1,
  "status": {
    "phase": "Pending",
    "containers": [
      {"name":"main","waitingReason":"ContainerCreating","restartCount":0}
    ]
  }
}
```

The UID and resourceVersion must exactly match the currently assigned
record. The per-Pod sequence must increase within the exact assignment
epoch; heartbeat sequence is a separate counter. Updates are conditional
on UID and resourceVersion at the same observed durable-store transaction
used to commit status and the protected report-sequence annotation. Stale
resourceVersions, UID/sequence replay and attempts to update terminal or
deleting Pods return 409 without mutation. Only the server can set report
sequence or assignment annotations.

The request body is capped at 4 KiB. The only accepted phases today are
`Pending` and `Unknown`. Container observations, when present, must cover
exactly the declared names (maximum 32), with unique names, bounded
nondecreasing restart counts and a fixed waiting-reason allowlist.
Once a node supplies container observations it cannot erase them to reset
restart counters. No arbitrary messages or values are accepted. The server
sets PodScheduled from the existing assignment and derives
Ready/ContainersReady as False or Unknown. It never accepts Running,
Ready=True, container IDs, network addresses, arbitrary Pod status fields,
or any spec/metadata mutation. These are contracts for a future verified
remote worker, not proof of real execution.

## Verification

The integration fixture enrolls two independently signed client
certificates through the actual TLS gateway, persists their sessions and
uses an offline disposable snapshot containing explicitly synthetic Node
and Pod assignments. The actual native API checks cross-node access,
non-disclosure, stale epochs/heartbeats, conditional UID/RV, sequence replay,
strict report fields, annotation protection and restart durability. The
fixture does not add a production assignment/seed route or claim remote CRI,
network or Node Ready verification.
