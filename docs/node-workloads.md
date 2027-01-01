# Node-scoped workload assignment protocol

The private, authenticated node protocol exposes the identities of
already-assigned Pods and a separate audited, bounded executable specification
for compatible assignments. It does **not** establish remote container/network readiness.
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
The response marks `runtimeSpecAvailable` true only for a nonterminal,
non-deleting assignment in the executable profile below. This is
compatibility information, not a claim of runtime or network readiness.

Re-registration creates a new epoch. Existing old-epoch Pods are **not**
silently transferred. A future safe reassignment protocol must explicitly
fence the previous runtime before transferring ownership.

## Fetch the executable specification

```
GET /internal/v1/nodes/{node}/session/{epoch}/workloads/{namespace}/{pod}/runtime-spec/{uid}/{resourceVersion}
```

The exact current Pod UID and resourceVersion appear in the path, which
the TLS gateway signs with the certified node identity and request bytes.
The native endpoint rechecks the active enrollment, fresh heartbeat,
current session, Node UID and exact binding epoch. Stale UID/RV returns
409; another node's or absent object returns 404. An unsupported or terminal
workload returns 422 with no partial runtime specification.

The response is a `RuntimeWorkload` containing only identity, binding and
the executable subset: image and pull policy, command/args, working
directory, CPU/RAM requests and limits, declared TCP/UDP container ports,
restart policy and hostname. Missing pull policy uses IfNotPresent and
missing restart policy uses Always, matching the existing local worker.
Node selector and tolerations are controller-only placement constraints;
they have already been evaluated and do not enter the runtime payload.

Admission rejects every unsupported runtime field, even when empty:
environment variables (literal or referenced), Secret/ConfigMap references,
volumes and mounts, user security contexts, probes, subdomain, init/sidecar
or host-network features are not in this protocol. No metadata annotations,
labels, owner references, user status or other credentials/values are
returned. Image references and command/args are necessary for actual
execution and are delivered exactly to the assigned node; do not embed
credentials in those fields. Requests and payloads are bounded (64-KiB
response; container first-profile limits; bounded argv). No secret lookup
or local path access happens in the API.

Every successful/attempted payload disclosure requires a metadata-only
audit request event, followed by its response status when the journal is
available. The audit contains node actor and Pod namespace/name, not
epoch, resourceVersion, image, command, args, or response body. If
pre-access audit cannot be written, the server refuses disclosure.

The node must still verify its exact current binding and actual mesh/CNI
receipt before any runtime mutation. A previous UID/RV payload cannot
authorize a new assignment after a session change or status update. This
endpoint alone does not authorize remote scheduling or assert Ready.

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

The request body is capped at 4 KiB. For this waiting-only route the only accepted phases are
`Pending` and `Unknown`. Container observations, when present, must cover
exactly the declared names (maximum 32), with unique names, bounded
nondecreasing restart counts and a fixed waiting-reason allowlist.
Once a node supplies container observations it cannot erase them to reset
restart counters. No arbitrary messages or values are accepted. The server
sets PodScheduled from the existing assignment and derives
Ready/ContainersReady as False or Unknown. It never accepts Running,
Ready=True, container IDs, network addresses, arbitrary Pod status fields,
or any spec/metadata mutation. This waiting-only route also clears any previous runtime sandbox proof. It is
not evidence of actual execution.

## Runtime observation contract

`POST /internal/v1/nodes/{name}/session/{epoch}/workloads/{namespace}/{pod}/runtime-status`

An enrolled worker may submit a complete runtime observation only after
reading actual CRI sandbox/container status and verifying its current
root-private CNI guard receipt. The worker is a trusted kubelet-equivalent
identity, not a remotely attested host. The API does not grant the ability
to create containers, change workload spec, or self-assign networking.

The JSON body is capped at 16 KiB, only for this route:

```json
{
  "uid": "bloodk8s-42",
  "resourceVersion": "61",
  "sequence": 4,
  "meshGeneration": 2,
  "receiptDigest": "<current exact 64-hex mesh ACK digest>",
  "sandbox": {"id": "<actual 64-hex CRI sandbox ID>", "podIP": "10.244.1.2"},
  "containers": [
    {"name": "main", "id": "<actual 64-hex CRI container ID>", "state": "RUNNING", "restartCount": 0}
  ]
}
```

States are RUNNING, CREATED, EXITED (requires integer exitCode 0..255),
and ABSENT (must omit id). All declared containers must appear exactly
once. Restart counters cannot regress, replacement IDs cannot reuse a
known prior attempt number, and duplicate live sandbox/IP/container
identities across the same node assignment are rejected. The sandbox
IP must be inside the exact currently allocated /24, excluding bridge,
network and broadcast addresses. An unavailable or unverified sandbox
must be reported using the waiting-only status route instead.

The authenticated certificate and durable enrollment/session, current
mesh ACK and allocation, Pod binding, UID, resourceVersion, and per-Pod
sequence all authorize this update. A conditional global snapshot revision
CAS rejects races with enrollment revocation, mesh changes, replacement,
or other changes. The API derives phase, readiness, and container state
from the reported facts; it does not accept supplied phase or readiness.
Only all declared containers actually observed running may become Ready.
Terminal outcomes are derived according to restartPolicy. A nonterminal
runtime observation persists a protected sandbox proof (including its
accepted report sequence and pre-update assignment resourceVersion).
No ACK or expired/mismatched receipt means no report mutation.

The freshness limit is 15 seconds from server receipt, additionally bounded
by current mesh ACK/heartbeat/enrollment validity. Controller reconciliation
first expires stale remote observations, clearing the proof and Pod IP and
setting Unknown while preserving assignment and restart counts. Expiry does
not evict, reschedule, or release the old worker's runtime ownership.

Runtime observation authorization can be tested independently of CRI.
Remote readiness and scheduling are not considered verified until
the actual worker and guarded CNI/CRI execution, status and cleanup pass
privileged end-to-end testing.

## Verification

The integration fixture enrolls two independently signed client
certificates through the actual TLS gateway, persists their sessions and
uses an offline disposable snapshot containing explicitly synthetic Node
and Pod assignments. The actual native API checks cross-node access,
non-disclosure, stale epochs/heartbeats, conditional UID/RV, sequence replay,
strict report fields, annotation protection and restart durability. The
fixture does not add a production assignment/seed route or claim remote CRI,
network or Node Ready verification.
