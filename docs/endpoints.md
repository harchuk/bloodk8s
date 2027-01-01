# Read-only Service endpoint interoperability

The Blood controller reconciles legacy core/v1 Endpoints and
discovery.k8s.io/v1 EndpointSlices from persisted Service and actual Pod
observations, before computing the service dataplane snapshot. Both views
use the same namespace, selector, Ready/Running state, valid assigned Pod
IP, and targetPort resolution as service forwarding.

The Endpoints object has the Service name. EndpointSlices are identified
by Service UID and stable port/chunk identity, with the standard
`kubernetes.io/service-name` and `endpointslice.kubernetes.io/managed-by`
labels. Each slice contains up to 100 addresses. Numeric and named target
ports support grouping Pods that resolve a Service port to different
backend ports. Each address contains its actual Pod targetRef/UID and
assigned node where available. Unready or mismatched Pods are omitted;
an empty Service has an empty Endpoints object and an empty slice. No
synthetic endpoint IPs are produced.

Endpoint objects are durably stored, have server-generated object identity
and resourceVersion, and support GET, LIST, selectors, pagination and WATCH.
They are not client-writable; discovery advertises only get/list/watch, and
RBAC/namespace-scoped access can grant their reads only. A Service owner
UID prevents accidentally overwriting another object's identity. The
controller removes obsolete slices and orphaned Endpoints after Service
deletion; a namespace cannot be deleted while owned endpoint objects
remain. Actual DNS and HTTP success are checked independently.

This is a single-stack, IPv4, ready-only implementation for selector-based
ClusterIP Services. Manual Endpoints, unready address publication, topology
hints, terminating endpoints and selector-less Service management are not
implemented. Service dataplane and endpoint records are separately observed:
an endpoint being Ready is not by itself evidence that host NAT rules or
DNS are correctly installed; Linux container E2E tests the actual traffic.

Native unit tests exercise ready/unready membership, named port grouping,
100-address slice bounds, idempotency and deletion. Real kubectl integration
against an absent runtime verifies empty views and durable watch events.
Linux runtime E2E compares the actual Ready Pod IP/UID set against both
endpoint API representations, removes/restores Service selectors and
independently verifies real HTTP/DNS.
