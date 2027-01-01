# Kubernetes REST compatibility contract

**Compatibility target, not Kubernetes conformance.** The native API implements the documented JSON subset; the TLS adapter additionally accepts strictly validated Kubernetes protobuf requests for the registered built-in collection create routes. The [measured client matrix](kubectl-matrix.md) exercises actual stock Linux amd64 kubectl v1.30.0, v1.36.8, v1.37.4 and v1.38.0, including typed imperative creation, against the real native API. The protobuf envelope uses the four-byte magic `k8s\x00` followed by an official encoded Unknown message; unknown nested fields and unsupported routes/encodings are rejected before JSON translation. Responses remain JSON; protobuf-only responses, unregistered GVKs and other protobuf write forms are not supported. See [protobuf transport](protobuf-transport.md) for exact limits. The historical v1.30 client is an interoperability baseline, not a recommendation to run EOL Kubernetes in production.

## Discovery and routing

Use Kubernetes wire JSON (camelCase, case-sensitive) and HTTP status codes. For simplicity return legacy discovery with plain `Content-Type: application/json`, including when clients offer aggregated discovery types **and JSON** in Accept. Do not send a legacy object marked as aggregated discovery. Prefer JSON for object responses; when clients request Table and permit JSON, return the typed object/list with the plain JSON content type, which kubectl uses as a fallback. Explicitly reject unsupported content negotiation when JSON is not acceptable.

| Method/path | Response |
|---|---|
| GET `/version` | VersionInfo JSON (e.g. major:"1", minor:"30", gitVersion:"v1.30.0-bloodk8s", gitCommit, gitTreeState, buildDate, goVersion:"", compiler:"blood", platform:"linux/amd64"). The reported version is the API compatibility target, not Kubernetes source version. |
| GET `/api` | `{"kind":"APIVersions","apiVersion":"v1","versions":["v1"],"serverAddressByClientCIDRs":[]}` |
| GET `/apis` | APIGroupList with apps group below. |
| GET `/apis/apps` | `{"kind":"APIGroup","apiVersion":"v1","name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"}}` |
| GET `/api/v1` | APIResourceList groupVersion:"v1" (resources below). |
| GET `/apis/apps/v1` | APIResourceList groupVersion:"apps/v1". |
| GET `/healthz`, `/livez` | 200 if process healthy. |
| GET `/readyz` | 200 only when state is recovered and required runtime/network dependencies are ready; failure otherwise. |

Example apps group list:

```json
{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"},"serverAddressByClientCIDRs":[]}]}
```

Example core discovery record:

```json
{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":[{"name":"pods","singularName":"pod","namespaced":true,"kind":"Pod","shortNames":["po"],"verbs":["get","list","watch","create","update","patch","delete"]},{"name":"pods/log","singularName":"","namespaced":true,"kind":"Pod","verbs":["get"]}]}
```

Other discovery entries: `namespaces/ns/Namespace` (cluster scope), `nodes/no/Node` (cluster), `services/svc/Service` (namespace), `deployments/deploy/Deployment`, `replicasets/rs/ReplicaSet` (both namespaced, apps/v1). Include accurate verbs only. A scale subresource is named `deployments/scale`, namespaced true, kind:"Scale", group:"autoscaling", version:"v1", verbs:["get","patch","update"]. Expose `replicasets/scale` with same convention if implemented. Optional status endpoints `pods/status`, `nodes/status`, `deployments/status`, `replicasets/status` must not be advertised before they work. Endpoints and EndpointSlices can be added to core/discovery.k8s.io only with actual implementations. No discovery group should advertise an endpoint that returns an invented success.

## Resource paths and CRUD

Use core prefix `/api/v1` and apps prefix `/apis/apps/v1`.

- Cluster-scoped collection: `{prefix}/namespaces`, `{prefix}/nodes`. Instance appends `/{name}`.
- Namespaced collection: `{prefix}/namespaces/{ns}/{resource}`. Instance appends `/{name}`.
- Across all namespaces: GET `{prefix}/{resource}` lists objects in all namespaces. Do not accept writes here for namespaced resources.
- POST collection, GET collection/item, PUT item, PATCH item, DELETE item; honor actual scope and reject path/body name/namespace mismatches.
- List shape `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"23"},"items":[]}`. DeploymentList uses apiVersion apps/v1, ReplicaSetList uses apps/v1. Return `items:[]` rather than null.
- Assign unique opaque UID, UTC RFC3339 creationTimestamp, string resourceVersion and meaningful generation on creation. Default namespace from URL. Do not let clients replace immutable UID or move resources. Use actual label/field filtering.
- POST returns 201 with the created object; successful replace/patch returns 200 with updated object; DELETE may return 200 Status or 202 during asynchronous cleanup, but must not disappear until pending cleanup is durably represented. Support default Background propagation. Default Deployment cascade must clean up owned ReplicaSets, Pods, CRI sandboxes, containers and logs, not arbitrary label matches. Use ownerReferences + UID.
- `fieldManager` and `fieldValidation` are accepted query parameters from kubectl. Validate data, reject unsupported features clearly, do not incorrectly advertise server-side apply or managed fields. Implement RFC 7386 JSON merge-patch at minimum, including null deletion. If claiming general Kubernetes PATCH compatibility, also implement JSON Patch and typed strategic merges or document them as unsupported. Honor `dryRun=All` without any state/runtime mutation, or reject explicitly. Never perform side effects for a dry-run.
- Increment resourceVersion atomically on meaningful desired or observed changes and persist last revision across restarts. A PUT/PATCH with stale explicit resourceVersion must give 409 Conflict. Spec changes increment generation; status-only modifications don't. Prevent direct clients spoofing runtime status on normal write paths; reconcile from CRI. Avoid duplicate status churn.
- Support labelSelector equality, inequality, set syntax per Kubernetes labels; fieldSelector at least metadata.name and metadata.namespace, optionally spec.nodeName/status.phase. Reject unsupported fields/grammar with 400. All label clauses are conjunctive. kubectl logs and expose depend on actual selectors. Limit and continue: honor pagination at a consistent snapshot, or return a complete list where appropriate without pretending an incomplete list is complete. kubectl defaults to limit=500.

### Status errors

Send `apiVersion:"v1",kind:"Status",status:"Failure"` plus reason, message, code (matching HTTP) and optional details. Example:

```json
{"apiVersion":"v1","kind":"Status","status":"Failure","message":"pods \"nginx-abc\" not found","reason":"NotFound","details":{"name":"nginx-abc","kind":"pods"},"code":404}
```

Use 400 BadRequest for malformed syntax/selectors, 404 NotFound, 405 MethodNotAllowed, 409 AlreadyExists/Conflict, 410 Gone for unavailable historical revisions, 415 UnsupportedMediaType, 422 Invalid for schema/spec violations, 429 TooManyRequests for capacity protection, 503 ServiceUnavailable for temporary backend unavailability. Prefer clear Status errors to empty responses or synthetic objects. Do not return 200 on error.

## Representative objects

These are **illustrative wire shapes**, not test fixtures or precomputed success statuses. Replace all sample identifiers, timestamps, addresses and resource observations with actual values.

### Namespace and Node

```json
{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default","uid":"namespace-uid","resourceVersion":"1","creationTimestamp":"2027-01-01T00:00:00Z"},"spec":{},"status":{"phase":"Active"}}
```

```json
{"apiVersion":"v1","kind":"Node","metadata":{"name":"blood-local","uid":"node-uid","resourceVersion":"2","labels":{"kubernetes.io/arch":"amd64","kubernetes.io/os":"linux","kubernetes.io/hostname":"blood-local"},"creationTimestamp":"2027-01-01T00:00:00Z"},"spec":{},"status":{"capacity":{"cpu":"4","memory":"8192Mi","pods":"110"},"allocatable":{"cpu":"4","memory":"7680Mi","pods":"110"},"conditions":[{"type":"Ready","status":"True","reason":"RuntimeReady","message":"CRI and CNI available","lastHeartbeatTime":"2027-01-01T00:00:00Z","lastTransitionTime":"2027-01-01T00:00:00Z"}],"addresses":[{"type":"InternalIP","address":"192.0.2.1"},{"type":"Hostname","address":"blood-local"}],"nodeInfo":{"architecture":"amd64","operatingSystem":"linux","kubeletVersion":"v1.30.0-bloodk8s","containerRuntimeVersion":"containerd://2.0.0"}}}
```

Node allocatable CPU/memory must represent actual local capacity minus explicit reservations. Sum admitted container requests in millicores/bytes, reject unsupported quantity syntax; don't schedule onto NotReady or unschedulable node. Account for requested resources even while runtime is starting. The example values are not defaults to hardcode.

### Deployment create payload

This shape is generated by `kubectl create deployment nginx --image=nginx --replicas=2` (namespace may be omitted from body, as can other optional/defaulted fields). A namespace is taken from request path.

```json
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"nginx","labels":{"app":"nginx"}},"spec":{"replicas":2,"selector":{"matchLabels":{"app":"nginx"}},"template":{"metadata":{"labels":{"app":"nginx"}},"spec":{"containers":[{"name":"nginx","image":"nginx","resources":{}}]}}}}
```

Default replicas=1, validate selector nonempty and matching template labels, validate container names/images and pod restartPolicy=Always for Deployment. Persist the admitted spec, server-assigned metadata, status fields observedGeneration, replicas, updatedReplicas, readyReplicas, availableReplicas, unavailableReplicas and conditions representing observed progress. Reconcile by durable ownership, creating an owning Deployment → ReplicaSet → Pod chain; every Pod must inherit app labels and template, with unique names and UIDs.

ReplicaSet shape includes `apiVersion:"apps/v1",kind:"ReplicaSet"`, metadata name/namespace/uid/resourceVersion and ownerReferences (Deployment UID), spec.replicas/spec.selector/spec.template with optional observedGeneration and real status counts. A Pod has ownerReferences to its ReplicaSet, not a Deployment label heuristic.

### Pod

```json
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"nginx-abc-def","namespace":"default","uid":"pod-uid","resourceVersion":"17","creationTimestamp":"2027-01-01T00:00:00Z","labels":{"app":"nginx"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"nginx-abc","uid":"replicaset-uid","controller":true}]},"spec":{"nodeName":"blood-local","restartPolicy":"Always","containers":[{"name":"nginx","image":"nginx","resources":{"requests":{"cpu":"100m","memory":"64Mi"}}}]},"status":{"phase":"Running","hostIP":"192.0.2.1","podIP":"10.244.0.2","podIPs":[{"ip":"10.244.0.2"}],"startTime":"2027-01-01T00:00:01Z","conditions":[{"type":"PodScheduled","status":"True"},{"type":"Ready","status":"True"},{"type":"ContainersReady","status":"True"},{"type":"Initialized","status":"True"}],"containerStatuses":[{"name":"nginx","image":"nginx","imageID":"sha256:observed-image-digest","containerID":"containerd://actual-container-id","ready":true,"restartCount":0,"state":{"running":{"startedAt":"2027-01-01T00:00:01Z"}},"lastState":{}}]}}
```

No runtime ID before creating container; no `Running` or readiness until CRI observes container running AND valid sandbox/network status. A waiting state is `{"waiting":{"reason":"ContainerCreating"}}`, terminated state includes real exitCode, reason, startedAt, finishedAt. For a restarted container preserve lastState and increment restartCount based on observed attempts. Pods with scheduling failure remain Pending and have PodScheduled=False with reason Unschedulable. Failed image pull remains Pending with a real error, not Running. Support restartPolicy Always/OnFailure/Never for directly submitted Pods.

### Scale and expose

Scale request: `PATCH /apis/apps/v1/namespaces/default/deployments/nginx/scale` with `Content-Type: application/merge-patch+json`, body `{"spec":{"replicas":3}}`.

Return `{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"nginx","namespace":"default","uid":"deployment-uid","resourceVersion":"24"},"spec":{"replicas":3},"status":{"replicas":2,"selector":"app=nginx"}}`. GET same path retrieves view; PUT supports explicit preconditions. Scale status is observed count; update Deployment spec and revision atomically. Negative counts invalid.

Expose obtains Deployment and its selector, then creates Service; `--port=80` supplies port even if the deployment lacks container ports. Accept payload similar to:

```json
{"apiVersion":"v1","kind":"Service","metadata":{"name":"nginx","labels":{"app":"nginx"}},"spec":{"selector":{"app":"nginx"},"type":"ClusterIP","ports":[{"port":80,"protocol":"TCP","targetPort":80}]}}
```

Allocate an unused stable ClusterIP from service CIDR; set clusterIPs consistently if emitted. Support TCP, integer targetPort (defaults port) and, if advertised, named port resolution. Update rules as actual ready Pod IPs change; scope matching to Service namespace. For no ready endpoints fail the request/connection rather than routing to unrelated Pods. Service DNS: `nginx.default.svc.cluster.local` -> actual stable ClusterIP and namespace-local short name via Pod DNS search domains. Configure CoreDNS against real records or a real supported API; CoreDNS Kubernetes plugin typically needs Pods, Services, EndpointSlices and Namespaces list/watch, not merely Service objects. A generated CoreDNS hosts file updated atomically on service reconciliation (+ reload) is a possible simpler A-record subset; explicitly document SRV/AAAA/headless limitations.

## Watch and logs

Watch GET collection query `watch=true&resourceVersion=23&timeoutSeconds=30` returns a streaming HTTP 200 application/json body, one complete object per event, newline separated, flushed promptly:

```
{"type":"ADDED","object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"new","namespace":"default","resourceVersion":"24"},"spec":{},"status":{}}}
{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"new","namespace":"default","resourceVersion":"25"},"spec":{},"status":{"phase":"Running"}}}
```

Illustration only; send complete real resource representations. Watch registration must race safely against changes, using atomic snapshot/revision and replay from monotonic event history, then live updates. `DELETED` includes last object with deletion revision. A label changing from matched to unmatched is DELETED for the filtered watch; unmatched to matched is ADDED. Honor timeout/cancellation, bound watcher buffers, never allow one client to block reconciliation. On stale history send 410 Gone (or ERROR WatchEvent Status when stream already started); reconnecting clients relist. Optional BOOKMARK only when supported. `resourceVersion=0` may deliver initial state; do not claim WatchList/sendInitialEvents support unless implemented.

Logs flow: Deployment GET, Pod LIST with deployment selector, optionally Pod WATCH when empty, then `GET /api/v1/namespaces/{ns}/pods/{pod}/log?container=nginx`. Return `text/plain` real container stdout/stderr, not JSON or synthetic status. CRI log format contains timestamp stream tag followed by message; parse F/P records, merge partial lines, hide prefix unless timestamps requested. Support container selection, `tailLines`, `previous`, `timestamps` and `follow` if claiming them; required base command has no extra flags. Verify pathname comes from the observed runtime log and is constrained to configured log directory, not from arbitrary client input. The standard deployment log command selects one matching Pod (not naturally all replicas).

## Acceptance protocol

Pin a kubectl artifact and verify checksum against official release checksum. Execute **unmodified** kubectl with a generated isolated kubeconfig, not against any existing user's cluster. Server should bind loopback only unless a real authenticated TLS mode is implemented. In CI use a disposable root-capable Linux amd64 runner with its own containerd root/state/socket and CNI paths; do not alter or clean up other workloads. Script must fail on missing prerequisites and print exactly which checks passed. Do not infer a pass from source inspection, JSON hard-coded examples, or unit test mocks.

1. `kubectl get nodes` (must observe real Ready), `kubectl get namespaces`.
2. `kubectl create deployment nginx --image=nginx --replicas=2`; poll with deadline until two matching Running Pods, IDs distinct and backed by CRI; `kubectl get pods`.
3. Fetch real logs with `kubectl logs deployment/nginx`. Create a request to nginx and verify its access log contains a unique expected path; a successful empty response is not sufficient proof.
4. Delete one Pod; record old UID and container ID, verify fresh UID/CRI ID and desired count recovery. Stop/fail one container through the dedicated test CRI socket; verify restartCount increases, old ID replaced and new container Running. Test Never/OnFailure separately with direct Pods, if claiming these policies.
5. `kubectl scale deployment nginx --replicas=3`, wait for exactly three owning Pods/sandboxes with actual running container IDs; then scale down and confirm old runtime resources removed. Assert scheduler refuses an oversized CPU/RAM request and does not create a CRI container for that Pod.
6. `kubectl expose deployment nginx --port=80`; `kubectl get services`. From a real separately scheduled probe Pod (run command or exec if implemented), issue HTTP to ClusterIP and to DNS name, verify 200 and at least one backend; check endpoint replacement after a Pod deletion. Test Pod-to-Pod IP connectivity.
7. Restart bloodk8s without wiping state or runtime; verify same persisted object UIDs, Service IP, desired replica count and runtime adoption/no duplicate owned containers. Watch revision monotonicity across restart and correct replay/history expiration. Keep a watch while creating/removing a Pod and assert observed events, not just initial list.
8. `kubectl delete deployment nginx` then wait for owned Pods/ReplicaSet and **their** CRI resources to vanish (Service remains unless explicitly deleted, consistent with kubectl expose creating a separate object). Explicitly delete Service and check IP/DNS/NAT cleanup. Verify unrelated resources untouched.
9. Negative tests: missing namespace, duplicate name, stale resourceVersion, invalid replica count or selector, unsupported media type, dry-run no runtime changes, workload with invalid image remains non-Running. Add CRUD/watch tests for every advertised resource.

## Blood capability review

At anomalyco/blood commit `19b5664860996442578fadc53f7d9a1cf58743ac`, inspected actual repository sources:

- Native HTTP client/server/router: [docs/guide/http.md](https://github.com/anomalyco/blood/blob/19b5664860996442578fadc53f7d9a1cf58743ac/docs/guide/http.md), [pkg/http](https://github.com/anomalyco/blood/tree/19b5664860996442578fadc53f7d9a1cf58743ac/pkg/http). `http.App`, lower-level `BoundServer`, `serve_with` tick callback, methods/headers/query/body access, typed JSON serialization and streaming primitives are present. The high-level Response helper by itself does not establish the correctness of an indefinite chunked Kubernetes watch; test the chosen lower-level streaming API. Native HTTP serving is plausible and should be used instead of reimplementing the API in another language.
- [std/json](https://github.com/anomalyco/blood/tree/19b5664860996442578fadc53f7d9a1cf58743ac/std/json), [pkg/proto](https://github.com/anomalyco/blood/tree/19b5664860996442578fadc53f7d9a1cf58743ac/pkg/proto) and [pkg/grpc](https://github.com/anomalyco/blood/tree/19b5664860996442578fadc53f7d9a1cf58743ac/pkg/grpc) exist; this does not prove CRI Unix socket transport or compatible Kubernetes message generation. Validate real calls independently. An adapter is transport-only while Blood owns orchestration decisions.
- Review is source-level only. No compilation/server/CRI execution is claimed in this document.

## Primary references

- [Kubernetes API concepts (discovery, resource versions, watch, content negotiation)](https://kubernetes.io/docs/reference/using-api/api-concepts/)
- [Deployment API](https://kubernetes.io/docs/reference/kubernetes-api/apps/deployment-v1/)
- [Kubernetes labels and selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/)
- [Service](https://kubernetes.io/docs/concepts/services-networking/service/)
- [DNS for Services and Pods](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/)
- [kubectl logs](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_logs/)
- kubectl v0.30.0 source: [Create Deployment](https://github.com/kubernetes/kubectl/blob/v0.30.0/pkg/cmd/create/create_deployment.go), [scale transport](https://github.com/kubernetes/kubectl/blob/v0.30.0/pkg/scale/scale.go), [discovery](https://github.com/kubernetes/client-go/blob/v0.30.0/discovery/discovery_client.go), [typed Deployment client](https://github.com/kubernetes/client-go/blob/v0.30.0/kubernetes/typed/apps/v1/deployment.go).
- kubectl v0.34.0 source: [table Accept handling](https://github.com/kubernetes/kubectl/blob/v0.34.0/pkg/cmd/get/get.go), [logs for workloads](https://github.com/kubernetes/kubectl/blob/v0.34.0/pkg/polymorphichelpers/logsforobject.go), [typed Deployment protobuf preference](https://github.com/kubernetes/client-go/blob/v0.34.0/kubernetes/typed/apps/v1/deployment.go), [default protobuf behavior](https://github.com/kubernetes/client-go/blob/v0.34.0/rest/request.go).
