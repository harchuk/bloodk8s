# Client-side apply

The API accepts Kubernetes client-side `kubectl apply -f manifest.yaml` and strategic
merge patches for supported resource kinds. OpenAPI v2/v3 advertises the supported
patch metadata. ConfigMap server-side apply is documented separately in [ConfigMaps](configmaps.md#server-side-apply-configmap-scope).

Maps merge recursively. Null values remove members; ordinary lists replace.
Pod and workload-template containers and environment variables merge by name;
container ports merge by containerPort, and Service ports by port. A keyed list
must have unique merge keys; use JSON merge patch for lists with ambiguous port
numbers. The API supports map/list replace, keyed-item delete, keyed-list element
ordering, and retainKeys on Deployment strategy. Unknown directives, unsupported
list operations and malformed merge keys fail explicitly (422) rather than being
persisted or treated as JSON merge patch. Existing server admission, immutable
fields, and resourceVersion preconditions remain in force. Scale continues to
support JSON merge patch only; bounded Deployment and Service Apply contracts are below. Other workload resources do not implement server-side apply.

## Bounded Deployment server-side apply

```sh
kubectl apply --server-side --field-manager=deployment-gitops -f deployment.yaml
kubectl get deployment example --show-managed-fields -o yaml
# Transfer ownership of deliberately conflicting modified fields:
kubectl apply --server-side --field-manager=deployment-gitops --force-conflicts -f deployment.yaml
```

The native Deployment Apply implementation supports these paths only:

- Individual root and Pod-template metadata labels and annotations.
- Replica count and individual selector matchLabels (selector remains immutable).
- Pod template restartPolicy Always.
- The associative container list, keyed by container name. Membership and
  image, imagePullPolicy, workingDir, command and args are independent fields;
  command/args are atomic ordered lists. Existing container order remains
  stable, newly added keyed items append.

As with ConfigMap ownership, equal claims share a field, conflicts fail
before mutation, force transfers changed claims, and omission relinquishes
previous ownership. A container omitted by its manager is removed only when
no other manager owns its membership or children. If removing a required
field would make the resulting Deployment invalid, admission rejects the
entire operation. Deployment reconciliation and generation/status remain
server-owned; a semantically identical spec does not trigger a rollout.
Ordinary writes and scale transfer ownership of changed supported fields.

Apply **rejects** unsupported fields and existing live Pod templates that
contain unsupported SSA paths, including environment variables and Secret
references, ports, resources, Pod/container security contexts, probes,
volumes, tolerations, node selectors, and strategy. This does not prohibit
those fields through existing independently validated ordinary CRUD/strategic
merge operations where the API supports them. The narrow Apply contract
must never implicitly remove or overwrite their values. Use client-side
apply for workloads outside this subset.

Manager names and ownership limits match the ConfigMap profile (32 managers,
1024 claims, 32 KiB owned fields), with Kubernetes FieldsV1 keyed
`k:{"name":"..."}` entries. No native YAML-wire parsing,
ownership reset/migration, or unimplemented resource Apply is claimed.
Stock kubectl applies complete valid manifests in JSON request form; raw
partial Apply requests use the same strict media type and are validated
after merge. RBAC requires patch and, for creation, create. No claim of
full GitOps-controller compatibility is made.

## Bounded Service server-side apply

```sh
kubectl apply --server-side --field-manager=service-gitops -f service.yaml
kubectl get service example --show-managed-fields -o yaml
```

The supported Service subset follows core/v1 field topology:

- Root labels and annotations have granular key ownership.
- `spec.selector` is an **atomic** map. A changed selector is a conflict
  with another owner; force replaces the entire map, not only some keys.
- `spec.ports` is an associative list keyed by `(port, protocol)`; omitted
  protocol means TCP. Membership, name and targetPort are separately owned.
  Existing item order is stable; newly added keys append. Apply input is
  bounded to 64 ports in both an input and the cumulative resulting object
  (ordinary headless admission still limits 16). An unowned legacy Service
  outside this profile may retain ordinary CRUD without partial ownership;
  writes cannot silently discard an existing managedFields history.
- ClusterIP type, IPv4/SingleStack and `publishNotReadyAddresses: false`
  are the only supported variants. The native admission rules still require
  a non-empty selector and valid port names/targets.
- Allocated `clusterIP` and `clusterIPs` remain server-owned immutable
  identity, not fields that omission can prune. `clusterIP: None` (and
  optionally `clusterIPs: [None]`) may specify a headless Service on create
  or match an existing headless Service. A numeric IP in an Apply manifest,
  or a change between allocated and headless, is refused.

Equal claims share ownership, conflict fails without any mutation, and force
transfers only changed fields. Omission removes own unshared fields and port
membership only if nobody else owns its children; invalid resulting Services
are rejected atomically. Ordinary writes transfer changed field ownership.
Service Apply evaluates namespace, old object and namespaced RBAC patch/create
permission from one validated state snapshot; the exact global/UID/RV/owner
CAS refuses changes against a newer snapshot, including a replacement target
or revoked binding. The credential is revalidated before commit or no-op
response. This introduces an explicit complete admission snapshot and final
revision fence for this resource profile; contending writes may return a
retryable conflict rather than compromising ownership or reserving a stale VIP.
The normal Service controller and endpoint/traffic rules consume the resulting
validated desired spec. No status, NodePort, LoadBalancer, ExternalName,
selector-less Services, or arbitrary schema-driven Apply support
is implied. Manager and ownership limits match the ConfigMap profile.

The exact primary runtime [CI job 164990856783](https://github.com/harchuk/bloodk8s/actions/runs/53276752677/job/164990856783)
passed standard kubectl Service SSA against real nginx containers: forced
atomic selector emptied actual Endpoints/EndpointSlices, Pod HTTP and
Service DNS still worked but the empty Service stopped forwarding. Force
restoration republished actual Ready endpoints and restored ClusterIP and
Service FQDN HTTP with the same Service UID/VIP. This qualifies the tested
single-node TCP HTTP ClusterIP path, not arbitrary protocols, multi-node
availability or full Kubernetes conformance. The full actual TLS API/Helm/
restart [job 164990856906](https://github.com/harchuk/bloodk8s/actions/runs/53276752677/job/164990856906)
also passed. See [Service SSA evidence](benchmarks/service-ssa-20270102.json).


### Template-based GitOps smoke

The CI scenario pins the official [Helm v4.3.3 release](https://github.com/helm/helm/releases/tag/v4.3.3)
by SHA-256, runs `helm template --dry-run=client` on a local chart, and uses
standard `kubectl apply --server-side` for its supported ConfigMap, zero-replica
Deployment and Service manifests. It verifies create, no-op and changed values
with stable Service UID/VIP. This is **template rendering plus kubectl Apply**,
not Helm release installation/history, Helm hooks, full Argo CD, Flux or general
Kubernetes conformance.

For the three supported managed resources, [server dry-run](local-dry-run.md)
projects the same field ownership and conflict behavior without persisting
state. The actual `kubectl diff --server-side` path uses that preview. Remote
etcd previews use the same exact capacity plan and current writer proof.
