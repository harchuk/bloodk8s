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
support JSON merge patch only; the bounded Deployment Apply contract is below. Other workload resources do not implement server-side apply.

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
`k:{"name":"..."}` entries. No native YAML-wire parsing, dry-run,
ownership reset/migration, or unimplemented resource Apply is claimed.
Stock kubectl applies complete valid manifests in JSON request form; raw
partial Apply requests use the same strict media type and are validated
after merge. RBAC requires patch and, for creation, create. No claim of
full GitOps-controller compatibility is made.
