# Client-side apply

The API accepts Kubernetes client-side `kubectl apply -f manifest.yaml` and strategic
merge patches for supported resource kinds. OpenAPI v2/v3 advertises the supported
patch metadata. ConfigMap-only server-side apply is documented separately in [ConfigMaps](configmaps.md#server-side-apply-configmap-scope).

Maps merge recursively. Null values remove members; ordinary lists replace.
Pod and workload-template containers and environment variables merge by name;
container ports merge by containerPort, and Service ports by port. A keyed list
must have unique merge keys; use JSON merge patch for lists with ambiguous port
numbers. The API supports map/list replace, keyed-item delete, keyed-list element
ordering, and retainKeys on Deployment strategy. Unknown directives, unsupported
list operations and malformed merge keys fail explicitly (422) rather than being
persisted or treated as JSON merge patch. Existing server admission, immutable
fields, and resourceVersion preconditions remain in force. Scale continues to
support JSON merge patch only; other workload resources do not implement server-side apply.
