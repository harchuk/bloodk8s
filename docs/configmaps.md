# ConfigMap configuration

The native Kubernetes API supports namespaced `core/v1 ConfigMap` resources,
including discovery (`cm`), creation, get/list/watch, JSON merge patch,
resourceVersion-checked replacement and deletion. ConfigMaps are persisted in
the same cluster state and revision journal as other resources. Namespace
deletion refuses undrained ConfigMaps.

```sh
kubectl create configmap app-config --from-literal=mode=production
kubectl get cm app-config
kubectl patch cm app-config --type=merge -p '{"data":{"mode":"safe"}}'
```

A Pod, or a Pod template in a Deployment or ReplicaSet, can select a text key:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: configured
spec:
  containers:
  - name: probe
    image: docker.io/library/busybox:1.36.1
    command: ["sh", "-c", "echo $APP_MODE; sleep 3600"]
    env:
    - name: APP_MODE
      valueFrom:
        configMapKeyRef:
          name: app-config
          key: mode
    - name: FEATURE
      valueFrom:
        configMapKeyRef:
          name: app-config
          key: feature
          optional: true
```

The Blood kubelet resolves the referenced map from the Pod's own namespace,
before image pull/container creation, and supplies actual CRI KeyValue pairs.
Missing required maps or keys leave the affected container Pending with
`CreateContainerConfigError`; reconciliation retries when configuration is
provided. Missing optional keys and maps are omitted, not manufactured as empty
strings. A present empty string is preserved. A ConfigMap update does not
restart or dynamically change an existing container; a replacement container
reads the new value at creation time.

`immutable: true` prevents changes to data or resetting the flag, but metadata
can still be changed; the ConfigMap can be deleted.

This implementation currently supports textual data (64 KiB combined key and
value budget, NUL-free values), not `binaryData`, `envFrom`, volume projection,
Secrets, downward API, or Kubernetes `$(VAR)` expansion. Unsupported reference
fields are rejected. Keep confidential values out of ConfigMaps. ConfigMap
contents may be visible to authorized readers and to the private persisted
state; CI uses non-confidential test values. Explicit namespaced RBAC permits
ConfigMap access only when granted. As in Kubernetes, a principal who can
create Pods in a namespace can consume that namespace's ConfigMaps.

Reference: [ConfigMaps](https://kubernetes.io/docs/concepts/configuration/configmap/),
[ConfigMap v1 API](https://kubernetes.io/docs/reference/kubernetes-api/core/config-map-v1/).

## Server-side apply (ConfigMap scope)

```sh
kubectl apply --server-side --field-manager=config-gitops -f config.yaml
kubectl get configmap example --show-managed-fields -o yaml
# Deliberately transfer ownership of conflicting fields:
kubectl apply --server-side --field-manager=config-gitops --force-conflicts -f config.yaml
```

The native API implements declarative ownership for individual `data`,
`metadata.labels` and `metadata.annotations` map keys, and the `immutable`
boolean. Same-value claims share ownership. A conflicting value returns
HTTP 409 without mutating any fields or resourceVersion; force transfers
the changed field's ownership only. Omitting a previously applied field
relinquishes the manager's claim and deletes it only when no other manager
owns that field. An ordinary create/replace/patch records changed fields as
Update ownership and releases removed fields; unchanged fields retain their
owners. Existing records created before this implementation have no inferred
ownership. Apply does not require or use a last-applied annotation.

The object and Kubernetes-shaped `metadata.managedFields` (`FieldsV1`)
are committed together, persisted and replayed after restart. The Apply
manager is not a security principal. RBAC requires patch to modify an existing
ConfigMap and both create and patch for a missing ConfigMap. The immutable
data rule and all admission checks apply even with force. Arbitrary clients
cannot reset or forge managedFields; an ordinary replacement may round-trip
identical fields, and omission does not clear ownership.

Limits: 32 manager/operation pairs, 1,024 total managed field claims and
32 KiB encoded ownership per ConfigMap; manager names are 1–128 printable
ASCII bytes. Empty maps do not themselves acquire ownership, explicit null
and unsupported fields are rejected. Raw Apply requests accept JSON bodies
(the representation kubectl sends) under `application/apply-patch+yaml`;
native YAML-wire decoding, CSA ownership migration/reset and
schema-driven associative list ownership are not implemented. Deployment and
Service have their own [bounded Apply contracts](client-side-apply.md);
remaining kinds reject server-side apply. Client-side apply continues to work.

Reference: [Kubernetes Server-Side Apply](https://kubernetes.io/docs/reference/using-api/server-side-apply/).

Bounded [server dry-run](local-dry-run.md) previews the same ConfigMap
admission and managed fields without a resource or journal write. Both
remote etcd formats use the same capacity and current-owner proof.
