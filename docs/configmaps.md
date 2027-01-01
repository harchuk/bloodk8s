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
