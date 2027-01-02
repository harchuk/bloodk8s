# Core/v1 Secret resource (authenticated encrypted storage only)

Secret CRUD, LIST and WATCH are available only when the active local or remote storage layout uses the verified authenticated encryption mode described in [storage encryption](storage-encryption.md). Plain local storage and plaintext etcd formats do not advertise Secret discovery/OpenAPI, and direct Secret routes refuse access. Native storage independently rejects any Secret write or historical/current Secret record in plaintext mode, including a disguised record kind or deleted journal item. Existing plaintext data containing Secret history cannot be silently migrated. Encryption failures, missing keyrings or tampered ciphertext fail closed rather than expose state.

The supported resource is namespaced `apiVersion: v1`, `kind: Secret`, `type: Opaque` (default). Other Secret types are rejected. `data` accepts canonical standard padded base64 strings (binary bytes allowed); `stringData` accepts strings and overrides same-name `data` values at write time. The top-level `stringData` field is never persisted or returned. Client-supplied metadata such as kubectl's last-applied configuration can contain sensitive text, so all of it receives the same encryption and authorization treatment. The decoded key/value budget is 24 KiB and the normalized object budget 48 KiB (plus bounded server metadata overhead), reflecting existing bounded remote item/journal capacity. Secret values, annotations and record contents are never placed into gateway plaintext payloads, logs, metrics or audit bodies. Secret table responses contain type, key count, age and limited object identity metadata only; Secret JSON and streaming responses use `Cache-Control: no-store`.

```sh
# With an encrypted backend already activated and the administrator kubeconfig:
kubectl create secret generic example --from-literal=example-key=placeholder
kubectl get secrets
kubectl patch secret example --type merge -p '{"stringData":{"example-key":"replacement"}}'
kubectl delete secret example
```

Do not supply real credentials in shell arguments or logs; use a private source file or protected stdin instead. `immutable: true` allows metadata-only updates and delete but rejects data changes or reverting immutable. The existing namespace reader credential cannot access Secrets. Only administrator or an explicitly authorized RBAC User may access a Secret. A RoleBinding (including one to a ClusterRole) is limited to its namespace; a ClusterRoleBinding with an explicit matching Secret verb can grant access across namespaces. No wildcard, namespaced-to-cluster escalation or role grant mutation by non-admin. Active Secret watches recheck live credential and persisted role/binding permissions before every data batch; revoked access closes the stream. A metadata-only audit event is required before authorized Secret reads/watches as well as mutations; audit failures block access. This protects storage confidentiality/integrity, not a privileged host or process-memory compromise.

## Required `secretKeyRef` environment consumers

Workload environment references support only the required `valueFrom.secretKeyRef` subset. `name` and `key` refer to an Opaque Secret in the same namespace; `optional: true` is rejected. `envFrom`, Secret volume projections, imagePullSecrets and service-account token issuance remain unsupported. The shared workload OpenAPI schema describes the `secretKeyRef` field and its conditional requirements; native admission rejects it on plaintext storage even though the field is schema-visible. No Secret resource schema/routes are exposed by plaintext mode.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  containers:
  - name: app
    image: busybox
    env:
    - name: APP_CREDENTIAL
      valueFrom:
        secretKeyRef:
          name: app-credentials
          key: credential
```

### Authorization is stricter than upstream's implicit Pod writer access

An administrator or a scoped RBAC principal with **explicit Secret get in the workload namespace** must authorize every Secret reference on creation and mutation, including references already in the old object and references removed/replaced by the patch. A Pod/Deployment writer without Secret get cannot exploit an existing Secret-bearing workload by changing its command/image, metadata, or removing/replacing references. RBAC does not currently support resourceNames, so an applicable explicit grant covers the names in its authorized namespace. A cluster grant may cover multiple namespaces. Cross-namespace references are not supported. Namespace, identity and controller-owned provenance cannot be forged by a client.

The control plane stamps a server-owned `bloodk8s.io/secret-consumer` annotation on the Pod or Pod template. It contains only version, namespace, principal mode/name, not a credential, Secret data or token proof. Client-supplied changes/new markers are refused. Existing metadata-only/scale changes preserve the original actor; an authorized changed Pod spec receives the current actor. Deployment/ReplicaSet, Job/CronJob, DaemonSet and StatefulSet controllers propagate this stamp through the approved template. The durable store refuses Secret-ref workload records/history in plaintext mode or with missing/invalid namespace-bound provenance. A generated child cannot bypass the same check.

Before creating (and before starting a previously CREATED) container, the native kubelet checks current encrypted storage, current principal policy/expiry and actual current namespaced Secret get grant, then reads the actual Secret/key. Invalid UTF-8 or NUL cannot be a process environment value and fails as `CreateContainerConfigError`; empty string is distinct from a missing key. A missing required Secret/key also fails closed, so a Pod can be admitted Pending while the missing Secret is created later. Recreating a container after role revocation cannot resolve new data; reinstating authorization allows a fresh attempt. A named token rotation retains the same named principal; removal/expiry blocks subsequent consumer creation. Already-Running processes retain the values delivered previously; no mechanism can retroactively revoke an environment variable. A Secret data update doesn't restart running containers; replacements read the current authorized value. To adopt a workload whose creator no longer holds permission, an authorized actor must explicitly change its Pod spec (or recreate the workload), rather than relying on metadata-only edits.

### Runtime confidentiality boundary

The resolved value is held in memory and sent over the bounded child stdin pipe and local CRI Unix socket; native kubelet no longer writes a durable `cri-request.json` file or places request JSON/Secret values in argv. It never stores injected plaintext in Pod specs, statuses, journals or API audit/log messages; Go adapter creation/start errors and native CRI diagnostics suppress raw error data. The container runtime/host and the container process necessarily receive the value; containerd metadata, OCI runtime config, process environment, child processes or application logs may contain it. This is not host-memory/disk encryption for the runtime, nor an application-exfiltration sandbox. Restrict host/CRI access, avoid application logs containing credentials and use protected runtime storage. Old request files created by earlier releases may contain user-supplied literal configuration; the new transport does not retroactively erase them. Literal values explicitly supplied by clients in Pod specs are different from resolved Secret references.

This is an Opaque Secret + guarded environment subset, not full upstream Kubernetes Secret or RBAC conformance. Protect keyring and recovery material independently. Remote encrypted CMS recovery and local CMS recovery preserve encrypted history and exact required identity; keep the independent recipient key offline.

`tests/secret-api-live.sh` verifies actual native TLS API and kubectl plaintext refusal, enabled discovery/schema, Opaque normalization, immutability, empty/binary data, explicit RBAC, cross-namespace/cluster denial, live RoleBinding revocation, metadata-only table, no-store, unsupported optional consumer rejection, encrypted CMS recovery, restart/journal replay and audit redaction. All test values are synthetic. Remote tests exercise the same native Secret API over both encrypted etcd layouts and inspect ciphertext before/after restart.

`tests/secret-env-api-live.sh` verifies actual TLS/kubectl admission, explicit namespaced get grants, denied Pod/Deployment writer escalation and old/new references, forged marker denial, cross-namespace scope, controlled template propagation and no durable CRI request file. `tests/e2e/secret-env.sh` exercises the required-key missing/namespace/binary gates, actual CRI environment delivery with no plaintext output, live RBAC revocation before restart, renewed authorization/current Secret value and controller-created Pod consumption using the real privileged disposable containerd suite.

Remote encrypted recovery supports [independent CMS escrow to a fresh etcd cluster](etcd-recovery.md), within its strict bounds; existing-identity recovery requires the exact protected keyring. Local encrypted CMS recovery preserves identity. Protect all keyring and recovery material independently.
