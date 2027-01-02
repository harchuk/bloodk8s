# Bounded Kubernetes protobuf request transport

Modern standard kubectl clients prefer the Kubernetes protobuf encoding for
typed imperative creates. The native Blood API continues to speak JSON;
the existing Go TLS transport adapter decodes only the exact supported
built-in **POST collection create** routes. It does not implement
authorization, admission, storage, controllers or Kubernetes defaults.

Supported GVKs: core/v1 Namespace, Pod, ConfigMap, Service, guarded Secret; apps/v1
Deployment, ReplicaSet, DaemonSet, StatefulSet; batch/v1 Job, CronJob; guarded networking.k8s.io/v1 NetworkPolicy; rbac.authorization.k8s.io/v1
Role, RoleBinding, ClusterRole and ClusterRoleBinding; authorization.k8s.io/v1
SelfSubjectAccessReview (create-only, non-persisted). The adapter requires the Kubernetes `k8s\x00`
magic prefix, official runtime.Unknown envelope, uncompressed payload,
explicit matching apiVersion/kind and exact collection route. It uses
the official Kubernetes API models and apimachinery protobuf serializer,
pinned to v0.37.4 (Go 1.26 compatible), and converts the official
object JSON representation before forwarding the original credentials,
query and method to the native API. Blood still enforces its strict
supported-fields/admission policy, server-owned status, scope and names.

Generated Kubernetes unmarshalers alone skip unknown wire fields.
Before invoking them, the transport checks the wire recursively against
an embedded descriptor set generated directly from the pinned official
proto schemas. Unknown fields at **any message depth**, malformed tags,
wrong wire types, repeated singular fields, duplicate map keys, invalid
UTF-8 and supported scalar overflow are rejected instead of silently
discarded or truncated. It bounds recursion depth and total visited
fields. Both the wire input and translated JSON must fit the existing
request-body cap. A rejected translation never reaches the native API.
Known fields use the official JSON representation, including normal
omission of default-valued fields; non-default unsupported API semantics
remain Blood's admission decision. No opaque arbitrary protobuf GVK or
custom resource is decoded.

Secret and NetworkPolicy remain controlled by the native encrypted-storage
and guarded-network gates respectively. A valid wire request to a disabled
resource is forwarded to the normal native denial (404); translation never
enables a resource. The complete official NetworkPolicy descriptor includes
ingress and egress rules, ports and peer selectors; supported policy semantics
remain exactly the native guarded admission contract. Secret binary data is converted by the official
serializer to canonical base64 JSON, preserving empty bytes and input-only
stringData fields for native normalization. No body values enter transport
logs, error messages, or metric labels. Clear decoded envelope and Secret
Data buffers when they are no longer used, but do not claim complete Go
process-memory erasure. Privileged guard behavior is validated separately.

The official DaemonSet and StatefulSet serializers emit mandatory zero
status fields even for newly constructed desired objects. Native Blood
accepts only their exact standard zero status shape on create (DaemonSet’s
four required counters, StatefulSet’s `replicas` and `availableReplicas`), then
discards status before storing desired state; nonzero or extra fields
remain rejected. The TLS codec does not remove or normalize status.

The bounded review path also refuses impersonation headers before hop-by-hop
processing and has an 8 KiB request limit in both transport and native API.
The typed review zero response-status placeholder is accepted only when
exactly allowed:false; caller verdicts are never trusted.

The response stays JSON, including watches and Status errors. Protobuf
PATCH, PUT, DELETE bodies, other GVK/routes, alternate encodings,
arbitrary API versions, and protobuf-only clients expecting a protobuf
response are not supported. Logs and existing JSON/strategic patch
transport are unchanged. This transport uses no Kubernetes server or
ready-made orchestrator.

## Descriptor source and regeneration

The checked-in descriptor bytes are generated from official modules
`k8s.io/api@v0.37.4` and `k8s.io/apimachinery@v0.37.4` (verified by Go
module checksums). The generator uses protocolbuffers/protobuf
[protoc v37.1](https://github.com/protocolbuffers/protobuf/releases/tag/v37.1)
Linux amd64 release with pinned SHA-256
`46f17ec11a31c78aee697c1e588924b8a3c85d72ffbd10690f6b617a331e4bd8`.
The resulting descriptor SHA-256 is
`aaf71188311e9e9f8ca55c7d849fb86ca3efed1ef983ecc919f76108f5fe6a38`.

```sh
# Verify exact checked-in descriptors against official schema sources.
bash scripts/generate-protobuf-schema.sh --check
# Regenerate only when intentionally updating the pinned upstream schemas.
bash scripts/generate-protobuf-schema.sh --write
```

The descriptor and official generated Go types must be upgraded together.
New Go modules are included in the release SBOM through linked build
metadata and are subject to the existing fail-closed source/binary
govulncheck gate. See [client matrix](kubectl-matrix.md) for measured
compatibility; no full conformance is implied by the wire codec.
