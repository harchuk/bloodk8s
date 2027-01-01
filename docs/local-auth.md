# Local API TLS and authentication

The supported client endpoint is `https://127.0.0.1:6443`. The transport
adapter terminates TLS 1.3 using the local pinned certificate and forwards
HTTP/1.1 to the native Blood Exchange on `127.0.0.1:8080`. The backend is
loopback-only and enforces native bearer authentication and scoped authorization on every API request,
including discovery, readiness, metrics, logs, mutations and watch streams.
Only the static GET health/liveness probes are unauthenticated. Forwarded
identity headers and query-string credentials are not accepted as identity.
The adapter uses the Go standard library only for TLS and transport; it
does not make orchestration or authorization decisions.

`scripts/run.sh` and `scripts/kubeconfig.sh` provision a private
administrator token using 32 bytes of system entropy, and provision a local
self-signed certificate. The token, certificate and private key live in the
mode-0700 state directory; files are mode 0600. The credential is unchanged
on restart. Kubeconfig pins the certificate and embeds the bearer token; it
does not disable TLS verification.

For a default root-owned state directory, create the kubeconfig with:

```sh
umask 077
sudo bash scripts/kubeconfig.sh > kubeconfig
export KUBECONFIG="$PWD/kubeconfig"
kubectl get nodes
```

Do not share the kubeconfig, expose either listener externally, publish
credential files or use the transport on an untrusted shared host. TLS on
the client endpoint does not encrypt the internal loopback hop and does not
create tenant isolation. The bootstrap administrator has unrestricted control-plane access. Scoped
reader identities can be managed by the local state owner as described below.
The static reader grants are separate from the native namespaced RBAC subset
documented below. Neither establishes workload or tenant isolation. The local bootstrap certificate is not a
replacement for production PKI. Remaining gates include external trust
configuration, certificate and token rotation, mTLS/OIDC, full Kubernetes
RBAC and delegated administration, auditing, transport security review and explicit network isolation.

## Namespace readers

Create a unique read-only credential for an existing namespace (select a
namespace managed by the administrator; the script does not create one):

```sh
sudo bash scripts/auth-readers.sh add alice default
umask 077
sudo bash scripts/kubeconfig.sh alice > alice-kubeconfig
KUBECONFIG="$PWD/alice-kubeconfig" kubectl get pods
KUBECONFIG="$PWD/alice-kubeconfig" kubectl get deployments
```

Each named principal has a separate random bearer credential and exactly one
explicit namespace. The native Blood request guard permits GET/list/watch
of Pods, Services, Deployments, and ReplicaSets only within that namespace,
GET of its Namespace object, and standard API discovery/schema/version.
Other namespace and cluster-wide resource reads, node/namespace listing,
metrics/readiness, all mutations, and all subresources (including logs
and scale) are denied with a Kubernetes Status 403, not silently filtered.
Missing/invalid credentials return 401. No forwarded headers or query
parameters change identity. New resource and subresource routes are denied
unless explicitly added to the scoped policy.

The policy lives in `auth.readers`, a mode-0600 file in private control-plane
state, limited to 64 principals. The operator scripts lock and atomically
replace the table; they refuse symlinks, insecure permissions, malformed
rows, duplicate principal names or credentials. A malformed table cannot
grant reader permissions. This is a local administrator-managed file, not a
Role/RoleBinding resource. It stores credentials in plaintext like the
bootstrap token; keep all state and exported kubeconfigs private. Offline
cluster backups must include this optional file to preserve reader identities;
`auth-readers.lock` is transient and must not be restored.

Revoke access to new requests immediately:

```sh
sudo bash scripts/auth-readers.sh remove alice
```

Already-open watches remain valid until closed (maximum 600 seconds); stop
and restart the control plane for immediate termination. A reader does not
gain fine-grained field-level visibility control within its namespace:
workload manifests can contain sensitive configuration. Do not assign
untrusted principals to namespaces containing secrets in workload specs.
The namespace is identified by name; remove the applicable grants before
deleting or recreating a namespace with a different trust domain.

## Namespaced Kubernetes RBAC subset

Operators can provision a local authenticated User with **no implicit
resource permissions** and manage its grants via standard kubectl:

```sh
sudo bash scripts/auth-readers.sh add-rbac casey
umask 077
sudo bash scripts/kubeconfig.sh casey > casey-kubeconfig
# Use the administrator's kubeconfig for granting access:
kubectl create role pod-reader --verb=get,list,watch --resource=pods -n default
kubectl create rolebinding casey-read --role=pod-reader --user=casey -n default
KUBECONFIG="$PWD/casey-kubeconfig" kubectl get pods -n default
```

Native Blood exposes the actual `rbac.authorization.k8s.io/v1` API for
Roles and RoleBindings with discovery, GET/list/watch, create, update
(resourceVersion required), JSON merge patch and delete. Normal persistent
store, resource versions and watch journal are used. RoleBinding
`roleRef` is immutable. Grants are evaluated for each request from the
current stored namespace, matching RoleBinding User and same-namespace Role
and the exact API group, resource and verb. Multiple bindings are additive;
missing Role, missing namespace, malformed or nonmatching policy provides
no access. Kubernetes discovery remains available to authenticated users.

Supported role rules, each with one explicit API group:

| API group | Resources | Verbs |
| --- | --- | --- |
| `""` (core) | pods, services | get, list, watch, create, update, patch, delete |
| `apps` | deployments, replicasets | get, list, watch, create, update, patch, delete |
| `rbac.authorization.k8s.io` | roles, rolebindings | get, list, watch only |

Only the bootstrap administrator may create, update, patch or delete RBAC
objects. Invalid grants (wildcards, resourceNames, non-resource URLs,
ClusterRole references, Group or ServiceAccount subjects, unsupported
resources/verbs) are rejected rather than interpreted loosely. ClusterRole,
ClusterRoleBinding, ServiceAccount tokens, SelfSubjectAccessReview /
`kubectl auth can-i`, subresource authorization and delegated grant
management are not implemented. Cluster-wide lists and cross-namespace
requests without an applicable binding are forbidden. Old static
namespace-reader principals keep exactly their earlier restrictions;
a matching RBAC subject does not expand their access.

The RBAC-only credential is persisted as a `NAME - TOKEN` row in the same
private `auth.readers` file, backed up with the other credentials. Its
username is the Kubernetes User subject. Remove the credential with
`auth-readers.sh remove casey` to revoke authentication; remove its bindings
as well before reusing that name for a different person. Delete RoleBindings
and Roles before deleting a namespace; namespace deletion is refused while
these objects remain. Role or binding deletion/change affects new requests
immediately. Existing authorized watch streams may continue for up to 600
seconds; stop the control plane to force immediate disconnection. Do not
promise multi-tenant isolation: workload creation rights remain powerful.

The integration suite provisions a real new user, grants exact read/write
operations via standard kubectl Role/RoleBinding commands, checks
independent namespace and verb boundaries, rejects escalation attempts,
and verifies policy change and revocation on subsequent requests.

If a credential or certificate is compromised or expires, stop the control
plane first, replace the affected private files as the state owner, restart,
regenerate the kubeconfig, and verify old credentials are rejected. Existing
watch connections remain authorized until closed (maximum 600-second timeout);
stopping the control plane closes those connections. Do not delete cluster
state files to rotate credentials. Never reuse the local administrator token
across clusters.

Validation: real kubectl CRUD and persistence plus live HTTP watch through
the TLS endpoint; tests reject missing/wrong/duplicate auth and untrusted TLS,
and verify a direct unauthenticated backend request fails. Native unit tests
exercise fail-closed credential reads, exact reader scope, malformed policy
and constant-time comparison helper. Tests use separate real kubectl
identities to verify namespace isolation, watch isolation, deny writes and
subresources, reject encoded traversal, and revoke individual credentials.
This does not establish full Kubernetes compatibility or production readiness.
