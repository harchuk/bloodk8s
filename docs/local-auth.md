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
configuration, zero-downtime certificate rotation, mTLS/OIDC, full Kubernetes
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

Credential removal invalidates new requests immediately and terminates an
already-open watch before its next data batch (401 ERROR). A previously
delivered/buffered event cannot be retracted. A reader does not
gain fine-grained field-level visibility control within its namespace:
workload manifests can contain sensitive configuration. Do not assign
untrusted principals to namespaces containing secrets in workload specs.
The namespace is identified by name; remove the applicable grants before
deleting or recreating a namespace with a different trust domain.

## Bounded Kubernetes RBAC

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
Role, RoleBinding, ClusterRole and ClusterRoleBinding with discovery,
GET/list/watch, create, update (resourceVersion required), JSON merge patch
and delete. Normal persistent storage, resource versions and the watch
journal are used. Both binding kinds have immutable `roleRef`.

A RoleBinding can refer to a Role in its own namespace or a ClusterRole.
The latter still grants **only namespaced resource permissions in that
binding's namespace**. Cluster-scoped resources and all-namespace
collections require an explicit ClusterRoleBinding to a ClusterRole.
For example, an administrator can reuse one role in many namespaces
without granting cross-namespace access:

```sh
kubectl create clusterrole shared-pod-reader --verb=get,list,watch --resource=pods
kubectl create rolebinding casey-read-shared --clusterrole=shared-pod-reader --user=casey -n default
# Only if this identity must see Pods across ALL namespaces:
kubectl create clusterrolebinding casey-read-all --clusterrole=shared-pod-reader --user=casey
```

Permissions from matching bindings are additive. The current stored policy,
exact API group/resource/verb, subject, namespace and role-reference kind
must match. A missing role, malformed policy, missing requested namespace
or unmatched subject does not grant access. Authenticated discovery remains
available. Supported rules use one explicit API group:

| API group | Namespaced resources | Verbs |
| --- | --- | --- |
| `""` (core) | pods, services, configmaps, secrets, persistentvolumeclaims | get, list, watch, create, update, patch, delete |
| `apps` | deployments, replicasets, daemonsets, statefulsets | same CRUD/list/watch |
| `batch` | jobs, cronjobs | same CRUD/list/watch |
| `networking.k8s.io` | networkpolicies | same CRUD/list/watch (guarded API only) |
| `""` and `discovery.k8s.io` | endpoints and endpointslices, respectively | get, list, watch |
| `rbac.authorization.k8s.io` | roles, rolebindings | get, list, watch only |
| `""` | pods/log | get only |
| `apps` | deployments/scale, replicasets/scale, statefulsets/scale | get, update, patch |

ClusterRole may additionally contain read-only (get/list/watch) rules for
core nodes, namespaces and persistentvolumes; storage.k8s.io storageclasses;
and rbac.authorization.k8s.io clusterroles and clusterrolebindings. These
cluster-scoped permissions take effect only through a ClusterRoleBinding.
A parent resource grant never implicitly allows its subresource. Scale
responses expose only identity metadata, replica counts and selector; parent
labels, annotations and last-applied manifest are not disclosed or accepted
through Scale updates.

Only the bootstrap administrator can mutate any RBAC object or cluster-scoped
resource. User subjects correspond to operator-provisioned, exact local
RBAC usernames (not arbitrary Kubernetes identities). Wildcards,
resourceNames, non-resource URLs, aggregationRule, Group and ServiceAccount
subjects, delegated bind/escalate/impersonate, unsupported API groups, resources
and verbs are rejected. ServiceAccount tokens, exec, other-subject
authorization review, SelfSubjectRulesReview (`kubectl auth can-i --list`)
and full upstream RBAC are not implemented.

The create-only `authorization.k8s.io/v1 SelfSubjectAccessReview` accepts
ordinary `kubectl auth can-i VERB RESOURCE [-n NAMESPACE]` for the current
administrator, static reader or named RBAC user. It uses current live
authorization policy and exact supported resource/subresource and verb
scope; the response is not a claim of successful admission, object
existence or workload/storage availability. Review requests are not stored
as objects or journal events. Wildcard or unsupported resource actions
receive a deny decision; non-resource review, selectors and asserted
identity or verdict fields are rejected. No all-rules listing. Namespace-free
namespaced review addresses the implemented all-namespace list/watch
collection, not a nonexistent cross-namespace named item route. Known cluster-scoped
resources are evaluated at cluster scope even when ordinary kubectl includes
its configured default namespace; a RoleBinding cannot authorize that action.
The named-user/reader credential must remain valid when the response is
produced. See [workload identity implementation gates](workload-identity-design.md)
for the separately deferred ServiceAccount/token projection work. Actual stock
kubectl v1.30.0 and v1.38.0 before/after native restart and rotated TLS,
full API and encrypted Secret regressions passed in [qualified candidate
evidence](benchmarks/self-subject-access-review-20270102.json). The tests compare
the complete idle durable snapshot before and after reviews, and check metadata-only
audit. Reproduce the isolated actual client fixture with
`bash tests/self-review-focused.sh`.
The old static namespace-reader principal remains exactly as restrictive as
before; a matching RBAC subject does not expand that principal's access.
The existing encrypted Secret and guarded NetworkPolicy gates remain
authoritative even for cluster grants.

The RBAC-only credential is persisted as a `NAME - TOKEN` row in the same
private `auth.readers` file, backed up with the other credentials. Its
username is the Kubernetes User subject. Remove the credential with
`auth-readers.sh remove casey` to revoke authentication; remove its bindings
as well before reusing that name for a different person. Delete RoleBindings
and Roles before deleting a namespace; namespace deletion is refused while
these objects remain. Role or binding deletion/change affects new requests
immediately. RBAC watch streams recheck the current credential and actual
policy against the same durable snapshot before the initial and each later
data batch; permission revocation closes the stream with a Kubernetes error.
Previously delivered or buffered events cannot be retracted. Remove
ClusterRoleBindings explicitly before reassigning a user name; cluster
grants are not tied to the lifecycle of any namespace. Do not promise
multi-tenant isolation: workload creation rights remain powerful.

The real TLS integration suites cover namespaced grants and their revocation,
and include cluster-role discovery, bounded grant intersection, subresource
separation, admin-only mutations, immutable roleRef, stream revocation and
native restart. The exact real native TLS kubectl, encrypted Secret and restart runs passed;
see [validation evidence](benchmarks/cluster-rbac-20270102.json). Reproduce
the focused actual API run with pinned kubectl via
`bash tests/cluster-rbac-focused.sh`; encrypted Secret grants/watch are
covered by `bash tests/secret-api-live.sh` in a separate disposable cluster.

## Dedicated metrics credential

The monitoring process should have no Kubernetes resource privileges:

```sh
sudo bash scripts/auth-readers.sh add-metrics prometheus
umask 077
sudo bash scripts/auth-readers.sh metrics-token prometheus > metrics.token
```

This principal grants only authenticated `GET /metrics` and `GET /metrics/ha` (no query mode except kubectl’s informational timeout). It cannot access discovery, readiness, API resources, watch
or mutations, even if an administrator creates a matching RBAC User
RoleBinding. Static health/liveness remain unauthenticated as for all
clients; they are not an additional grant. Remove the credential with
`auth-readers.sh remove prometheus`. The persisted row uses
`NAME -- TOKEN` in the same private policy file. Configure private
Prometheus credential-file access and pinned TLS trust using the
[monitoring guide](https://github.com/harchuk/bloodk8s/blob/main/monitoring/README.md).

## Credential lifecycle: rotate and expire principals

The state owner can rotate any named static reader, RBAC-only User, or
metrics-only identity while the API is running:

```sh
sudo bash scripts/auth-readers.sh rotate alice
sudo bash scripts/auth-readers.sh status alice
umask 077
sudo bash scripts/kubeconfig.sh alice > alice-kubeconfig
```

Rotation generates a new independent random 256-bit token and durably
replaces the private policy under its stable lock. The principal name, scope
and Kubernetes RoleBindings are unchanged. The old credential has no
overlap/grace interval: all new requests fail 401. An already-open watch
revalidates a SHA-256 credential fingerprint before the next batch and
terminates with a Kubernetes 401 ERROR when the credential is removed,
rotated, expires or its scope changes. Previously delivered/buffered data
cannot be retracted.

Specify an explicit lifetime in seconds when creating or renewing a named
principal (1–31536000 seconds, at most one year):

```sh
sudo bash scripts/auth-readers.sh add alice default 2592000
sudo bash scripts/auth-readers.sh add-rbac casey 2592000
sudo bash scripts/auth-readers.sh add-metrics prometheus 2592000
sudo bash scripts/auth-readers.sh rotate prometheus 2592000
umask 077
sudo bash scripts/auth-readers.sh metrics-token prometheus > metrics.token
```

Without a TTL, existing three-column policy rows remain valid,
non-expiring credentials for compatibility. Rotation without a TTL
preserves the old expiry and cannot renew an expired identity; provide an
explicit TTL to renew. New expiring rows carry an optional fourth canonical
Unix expiry-seconds field after the token. Expiry is enforced by the native
server's host UTC wall clock; keep it synchronized and protect against
clock rollback. Expired credentials return 401 and cannot be exported
through read/kubeconfig/metrics-token. Expired rows remain valid policy
state for backup and may be renewed or removed by the operator.
`status NAME` shows scope, expiry (0 means no expiry) and active/expired
without printing a token.

If publication reports an I/O error, do not assume rollback: the atomic
rename may already have committed. Inspect the authoritative identity and
regenerate its private client credential before retrying. Take a fresh
encrypted backup after rotation. In-place restore refuses a backup with a
different reader table, so a revoked token is not silently rolled back.

## Rotate the bootstrap administrator credential offline

Administrator rotation is intentionally offline, because the supported
launcher, TLS provisioning, reader policy and backup must not race it.
Stop the control plane before running:

```sh
sudo bash scripts/auth-token.sh rotate
# Restart using the normal launcher.
umask 077
sudo bash scripts/kubeconfig.sh > kubeconfig
kubectl --kubeconfig kubeconfig get nodes
```

The operation acquires cluster, TLS and reader-policy locks in backup
order, validates existing private state, generates a different token that
cannot collide with any named principal, and atomically publishes/fsyncs it.
It refuses an active cluster lock or unresolved TLS rotation. It does not
change the TLS certificate, named credentials, RBAC grants or cluster data.
Old administrator kubeconfigs and pagination continuation cursors become
invalid; refresh the kubeconfig rather than weaken authentication.
Take a new encrypted backup: old administrator identity cannot be restored
in place over the rotated identity. A failed publication can already have
committed; regenerate the authoritative kubeconfig and check the result.
A process killed during staging may leave an owner-only temporary
`.backup-*` file inside the state directory; inspect/remove stale staging
files only after the rotation operation and state locks are inactive.

## Rotate the pinned API certificate

The supported local certificate is a self-signed server leaf pinned directly
in kubeconfig and Prometheus. It is not a separately managed cluster CA.
Check its expiry while serving (only the TLS lock is needed):

```sh
sudo python3 scripts/api-tls-rotate.py status --min-days 30
```

The check validates the private key match, certificate trust, loopback IP
SAN, server purpose and expiry interval. It exits nonzero if any check fails.

Rotate with an offline maintenance window. Stop the supported
`scripts/run.sh` process before mutating its certificate; the cluster and TLS
locks prevent live rotation through the supported launcher.

```sh
sudo python3 scripts/api-tls-rotate.py rotate
# Restart the control plane using the normal run command.
umask 077
sudo bash scripts/kubeconfig.sh > kubeconfig
kubectl --kubeconfig kubeconfig get nodes
```

The command creates a fresh RSA private key and 365-day self-signed leaf,
validates them, durably stages the pair and installs them under exclusive
locks. Administrator and reader bearer credentials, RBAC grants and cluster
data are unchanged. Refresh **every** exported kubeconfig, including
namespace-reader/RBAC credentials, and replace the public CA file in
Prometheus with the new `api.crt`. An old pinned kubeconfig must fail TLS
validation; never use insecure-skip-TLS-verify to work around this.

If the process is killed while replacing the two active files, the private
`.tls-rotation` intent remains. Startup and backup/restore must refuse an
incomplete rotation rather than serve mismatched keys. While stopped, run:

```sh
sudo python3 scripts/api-tls-rotate.py resume
```

Resume installs the exact previously validated staged pair and removes the
intent only after both active files are durable and revalidated. Do not delete
the marker to bypass the safety check. A sudden outage during staging or final
cleanup may leave an inactive private `.tls-stage-*`, `.tls-write-*` or
`.tls-retired-*` file/directory. They are not used by the API; inspect and
remove only after confirming successful rotation/status and no active intent.
If the staged pair is corrupt, restore a verified offline backup to a new
state directory rather than attempt to guess the missing credential.

Take a fresh encrypted backup after rotation; in-place state restore
intentionally requires matching TLS/credential identity, so a backup
containing the previous certificate cannot restore into the rotated state.
If the key was compromised, assess exposure and rotate susceptible bearer
credentials separately. Existing watch connections close on shutdown. Never
reuse an administrator token across clusters. External CA, zero-downtime
leaf rotation, mTLS and production PKI remain separate requirements.

Validation: real kubectl CRUD and persistence plus live HTTP watch through
the TLS endpoint; tests reject missing/wrong/duplicate auth and untrusted TLS,
and verify a direct unauthenticated backend request fails. Native unit tests
exercise fail-closed credential reads, exact reader scope, malformed policy
and constant-time comparison helper. Tests use separate real kubectl
identities to verify namespace isolation, watch isolation, deny writes and
subresources, reject encoded traversal, and revoke individual credentials. Real HTTPS integration rotates the API
identity across restart, verifies old trust fails and unchanged reader/admin
credentials work with refreshed pinned trust. Interruption tests stage a real
new OpenSSL pair, model a crash between file replacements, verify startup
refuses the pending intent, and resume safely.
This does not establish full Kubernetes compatibility or production readiness.

## Dedicated HA leader probe credential

`bash scripts/auth-readers.sh add-leader NAME [TTL_SECONDS]` provisions a
revocable, expiring credential restricted to the exact authenticated
`GET /leaderz` route. It grants no access to Kubernetes resource APIs,
watch, metrics, or other health endpoints. `leader-token NAME` retrieves
it only for the operator's protected load balancer configuration.

The credential is a prerequisite for the active-only HA leader probe;
until the HA route is implemented and registered, it does not make a
standby routable or grant access to any other route. Do not expose the
credential in logs and do not use a general administrator token for
load-balancer probes.
