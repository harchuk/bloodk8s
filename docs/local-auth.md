# Local API TLS and authentication

The supported client endpoint is `https://127.0.0.1:6443`. The transport
adapter terminates TLS 1.3 using the local pinned certificate and forwards
HTTP/1.1 to the native Blood Exchange on `127.0.0.1:8080`. The backend is
loopback-only and enforces the same bearer credential on every API request,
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
create tenant isolation. There is currently a single full-administrator
identity and no RBAC. This local bootstrap certificate is not a replacement
for production PKI: production gates include external trust configuration,
certificate and token rotation, mTLS/OIDC, scoped identity and authorization,
auditing, transport security review and explicit network isolation.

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
exercise fail-closed credential reads and constant-time comparison helper.
This does not establish full Kubernetes compatibility or production readiness.
