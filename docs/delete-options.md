# DeleteOptions

DELETE removes a supported resource's desired state immediately, then native
ownership reconciliation and CRI cleanup handle descendants and workloads.
It does not implement the general Kubernetes finalizer mechanism, foreground
cascade, orphaning or a caller-selected termination grace window. A successful
DELETE is not proof that its containers have already stopped.

The supported Kubernetes DeleteOptions subset:
- Omitted body or a JSON object with optional kind/apiVersion, Background
  propagation (default), zero gracePeriodSeconds (default), deprecated false
  orphanDependents (instead of propagationPolicy), empty dryRun array, and typed
  nonempty UID / decimal-string resourceVersion preconditions.
- Supplied UID/version must match the existing object, or HTTP 409 is returned
  before any mutation. This protects clients from deleting by stale identity.
- Supported zero/Background/false options may also be sent as query parameters,
  but duplicates, conflicting body/query options, malformed/unknown fields and
  unsupported behavior are rejected with HTTP 422. Non-JSON bodies are 415.
- No collection deletion, positive grace, dry-run, arbitrary finalizers,
  foreground propagation or unsafe deletion of corrupt state.

See the Kubernetes [DeleteOptions reference](https://kubernetes.io/docs/reference/kubernetes-api/definitions/delete-options-v1-meta/)
and `tests/delete-options-live.sh` for actual TLS API tests of stale preconditions,
malformed inputs, unchanged revisions on rejection and normal kubectl deletion.
