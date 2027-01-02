# Workload identity: implementation gates

The current operator Native API credentials and node-agent mTLS identities
are distinct trust domains. Neither is a ServiceAccount credential. A
ServiceAccount token becomes useful to an ordinary workload only when issuance,
delivery, refresh, online revocation and authorization are all sound.

The official [Kubernetes ServiceAccount administration contract](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
and [token projection contract](https://kubernetes.io/docs/concepts/storage/projected-volumes/)
define object-bound signed JWTs, audience, issuer, duration, kubelet refresh and
a trusted CA. The pinned Blood compiler provides Ed25519 primitives and JWT
support; the availability of primitives alone does not qualify a signing
implementation.

## Required sequence

1. **Issuer trust and key lifecycle.** A dedicated asymmetric signing key and
   public verification set, never the admin bearer, pagination key, node
   bridge key or etcd encryption key. Strict private file mode, atomic key
   provisioning, non-reusable cluster identity, exact configured HTTPS issuer
   and accepted API audience. A versioned signer/verifier configuration must
   agree across the active/standby cluster, support bounded overlap for
   rotation, and fail closed on invalid configuration, key replacement,
   stale writer or rollback. An offline restore must not resurrect revoked
   credentials: define and test issuer trust/epoch recovery before activation.
   Use a vetted JWT algorithm implementation with strict algorithm/key/claim
   checks, bounded input and independent interoperability vectors. Do not
   accept arbitrary JWT algorithms, audiences or issuers.
2. **Native ServiceAccount identity.** Persist a real namespaced
   ServiceAccount identity with UID, create/update/delete and watch. Pod
   admission binds explicit immutable serviceAccountName to an existing
   same-namespace object. Default ServiceAccounts require an actual
   controller and lifecycle; do not fabricate one. Add exact ServiceAccount
   RBAC subjects separate from local named User accounts; no inherited
   administrator or node trust. A workload token should not grant automatic
   rights to mint tokens or create privileged workload paths.
3. **Online TokenRequest and verification.** Issue short-lived signed JWTs
   for the explicitly configured audience/issuer, exact SA UID and bound Pod
   UID; reject missing/mismatched object binding, unsupported Secret/Node
   bindings and arbitrary claim input. Check not-before/expiry, issuer,
   audience, signature, service-account and Pod identities, deletion state
   and current authorization against an authoritative snapshot. No token
   persistence in API objects, journal, audit, backup or logs. Bound
   credential lifetime and online revalidation for existing streams. Test
   actual stock `kubectl create token`, wrong audience/issuer/key,
   malformed/algorithm substitution, Pod/SA deletion and name reuse,
   restart, clock boundaries, failover and recovery.
4. **Projected volume delivery and refresh.** For a real local Pod, request
   tokens only via an exact server-authorized runtime identity, not a
   human bearer on the container's command line or environment. Mount
   token bytes, namespace and verified cluster CA through a dedicated
   root-owned volume with atomic file publication/replacement, appropriate
   UID/GID/read permissions, no host/path traversal and safe cleanup. Rotate
   before expiration without replacing Pod UID or requiring container
   restart. Provide a stable trusted API endpoint, Service/DNS and CA
   lifecycle. Test actual workload API calls over verified TLS from the
   mounted token, expiry, fresh token rotation, scope denial, and absence
   from container metadata, state, logs and backups. No static token
   Secret or fake automatic mount.
5. **Remote worker extension.** Issue only for the exact currently assigned
   Pod UID/node UID/session epoch whose worker has valid mTLS enrollment,
   ownership and execution lease. A stale/revoked worker must not mint,
   renew or receive credentials; a replacement Pod/epoch does not adopt
   prior token files. Root-private worker projection, exact path ownership,
   same-epoch cleanup and bounded secret transfer require native protocol
   and real multi-host tests. Test takeover, disconnected worker lease,
   old epoch replay and object deletion under actual HA fencing.

The existing API has no projected service-account-token volume, automatic
ServiceAccount controller, workload issuer signing-key rotation, or
cluster-bound JWT verifier. Its supported PVC mount and Secret environment
selector paths must not be repurposed to simulate a rotating identity.
Manually issued external tokens alone would not establish the workload
identity gate; keep issuance and discovery disabled until the complete
trusted local vertical is demonstrated.
