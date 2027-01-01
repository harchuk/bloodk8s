# Authenticated node identity and session protocol

This is the internal node agent enrollment and heartbeat contract, not a Kubernetes Node registration API. It does not schedule Pods or expose remote Node Ready based on a peer's claim. The built-in local `bloodk8s` runtime remains separate and its name is reserved. Remote workload assignment, actual CRI observation/verification, networking, fencing and failure handling are distinct gates. The TLS listener remains loopback-only in this release.

## Trust bootstrap

For each control-plane replica, provision the public certificate of a dedicated node CA **offline**; do not copy the CA private key into any control-plane or worker state directory. The state must be owner-only 0700. The command creates `node-ca.crt` and `node-bridge.token` as owner-only 0600 files. The bridge key is independently random per control-plane replica, never a node or administrative credential; the native process and local TLS proxy are its only consumers.

```sh
python3 scripts/node-transport.py --state-dir /var/lib/bloodk8s/control-plane --ca /secure/operator/node-ca.crt
```

A node certificate must validate under this CA, be non-CA, include only the `clientAuth` extended key usage, and have exactly one URI SAN `spiffe://bloodk8s/node/<name>`, where `<name>` is a lower-case DNS label (not `bloodk8s`). Issue and rotate each worker certificate independently through your operator PKI. Keep the worker private key owner-only; never give a worker the admin kubeconfig or the local bridge key. A node TLS certificate cannot access the Kubernetes REST API or administrative enrollment endpoints, even if a bearer credential is included. Ordinary kubectl bearer authentication continues without client certificates. The server TLS certificate remains the independently pinned API trust anchor.

The operator enrolls the exact SHA-256 DER certificate fingerprint through a normal authenticated admin session; obtaining/signing a CA certificate alone does not grant admission. For example, using an already authenticated administrator kubeconfig:

```sh
fingerprint=$(openssl x509 -in worker-a.crt -outform DER | sha256sum | cut -d' ' -f1)
printf '{"fingerprint":"%s"}\n' "$fingerprint" | kubectl create --raw /internal/v1/node-enrollments/worker-a -f -
kubectl get --raw /internal/v1/node-enrollments/worker-a
```

The durable identity record stores name, UID, exact certificate fingerprint, active state and monotonically increasing enrollment generation. Another active node cannot be enrolled with the same fingerprint. `POST` explicitly rotates/re-enrolls, including the same fingerprint, and advances the generation; `DELETE` (empty HTTP body) revokes it, leaving a generation tombstone. The current certificate is blocked immediately on every request once revoked. All old sessions are invalid after generation change. Names are bounded, a maximum of 128 enrolled names including retained tombstones is enforced. Direct API reads are admin only; these internal records do not appear in Kubernetes discovery.

Enrollment and session records are stored in the normal durable logical database and journals, protected by the active writer's storage CAS/ownership. They contain no token, private key, HMAC proof or Secret value. Use authenticated encrypted remote storage for HA use. Independent encrypted recovery retains record UID/generation and sessions, not the per-replica bridge key or external PKI issuance material. Treat those trust artifacts as separately escrowed operator configuration. On disaster recovery, explicitly revoke/re-enroll nodes before accepting new worker traffic; never revive a previously fenced physical worker merely because a historical certificate was in a restored snapshot. Per-replica node CA trust must match the intended deployment; different bridge keys for each replica are correct. Partial or invalid transport provisioning fails closed at TLS startup; coordinate CA/bridge rotation offline and do not delete grant history to bypass fencing.

## Node request contract

Requests use real TLS client certificates, JSON (maximum 4096 bytes), no bearer, query parameters or encoded paths. The gateway removes all externally supplied `X-Blood-Node-*` headers and creates a request-specific HMAC over the method, canonical path, verified certificate subject identity, DER fingerprint and SHA-256 of the actual request body. The loopback Blood API independently verifies the HMAC with its private local bridge key and confirms the current durable enrollment UID/generation/fingerprint. No cert or proof permits cross-node access. The gateway is a narrow TLS adapter; identity authorization, session state and fencing remain native Blood.

- `GET /internal/v1/nodes/{name}/session`: obtain own current session epoch and heartbeat sequence. Empty epoch means no session for the current enrollment. It never exposes a peer's session. The epoch is **not** a bearer token and cannot authorize any request without the enrolled certificate.
- `POST /internal/v1/nodes/{name}/register`: `{"previousEpoch":"","nonce":"<64 lower-case hex>","enrollmentGeneration":1}` for first registration. Always use the enrollment generation returned by the preceding session GET; for later registration use the current epoch as `previousEpoch`. A request from a prior generation is refused even if a certificate fingerprint is re-enrolled. A new, random server epoch is durably committed, prior epoch fenced and heartbeat sequence reset to zero. An exact retry of the most recent registration returns the existing epoch; a stale preceding epoch is rejected. If the worker loses its registration response, read its own `/session` and use the current epoch. Certificate rotation increments enrollment generation and requires a new registration from an empty epoch.
- `POST /internal/v1/nodes/{name}/heartbeat`: `{"epoch":"<64 hex>","sequence":1,"observed":{"runtimeReady":false,"networkReady":false,"cpuMilli":0,"memoryBytes":0,"pods":0}}`. The epoch must be current and the sequence must be exactly the next integer; repeats, gaps, stale epochs and malformed observations are refused without a commit. The server records its own receipt time (`lastHeartbeatUnixSeconds`), never a peer timestamp. Clock regression is refused. Runtime/NetworkReady and capacity are explicitly *reported* observations, not an independent trusted measurement and not a Kubernetes Node Ready condition. This protocol promises neither runtime attestation nor permission to execute a workload yet.

The standard audit stream records bounded node identity, route group and result for mutations; raw credentials, certificate fingerprint, session epoch, request body and HMAC tags are never included. TLS authentication failures may be rejected at the adapter before native audit admission. The private bridge is not protection against a compromised control-plane host; TLS, private state ownership and current enrollment are essential.

`tests/node-identity-live.py` generates disposable CAs/client certificates and drives the real native TLS endpoint. It checks no cert/unknown cert/incorrect EKU, certificate fingerprint rotation, own node only, forged bridge headers and direct backend denial, no ordinary admin access from node cert, stale registration and heartbeat replay rejection, durable recovery, revocation, and that reports do not synthesize Kubernetes Nodes. It must pass before enabling this protocol in a larger HA deployment.

## Credential-file and live TLS validity boundary

The TLS gateway reads its node CA and per-replica HMAC bridge key from a
single opened, bounded regular file descriptor with owner-only 0600 mode,
single link, no symlink following, and unchanged inode/size/timestamps across
the read. FIFO/device/malformed/oversized credentials fail closed rather than
stalling or reading unbounded state. The native side independently validates
the bridge key and the durable enrollment fingerprint/UID/generation/session.

A node TLS handshake is necessary, not sufficient indefinitely: each request
also requires an unexpired full verified certificate chain, including its CA.
An existing TLS connection does not extend the certificate's validity. The
gateway serializes actual wall-clock observations; a backwards clock movement
refuses node requests until the observed process-local wall floor is reached.
The operator must keep trusted time synchronized across restart/replicas;
this is not a persistent external time authority. Certificate enrollment
revocation and session fencing remain authoritative independently of TLS
expiration. Tests use a real TLS1.3 handshake and one full-duplex connection,
accept a valid node request, then refuse the same connection after actual leaf
expiry.

### Terminal observations and cleanup receipt contract

A finite workload's complete authenticated CRI exit observation records the
immutable Pod UID, Node UID, epoch, sandbox identity, normalized runtime-spec
digest, final container IDs/attempts/exit codes, and a pending cleanup record.
Ordinary Kubernetes Pod GET/LIST/Table/watch does not expose the private log
retention descriptors. The terminal phase and actual terminated container
statuses remain visible. Pending cleanup still reserves its exact reported IP;
complete cleanup removes the IP from Pod status without rewriting exit facts.

The scoped worker projection contains `terminalCleanup` (null when absent).
A worker cleanup receipt must refer to the exact terminal report sequence,
Pod resourceVersion, active mesh lease and exact sandbox identity. The
one-way Pending → Complete transition also requires complete bounded per-attempt
log retention descriptors (including an explicit truncation flag) and an
authenticated observation of runtime absence. These are trusted worker
reports, not remote hardware attestation. They never authorize another epoch's
runtime cleanup. A subsequent exact retention ACK confirms the worker has durably marked all
retained descriptors: its digest must equal the complete descriptor array,
under the same live identity/lease and exact Pod revision. A lost first ACK can
be retried from the retained Complete-but-unconfirmed projection. Pending and
Complete-but-unconfirmed Pods are retained: public deletion returns Conflict and
controller garbage collection waits for the exact cleanup ACK. If the worker
identity is lost, explicit operator-fenced recovery is still required and no
new epoch may adopt the old sandbox. Confirmed Complete Pods can be deleted normally.

Ordinary remote finite scheduling remains disabled until the worker's actual
retention, CRI cleanup, log access and end-to-end acceptance are implemented
and verified. No new remote finite workload is scheduled by this contract alone.
