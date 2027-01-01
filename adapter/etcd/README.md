# etcd v3 transport feasibility

This is an independently testable **transport adapter**, also used by the
optional [native single-writer snapshot backend](../../docs/etcd-snapshot-store.md). It forwards caller-supplied official etcd v3 JSON
gateway requests to an explicitly supplied HTTPS mTLS endpoint. Kubernetes
resource schema, logical revisions, key namespaces, CAS comparisons,
transaction intent, journal, compaction policy, retries and writer fencing
remain Blood's responsibilities. By default the control plane continues to use its native local store; explicit
remote configuration enables the bounded snapshot path, not an HA control plane.

The adapter supports:

- `range`: linearizable by default as determined by the supplied official
  etcd request. Caller must not request a serializable/stale read when
  deciding a mutation.
- `txn`: forwards supplied compares, success and failure operations; a false
  `succeeded` is an actual conflict response, not a transport error.
- `watch`: one non-fragmented create request; forwards creation,
  historical/current event batches or cancellation with `compact_revision`
  until the first event/cancellation; connection is then closed. It is a
  bounded one-shot bridge, not an unbounded shared watch or cache.
- `lease-grant`, `lease-keepalive`, `lease-revoke`, `lease-ttl`: official
  etcd v3 lease RPC request/response JSON. Keepalive reads one actual
  streaming response and closes; Blood checks returned lease ID and TTL.
  No lease policy or automatic leader election is implemented by the adapter.

The CLI accepts a 0400/0600 caller-owned request file or stdin; key/value
bytes use etcd's base64 JSON representation. Responses preserve etcd headers,
mod revisions, values and other fields, except that watch responses are
collected into `{"responses":[...]}`. Control plane errors are not invented.
A failed transport exits nonzero and emits no response payload; the caller
must handle ambiguous transaction acknowledgement and must not blindly
retry a mutation.

```sh
# Example only; requires a dedicated authorized etcd server and private files.
python3 adapter/etcd/gateway.py \\
  --endpoint https://127.0.0.1:2379 \\
  --ca /path/to/ca.crt --certificate /path/to/client.crt \\
  --private-key /path/to/client.key \\
  range /path/to/request.json
```

The adapter verifies the server certificate/hostname and uses a separately
provisioned TLS client certificate, rejects plaintext endpoints, symlink or
linked/non-private key files, redirects and proxy configuration. Request and
response limits are 2 MiB and 8 MiB; timeouts are bounded, and malformed/gateway
error payloads are never echoed. Successful responses may contain sensitive
resource data: the caller must consume them privately and must not log them.
The transport accepts only an explicitly configured single endpoint per
invocation; it does not implement server discovery or failover rotation.
Existing raw etcd data remains under etcd's separate data/backup security
policy. No RBAC credentials are passed via arguments.

## Server-side prefix permissions

The optional `--auth-file` supplies a caller-owned 0400/0600 JSON file with
exactly `username` and `password` strings. The adapter authenticates through
the official `/v3/auth/authenticate` endpoint over the same verified mTLS
connection, uses the returned token for exactly one range/txn/watch operation,
then discards it. No password or token is put in argv, environment, output,
or a temporary file; the caller receives only the operation response. Auth
failure does not send the operation, nor is any uncertain mutation retried.
Authenticating each invocation incurs server password-check overhead; a
long-lived authenticated transport needs separate performance evaluation.

etcd's JSON gateway deliberately does not use a TLS certificate CommonName
as its application identity ([official gateway guide](https://etcd.io/docs/v3.6/dev-guide/api_grpc_gateway/)).
On the tested etcd v3.6.18 it rejects requests from clients with a nonempty CN
when auth is enabled. Provision a **CA-signed clientAuth certificate without
CommonName** (e.g. an organization-only subject), for the gateway; the
password token supplies independent etcd identity. Do not remove TLS client
verification or use a root administrator cert/account as runtime credentials.
The server/listener certificate used by the gateway's internal gRPC client
also needs clientAuth in the tested setup.

Configure etcd server authentication and a role granting read/write to the
exact cluster prefix including its trailing slash. Use a separate scoped user
per cluster, no root or broader grants; for example, a trusted administrator
with an already authenticated etcdctl session can create:

```sh
etcdctl role add bloodk8s-my-cluster
etcdctl role grant-permission bloodk8s-my-cluster readwrite /bloodk8s/my-cluster/ --prefix=true
etcdctl user add bloodk8s-my-cluster  # supply password interactively
etcdctl user grant-role bloodk8s-my-cluster bloodk8s-my-cluster
```

Enable server auth using etcd's documented administrator bootstrap procedure
before using a scoped runtime account. Maintain root credentials separately,
not in any config consumed by Blood. Store the scoped password in the
private auth file using an approved secret-management process, not as a shell
argument or Git-tracked file. Invoke the adapter with the existing mTLS options
plus `--auth-file /path/to/private-etcd-auth.json`. The native config's
`auth_file` path supplies this option.

A real three-member auth-enabled cluster verifies own-prefix reads/writes,
denied cross-prefix ranges/compare/transactions (including no partial
writes), unauthorized watch cancellation, authorized watch replay and
compaction, invalid/no credentials and mTLS enforcement. The separate
mTLS-only transport test is still useful for quorum behavior but does not
prove etcd RBAC; it is not suitable for shared or production data.
Production peer mTLS, credential rotation, per-object storage, runtime
fencing and performance limits remain gates.

## Real three-member regression

Run in a disposable Linux amd64 environment, with Python 3 and OpenSSL available:

```sh
bash scripts/install-etcd-test.sh
python3 tests/etcd-live.py
python3 tests/etcd-rbac-live.py
python3 tests/etcd-lease-live.py
```

The installer pins upstream v3.6.18 and verifies the archive plus individual
binary SHA-256 hashes from the verified archive. It changes no system
configuration and installs no daemon. The test starts three real processes
bound only to dynamic loopback ports with separate temporary data directories,
a generated private CA, mTLS client endpoints, and a unique cluster token.
It stops its own child processes and removes the temporary directories.

Assertions use actual etcd gateway requests, not mocks:

1. Plaintext endpoint, loose key/request modes and missing client certificate
   are denied; an owner-only request file works.
2. Atomic snapshot plus epoch creation; two concurrent CAS writers sharing
   old snapshot mod_revision and epoch yield exactly one successful commit.
   Snapshot and journal share the same transaction revision.
3. Replay the actual journal PUTs by etcd watch revision; compact via etcdctl;
   old watch reports real cancellation and compaction revision.
4. SIGKILL the elected leader, verify acknowledged state survives via quorum,
   advance writer epoch through a real CAS; stale epoch cannot mutate even
   when it knows the current snapshot revision.
5. Kill another member, demonstrate a linearizable read cannot succeed without
   quorum; restart both stopped members and read the committed value from all
   three endpoints.

The additional `tests/etcd-rbac-live.py` enables actual etcd auth on a separate
disposable cluster and verifies scoped permissions. These tests validate a
storage transport and CAS/fencing feasibility against a
real quorum. They do **not** implement distributed Blood API servers, cluster
election, Kubernetes logical revision mapping, per-object storage, runtime
fencing, data migration, backup of etcd, or production HA. See
[storage design](../../docs/storage-design.md) for the next integration gates.

The lease regression uses a separate auth-enabled, three-member mTLS cluster.
Two competing lease-backed epoch CAS claims yield one winner. It verifies
actual lease association, positive keepalive/TTL, foreign-prefix account
TTL/renewal/revocation refusal, automatic lease expiry deleting only the epoch key,
stale lease-value CAS failure and explicit reacquisition/revoke preserving
durable committed data. The native owner implementation is described in
[writer leases](../../docs/etcd-writer-lease.md).
