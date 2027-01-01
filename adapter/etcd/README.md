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

Important: etcd's JSON gateway does not support its gRPC TLS common-name
authentication scheme ([official gateway guide](https://etcd.io/docs/v3.6/dev-guide/api_grpc_gateway/)).
The test uses a dedicated server cluster with mutual TLS and does not claim
namespace isolation under etcd auth. A production integration must configure
and test server-side access restrictions, possibly switch to native gRPC with
the official client, and never share an unrestricted etcd service with
unrelated tenants. The gateway's own internal gRPC connection requires the
test listener certificate to permit client as well as server authentication.
Test peer traffic is loopback HTTP only; production peer mTLS remains a gate.

## Real three-member regression

Run in a disposable Linux amd64 environment, with Python 3 and OpenSSL available:

```sh
bash scripts/install-etcd-test.sh
python3 tests/etcd-live.py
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

These tests validate a storage transport and CAS/fencing feasibility against a
real quorum. They do **not** implement distributed Blood API servers, cluster
election, Kubernetes logical revision mapping, per-object storage, runtime
fencing, data migration, backup of etcd, or production HA. See
[storage design](../../docs/storage-design.md) for the next integration gates.
