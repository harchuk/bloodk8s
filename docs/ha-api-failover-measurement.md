# Active/passive API failover acceptance and measurement

This runner is for the independently implemented **ha-api-only** mode
with actual encrypted/authenticated etcd ownership. It is not a ready
claim, a simulated control plane or a runtime workload failover test.
No API failover result has been obtained before the implementation is
available and this full acceptance passes.

`tests/ha-api-failover-live.py` provisions a fresh three-member real etcd
cluster, mTLS, password-based prefix RBAC, isolated encrypted state and
private keyring and independently scoped fixture credentials; the two native TLS API instances have distinct state,
TLS certificate/auth token, process group and ephemeral loopback ports.
The standby is initialized with exactly the same fixture-owned encrypted
storage keyring but does not copy the active instance's local auth/TLS
state or writer lease. Test admin credentials are private to the fixture.
No existing runtime socket, cluster, credential or state is used.

The initial real writer lease is observed directly in actual etcd. Both
stock kubectl and authenticated real HTTPS requests verify the primary;
standby has liveness but no authority to read, watch or mutate resources
and cannot preempt the live leased epoch. The leader probe uses an
independently issued `add-leader`/`leader-token` least-privilege credential;
its resource reads and mutations must return 403. Unauthenticated probe
access is denied and admin probe semantics independently verified (`ok` or
`not leader`, with `Cache-Control: no-store`). A bounded writer and independent readers exercise actual
operations before fault injection and readers continue through the fault.

Fault modes (separate fresh clusters/runs):

* **SIGKILL:** kill only the primary's actual process group, not etcd or
  standby. No graceful lease revoke. Wait for actual new leader/write.
  The first replacement-writer acknowledged create determines RTO and
  further writes/readbacks verify it remains able to serve real requests.
* **Client-to-etcd transport partition:** a transparent loopback TCP relay
  forwards the primary's real mTLS connection to its actual etcd member.
  Close all active relay sockets and refuse forwarding new connections,
  leaving all etcd members/standby reachable. No HTTP/gRPC responses or
  TLS certificates are forged. After replacement acquisition, restore
  the real old connection, attempt an immediate stale mutation (native storage/role
  denial and no persisted object), then verify the surviving former writer's auth
  leader probe is not active and its API reads/mutations are actually
  denied with real native HTTP 503 `Status/ServiceUnavailable` and
  message `Control-plane writer unavailable` while `/livez` is 200, and that stale supervisor
  stop cannot revoke the new lease. Both fault modes restart the same former-
  active state and verify that live fenced instance still denies access.
  This is a control-plane-to-datastore connectivity fault, not a physical
  host or quorum network partition.

The report records actual monotonic fault-to-first-observed `/leaderz=200`
(new active), fault-to-first acknowledged replacement writer POST, all
acknowledged resource UID/resourceVersion identities, replayed durable
ADDED journal events, loss/duplicates, uncertain requests independently
looked up (a timeout is not proof of noncommit), and real background HTTP
read status counts. RTO is client-observed; no actual external load-balancer
or DNS failover is measured. Fixed polling/HTTP deadlines are part of the
measurement, not a claim of production SLA. RPO passes only if every
acknowledged unique object and its precise logical journal event survived,
not just if a new process returned HTTP 200. Raw writer epoch, lease token,
keyring, credentials, paths and payload values are not emitted.

Run only in a disposable API-only environment after the actual HA launcher,
native binary, TLS adapter and pinned etcd tooling are available:

```sh
bash scripts/build.sh
bash scripts/install-etcd-test.sh
mkdir -p .deps/ha-test-tmp
BLOODK8S_HA_TEST_DISPOSABLE=1 \
  BLOODK8S_ETCD_TEST_DIR="$PWD/.deps/etcd" \
  BLOODK8S_ETCD_TEST_TMPDIR="$PWD/.deps/ha-test-tmp" \
  KUBECTL=/path/to/verified/kubectl \
  python3 tests/ha-api-failover-live.py --mode both --layout records-v1
```

`--layout snapshot-v2` is a separate scenario, only if the HA implementation
supports it. The full runner is intentionally not connected to green CI
before the real HA protocol exists. Every run exits nonzero on failure and
prints a sanitized failure row. The independent loopback relay unit test
proves connection cut/heal only, not HA:

```sh
python3 tests/test_ha_transport_gate.py
```

Further gates for HA production claims remain: HA API failover on separate
hosts and an actual client load balancer, quorum member loss and partitions,
long-running load, safe stale-leader rejoin/replacement, restart and
credential rotation, worker-agent authentication and dataplane operation
fencing, duplicate container prevention, Pod/service network continuity,
and measured recovery at realistic object/workload counts. API-only storage
ownership does not prove those properties.
