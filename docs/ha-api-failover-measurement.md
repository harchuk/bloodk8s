# Active/passive API failover acceptance and measurement

This runner is for the independently implemented **ha-api-only** mode
with actual encrypted/authenticated etcd ownership. It is not a ready
claim, a simulated control plane or a runtime workload failover test.
The four explicit API-only scenarios below passed on the identified native
artifact. This is not a runtime HA or distributed production SLA claim.

`tests/ha-api-failover-live.py` provisions a fresh three-member real etcd
cluster, mTLS, password-based prefix RBAC, isolated encrypted state and
private keyring and independently scoped fixture credentials; the two native TLS API instances have distinct state,
TLS certificates, process group and ephemeral loopback ports. Both
replicas are provisioned offline via `ha-auth-provision.py` with the same
fixture-owned encrypted storage keyring and logical API admin/leader policy,
while their datastore credentials and TLS certificates remain independently
generated. No writer lease/role is copied. The test verifies same admin and
leader credential material in memory and successful unchanged logical client
authorization across failover; secret values remain private to the fixture.
An interrupted fixture-only offline policy publication marker must block both
the actual launcher and native HA entry point before any role acquisition;
resuming the exact same offline policy through the helper clears the marker.
The local shared digest and exact offline policy are reverified after both
replicas reject unilateral administrator rotation or reader mutation. This
does not yet prove a separately durable remote policy digest or online
credential rotation.
No existing runtime socket, cluster, credential or state is used. The
actual HA mode key is verified durable/nonleased and unchanged across takeover;
`kubectl get nodes` remains empty with no synthesized local Ready node. Once
all owners are stopped and the actual epoch absent, a fresh single-mode state
with matching encrypted keyring must fail both erroneous HA launch and normal
standalone startup with the exact native mode diagnostic. The local expected
single-mode backend marker proves normal startup reached storage initialization;
no owner/lease/pending/role files may appear and the complete actual remote
key/value/mod-revision vector must remain unchanged after both attempts.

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
supports it. Run both storage layouts and both fault modes in the independently isolated
native HA CI gate. Every run exits nonzero on failure and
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


## Actual measured results (2027-01-01)

Final native build passed all four unique scenarios over fresh real scoped,
encrypted three-member etcd clusters, actual two TLS API instances, lease
TTL 10 s and same logical admin/leader identity across replacement.

| Storage | Injected fault | First observed leader | First acknowledged replacement write (RTO) | Verified acknowledged objects/events | Lost / duplicate |
|---|---|---:|---:|---:|---:|
| records-v1 | sigkill | 11.972 s | 13.179 s | 9 | 0 / 0 |
| records-v1 | transport-partition | 12.031 s | 13.107 s | 9 | 0 / 0 |
| snapshot-v2 | sigkill | 11.981 s | 13.263 s | 9 | 0 / 0 |
| snapshot-v2 | transport-partition | 12.163 s | 13.433 s | 9 | 0 / 0 |

All four final successful trials observed actual new leased owner, old
same-state restart live but fenced, exact logical client policy through
failover, distinct TLS and datastore credentials, interrupted policy
publication refusal and safe offline resume, frozen unilateral policy
mutation refusal, unchanged nonleased HA mode marker, no synthetic local
node, and ordinary single-mode handoff rejected after actual lease absence.
The two transport-partition trials also verified healed surviving old writer
read/write/watch denial and no stale supervisor revocation of the live
replacement lease. The direct native request denial was verified by exact
`Status/ServiceUnavailable` plus native message rather than transport error.

A total of 36 acknowledged resource identities and durable ADDED events
were verified with zero loss/duplicates; the per-case anchor UID/RV was
separately checked as well. The two snapshot trials each observed one
unacknowledged attempt and independently verified it was not committed.
These four trials do not substitute for deliberately dropping an actual
successful backend commit acknowledgement; the independently verified
records-v1 scenario below exercises that separate gate.

One initial snapshot partition attempt stopped **before fault injection**
on an unauthenticated leader-probe precondition; the original HTTP code
was not recorded. The same binary, request deadlines and checks were
rerun, returned required 401/403 auth denials, and passed all failover
assertions. The original precondition failure was not erased or attributed
to an unobserved cause. Future failures now emit sanitized status/body class.
Earlier core-only trials also exposed generic native mode error diagnostics;
explicit diagnostics and independent full remote vector preservation checks
were introduced before the final matrix.

[Raw sanitized measurements, binary digests and precondition caveat](benchmarks/ha-api-failover-20270101.json).
These are one successful trial per explicit scenario on disposable processes
(no CRI runtime, no external LB), not a statistical SLA, physical-host
failover, runtime fencing or Kubernetes parity claim.


## Actual committed backend ACK-loss failover (records-v1)

`tests/ha-ambiguous-ack-live.py` targets exactly one synthetic encrypted
namespace record transaction, uses the real authenticated etcd gateway,
requires an actual successful CAS and actual object+journal/revision puts,
then discards that gateway acknowledgement. It independently reads the
actual encrypted object and journal keys and verifies their identical real
etcd transaction revision, not a mocked backend or simulated success.
The caller sees a 503 rather than a successful create; the local pending
marker fences the old active process. No process kill or manual epoch
release is used to produce the replacement election.

Verified on the exact same native artifact as the four-case matrix:

* leader observed **11.795 s** and first acknowledged replacement write
  **12.811 s** from the actual successful CAS acknowledgement-drop boundary;
* **5** client-acknowledged resource identities verified (anchor readback
  plus the precise journal replay of subsequent acknowledged mutations),
  **1** committed-but-unacknowledged object recovered with its exact
  logical resourceVersion and journal event, **0** losses or duplicate
  ADDED events;
* retry of the identical Kubernetes object name returned actual HTTP 409;
  the encrypted object and journal value/mod-revision were unchanged;
  no replacement write attempts were ambiguous;
* original pending writer remained live and denied access, stale supervisor
  stop left the replacement lease untouched, same-state pending restart
  stayed fenced and could not mutate.

[Raw sanitized ambiguous ACK run](benchmarks/ha-ambiguous-ack-20270101.json).
This is an encrypted **records-v1** API-only failover experiment, not a
claim about snapshot lost-ACK, cross-host runtime failover or external LB.
To repeat after building the real HA implementation and pinned etcd tooling:

```sh
BLOODK8S_HA_TEST_DISPOSABLE=1 \
  BLOODK8S_ETCD_TEST_DIR="$PWD/.deps/etcd" \
  BLOODK8S_ETCD_TEST_TMPDIR="$PWD/.deps/ha-test-tmp" \
  KUBECTL=/path/to/verified/kubectl \
  python3 tests/ha-ambiguous-ack-live.py
```
