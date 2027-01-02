# Active/passive control plane

This mode is explicitly **API-only**. Two independently supervised native
Blood control planes coordinate through one externally managed etcd quorum.
Only the owner of the actual leased writer key may serve resource reads,
watches and mutations. The API-only launcher never starts or claims local
containerd, CNI, local volume provisioning or a synthetic Ready node.
Workload/runtime failover and automatic cross-host takeover are not implied.
The active API-only scheduler/controller runs the actual controller pass
(including remote observation expiry) with its explicit heartbeat and
serial pacing. One actual fully validated snapshot determines whether each
remote-node, observation-expiry, CronJob and workload controller family can
have work; known passive resources do not trigger redundant full scans.
Unknown kinds conservatively enable all families. Any mutation still uses
its existing actual store observation and exact CAS; there is no API/watch
cache or runtime authorization bypass. Local Node, Kubelet, Services and full runtime-cycle
metrics stay absent/zero rather than reporting skipped work as success
or failure. The ordinary runtime readiness endpoint remains separate.

The optional packaged non-root HA-only systemd profile is documented in
[Systemd operations](systemd-operations.md#optional-dedicated-ha-api-only-service-identity). It is separate from local runtime/worker services; actual sandboxed-unit acceptance is required.

## Configuration

Provision a dedicated three-member etcd cluster with verified mTLS and a
different prefix-scoped etcd account for each API instance. Each instance
has a private state directory and local gateway, a distinct API TLS
identity and distinct etcd transport account. Use the same logical API
bearer and reader policy on both candidates. Bind separate loopback ports
and arrange an authenticated external load balancer or local tunnel
as appropriate. Do not expose the native HTTP listener remotely.

Use the existing etcd configuration fields, with these explicit values:

```json
{
  "control_plane_mode": "ha-api-only",
  "storage_format": "records-v1",
  "storage_encryption": "aead-v1",
  "initialize": true,
  "lease_ttl_seconds": 30
}
```

This is a partial config; the cluster name, immutable etcd cluster ID,
mTLS paths, endpoint, gateway and mode-0600 scoped `auth_file` are mandatory.
Use a fresh dedicated prefix, not a previously initialized single-mode
prefix. Prepare one designated first candidate with `initialize:true` and
`storage-keys.py init-remote`, and a second with `initialize:false`,
same cluster/prefix and the same escrowed keyring (transfer using private
secure operational means). **Before either candidate starts**, initialize
the first API admin credential, add intended readers and a leader probe,
then provision and verify the second policy offline:

```bash
BLOODK8S_STATE_DIR=/var/lib/bloodk8s/ha-api-a scripts/auth-token.sh init
BLOODK8S_STATE_DIR=/var/lib/bloodk8s/ha-api-a scripts/auth-readers.sh add-leader ha-probe
python3 scripts/ha-auth-provision.py --source /var/lib/bloodk8s/ha-api-a \
    --destination /var/lib/bloodk8s/ha-api-b provision
python3 scripts/ha-auth-provision.py --source /var/lib/bloodk8s/ha-api-a \
    --destination /var/lib/bloodk8s/ha-api-b verify
```

Both directories must be private and offline; the destination must be
fresh with no pre-existing unrelated identity. The helper copies only
the API credential policy, verifies byte equality and freezes it against
unilateral operator-script mutations. If interrupted, the destination
pending marker blocks startup and exact offline provision can resume.
On separate hosts use equivalent securely transferred private policy
files, preserving the exact verification requirements; do not copy API
TLS private keys, scoped etcd credential files, `ha.role`, writer, lease
or transaction markers. The helper is not distributed secret management.
Native Blood independently checks the frozen digest against exact
owner-only credential files. Fresh HA initialization atomically binds
the exact SHA-256 policy identity to an unleased etcd
`control-plane-auth-sha256` key. Every actual read, claim, write and
heartbeat enforces that identity; a different valid local policy is not
an authorized standby even after writer lease expiry. The key contains
no raw credential: do not log or routinely export it.
Never edit or rotate one replica's local credential files independently.
Use the coordinated offline rotation procedure below.

```bash
export BLOODK8S_STATE_DIR=/var/lib/bloodk8s/ha-api-a
scripts/run-ha-api.sh 18080 16443
# In another separately managed instance:
export BLOODK8S_STATE_DIR=/var/lib/bloodk8s/ha-api-b
scripts/run-ha-api.sh 18081 16444
```

By default Kubernetes clients must be configured to the selected TLS
endpoint, not the standby. The two independently provisioned TLS
identities require appropriate trust/SAN handling at any external
logical endpoint; no external load-balancer deployment is implied.
Do not advertise a transparent production LB until the external routing
and trust deployment is verified. `BLOODK8S_TLS_PORT=16443 scripts/kubeconfig.sh`
generates a local configuration for the first API instance.

## Routing and fencing

Probe authenticated `GET /leaderz` using the dedicated shared
leader-probe credential provisioned above.
The probe credential cannot access Kubernetes resources or make writes.
Only HTTP 200 means the candidate established the actual writer epoch,
lease, durable HA mode and bound API policy in one bounded linearizable
transaction, with an exact keys-only nonserializable storage-root range in
its success branch. The probe does not renew a lease or decode the
full resource snapshot; ordinary resource reads and writes still validate
actual encrypted data and journal, and typed reconciliation failures
permanently fence a former active. This is ownership health, not general
data or workload health. HTTP 503 means
do not send resource traffic to this instance. `/livez` measures process
liveness, not leadership; `/readyz` is not the API HA load-balancer gate.
See [explicit ownership proof and actual qualification](ha-owner-proof-design.md).

A fresh standby periodically checks the actual etcd epoch and may claim
only when it is absent, atomically with storage identity/format and the
new lease. It cannot preempt an existing owner. Every mutation retains
the atomic storage/epoch/lease compare. Any commit outcome with
uncertain acknowledgement, heartbeat error, or proven loss of ownership
permanently fences the former active process and its local state.
A restarted former active remains fenced; provision a new, explicitly
fresh standby state directory and escrowed keyring when replacing it.
Never delete fencing files to force takeover. A failed attempt with no
local owner or pending marker may retry only as a fresh standby.

The first owner writes a dedicated durable mode identity in the remote
prefix transaction; HA/single-mode mismatch fails closed in binaries
supporting that marker. Older binaries predating this gate must not retain
write access to the HA prefix. Revoke their credentials before deployment.
The local mode identity is sticky as well. Ordinary single-mode launches
cannot silently adopt this prefix. Do not rotate a single replica’s storage keyring independently; shared
key management must be coordinated offline. Online mode conversion is not implemented. Explicit API-only HA disaster
recovery to a distinct etcd cluster is supported for the bounded logical
state subset described in [etcd recovery](etcd-recovery.md). It rejects all
worker/runtime/volume history instead of erasing prior identity tombstones.
This is not a recovery path for a workload-bearing multi-node cluster.

This is active/passive API availability, not linearizable multi-writer
runtime ownership. RTO depends on lease expiry, quorum and actual storage
latency. Confirm real failover behavior and acknowledged-write recovery
with the provided integration fixture before production acceptance.


## Offline upgrade from a prior unbound HA prefix

Ordinary startup and election refuse an initialized HA prefix without a
durable policy digest. First stop every API replica and revoke/disable
obsolete executables and write credentials that do not enforce the marker.
Keep the same encrypted state, escrowed keyring, mode and logical identity.
With the original private offline state directories:

```bash
python3 scripts/ha-auth-provision.py --source /var/lib/bloodk8s/ha-api-a \
    --destination /var/lib/bloodk8s/ha-api-b bind
```

The helper verifies identical frozen credentials under both existing locks
and invokes native validation of the complete actual encrypted snapshot or
records/journal while requiring the writer epoch to be absent. One atomic
compare-and-swap binds only the previously absent policy marker, comparing
mode, epoch, and observed storage revisions. No resource, UID,
resourceVersion, journal, runtime or lease is changed. On a lost
acknowledgement retry: an already matching marker is verified without
mutation; a different existing marker is refused. Former-active state
stays fenced; restart only an eligible standby or newly provisioned
exact-policy candidate. Never delete fencing files or the remote policy
key to force promotion.


## Coordinated offline API credential rotation

Stop every API replica, retain the same encrypted storage keyring and
independently scoped etcd transport identities, and use the original
authoritative and standby state directories. Rotate **all** shared API
bearers (admin, readers and leader probes) together:

```bash
python3 scripts/ha-auth-rotate.py --source /var/lib/bloodk8s/ha-api-a \
    --destination /var/lib/bloodk8s/ha-api-b
```

Both directories must be private/offline. Native Blood first verifies
the actual bound old policy, complete encrypted data and absent writer
epoch. A recoverable owner-only plan stages new random bearers while
preserving names, scopes and expiry. Both pending markers are durable
before either local credential file is replaced. The native offline CAS
changes only the old→new unleased policy digest, comparing mode,
absence of writer and actual data revisions. The helper verifies the new
policy and actual remote digest before clearing either startup gate.
If interrupted, rerun the **same command with the same directories**:
the exact private plan is resumed, including if a committed etcd CAS
acknowledgement was lost. Preserve those directories and never delete
pending/plan/intent files manually. The temporary plan contains private
old/new tokens; it must never be uploaded, printed or included in an
external backup. The successful command removes it last.

Older candidates with the previous otherwise-valid local policy cannot
claim the new remote identity. Rotation does not reset former-writer
fencing markers; start an exact newly provisioned or eligible standby
and regenerate all client/reader kubeconfigs and the load balancer's private leader-probe credential/config before restoring traffic.
Old probes are deliberately unauthorized. This is
coordinated **offline** API credential rotation, not online token
overlap, distributed secret management, or storage encryption-key
rotation.

### Verified rotation recovery

The January 1 exact native rotation acceptance ran against real
three-member authenticated mTLS etcd, with encrypted records-v1 and
snapshot-v2 layouts. In each layout the actual single-key policy CAS
committed and its gateway acknowledgement was discarded; rerunning the
offline command resumed the identical policy without another durable
write. All pre-existing resource and journal key/value/mod-revision
vectors remained byte-identical, the policy key stayed unleased, and
actual client UID/resourceVersion/watch recovery passed. The old admin
and leader-probe tokens, a valid stale local policy, and a previously
active directory with the new policy were denied. Actual live writer and
TLS lock/pending mutation refusal, pending startup/backup refusal and
completed encrypted escrow were verified.

```bash
BLOODK8S_HA_TEST_DISPOSABLE=1 python3 tests/ha-policy-rotation-live.py --layout both
```

Tests require the pinned etcd and kubectl fixtures; do not run them
against production. This is offline credential rotation evidence, not an
availability SLA or a workload/runtime HA claim.


### Explicit fresh remote runtime policy

Legacy HA mode is off/off and does not accept remote-runtime flag opt-in.
For independently provisioned fresh prefix/candidates only, select
ha-runtime-bound with explicit ha_remote_runtime_policy and matching
local flags; see [runtime policy contract](ha-runtime-policy-design.md).
The actual nonleased policy key and distinct mode are immutable and
checked with owner/pin. Existing legacy worker-bearing history cannot
silently migrate; old bound-mode escrow/credential/key rotation helpers
are refused until versioned. No runtime readiness claim follows from
the policy binding alone.

Isolated qualification passed both encrypted layouts with real distinct
three-member candidate tests: mismatched flags/config, genuine old binary
mode refusal, acknowledged UID/RV/watch recovery, one actual renewal during
same-value policy ABA followed by permanent fencing, old transport-bearing
legacy history refusal, and foreign-root lease denial. See the exact
[policy acceptance evidence](benchmarks/ha-runtime-policy-20270102.json).
