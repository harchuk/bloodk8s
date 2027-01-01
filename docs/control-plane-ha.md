# Active/passive control plane

This mode is explicitly **API-only**. Two independently supervised native
Blood control planes coordinate through one externally managed etcd quorum.
Only the owner of the actual leased writer key may serve resource reads,
watches and mutations. The API-only launcher never starts or claims local
containerd, CNI, local volume provisioning or a synthetic Ready node.
Workload/runtime failover and automatic cross-host takeover are not implied.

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
Coordinated shared-policy rotation and durable remote policy binding are
separate outstanding production gates; never edit or rotate one replica's
local credential files independently.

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
Do not advertise a transparent production LB until coordinated shared
policy rotation and remote policy binding are verified. `BLOODK8S_TLS_PORT=16443 scripts/kubeconfig.sh`
generates a local configuration for the first API instance.

## Routing and fencing

Probe authenticated `GET /leaderz` using the dedicated shared
leader-probe credential provisioned above.
The probe credential cannot access Kubernetes resources or make writes.
Only HTTP 200 means the candidate has observed the actual leased epoch
and durable state in one linearizable transaction. HTTP 503 means
do not send resource traffic to this instance. `/livez` measures process
liveness, not leadership; `/readyz` is not the API HA load-balancer gate.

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
key management must be coordinated offline. Online mode conversion or HA escrow
restore into a new HA prefix is not implemented; retain independent
encrypted backup/restore procedures for existing single-mode storage.

This is active/passive API availability, not linearizable multi-writer
runtime ownership. RTO depends on lease expiry, quorum and actual storage
latency. Confirm real failover behavior and acknowledged-write recovery
with the provided integration fixture before production acceptance.
