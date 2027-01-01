# Offline state recovery

The backup command exports a single committed local control-plane snapshot,
the initialization marker, administrator token, current TLS certificate/key and optional scoped reader policy.
It does **not** back up container images, writable layers, persistent volumes,
runtime/CNI state, or network configuration. The bundle is unencrypted and
contains credentials and any sensitive data stored in API resources. Restrict
it to the state owner (0600), do not upload it to CI artifacts, and store copies
on encrypted, access-controlled media with a separate retention policy.

Stop the control plane and dedicated runtime before recovery. Ensure no old
containers or CNI allocations can be reused by a restored cluster; use a clean
dedicated runtime for recovery, not a shared host. Do not delete the existing
runtime or workload data without a separate recovery plan. Recreate client
watches/informer caches after a rollback, because revision numbers and
revision-derived resource UIDs can rewind. Keep the old state for investigation.
This is offline point-in-time recovery, not HA or automatic runtime recovery.

Run as the state owner, usually root. The backup parent and restore parent must
already exist, be owned by the caller and not group/world writable. The state
directory must be 0700. Symlink/hardlink inputs and non-private files are rejected.

```sh
# Offline export (outside the cluster state directory):
sudo install -d -m 0700 /var/backups/bloodk8s
sudo python3 scripts/state-backup.py backup --output /var/backups/bloodk8s/checkpoint-01.json

# Preferred restore into a NEW path (must not exist):
sudo python3 scripts/state-backup.py --state-dir /var/lib/bloodk8s/recovered \
  restore --input /var/backups/bloodk8s/checkpoint-01.json

# Deliberate in-place snapshot replacement, only after taking another copy.
# Existing marker, token, TLS CA/key and reader policy must exactly match the backup:
sudo python3 scripts/state-backup.py restore \
  --input /var/backups/bloodk8s/checkpoint-01.json --replace
```

With the cluster and TLS provisioning stopped, backup reads the existing
single-writer `cluster.lock`, `tls.lock` and `auth-readers.lock` under exclusive
nonblocking locks, in that order.
Only start/stop through the supported scripts; a direct binary invocation
bypasses these locks. A fresh restore stages a private sibling directory, flushes
its files and publishes it atomically via Linux `renameat2(RENAME_NOREPLACE)`.
An existing destination cannot be replaced without `--replace`, and only its
snapshot is atomically replaced after identity checks. Existing credentials remain unchanged, including the presence or absence of
`auth.readers`. A legacy v1 bundle contains no reader policy; it can restore
into a fresh directory, but cannot replace state that now has a reader policy.
Version 2 stores the optional file verbatim and validates its credential
format. Reader grants/revocations are never silently rolled back in place.
Review and revoke obsolete credentials before operating a fresh restored
cluster (including credentials from the checkpoint that were later revoked). The operation never overwrites an existing backup file.
Derived service state is rebuilt by native startup reconciliation.

The versioned backup format checks hashes and journal/record shape before
writing. Hashes detect accidental corruption, not a malicious modification
by someone with write access. Snapshot size is limited to 128 MiB and a bundle
to 180 MiB. TLS expiry remains governed by normal startup checks. Before
starting the recovered cluster, inspect the clean runtime setup, point
`BLOODK8S_STATE_DIR` at the restored directory and generate a dedicated kubeconfig.
Manually verify actual workloads and resource UIDs. No power-loss, multi-node,
volume recovery or runtime crash-recovery guarantees are implied by this tool.
