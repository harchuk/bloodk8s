# Offline state recovery

This tool is for the default local store only. The optional [etcd snapshot backend](etcd-snapshot-store.md) requires a dedicated etcd recovery procedure; local backup and in-place restore explicitly refuse remote-configured state.

The backup command exports a single committed local control-plane snapshot,
the initialization marker, administrator token, current TLS certificate/key and optional scoped reader policy.
It does **not** back up container images, writable layers, persistent volumes,
runtime/CNI state, or network configuration. The bundle contains credentials and
any sensitive data stored in API resources. Plaintext JSON remains supported for
local compatibility; use authenticated encryption for backups leaving the
host. Restrict all bundles to the state owner (0600), never upload them to CI
artifacts, and maintain a separately controlled retention policy.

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

## Authenticated encrypted backup (required for encrypted local state)

Use a dedicated, verified RSA recipient certificate, not the control plane's
TLS key. Generate the RSA key pair in a private directory on an offline recovery
machine. OpenSSL prompts for a passphrase; do not put it in shell history:

```sh
umask 077
mkdir -m 0700 recovery-keys
openssl req -new -x509 -newkey rsa:3072 -sha256 -days 3650 \
  -subj /CN=bloodk8s-backup-recipient \
  -keyout recovery-keys/recipient.key -out recovery-keys/recipient.crt
chmod 0600 recovery-keys/recipient.key
```

Transfer only the public recipient certificate to a directory owned by the
state owner on the backup host. Verify its fingerprint through a separate
trusted channel. The backup private key and its passphrase must be kept
separate from the encrypted bundle and cluster state. Restore requires
bringing the authorized recovery key to a trusted recovery host; a private
passphrase file owned by the state owner (0400/0600) can be supplied for an
encrypted PEM key.

```sh
# On the backup host:
sudo python3 scripts/state-backup.py backup \
  --output /var/backups/bloodk8s/checkpoint-01.cms \
  --encrypt-to /var/backups/bloodk8s/recipient.crt

# On the recovery host (paths are examples; keep the key separately controlled):
sudo python3 scripts/state-backup.py --state-dir /var/lib/bloodk8s/recovered \
  restore --input /var/backups/bloodk8s/checkpoint-01.cms \
  --recipient-cert /recovery-keys/recipient.crt \
  --decrypt-with /recovery-keys/recipient.key \
  --key-pass-file /recovery-keys/passphrase
```

**Remote worker recovery fence:** backup/export still preserves valid enrolled
node/session, mesh and worker runtime history (including retained deleted or
previous records), but ordinary local restore refuses any such source
snapshot. In-place replacement also refuses an existing destination with such
history even if the incoming snapshot is older and worker-free. This avoids
rewinding a stale certificate enrollment, session/sequence/epoch, mesh lease,
capability or remote Pod assignment under a reused node CA. A built-in
`bloodk8s` Node and its ordinary local Pod binding are supported unchanged.
An existing corrupt/unknown destination is refused; restore only to a fresh
isolated directory and handle the old state separately. The existing narrow
plaintext missing-snapshot repair remains available only when the incoming
backup is worker-free and the destination has no node-identity, worker or
mesh artifacts (including broken symlinks). Encrypted missing/corrupt state
does not pass native verification.
Do not delete node/mesh tombstones, trim the journal or remove the native
guard to force recovery. Coordinated worker quarantine, recovery generation,
certificate reenrollment and reapplication of independently verified
network/runtime leases are required before remote-worker DR can be supported.
Plaintext backup export validates terminal/attempt identity fields, monotonic
retained transitions and bounded log descriptors in the Python package parser.
Worker terminal/attempt-bearing plaintext exports additionally require the
installed native Blood binary to verify the exact normalized runtime-spec
digest and complete native admission/journal invariants under the existing
read-only local-encryption source preflight (including its conservative
encrypted-storage capacity bound). No plaintext data is sent to an external
process or printed; native reads the same private offline snapshot. Ordinary
non-worker plaintext backups remain independently supported.

This guard applies to plaintext/legacy local snapshots and encrypted local
CMS bundles; encrypted restore invokes native strict verification on staged
ciphertext and current destination without writing plaintext to disk.

If the cluster uses [encrypted local snapshot storage](storage-encryption.md), this authenticated CMS mode is mandatory. The v3 encrypted-local bundle retains the exact ciphertext, initialization marker, encryption context and entire keyring along with API identity. Native Blood verifies the authenticated snapshot and all logical invariants before export and before restore publication. The recipient key must differ from the API TLS key, including when the API certificate is copied elsewhere. The bundle is decrypted only in memory; staged operational key files have mode 0600 in an owner-private 0700 directory, and the restored snapshot remains encrypted. For in-place restore, both encryption context and keyring must exactly match the destination (including active ID and retained previous keys); key rotation and bearer/reader revocation are never rolled back in place. Restore to a new isolated directory if the identities differ. Do not reuse original runtime state; follow recovery prerequisites above.

Omit `--key-pass-file` only for an unencrypted PEM recovery key. Explicit
encryption/decryption never falls back to plaintext. OpenSSL 3.x CMS performs
AES-256-GCM authenticated encryption with a fresh symmetric key; RSA-OAEP with
SHA-256 wraps that key for the recipient. Decryption rejects unauthenticated
CMS envelopes, wrong keys, and damaged ciphertext before publishing any state.
The passphrase and key are passed via file descriptors, not arguments or logs;
plaintext is held in process memory, not temporary backup files. Protect the
host, swap and core dumps accordingly. Authentication protects encrypted
contents from corruption and modification without access to the wrapped
symmetric key, but encryption with a public recipient certificate is **not**
a digital signature: anyone with that certificate can create a new encrypted
bundle. Archive provenance, rollback prevention, key custody, off-host storage
and recovery drills remain operator responsibilities. Recovery with a lost
private key is impossible.

Implementation uses [OpenSSL CMS](https://docs.openssl.org/3.0/man3/CMS_encrypt/)
rather than a project-specific cryptographic format. Maximum plaintext bundle
size is unchanged; encrypted input may include up to 64 KiB of framing overhead.
Encrypted and plaintext bundle content formats remain v2/v1 compatible.

## Consistency and recovery boundaries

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
format. Reader grants/revocations are never silently rolled back in place. Optional
principal expiry timestamps are preserved exactly, including expired rows;
native authentication enforces them. Named or administrator credential
rotation changes backup identity and requires a fresh encrypted backup for
future in-place restore.
Review and revoke obsolete credentials before operating a fresh restored
cluster (including credentials from the checkpoint that were later revoked). The operation never overwrites an existing backup file.
Derived service state is rebuilt by native startup reconciliation.

The versioned backup format checks hashes, the native v2 snapshot digest,
and journal/record shape before writing. The legacy v1 initialization marker
remains readable, including a committed v2 snapshot interrupted before marker
upgrade. In-place restore requires exact marker identity (restore old v1
backups to a fresh directory when upgrading). See [snapshot format](snapshot-format.md). Hashes detect accidental corruption, not a malicious modification
by someone with write access. Snapshot size is limited to 128 MiB and a bundle
to 180 MiB. TLS expiry remains governed by normal startup checks. Before
starting the recovered cluster, inspect the clean runtime setup, point
`BLOODK8S_STATE_DIR` at the restored directory and generate a dedicated kubeconfig.
Manually verify actual workloads and resource UIDs. No power-loss, multi-node,
volume recovery or runtime crash-recovery guarantees are implied by this tool.
