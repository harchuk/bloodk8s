# Authenticated local snapshot storage

Bloodk8s supports native authenticated encryption of the entire **local** snapshot and retained watch journal. Activation is explicit, offline, and irreversible through ordinary startup or restore paths. Existing unencrypted clusters run unchanged until the operator activates encryption. Local encrypted state supports authenticated CMS-only offline backup and restore. Both etcd snapshot-v2 and records-v1 support an explicit encrypted mode for a **new empty prefix**; plaintext legacy modes remain compatible. Secret resource discovery/CRUD remains disabled pending remote recovery and authorization verification.

## Format and cryptography

A versioned canonical JSON envelope contains `format`, `keyID`, `salt` and `ciphertext`. The data field contains standard base64 AES-256-GCM ciphertext with its 128-bit authentication tag. The master keyring contains independent random 256-bit keys and random 128-bit identifiers; each seal generates a 256-bit random salt using the native OS CSPRNG. HMAC-SHA256 under the master key with input `bloodk8s-aead-v1:key:<base64-salt>` derives a unique per-message AES key. A zero 96-bit GCM nonce is used only under that per-message key. Salt uniqueness (256-bit random domain) is therefore critical; an unavailable CSPRNG is a hard error, not a fallback. The AAD is `bloodk8s-aead-v1:aad:<key-id>:<storage-context>`. A different key ID, salt, ciphertext, tag, storage context, format or unrecognized key causes failure. Native code bounds envelope/plaintext sizes, checks canonical base64/JSON, and releases no plaintext before tag verification. Do not use this scheme for arbitrary external data interchange or claim it is FIPS-validated.

`write_encrypted` encrypts in memory before durable atomic file publication; `read_encrypted` requires a private regular file, a valid keyring and matching storage context. For remote storage use `seal` and `open` before the transport; the ciphertext rather than plaintext must enter etcd transactions. No key or plaintext is sent in arguments, logs or temporary files. Key files and ciphertext have mode 0600 inside a private state directory. The native filesystem interface cannot expose owner UID, so the Linux key utility validates ownership using no-follow descriptor checks. The directory is a trust boundary. A root/privileged host compromise or memory disclosure is outside this protection; do not assume secure erasure of old plaintext, memory or backups. AEAD does not alone prevent rollback to a previously authenticated value.

## Activate an existing or new private local state directory

Stop the control plane before enabling encryption, and ensure you have a verified recovery plan. The activation utility takes the same nonblocking exclusive locks as backup and admin credential rotation. It refuses a running cluster, remote etcd mode, unsafe ownership/mode/links, an initialized missing snapshot, and unknown format. It never regenerates a lost key for prepared/active encryption. The native binary must already be built.

```sh
# for a new cluster only: create the state dir (existing clusters already have it)
install -d -m 0700 /path/to/state
python3 scripts/storage-keys.py --state-dir /path/to/state activate-local
python3 scripts/storage-keys.py --state-dir /path/to/state status
# start the control plane with the same state-dir using scripts/run.sh
```

An initial read-only native preflight validates existing snapshot invariants and encoded size before key or intent publication. The migration then durably creates a unique `cluster.encryption` context and `storage.keys`, encrypts the exact entire v2 digest envelope (including all records and retained event `record`/`previous` fields), then commits `cluster.initialized` as `bloodk8s-state-v3-encrypted`. It does not change resourceVersion, UID or journal contents. The context ID is part of AAD, binding ciphertext to one local cluster identity. A crash between intent creation and committed v3 blocks normal startup. Run the identical `activate-local` command after resolving the cause to resume; the native migration can recognize and authenticate already-published ciphertext without rewriting its logical state. In committed v3, activation is only an idempotent integrity check; it will not encrypt a replacement plaintext snapshot. Never invoke the native maintenance argument directly; the utility owns the cluster lock and UID checks.

Normal startup requires both the v3 marker and valid context/keyring. The Linux supervisor checks owner-only files before serving; native read/write additionally rejects invalid permissions, malformed ciphertext, missing key, incorrect context or wrong tag. Every subsequent mutation encrypts with fresh OS randomness before durable publication. There is no falling back to plain snapshots. The mode marker and keyring also block accidental use with a remote backend.

## Offline key rotation and recovery limitations

```sh
# once API is stopped
python3 scripts/storage-keys.py --state-dir /path/to/state rotate
python3 scripts/storage-keys.py --state-dir /path/to/state status
```

Rotation first validates the committed ciphertext using the existing keys. It atomically publishes a fresh active key while retaining all previous keys, so existing ciphertext remains readable and the next mutation uses the new key. Up to eight keys are supported. There is no key retirement/export command; the ninth rotation refuses rather than discarding a necessary key. The key file never appears in output. `init` remains available for a clean codec test state, but `activate-local` is the only supported cluster activation path; a prepared-only keyring blocks startup.

### Encrypted backup and recovery

Encrypted local state can only be exported/imported with authenticated CMS (see [offline recovery runbook](state-recovery.md)). The bundle format `bloodk8s-backup-v3-encrypted-local` contains the exact sealed snapshot, committed v3 marker, context, all retained storage keys, current API TLS and bearer identity, and optional reader policy. These private items are wrapped by a separate recovery recipient's RSA key using OpenSSL AES-256-GCM authenticated CMS and RSA-OAEP SHA-256. The utility rejects a recipient with the API TLS public key, even if that certificate was copied outside the state directory. Keep the independent recipient private key and passphrase offline, separate from the bundle and cluster. Never save an unwrapped bundle; previous plaintext backups and filesystem/SSD history are not retroactively encrypted or securely erased.

```sh
# API stopped; recipient certificate from the independently controlled recovery key
python3 scripts/state-backup.py --state-dir /path/to/state backup \
  --output /backup/checkpoint.cms --encrypt-to /recovery/recipient.crt
python3 scripts/state-backup.py --state-dir /path/to/recovered restore \
  --input /backup/checkpoint.cms --recipient-cert /recovery/recipient.crt \
  --decrypt-with /recovery/recipient.key
```

Native Blood authenticates/decrypts the snapshot in memory, validates logical invariants and returns only verified numeric revision before export and before destination publication. Partial, malformed, unwrapped, wrong-key or tampered backup fails closed. No plaintext snapshot or unwrapped CMS bundle is written to disk. Restore stages only the private operational files inside a 0700 directory (including a 0600 keyring required by the restored cluster), then atomically publishes the verified directory. The existing `--replace` path requires exact current encryption context/keyring and security identity, and solely replaces the verified ciphertext; it never rolls back key rotation or reader/admin credentials. If those differ, restore to a new isolated state directory, following the runtime reset/recovery runbook. An abrupt process/host crash before atomic publication can leave an owner-private `.restore-*` directory containing operational keys; handle it as sensitive recovery material, never publish/upload it. A CMS recipient public key does not authenticate backup authorship; trust the source/media and retain the independently verified recipient fingerprint. AEAD does not alone prevent rollback to older authenticated ciphertext; protect durable markers/state and decide recovery revision deliberately.

## Encrypted etcd backends (new empty prefix only)

Both existing etcd `storage_format` values (`snapshot-v2` and `records-v1`) accept the explicit `storage_encryption: "aead-v1"` configuration field. Omission or `"none"` retains legacy plaintext behavior. For a new encrypted cluster use a new local state directory (0700), a new empty etcd prefix with verified mTLS/auth/lease setup, and set `initialize: true` plus `storage_encryption: "aead-v1"` in the private `etcd.config.json` before provisioning:

```sh
python3 scripts/storage-keys.py --state-dir /path/to/new-remote-state init-remote
# Start the normal control plane using the exact same config/state directory.
```

The key utility refuses initializing key material for an existing local backend marker or `initialize:false`, requires mode explicitly, and never silently regenerates a lost key. Before startup, owner/private-file checks validate the keyring and config; native `cluster.backend` identity includes format, cluster ID and an `aead-v1` suffix. Config downgrade, missing key, wrong key, malformed envelope, cross-key/cross-prefix ciphertext and plaintext substitution fail closed. A new encrypted prefix must actually be empty: an existing plaintext or encrypted prefix is rejected when attempting fresh initialization. There is no in-place conversion of an existing plaintext etcd prefix. Keyring validation happens before sticky marker creation. A failure after marker publication but before a confirmed remote initialization remains fail-closed; do not remove the marker or retry initialization against an uncertain prefix. Independently establish whether etcd committed the format/data, then recover the confirmed encrypted prefix with its exact keyring or provision a genuinely new prefix/state directory. To recover an existing encrypted prefix on a new host, use `initialize:false` and restore the exact independently escrowed `storage.keys` file (0600) plus configuration, API identity and etcd recovery prerequisites. Do not call `init-remote` for recovery.

Snapshot-v2 seals the entire logical snapshot before gateway transaction construction. Records-v1 seals each object's and retained event's complete digest envelope, including all `record`/`previous` data, and seals the format marker itself so even an empty initialized cluster authenticates its key. The logical revision, physical key names (including object kind, namespace and name encoded in key paths), writer epoch, etcd lease and CAS metadata remain visible for indexing and coordination; payload confidentiality does not hide access patterns or object identities. AEAD context binds etcd cluster ID, configured prefix, storage format and exact etcd key path. Encrypted envelope overhead counts within existing bounded transaction/item/aggregate limits, reducing usable logical payload capacity. The gateway receives ciphertext only for these payloads; it never needs storage keys.

To rotate the active remote key, stop all authorized writers and wait until the actual writer lease disappears (normal supervisor releases its owned lease). Run `storage-keys.py --state-dir STATE rotate-remote`. It verifies the real authoritative encrypted prefix and no active writer, then atomically adds a new key and retains all previous keys. Existing format/current/history can still require the old keys; there is no destructive retirement. Independently escrow the updated keyring before restarting any writer. Do not run other writers with stale keyrings. Local CMS backup/restore deliberately refuses remote state; remote recovery requires separate authenticated etcd snapshots and independent keyring escrow. The etcd snapshot itself contains encrypted payloads but its metadata/history may include earlier plaintext from unrelated legacy prefixes; protect it separately. A remote restore to another etcd cluster ID cannot simply reuse ciphertext because AAD binds the original etcd identity; an explicit safe re-encryption migration is still absent. AEAD does not prevent authorized storage rollback to a coherent older authenticated state.

## Remaining integration gates

1. Add offline authenticated, resumable migration from plaintext remote prefixes to encrypted prefixes and remote cross-cluster recovery/re-encryption. Current new-prefix encrypted modes are deliberately immutable and cannot be downgraded.
2. Implement dedicated remote encrypted backup/recovery and offline re-encryption covering its current and retained historical entries. Retire keys only with proof all required live/backup references were migrated or safely escrowed; local CMS backup/restore already retains the exact keyring.
3. Only then add native Secret CRUD/discovery/watch/RBAC, avoiding exposure through logs, audit, metrics and unauthorized watches. Validate real kubectl and real etcd E2E before claiming Secret support.

## Tests

`blood test` exercises deterministic AES-GCM authentication, independently computed known-answer ciphertext, wrong key/context and retained-key rotation. `python3 -m unittest discover -s tests -p test_storage_keys.py` tests actual Linux file ownership/locking and rotation capacity. `bash tests/encryption-live.sh` compiles a separate synthetic native executable and invokes independent processes against an owner-only directory, persisting a synthetic current Secret and previous/current journal values as ciphertext, verifying restart, fresh randomized envelopes, tamper/wrong-context/wrong-key/missing-key rejection, permissions and rotation. No actual cluster Secret API/runtime is involved.

`bash tests/encrypted-storage-live.sh` uses the actual native TLS API and kubectl on local test ports with a unique missing CRI socket. It migrates a real cluster with synthetic ConfigMap current/journal probes, verifies same object UID/RV and retained watch replay after restart; checks interruption before and after encrypted publication, backup refusal, key rotation, wrong/missing key, context loss, tag corruption and plaintext downgrade rejection. Runtime containers are not involved.

`bash tests/encrypted-backup-live.sh` validates native encrypted state → independent-recipient CMS → actual restored TLS API and watch replay. It verifies exact ciphertext/keyring/identity preservation, post-restore encrypted mutation, rejection of wrong recipient, tampered outer CMS, independently rewrapped wrong inner key/tag/partial bundle, plaintext export, and rotated in-place keyring. All test credentials are disposable; never upload them or backup bundles.
