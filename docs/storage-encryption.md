# Authenticated local snapshot storage

Bloodk8s supports native authenticated encryption of the entire **local** snapshot and retained watch journal. Activation is explicit, offline, and irreversible through ordinary startup or restore paths. Existing unencrypted clusters run unchanged until the operator activates encryption. Local encrypted state supports authenticated CMS-only offline backup and restore. The etcd snapshot-v2/records-v1 formats are not yet encrypted by this codec, and Secret resource discovery/CRUD remains disabled pending encrypted remote storage and authorization verification.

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

## Remaining integration gates

1. Add explicit durable, downgrade-resistant encrypted modes for etcd snapshot-v2 and records-v1. Seal before gateway transactions; bind stable cluster/path identity (and revision where available) into AAD and preserve atomic CAS and journal semantics. Verify real etcd bytes, replay, restart and tamper behavior.
2. Implement dedicated remote encrypted backup/recovery and offline re-encryption covering its current and retained historical entries. Retire keys only with proof all required live/backup references were migrated or safely escrowed; local CMS backup/restore already retains the exact keyring.
3. Only then add native Secret CRUD/discovery/watch/RBAC, avoiding exposure through logs, audit, metrics and unauthorized watches. Validate real kubectl and real etcd E2E before claiming Secret support.

## Tests

`blood test` exercises deterministic AES-GCM authentication, independently computed known-answer ciphertext, wrong key/context and retained-key rotation. `python3 -m unittest discover -s tests -p test_storage_keys.py` tests actual Linux file ownership/locking and rotation capacity. `bash tests/encryption-live.sh` compiles a separate synthetic native executable and invokes independent processes against an owner-only directory, persisting a synthetic current Secret and previous/current journal values as ciphertext, verifying restart, fresh randomized envelopes, tamper/wrong-context/wrong-key/missing-key rejection, permissions and rotation. No actual cluster Secret API/runtime is involved.

`bash tests/encrypted-storage-live.sh` uses the actual native TLS API and kubectl on local test ports with a unique missing CRI socket. It migrates a real cluster with synthetic ConfigMap current/journal probes, verifies same object UID/RV and retained watch replay after restart; checks interruption before and after encrypted publication, backup refusal, key rotation, wrong/missing key, context loss, tag corruption and plaintext downgrade rejection. Runtime containers are not involved.

`bash tests/encrypted-backup-live.sh` validates native encrypted state → independent-recipient CMS → actual restored TLS API and watch replay. It verifies exact ciphertext/keyring/identity preservation, post-restore encrypted mutation, rejection of wrong recipient, tampered outer CMS, independently rewrapped wrong inner key/tag/partial bundle, plaintext export, and rotated in-place keyring. All test credentials are disposable; never upload them or backup bundles.
