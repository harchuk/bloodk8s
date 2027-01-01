# Authenticated storage encryption foundation

The native Blood codec in `src/encryption.blood` provides authenticated encryption and private durable-file publication. It is **not yet active for cluster storage**. The Secret resource API is deliberately not advertised until all storage paths, backup, migration and RBAC are protected and verified. `storage.keys` is only codec key material; presence of the file does not enable cluster encryption. The native control-plane startup refuses a prepared keyring directory, preventing accidental plaintext state creation until encrypted storage is wired in.

## Format and cryptography

A versioned canonical JSON envelope contains `format`, `keyID`, `salt` and `ciphertext`. The data field contains standard base64 AES-256-GCM ciphertext with its 128-bit authentication tag. The master keyring contains independent random 256-bit keys and random 128-bit identifiers; each seal generates a 256-bit random salt using the native OS CSPRNG. HMAC-SHA256 under the master key with input `bloodk8s-aead-v1:key:<base64-salt>` derives a unique per-message AES key. A zero 96-bit GCM nonce is used only under that per-message key. Salt uniqueness (256-bit random domain) is therefore critical; an unavailable CSPRNG is a hard error, not a fallback. The AAD is `bloodk8s-aead-v1:aad:<key-id>:<storage-context>`. A different key ID, salt, ciphertext, tag, storage context, format or unrecognized key causes failure. Native code bounds envelope/plaintext sizes, checks canonical base64/JSON, and releases no plaintext before tag verification. Do not use this scheme for arbitrary external data interchange or claim it is FIPS-validated.

`write_encrypted` encrypts in memory before durable atomic file publication; `read_encrypted` requires a private regular file, a valid keyring and matching storage context. For remote storage use `seal` and `open` before the transport; the ciphertext rather than plaintext must enter etcd transactions. No key or plaintext is sent in arguments, logs or temporary files. Key files and ciphertext have mode 0600 inside a private state directory. The native filesystem interface cannot expose owner UID, so the Linux key utility validates ownership using no-follow descriptor checks. The directory is a trust boundary. A root/privileged host compromise or memory disclosure is outside this protection; do not assume secure erasure of old plaintext, memory or backups. AEAD does not alone prevent rollback to a previously authenticated value.

## Offline codec-key lifecycle (only private test state until integration)

```sh
install -d -m 0700 /path/to/private-test-state
python3 scripts/storage-keys.py --state-dir /path/to/private-test-state init
python3 scripts/storage-keys.py --state-dir /path/to/private-test-state status
python3 scripts/storage-keys.py --state-dir /path/to/private-test-state rotate
```

The utility refuses mutation in initialized cluster directories, unsafe ownership/mode, links, concurrent exclusive-lock holders or invalid files. Rotation atomically publishes a fresh active key while retaining all previous keys, so existing ciphertext remains readable and new writes use the new key. Up to eight keys are supported. It refuses a ninth rather than retiring any key while references could remain. There is intentionally no export or delete operation. Key IDs, not key material, appear in status. Keep the keyring separate from ciphertext backups and protect keys with independently authenticated/encrypted recovery material. Loss of the keyring is data loss. Current cluster backup/restore does not include this codec keyring; do not use the codec against cluster state before integration.

## Integration gate

1. Implement an explicit durable encrypted-storage format/marker with a fail-closed startup and migration, not a configuration switch that can silently downgrade. Validate owner/mode before serving, keep plaintext out of intermediate files and adapter requests. For local storage use a full encrypted snapshot, including retained journal `record` and `previous`. For snapshot-v2 etcd seal before publishing the snapshot. For records-v1 encrypt record and event payloads at encode/unpack boundary, bind the stable cluster/path identity (and revision where available) into AAD. Encrypt entire object/event so metadata-bearing values cannot bypass the boundary. Reads must reject substitution, corruption and wrong/missing key. Retain revision/UID integrity and atomic CAS semantics.
2. Implement separately protected, versioned key backup/recovery and explicit offline re-encryption migration covering all retained current and historical entries. Old-key retirement requires proof that all references in the live backend and required backups were migrated or safely retained. An older plaintext snapshot or rollback must not be accepted after the marker changes. No secure-delete claim for historical disks/etcd logs.
3. Only then add native Secret CRUD/discovery/watch/RBAC, avoiding exposure through logs, audit, metrics and unauthorized watches. Validate with real kubectl, real etcd and restart tests comparing ciphertext plus recovery, denial and tamper handling. No Secret support claims before these gates.

## Tests

`blood test` exercises deterministic AES-GCM authentication, independently computed known-answer ciphertext, wrong key/context and retained-key rotation. `python3 -m unittest discover -s tests -p test_storage_keys.py` tests actual Linux file ownership/locking and rotation capacity. `bash tests/encryption-live.sh` compiles a separate synthetic native executable and invokes independent processes against an owner-only directory, persisting a synthetic current Secret and previous/current journal values as ciphertext, verifying restart, fresh randomized envelopes, tamper/wrong-context/wrong-key/missing-key rejection, permissions and rotation. No actual cluster Secret API/runtime is involved.
