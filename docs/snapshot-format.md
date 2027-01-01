# Local snapshot storage format

The authoritative local state is `cluster.json`. The version 2 format is an
atomic JSON envelope:

```json
{"format":"bloodk8s-snapshot-v2","sha256":"<64 lowercase hex digits>","payload":"<exact UTF-8 serialized snapshot JSON>"}
```

The digest covers the exact UTF-8 bytes of the decoded payload string, not a
new serialization of its JSON object. The payload is the existing revision,
records and journal schema. The pinned Blood compiler provides native
`std.crypto.sha256` and `std.enc.hex_32`; a known SHA-256 test vector and
the independent Python backup decoder verify the encoding contract. The
envelope is atomically replaced with stable file and directory sync, so
checksum and payload cannot be independently committed as a sidecar could.

On startup under the supported single-writer lock, the native store validates
the existing state before migration. Legacy v1 plain JSON snapshots are
accepted only when the initialization marker is absent or v1; their previous
structural checks still apply. Migration writes a complete v2 envelope before
upgrading `cluster.initialized` to `bloodk8s-state-v2`. A crash between those
two durable writes leaves a valid v2 envelope with a v1/absent marker, which
the next startup validates and completes. A v2 marker forbids plain legacy
snapshots. Unknown marker/format, malformed payload or mismatched digest fail
closed before any migration write. ResourceVersion, UID and watch history do
not change solely because the storage format migrated.

For an existing cluster, take an offline backup before upgrading. Existing
v1 bundles remain readable and can restore into a fresh directory, where
startup migrates them. In-place restore still requires exact marker and
credential identity; restoring a v1 checkpoint over a v2 directory is
deliberately refused. Never downgrade the binary against a v2 directory;
restore a pre-upgrade backup into an isolated directory instead.

This is accidental-corruption detection, not a signature or secret manager.
An attacker with state write access can recompute a SHA-256 checksum or alter
the marker. It cannot detect theft or loss of the entire directory. The
marker and snapshot are separate durable files; the migration ordering handles
the specific crash window above but cannot guarantee power-loss behavior on
unverified storage hardware. The v2 envelope adds escaping/storage overhead;
large snapshots remain an O(snapshot bytes) read/write bottleneck.

Test evidence: native unit tests include legacy migration and corruption
rejection; `tests/snapshot-live.sh` uses an actual Blood process, acknowledges
a Namespace creation, sends SIGKILL, migrates legacy state, repeats crash/restart
with a v1 marker and a committed v2 snapshot, cross-validates the digest through
the offline backup tool, then verifies modified but parseable payload and
legacy downgrade fail startup. This is process-crash evidence, not a physical
power-cut/HA test.
