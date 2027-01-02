#!/usr/bin/env python3
"""Offline keyring lifecycle for the native storage encryption codec."""
import argparse
import base64
import importlib.util
import os
from pathlib import Path
import re
import secrets
import sys
import subprocess

# Reuse the same private-directory validation, durable publication and
# nonblocking exclusive lock order as backup and admin rotation.
spec = importlib.util.spec_from_file_location("storage_private_files", Path(__file__).with_name("state-backup.py"))
private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private)
KEYRING = "storage.keys"
MAX_KEYS = 8
CONTEXT = "cluster.encryption"
COMMITTED = b"bloodk8s-state-v3-encrypted"
CONTEXT_PREFIX = b"bloodk8s-local-encrypted-v1:"
REMOTE = ("cluster.backend", "etcd.config.json")
ID = re.compile(rb"[0-9a-f]{32}")


def decode(raw):
    return private.validate_storage_keyring(raw)


def encode(active, keys):
    return b"active " + active + b"\n" + b"".join(i + b" " + key + b"\n" for i, key in keys.items())


def new_key(keys):
    while True:
        ident = secrets.token_hex(16).encode("ascii")
        key = base64.b64encode(secrets.token_bytes(32))
        if ident not in keys and key not in keys.values():
            keys[ident] = key
            return ident


def local_marker(fd):
    if not private.exists(fd, "cluster.initialized"):
        return b""
    marker = private.read_file(fd, "cluster.initialized", 128)
    private.require(marker in (b"bloodk8s-state-v1", b"bloodk8s-state-v2", COMMITTED), "Unknown storage format")
    return marker


def context(fd):
    raw = private.read_file(fd, CONTEXT, 128)
    private.require(raw.startswith(CONTEXT_PREFIX) and ID.fullmatch(raw[len(CONTEXT_PREFIX):]), "Invalid encryption context")
    return raw


def check_local_files(fd):
    private.require(not any(private.exists(fd, name) for name in REMOTE), "Encrypted local mode cannot use etcd")
    context(fd)
    decode(private.read_file(fd, KEYRING, 1024))
    private.require(local_marker(fd) == COMMITTED, "Encrypted activation incomplete; resume it offline")
    private.check_file(os.stat("cluster.json", dir_fd=fd, follow_symlinks=False))


def remote_config(fd):
    config = private.decode_json(private.read_file(fd, "etcd.config.json", 16384))
    private.require(isinstance(config, dict), "Invalid etcd configuration")
    mode = config.get("storage_encryption", "none")
    cp_mode = config.get("control_plane_mode", "single")
    private.require(cp_mode in ("single", "ha-api-only", "ha-runtime-bound") and
                    (cp_mode == "single" or (mode == "aead-v1" and bool(config.get("auth_file")))),
                    "Invalid control-plane writer mode")
    runtime=config.get("ha_remote_runtime_policy")
    if cp_mode=="ha-runtime-bound":
        private.require(isinstance(runtime,dict) and set(runtime)=={"health_bootstrap","remote_scheduling"} and
                        all(type(v) is bool for v in runtime.values()) and
                        (runtime["health_bootstrap"] or not runtime["remote_scheduling"]),
                        "Invalid bound HA runtime policy")
    else:
        private.require(runtime is None,"Unexpected HA runtime policy")
    storage_format = config.get("storage_format", "snapshot-v2")
    private.require(mode in ("none", "aead-v1") and storage_format in ("snapshot-v2", "records-v1"), "Invalid etcd storage mode")
    private.require(not any(private.exists(fd, name) for name in (CONTEXT, "cluster.json", "cluster.initialized")),
                    "Local and remote storage identities cannot mix")
    prepared = private.exists(fd, KEYRING)
    if mode == "none":
        private.require(not prepared, "Prepared keyring cannot activate plaintext etcd")
        return config, mode
    cluster, cluster_id = config.get("cluster"), config.get("etcd_cluster_id")
    private.require(isinstance(cluster, str) and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", cluster) and
                    isinstance(cluster_id, str) and re.fullmatch(r"[0-9]{1,20}", cluster_id) and 0 < int(cluster_id) <= ((1 << 64)-1),
                    "Invalid encrypted etcd identity")
    if private.exists(fd, "cluster.backend"):
        prefix = "bloodk8s-etcd-records-v1:" if storage_format == "records-v1" else "bloodk8s-etcd-v1:"
        suffix = "\nha-api-only" if cp_mode == "ha-api-only" else ""
        if cp_mode=="ha-runtime-bound":
            suffix=("\nha-runtime-bound\nbloodk8s-ha-remote-runtime-policy-v1"
                    f"\nhealth-bootstrap={int(runtime['health_bootstrap'])}\nremote-scheduling={int(runtime['remote_scheduling'])}")
        expected = f"{prefix}\n{cluster}\n{cluster_id}\naead-v1{suffix}".encode("ascii")
        private.require(private.read_file(fd, "cluster.backend", 1024) == expected, "Encrypted backend identity mismatch")
    return config, mode


def check_remote_files(fd):
    config, mode = remote_config(fd)
    if mode == "aead-v1":
        decode(private.read_file(fd, KEYRING, 1024))
    return config, mode


def invoke_native(state, binary, action="--encrypt-local-state"):
    # No credential or payload on command line/stdin/logs. The Blood process
    # reads private key/state in its current directory, validates everything,
    # and publishes the encrypted snapshot and marker durably itself.
    result = subprocess.run([str(binary), action], cwd=state,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=180, umask=0o077)
    private.require(result.returncode == 0, {
        "--check-local-encryption-source": "Native local encryption preflight rejected",
        "--encrypt-local-state": "Native local encryption activation failed",
        "--verify-encrypted-remote": "Native encrypted remote verification failed",
    }[action])


def operate(state, action, binary):
    state = private.normalize(state)
    with private.directory(state, private=True) as fd:
        if action == "verify-remote":
            # Read-only supervisor ownership/format gate under its existing host lock.
            check_remote_files(fd)
            return
        if action == "verify-local":
            # Called by the supervisor while it already owns cluster.lock.
            # Read-only ownership validation; native startup verifies AEAD.
            check_local_files(fd)
            return
        with private.locks(fd):
            marker = local_marker(fd)
            present = private.exists(fd, KEYRING)
            prepared = private.exists(fd, CONTEXT)
            if action in ("init-remote", "rotate-remote"):
                config, mode = remote_config(fd)
                private.require(mode == "aead-v1", "Set storage_encryption to aead-v1 explicitly")
                if action == "init-remote":
                    private.require(not private.exists(fd, "cluster.backend") and not private.exists(fd,"ha-runtime-policy.revision") and config.get("initialize") is True,
                                    "Remote initialization requires a fresh local state and new empty prefix")
                    if not present:
                        keys = {}
                        active = new_key(keys)
                        private.publish_file(fd, KEYRING, encode(active, keys))
                    else:
                        decode(private.read_file(fd, KEYRING, 1024))
                else:
                    private.require(config.get("control_plane_mode", "single") not in ("ha-api-only","ha-runtime-bound"),
                                    "Coordinated HA storage-key rotation is not implemented")
                    private.require(private.exists(fd, "cluster.backend") and present,
                                    "Remote rotation requires initialized encrypted state and exact existing keyring")
                    active, keys = decode(private.read_file(fd, KEYRING, 1024))
                    # Verify the real remote cluster and absence of an active writer
                    # lease; never claim ownership or restart during rotation.
                    invoke_native(state, binary, "--verify-encrypted-remote")
                    private.require(len(keys) < MAX_KEYS, "Keyring full; no unsafe key retirement is implemented")
                    active = new_key(keys)
                    private.publish_file(fd, KEYRING, encode(active, keys), replace=True)
                return
            if action == "activate-local":
                private.require(not any(private.exists(fd, name) for name in REMOTE), "Encrypted local mode cannot use etcd")
                private.require(marker != COMMITTED or prepared, "Committed encryption context missing")
                private.require(not prepared or present, "Prepared/active keyring missing; never regenerate")
                if private.exists(fd, "cluster.json"):
                    private.check_file(os.stat("cluster.json", dir_fd=fd, follow_symlinks=False))
                else:
                    private.require(marker == b"", "Initialized cluster snapshot missing")
                if not prepared:
                    # Validate initial source/size before committing any keyring or
                    # intent marker. Only intentional interruption AFTER this step
                    # leaves a resumable fail-closed migration.
                    invoke_native(state, binary, "--check-local-encryption-source")
                if not present:
                    keys = {}
                    active = new_key(keys)
                    private.publish_file(fd, KEYRING, encode(active, keys))
                else:
                    decode(private.read_file(fd, KEYRING, 1024))
                if not prepared:
                    # Durable intent BEFORE writing ciphertext. Interrupted activation
                    # cannot start or mutate a plaintext cluster afterwards.
                    private.publish_file(fd, CONTEXT, CONTEXT_PREFIX + secrets.token_hex(16).encode("ascii"))
                context(fd)
                invoke_native(state, binary)
                check_local_files(fd)
                return
            if action in ("init", "rotate"):
                private.require(not any(private.exists(fd, name) for name in REMOTE), "Codec keys are not available for etcd")
                if prepared or marker == COMMITTED:
                    private.require(action == "rotate", "Use activate-local to resume activation")
                    check_local_files(fd)
                    # Validate real ciphertext before changing active key; idempotent
                    # activation reads but never rewrites an already committed v3.
                    invoke_native(state, binary)
                else:
                    private.require(not private.exists(fd, "cluster.json") and marker == b"", "Use activate-local to migrate existing cluster")
            if action == "init" and not present:
                keys = {}
                active = new_key(keys)
                private.publish_file(fd, KEYRING, encode(active, keys))
            else:
                private.require(present, "Storage keyring missing")
                active, keys = decode(private.read_file(fd, KEYRING, 1024))
                if action == "rotate":
                    private.require(len(keys) < MAX_KEYS, "Keyring full; no unsafe key retirement is implemented")
                    active = new_key(keys)
                    private.publish_file(fd, KEYRING, encode(active, keys), replace=True)
            if action == "status":
                if private.exists(fd, "etcd.config.json"):
                    _, mode = check_remote_files(fd)
                    private.require(mode == "aead-v1", "Remote keyring mode mismatch")
                    print(f"active-key-id={active.decode('ascii')} retained-keys={len(keys)} mode=encrypted-remote")
                    return
                private.require(marker != COMMITTED or prepared, "Committed encryption context missing")
                if prepared:
                    context(fd)
                mode = "encrypted-local" if marker == COMMITTED and prepared else ("activation-pending" if prepared else "codec-only")
                print(f"active-key-id={active.decode('ascii')} retained-keys={len(keys)} mode={mode}")


def main():
    # Never inherit an operator's permissive umask for native state/marker
    # publication during offline migration or rotation.
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get("BLOODK8S_STATE_DIR", "/var/lib/bloodk8s/control-plane"))
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[1] / "bin/bloodk8s")
    parser.add_argument("action", choices=("init", "rotate", "status", "check", "activate-local", "verify-local", "init-remote", "verify-remote", "rotate-remote"))
    args = parser.parse_args()
    try:
        operate(Path(args.state_dir), args.action, args.binary.resolve())
        return 0
    except private.BackupError as exc:
        # Only stable, source-defined reasons may be logged. Never print raw
        # paths, values, exception causes or decoded storage contents.
        known = {
            "Control plane or TLS provisioning is active; stop it first": "state-lock-busy",
            "Expected an owner-only regular file (0600, no hard links)": "file-ownership-mode",
            "State directory must be owned by caller and mode 0700": "directory-ownership-mode",
            "Native local encryption preflight rejected": "native-local-preflight",
            "Native local encryption activation failed": "native-local-activation",
            "Native encrypted remote verification failed": "native-remote-verification",
            "Input exceeds backup size limit": "size-limit",
            "Input changed while reading": "concurrent-file-change",
        }
        print("Storage key operation failed: " + known.get(str(exc), "storage-policy"), file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Storage key operation failed: os-error-{exc.errno if isinstance(exc.errno, int) else 0}", file=sys.stderr)
        return 1
    except (ValueError, subprocess.TimeoutExpired):
        print("Storage key operation failed: invalid-input-or-timeout", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
