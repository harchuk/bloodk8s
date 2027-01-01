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


def invoke_native(state, binary, action="--encrypt-local-state"):
    # No credential or payload on command line/stdin/logs. The Blood process
    # reads private key/state in its current directory, validates everything,
    # and publishes the encrypted snapshot and marker durably itself.
    result = subprocess.run([str(binary), action], cwd=state,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=180)
    private.require(result.returncode == 0, "Native encryption activation failed; preserve files and resume offline")


def operate(state, action, binary):
    state = private.normalize(state)
    with private.directory(state, private=True) as fd:
        if action == "verify-local":
            # Called by the supervisor while it already owns cluster.lock.
            # Read-only ownership validation; native startup verifies AEAD.
            check_local_files(fd)
            return
        with private.locks(fd):
            marker = local_marker(fd)
            present = private.exists(fd, KEYRING)
            prepared = private.exists(fd, CONTEXT)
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
                private.require(marker != COMMITTED or prepared, "Committed encryption context missing")
                if prepared:
                    context(fd)
                mode = "encrypted-local" if marker == COMMITTED and prepared else ("activation-pending" if prepared else "codec-only")
                print(f"active-key-id={active.decode('ascii')} retained-keys={len(keys)} mode={mode}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get("BLOODK8S_STATE_DIR", "/var/lib/bloodk8s/control-plane"))
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[1] / "bin/bloodk8s")
    parser.add_argument("action", choices=("init", "rotate", "status", "check", "activate-local", "verify-local"))
    args = parser.parse_args()
    try:
        operate(Path(args.state_dir), args.action, args.binary.resolve())
        return 0
    except (private.BackupError, OSError, ValueError, subprocess.TimeoutExpired):
        # Generic failure rather than including raw input, key or content.
        print("Storage key operation failed (state/lock/permissions/key format or keyring capacity)", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
