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

# Reuse the same private-directory validation, durable publication and
# nonblocking exclusive lock order as backup and admin rotation.
spec = importlib.util.spec_from_file_location("storage_private_files", Path(__file__).with_name("state-backup.py"))
private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private)
KEYRING = "storage.keys"
MAX_KEYS = 8
ID = re.compile(rb"[0-9a-f]{32}")


def decode(raw):
    private.require(raw.endswith(b"\n") and len(raw) <= 1024, "Invalid storage keyring")
    rows = raw[:-1].split(b"\n")
    private.require(2 <= len(rows) <= MAX_KEYS + 1 and rows[0].startswith(b"active "), "Invalid storage keyring")
    active = rows[0][7:]
    private.require(ID.fullmatch(active), "Invalid active key ID")
    keys = {}
    for row in rows[1:]:
        parts = row.split(b" ")
        private.require(len(parts) == 2 and ID.fullmatch(parts[0]) and parts[0] not in keys, "Invalid storage key row")
        key = base64.b64decode(parts[1], validate=True)
        private.require(len(key) == 32 and base64.b64encode(key) == parts[1], "Invalid storage key encoding")
        keys[parts[0]] = parts[1]
    private.require(active in keys, "Missing active key")
    return active, keys


def encode(active, keys):
    return b"active " + active + b"\n" + b"".join(i + b" " + key + b"\n" for i, key in keys.items())


def new_key(keys):
    while True:
        ident = secrets.token_hex(16).encode("ascii")
        key = base64.b64encode(secrets.token_bytes(32))
        if ident not in keys and key not in keys.values():
            keys[ident] = key
            return ident


def operate(state, action):
    with private.directory(private.normalize(state), private=True) as fd, private.locks(fd):
        # No deployment may believe prepared keys enabled encryption. Until
        # the control plane has a mandatory encrypted storage marker and
        # backup integration, only initialize/rotate in a clean codec state.
        if action in ("init", "rotate"):
            private.require(not any(private.exists(fd, name) for name in (
                "cluster.json", "cluster.initialized", "cluster.backend", "etcd.config.json")),
                "Codec keys cannot be provisioned for an existing cluster before storage integration")
        present = private.exists(fd, KEYRING)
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
            print(f"active-key-id={active.decode('ascii')} retained-keys={len(keys)} (codec only)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get("BLOODK8S_STATE_DIR", "/var/lib/bloodk8s/control-plane"))
    parser.add_argument("action", choices=("init", "rotate", "status", "check"))
    args = parser.parse_args()
    try:
        operate(Path(args.state_dir), args.action)
        return 0
    except (private.BackupError, OSError, ValueError):
        # Generic failure rather than including raw input, key or content.
        print("Storage key operation failed (state/lock/permissions/key format or keyring capacity)", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
