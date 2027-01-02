#!/usr/bin/env python3
"""Provision or verify an identical offline HA API credential policy.

Only the API admin/token policy is copied. No etcd credentials, TLS keys,
storage keys, role/lease markers or cluster records are copied.
"""
import argparse
import contextlib
import importlib.util
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

spec = importlib.util.spec_from_file_location("ha_private", Path(__file__).with_name("state-backup.py"))
private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private)
PENDING = "ha-auth.pending"
INTENT = b"bloodk8s-ha-auth-provision-v1"
TOKEN = "auth.token"
SHARED = "ha-auth.shared"


def config(fd):
    value = private.decode_json(private.read_file(fd, "etcd.config.json", 16384))
    private.require(isinstance(value, dict) and value.get("control_plane_mode") in ("ha-api-only","ha-runtime-bound")
                    and value.get("storage_encryption") == "aead-v1"
                    and value.get("storage_format", "snapshot-v2") in ("snapshot-v2", "records-v1")
                    and isinstance(value.get("cluster"), str)
                    and isinstance(value.get("etcd_cluster_id"), str)
                    and isinstance(value.get("auth_file"), str) and value["auth_file"].startswith("/"),
                    "Expected explicit encrypted HA config")
    mode=value["control_plane_mode"]
    runtime=value.get("ha_remote_runtime_policy")
    if mode=="ha-runtime-bound":
        private.require(isinstance(runtime,dict) and set(runtime)=={"health_bootstrap","remote_scheduling"} and
                        all(type(v) is bool for v in runtime.values()) and
                        (runtime["health_bootstrap"] or not runtime["remote_scheduling"]),
                        "Invalid bound HA runtime policy")
    else:
        private.require(runtime is None,"Legacy HA runtime policy must be absent")
    ident = (value["cluster"], value["etcd_cluster_id"], value.get("storage_format", "snapshot-v2"))
    if mode=="ha-runtime-bound":
        ident += (mode,runtime["health_bootstrap"],runtime["remote_scheduling"])
    keys = private.read_file(fd, "storage.keys", 1024)
    private.validate_storage_keyring(keys)
    return ident, keys, value


def credentials(fd):
    token = private.read_file(fd, TOKEN, 65)
    private.require(re.fullmatch(rb"[0-9a-f]{64}\n", token) is not None,
                    "Invalid administrator credential")
    readers = None
    if private.exists(fd, private.READERS):
        readers = private.read_file(fd, private.READERS, private.MAX_READER_POLICY)
        private.validate_readers(readers, token)
    return {TOKEN: token, private.READERS: readers}


def policy_digest(policy):
    readers = policy[private.READERS]
    payload = b"bloodk8s-ha-auth-v1\nauth:" + policy[TOKEN] + b"readers:" + (
        b"absent" if readers is None else b"present:" + readers)
    return hashlib.sha256(payload).hexdigest().encode("ascii")


def operate(source, destination, action, binary=None):
    source, destination = private.normalize(source), private.normalize(destination)
    private.require(source != destination, "Distinct private state directories required")
    with contextlib.ExitStack() as stack:
        # Same per-state ordering as backup and credential rotation, with a
        # deterministic directory order for concurrent offline operators.
        fds = {}
        for path in sorted((source, destination)):
            fd = stack.enter_context(private.directory(path, private=True))
            stack.enter_context(private.locks(fd))
            fds[path] = fd
        src, dst = fds[source], fds[destination]
        a, b = os.fstat(src), os.fstat(dst)
        private.require((a.st_dev, a.st_ino) != (b.st_dev, b.st_ino),
                        "Distinct private state directories required")
        sid, skeys, sc = config(src)
        did, dkeys, dc = config(dst)
        private.require(sid == did and skeys == dkeys and sc["auth_file"] != dc["auth_file"],
                        "Expected same HA cluster/storage identity and separate etcd account files")
        private.require(not any(private.exists(src, p) for p in (PENDING, "etcd.pending", ".tls-rotation"))
                        and not private.exists(dst, ".tls-rotation"),
                        "Pending identity/commit operation")
        policy = credentials(src)
        digest = policy_digest(policy)
        if action in ("verify", "bind"):
            private.require(not private.exists(dst, PENDING) and credentials(dst) == policy
                            and private.read_file(src, SHARED, 64) == digest
                            and private.read_file(dst, SHARED, 64) == digest,
                            "HA API credential policy differs")
            if action == "bind":
                private.require(sc["control_plane_mode"]=="ha-api-only","Bound runtime legacy API policy migration unsupported")
                private.require(binary is not None, "Native binding executable required")
                result = subprocess.run([str(binary), "--bind-ha-policy"], cwd=source,
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=180)
                private.require(result.returncode == 0, "Native offline policy binding refused")
            return
        private.require(dc.get("initialize") is False and not any(private.exists(dst, p) for p in
                        ("ha.role", "cluster.backend", "etcd.writer", "etcd.lease", "etcd.pending",
                         "cluster.json", "cluster.initialized", "ha-runtime-policy.revision")), "Destination is not a fresh HA standby")
        pending = private.exists(dst, PENDING)
        if pending:
            private.require(private.read_file(dst, PENDING, 128) == INTENT,
                            "Unrecognized provisioning intent")
        for fd in (src, dst):
            if private.exists(fd, SHARED):
                private.require(private.read_file(fd, SHARED, 64) == digest,
                                "Frozen HA policy differs")
        private.require(pending or not private.exists(dst, SHARED),
                        "Destination already has a frozen policy")
        # Validate every existing file BEFORE publication; an interrupted
        # attempt can resume only with exactly the same authoritative policy.
        for name, value in policy.items():
            if private.exists(dst, name):
                current = private.read_file(dst, name, 65 if name == TOKEN else private.MAX_READER_POLICY)
                private.require(pending and value is not None and current == value,
                                "Destination already has a different identity")
        if not pending:
            private.publish_file(dst, PENDING, INTENT)
        for name, value in policy.items():
            if value is not None and not private.exists(dst, name):
                private.publish_file(dst, name, value)
        private.require(credentials(dst) == policy, "Credential publication verification failed")
        # Freeze both sides before dropping the destination pending marker.
        # A crash after either publication resumes only the same digest.
        for fd in (src, dst):
            if not private.exists(fd, SHARED):
                private.publish_file(fd, SHARED, digest)
        os.unlink(PENDING, dir_fd=dst)
        os.fsync(dst)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[1]/"bin/bloodk8s")
    parser.add_argument("action", choices=("provision", "verify", "bind"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        operate(args.source, args.destination, args.action, args.binary.resolve())
    except (private.BackupError, OSError, ValueError, subprocess.SubprocessError):
        print("HA API policy operation refused or incomplete; preserve the private directories and verify offline prerequisites.",
              file=sys.stderr)
        return 1
    print("HA API credential policy verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
