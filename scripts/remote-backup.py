#!/usr/bin/env python3
"""Offline encrypted etcd logical recovery via independent authenticated CMS.

Plaintext logical state travels only in internal bounded process pipes/memory.
This operator command never writes a plaintext bundle or prints object data.
"""
import argparse
import importlib.util
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

spec = importlib.util.spec_from_file_location("private_backup", Path(__file__).with_name("state-backup.py"))
private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private)
FORMAT = "bloodk8s-etcd-offline-escrow-v1"
MAX_DATA = 16 * 1024 * 1024
MAX_CMS = MAX_DATA + 64 * 1024
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
U64 = (1 << 64) - 1
CONFIG = "etcd.config.json"
KEYRING = "storage.keys"


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) and int(value) <= U64


def valid_rev(value, minimum):
    return type(value) is int and minimum <= value <= U64


def configuration(fd):
    raw = private.read_file(fd, CONFIG, 16384)
    config = private.decode_json(raw)
    private.require(isinstance(config, dict), "Invalid remote configuration")
    private.require(config.get("storage_encryption") == "aead-v1" and
                    config.get("storage_format", "snapshot-v2") in ("snapshot-v2", "records-v1") and
                    isinstance(config.get("cluster"), str) and LABEL.fullmatch(config["cluster"]) and
                    valid_id(config.get("etcd_cluster_id")), "Encrypted remote identity required")
    private.require(not any(private.exists(fd, name) for name in ("cluster.json", "cluster.initialized", "cluster.encryption")),
                    "Mixed local/remote storage identity")
    # The native process validates cryptographic key material and the
    # persistent remote marker too; validate file ownership independently.
    private.validate_storage_keyring(private.read_file(fd, KEYRING, 1024))
    return config


def cluster_certificates(fd, config):
    certs = []
    for name in ("certificate", "ca"):
        path = private.normalize(Path(config[name]))
        with private.key_file(path, private=False) as opened:
            pem = os.read(opened, private.MAX_CREDENTIAL + 1)
            private.require(0 < len(pem) <= private.MAX_CREDENTIAL, "Cluster certificate exceeds size bound")
            certs.append(pem)
    if private.exists(fd, "api.crt"):
        certs.append(private.read_file(fd, "api.crt", private.MAX_CREDENTIAL))
    return certs


def native(state, binary, action, data=None):
    try:
        result = subprocess.run(
            [str(binary), action], cwd=state,
            input=data, stdin=subprocess.DEVNULL if data is None else None,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        raise private.BackupError("Native remote backup operation failed; preserve state and inspect authoritative etcd") from exc
    private.require(result.returncode == 0, "Native remote backup operation refused; preserve state and inspect authoritative etcd")
    private.require(len(result.stdout) <= MAX_DATA, "Native backup output exceeds limit")
    return result.stdout


def metadata(data):
    private.require(0 < len(data) <= MAX_DATA, "Invalid remote backup size")
    obj = private.decode_json(data)
    private.require(isinstance(obj, dict) and set(obj) == {
        "format", "source_cluster", "source_cluster_id", "source_layout",
        "source_etcd_revision", "logical_revision", "snapshot"}, "Invalid remote escrow envelope")
    private.require(obj["format"] == FORMAT and isinstance(obj["source_cluster"], str) and
                    LABEL.fullmatch(obj["source_cluster"]) and valid_id(obj["source_cluster_id"]) and
                    obj["source_layout"] in ("snapshot-v2", "records-v1") and
                    valid_rev(obj["source_etcd_revision"], 1) and valid_rev(obj["logical_revision"], 0) and
                    isinstance(obj["snapshot"], str), "Invalid remote escrow identity or revision")
    # This is an authenticated-CMS logical snapshot from an encrypted remote
    # backend, not a plaintext legacy local backup. Native checks all current
    # and historical object invariants (including Secret gate); Python checks
    # the escrow envelope/checksum and source revision without writing it.
    envelope = private.decode_json(obj["snapshot"])
    private.require(isinstance(envelope, dict) and set(envelope) == {"format", "sha256", "payload"} and
                    envelope["format"] == private.SNAPSHOT_FORMAT and isinstance(envelope["payload"], str) and
                    hashlib.sha256(envelope["payload"].encode("utf-8")).hexdigest() == envelope["sha256"],
                    "Remote snapshot envelope checksum mismatch")
    logical = private.decode_json(envelope["payload"])
    private.require(isinstance(logical, dict) and valid_rev(logical.get("revision"), 0) and
                    logical["revision"] == obj["logical_revision"], "Logical revision mismatch")
    return obj


def backup(state, output, recipient, binary):
    private.require(output != state and state not in output.parents, "Backup must live outside cluster state")
    private.separate_credentials(state, output, recipient)
    with private.directory(output.parent) as target, private.directory(state, private=True) as source, private.locks(source):
        private.require(not private.exists(target, output.name), "Backup destination already exists")
        private.require(not any(private.exists(source, name) for name in
                            ("etcd.pending", ".tls-rotation", "ha-auth.pending", "ha-auth.rotation.json", "ha-auth.rotate.intent")),
                        "Pending transaction or identity rotation; recover it first")
        config = configuration(source)
        certs = cluster_certificates(source, config)
        data = native(state, binary, "--export-remote-backup")
        meta = metadata(data)
        private.require(meta["source_cluster"] == config["cluster"] and
                        meta["source_cluster_id"] == config["etcd_cluster_id"] and
                        meta["source_layout"] == config.get("storage_format", "snapshot-v2"),
                        "Native export identity mismatch")
        encrypted = private.encrypt_bundle(data, recipient, certs)
        private.require(len(encrypted) <= MAX_CMS, "Remote CMS output exceeds bound")
        private.publish_file(target, output.name, encrypted)
    # No resource values, keys or payloads in output.
    print("Offline encrypted etcd backup written:"
          f" source_cluster={meta['source_cluster']}"
          f" source_cluster_id={meta['source_cluster_id']}"
          f" source_etcd_revision={meta['source_etcd_revision']}"
          f" logical_revision={meta['logical_revision']}"
          f" layout={meta['source_layout']}")


def restore(state, source_file, cert, key, pass_file, expected_cluster, expected_cluster_id, expected_revision, binary):
    private.require(source_file != state and state not in source_file.parents, "Backup must live outside cluster state")
    private.separate_credentials(state, source_file, cert, key, pass_file)
    private.require(LABEL.fullmatch(expected_cluster) and valid_id(expected_cluster_id) and valid_rev(expected_revision, 0),
                    "Explicit source cluster identity and logical revision required")
    with private.directory(source_file.parent) as source, private.directory(state, private=True) as dest, private.locks(dest):
        private.require(not any(private.exists(dest, name) for name in
                                ("cluster.backend", "etcd.pending", "etcd.writer", "etcd.lease", "etcd.auth-required", ".tls-rotation")),
                        "Restore requires new destination state, not a reused or pending backend")
        config = configuration(dest)
        private.require(config.get("initialize") is False, "Destination config must explicitly set initialize:false")
        with private.key_file(cert, private=False) as cert_fd:
            for cluster_cert in cluster_certificates(dest, config):
                private.assert_independent_recipient(cert_fd, cluster_cert)
        encrypted = private.read_file(source, source_file.name, MAX_CMS)
        data = private.decrypt_bundle(encrypted, cert, key, pass_file)
        meta = metadata(data)
        private.require((meta["source_cluster"], meta["source_cluster_id"], meta["logical_revision"]) ==
                        (expected_cluster, expected_cluster_id, expected_revision),
                        "Escrow source identity or expected revision mismatch")
        private.require(meta["source_layout"] == config.get("storage_format", "snapshot-v2") and
                        (meta["source_cluster_id"], meta["source_cluster"]) != (config["etcd_cluster_id"], config["cluster"]),
                        "Destination must be a fresh identity with the same storage layout")
        result = native(state, binary, "--restore-remote-backup", data)
        private.require(result == f"{expected_revision}\n".encode("ascii"), "Native restored revision mismatch")
    print(f"Encrypted etcd restore verified: destination_cluster={config['cluster']}"
          f" destination_cluster_id={config['etcd_cluster_id']} logical_revision={expected_revision}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get("BLOODK8S_STATE_DIR", "/var/lib/bloodk8s/control-plane"))
    parser.add_argument("--binary", type=Path, default=private.NATIVE_BINARY)
    commands = parser.add_subparsers(dest="command", required=True)
    exp = commands.add_parser("backup")
    exp.add_argument("output", type=Path)
    exp.add_argument("--encrypt-to", type=Path, required=True)
    rec = commands.add_parser("restore")
    rec.add_argument("input", type=Path)
    rec.add_argument("--recipient-cert", type=Path, required=True)
    rec.add_argument("--decrypt-with", type=Path, required=True)
    rec.add_argument("--key-pass-file", type=Path)
    rec.add_argument("--expect-source-cluster", required=True)
    rec.add_argument("--expect-source-cluster-id", required=True)
    rec.add_argument("--expect-logical-revision", type=int, required=True)
    args = parser.parse_args()
    try:
        state = private.normalize(Path(args.state_dir))
        binary = args.binary.resolve(strict=True)
        if args.command == "backup":
            backup(state, private.normalize(args.output), private.normalize(args.encrypt_to), binary)
        else:
            restore(state, private.normalize(args.input), private.normalize(args.recipient_cert),
                    private.normalize(args.decrypt_with),
                    private.normalize(args.key_pass_file) if args.key_pass_file else None,
                    args.expect_source_cluster, args.expect_source_cluster_id, args.expect_logical_revision, binary)
        return 0
    except (private.BackupError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # Never report exception details that might contain source Secret data.
        print("Remote backup/restore refused (state, writer, identity, key, integrity, size or transport). Preserve files; inspect authoritative etcd.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
