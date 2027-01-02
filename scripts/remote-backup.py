#!/usr/bin/env python3
"""Offline encrypted etcd logical recovery via independent authenticated CMS.

Plaintext logical state travels only in internal bounded process pipes/memory.
This operator command never writes a plaintext bundle or prints object data.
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

spec = importlib.util.spec_from_file_location("private_backup", Path(__file__).with_name("state-backup.py"))
private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private)
FORMAT = "bloodk8s-etcd-offline-escrow-v1"
HA_FORMAT = "bloodk8s-etcd-offline-ha-escrow-v2"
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
    private.require(config.get("control_plane_mode","single") in ("single","ha-api-only") and config.get("ha_remote_runtime_policy") is None,
                    "Bound HA runtime escrow/restore not versioned")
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
    private.require(isinstance(obj,dict), "Invalid remote escrow envelope")
    fields={"format","source_cluster","source_cluster_id","source_layout","source_etcd_revision","logical_revision","snapshot"}
    if obj.get("format")==HA_FORMAT:
        fields.add("source_policy_sha256")
        digest=obj.get("source_policy_sha256")
        private.require(isinstance(digest,str) and re.fullmatch(r"[0-9a-f]{64}",digest),"Invalid HA escrow policy identity")
    else:
        private.require(obj.get("format")==FORMAT,"Invalid remote escrow format")
    private.require(set(obj)==fields, "Invalid remote escrow envelope")
    private.require(isinstance(obj["source_cluster"],str) and LABEL.fullmatch(obj["source_cluster"]) and
                    valid_id(obj["source_cluster_id"]) and obj["source_layout"] in ("snapshot-v2","records-v1") and
                    valid_rev(obj["source_etcd_revision"],1) and valid_rev(obj["logical_revision"],0) and
                    isinstance(obj["snapshot"],str), "Invalid remote escrow identity or revision")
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
        ha=config.get("control_plane_mode","single")=="ha-api-only"
        private.require(meta["format"]==(HA_FORMAT if ha else FORMAT),"Native escrow mode mismatch")
        if ha:
            private.require(meta["source_policy_sha256"]==frozen_ha_policy(source)[2].decode("ascii"),"Native HA escrow policy mismatch")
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


FRESH_MARKERS = ("cluster.backend", "etcd.pending", "etcd.writer", "etcd.lease", "etcd.auth-required", ".tls-rotation",
                 "ha.role", "ha-runtime-policy.revision", "ha-auth.pending", "ha-auth.rotation.json", "ha-auth.rotate.intent")


def fresh(fd):
    private.require(not any(private.exists(fd,name) for name in FRESH_MARKERS),
                    "Restore requires new destination state, not a reused or pending backend")


def frozen_ha_policy(fd):
    token=private.read_file(fd,"auth.token",65)
    private.require(re.fullmatch(rb"[0-9a-f]{64}\n",token) is not None,"Invalid HA admin identity")
    readers=None
    if private.exists(fd,private.READERS):
        readers=private.read_file(fd,private.READERS,private.MAX_READER_POLICY)
        private.validate_readers(readers,token)
    payload=b"bloodk8s-ha-auth-v1\nauth:"+token+b"readers:"+(b"absent" if readers is None else b"present:"+readers)
    digest=hashlib.sha256(payload).hexdigest().encode("ascii")
    private.require(private.read_file(fd,"ha-auth.shared",64)==digest,"HA policy not frozen exactly")
    return token,readers,digest


def restore(state, source_file, cert, key, pass_file, expected_cluster, expected_cluster_id, expected_revision, binary, standby=None):
    ha=standby is not None
    destinations=(state,standby) if ha else (state,)
    private.require(len(set(destinations))==len(destinations),"Distinct HA destination directories required")
    for path in destinations:
        private.require(source_file != path and path not in source_file.parents, "Backup must live outside cluster state")
        private.separate_credentials(path, source_file, cert, key, pass_file)
    private.require(LABEL.fullmatch(expected_cluster) and valid_id(expected_cluster_id) and valid_rev(expected_revision, 0),
                    "Explicit source cluster identity and logical revision required")
    with contextlib.ExitStack() as stack:
        source=stack.enter_context(private.directory(source_file.parent))
        fds={}
        # Both state/TLS/reader locks held through the actual restore CAS
        # and authoritative verification. The peer cannot start meanwhile.
        for path in sorted(destinations):
            fd=stack.enter_context(private.directory(path,private=True))
            stack.enter_context(private.locks(fd))
            fds[path]=fd
            fresh(fd)
        dest=fds[state]
        config=configuration(dest)
        private.require(config.get("initialize") is False, "Destination config must explicitly set initialize:false")
        expected_mode="ha-api-only" if ha else "single"
        private.require(config.get("control_plane_mode","single")==expected_mode,
                        "Explicit restore command must match destination control-plane mode")
        cert_configs=[(dest,config)]
        policy=None
        if ha:
            peer=fds[standby]
            a,b=os.fstat(dest),os.fstat(peer)
            private.require((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino),"Distinct HA destination directories required")
            peer_config=configuration(peer)
            private.require(peer_config.get("control_plane_mode")=="ha-api-only" and peer_config.get("initialize") is False and
                            all(peer_config.get(k)==config.get(k) for k in ("cluster","etcd_cluster_id","storage_format","storage_encryption")) and
                            isinstance(config.get("auth_file"),str) and config["auth_file"].startswith("/") and
                            isinstance(peer_config.get("auth_file"),str) and peer_config["auth_file"].startswith("/") and
                            config["auth_file"]!=peer_config["auth_file"],"HA peer identity mismatch")
            policy=frozen_ha_policy(dest)
            private.require(private.read_file(dest,KEYRING,1024)==private.read_file(peer,KEYRING,1024) and
                            policy==frozen_ha_policy(peer),"HA peer storage/API policy differs")
            cert_configs.append((peer,peer_config))
        with private.key_file(cert, private=False) as cert_fd:
            for fd,cfg in cert_configs:
                for cluster_cert in cluster_certificates(fd,cfg):
                    private.assert_independent_recipient(cert_fd, cluster_cert)
        encrypted = private.read_file(source, source_file.name, MAX_CMS)
        data = private.decrypt_bundle(encrypted, cert, key, pass_file)
        meta = metadata(data)
        private.require((meta["source_cluster"], meta["source_cluster_id"], meta["logical_revision"]) ==
                        (expected_cluster, expected_cluster_id, expected_revision),
                        "Escrow source identity or expected revision mismatch")
        private.require(meta["source_layout"] == config.get("storage_format", "snapshot-v2") and
                        (meta["source_cluster_id"], meta["source_cluster"]) != (config["etcd_cluster_id"], config["cluster"]) and
                        (not ha or meta["source_cluster_id"]!=config["etcd_cluster_id"]),
                        "Destination must be a fresh identity with the same storage layout")
        private.require(meta["format"]==(HA_FORMAT if ha else FORMAT),"Explicit restore command must match authenticated escrow mode")
        if ha:
            private.require(meta["source_policy_sha256"]!=policy[2].decode("ascii"),"HA restore requires new API policy identity")
        command="--restore-ha-remote-backup" if ha else "--restore-remote-backup"
        result = native(state, binary, command, data)
        private.require(result == f"{expected_revision}\n".encode("ascii"), "Native restored revision mismatch")
    print(f"Encrypted etcd restore verified: destination_cluster={config['cluster']}"
          f" destination_cluster_id={config['etcd_cluster_id']} logical_revision={expected_revision}")
    if ha:
        print("API-only HA restore verified. Use the fresh standby; the restore directory is not eligible for leadership.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get("BLOODK8S_STATE_DIR", "/var/lib/bloodk8s/control-plane"))
    parser.add_argument("--binary", type=Path, default=private.NATIVE_BINARY)
    commands = parser.add_subparsers(dest="command", required=True)
    exp = commands.add_parser("backup")
    exp.add_argument("output", type=Path)
    exp.add_argument("--encrypt-to", type=Path, required=True)
    for mode in ("restore","restore-ha"):
        rec=commands.add_parser(mode)
        rec.add_argument("input",type=Path)
        rec.add_argument("--recipient-cert",required=True,type=Path)
        rec.add_argument("--decrypt-with",required=True,type=Path)
        rec.add_argument("--key-pass-file",type=Path)
        rec.add_argument("--expect-source-cluster",required=True)
        rec.add_argument("--expect-source-cluster-id",required=True)
        rec.add_argument("--expect-logical-revision",required=True,type=int)
        if mode=="restore-ha":
            rec.add_argument("--standby-state",required=True,type=Path)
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
                    args.expect_source_cluster, args.expect_source_cluster_id, args.expect_logical_revision, binary,
                    private.normalize(args.standby_state) if args.command=="restore-ha" else None)
        return 0
    except (private.BackupError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # Never report exception details that might contain source Secret data.
        print("Remote backup/restore refused (state, writer, identity, key, integrity, size or transport). Preserve files; inspect authoritative etcd.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
