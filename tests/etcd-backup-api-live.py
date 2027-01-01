#!/usr/bin/env python3
"""Real bounded encrypted remote logical backup and atomic fresh-prefix recovery."""
import copy
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import ssl
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
E = runpy.run_path(str(ROOT / "tests/etcd-encryption-api-live.py"))
Cluster, create_api, init_keyring, durable, check_ciphertext, fresh_recovery, base = (
    E[k] for k in ("Cluster", "create_api", "init_keyring", "durable", "check_ciphertext", "fresh_recovery", "base"))
configmap, patch_configmap, same_resource = (E[k] for k in ("configmap", "patch_configmap", "same_resource"))
H = runpy.run_path(str(ROOT / "tests/etcd-live.py"))
b64 = H["b64"]
spec = importlib.util.spec_from_file_location("backup", ROOT / "scripts/remote-backup.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)
private = backup.private


def keypair(work, name):
    cert, key = work / (name + ".crt"), work / (name + ".key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=disposable-escrow-" + name, "-days", "2",
                    "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    key.chmod(0o600)
    cert.chmod(0o600)
    return cert, key


def command(api, *args, ok=True):
    result = subprocess.run(
        ["python3", str(ROOT / "scripts/remote-backup.py"), "--state-dir", str(api.state),
         "--binary", str(ROOT / "bin/bloodk8s"), *map(str, args)],
        capture_output=True, timeout=200, env=api.env)
    assert (result.returncode == 0) == ok, (args[:1], result.returncode, result.stderr.decode())
    return result.stdout


def worker_identity_request(api, method, path, expected, body=None):
    # Worker enrollment is the private non-Kubernetes protocol. Use its
    # exact authenticated HTTPS JSON contract, not kubectl raw conversion.
    token = subprocess.check_output(
        ["bash", str(ROOT / "scripts/auth-token.sh"), "read"],
        env=api.env, stderr=subprocess.DEVNULL, timeout=10).decode().strip()
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    payload = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body, separators=(",", ":"))
    context = ssl.create_default_context(cafile=str(api.state / "api.crt"))
    conn = http.client.HTTPSConnection("127.0.0.1", 6443, context=context, timeout=25)
    try:
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        assert response.status == expected, (method, "private worker identity", response.status)
        return json.loads(raw)
    finally:
        conn.close()


def normalized(data):
    meta = backup.metadata(data)
    envelope = json.loads(meta["snapshot"])
    return meta, json.loads(envelope["payload"])


def inspect_prefix(cluster, api):
    prefix = base(api)
    end = prefix[:-1] + bytes([prefix[-1] + 1])
    return cluster.transport(0, "range", {"key": b64(prefix), "range_end": b64(end)}).get("kvs", [])


def prepared_recovery(work, cluster, name, layout):
    dest = create_api(work, cluster, name, layout, encrypted=True, initialize=True)
    init_keyring(dest)
    dest.config["initialize"] = False
    dest.write_config()
    return dest


def restore_args(bundle, cert, key, meta, *, rev=None):
    return ("restore", bundle, "--recipient-cert", cert, "--decrypt-with", key,
            "--expect-source-cluster", meta["source_cluster"],
            "--expect-source-cluster-id", meta["source_cluster_id"],
            "--expect-logical-revision", meta["logical_revision"] if rev is None else rev)


def oversized_history(data):
    """A synthetic but structurally valid retained history, beyond atomic op cap."""
    meta, state = normalized(data)
    meta = copy.deepcopy(meta)
    record = next(r for r in state["records"] if r["kind"] == "configmaps" and r["name"] == "encrypted-probe")
    previous = copy.deepcopy(record)
    for i in range(125):
        revision = state["revision"] + 1
        updated = copy.deepcopy(previous)
        updated["value"]["metadata"]["resourceVersion"] = str(revision)
        updated["value"]["data"]["synthetic"] = f"capacity-fixture-{i}"
        state["events"].append({"revision": revision, "action": "MODIFIED",
                                "record": updated, "previous": previous})
        state["revision"] = revision
        previous = updated
    record["value"] = previous["value"]
    compact = lambda obj: json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    payload = compact(state)
    meta["snapshot"] = compact({"format": "bloodk8s-snapshot-v2",
                                "sha256": hashlib.sha256(payload.encode()).hexdigest(),
                                "payload": payload})
    meta["logical_revision"] = state["revision"]
    # Native receives only canonical Blood JSON. Python canonical serialization
    # is byte-compatible for this ASCII synthetic fixture; validate shape here.
    result = compact(meta).encode()
    backup.metadata(result)
    return result, meta


def exercise(work, src_cluster, dst_cluster, layout, cert, key, wrong_cert, wrong_key):
    src = create_api(work / "source", src_cluster, "backup-source-" + layout,
                     layout, encrypted=True, initialize=True)
    source_keyring = init_keyring(src)
    marker1 = "escrow-before-" + secrets.token_hex(16)
    marker2 = "escrow-after-" + secrets.token_hex(16)
    secret_before = "escrow-secret-before-" + secrets.token_hex(16)
    secret_after = "escrow-secret-after-" + secrets.token_hex(16)
    secret_deleted = "escrow-secret-deleted-" + secrets.token_hex(16)
    secret_markers = [secret_before, secret_after, secret_deleted]
    markers = [marker1, marker2, "retained-deleted-history", *secret_markers,
               *(base64.b64encode(x.encode()).decode() for x in secret_markers)]
    bundle = work / "cluster.cms"
    dest = None
    try:
        src.start()
        src.kc("create", "configmap", "encrypted-probe", "--from-literal=synthetic=" + marker1)
        first = configmap(src)
        patch_configmap(src, marker2)
        second = configmap(src)
        src.kc("create", "configmap", "deleted-probe", "--from-literal=synthetic=retained-deleted-history")
        src.kc("delete", "configmap", "deleted-probe")
        src.kc("create", "secret", "generic", "escrow-secret", "--from-literal=synthetic=" + secret_before)
        secret_one = json.loads(src.kc("get", "secret", "escrow-secret", "-o", "json"))
        src.kc("patch", "secret", "escrow-secret", "--type=merge", "-p",
               json.dumps({"stringData": {"synthetic": secret_after}}))
        secret_two = json.loads(src.kc("get", "secret", "escrow-secret", "-o", "json"))
        src.kc("create", "secret", "generic", "deleted-secret", "--from-literal=synthetic=" + secret_deleted)
        src.kc("delete", "secret", "deleted-secret")
        check_ciphertext(src, durable(src), markers)
        command(src, "backup", bundle, "--encrypt-to", cert, ok=False)
        assert not bundle.exists(), "Backup under live local writer produced output"
        src.stop()

        other = fresh_recovery(work / "active-remote-writer", src, source_keyring)
        try:
            other.start()
            # Original state flock is free; actual remote epoch remains active.
            command(src, "backup", bundle, "--encrypt-to", cert, ok=False)
            assert not bundle.exists()
        finally:
            other.stop()

        # Native pipe-only path cannot publish its plaintext to a regular file.
        forbidden = work / "forbidden-raw"
        with forbidden.open("wb") as out:
            result = subprocess.run([str(ROOT / "bin/bloodk8s"), "--export-remote-backup"],
                                    cwd=src.state, stdout=out, stderr=subprocess.DEVNULL, timeout=30)
        assert result.returncode != 0 and forbidden.stat().st_size == 0
        forbidden.unlink()
        source_data = backup.native(src.state, ROOT / "bin/bloodk8s", "--export-remote-backup")
        source_meta, source_snapshot = normalized(source_data)
        physical = src_cluster.transport(0, "range", {"key": b64(base(src) + b"writer-epoch")})["header"]["revision"]
        assert source_meta["source_etcd_revision"] == int(physical)
        assert source_meta["source_cluster_id"] == src.config["etcd_cluster_id"]
        assert any(e["action"] == "DELETED" and e["record"]["name"] == "deleted-probe" for e in source_snapshot["events"])
        # TLS/API/runtime keys are not escrow recipients.
        command(src, "backup", bundle, "--encrypt-to", src.state / "api.crt", ok=False)
        command(src, "backup", bundle, "--encrypt-to", src_cluster.client, ok=False)
        assert not bundle.exists()
        command(src, "backup", bundle, "--encrypt-to", cert)
        assert bundle.stat().st_mode & 0o777 == 0o600
        ciphertext = bundle.read_bytes()
        assert private.authenticated_cms(ciphertext)
        assert all(x.encode() not in ciphertext for x in markers)
        escrowed = private.decrypt_bundle(ciphertext, cert, key, None)
        meta, escrow_snapshot = normalized(escrowed)
        assert escrow_snapshot == source_snapshot
        assert meta["logical_revision"] == source_meta["logical_revision"]
        assert meta["source_etcd_revision"] == source_meta["source_etcd_revision"]
        command(src, "backup", bundle, "--encrypt-to", cert, ok=False)
        assert bundle.read_bytes() == ciphertext
        source_data_at_rest = durable(src)

        # Actual legacy single-mode API can contain remote-worker identity.
        # Preserve its escrow, but refuse restoration under a new identity.
        # The revoked enrollment remains durable historical fencing evidence.
        worker_src=fresh_recovery(work/"worker-history-source",src,source_keyring)
        try:
            worker_src.start()
            enrollment="/internal/v1/node-enrollments/escrow-stale-worker"
            created=worker_identity_request(worker_src,"POST",enrollment,201,{"fingerprint":"a"*64})
            assert created["spec"]["active"] is True
            revoked=worker_identity_request(worker_src,"DELETE",enrollment,200)
            assert revoked["spec"]["active"] is False
        finally:
            worker_src.stop()
        unsafe_bundle=work/"worker-history.cms"
        command(worker_src,"backup",unsafe_bundle,"--encrypt-to",cert)
        unsafe_meta,unsafe_snapshot=normalized(private.decrypt_bundle(unsafe_bundle.read_bytes(),cert,key,None))
        assert unsafe_meta["format"]==backup.FORMAT
        assert any(r["kind"]=="nodeenrollments" for r in unsafe_snapshot["records"])
        print("PASS", layout, "local and remote writer fencing, exact physical/logical source revision, independent CMS escrow", flush=True)

        # Model actual disaster recovery: source quorum is not available at all
        # during restore. The destination has its own independent three-member
        # etcd identity. Avoid concurrent six-daemon executor resource pressure.
        for i in list(src_cluster.procs):
            src_cluster.stop(i)
        for i in range(3):
            dst_cluster.start(i)
        dst_cluster.healthy([0, 1, 2])
        dest = prepared_recovery(work / "destination", dst_cluster, "backup-destination-" + layout, layout)
        assert dest.config["etcd_cluster_id"] != src.config["etcd_cluster_id"]
        assert (dest.state / "storage.keys").read_bytes() != source_keyring
        args = restore_args(bundle, cert, key, meta)
        command(dest, *restore_args(bundle, wrong_cert, wrong_key, meta), ok=False)
        command(dest, *restore_args(bundle, cert, key, meta, rev=meta["logical_revision"] + 1), ok=False)
        damaged = work / "damaged.cms"
        altered = bytearray(ciphertext)
        altered[-1] ^= 1
        damaged.write_bytes(altered); damaged.chmod(0o600)
        command(dest, *restore_args(damaged, cert, key, meta), ok=False)
        assert not inspect_prefix(dst_cluster, dest) and not (dest.state / "cluster.backend").exists()

        if layout == "records-v1":
            oversized, big_meta = oversized_history(escrowed)
            too_large = work / "too-many-ops.cms"
            too_large.write_bytes(private.encrypt_bundle(oversized, cert)); too_large.chmod(0o600)
            command(dest, *restore_args(too_large, cert, key, big_meta), ok=False)
            assert not inspect_prefix(dst_cluster, dest) and not (dest.state / "cluster.backend").exists(), "Capacity preflight mutated destination"
        command(dest,*restore_args(unsafe_bundle,cert,key,unsafe_meta),ok=False)
        assert not inspect_prefix(dst_cluster,dest) and not any((dest.state/name).exists() for name in
            ("cluster.backend","etcd.writer","etcd.lease","etcd.pending")), "Worker history refusal mutated destination"
        print("PASS",layout,"actual revoked worker history refused before ordinary v1 publication",flush=True)
        command(dest, *args)
        # No active lease remains; all values were resealed to the new
        # cluster and persisted atomically, with exact logical history.
        epoch = dst_cluster.transport(0, "range", {"key": b64(base(dest) + b"writer-epoch")})
        assert not epoch.get("kvs")
        dest_raw = backup.native(dest.state, ROOT / "bin/bloodk8s", "--export-remote-backup")
        dest_meta, dest_snapshot = normalized(dest_raw)
        assert dest_snapshot == escrow_snapshot
        assert dest_meta["logical_revision"] == meta["logical_revision"]
        target_data = durable(dest)
        assert {v[0] for v in source_data_at_rest.values()} != {v[0] for v in target_data.values()}
        check_ciphertext(dest, target_data, markers)
        command(dest, *args, ok=False)
        assert durable(dest) == target_data
        duplicate = prepared_recovery(work / "duplicate-destination", dst_cluster, dest.config["cluster"], layout)
        command(duplicate, *args, ok=False)
        assert durable(dest) == target_data and not (duplicate.state / "cluster.backend").exists()
        dest.start()
        same_resource(second, configmap(dest), marker2)
        assert not dest.kc("get", "configmap", "deleted-probe", "--ignore-not-found").strip()
        events = dest.kc("get", "--raw", "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=" +
                         first["metadata"]["resourceVersion"] + "&timeoutSeconds=2")
        journal = [json.loads(line) for line in events.splitlines() if line.strip()]
        assert any(e["type"] == "MODIFIED" and e["object"]["metadata"]["uid"] == first["metadata"]["uid"] and
                   e["object"]["data"]["synthetic"] == marker2 for e in journal)
        assert any(e["type"] == "DELETED" and e["object"]["metadata"]["name"] == "deleted-probe" for e in journal)
        dest_secret = json.loads(dest.kc("get", "secret", "escrow-secret", "-o", "json"))
        assert dest_secret["metadata"]["uid"] == secret_two["metadata"]["uid"]
        assert dest_secret["metadata"]["resourceVersion"] == secret_two["metadata"]["resourceVersion"]
        assert dest_secret["data"] == secret_two["data"] and "stringData" not in dest_secret
        assert not dest.kc("get", "secret", "deleted-secret", "--ignore-not-found").strip()
        secret_events = dest.kc("get", "--raw", "/api/v1/namespaces/default/secrets?watch=true&resourceVersion=" +
                               secret_one["metadata"]["resourceVersion"] + "&timeoutSeconds=2")
        secret_journal = [json.loads(line) for line in secret_events.splitlines() if line.strip()]
        assert any(e["type"] == "MODIFIED" and e["object"]["metadata"]["uid"] == secret_one["metadata"]["uid"] and
                   e["object"]["data"] == secret_two["data"] for e in secret_journal)
        assert any(e["type"] == "DELETED" and e["object"]["metadata"]["name"] == "deleted-secret" and
                   e["object"]["data"]["synthetic"] == base64.b64encode(secret_deleted.encode()).decode() for e in secret_journal)
        dest.stop()
        print("PASS", layout, "new actual three-member cluster, fresh-prefix CAS, reseal, exact UID/RV/history, wrong/tampered/duplicate/capacity refusal", flush=True)
    finally:
        src.stop()
        if dest is not None:
            dest.stop()


def main():
    os.umask(0o077)
    runtime = Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080, 6443):
        with socket.socket() as sock:
            sock.settimeout(0.5)
            assert sock.connect_ex(("127.0.0.1", port)) != 0, f"API port {port} already in use"
    temp_parent = Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR", ROOT / ".deps/etcd-backup-test-tmp"))
    temp_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix="remote-escrow-", dir=temp_parent) as tmp:
        root = Path(tmp)
        source = root / "source-etcd"; source.mkdir(mode=0o700)
        target = root / "target-etcd"; target.mkdir(mode=0o700)
        src, dst = Cluster(source), Cluster(target)
        cert, key = keypair(root, "correct")
        wrong_cert, wrong_key = keypair(root, "incorrect")
        try:
            for layout in ("snapshot-v2", "records-v1"):
                for i in range(3):
                    src.start(i)
                src.healthy([0, 1, 2])
                work = root / layout; work.mkdir(mode=0o700)
                exercise(work, src, dst, layout, cert, key, wrong_cert, wrong_key)
                for i in list(dst.procs):
                    dst.stop(i)
        except BaseException:
            for log in root.glob("*/*/server.log"):
                safe = [line for line in log.read_text(errors="replace").splitlines()[-6:]
                        if not any(x in line.lower() for x in ("authorization", "bearer", "password", "ciphertext", "storage.keys"))]
                if safe:
                    print("Synthetic fixture", log.parent.name, "\n".join(safe), flush=True)
            raise
        finally:
            dst.cleanup()
            src.cleanup()


if __name__ == "__main__":
    main()
