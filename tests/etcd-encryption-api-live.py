#!/usr/bin/env python3
"""Real native encrypted storage over a disposable three-member etcd cluster.

The fixture verifies ciphertext at the actual gateway/storage boundary, not
a mocked cryptographic wrapper or invented API response. All data is synthetic.
"""
import base64
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
api_fixture = runpy.run_path(str(ROOT / "tests/etcd-api-live.py"))
helpers = runpy.run_path(str(ROOT / "tests/etcd-live.py"))
API, Cluster, private = (api_fixture[k] for k in ("API", "Cluster", "private"))
b64, txn, put = (helpers[k] for k in ("b64", "txn", "put"))
records_fixture = runpy.run_path(str(ROOT / "tests/etcd-records-api-live.py"))
prefix_read = records_fixture["prefix_read"]
FORMATS = ("snapshot-v2", "records-v1")


def create_api(work, cluster, name, layout, *, encrypted, initialize):
    work.mkdir(mode=0o700)
    api = API(work, cluster)
    api.config.update(cluster=name, storage_format=layout,
                      initialize=initialize, storage_encryption="aead-v1" if encrypted else "none")
    api.write_config()
    return api


def init_keyring(api):
    result = subprocess.run(
        ["python3", str(ROOT / "scripts/storage-keys.py"), "--state-dir",
         str(api.state), "init-remote"],
        capture_output=True, timeout=30, env=api.env)
    assert result.returncode == 0, "Encrypted remote keyring initialization failed"
    keyring = api.state / "storage.keys"
    assert keyring.stat().st_mode & 0o777 == 0o600
    return keyring.read_bytes()


def base(api):
    return b"/bloodk8s/" + api.config["cluster"].encode() + b"/"


def durable(api):
    """Actual etcd bytes + revisions; intentionally exclude ephemeral epoch."""
    cluster = api.cluster
    if api.config["storage_format"] == "snapshot-v2":
        key = base(api) + b"snapshot"
        found = cluster.kv(0, key)
        return {key: (base64.b64decode(found["value"]), int(found["mod_revision"]))}
    return prefix_read(cluster, base(api) + b"records-v1/")


def values_only(data):
    return {key: value[0] for key, value in data.items()}


def encrypted_values(api, data):
    if api.config["storage_format"] == "snapshot-v2":
        assert len(data) == 1
        return {k: v[0] for k, v in data.items()}
    rv = base(api) + b"records-v1/revision"
    assert rv in data and int(data[rv][0]) > 0
    assert base(api) + b"records-v1/format" in data, "Remote format marker missing"
    assert any(k.startswith(base(api) + b"records-v1/objects/") for k in data)
    assert any(k.startswith(base(api) + b"records-v1/journal/") for k in data)
    return {k: v[0] for k, v in data.items() if k != rv}


def check_ciphertext(api, data, markers):
    encrypted = encrypted_values(api, data)
    for value in encrypted.values():
        for marker in markers:
            assert marker.encode() not in value, "Plaintext payload persisted in etcd"
        envelope = json.loads(value)
        assert set(envelope) == {"format", "keyID", "salt", "ciphertext"}
        assert envelope["format"] == "bloodk8s-aead-v1"
        assert len(base64.b64decode(envelope["salt"], validate=True)) == 32
        assert len(base64.b64decode(envelope["ciphertext"], validate=True)) >= 16
    assert len({json.loads(v)["salt"] for v in encrypted.values()}) == len(encrypted)
    return encrypted


def replace_value(cluster, key, raw):
    # Offline destructive change only within this fixture's disposable prefix.
    assert cluster.transport(0, "txn", txn([], put(key, raw)))["succeeded"]


def patch_configmap(api, marker):
    api.kc("patch", "configmap", "encrypted-probe", "--type=merge", "-p",
           json.dumps({"data": {"synthetic": marker}}))


def configmap(api):
    return json.loads(api.kc("get", "configmap", "encrypted-probe", "-o", "json"))


def same_resource(a, b, marker):
    assert a["metadata"]["uid"] == b["metadata"]["uid"]
    assert a["metadata"]["resourceVersion"] == b["metadata"]["resourceVersion"]
    assert b["data"]["synthetic"] == marker


def refuse(api, *, before=None):
    try:
        api.start(expect=False)
        assert not (api.state / "cluster.json").exists()
        assert not (api.state / "cluster.initialized").exists()
        if before is not None:
            assert durable(api) == before, "Refused startup rewrote existing etcd data"
    finally:
        api.stop()


def fresh_recovery(work, api, keyring, *, name=None, encrypted=True, initialize=False):
    other = create_api(work, api.cluster, name or api.config["cluster"],
                       api.config["storage_format"], encrypted=encrypted, initialize=initialize)
    private(other.state / "storage.keys", keyring)
    return other


def exercise(work, cluster, layout):
    api = create_api(work / "owner", cluster, "encrypted-" + layout,
                     layout, encrypted=True, initialize=True)
    keyring = init_keyring(api)
    marker1 = "fixture-before-" + secrets.token_hex(16)
    marker2 = "fixture-after-" + secrets.token_hex(16)
    try:
        api.start()
        api.kc("create", "configmap", "encrypted-probe", "--from-literal=synthetic=" + marker1)
        first = configmap(api)
        assert first["data"]["synthetic"] == marker1
        before = durable(api)
        encrypted_before = check_ciphertext(api, before, [marker1])
        patch_configmap(api, marker2)
        second = configmap(api)
        rv1, rv2 = (int(x["metadata"]["resourceVersion"]) for x in (first, second))
        assert first["metadata"]["uid"] == second["metadata"]["uid"] and rv2 > rv1
        after = durable(api)
        encrypted_after = check_ciphertext(api, after, [marker1, marker2])
        if layout == "records-v1":
            prefix = base(api) + b"records-v1/"
            # Only the updated record and new event should change, not every
            # previously encrypted object or event on every write.
            obj = prefix + b"objects/" + b"/".join(
                base64.urlsafe_b64encode(x).rstrip(b"=")
                for x in (b"configmaps", b"default", b"encrypted-probe"))
            ev = prefix + b"journal/" + ("%020d" % rv2).encode()
            assert encrypted_before[obj] != encrypted_after[obj]
            assert after[obj][1] == after[ev][1] == after[prefix + b"revision"][1]
            default_key = prefix + b"objects/" + b"/".join(
                base64.urlsafe_b64encode(x).rstrip(b"=")
                for x in (b"namespaces", b"", b"default"))
            assert before[default_key] == after[default_key]
        api.assert_no_local()
        api.stop()
        api.start()
        same_resource(second, configmap(api), marker2)
        events = api.kc("get", "--raw", "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=" +
                        str(rv1) + "&timeoutSeconds=2")
        assert any(e.get("type") == "MODIFIED" and e["object"]["metadata"]["uid"] == first["metadata"]["uid"]
                   and e["object"]["data"]["synthetic"] == marker2
                   for e in (json.loads(line) for line in events.splitlines() if line.strip()))
        # Removing key material while the writer is live must not allow a
        # plaintext fallback or an unencrypted mutation of the durable store.
        live_before = durable(api)
        live_keyring = api.state / "storage.keys"
        live_keyring.unlink()
        try:
            api.kc("get", "configmap", "encrypted-probe", ok=False)
            api.kc("create", "namespace", "missing-key-must-not-write", ok=False)
            assert durable(api) == live_before
        finally:
            private(live_keyring, keyring)
        same_resource(second, configmap(api), marker2)
        api.stop()
        print("PASS", layout, "real ciphertext, CRUD/watch/restart, live missing-key refusal and logical revision identity", flush=True)

        # Same key ID but wrong key material, missing keyring, and plaintext
        # configuration downgrade are all rejected without changing durable data.
        state = durable(api)
        key_path = api.state / "storage.keys"
        rows = keyring.splitlines(keepends=True)
        key_id = rows[1].split()[0]
        private(key_path, rows[0] + key_id + b" " + base64.b64encode(secrets.token_bytes(32)) + b"\n")
        refuse(api, before=state)
        key_path.unlink()
        refuse(api, before=state)
        private(key_path, keyring)
        api.config["storage_encryption"] = "none"
        api.write_config()
        refuse(api, before=state)
        api.config["storage_encryption"] = "aead-v1"
        api.write_config()

        # Alter a genuine ciphertext's authenticated data; do not permit API
        # startup on a bad AEAD tag. Restore exactly the original fixture bytes.
        encrypted = encrypted_values(api, state)
        key = next(k for k in encrypted if layout == "snapshot-v2" or b"/objects/" in k)
        original = encrypted[key]
        corrupted = json.loads(original)
        cipher = bytearray(base64.b64decode(corrupted["ciphertext"]))
        cipher[-1] ^= 1
        corrupted["ciphertext"] = base64.b64encode(cipher).decode()
        replace_value(cluster, key, json.dumps(corrupted, separators=(",", ":")).encode())
        refuse(api, before=durable(api))
        replace_value(cluster, key, original)
        if layout == "records-v1":
            # Ciphertext authenticated for one real record cannot be installed
            # under another record key, even with the exact same keyring.
            other_key = next(k for k in encrypted if b"/objects/" in k and k != key)
            replace_value(cluster, key, encrypted[other_key])
            refuse(api, before=durable(api))
            replace_value(cluster, key, original)

        # Restore to a new state directory with the *exact* escrowed keyring.
        # Remote ownership still uses real lease fencing; no local snapshot.
        recovered = fresh_recovery(work / "recovered", api, keyring)
        try:
            recovered.start()
            same_resource(second, configmap(recovered), marker2)
            recovered.assert_no_local()
            # The original state directory's flock is free, but another
            # state directory currently owns the actual etcd writer lease.
            # Rotation must therefore be refused and leave keys untouched.
            denied = subprocess.run(
                ["python3", str(ROOT / "scripts/storage-keys.py"), "--state-dir", str(api.state),
                 "--binary", str(ROOT / "bin/bloodk8s"), "rotate-remote"],
                capture_output=True, timeout=45, env=api.env)
            assert denied.returncode != 0 and key_path.read_bytes() == keyring
            same_resource(second, configmap(recovered), marker2)
        finally:
            recovered.stop()

        # Rotate only an offline, positively verified remote owner. Old
        # key material remains escrowed for retained historical objects/events;
        # new writes must actually use the new active key at the etcd boundary.
        old_active = keyring.splitlines()[0].split()[1]
        rotate = subprocess.run(
            ["python3", str(ROOT / "scripts/storage-keys.py"), "--state-dir", str(api.state),
             "--binary", str(ROOT / "bin/bloodk8s"), "rotate-remote"],
            capture_output=True, timeout=45, env=api.env)
        assert rotate.returncode == 0, "Offline encrypted remote key rotation failed"
        rotated = key_path.read_bytes()
        new_active = rotated.splitlines()[0].split()[1]
        assert new_active != old_active and any(row.split()[0] == old_active for row in rotated.splitlines()[1:])
        keyring = rotated
        marker3 = "fixture-rotated-" + secrets.token_hex(16)
        api.start()
        same_resource(second, configmap(api), marker2)
        patch_configmap(api, marker3)
        third = configmap(api)
        assert third["metadata"]["uid"] == first["metadata"]["uid"] and third["data"]["synthetic"] == marker3
        assert int(third["metadata"]["resourceVersion"]) > rv2
        rotated_values = check_ciphertext(api, durable(api), [marker1, marker2, marker3])
        ids = {json.loads(v)["keyID"].encode() for v in rotated_values.values()}
        assert new_active in ids
        if layout == "records-v1":
            assert old_active in ids, "Old unchanged encrypted records unexpectedly rewritten"
        else:
            assert ids == {new_active}
        api.stop()

        # Copy the authoritative ciphertext to a different existing etcd
        # namespace. Identical key and data are not enough: AAD includes the
        # exact remote storage identity and key path.
        foreign = fresh_recovery(work / "foreign", api, keyring,
                                 name="foreign-" + layout)
        originals = values_only(durable(api))
        target = {base(foreign) + k[len(base(api)):]: v for k, v in originals.items()}
        assert cluster.transport(0, "txn", txn([], *(put(k, v) for k, v in target.items())))["succeeded"]
        refuse(foreign, before=durable(foreign))
        print("PASS", layout, "missing/wrong key, downgrade, tamper, cross-key/prefix substitution, rotation and fresh-state recovery", flush=True)
    finally:
        api.stop()


def reject_plaintext(work, cluster, layout):
    api = create_api(work / "plain", cluster, "plaintext-" + layout,
                     layout, encrypted=False, initialize=True)
    try:
        api.start()
        api.kc("create", "configmap", "encrypted-probe", "--from-literal=synthetic=unmigrated")
    finally:
        api.stop()
    existing = durable(api)
    fresh = create_api(work / "encrypted-attempt", cluster, api.config["cluster"],
                       layout, encrypted=True, initialize=True)
    # Bypass the convenience provisioning tool intentionally: native startup
    # itself must reject a plaintext prefix even with a valid escrowed keyring.
    private(fresh.state / "storage.keys", (work / "owner/control-plane/storage.keys").read_bytes())
    refuse(fresh, before=existing)
    print("PASS", layout, "existing plaintext prefix cannot be silently migrated or overwritten", flush=True)


def main():
    os.umask(0o077)
    assert all((ROOT / "bin" / name).is_file() for name in ("bloodk8s", "blood-tls", "blood-cri")), "Build native binaries first"
    assert shutil.which(os.environ.get("KUBECTL", "kubectl")), "kubectl required"
    runtime = Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink(), "Refuse API-only test against actual host runtime"
    for port in (8080, 6443):
        with socket.socket() as sock:
            sock.settimeout(0.5)
            assert sock.connect_ex(("127.0.0.1", port)) != 0, "API port already in use"
    temp_parent = Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR", ROOT / ".deps/etcd-encryption-test-tmp"))
    temp_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix="blood-etcd-encryption-", dir=temp_parent) as tmp:
        work = Path(tmp)
        cluster = Cluster(work)
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0, 1, 2])
            for layout in FORMATS:
                mode = work / layout
                mode.mkdir(mode=0o700)
                exercise(mode, cluster, layout)
                reject_plaintext(mode, cluster, layout)
        except BaseException:
            # Only synthetic test state; still avoid displaying raw keyring,
            # credentials, or full request/response bodies in CI diagnostics.
            for log in work.glob("*/*/server.log"):
                lines = log.read_text(errors="replace").splitlines()[-8:]
                safe = [line for line in lines if not any(x in line.lower() for x in
                        ("authorization", "bearer", "password", "private-key", "storage.keys", "ciphertext"))]
                if safe:
                    print("Synthetic fixture diagnostics:", log.parent.name, "\n".join(safe), flush=True)
            raise
        finally:
            cluster.cleanup()


if __name__ == "__main__":
    main()
