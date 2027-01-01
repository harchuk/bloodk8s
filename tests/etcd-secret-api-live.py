#!/usr/bin/env python3
"""Actual Secret API over encrypted etcd snapshot and record layouts."""
import base64
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
E = runpy.run_path(str(ROOT / "tests/etcd-encryption-api-live.py"))
Cluster, create_api, init_keyring, durable, check_ciphertext = (
    E[k] for k in ("Cluster", "create_api", "init_keyring", "durable", "check_ciphertext"))
RESOURCE = "/api/v1/namespaces/default/secrets"


def encoded(value):
    return base64.b64encode(value.encode()).decode()


def discovery(api, enabled):
    resources = json.loads(api.kc("get", "--raw", "/api/v1"))["resources"]
    assert any(r["name"] == "secrets" for r in resources) == enabled


def secret(api):
    return json.loads(api.kc("get", "secret", "fixture-secret", "-o", "json"))


def check_secret(value, marker):
    assert value["kind"] == "Secret"
    assert value["type"] == "Opaque"
    assert value["data"]["synthetic"] == encoded(marker)
    assert "stringData" not in value


def exercise(work, cluster, layout):
    api = create_api(work / "encrypted", cluster, "secret-encrypted-" + layout, layout,
                     encrypted=True, initialize=True)
    init_keyring(api)
    before = "secret-fixture-before-" + secrets.token_hex(16)
    after = "secret-fixture-after-" + secrets.token_hex(16)
    markers = [before, after, encoded(before), encoded(after)]
    try:
        api.start()
        discovery(api, True)
        api.kc("create", "secret", "generic", "fixture-secret", "--from-literal=synthetic=" + before)
        one = secret(api)
        check_secret(one, before)
        api.kc("patch", "secret", "fixture-secret", "--type=merge", "-p",
               json.dumps({"stringData": {"synthetic": after}}))
        two = secret(api)
        check_secret(two, after)
        assert one["metadata"]["uid"] == two["metadata"]["uid"]
        assert int(two["metadata"]["resourceVersion"]) > int(one["metadata"]["resourceVersion"])
        listing = json.loads(api.kc("get", "secrets", "-o", "json"))
        item = next(item for item in listing["items"] if item["metadata"]["name"] == "fixture-secret")
        check_secret(item, after)
        check_ciphertext(api, durable(api), markers)
        api.stop()
        api.start()
        saved = secret(api)
        check_secret(saved, after)
        assert saved["metadata"]["uid"] == two["metadata"]["uid"]
        assert saved["metadata"]["resourceVersion"] == two["metadata"]["resourceVersion"]
        api.kc("delete", "secret", "fixture-secret")
        api.stop()
        api.start()
        assert not api.kc("get", "secret", "fixture-secret", "--ignore-not-found").strip()
        check_ciphertext(api, durable(api), markers)
        lines = api.kc("get", "--raw", RESOURCE + "?watch=true&resourceVersion=" +
                       one["metadata"]["resourceVersion"] + "&timeoutSeconds=2")
        events = [json.loads(line) for line in lines.splitlines() if line.strip()]
        assert any(e.get("type") == "MODIFIED" and e["object"]["data"]["synthetic"] == encoded(after) and
                   e["object"]["metadata"]["uid"] == one["metadata"]["uid"] for e in events)
        assert any(e.get("type") == "DELETED" and e["object"]["data"]["synthetic"] == encoded(after) and
                   e["object"]["metadata"]["uid"] == one["metadata"]["uid"] for e in events)
        print("PASS", layout, "encrypted Secret discovery, create/patch/list/watch/delete/restart; ciphertext current and historical", flush=True)
    finally:
        api.stop()

    plain = create_api(work / "plaintext", cluster, "secret-plaintext-" + layout, layout,
                       encrypted=False, initialize=True)
    try:
        plain.start()
        discovery(plain, False)
        plain.kc("get", "--raw", RESOURCE, ok=False)
        plain.kc("get", "--raw", "/api/v1/secrets?watch=true&timeoutSeconds=1", ok=False)
        body = json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "must-not-write"},
                           "data": {"synthetic": encoded("synthetic")}}).encode()
        result = subprocess.run([os.environ.get("KUBECTL", "kubectl"), "--request-timeout=20s", "create",
                                 "--raw", RESOURCE, "-f", "-"], input=body, env=plain.env,
                                capture_output=True, timeout=25)
        assert result.returncode != 0, "Raw Secret write accepted on plaintext backend"
        assert b"must-not-write" not in b"".join(raw for raw, _ in durable(plain).values())
        print("PASS", layout, "plaintext discovery and explicit Secret read/watch/create denied", flush=True)
    finally:
        plain.stop()


def main():
    os.umask(0o077)
    runtime = Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080, 6443):
        with socket.socket() as sock:
            sock.settimeout(0.5)
            assert sock.connect_ex(("127.0.0.1", port)) != 0, f"API port {port} in use"
    temp_parent = Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR", ROOT / ".deps/etcd-secret-test-tmp"))
    temp_parent.mkdir(mode=0o700, exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix="remote-secret-", dir=temp_parent) as tmp:
        root = Path(tmp)
        cluster = Cluster(root)
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0, 1, 2])
            for layout in ("snapshot-v2", "records-v1"):
                work = root / layout; work.mkdir(mode=0o700)
                exercise(work, cluster, layout)
        finally:
            cluster.cleanup()


if __name__ == "__main__":
    main()
