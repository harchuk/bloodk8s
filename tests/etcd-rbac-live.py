#!/usr/bin/env python3
"""Disposable etcd prefix RBAC test; no existing server or credentials used."""
import base64
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
HELPERS = runpy.run_path(str(ROOT / "tests/etcd-live.py"))
Cluster = HELPERS["Cluster"]
b64, read, txn, compare, put = (HELPERS[k] for k in ("b64", "read", "txn", "compare", "put"))
A = b"/bloodk8s/tenant-a/"
B = b"/bloodk8s/tenant-b/"


def end(prefix):
    return prefix[:-1] + bytes([prefix[-1] + 1])


def private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


def admin_request(cluster, i, path, data, token=None):
    # Only the fixture-owned etcd endpoints are reachable through this helper.
    assert path.startswith("/v3/auth/") or path == "/v3/kv/compaction"
    url = urlsplit(cluster.endpoints[i])
    ctx = ssl.create_default_context(cafile=cluster.ca)
    ctx.load_cert_chain(cluster.client, cluster.key)
    conn = http.client.HTTPSConnection(url.hostname, url.port, context=ctx, timeout=5)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = token
    try:
        conn.request("POST", path, body=json.dumps(data).encode(), headers=headers)
        response = conn.getresponse()
        raw = response.read()
        assert response.status == 200, (path, response.status)
        return json.loads(raw)
    finally:
        conn.close()


def gateway_client_certificate(cluster):
    # etcd's JSON gateway intentionally rejects nonempty client certificate CN
    # when auth is enabled. mTLS still verifies a CA-signed client certificate
    # whose subject has an organization but no CN. Password token then supplies
    # the independent application identity.
    run = HELPERS["run"]
    work = cluster.work
    key = work / "gateway-client.key"
    csr = work / "gateway-client.csr"
    cert = work / "gateway-client.crt"
    ext = work / "gateway-client.ext"
    ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")
    run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
         "/O=bloodk8s-disposable-gateway", "-keyout", key, "-out", csr])
    run(["openssl", "x509", "-req", "-days", "1", "-in", csr, "-CA", cluster.ca,
         "-CAkey", work / "ca.key", "-CAcreateserial", "-extfile", ext, "-out", cert])
    cluster.client = cert
    cluster.key = key


def provision(cluster, prefixes):
    # Bootstrap only a fresh disposable cluster; test credentials never in argv.
    accounts = {}
    for name, prefix in {"root": None, **prefixes}.items():
        password = secrets.token_hex(24)
        path = cluster.work / f"auth-{name}.json"
        private(path, json.dumps({"username": name, "password": password}).encode())
        accounts[name] = (path, password)
        admin_request(cluster, 0, "/v3/auth/user/add", {"name": name, "password": password})
        admin_request(cluster, 0, "/v3/auth/role/add", {"name": name})
        if prefix:
            admin_request(cluster, 0, "/v3/auth/role/grant",
                          {"name": name, "perm": {"permType": "READWRITE",
                                                 "key": b64(prefix), "range_end": b64(end(prefix))}})
        admin_request(cluster, 0, "/v3/auth/user/grant", {"user": name, "role": name})
    admin_request(cluster, 0, "/v3/auth/enable", {})
    return accounts


def invoke(cluster, accounts, i, op, request, auth=None, ok=True, auth_path=None):
    command = [sys.executable, str(ROOT / "adapter/etcd/gateway.py"),
               "--endpoint", cluster.endpoints[i], "--ca", str(cluster.ca),
               "--certificate", str(cluster.client), "--private-key", str(cluster.key),
               "--timeout", "5"]
    if auth or auth_path:
        command += ["--auth-file", str(auth_path or accounts[auth][0])]
    command += [op, "-"]
    result = subprocess.run(command, input=json.dumps(request).encode(), capture_output=True,
                            timeout=10)
    for _path, password in accounts.values():
        assert password.encode() not in result.stdout + result.stderr
        assert password not in " ".join(command)
    assert (result.returncode == 0) == ok, (op, result.returncode, result.stderr.decode())
    if ok:
        value = json.loads(result.stdout)
        assert "token" not in value
        return value
    assert result.stdout == b""
    return None


def kv(cluster, accounts, name, key):
    result = invoke(cluster, accounts, 0, "range", read(key), auth=name)
    values = result.get("kvs", [])
    return None if not values else base64.b64decode(values[0]["value"])


def exercise(cluster):
    gateway_client_certificate(cluster)
    accounts = provision(cluster, {"tenant-a": A, "tenant-b": B})
    a, b = A + b"snapshot", B + b"snapshot"
    other = b"/bloodk8s/tenant-a-extra/snapshot"
    assert invoke(cluster, accounts, 0, "txn", txn([compare(a, "VERSION", 0)], put(a, "a-initial")),
                  auth="tenant-a")["succeeded"]
    assert invoke(cluster, accounts, 1, "txn", txn([compare(b, "VERSION", 0)], put(b, "b-secret")),
                  auth="tenant-b")["succeeded"]
    assert kv(cluster, accounts, "tenant-a", a) == b"a-initial"
    assert kv(cluster, accounts, "tenant-b", b) == b"b-secret"
    invoke(cluster, accounts, 2, "range", read(a), ok=False)
    wrong = cluster.work / "wrong-password.json"
    private(wrong, json.dumps({"username": "tenant-a", "password": secrets.token_hex(24)}).encode())
    invoke(cluster, accounts, 1, "range", read(a), auth_path=wrong, ok=False)
    loose = cluster.work / "loose.json"
    loose.write_bytes(accounts["tenant-a"][0].read_bytes())
    loose.chmod(0o644)
    invoke(cluster, accounts, 0, "range", read(a), auth_path=loose, ok=False)
    invoke(cluster, accounts, 0, "range", read(b), auth="tenant-a", ok=False)
    invoke(cluster, accounts, 0, "range", {"key": b64(b"/bloodk8s/"), "range_end": b64(end(b"/bloodk8s/"))},
           auth="tenant-a", ok=False)
    invoke(cluster, accounts, 0, "range", read(other), auth="tenant-a", ok=False)
    invoke(cluster, accounts, 1, "txn",
           txn([compare(a, "VALUE", "a-initial")], put(a, "partial-change"), put(b, "bad")),
           auth="tenant-a", ok=False)
    assert kv(cluster, accounts, "tenant-a", a) == b"a-initial"
    assert kv(cluster, accounts, "tenant-b", b) == b"b-secret"
    invoke(cluster, accounts, 0, "txn",
           txn([compare(b, "VALUE", "b-secret")], put(a, "forbidden-compare")), auth="tenant-a", ok=False)
    assert kv(cluster, accounts, "tenant-a", a) == b"a-initial"
    invoke(cluster, accounts, 2, "txn", txn([], put(other, "bad")), auth="tenant-a", ok=False)
    print("PASS actual etcd prefix ACL and atomic cross-prefix transaction refusal", flush=True)
    event = A + b"journal/2"
    res = invoke(cluster, accounts, 1, "txn",
                 txn([compare(a, "VALUE", "a-initial")], put(a, "a-next"), put(event, "event")),
                 auth="tenant-a")
    assert res["succeeded"]
    rev = int(res["header"]["revision"])
    own = invoke(cluster, accounts, 0, "watch", {"create_request": {"key": b64(A),
                                                                    "range_end": b64(end(A)),
                                                                    "start_revision": str(rev)}},
                 auth="tenant-a")
    events = [e for r in own["responses"] for e in r.get("events", [])]
    assert {base64.b64decode(e["kv"]["key"]) for e in events} == {a, event}
    denied = invoke(cluster, accounts, 0, "watch", {"create_request": {"key": b64(B),
                                                                       "range_end": b64(end(B)),
                                                                       "start_revision": "1"}},
                    auth="tenant-a")
    assert all(not r.get("events") for r in denied["responses"])
    assert any(r.get("canceled") and "permission" in r.get("cancel_reason", "").lower()
               for r in denied["responses"])
    root_token = admin_request(cluster, 0, "/v3/auth/authenticate",
                               {"name": "root", "password": accounts["root"][1]})["token"]
    admin_request(cluster, 0, "/v3/kv/compaction", {"revision": str(rev)}, token=root_token)
    compacted = invoke(cluster, accounts, 2, "watch",
                       {"create_request": {"key": b64(A), "range_end": b64(end(A)),
                                           "start_revision": str(rev - 1)}}, auth="tenant-a")
    assert any(r.get("canceled") and int(r.get("compact_revision", "0")) >= rev
               for r in compacted["responses"])
    print("PASS authorized watch replay, cross-prefix denial and real compaction", flush=True)
    url = urlsplit(cluster.endpoints[0])
    conn = http.client.HTTPSConnection(url.hostname, url.port,
                                       context=ssl.create_default_context(cafile=cluster.ca), timeout=3)
    try:
        conn.request("POST", "/v3/kv/range", body=json.dumps(read(a)),
                     headers={"Authorization": root_token, "Content-Type": "application/json"})
        assert conn.getresponse().status != 200, "Auth token bypassed mTLS"
    except (ssl.SSLError, OSError, http.client.HTTPException):
        pass
    finally:
        conn.close()
    print("PASS mTLS remains mandatory and credentials not exposed in adapter output/argv", flush=True)


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="blood-etcd-rbac-") as tmp:
        cluster = Cluster(Path(tmp))
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0, 1, 2])
            exercise(cluster)
        finally:
            cluster.cleanup()


if __name__ == "__main__":
    main()
