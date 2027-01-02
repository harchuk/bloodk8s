#!/usr/bin/env python3
"""Real, disposable three-member etcd v3.6.18 mTLS transport regression."""
import base64
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "adapter/etcd/gateway.py"
TOOLS = Path(os.environ.get("BLOODK8S_ETCD_TEST_DIR", ROOT / ".deps/etcd"))
ENV = {k: v for k, v in os.environ.items() if not k.startswith("ETCD")}
PREFIX = b"/bloodk8s/transport-test/"


def run(args, **kw):
    return subprocess.run([str(a) for a in args], env=ENV, capture_output=True, check=True,
                          timeout=kw.pop("timeout", 10), **kw)


def b64(value):
    return base64.b64encode(value if isinstance(value, bytes) else value.encode()).decode()


def compare(key, target, value):
    field = {"VERSION": "version", "MOD": "mod_revision", "VALUE": "value"}[target]
    return {"key": b64(key), "target": target, "result": "EQUAL",
            field: b64(value) if target == "VALUE" else str(value)}


def put(key, value):
    return {"request_put": {"key": b64(key), "value": b64(value)}}


def read(key):
    return {"key": b64(key)}


def txn(comparisons, *operations):
    return {"compare": comparisons, "success": list(operations), "failure": []}


def certificates(work):
    def openssl(*args):
        run(["openssl", *args])
    ca = work / "ca.crt"
    ca_key = work / "ca.key"
    openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=etcd-test-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", ca_key, "-out", ca)
    for name, extension in (
        ("server", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n"),
        ("client", "extendedKeyUsage=clientAuth\n"),
    ):
        ext = work / f"{name}.ext"
        ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n" + extension)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
                "-keyout", work / f"{name}.key", "-out", work / f"{name}.csr")
        openssl("x509", "-req", "-days", "1", "-in", work / f"{name}.csr",
                "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
                "-extfile", ext, "-out", work / f"{name}.crt")
    return ca


def free_ports(count):
    sockets = []
    try:
        for _ in range(count):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            sockets.append(s)
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:
            s.close()


class Cluster:
    def __init__(self, work):
        self.work = work
        self.ca = certificates(work)
        self.client = work / "client.crt"
        self.key = work / "client.key"
        self.procs = {}
        self.token = uuid.uuid4().hex
        ports = free_ports(6)
        self.endpoints = [f"https://127.0.0.1:{n}" for n in ports[:3]]
        self.peers = [f"http://127.0.0.1:{n}" for n in ports[3:]]
        self.initial = ",".join(f"member{i}={peer}" for i, peer in enumerate(self.peers))

    def start(self, i):
        assert i not in self.procs
        argv = [TOOLS / "etcd", "--name", f"member{i}", "--data-dir", self.work / f"data{i}",
                "--listen-client-urls", self.endpoints[i], "--advertise-client-urls", self.endpoints[i],
                "--listen-peer-urls", self.peers[i], "--initial-advertise-peer-urls", self.peers[i],
                "--initial-cluster", self.initial, "--initial-cluster-token", self.token,
                "--initial-cluster-state", "new", "--cert-file", self.work / "server.crt",
                "--key-file", self.work / "server.key", "--trusted-ca-file", self.ca,
                "--client-cert-auth=true", "--log-level", "error"]
        with (self.work / f"member{i}.log").open("ab") as log:
            p = subprocess.Popen([str(a) for a in argv], env=ENV, stdout=log, stderr=log)
        self.procs[i] = p

    def stop(self, i):
        p = self.procs.pop(i)
        p.kill()
        p.wait(timeout=5)

    def cleanup(self):
        for i in list(self.procs):
            self.stop(i)

    def ctl(self, indices, *args):
        return run([TOOLS / "etcdctl", "--endpoints", ",".join(self.endpoints[i] for i in indices),
                    "--cacert", self.ca, "--cert", self.client, "--key", self.key,
                    "--dial-timeout=1s", "--command-timeout=2s", *args], timeout=5).stdout

    def healthy(self, indices, wait=30):
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            assert all(self.procs[i].poll() is None for i in indices), "etcd process exited"
            try:
                self.ctl(indices, "endpoint", "health")
                return
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                time.sleep(0.2)
        raise AssertionError("etcd quorum did not become healthy")

    def transport(self, i, op, request, ok=True, endpoint=None, key=None, timeout=5, request_file=None):
        result = subprocess.run([sys.executable, str(ADAPTER), "--endpoint", endpoint or self.endpoints[i],
                                 "--ca", str(self.ca), "--certificate", str(self.client),
                                 "--private-key", str(key or self.key), "--timeout", str(timeout),
                                 op, str(request_file or "-")],
                                input=None if request_file else json.dumps(request).encode(), env=ENV,
                                capture_output=True, timeout=timeout + 5)
        assert (result.returncode == 0) == ok, (op, result.returncode, result.stderr.decode())
        assert b"snapshot-initial" not in result.stderr
        if ok:
            return json.loads(result.stdout)
        assert result.stdout == b"", "Failed transport exposed response data"

    def kv(self, i, key):
        found = self.transport(i, "range", read(key))
        assert len(found["kvs"]) == 1
        return found["kvs"][0]

    def leader(self):
        statuses = json.loads(self.ctl(list(self.procs), "endpoint", "status", "-w", "json"))
        leader = str(statuses[0]["Status"]["leader"])
        for item in statuses:
            if str(item["Status"]["header"]["member_id"]) == leader:
                return self.endpoints.index(item["Endpoint"])
        raise AssertionError("Leader missing")


def exercise(cluster):
    snapshot, epoch, event = [PREFIX + suffix for suffix in (b"snapshot", b"epoch", b"journal/0002")]
    # Verify that mTLS-only transport refuses plaintext and loose private-key mode.
    cluster.transport(0, "range", read(snapshot), ok=False,
                      endpoint=cluster.endpoints[0].replace("https:", "http:"))
    wrong_mode = cluster.work / "open.key"
    shutil.copyfile(cluster.key, wrong_mode)
    wrong_mode.chmod(0o644)
    cluster.transport(0, "range", read(snapshot), ok=False, key=wrong_mode)
    # A client that trusts the server but presents no credential is refused by
    # the real etcd listener (not merely by argument validation).
    port = int(cluster.endpoints[0].rsplit(":", 1)[1])
    no_cert = ssl.create_default_context(cafile=cluster.ca)
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=no_cert, timeout=3)
    try:
        conn.request("POST", "/v3/kv/range", body=json.dumps(read(snapshot)))
        response = conn.getresponse()
        assert response.status != 200, "mTLS listener accepted anonymous client"
    except (ssl.SSLError, OSError, http.client.HTTPException):
        pass
    finally:
        conn.close()
    # Initial publication atomically sets epoch and opaque snapshot.
    initial = cluster.transport(0, "txn", txn([compare(snapshot, "VERSION", 0),
                                              compare(epoch, "VERSION", 0)],
                                             put(snapshot, "snapshot-initial"), put(epoch, "writer-one")))
    assert initial["succeeded"]
    # Blood's process bridge can pass a private on-disk request instead of
    # stdin; data is never placed in process argv.
    request_file = cluster.work / "request.json"
    request_file.write_text(json.dumps(read(snapshot)))
    request_file.chmod(0o600)
    via_file = cluster.transport(1, "range", None, request_file=request_file)
    assert base64.b64decode(via_file["kvs"][0]["value"]) == b"snapshot-initial"
    request_file.chmod(0o644)
    cluster.transport(1, "range", None, request_file=request_file, ok=False)
    prev = cluster.kv(1, snapshot)
    assert base64.b64decode(prev["value"]) == b"snapshot-initial"
    prev_revision = int(prev["mod_revision"])
    assert int(cluster.kv(2, epoch)["mod_revision"]) == prev_revision
    # Two writers race with the same mod_revision and epoch; one commit only.
    def writer(i):
        return cluster.transport(i, "txn", txn([compare(snapshot, "MOD", prev_revision),
                                                compare(epoch, "VALUE", "writer-one")],
                                               put(snapshot, f"snapshot-{i}"), put(event, f"event-{i}")))
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(writer, [0, 1]))
    assert sum(bool(x.get("succeeded", False)) for x in outcomes) == 1
    current = cluster.kv(2, snapshot)
    commit = int(current["mod_revision"])
    assert commit > prev_revision
    assert int(cluster.kv(1, event)["mod_revision"]) == commit
    winner = base64.b64decode(current["value"]).decode()
    # Read historical event batch from precisely the etcd revision. Opaque bytes
    # and header revisions remain as delivered by real gateway.
    end = PREFIX[:-1] + bytes([PREFIX[-1] + 1])
    watch = cluster.transport(0, "watch", {"create_request": {"key": b64(PREFIX),
                                                              "range_end": b64(end),
                                                              "start_revision": str(commit)}})
    events = [e for r in watch["responses"] for e in r.get("events", [])]
    assert {base64.b64decode(e["kv"]["key"]) for e in events} == {snapshot, event}
    assert all(int(e["kv"]["mod_revision"]) == commit for e in events)
    cluster.ctl([0, 1, 2], "compact", str(commit))
    old = cluster.transport(1, "watch", {"create_request": {"key": b64(PREFIX),
                                                            "range_end": b64(end),
                                                            "start_revision": str(prev_revision)}})
    canceled = [r for r in old["responses"] if r.get("canceled")]
    assert canceled and int(canceled[0]["compact_revision"]) >= commit
    print("PASS real CAS race, atomic snapshot+journal revision, watch replay and compacted cancellation")
    # Kill actual leader, ensure existing acknowledged snapshot remains readable.
    leader = cluster.leader()
    cluster.stop(leader)
    live = list(cluster.procs)
    cluster.healthy(live)
    assert base64.b64decode(cluster.kv(live[0], snapshot)["value"]).decode() == winner
    promoted = cluster.transport(live[0], "txn",
                                 txn([compare(epoch, "VALUE", "writer-one")], put(epoch, "writer-two")))
    assert promoted["succeeded"]
    # Stale writer knows the latest snapshot revision but old epoch is fenced.
    stale = cluster.transport(live[1], "txn",
                              txn([compare(snapshot, "MOD", commit),
                                   compare(epoch, "VALUE", "writer-one")], put(snapshot, "stale")))
    assert not stale.get("succeeded", False)
    new = cluster.transport(live[0], "txn",
                            txn([compare(snapshot, "MOD", commit),
                                 compare(epoch, "VALUE", "writer-two")], put(snapshot, "failover-committed")))
    assert new["succeeded"]
    print("PASS actual leader loss, retained acknowledgement, promoted epoch, stale-writer CAS refusal")
    second = live[0]
    last = live[1]
    # Exact guarded bounded Range expressly requires its own quorum barrier.
    # This local disposable fixture has no auth, so no indirect Authenticate
    # barrier can mask a serializable compare-only request.
    proof={"compare":[compare(epoch,"VALUE","writer-two")],
           "success":[{"request_range":{"key":b64(snapshot),"keys_only":True,"serializable":False,"limit":"1"}}],
           "failure":[]}
    authoritative=cluster.transport(last,"txn",proof)
    assert authoritative["succeeded"] and len(authoritative["responses"])==1
    observed=authoritative["responses"][0]["response_range"]
    assert observed["kvs"][0]["key"]==b64(snapshot) and observed["kvs"][0].get("value","")=="" and int(observed["count"])==1
    assert observed["header"]["revision"]==authoritative["header"]["revision"]==new["header"]["revision"]
    cluster.stop(second)
    # No quorum: neither linearizable read nor exact bounded proof returns stale success.
    cluster.transport(last, "range", read(snapshot), ok=False, timeout=2)
    cluster.transport(last, "txn",proof,ok=False,timeout=2)
    cluster.start(leader)
    cluster.start(second)
    cluster.healthy([0, 1, 2])
    for i in range(3):
        assert base64.b64decode(cluster.kv(i, snapshot)["value"]) == b"failover-committed"
    print("PASS quorum loss rejects linearizable full read and bounded keys-only proof; restarted members retain acknowledged snapshot")


def main():
    os.umask(0o077)
    assert "etcd Version: 3.6.18" in run([TOOLS / "etcd", "--version"]).stdout.decode()
    with tempfile.TemporaryDirectory(prefix="blood-etcd-") as tmp:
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
