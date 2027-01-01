#!/usr/bin/env python3
"""Real Blood HTTPS API persistence and fencing against actual etcd."""
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
helpers = runpy.run_path(str(ROOT / "tests/etcd-live.py"))
Cluster = helpers["Cluster"]
read, txn, compare, put = (helpers[k] for k in ("read", "txn", "compare", "put"))
SNAPSHOT = b"/bloodk8s/api-live/snapshot"
EPOCH = b"/bloodk8s/api-live/writer-epoch"


def private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


class API:
    def __init__(self, work, cluster):
        self.work = work
        self.state = work / "control-plane"
        self.state.mkdir(mode=0o700)
        self.config_path = self.state / "etcd.config.json"
        self.cluster = cluster
        response = cluster.transport(0, "range", read(SNAPSHOT))
        self.config = {"endpoint": cluster.endpoints[0], "ca": str(cluster.ca),
                       "certificate": str(cluster.client), "private_key": str(cluster.key),
                       "gateway": str(ROOT / "adapter/etcd/gateway.py"), "cluster": "api-live",
                       "etcd_cluster_id": str(response["header"]["cluster_id"]), "initialize": True}
        self.write_config()
        self.env = dict(os.environ, BLOODK8S_STATE_DIR=str(self.state),
                        KUBECONFIG=str(work / "kubeconfig"),
                        PATH=str(ROOT / "bin") + ":" + os.environ["PATH"])
        for name in ("BLOODK8S_CRI_ENDPOINT", "BLOODK8S_NETWORK_SYNC"):
            self.env.pop(name, None)
        with (work / "kubeconfig").open("wb") as config:
            subprocess.run(["bash", str(ROOT / "scripts/kubeconfig.sh")], env=self.env,
                           stdout=config, stderr=subprocess.DEVNULL, check=True, timeout=10)
        self.process = None

    def write_config(self):
        private(self.config_path, json.dumps(self.config).encode())

    def start(self, expect=True):
        assert self.process is None
        with (self.work / "server.log").open("ab") as log:
            self.process = subprocess.Popen(
                ["flock", "-n", "-F", str(self.state / "cluster.lock"), "bash",
                 str(ROOT / "scripts/serve-api.sh"), str(ROOT / "bin/bloodk8s"),
                 str(ROOT / "bin/blood-tls")],
                env=self.env, cwd=self.state, stdout=log, stderr=log, start_new_session=True
            )
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            rc = self.process.poll()
            if rc is not None:
                self.process = None
                assert not expect and rc != 0, "API failed to start"
                return
            result = subprocess.run(["curl", "--cacert", str(self.state / "api.crt"),
                                     "--fail", "--silent", "--max-time", "1",
                                     "https://127.0.0.1:6443/healthz"], capture_output=True)
            if result.returncode == 0:
                assert expect, "API unexpectedly accepted invalid remote configuration"
                return
            time.sleep(0.2)
        raise AssertionError("Native API startup timed out")

    def stop(self):
        if self.process is None:
            return
        try:
            self.process.terminate()
        except ProcessLookupError:
            pass
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)
        self.process = None
        # A running gateway child may briefly retain the inherited flock while
        # it exits after its bounded process deadline. Never race a new writer.
        for _ in range(80):
            if subprocess.run(["flock", "-n", str(self.state / "cluster.lock"), "true"]).returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("Previous API did not release cluster lock")

    def kc(self, *args, ok=True):
        result = subprocess.run([os.environ.get("KUBECTL", "kubectl"), "--request-timeout=25s",
                                 f"--cache-dir={self.work / 'cache'}", *args],
                                env=self.env, capture_output=True, timeout=32)
        assert (result.returncode == 0) == ok, (args, result.returncode, result.stderr.decode())
        return result.stdout

    def raw_snapshot(self):
        value = self.cluster.kv(0, SNAPSHOT)
        raw = base64.b64decode(value["value"])
        envelope = json.loads(raw)
        assert envelope["format"] == "bloodk8s-snapshot-v2"
        assert hashlib.sha256(envelope["payload"].encode()).hexdigest() == envelope["sha256"]
        return raw, json.loads(envelope["payload"])

    def assert_no_local(self):
        assert not (self.state / "cluster.json").exists()
        assert not (self.state / "cluster.initialized").exists()
        assert (self.state / "cluster.backend").exists()


def exercise(api):
    api.start()
    api.kc("create", "namespace", "remote-probe")
    api.kc("label", "namespace", "remote-probe", "verified=before")
    first = json.loads(api.kc("get", "namespace", "remote-probe", "-o", "json"))["metadata"]
    raw, state = api.raw_snapshot()
    assert any(r["name"] == "remote-probe" for r in state["records"])
    api.assert_no_local()
    api.stop()
    # A fresh native process reclaims the writer epoch but retains resource
    # identity and logical history from etcd, not from a local snapshot.
    api.start()
    again = json.loads(api.kc("get", "namespace", "remote-probe", "-o", "json"))["metadata"]
    assert first["uid"] == again["uid"] and first["resourceVersion"] == again["resourceVersion"]
    assert again["labels"]["verified"] == "before"
    api.kc("label", "namespace", "remote-probe", "verified=after", "--overwrite")
    updated = json.loads(api.kc("get", "namespace", "remote-probe", "-o", "json"))["metadata"]
    assert int(updated["resourceVersion"]) > int(first["resourceVersion"])
    # Real API watch replays the logical revision from durable remote journal.
    watch = api.kc("get", "--raw", "/api/v1/namespaces?watch=true&resourceVersion=" +
                   first["resourceVersion"] + "&timeoutSeconds=2")
    events = [json.loads(line) for line in watch.splitlines() if line.strip()]
    assert any(e.get("type") == "MODIFIED" and e["object"]["metadata"]["uid"] == first["uid"]
               and e["object"]["metadata"]["labels"]["verified"] == "after" for e in events)
    print("PASS native kubectl CRUD, remote SHA snapshot, restart UID/RV, logical watch replay", flush=True)

    # Another operator epoch fences the still-live API. Compare through
    # actual etcd transaction; stale native writer must neither read nor write.
    old_epoch = api.cluster.kv(0, EPOCH)
    old_value = base64.b64decode(old_epoch["value"]).decode()
    contender = api.cluster.transport(0, "lease-grant", {"TTL":"120"})["ID"]
    takeover = api.cluster.transport(0, "txn", txn([compare(EPOCH, "VALUE", old_value)],
                  {"request_put":{"key":helpers["b64"](EPOCH),"value":helpers["b64"]("a"*64),"lease":contender}}))
    assert takeover["succeeded"]
    before, _ = api.raw_snapshot()
    api.kc("get", "namespace", "remote-probe", ok=False)
    api.kc("create", "namespace", "stale-probe", ok=False)
    assert api.raw_snapshot()[0] == before
    api.stop()
    api.cluster.transport(0,"lease-revoke",{"ID":contender})
    api.start()
    api.kc("get", "namespace", "remote-probe")
    api.kc("get", "namespace", "stale-probe", ok=False)
    print("PASS stale running API fenced by storage epoch; restart recovers authoritative state", flush=True)

    # Inject a lost acknowledgement AFTER a real etcd success, not a mock
    # backend. Only the test-specific snapshot txn loses its response.
    api.stop()
    trigger = api.work / "drop-ack"
    trigger.touch()
    wrapper = api.work / "drop-ack.py"
    wrapper.write_text(f"""
import base64,json,pathlib,subprocess,sys
raw=sys.stdin.buffer.read()
args=json.loads(raw)
result=subprocess.run([sys.executable,{str(ROOT / 'adapter/etcd/gateway.py')!r},*sys.argv[1:]],input=raw,capture_output=True)
trigger=pathlib.Path({str(trigger)!r})
if result.returncode == 0 and trigger.exists():
    for op in args.get('success',[]):
        item=op.get('request_put',{{}})
        if item and base64.b64decode(item['key'])=={SNAPSHOT!r}:
            if b'uncertain-probe' in base64.b64decode(item['value']) and json.loads(result.stdout).get('succeeded'):
                trigger.unlink()
                sys.exit(1)
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
sys.exit(result.returncode)
""")
    wrapper.chmod(0o700)
    api.config["gateway"] = str(wrapper)
    api.write_config()
    api.start()
    api.kc("create", "namespace", "uncertain-probe", ok=False)
    assert not trigger.exists() and (api.state / "etcd.pending").exists()
    _, current = api.raw_snapshot()
    assert any(r["name"] == "uncertain-probe" for r in current["records"])
    api.kc("get", "namespace", "remote-probe", ok=False)
    api.kc("create", "namespace", "blocked-probe", ok=False)
    api.stop()
    api.config["gateway"] = str(ROOT / "adapter/etcd/gateway.py")
    api.write_config()
    api.start()
    api.kc("get", "namespace", "uncertain-probe")
    api.kc("get", "namespace", "blocked-probe", ok=False)
    assert not (api.state / "etcd.pending").exists()
    print("PASS committed lost ACK blocks subsequent API operations until authoritative restart", flush=True)

    # No quorum: real etcd linearizable reads and initialization fail closed.
    api.cluster.stop(1)
    api.cluster.stop(2)
    api.kc("get", "namespace", "remote-probe", ok=False)
    api.assert_no_local()
    api.stop()
    api.cluster.start(1)
    api.cluster.start(2)
    api.cluster.healthy([0, 1, 2])
    # Old process is stopped; after a quorum outage the supervisor could not
    # revoke its lease. Explicit operator-style guarded release before restart.
    subprocess.run(["flock","-n","-F",str(api.state/"cluster.lock"),str(ROOT/"bin/bloodk8s"),
                    "--release-etcd-writer"],cwd=api.state,env=api.env,check=True,timeout=10)
    api.start()
    api.kc("get", "namespace", "uncertain-probe")
    api.stop()
    # Sticky remote backend refuses local fallback if config is lost.
    saved = api.config_path.read_bytes()
    api.config_path.unlink()
    api.start(expect=False)
    api.assert_no_local()
    private(api.config_path, saved)
    print("PASS quorum outage and missing configuration refuse local fallback", flush=True)


def main():
    os.umask(0o077)
    for name in ("bloodk8s", "blood-tls", "blood-cri"):
        assert (ROOT / "bin" / name).is_file(), "Run scripts/build.sh first"
    assert shutil.which(os.environ.get("KUBECTL", "kubectl")), "kubectl required"
    socket_path = Path("/run/bloodk8s/containerd.sock")
    assert not socket_path.exists() and not socket_path.is_symlink(), "Refuse real runtime API-only test"
    for port in (8080, 6443):
        with socket.socket() as s:
            s.settimeout(0.5)
            assert s.connect_ex(("127.0.0.1", port)) != 0, f"API port {port} already in use"
    with tempfile.TemporaryDirectory(prefix="blood-etcd-api-") as tmp:
        work = Path(tmp)
        cluster = Cluster(work)
        api = None
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0, 1, 2])
            api = API(work, cluster)
            exercise(api)
        except BaseException:
            # Only disposable fixture logs, no value/token output on normal path.
            if (work / "server.log").exists():
                print("Native API log (last 15 lines):", file=sys.stderr)
                print("\n".join((work / "server.log").read_text(errors="replace").splitlines()[-15:]), file=sys.stderr)
            raise
        finally:
            if api is not None:
                api.stop()
            cluster.cleanup()


if __name__ == "__main__":
    main()
