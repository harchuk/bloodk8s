#!/usr/bin/env python3
"""Native records-v1 etcd API test; all state/etcd members are disposable."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import tempfile

ROOT = Path(__file__).resolve().parents[1]
api_fixture = runpy.run_path(str(ROOT / "tests/etcd-api-live.py"))
helpers = runpy.run_path(str(ROOT / "tests/etcd-live.py"))
API, Cluster = api_fixture["API"], helpers["Cluster"]
b64, txn, compare, put = (helpers[k] for k in ("b64", "txn", "compare", "put"))
BASE = b"/bloodk8s/api-live/"
PREFIX = BASE + b"records-v1/"
OBJECTS = PREFIX + b"objects/"
JOURNAL = PREFIX + b"journal/"
RV = PREFIX + b"revision"
EPOCH = BASE + b"writer-epoch"


def end(prefix):
    return prefix[:-1] + bytes([prefix[-1] + 1])


def compact_json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def envelope(format, value):
    payload = compact_json(value)
    return compact_json({"format": format, "sha256": hashlib.sha256(payload.encode()).hexdigest(),
                         "payload": payload})


def unpack(raw, format):
    value = json.loads(raw)
    assert value["format"] == format
    assert hashlib.sha256(value["payload"].encode()).hexdigest() == value["sha256"]
    return json.loads(value["payload"])


def key_for(kind, ns, name):
    def part(value):
        return base64.urlsafe_b64encode(value.encode()).rstrip(b"=")
    return OBJECTS + b"/".join(map(part, (kind, ns, name)))


def event_key(rev):
    return JOURNAL + f"{rev:020d}".encode()


def prefix_read(cluster, prefix):
    response = cluster.transport(0, "range", {"key": b64(prefix), "range_end": b64(end(prefix))})
    return {base64.b64decode(kv["key"]): (base64.b64decode(kv["value"]), int(kv["mod_revision"]))
            for kv in response.get("kvs", [])}


def records(cluster):
    return prefix_read(cluster, PREFIX)


def fixture_fill_journal(cluster, probe):
    """Prepare a valid synthetic contiguous history offline using real etcd
    transactions. Native API then performs actual compaction; no mocked store."""
    state = records(cluster)
    current = int(state[RV][0])
    old_record = unpack(state[probe][0], "bloodk8s-record-v1")
    assert 0 < current < 2048
    pending = []
    for rv in range(current + 1, 2049):
        updated = copy.deepcopy(old_record)
        updated["value"]["metadata"]["resourceVersion"] = str(rv)
        updated["value"]["metadata"].setdefault("labels", {})["fixture-revision"] = str(rv)
        event = {"revision": rv, "action": "MODIFIED", "record": updated, "previous": old_record}
        pending.append(put(event_key(rv), envelope("bloodk8s-event-v1", event)))
        old_record = updated
        if len(pending) == 64:
            assert cluster.transport(0, "txn", txn([], *pending))["succeeded"]
            pending.clear()
    if pending:
        assert cluster.transport(0, "txn", txn([], *pending))["succeeded"]
    assert cluster.transport(0, "txn", txn([compare(RV, "MOD", state[RV][1])],
                                            put(probe, envelope("bloodk8s-record-v1", old_record)),
                                            put(RV, "2048")))["succeeded"]
    state = records(cluster)
    assert len([k for k in state if k.startswith(JOURNAL)]) == 2048
    assert int(state[RV][0]) == 2048


def exercise(api):
    cluster = api.cluster
    api.config["storage_format"] = "records-v1"
    api.write_config()
    api.start()
    api.kc("create", "namespace", "records-probe")
    first = json.loads(api.kc("get", "namespace", "records-probe", "-o", "json"))["metadata"]
    probe = key_for("namespaces", "", "records-probe")
    unrelated = key_for("namespaces", "", "default")
    state = records(cluster)
    assert state[PREFIX + b"format"][0] == b"bloodk8s-records-v1"
    unchanged = state[unrelated]
    initial_rv = int(first["resourceVersion"])
    assert unpack(state[probe][0], "bloodk8s-record-v1")["value"]["metadata"]["uid"] == first["uid"]
    api.kc("label", "namespace", "records-probe", "verified=after")
    after = json.loads(api.kc("get", "namespace", "records-probe", "-o", "json"))["metadata"]
    next_rv = int(after["resourceVersion"])
    state = records(cluster)
    assert next_rv > initial_rv
    assert state[unrelated] == unchanged, "Unrelated record rewritten"
    assert state[probe][1] == state[event_key(next_rv)][1] == state[RV][1]
    event = unpack(state[event_key(next_rv)][0], "bloodk8s-event-v1")
    assert event["previous"]["value"]["metadata"]["resourceVersion"] == first["resourceVersion"]
    assert event["record"]["value"]["metadata"]["uid"] == first["uid"]
    watch = api.kc("get", "--raw", "/api/v1/namespaces?watch=true&resourceVersion=" +
                   first["resourceVersion"] + "&timeoutSeconds=2")
    assert any(json.loads(line).get("type") == "MODIFIED" and
               json.loads(line)["object"]["metadata"]["uid"] == first["uid"]
               for line in watch.splitlines() if line)
    assert not cluster.transport(0, "range", {"key": b64(BASE + b"snapshot")}).get("kvs")
    api.assert_no_local()
    api.stop()
    api.start()
    persisted = json.loads(api.kc("get", "namespace", "records-probe", "-o", "json"))["metadata"]
    assert persisted["uid"] == after["uid"] and persisted["resourceVersion"] == after["resourceVersion"]
    print("PASS native per-record CRUD/watch/restart; unrelated object untouched; RV/object/journal one CAS", flush=True)

    old = base64.b64decode(cluster.kv(0, EPOCH)["value"]).decode()
    contender=cluster.transport(0,"lease-grant",{"TTL":"120"})["ID"]
    assert cluster.transport(0,"txn",txn([compare(EPOCH,"VALUE",old)],
               {"request_put":{"key":b64(EPOCH),"value":b64("a"*64),"lease":contender}}))["succeeded"]
    before = records(cluster)
    api.kc("create", "namespace", "stale-record", ok=False)
    api.kc("get", "namespace", "records-probe", ok=False)
    assert records(cluster) == before
    api.stop()
    cluster.transport(0,"lease-revoke",{"ID":contender})
    # Explicit format marker forbids changing records to snapshot backend.
    api.config["storage_format"] = "snapshot-v2"
    api.write_config()
    api.start(expect=False)
    api.config["storage_format"] = "records-v1"
    api.write_config()
    other = api.work / "wrong-layout"
    other.mkdir(mode=0o700)
    foreign = API(other, cluster)
    try:
        foreign.config["storage_format"] = "snapshot-v2"
        foreign.config["initialize"] = False
        foreign.write_config()
        foreign.start(expect=False)
        foreign.assert_no_local()
    finally:
        foreign.stop()
    assert not cluster.transport(0, "range", {"key": b64(BASE + b"snapshot")}).get("kvs")
    print("PASS stale writer fenced, distinct local/remote format prevents conversion/fallback", flush=True)


def exercise_compaction(api):
    # Independent fresh fixture avoids carrying a stopped daemon/runtime state
    # across the expensive journal boundary test. All records/events are valid
    # synthetic API objects imported through real etcd transactions while the
    # control plane is offline. Native startup adds the missing Node and then
    # native DELETE crosses the second compaction boundary.
    cluster = api.cluster
    # Durable records can outlive an expired ownership lease; seed no epoch.
    ops = [put(PREFIX + b"format", "bloodk8s-records-v1"), put(RV, "5")]
    # Intentionally seed the legacy Namespace shape: startup must normalize
    # the immutable kubernetes.io/metadata.name label before creating its Node.
    legacy_names = ("default", "kube-system", "kube-public", "kube-node-lease", "records-probe")
    for revision, name in enumerate(legacy_names, 1):
        record = {"kind": "namespaces", "namespace_": "", "name": name,
                  "value": {"apiVersion": "v1", "kind": "Namespace",
                            "metadata": {"name": name, "uid": f"bloodk8s-{revision}",
                                         "resourceVersion": str(revision)},
                            "status": {"phase": "Active"}}}
        event = {"revision": revision, "action": "ADDED", "record": record, "previous": None}
        ops.extend([put(key_for("namespaces", "", name), envelope("bloodk8s-record-v1", record)),
                    put(event_key(revision), envelope("bloodk8s-event-v1", event))])
    assert cluster.transport(0, "txn", txn([], *ops))["succeeded"]
    probe = key_for("namespaces", "", "records-probe")
    fixture_fill_journal(cluster, probe)
    api.config["storage_format"] = "records-v1"
    api.config["initialize"] = False
    api.write_config()
    api.start()
    state = records(cluster)
    # Exactly one native MODIFIED per legacy Namespace, then the builtin
    # retained local StorageClass ADDED and the native Node ADDED. Each
    # transaction advances RV by one and compacts exactly one oldest event.
    startup = 2048 + len(legacy_names) + 2
    assert int(state[RV][0]) == startup, (int(state[RV][0]), startup)
    journal = {k for k in state if k.startswith(JOURNAL)}
    assert journal == {event_key(r) for r in range(startup - 2048 + 1, startup + 1)}
    migrated = set()
    for revision in range(2049, startup - 1):
        event = unpack(state[event_key(revision)][0], "bloodk8s-event-v1")
        record = event["record"]
        prior = event["previous"]
        name = record["name"]
        assert event["action"] == "MODIFIED" and record["kind"] == "namespaces"
        assert name in legacy_names and name not in migrated
        migrated.add(name)
        old_meta = prior["value"]["metadata"]
        new_meta = record["value"]["metadata"]
        assert prior["name"] == name and old_meta["uid"] == new_meta["uid"]
        assert int(new_meta["resourceVersion"]) == revision > int(old_meta["resourceVersion"])
        assert "kubernetes.io/metadata.name" not in old_meta.get("labels", {})
        assert new_meta["labels"]["kubernetes.io/metadata.name"] == name
        key = key_for("namespaces", "", name)
        assert unpack(state[key][0], "bloodk8s-record-v1") == record
        assert state[key][1] == state[event_key(revision)][1]
    assert migrated == set(legacy_names)
    storage = unpack(state[event_key(startup - 1)][0], "bloodk8s-event-v1")
    storage_record = storage["record"]
    assert storage["action"] == "ADDED" and storage_record["kind"] == "storageclasses"
    assert storage_record["name"] == "bloodk8s-local" and storage_record["namespace_"] == ""
    assert storage_record["value"]["provisioner"] == "bloodk8s.io/local"
    assert storage_record["value"]["reclaimPolicy"] == "Retain"
    storage_key = key_for("storageclasses", "", "bloodk8s-local")
    assert state[storage_key][1] == state[event_key(startup - 1)][1]
    assert unpack(state[storage_key][0], "bloodk8s-record-v1") == storage_record
    added = unpack(state[event_key(startup)][0], "bloodk8s-event-v1")
    assert added["action"] == "ADDED" and added["record"]["kind"] == "nodes"
    assert added["record"]["name"] == "bloodk8s"
    node = key_for("nodes", "", "bloodk8s")
    assert state[RV][1] == state[event_key(startup)][1] == state[node][1]
    assert unpack(state[node][0], "bloodk8s-record-v1") == added["record"]
    api.kc("delete", "--raw", "/api/v1/namespaces/records-probe")
    state = records(cluster)
    deleted_rv = startup + 1
    assert int(state[RV][0]) == deleted_rv and probe not in state
    assert {k for k in state if k.startswith(JOURNAL)} == {
        event_key(r) for r in range(deleted_rv - 2048 + 1, deleted_rv + 1)}
    assert state[RV][1] == state[event_key(deleted_rv)][1]
    deleted = unpack(state[event_key(deleted_rv)][0], "bloodk8s-event-v1")
    assert deleted["action"] == "DELETED" and deleted["previous"]["value"]["metadata"]["uid"] == "bloodk8s-5"
    print("PASS legacy Namespace normalization + builtin StorageClass and native Node create + DELETE exact atomic compaction at 2048-event boundary", flush=True)


def main():
    os.umask(0o077)
    runtime = Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080, 6443):
        with socket.socket() as sock:
            sock.settimeout(0.5)
            assert sock.connect_ex(("127.0.0.1", port)) != 0, f"API port {port} already in use"
    # Large retained-history fixtures should use disk rather than tmpfs.
    temp_parent = Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",
                                     ROOT / ".deps/etcd-records-test-tmp"))
    temp_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    for scenario in (exercise, exercise_compaction):
        with tempfile.TemporaryDirectory(prefix="blood-etcd-records-", dir=temp_parent) as tmp:
            work = Path(tmp)
            cluster = Cluster(work)
            api = None
            try:
                for i in range(3):
                    cluster.start(i)
                cluster.healthy([0, 1, 2])
                api = API(work, cluster)
                scenario(api)
            except BaseException:
                if (work / "server.log").exists():
                    print("\n".join((work / "server.log").read_text(errors="replace").splitlines()[-15:]))
                raise
            finally:
                if api is not None:
                    api.stop()
                cluster.cleanup()


if __name__ == "__main__":
    main()
