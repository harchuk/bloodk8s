#!/usr/bin/env python3
"""Real authenticated etcd lease ownership and expiry/CAS fencing fixture."""
import base64
import concurrent.futures
import os
from pathlib import Path
import runpy
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
R = runpy.run_path(str(ROOT / "tests/etcd-rbac-live.py"))
H = runpy.run_path(str(ROOT / "tests/etcd-live.py"))
Cluster = R["Cluster"]
invoke = R["invoke"]
b64, read, txn, compare, put = (H[k] for k in ("b64", "read", "txn", "compare", "put"))
PREFIX = b"/bloodk8s/leased/"
EPOCH, VALUE = PREFIX + b"epoch", PREFIX + b"resource"


def lease_put(key, value, lease):
    return {"request_put": {"key": b64(key), "value": b64(value), "lease": str(lease)}}


def lease_compare(key, lease):
    return {"key": b64(key), "target": "LEASE", "result": "EQUAL", "lease": str(lease)}


def field(value, key):
    assert key in value, (key, sorted(value))
    return int(value[key])


def exercise(cluster):
    R["gateway_client_certificate"](cluster)
    accounts = R["provision"](cluster, {"writer": PREFIX, "other": b"/bloodk8s/other/"})
    def request(i, op, body, actor="writer", ok=True):
        return invoke(cluster, accounts, i, op, body, auth=actor, ok=ok)
    def grant():
        result = request(0, "lease-grant", {"TTL": "5"})
        assert field(result, "TTL") >= 5
        return field(result, "ID")
    leases = [grant(), grant()]
    assert leases[0] != leases[1]
    def claim(i):
        return request(i,"txn",txn([compare(EPOCH,"VERSION",0)],
                                   lease_put(EPOCH,f"writer-{i}",leases[i]))).get("succeeded",False)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        verdicts = list(pool.map(claim, [0, 1]))
    assert sum(bool(v) for v in verdicts) == 1
    winner = verdicts.index(True)
    owner = leases[winner]
    loser = leases[1 - winner]
    request(0, "lease-revoke", {"ID": str(loser)})
    observed = request(1, "range", read(EPOCH))["kvs"][0]
    assert int(observed["lease"]) == owner and base64.b64decode(observed["value"]) == f"writer-{winner}".encode()
    keepalive = request(0, "lease-keepalive", {"ID": str(owner)})
    assert field(keepalive,"ID")==owner and field(keepalive,"TTL")>0
    ttl = request(1,"lease-ttl",{"ID":str(owner),"keys":True})
    assert field(ttl,"TTL")>0 and b64(EPOCH) in ttl.get("keys",[])
    result=request(1,"txn",txn([compare(EPOCH,"VALUE",f"writer-{winner}"),lease_compare(EPOCH,owner)],
                                 put(VALUE,"acknowledged")))
    assert result["succeeded"]
    # The external runtime guard's exact bounded root range forces a
    # quorum-linearizable transaction without storing or fetching values.
    fence = {"compare": [compare(EPOCH, "VALUE", f"writer-{winner}"), lease_compare(EPOCH, owner)],
             "success": [{"request_range":{"key":b64(VALUE),"keys_only":True,"serializable":False,"limit":"1"}}], "failure": []}
    proof=request(2, "txn", fence)
    assert proof["succeeded"] and proof["header"]["revision"]==result["header"]["revision"]
    row=proof["responses"][0]["response_range"]
    assert row["header"]["revision"]==proof["header"]["revision"] and int(row["count"])==1
    assert row["kvs"][0]["key"]==b64(VALUE) and row["kvs"][0].get("value","")==""
    assert request(2, "range", read(VALUE))["kvs"][0]["mod_revision"] == result["header"]["revision"]
    # Scoped foreign account cannot revoke, inspect or renew another prefix lease.
    request(0,"lease-revoke",{"ID":str(owner)},actor="other",ok=False)
    request(0,"lease-ttl",{"ID":str(owner),"keys":True},actor="other",ok=False)
    request(0,"lease-keepalive",{"ID":str(owner)},actor="other",ok=False)
    print("PASS competing real lease CAS, keepalive/TTL, attached epoch, scoped revoke/TTL/renewal denial",flush=True)
    deadline=time.monotonic()+18
    while time.monotonic()<deadline:
        if not request(0,"range",read(EPOCH)).get("kvs"):
            break
        time.sleep(0.4)
    else:
        raise AssertionError("Lease epoch did not expire")
    kept=request(0,"range",read(VALUE))["kvs"][0]
    assert base64.b64decode(kept["value"])==b"acknowledged"
    stale=request(0,"txn",txn([compare(EPOCH,"VALUE",f"writer-{winner}"),lease_compare(EPOCH,owner)],
                                put(VALUE,"stale")))
    assert not stale.get("succeeded",False)
    assert not request(2, "txn", fence).get("succeeded", False)
    replacement=grant()
    assert request(1,"txn",txn([compare(EPOCH,"VERSION",0)],
                                 lease_put(EPOCH,"writer-replacement",replacement)))["succeeded"]
    assert request(1,"txn",txn([compare(EPOCH,"VALUE","writer-replacement"),lease_compare(EPOCH,replacement)],
                                 put(VALUE,"replacement-committed")))["succeeded"]
    request(1,"lease-revoke",{"ID":str(replacement)})
    assert not request(0,"range",read(EPOCH)).get("kvs")
    assert base64.b64decode(request(0,"range",read(VALUE))["kvs"][0]["value"])==b"replacement-committed"
    print("PASS real lease expiry removes epoch only, stale writer fenced, explicit re-acquire/revoke preserves durable data",flush=True)


def main():
    os.umask(0o077)
    temp_parent=Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/etcd-lease-test-tmp"))
    temp_parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with tempfile.TemporaryDirectory(prefix="etcd-lease-",dir=temp_parent) as tmp:
        cluster=Cluster(Path(tmp))
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2])
            exercise(cluster)
        finally:
            cluster.cleanup()


if __name__=="__main__":main()
