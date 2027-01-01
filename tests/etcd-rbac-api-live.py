#!/usr/bin/env python3
"""Actual kubectl API with a real server-scoped etcd auth_file."""
import json
import os
from pathlib import Path
import runpy
import socket
import tempfile

ROOT = Path(__file__).resolve().parents[1]
api_fixture = runpy.run_path(str(ROOT / "tests/etcd-api-live.py"))
rbac_fixture = runpy.run_path(str(ROOT / "tests/etcd-rbac-live.py"))
API = api_fixture["API"]


class ScopedCluster(rbac_fixture["Cluster"]):
    def transport(self, i, op, request, **kwargs):
        return rbac_fixture["invoke"](self, self.accounts, i, op, request,
                                      auth="native-writer", ok=kwargs.get("ok", True))


def main():
    os.umask(0o077)
    runtime = Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink(), "Refuse real runtime"
    for port in (8080, 6443):
        with socket.socket() as s:
            s.settimeout(0.5)
            assert s.connect_ex(("127.0.0.1", port)) != 0, f"API port {port} already in use"
    with tempfile.TemporaryDirectory(prefix="blood-authenticated-api-") as tmp:
        work = Path(tmp)
        cluster = ScopedCluster(work)
        api, denied = None, None
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0, 1, 2])
            rbac_fixture["gateway_client_certificate"](cluster)
            cluster.accounts = rbac_fixture["provision"](cluster, {"native-writer": b"/bloodk8s/api-live/"})
            api = API(work, cluster)
            credentials = str(cluster.accounts["native-writer"][0])
            api.config["auth_file"] = credentials
            api.write_config()
            api.start()
            assert (api.state / "etcd.auth-required").exists()
            api.kc("create", "namespace", "scoped-storage")
            api.kc("label", "namespace", "scoped-storage", "storage=authenticated")
            before = json.loads(api.kc("get", "namespace", "scoped-storage", "-o", "json"))["metadata"]
            assert any(r["name"] == "scoped-storage" for r in api.raw_snapshot()[1]["records"])
            api.assert_no_local()
            api.stop()
            api.config.pop("auth_file")
            api.write_config()
            api.start(expect=False)
            api.assert_no_local()
            api.config["auth_file"] = credentials
            api.write_config()
            api.start()
            after = json.loads(api.kc("get", "namespace", "scoped-storage", "-o", "json"))["metadata"]
            assert before["uid"] == after["uid"] and before["resourceVersion"] == after["resourceVersion"]
            assert after["labels"]["storage"] == "authenticated"
            api.stop()
            # Same scoped credentials cannot initialize a different cluster prefix.
            other = work / "other"
            other.mkdir(mode=0o700)
            denied = API(other, cluster)
            denied.config["cluster"] = "forbidden-prefix"
            denied.config["auth_file"] = credentials
            denied.write_config()
            denied.start(expect=False)
            denied.assert_no_local()
            print("PASS real kubectl with scoped etcd credentials, sticky auth protection, restart and forbidden prefix")
        finally:
            if denied is not None:
                denied.stop()
            if api is not None:
                api.stop()
            cluster.cleanup()


if __name__ == "__main__":
    main()
