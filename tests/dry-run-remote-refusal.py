#!/usr/bin/env python3
"""Actual remote etcd snapshot-v2 / records-v1 refusal, not remote dry-run support."""
import http.client
import json
import os
from pathlib import Path
import runpy
import socket
import ssl
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
API = runpy.run_path(str(ROOT / "tests/etcd-api-live.py"))["API"]
fixtures = runpy.run_path(str(ROOT / "tests/etcd-records-api-live.py"))
Cluster, records = fixtures["Cluster"], fixtures["records"]
CASES = [
    ("/api/v1/namespaces/default/configmaps", {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"dry-refuse"},"data":{"x":"y"}}),
    ("/api/v1/namespaces/default/services", {"apiVersion":"v1","kind":"Service","metadata":{"name":"dry-refuse"},"spec":{"selector":{"app":"x"},"ports":[{"port":80}]}}),
    ("/apis/apps/v1/namespaces/default/deployments", {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"dry-refuse"},"spec":{"replicas":0,"selector":{"matchLabels":{"app":"x"}},"template":{"metadata":{"labels":{"app":"x"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}}}),
]


def main():
    os.umask(0o077)
    runtime=Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080,6443):
        with socket.socket() as s:
            s.settimeout(.5)
            assert s.connect_ex(("127.0.0.1",port))!=0
    for layout in ("snapshot-v2","records-v1"):
        with tempfile.TemporaryDirectory(prefix="blood-dry-remote-") as tmp:
            work=Path(tmp)
            cluster=Cluster(work)
            api=None
            try:
                for i in range(3):
                    cluster.start(i)
                cluster.healthy([0,1,2])
                api=API(work,cluster)
                api.config["storage_format"]=layout
                api.write_config()
                api.start()
                context=ssl.create_default_context(cafile=str(api.state/"api.crt"))
                token=(api.state/"auth.token").read_text().strip()
                def snapshot():
                    return api.raw_snapshot()[0] if layout=="snapshot-v2" else records(cluster)
                # Allow initial actual Node/controller writes to settle;
                # compare durable resource state, not lease TTL metadata.
                before=snapshot()
                for _ in range(10):
                    time.sleep(2.2)
                    current=snapshot()
                    if current==before:
                        break
                    before=current
                else:
                    raise AssertionError("remote fixture resource state never settled")
                for route,obj in CASES:
                    for meth,suffix,media in (("POST","","application/json"),("PATCH","/dry-refuse","application/apply-patch+yaml")):
                        conn=http.client.HTTPSConnection("127.0.0.1",6443,context=context,timeout=12)
                        try:
                            conn.request(meth,route+suffix+"?fieldManager=fixture&dryRun=All",
                                         body=json.dumps(obj).encode(),
                                         headers={"Authorization":"Bearer "+token,"Content-Type":media})
                            response=conn.getresponse()
                            value=json.loads(response.read())
                            assert response.status==400 and value["message"]=="Dry run supported only with local storage", (layout,response.status,value)
                        finally:
                            conn.close()
                assert snapshot()==before and not (api.state/"cluster.json").exists()
                # A genuine normal mutation after the refused preview works.
                api.kc("create","configmap","dry-refuse","--from-literal=x=y")
                live=json.loads(api.kc("get","configmap","dry-refuse","-o","json"))
                assert live["data"]=={"x":"y"} and snapshot()!=before
                print(f"PASS: {layout} real etcd refused unsupported preview without durable state change; actual normal write succeeds")
            finally:
                if api is not None:
                    api.stop()
                cluster.cleanup()


if __name__=="__main__":
    main()
