import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("worker_transport",Path(__file__).parents[1]/"scripts/worker-transport.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class WorkerTransportTest(unittest.TestCase):
    def test_private_config_paths_and_duplicate_fields_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p=root/"worker.json";p.write_text("{}");p.chmod(0o600)
            self.assertEqual(m.owned_file(str(p),True),p)
            p.chmod(0o644)
            with self.assertRaises(ValueError):m.owned_file(str(p),True)
            p.chmod(0o600)
            alias=root/"alias";alias.symlink_to(p)
            with self.assertRaises(ValueError):m.owned_file(str(alias),True)
            with self.assertRaises(ValueError):json.loads('{"nodeName":"a","nodeName":"b"}',object_pairs_hook=m.unique)
            with self.assertRaises(ValueError):m.owned_file("relative",True)

    def test_runtime_paths_only_exact_epoch_and_uid_resource_version(self):
        epoch="a"*64
        fields={"epoch":epoch,"namespace":"default","pod":"app","uid":"bloodk8s-3","rv":"4"}
        self.assertEqual(m.path_for("worker-a","workloads",{"epoch":epoch}),f"/internal/v1/nodes/worker-a/session/{epoch}/workloads")
        self.assertEqual(m.path_for("worker-a","runtime-spec",fields),f"/internal/v1/nodes/worker-a/session/{epoch}/workloads/default/app/runtime-spec/bloodk8s-3/4")
        for k,v in [("epoch","old"),("namespace","../../"),("pod","app/secret"),("uid","bloodk8s-0"),("rv","0"),("pod","a%2fb")]:
            with self.assertRaises(ValueError):m.path_for("worker-a","runtime-spec",{**fields,k:v})
        with self.assertRaises(ValueError):m.path_for("worker-a","workloads",{"epoch":epoch,"rawPath":"/api/v1/secrets"})

    def test_untrusted_urls_and_operations_are_rejected_before_io(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"worker.json"
            raw={"nodeName":"worker-a","caFile":"/missing","certFile":"/missing","keyFile":"/missing","maxPods":10}
            for endpoint in ("http://example.com","https://user@example.com","https://example.com/path","https://example.com?x=1","https://example.com#x","https://example.com:0","https://example.com:99999","https://example.com%2f"):
                p.write_text(json.dumps({**raw,"endpoint":endpoint}));p.chmod(0o600)
                with self.assertRaises(ValueError):m.load_config(str(p))
            with self.assertRaises(ValueError):m.request(str(p),"../arbitrary",b"")

if __name__=="__main__":unittest.main()
