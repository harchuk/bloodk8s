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

    def test_untrusted_urls_and_operations_are_rejected_before_io(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"worker.json"
            raw={"nodeName":"worker-a","caFile":"/missing","certFile":"/missing","keyFile":"/missing","maxPods":10}
            for endpoint in ("http://example.com","https://user@example.com","https://example.com/path","https://example.com?x=1","https://example.com#x","https://example.com:0","https://example.com:99999","https://example.com%2f"):
                p.write_text(json.dumps({**raw,"endpoint":endpoint}));p.chmod(0o600)
                with self.assertRaises(ValueError):m.load_config(str(p))
            with self.assertRaises(ValueError):m.request(str(p),"../arbitrary",b"")

if __name__=="__main__":unittest.main()
