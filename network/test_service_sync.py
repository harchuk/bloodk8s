"""Pure rendering tests. Root network E2E lives in tests/e2e."""
from importlib.util import spec_from_file_location, module_from_spec
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import json

spec = spec_from_file_location("sync", Path(__file__).with_name("service-sync.py"))
sync = module_from_spec(spec)
spec.loader.exec_module(sync)


def service(endpoints):
    return {"services": [{"namespace":"default", "name":"nginx", "clusterIP":"10.96.0.10",
                           "ports":[{"protocol":"TCP", "port":80, "endpoints":endpoints}]}]}


class ServiceSyncTest(unittest.TestCase):
    def test_bridge_default_route_owned_by_one_plugin(self):
        # bridge v1.7.1 inserts the gateway route when isDefaultGateway is true.
        # An IPAM route without an explicit gateway causes a second default route.
        conf = json.loads(Path(__file__).with_name("10-bloodk8s.conflist").read_text())
        bridge = conf["plugins"][0]
        self.assertTrue(bridge["isDefaultGateway"])
        self.assertFalse(any(route["dst"] == "0.0.0.0/0"
                             for route in bridge["ipam"].get("routes", [])))

    def test_balanced_multi_endpoint_nat(self):
        data = service([{"ip":"10.244.0.5","port":8080},{"ip":"10.244.0.6","port":8081}])
        rules = sync.render_nat(sync.validate(data))
        self.assertIn("--probability 0.50000000000", rules)
        self.assertIn("--to-destination 10.244.0.5:8080", rules)
        self.assertIn("--to-destination 10.244.0.6:8081", rules)
        self.assertIn("MASQUERADE", rules)
        self.assertIn("--ctorigdst 10.96.0.0/24", rules)
        self.assertIn("-F BLOODK8S-SVC", rules)
        self.assertNotIn("-F PREROUTING", rules)

    def test_no_endpoints(self):
        rules = sync.render_nat(sync.validate(service([])))
        self.assertNotIn("--to-destination", rules)
        self.assertIn("-d 10.96.0.0/24 -j REJECT", sync.render_filter())

    def test_bad_endpoint(self):
        for bad in ["10.244.0.1", "10.244.0.255", "192.168.0.1", "::1"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sync.validate(service([{"ip":bad,"port":8080}]))
        with self.assertRaises(ValueError):
            sync.validate(service([{"ip":"10.244.0.5","port":"80 -j ACCEPT"}]))

    def test_dns_and_atomic_updates(self):
        with TemporaryDirectory() as tmp:
            state = Path(tmp)
            snapshot = sync.validate(service([]))
            sync.atomic_zone(snapshot, state)
            zone = state / "db.cluster.local"
            old = zone.read_text()
            self.assertIn("nginx.default.svc.cluster.local. IN A 10.96.0.10", old)
            sync.atomic_zone(snapshot, state)
            self.assertEqual(old, zone.read_text())
            sync.atomic_zone([], state)
            self.assertNotIn("nginx.default.", zone.read_text())
            self.assertIn("(2 30 10 300 5)", zone.read_text())

    def test_duplicate_cluster_ip(self):
        data = service([])
        data["services"].append(dict(data["services"][0], name="another"))
        with self.assertRaises(ValueError):
            sync.validate(data)


if __name__ == "__main__":
    unittest.main()
