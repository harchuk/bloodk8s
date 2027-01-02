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
    def test_guarded_close_accepts_only_six_empty_arrays(self):
        closed = {key: [] for key in sync.CLOSED_FIELDS}
        self.assertTrue(sync.exact_guarded_close(closed))
        encoded = json.dumps(closed)
        with self.assertRaisesRegex(ValueError, "duplicate guarded closure JSON member"):
            json.loads(encoded[:-1] + ', "services": []}', object_pairs_hook=sync.unique_closure_object)
        with self.assertRaisesRegex(ValueError, "duplicate guarded closure JSON member"):
            json.loads(encoded[:-1] + ', "services": [{}]}', object_pairs_hook=sync.unique_closure_object)
        for field in sync.CLOSED_FIELDS:
            for bad in ([{}], {}, None, False):
                self.assertFalse(sync.exact_guarded_close(dict(closed, **{field: bad})))
            self.assertFalse(sync.exact_guarded_close({k: v for k, v in closed.items() if k != field}))
        self.assertFalse(sync.exact_guarded_close(dict(closed, other=[])))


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

    def test_headless_dns_has_real_selected_addresses_and_targets_without_nat(self):
        data = service([])
        data["headlessServices"] = [{
            "namespace":"default","name":"peers",
            "addresses":[{"ip":"10.244.0.2","hostname":"peer-0"},{"ip":"10.244.0.3","hostname":""}],
            "srv":[{"ip":"10.244.0.2","hostname":"peer-0","name":"http","protocol":"TCP","port":8080},
                   {"ip":"10.244.0.3","hostname":"","name":"http","protocol":"TCP","port":8081}]
        }]
        normal = sync.validate(data)
        headless = sync.validate_headless(data, normal)
        zone = sync.render_zone(normal, 1, headless)
        self.assertIn("peers.default.svc.cluster.local. IN A 10.244.0.2", zone)
        self.assertIn("peers.default.svc.cluster.local. IN A 10.244.0.3", zone)
        self.assertIn("peer-0.peers.default.svc.cluster.local. IN A 10.244.0.2", zone)
        self.assertIn("_http._tcp.peers.default.svc.cluster.local. IN SRV 0 100 8080 peer-0.peers.default.svc.cluster.local.", zone)
        self.assertIn("_http._tcp.peers.default.svc.cluster.local. IN SRV 0 100 8081 10-244-0-3.peers.default.svc.cluster.local.", zone)
        self.assertNotIn("10.244.0.2:8080", sync.render_nat(normal))
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            sync.atomic_zone(normal, path, headless)
            original = (path/"db.cluster.local").read_text()
            sync.atomic_zone(normal, path, headless)
            self.assertEqual(original, (path/"db.cluster.local").read_text())
            sync.atomic_zone(normal, path, [])
            self.assertNotIn("peers.default", (path/"db.cluster.local").read_text())
            self.assertIn("(2 30 10 300 5)", (path/"db.cluster.local").read_text())

    def test_headless_dns_rejects_injection_unknown_srv_and_duplicate_vip_name(self):
        row = {"namespace":"default","name":"peers",
               "addresses":[{"ip":"10.244.0.2","hostname":"peer-0"}],"srv":[]}
        for mutation in (
            dict(row, name="nginx"),
            dict(row, addresses=[{"ip":"10.244.0.1","hostname":"peer-0"}]),
            dict(row, addresses=[{"ip":"10.244.0.2","hostname":"bad\nrecord"}]),
            dict(row, addresses=row["addresses"]*2),
            dict(row, srv=[{"ip":"10.244.0.3","hostname":"peer-0","name":"http","protocol":"TCP","port":80}]),
            dict(row, srv=[{"ip":"10.244.0.2","hostname":"peer-0","name":"bad port","protocol":"TCP","port":80}]),
        ):
            data = service([])
            data["headlessServices"] = [mutation]
            with self.subTest(row=mutation), self.assertRaises(ValueError):
                sync.validate_headless(data, sync.validate(data))

    def test_ingress_filter_precedes_open_pod_forwarding(self):
        data = service([])
        data["ingressPolicies"] = [
            {"destinationIP":"10.244.0.2", "allow":[
                {"sourceIP":"10.244.0.3", "protocol":"TCP", "port":80},
                {"sourceIP":"10.244.0.4", "protocol":"UDP", "port":53}
            ]},
            {"destinationIP":"10.244.0.9", "allow":[]}
        ]
        rules = sync.render_filter(sync.validate_ingress(data))
        self.assertLess(rules.index("-j BLOODK8S-INGRESS"), rules.index("-i blood0 -s 10.244.0.0/24 -j BLOODK8S-ALLOW"))
        self.assertIn("-A BLOODK8S-INGRESS -d 10.244.0.2/32 -i blood0 -s 10.244.0.3/32 -p tcp --dport 80 -j RETURN", rules)
        self.assertIn("-A BLOODK8S-INGRESS -d 10.244.0.2/32 -i blood0 -s 10.244.0.4/32 -p udp --dport 53 -j RETURN", rules)
        self.assertIn("-A BLOODK8S-INGRESS -d 10.244.0.2/32 -j DROP", rules)
        self.assertIn("-A BLOODK8S-INGRESS -d 10.244.0.9/32 -j DROP", rules)
        self.assertLess(rules.index("--dport 80 -j RETURN"), rules.index("-d 10.244.0.2/32 -j DROP"))
        self.assertNotIn("-A BLOODK8S-INGRESS -d", sync.render_filter())

    def test_egress_filter_precedes_ingress_and_both_return_before_final_accept(self):
        ingress = [("10.244.0.2", [("10.244.0.3", "TCP", 8080)])]
        egress = [("10.244.0.3", [("10.244.0.2", "TCP", 8080)])]
        data = {"knownPodIPs":["10.244.0.2","10.244.0.3"], "podBindings":[], "ingressPolicies":[],
                "egressPolicies":[{"sourceIP":"10.244.0.3","allow":[{"destinationIP":"10.244.0.2","protocol":"TCP","port":8080}]}]}
        self.assertEqual(sync.validate_egress(data, ingress), egress)
        rules = sync.render_filter(ingress, data["knownPodIPs"], egress)
        self.assertLess(rules.index("-j BLOODK8S-EGRESS"), rules.index("-j BLOODK8S-INGRESS"))
        self.assertLess(rules.index("-j BLOODK8S-INGRESS"), rules.index("-o blood0 -d 10.244.0.2/32 -j BLOODK8S-ALLOW"))
        self.assertIn("-A BLOODK8S-EGRESS -s 10.244.0.3/32 -o blood0 -d 10.244.0.2/32 -p tcp --dport 8080 -j RETURN", rules)
        self.assertIn("-A BLOODK8S-EGRESS -s 10.244.0.3/32 -j DROP", rules)
        with self.assertRaises(ValueError):
            sync.validate_egress({"egressPolicies":data["egressPolicies"]}, ingress)
        with self.assertRaises(ValueError):
            sync.validate_known({**data,"knownPodIPs":["10.244.0.3"]}, [], egress)
        self.assertNotIn("ESTABLISHED,RELATED", rules)
        self.assertIn("--ctstate ESTABLISHED -m connmark --mark "+sync.POLICY_MARK+" -j ACCEPT", rules)
        self.assertIn("--ctdir REPLY --ctstate ESTABLISHED -j DROP", rules)
        self.assertIn("--ctdir ORIGINAL --ctstate NEW,ESTABLISHED -j CONNMARK --set-xmark "+sync.POLICY_MARK, rules)

    def test_ingress_transport_refuses_malformed_tuples(self):
        for bad in [
            {"sourceIP":"10.244.0.1","protocol":"TCP","port":80},
            {"sourceIP":"10.244.0.3 -j ACCEPT","protocol":"TCP","port":80},
            {"sourceIP":None,"protocol":None,"port":80},
            {"sourceIP":None,"protocol":"TCP","port":"80"},
            {"sourceIP":None,"protocol":"SCTP","port":80},
            {"sourceIP":None,"protocol":"TCP","port":True},
            {"protocol":"TCP","port":80},
        ]:
            with self.subTest(bad=bad), self.assertRaises((ValueError, TypeError)):
                sync.validate_ingress({"ingressPolicies":[{"destinationIP":"10.244.0.2","allow":[bad]}]})
        with self.assertRaises(ValueError):
            sync.validate_ingress({"ingressPolicies":[{"destinationIP":"10.244.0.2","allow":[]}] * 2})

    def test_managed_ip_quarantine_precedes_conntrack_and_applies_to_host_paths(self):
        data = {"knownPodIPs":["10.244.0.2","10.244.0.3"],"ingressPolicies":[
            {"destinationIP":"10.244.0.2","allow":[{"sourceIP":"10.244.0.3","protocol":"TCP","port":80}]}
        ]}
        ingress = sync.validate_ingress(data)
        known = sync.validate_known(data, ingress)
        rules = sync.render_filter(ingress, known)
        self.assertLess(rules.index("-j BLOODK8S-QSRC"), rules.index("--ctstate ESTABLISHED"))
        self.assertLess(rules.index("-j BLOODK8S-QDST"), rules.index("--ctstate ESTABLISHED"))
        self.assertIn("-A BLOODK8S-INPUT -i blood0 -j BLOODK8S-QSRC", rules)
        self.assertIn("-A BLOODK8S-OUTPUT -o blood0 -d 10.244.0.0/24 -j BLOODK8S-QDST", rules)
        self.assertIn("-A BLOODK8S-QSRC -s 10.244.0.3/32 -j RETURN", rules)
        self.assertIn("-A BLOODK8S-QDST -d 10.244.0.2/32 -j RETURN", rules)
        self.assertIn("-A BLOODK8S-QSRC -j DROP", rules)
        self.assertIn("-A BLOODK8S-QDST -j DROP", rules)
        self.assertNotIn("-A BLOODK8S-QSRC -j DROP", sync.render_filter())
        empty = sync.render_filter((), sync.validate_known({"knownPodIPs":[],"ingressPolicies":[]}, ()))
        self.assertIn("-A BLOODK8S-QSRC -j DROP", empty)
        self.assertIn("-A BLOODK8S-QDST -j DROP", empty)

    def test_managed_ip_plan_rejects_stale_peers_or_destinations(self):
        ingress = [("10.244.0.2", [("10.244.0.3","TCP",80)])]
        for bad in [None, {"10.244.0.2":True}, ["10.244.0.1"], ["10.244.0.2","10.244.0.2"],
                    ["10.244.0.2"], ["10.244.0.3"], [170655746]]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sync.validate_known({"knownPodIPs":bad,"ingressPolicies":[]}, ingress)

    def test_identity_transition_quarantines_same_ip_reused_by_different_sandbox(self):
        old = {"10.244.0.2":("uid-a","sb-a"),"10.244.0.3":("uid-b","sb-b"),
               "10.244.0.4":("uid-c","sb-c")}
        new = {"10.244.0.2":("uid-a","sb-new"),"10.244.0.3":("uid-b","sb-b"),
               "10.244.0.5":("uid-d","sb-d")}
        self.assertEqual(sync.binding_transition(old,new), (["10.244.0.3"],
            ["10.244.0.2","10.244.0.4","10.244.0.5"]))
        self.assertEqual(sync.binding_transition(None,new), ([],sorted(new)))

    def test_identity_plan_cannot_omit_or_duplicate_managed_ip_bindings(self):
        good={"uid":"uid-a","sandboxID":"sb-a","ip":"10.244.0.2"}
        self.assertEqual(sync.validate_bindings({"podBindings":[good]}, ["10.244.0.2"]), {"10.244.0.2":("uid-a","sb-a")})
        for bad in [[], [good,good], [dict(good,ip="10.244.0.3")], [dict(good,sandboxID="")],
                    [good,dict(good,ip="10.244.0.3")]]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sync.validate_bindings({"podBindings":bad}, ["10.244.0.2"])
        with self.assertRaises(ValueError):
            sync.validate_bindings({"podBindings":[good]}, None)

    def test_duplicate_cluster_ip(self):
        data = service([])
        data["services"].append(dict(data["services"][0], name="another"))
        with self.assertRaises(ValueError):
            sync.validate(data)


if __name__ == "__main__":
    unittest.main()
