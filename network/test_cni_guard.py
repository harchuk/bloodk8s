"""Pure configuration/identity parser tests; no privileged claims."""
import importlib.machinery
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

loader = importlib.machinery.SourceFileLoader("guard", str(Path(__file__).with_name("bloodk8s-guard")))
spec = importlib.util.spec_from_loader(loader.name, loader)
guard = importlib.util.module_from_spec(spec)
sys.modules[loader.name] = guard
loader.exec_module(guard)


def config():
    return {"cniVersion":"1.0.0", "name":"bloodk8s", "type":"bloodk8s-guard",
            "prevResult":{"interfaces":[{"name":"blood0","mac":"02:aa:bb:cc:dd:ee"},
                                        {"name":"veth1","mac":"02:aa:bb:cc:dd:01"},
                                        {"name":"eth0","mac":"02:aa:bb:cc:dd:02","sandbox":"/run/netns/pod1"}],
                          "ips":[{"interface":2,"address":"10.244.0.2/24","gateway":"10.244.0.1"}]}}


class GuardTest(unittest.TestCase):
    def test_exact_cni_shape(self):
        _, host, host_mac, ip, mac = guard.parse_previous(config(), "/run/netns/pod1", "eth0")
        self.assertEqual((host,host_mac,ip,mac), ("veth1","02:aa:bb:cc:dd:01","10.244.0.2","02:aa:bb:cc:dd:02"))

    def test_inconsistent_cni_identity_refused(self):
        for k,v in [("interface",1),("interface",True),("gateway","10.244.0.9"),
                    ("address","10.244.0.1/24"),("address","10.244.0.2/16"),("address","fd00::2/64")]:
            with self.subTest(k=k,v=v):
                c=config(); c["prevResult"]["ips"][0][k]=v
                with self.assertRaises(ValueError):
                    guard.parse_previous(c, "/run/netns/pod1", "eth0")
        for netns,interface in [("/run/netns/other","eth0"),("/run/netns/pod1","eth1")]:
            with self.assertRaises(ValueError):
                guard.parse_previous(config(),netns,interface)

    def test_dynamic_cidr_requires_complete_exact_assignment(self):
        c=config()
        c["podCIDR"]="10.244.7.0/24"
        c["meshAssignment"]={"receipt":"/private/receipt.json","clusterID":"c"*64,"nodeUID":"uid-seven","epoch":"e"*64,"minimumGeneration":7}
        c["prevResult"]["ips"][0].update(address="10.244.7.2/24",gateway="10.244.7.1")
        self.assertEqual(guard.parse_previous(c,"/run/netns/pod1","eth0")[3],"10.244.7.2")
        self.assertEqual(guard.scope_identity(guard.config_scope(c)),("10.244.7.0/24",("c"*64,"uid-seven","e"*64)))
        for bad in ("10.244.0.0/24","10.244.255.0/24","10.244.8.0/24","10.244.7.0/25","10.96.0.0/24"):
            altered=dict(c,podCIDR=bad)
            with self.subTest(bad=bad),self.assertRaises(ValueError):guard.parse_previous(altered,"/run/netns/pod1","eth0")
        with self.assertRaises(ValueError):guard.config_scope({"podCIDR":"10.244.7.0/24"})

    def test_rule_specs_drop_first_and_match_exact_mac_ip_arp(self):
        b=guard.Binding("veth1",10,"eth0",2,"/run/netns/pod1",4,"10.244.0.2","02:aa:bb:cc:dd:02")
        specs=guard.filter_specs(b)
        self.assertEqual(specs["ingress"][0],(100,"all","matchall",[],"drop"))
        self.assertEqual(specs["egress"][0],(100,"all","matchall",[],"drop"))
        self.assertEqual(specs["ingress"][1][3],["src_mac",b.mac,"src_ip",b.ip+"/32"])
        self.assertEqual(specs["ingress"][2][3],["src_mac",b.mac,"arp_sha",b.mac,"arp_sip",b.ip+"/32"])
        self.assertNotIn("ipv6",[r[1] for r in specs["egress"]])

    def test_receipt_filename_rejects_path_escape(self):
        self.assertEqual(guard.receipt_filename("cni-sandbox-abc"),"cni-sandbox-abc.json")
        for bad in [".","..","../escape","/tmp/file","a/b","x\n",""]:
            with self.assertRaises(ValueError):
                guard.receipt_filename(bad)

    def test_reciprocal_veth_diagnostics_are_fail_closed_and_bounded(self):
        host = {"master":"blood0", "link_index":2, "link_netnsid":0, "address":"02:aa:bb:cc:dd:01"}
        pod = {"link_index":10}
        def check(host_, pod_):
            return guard.reciprocal_veth_mismatches(host_, pod_, 10, 2, 0, host["address"])
        self.assertEqual(check(host, pod), []) # namespace id zero is valid
        cases = [("master", "not-our-private-link", "bridge-master-mismatch"),
                 ("link_index", 3, "host-peer-index-mismatch"),
                 ("link_index", True, "host-peer-index-invalid"),
                 ("link_index", "2", "host-peer-index-invalid"),
                 ("link_netnsid", 1, "host-peer-namespace-id-mismatch"),
                 ("link_netnsid", False, "host-peer-namespace-id-invalid"),
                 ("link_netnsid", -1, "host-peer-namespace-id-invalid"),
                 ("address", "private-mac", "host-mac-mismatch")]
        for key, value, expected in cases:
            with self.subTest(key=key, expected=expected):
                self.assertEqual(check(dict(host, **{key:value}), pod), [expected])
        self.assertEqual(check(host, {"link_index":11}), ["pod-peer-index-mismatch"])
        self.assertEqual(check(host, {"link_index":True}), ["pod-peer-index-invalid"])
        self.assertEqual(check(host, {"link":"private-peer-name"}), ["pod-peer-index-missing-name-present"])
        self.assertEqual(check({"link":"private-host-name"}, {}), ["bridge-master-missing", "host-peer-index-missing-name-present", "pod-peer-index-missing", "host-peer-namespace-id-missing", "host-mac-missing"])
        self.assertNotIn("private", ",".join(check({"link":"private-host-name"}, {"link":"private-peer-name"})))

    def test_netns_reply_validation(self):
        payload=struct.pack("=B3xHHi",0,8,1,7)
        reply=struct.pack("=IHHII",16+len(payload),88,0,9,0)+payload
        self.assertEqual(guard.parse_nsid_reply(reply,9),7)
        for bad,seq in [(reply[:-1],9),(reply,10),(reply[:24]+struct.pack("=i",-1),9)]:
            with self.assertRaises(ValueError):
                guard.parse_nsid_reply(bad,seq)


if __name__=="__main__":
    unittest.main()
