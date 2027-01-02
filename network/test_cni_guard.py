"""Pure configuration/identity parser tests; no privileged claims."""
import importlib.machinery
import importlib.util
import struct
import os
import stat
from types import SimpleNamespace
import sys
import unittest
from unittest import mock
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

    def test_only_add_pre_pin_canonical_host_mac_drift_is_repairable(self):
        expected="02:aa:bb:cc:dd:01"
        host={"master":"blood0","link_index":2,"link_netnsid":0,"address":"02:aa:bb:cc:dd:09"}
        pod={"link_index":10}
        check=lambda h,p,allow:guard.binding_mismatches(h,p,10,2,0,expected,allow)
        self.assertEqual(check(host,pod,False),["host-mac-mismatch"])
        self.assertEqual(check(host,pod,True),[])
        for field,value,reason in (("master","foreign","bridge-master-mismatch"),("link_index",3,"host-peer-index-mismatch"),("link_netnsid",1,"host-peer-namespace-id-mismatch")):
            self.assertEqual(check(dict(host,**{field:value}),pod,True),[reason])
        self.assertEqual(check(host,{"link_index":11},True),["pod-peer-index-mismatch"])
        for mac in ("malformed","01:aa:bb:cc:dd:01","00:00:00:00:00:00",None):
            self.assertEqual(check(dict(host,address=mac),pod,True),["host-mac-invalid"])
        missing=dict(host);del missing['address']
        self.assertEqual(check(missing,pod,True),["host-mac-missing"])

    def test_netlink_mac_pin_is_exact_index_and_one_address_attribute(self):
        request=guard.mac_set_request(19,"02:aa:bb:cc:dd:01",7)
        self.assertEqual(struct.unpack_from("=IHHII",request), (len(request),19,5,7,0))
        self.assertEqual(struct.unpack_from("=BBHiII",request,16),(0,0,0,19,0,0))
        self.assertEqual(struct.unpack_from("=HH",request,32),(10,1))
        self.assertEqual(request[36:],bytes.fromhex("02aabbccdd010000"))
        good=struct.pack("=IHHIIi",20,2,0,7,0,0)
        guard.parse_mac_set_ack(good,7)
        for bad,seq in ((good[:-1],7),(good,8),(struct.pack("=IHHIIi",20,2,0,7,0,-1),7),(struct.pack("=IHHIIi",20,16,0,7,0,0),7)):
            with self.assertRaises(ValueError):guard.parse_mac_set_ack(bad,seq)
        for idx in (0,-1,True,"19",1<<31):
            with self.assertRaises(ValueError):guard.mac_set_request(idx,"02:aa:bb:cc:dd:01")
        for mac in ("01:aa:bb:cc:dd:01","00:00:00:00:00:00","invalid"):
            with self.assertRaises(ValueError):guard.mac_set_request(19,mac)

    def test_add_pin_only_after_repeated_same_binding_and_strict_post_proof(self):
        binding=guard.Binding("veth1",10,"eth0",2,"/run/netns/pod1",4,"10.244.0.2","02:aa:bb:cc:dd:02")
        swapped=guard.Binding("veth1",11,"eth0",2,"/run/netns/pod1",4,"10.244.0.2","02:aa:bb:cc:dd:02")
        expected="02:aa:bb:cc:dd:01"
        previous={"cniVersion":"1.0.0"}
        with mock.patch.object(guard,'observe_binding',side_effect=[(previous,binding,expected),(previous,binding,expected),(previous,binding,expected)]) as observe, mock.patch.object(guard,'wait_owned_veth_udev') as wait, mock.patch.object(guard,'pin_host_mac') as pin, mock.patch.object(guard,'verify_explicit_host_mac') as verify, mock.patch.object(guard,'verify_namespace_path'):
            self.assertEqual(guard.prepare_add_binding(config(),binding.netns,binding.container,17),(previous,binding))
            self.assertTrue(observe.call_args_list[0].kwargs['allow_add_mac_drift'])
            self.assertTrue(observe.call_args_list[1].kwargs['allow_add_mac_drift'])
            self.assertFalse(observe.call_args_list[2].kwargs.get('allow_add_mac_drift',False))
            wait.assert_called_once_with(binding.host);pin.assert_called_once_with(binding.host_index,expected);verify.assert_called_once_with(binding)
        with mock.patch.object(guard,'observe_binding',side_effect=[(previous,binding,expected),(previous,swapped,expected)]), mock.patch.object(guard,'wait_owned_veth_udev'), mock.patch.object(guard,'pin_host_mac') as pin:
            with self.assertRaises(ValueError):guard.prepare_add_binding(config(),binding.netns,binding.container,17)
            pin.assert_not_called()
        with mock.patch.object(guard,'observe_binding',side_effect=ValueError('wrong Pod MAC')), mock.patch.object(guard,'wait_owned_veth_udev') as wait, mock.patch.object(guard,'pin_host_mac') as pin:
            with self.assertRaises(ValueError):guard.prepare_add_binding(config(),binding.netns,binding.container,17)
            wait.assert_not_called();pin.assert_not_called()

    def test_udev_wait_is_exact_device_and_skips_private_netns(self):
        with mock.patch.object(guard,'namespace_inode',side_effect=[(1,10),(1,20)]), mock.patch.object(guard.subprocess,'run') as call:
            guard.wait_owned_veth_udev('veth1');call.assert_not_called()
        with mock.patch.object(guard,'namespace_inode',return_value=(1,10)), mock.patch.object(guard.os.path,'exists',return_value=True), mock.patch.object(guard.shutil,'which',return_value='/usr/bin/udevadm'), mock.patch.object(guard.subprocess,'run',side_effect=[mock.Mock(returncode=0),mock.Mock(returncode=0)]) as call:
            guard.wait_owned_veth_udev('veth1')
            self.assertEqual(call.call_args_list[0].args[0],['/usr/bin/udevadm','control','--ping','--timeout=1'])
            self.assertEqual(call.call_args_list[1].args[0],['/usr/bin/udevadm','wait','--timeout=2','/sys/class/net/veth1'])
            self.assertEqual(call.call_args_list[1].kwargs['timeout'],3)
            self.assertNotIn('--settle',call.call_args_list[1].args[0])
        with mock.patch.object(guard,'namespace_inode',return_value=(1,10)), mock.patch.object(guard.os.path,'exists',return_value=True), mock.patch.object(guard.shutil,'which',return_value='/usr/bin/udevadm'), mock.patch.object(guard.subprocess,'run',side_effect=[mock.Mock(returncode=0),guard.subprocess.TimeoutExpired('fixture',3)]):
            with self.assertRaisesRegex(ValueError,'device initialization unavailable'):guard.wait_owned_veth_udev('veth1')

    def test_durable_ipam_is_only_explicit_fixed_local_configuration(self):
        c=config()
        self.assertFalse(guard.durable_local_ipam(c))
        c.update(stateDir=guard.LOCAL_RECEIPTS,durableIPAM=True)
        self.assertTrue(guard.durable_local_ipam(c))
        for patch in ({"stateDir":"/tmp/not-local"},{"durableIPAM":False},
                      {"durableIPAM":1},{"name":"other"},{"podCIDR":"10.244.7.0/24"}):
            with self.subTest(patch=patch),self.assertRaises(ValueError):
                guard.durable_local_ipam(dict(c,**patch))

    def test_durable_ipam_fsync_order_and_exact_file_owner(self):
        c=dict(config(),stateDir=guard.LOCAL_RECEIPTS,durableIPAM=True)
        binding=guard.Binding("veth1",10,"eth0",2,"/run/netns/pod1",4,"10.244.0.2","02:aa:bb:cc:dd:02")
        sid="a"*64
        expected=(sid+"\r\neth0").encode("ascii")
        directory=lambda fd:SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0,st_gid=0,st_dev=1,st_ino=fd)
        lock=SimpleNamespace(st_mode=stat.S_IFREG|0o644,st_uid=0,st_gid=0,st_nlink=1,st_size=0,st_dev=1,st_ino=17)
        entry=SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0,st_gid=0,st_nlink=1,st_size=len(expected),st_dev=1,st_ino=18)
        def check(raw=expected,info=entry,fail=False):
            with mock.patch.object(guard.os,"open",side_effect=list(range(10,19))) as opened,                  mock.patch.object(guard.os,"fstat",side_effect=[directory(fd) for fd in range(10,17)]+[lock,info]),                  mock.patch.object(guard.os,"read",return_value=raw),                  mock.patch.object(guard.os,"stat",side_effect=[lock,info,lock]) as path_stat,                  mock.patch.object(guard.os,"fsync",side_effect=OSError("fixture only") if fail else None) as sync,                  mock.patch.object(guard.os,"close") as close, mock.patch.object(guard.fcntl,"flock") as flock:
                def publish_check():
                    self.assertEqual([x.args[0] for x in sync.call_args_list],[18,16,15,14,13,12])
                    self.assertEqual(path_stat.call_count,3)
                    close.assert_not_called() # exact flock still held
                publish=mock.Mock(side_effect=publish_check)
                if raw != expected or info != entry or fail:
                    with self.assertRaises((ValueError,OSError)):guard.sync_local_ipam(c,sid,binding,publish)
                    self.assertEqual(sync.call_count,1 if fail else 0)
                    publish.assert_not_called()
                else:
                    guard.sync_local_ipam(c,sid,binding,publish)
                    publish.assert_called_once_with()
                self.assertEqual([x.args[0] for x in opened.call_args_list],["/",*guard.LOCAL_IPAM_PARTS,"lock",binding.ip])
                self.assertTrue(all(x.args[1]&os.O_NOFOLLOW for x in opened.call_args_list))
                self.assertEqual(flock.call_args.args,(17,guard.fcntl.LOCK_EX|guard.fcntl.LOCK_NB))
                self.assertEqual([x.args[0] for x in close.call_args_list],[18,17,16,15,14,13,12,11,10])
        check()
        check(raw=b"b"*64+b"\r\neth0")
        check(raw=b"")
        check(raw=sid.encode()+b"\r\neth1")
        for changes in ({"st_nlink":2},{"st_mode":stat.S_IFREG|0o644},{"st_uid":1000},{"st_size":0}):
            check(info=SimpleNamespace(**(vars(entry)|changes)))
        check(fail=True)

    def test_durable_ipam_never_touches_unconfigured_or_invalid_scope(self):
        binding=guard.Binding("veth1",10,"eth0",2,"/run/netns/pod1",4,"10.244.0.2","02:aa:bb:cc:dd:02")
        with mock.patch.object(guard.os,"open") as opened:
            guard.sync_local_ipam(config(),"a"*64,binding)
            for sid,ip,ifname in [("../foreign","10.244.0.2","eth0"),("a"*64,"10.244.1.2","eth0"),
                                 ("a"*64,"10.244.0.1","eth0"),("a"*64,"10.244.0.2","eth1")]:
                with self.assertRaises(ValueError):
                    guard.sync_local_ipam(dict(config(),stateDir=guard.LOCAL_RECEIPTS,durableIPAM=True),sid,
                        guard.Binding(binding.host,binding.host_index,ifname,binding.container_index,
                                      binding.netns,binding.netnsid,ip,binding.mac))
            opened.assert_not_called()

    def test_netns_reply_validation(self):
        payload=struct.pack("=B3xHHi",0,8,1,7)
        reply=struct.pack("=IHHII",16+len(payload),88,0,9,0)+payload
        self.assertEqual(guard.parse_nsid_reply(reply,9),7)
        for bad,seq in [(reply[:-1],9),(reply,10),(reply[:24]+struct.pack("=i",-1),9)]:
            with self.assertRaises(ValueError):
                guard.parse_nsid_reply(bad,seq)


if __name__=="__main__":
    unittest.main()
