import importlib.util, tempfile, unittest, subprocess
from unittest import mock
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("worker_service",ROOT/"scripts/worker-network-services.py")
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)

class WorkerServicesTest(unittest.TestCase):
    def test_semantic_renewal_ignores_only_lease_fields(self):
        plan={"stateRevision":1,"expiresAt":120,"clusterID":"a","local":{"epoch":"one"},"podBindings":[{"ip":"10.244.7.2"}],"services":[],"headlessServices":[]}
        digest=worker.service.semantic_digest(plan)
        self.assertEqual(worker.service.semantic_digest(dict(plan,stateRevision=2,expiresAt=125)),digest)
        for changed in (dict(plan,clusterID="b"),dict(plan,local={"epoch":"two"}),dict(plan,podBindings=[]),dict(plan,services=[{"name":"web"}]),dict(plan,headlessServices=[{"name":"head"}])):
            self.assertNotEqual(worker.service.semantic_digest(changed),digest)
    def test_failure_diagnostics_never_include_raw_exception_or_plan(self):
        with tempfile.TemporaryDirectory(prefix="worker-diagnostic-") as tmp:
            state=Path(tmp)
            watcher=worker.Supervisor(state,state,state/"plan",state/"binary",lambda:None,[])
            watcher.stage="dns-authority";watcher.attempt_revision=7
            with mock.patch.object(worker.mesh,"durable") as save, mock.patch("builtins.print") as out:
                watcher.report_failure(subprocess.CalledProcessError(1,["secret-argument"],stderr=b"secret-output"))
                record=save.call_args.args[1]
                self.assertEqual(set(record),{"stage","category","stateRevision","observedUnixSeconds"})
                self.assertEqual((record["stage"],record["category"],record["stateRevision"]),("dns-authority","CalledProcessError",7))
                self.assertNotIn("secret",str(out.call_args))
                self.assertNotIn("secret",str(record))
    def test_owned_hook_precedence_requires_exact_narrow_shapes(self):
        mesh=worker.mesh
        mesh_in={"-i":"bloodwg0","-j":mesh.FWD}
        fence={"-o":"blood0","-m":"conntrack","--ctstate":"DNAT","--ctorigdst":"10.96.0.0/24","-j":worker.service.FENCE}
        foreign={"-j":"ACCEPT"}
        self.assertTrue(mesh.leading_hook("filter","FORWARD",["-i","bloodwg0"],mesh.FWD,[fence,mesh_in,foreign]))
        self.assertFalse(mesh.leading_hook("filter","FORWARD",["-i","bloodwg0"],mesh.FWD,[foreign,mesh_in]))
        self.assertFalse(mesh.leading_hook("filter","FORWARD",["-i","bloodwg0"],mesh.FWD,[{"-j":mesh.FWD},mesh_in]))
        self.assertFalse(mesh.narrow_owned_hook("filter","FORWARD",{"-j":worker.DNS_CHAIN}))
        self.assertFalse(mesh.narrow_owned_hook("filter","INPUT",{"-d":"10.244.0.1/32","-p":"udp","-m":"udp","--dport":"53","-j":worker.DNS_CHAIN}))
        self.assertTrue(mesh.narrow_owned_hook("filter","INPUT",{"-d":"10.244.7.1/32","-p":"udp","-m":"udp","--dport":"53","-j":worker.DNS_CHAIN}))
    def test_kernel_cutoff_does_not_extend_lease(self):
        self.assertEqual(worker.service.cutoff(1798800000),"2027-01-01T10:39:59")
        for invalid in (0,True,2**31):
            with self.assertRaises(ValueError):worker.service.cutoff(invalid)
    def test_coredns_corefile_exact_gateway_zone_only(self):
        with tempfile.TemporaryDirectory(prefix="worker-dns-") as tmp:
            data=worker.corefile(Path(tmp),"10.244.7.1")
            self.assertIn("bind 10.244.7.1",data)
            self.assertIn("file "+tmp+"/db.cluster.local cluster.local",data)
            self.assertNotIn("0.0.0.0",data)
            self.assertNotIn("forward",data)
        with self.assertRaises(ValueError):worker.corefile(Path("/tmp/non canonical"),"10.244.7.1")
    def test_dns_name_parser_rejects_loops_and_truncation(self):
        self.assertEqual(worker.name_at(b"\x01a\x00",0),3)
        with self.assertRaises(ValueError):worker.name_at(b"\xc0\x00",0)
        with self.assertRaises(ValueError):worker.name_at(b"\x03a",0)
    def test_stale_pid_record_does_not_signal_unrelated_argv(self):
        with self.assertRaises(ValueError):worker.signal_owned({"pid":999999,"start":"0","argv":["unrelated"]},["coredns"],0)
if __name__=="__main__":unittest.main()
