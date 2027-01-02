import importlib.util
from pathlib import Path
import unittest
import json,os,tempfile,copy
from unittest import mock
spec=importlib.util.spec_from_file_location("worker_lease",Path(__file__).parents[1]/"scripts/worker-lease.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class LeaseTest(unittest.TestCase):
    def test_diagnostic_never_prints_private_state_and_does_not_block_cleanup(self):
        value={"phase":"active","deadline":m.now()+m.SECOND,"token":"a"*64,"digest":"b"*64}
        with mock.patch.dict(os.environ,{"BLOODK8S_WORKER_DIAGNOSTICS":"1"}), mock.patch("builtins.print") as emit:
            m.diagnostic("lease-expired",value,code=1,lane=2)
            text=emit.call_args.args[0]
            self.assertIn("phase=active",text);self.assertIn("returnCode=1 lane=2",text)
            self.assertNotIn(value["token"],text);self.assertNotIn(value["digest"],text)
            emit.side_effect=OSError
            m.diagnostic("lease-expired",value)
    def test_remote_log_lane_requires_exact_opt_in_and_assigned_execution(self):
        base=("--runtime-reconcile","--runtime-observe","--runtime-network")
        self.assertEqual(m.runtime_flags(False,"1"),())
        for flag in ("","0","true","yes"):
            self.assertEqual(m.runtime_flags(True,flag),base)
        self.assertEqual(m.runtime_flags(True,"1"),base+("--runtime-logs",))
    def test_ack_roundtrip_is_subtracted_from_monotonic_expiry(self):
        at=100*m.SECOND
        v={"token":"a"*64,"deadline":at+30*m.SECOND,"start":at,"phase":"startup","digest":"","sequence":0}
        p={"digest":"b"*64,"sequence":1}
        v=m.command("begin",v,p,at+2*m.SECOND)
        self.assertEqual(v["deadline"],at+30*m.SECOND)
        v=m.command("ack-start",v,p,at+10*m.SECOND)
        v=m.command("confirm",v,{**p,"leaseSeconds":20},at+14*m.SECOND)
        self.assertEqual(v["deadline"],at+28*m.SECOND)
        self.assertEqual(v["phase"],"active")
        self.assertEqual(m.command("check",v,p,at+15*m.SECOND),v)
        with self.assertRaises(ValueError):m.command("check",v,p,at+27*m.SECOND)
        with self.assertRaises(ValueError):m.command("check",v,{**p,"sequence":2},at+15*m.SECOND)
        renew=m.command("begin",v,{**p,"sequence":2},at+26*m.SECOND)
        self.assertEqual(renew["deadline"],v["deadline"])
        with self.assertRaises(ValueError):m.command("ack-start",renew,{**p,"sequence":2},at+28*m.SECOND)
    def test_late_or_mismatched_ack_never_grants_a_lease(self):
        at=100*m.SECOND;p={"digest":"b"*64,"sequence":1}
        v={"token":"a"*64,"deadline":at+30*m.SECOND,"start":at,"phase":"startup","digest":"","sequence":0}
        v=m.command("begin",v,p,at+1*m.SECOND)
        v=m.command("ack-start",v,p,at+2*m.SECOND)
        for data in ({**p,"leaseSeconds":31},{**p,"leaseSeconds":2},{**p,"leaseSeconds":3,"sequence":2},{**p,"leaseSeconds":True}):
            with self.assertRaises(ValueError):m.command("confirm",v,data,at+3*m.SECOND)
        with self.assertRaises(ValueError):m.command("confirm",v,{**p,"leaseSeconds":5},at+6*m.SECOND)
    def test_kernel_lease_remaining_is_conservative_and_never_uses_wall_time(self):
        k=m.kernel;at=100*k.SECOND
        self.assertEqual(k.remaining_ms(at+29*k.SECOND,at),26000)
        self.assertEqual(k.remaining_ms(at+int(4.999*k.SECOND),at),1999)
        for delta in (0,3,3.5,34):
            with self.assertRaises(ValueError):k.remaining_ms(at+int(delta*k.SECOND),at)
        with mock.patch.object(k,"verify") as verify,mock.patch.object(k,"nft") as nft,mock.patch.object(k.time,"monotonic_ns",return_value=at):
            k.arm(at+int(12.5*k.SECOND))
            self.assertEqual(nft.call_args.kwargs["data"],"".join(f'flush set inet {table} {k.SET}\nadd element inet {table} {k.SET} {{ "{k.iface(table)}" timeout 9s }}\n' for table in k.TABLES))
            verify.assert_called_with(True)
    def test_kernel_exact_owned_table_and_timeout_proof(self):
        k=m.kernel
        fixture=[{"metainfo":{}},{"table":{"family":"inet","name":k.TABLE,"handle":1}},
            {"set":{"family":"inet","table":k.TABLE,"name":k.SET,"type":"ifname","flags":["timeout"],"timeout":30}},
            {"chain":{"family":"inet","table":k.TABLE,"name":k.CHAIN,"type":"filter","hook":"forward","prio":-150,"policy":"accept"}}]
        fixture.extend({"rule":{"family":"inet","table":k.TABLE,"chain":k.CHAIN,"expr":expr}} for expr in k.expected_rules())
        self.assertFalse(k.check_rows(copy.deepcopy(fixture),False))
        active=copy.deepcopy(fixture);active[2]["set"]["elem"]=[{"elem":{"val":k.IFACE,"timeout":12,"expires":4}}]
        self.assertTrue(k.check_rows(copy.deepcopy(active),True))
        for bad in ([],[{"elem":{"val":"eth0","timeout":12,"expires":4}}],[{"elem":{"val":k.IFACE,"timeout":31,"expires":4}}]):
            wrong=copy.deepcopy(active);wrong[2]["set"]["elem"]=bad
            with self.assertRaises(ValueError):k.check_rows(wrong,True)
        wrong=copy.deepcopy(active);wrong[4]["rule"]["expr"]=[{"return":None}]
        with self.assertRaises(ValueError):k.check_rows(wrong,True)
        with self.assertRaises(ValueError):k.check_rows(copy.deepcopy(active[:-1]),True)
    def test_kernel_local_scope_and_dual_lease_cannot_diverge(self):
        k=m.kernel;table=k.LOCAL_TABLE
        fixture=[{"metainfo":{}},{"table":{"family":"inet","name":table}},
            {"set":{"family":"inet","table":table,"name":k.SET,"type":"ifname","flags":["timeout"],"timeout":30}},
            {"chain":{"family":"inet","table":table,"name":k.CHAIN,"type":"filter","hook":"forward","prio":-150,"policy":"accept"}}]
        fixture.extend({"rule":{"family":"inet","table":table,"chain":k.CHAIN,"expr":expr}} for expr in k.expected_rules(table))
        self.assertFalse(k.check_rows(copy.deepcopy(fixture),False,table))
        active=copy.deepcopy(fixture);active[2]["set"]["elem"]=[{"elem":{"val":k.LOCAL_IFACE,"timeout":12,"expires":4}}]
        self.assertTrue(k.check_rows(copy.deepcopy(active),True,table))
        wrong=copy.deepcopy(active);wrong[4]["rule"]["expr"].pop(1)
        with self.assertRaises(ValueError):k.check_rows(wrong,True,table)
        with mock.patch.object(k,"verify_shapes",return_value=[True,False]):
            with self.assertRaises(ValueError):k.verify()
        # Startup/upgrade may see former peer active and new local closed.
        # Withdraw both owned sets in ONE transaction before verifying.
        with mock.patch.object(k,"exists",return_value=True),mock.patch.object(k,"verify_shapes"),mock.patch.object(k,"verify") as verify,mock.patch.object(k,"nft") as nft:
            k.prepare_closed()
            nft.assert_called_once_with("-f","-",data="".join(f"flush set inet {table} {k.SET}\n" for table in k.TABLES))
            verify.assert_called_once_with(False)
    def test_live_watcher_record_requires_exact_pid_start_group_and_private_file(self):
        pid=os.getpid();group=os.getpgid(pid)
        proc=Path("/proc")/str(pid);raw=(proc/"stat").read_text()
        start=raw[raw.rfind(")")+2:].split()[19]
        argv=[os.fsdecode(v) for v in (proc/"cmdline").read_bytes().rstrip(b"\0").split(b"\0")]
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"watcher.json"
            def record(value):
                path.write_text(json.dumps(value));path.chmod(0o600)
            good={"pid":pid,"start":start,"argv":argv}
            record(good)
            self.assertTrue(m.watcher_started(path,pid,group,argv,owner=os.geteuid()))
            for bad in ({**good,"pid":pid+1},{**good,"start":"0"},{**good,"argv":["wrong"]}):
                record(bad);self.assertFalse(m.watcher_started(path,pid,group,argv,owner=os.geteuid()))
            record(good);path.chmod(0o644)
            self.assertFalse(m.watcher_started(path,pid,group,argv,owner=os.geteuid()))
            path.chmod(0o600);alias=Path(td)/"alias";alias.symlink_to(path)
            self.assertFalse(m.watcher_started(alias,pid,group,argv,owner=os.geteuid()))
            self.assertFalse(m.watcher_started(path,pid,group+1,argv,owner=os.geteuid()))
if __name__=="__main__":unittest.main()
