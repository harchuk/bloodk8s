import importlib.util
from pathlib import Path
import unittest
import json,os,tempfile
spec=importlib.util.spec_from_file_location("worker_lease",Path(__file__).parents[1]/"scripts/worker-lease.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class LeaseTest(unittest.TestCase):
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
