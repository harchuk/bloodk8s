import importlib.util
from pathlib import Path
import unittest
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
if __name__=="__main__":unittest.main()
