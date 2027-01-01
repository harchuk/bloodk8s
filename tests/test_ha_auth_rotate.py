import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("rotation",ROOT/"scripts/ha-auth-rotate.py")
r=importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class RotationPlan(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.source=Path(self.temp.name)/"source"
        self.dest=Path(self.temp.name)/"destination"
        self.source.mkdir(mode=0o700)
        self.dest.mkdir(mode=0o700)
        self.identity=("synthetic","123","records-v1")
        self.old={r.ha.TOKEN:b"a"*64+b"\n",r.private.READERS:b"leader --- "+b"b"*64+b"\nreader default "+b"c"*64+b" 2000000000\n"}
        self.plan=r.make_plan(self.old,self.source,self.dest,self.identity)
        self.raw=json.dumps(self.plan).encode("ascii")

    def tearDown(self):
        self.temp.cleanup()

    def test_exact_old_and_new_plan_preserves_permissions(self):
        old,new,previous,next_=r.parse_plan(self.raw,self.source,self.dest,self.identity)
        self.assertEqual(old,self.old)
        self.assertNotEqual(previous,next_)
        self.assertNotEqual(old[r.ha.TOKEN],new[r.ha.TOKEN])
        rows=new[r.private.READERS].splitlines()
        self.assertEqual(rows[0].split()[:2],[b"leader",b"---"])
        self.assertEqual(rows[1].split()[3],b"2000000000")
        self.assertNotEqual(rows[0].split()[2],b"b"*64)
        self.assertNotEqual(rows[1].split()[2],b"c"*64)

    def test_plan_rejects_identity_digest_or_scope_tampering(self):
        with self.assertRaises(r.private.BackupError):r.parse_plan(self.raw,self.source,self.source,self.identity)
        self.plan["previous"]="f"*64
        with self.assertRaises(r.private.BackupError):r.parse_plan(json.dumps(self.plan).encode(),self.source,self.dest,self.identity)
        self.plan=r.make_plan(self.old,self.source,self.dest,self.identity)
        new=r.decode_policy(self.plan["new"])
        new[r.private.READERS]=new[r.private.READERS].replace(b"reader default",b"reader other")
        self.plan["new"]=r.encode_policy(new);self.plan["next"]=r.ha.policy_digest(new).decode()
        with self.assertRaises(r.private.BackupError):r.parse_plan(json.dumps(self.plan).encode(),self.source,self.dest,self.identity)

    def test_partial_local_publication_can_resume_exact_plan(self):
        old,new,previous,next_=r.parse_plan(self.raw,self.source,self.dest,self.identity)
        with r.private.directory(self.source,private=True) as fd:
            for name,value in old.items():r.private.publish_file(fd,name,value)
            r.private.publish_file(fd,r.ha.SHARED,previous)
            r.marker(fd,r.ha.PENDING,r.PENDING_VALUE)
            # Simulate interruption after exactly the admin replacement.
            r.private.publish_file(fd,r.ha.TOKEN,new[r.ha.TOKEN],replace=True)
            r.check_partial(fd,old,new,previous,next_)
            r.publish_policy(fd,new,next_)
            self.assertEqual(r.ha.credentials(fd),new)
            self.assertTrue(r.private.exists(fd,r.ha.PENDING))
            r.private.publish_file(fd,r.ha.TOKEN,b"d"*64+b"\n",replace=True)
            with self.assertRaises(r.private.BackupError):r.check_partial(fd,old,new,previous,next_)

    def test_absent_and_present_empty_policy_retained(self):
        for raw in (None,b""):
            old={r.ha.TOKEN:b"a"*64+b"\n",r.private.READERS:raw}
            self.assertEqual(r.replacement(old)[r.private.READERS],raw)


if __name__=="__main__":unittest.main()
