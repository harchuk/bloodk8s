import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("retained",Path(__file__).parents[1]/"scripts/worker-retained-logs.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class RetainedLogs(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.owner=os.geteuid()
        self.log=self.root/"logs";self.log.mkdir(mode=0o700)
        worker=self.log/"worker";worker.mkdir(mode=0o700);self.pod=worker/"bloodk8s-9";self.pod.mkdir(mode=0o700)
        self.path=self.pod/"main-1.log";self.path.write_bytes(b"2027-01-01T00:00:00Z stdout F real log\n");self.path.chmod(0o644)
        parent=self.root/"state";parent.mkdir(mode=0o700);self.retain=parent/"retained-logs"
        self.identity={"nodeUID":"bloodk8s-2","epoch":"a"*64,"podUID":"bloodk8s-9","name":"main","containerId":"b"*64,"attempt":1}
    def tearDown(self):self.tmp.cleanup()
    def call(self,op,body=None,now=100):return m.operate(op,self.identity if body is None else body,self.log,self.retain,self.owner,now)
    def test_snapshot_exact_raw_digest_and_no_overwrite(self):
        expected=self.path.read_bytes();first=self.call("snapshot")
        self.assertEqual(first["logDigest"],m.digest(expected));self.assertEqual(first["logBytes"],len(expected));self.assertFalse(first["truncated"])
        self.path.write_bytes(b"changed actual file");self.assertEqual(self.call("snapshot"),first)
        self.path.unlink();self.assertEqual(self.call("verify"),first)
        with self.assertRaises(FileNotFoundError):self.call("verify",{**self.identity,"epoch":"c"*64})
    def test_truncated_tail_and_acknowledged_ttl(self):
        self.path.write_bytes((b"2027-01-01T00:00:00Z stdout F actual record\n"*3000))
        d=self.call("snapshot");self.assertTrue(d["truncated"]);self.assertGreater(d["logBytes"],0);self.assertLessEqual(d["logBytes"],65536)
        self.assertEqual(self.call("verify",now=100+m.TTL*2),d) # pending never evicted
        body={"identity":self.identity,"descriptor":d}
        self.assertEqual(self.call("complete",body,now=100+m.TTL*2),d)
        self.assertEqual(self.call("verify",now=100+m.TTL*3-1),d)
        with self.assertRaises(FileNotFoundError):self.call("verify",now=100+m.TTL*3)
        # Raw bytes expired but tiny durable local mark survives a lost
        # second API retention ACK, permitting exact retry without data.
        late=100+m.TTL*20
        self.assertEqual(self.call("complete",body,now=late),d)
        scan={"nodeUID":self.identity["nodeUID"],"epoch":self.identity["epoch"],"offset":0}
        self.assertEqual(self.call("pending-marks",scan,now=late),{"items":[body],"total":1})
        self.assertEqual(self.call("pending-marks",{**scan,"epoch":"c"*64},now=late),{"items":[],"total":0})
        self.assertEqual(self.call("confirmed",body,now=late),d)
        self.assertEqual(self.call("pending-marks",scan,now=late+1),{"items":[],"total":0})
        with self.assertRaises((FileNotFoundError,ValueError)):self.call("complete",body,now=late+1)
    def test_symlink_hardlink_foreign_path_refused(self):
        alias=self.pod/"other.log";os.link(self.path,alias)
        with self.assertRaises(ValueError):self.call("snapshot")
        alias.unlink();self.path.rename(alias);self.path.symlink_to(alias)
        with self.assertRaises(OSError):self.call("snapshot")
        with self.assertRaises(ValueError):self.call("snapshot",{**self.identity,"name":"../other"})
    def test_empty_actual_log_and_corrupt_snapshot_rejected(self):
        self.path.write_bytes(b"");d=self.call("snapshot");self.assertEqual(d["logBytes"],0);self.assertFalse(d["truncated"])
        saved=self.retain/m.snapshot_name(m.key(self.identity));saved.write_text("{}");saved.chmod(0o600)
        with self.assertRaises(ValueError):self.call("verify")

if __name__=="__main__":unittest.main()
