import base64
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ha_auth", ROOT / "scripts/ha-auth-provision.py")
ha = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ha)


def private(path, value):
    path.write_bytes(value)
    path.chmod(0o600)


class SharedPolicy(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.root = Path(self.workspace.name)
        self.a, self.b = self.root / "a", self.root / "b"
        self.a.mkdir(mode=0o700)
        self.b.mkdir(mode=0o700)
        for path, init in ((self.a, True), (self.b, False)):
            self.config(path, initialize=init)
            key = b"1" * 32
            private(path / "storage.keys", b"active " + key + b"\n" + key + b" " + base64.b64encode(b"x"*32) + b"\n")
        private(self.a/"auth.token", b"a"*64+b"\n")
        private(self.a/"auth.readers", b"probe --- "+b"b"*64+b"\n")
        private(self.a/"api.key", b"synthetic never copied")

    def tearDown(self):
        self.workspace.cleanup()

    def config(self, path, **kwargs):
        value = dict(control_plane_mode="ha-api-only", storage_encryption="aead-v1",
                     storage_format="records-v1", cluster="test", etcd_cluster_id="123",
                     auth_file=str(path/"etcd-auth.json"), initialize=False)
        value.update(kwargs)
        private(path/"etcd.config.json", json.dumps(value).encode())

    def test_exact_provision_freezes_policy_only(self):
        ha.operate(self.a,self.b,"provision")
        ha.operate(self.a,self.b,"verify")
        for name in ("auth.token","auth.readers",ha.SHARED):
            self.assertEqual((self.a/name).read_bytes(), (self.b/name).read_bytes())
            self.assertEqual((self.b/name).stat().st_mode & 0o777, 0o600)
        for name in ("api.key","etcd.writer","ha.role",ha.PENDING):
            self.assertFalse((self.b/name).exists())
        env = dict(os.environ,BLOODK8S_STATE_DIR=str(self.a))
        for command in (["bash",str(ROOT/"scripts/auth-readers.sh"),"add-leader","different"],
                        ["python3",str(ROOT/"scripts/auth-admin-rotate.py"),"--state-dir",str(self.a)]):
            self.assertNotEqual(subprocess.run(command,env=env,capture_output=True).returncode,0)
        self.assertEqual(subprocess.run(["bash",str(ROOT/"scripts/auth-readers.sh"),"check"],env=env,capture_output=True).returncode,0)

    def test_bound_exact_runtime_policy_before_provision(self):
        full={"health_bootstrap":True,"remote_scheduling":True}
        bootstrap={"health_bootstrap":True,"remote_scheduling":False}
        self.config(self.a,control_plane_mode="ha-runtime-bound",ha_remote_runtime_policy=full,initialize=True)
        self.config(self.b,control_plane_mode="ha-runtime-bound",ha_remote_runtime_policy=bootstrap)
        with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
        self.assertFalse((self.b/"auth.token").exists())
        self.config(self.b)
        with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
        self.config(self.b,control_plane_mode="ha-runtime-bound",ha_remote_runtime_policy=full)
        private(self.b/"ha-runtime-policy.revision",b"19")
        with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
        (self.b/"ha-runtime-policy.revision").unlink()
        ha.operate(self.a,self.b,"provision");ha.operate(self.a,self.b,"verify")
        self.config(self.b,control_plane_mode="ha-runtime-bound",ha_remote_runtime_policy=bootstrap)
        with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"verify")

    def test_bound_invalid_policy_shape(self):
        for policy in ({"health_bootstrap":False,"remote_scheduling":True},
                       {"health_bootstrap":1,"remote_scheduling":False},
                       {"health_bootstrap":True}, {"health_bootstrap":True,"remote_scheduling":True,"extra":False}):
            self.config(self.a,control_plane_mode="ha-runtime-bound",ha_remote_runtime_policy=policy)
            with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
            self.assertFalse((self.b/"auth.token").exists())

    def test_frozen_missing_admin_is_not_regenerated(self):
        ha.operate(self.a,self.b,"provision")
        (self.b/"auth.token").unlink()
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(self.b))
        result=subprocess.run(["bash",str(ROOT/"scripts/auth-token.sh"),"init"],env=env,capture_output=True)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((self.b/"auth.token").exists())

    def test_fresh_and_wrong_cluster_or_account(self):
        self.config(self.b,cluster="wrong")
        with self.assertRaises(ha.private.BackupError): ha.operate(self.a,self.b,"provision")
        self.config(self.b,auth_file=str(self.a/"etcd-auth.json"))
        with self.assertRaises(ha.private.BackupError): ha.operate(self.a,self.b,"provision")
        self.config(self.b)
        private(self.b/"auth.token",b"c"*64+b"\n")
        with self.assertRaises(ha.private.BackupError): ha.operate(self.a,self.b,"provision")
        self.assertFalse((self.b/ha.PENDING).exists())

    def test_pending_exact_resume_and_bad_partial(self):
        private(self.b/ha.PENDING,ha.INTENT)
        private(self.b/"auth.token",(self.a/"auth.token").read_bytes())
        ha.operate(self.a,self.b,"provision")
        self.assertFalse((self.b/ha.PENDING).exists())
        ha.operate(self.a,self.b,"verify")
        private(self.b/ha.PENDING,ha.INTENT)
        private(self.b/"auth.readers",b"probe --- "+b"c"*64+b"\n")
        with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
        self.assertTrue((self.b/ha.PENDING).exists())

    def test_actual_flock_refuses_live_source(self):
        lock=self.a/"cluster.lock"
        private(lock,b"")
        with lock.open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
        self.assertFalse((self.b/"auth.token").exists())

    def test_malformed_and_hardlinked_source(self):
        private(self.a/"auth.readers",b"probe --- "+b"a"*64+b"\n")
        with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
        (self.a/"auth.readers").unlink()
        os.link(self.a/"auth.token",self.a/"bad-link")
        with self.assertRaises(ha.private.BackupError):ha.operate(self.a,self.b,"provision")
        self.assertFalse((self.b/"auth.token").exists())


if __name__=="__main__":unittest.main()
