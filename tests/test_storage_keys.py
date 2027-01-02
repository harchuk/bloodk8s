"""Owner-only key provisioning tests; no real cluster or credentials."""
import base64
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/storage-keys.py'


class StorageKeys(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.keyring = self.state / 'storage.keys'

    def run_action(self, action, success=True):
        result = subprocess.run(['python3', str(SCRIPT), '--state-dir', str(self.state), action],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, success)
        return result.stdout

    def test_rotation_retains_keys_and_never_prints_secrets(self):
        self.assertEqual(self.run_action('init'), b'')
        first = self.keyring.read_bytes()
        self.assertEqual(self.keyring.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.keyring.stat().st_nlink, 1)
        self.run_action('init')
        self.assertEqual(first, self.keyring.read_bytes())
        self.run_action('rotate')
        second = self.keyring.read_bytes()
        self.assertNotEqual(first.splitlines()[0], second.splitlines()[0])
        self.assertIn(first.splitlines()[1], second.splitlines())
        for row in second.splitlines()[1:]:
            self.assertEqual(32, len(base64.b64decode(row.split(b' ')[1], validate=True)))
            self.assertNotIn(row.split(b' ')[1], self.run_action('status'))
        self.run_action('check')
        for _ in range(6):
            self.run_action('rotate')
        full = self.keyring.read_bytes()
        self.run_action('rotate', False)
        self.assertEqual(full, self.keyring.read_bytes())

    def test_lock_and_initialized_cluster_refusal(self):
        self.run_action('init')
        first = self.keyring.read_bytes()
        with (self.state/'cluster.lock').open('rb+') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.run_action('rotate', False)
        self.assertEqual(first, self.keyring.read_bytes())
        (self.state/'cluster.json').write_bytes(b'not a real cluster')
        self.run_action('rotate', False)
        self.assertEqual(first, self.keyring.read_bytes())

    def test_remote_mode_requires_explicit_new_prefix_and_keyring(self):
        config = self.state / 'etcd.config.json'
        cfg = {'cluster':'remote-probe','etcd_cluster_id':'123','initialize':True,
               'storage_format':'records-v1','storage_encryption':'aead-v1'}
        def write():
            config.write_text(json.dumps(cfg));config.chmod(0o600)
        write()
        self.run_action('verify-remote', False)  # missing keyring
        self.run_action('init', False)           # use explicit remote action
        self.run_action('init-remote')
        original = self.keyring.read_bytes()
        self.run_action('verify-remote')
        self.run_action('init-remote')
        self.assertEqual(self.keyring.read_bytes(), original)
        cfg['storage_encryption']='none';write()
        self.run_action('verify-remote', False)
        cfg['storage_encryption']='aead-v1';write()
        marker=self.state/'cluster.backend'
        marker.write_bytes(b'bloodk8s-etcd-records-v1:\nremote-probe\n123\naead-v1');marker.chmod(0o600)
        self.run_action('verify-remote')
        self.run_action('init-remote', False)  # never regenerate initialized keyring
        self.keyring.unlink()
        self.run_action('verify-remote', False)
        self.run_action('init-remote', False)
        self.assertFalse(self.keyring.exists())

    def test_no_unilateral_ha_remote_key_rotation(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location("keys",SCRIPT)
        keys=importlib.util.module_from_spec(spec);spec.loader.exec_module(keys)
        cfg={'cluster':'ha-probe','etcd_cluster_id':'123','initialize':True,
             'storage_format':'records-v1','storage_encryption':'aead-v1',
             'control_plane_mode':'ha-api-only','auth_file':'/private/account'}
        path=self.state/'etcd.config.json';path.write_text(json.dumps(cfg));path.chmod(0o600)
        self.run_action('init-remote')
        original=self.keyring.read_bytes()
        marker=self.state/'cluster.backend';marker.write_bytes(b'bloodk8s-etcd-records-v1:\nha-probe\n123\naead-v1\nha-api-only');marker.chmod(0o600)
        with self.assertRaisesRegex(keys.private.BackupError,"Coordinated HA storage-key rotation"):
            keys.operate(self.state,'rotate-remote',Path('/nonexistent'))
        self.assertEqual(original,self.keyring.read_bytes())

    def test_bound_remote_keyring_exact_mode_and_no_unilateral_rotation(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location("keys",SCRIPT)
        keys=importlib.util.module_from_spec(spec);spec.loader.exec_module(keys)
        cfg={"cluster":"ha-probe","etcd_cluster_id":"123","initialize":True,
             "storage_format":"records-v1","storage_encryption":"aead-v1",
             "control_plane_mode":"ha-runtime-bound","auth_file":"/private/account",
             "ha_remote_runtime_policy":{"health_bootstrap":True,"remote_scheduling":False}}
        path=self.state/"etcd.config.json";path.write_text(json.dumps(cfg));path.chmod(0o600)
        self.run_action("init-remote")
        original=self.keyring.read_bytes()
        marker=self.state/"cluster.backend"
        marker.write_bytes(b"bloodk8s-etcd-records-v1:\nha-probe\n123\naead-v1\nha-runtime-bound\nbloodk8s-ha-remote-runtime-policy-v1\nhealth-bootstrap=1\nremote-scheduling=0")
        marker.chmod(0o600)
        with self.assertRaisesRegex(keys.private.BackupError,"Coordinated HA storage-key rotation"):
            keys.operate(self.state,"rotate-remote",Path("/nonexistent"))
        self.assertEqual(original,self.keyring.read_bytes())
        cfg["ha_remote_runtime_policy"]["remote_scheduling"]=True
        path.write_text(json.dumps(cfg))
        self.run_action("verify-remote",False)
        self.assertEqual(original,self.keyring.read_bytes())

    def test_no_symlink_hardlink_or_insecure_keyring(self):
        self.run_action('init')
        self.keyring.chmod(0o644)
        self.run_action('check', False)
        self.keyring.chmod(0o600)
        alias = self.state/'alias'
        os.link(self.keyring, alias)
        self.run_action('rotate', False)
        alias.unlink()
        self.keyring.rename(alias)
        self.keyring.symlink_to(alias.name)
        self.run_action('check', False)
        self.keyring.unlink()
        alias.rename(self.keyring)
        self.keyring.write_bytes(b'active invalid\n')
        self.run_action('check', False)
        self.run_action('rotate', False)


if __name__ == '__main__':
    unittest.main()
