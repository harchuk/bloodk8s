"""Real OpenSSL rotation, fail-closed recovery and private file tests."""
import fcntl
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ROTATOR = ROOT / "scripts/api-tls-rotate.py"
SPEC = importlib.util.spec_from_file_location("rotation", ROTATOR)
rotation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rotation)

class TLSRotation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.env = dict(os.environ, BLOODK8S_STATE_DIR=str(self.state))
        self.run_script("api-tls.sh")

    def run_script(self, name, *args, ok=True):
        command = ["python3" if name.endswith(".py") else "bash", str(ROOT / "scripts" / name), *args]
        result = subprocess.run(command, env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(result.returncode == 0, ok,
                         f"{name} {args}: unexpected exit {result.returncode}; {result.stderr.decode(errors='replace')}")
        return result.stdout

    def rotate(self, *args, ok=True):
        return self.run_script("api-tls-rotate.py", *args, ok=ok)

    def test_new_pair_preserves_other_identity_and_state(self):
        (self.state / "cluster.json").write_bytes(b"opaque cluster state")
        self.run_script("auth-readers.sh", "add-metrics", "monitor")
        preserved = {name: (self.state / name).read_bytes()
                     for name in ("cluster.json", "auth.token", "auth.readers")}
        old = {name: (self.state / name).read_bytes() for name in rotation.PAIR}
        self.rotate("status", "--min-days", "30")
        self.rotate("status", "--min-days", "366", ok=False)
        self.rotate("rotate")
        for name, content in preserved.items():
            self.assertEqual((self.state / name).read_bytes() == content, True)
        for name in rotation.PAIR:
            self.assertFalse((self.state / name).read_bytes() == old[name])
        self.assertFalse((self.state / rotation.PENDING).exists())
        self.run_script("api-tls.sh")
        self.rotate("status", "--min-days", "30")
        # Public fingerprint only; no private key output.
        self.assertNotIn(b"PRIVATE KEY", self.rotate("status"))

    def test_active_cluster_refuses_mutation_but_status_works(self):
        previous = (self.state / "api.crt").read_bytes()
        with (self.state / "cluster.lock").open("wb") as lock:
            os.fchmod(lock.fileno(), 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.rotate("rotate", ok=False)
            self.rotate("status")
        self.assertEqual((self.state / "api.crt").read_bytes(), previous)

    def test_interrupted_pair_replacement_refuses_start_until_resume(self):
        with rotation.directory(self.state) as parent, rotation.locks(parent):
            rotation.prepare(parent)
            with rotation.directory(rotation.PENDING, parent) as stage:
                key, cert = rotation.validate_pair(stage, 0)
                # Model a killed process after key publication but before cert.
                rotation.publish(parent, "api.key", key)
        self.assertNotEqual((self.state / "api.crt").read_bytes(), cert)
        self.run_script("api-tls.sh", ok=False)
        self.run_script("kubeconfig.sh", ok=False)
        self.rotate("status", ok=False)
        self.rotate("rotate", ok=False)
        self.rotate("resume")
        self.assertEqual((self.state / "api.crt").read_bytes(), cert)
        self.assertTrue((self.state / "api.key").read_bytes() == key)
        self.run_script("api-tls.sh")
        self.rotate("resume", ok=False)

    def test_unsafe_files_and_malformed_pair_refused(self):
        (self.state / "api.key").chmod(0o644)
        self.rotate("rotate", ok=False)
        (self.state / "api.key").chmod(0o600)
        (self.state / "api.crt").write_bytes(b"invalid cert")
        self.rotate("rotate", ok=False)
        self.assertFalse((self.state / rotation.PENDING).exists())
        self.assertEqual((self.state / "api.crt").read_bytes(), b"invalid cert")

    def test_ha_auth_recovery_fences_tls_mutation(self):
        old = {name: (self.state / name).read_bytes() for name in rotation.PAIR}
        for name in rotation.HA_AUTH_PENDING:
            marker = self.state / name
            marker.symlink_to(self.state / "missing-recovery-target")
            self.rotate("rotate", ok=False)
            self.rotate("status") # read-only status remains available
            self.assertFalse((self.state / rotation.PENDING).exists())
            self.assertEqual({k: (self.state / k).read_bytes() for k in old}, old)
            marker.unlink()
        with rotation.directory(self.state) as parent, rotation.locks(parent):
            rotation.prepare(parent)
        staged = {name: (self.state / rotation.PENDING / name).read_bytes() for name in rotation.PAIR}
        marker = self.state / "ha-auth.pending"
        marker.write_bytes(b"synthetic interrupted policy operation")
        marker.chmod(0o600)
        self.rotate("resume", ok=False)
        self.assertEqual({k: (self.state / k).read_bytes() for k in old}, old)
        self.assertEqual({k: (self.state / rotation.PENDING / k).read_bytes() for k in staged}, staged)
        marker.unlink()
        self.rotate("resume")
        self.assertEqual({k: (self.state / k).read_bytes() for k in staged}, staged)

    def test_retired_new_key_cleanup_after_interruption(self):
        self.rotate("rotate")
        prior={n:(self.state/n).read_bytes() for n in rotation.PAIR}
        retired=self.state/(".tls-retired-"+"a"*32)
        retired.mkdir(mode=0o700)
        (retired/"api.key").write_bytes(prior["api.key"]);(retired/"api.key").chmod(0o600)
        self.rotate("resume")
        self.assertFalse(retired.exists())
        self.assertEqual(prior,{n:(self.state/n).read_bytes() for n in rotation.PAIR})
        self.rotate("resume",ok=False)

    def test_pending_symlink_refused(self):
        (self.state / rotation.PENDING).symlink_to(self.state / "api.key")
        self.rotate("resume", ok=False)
        self.run_script("api-tls.sh", ok=False)

if __name__ == "__main__":
    unittest.main()
