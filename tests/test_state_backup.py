import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/state-backup.py"
FILES = ("cluster.json", "cluster.initialized", "auth.token", "api.crt", "api.key")
TOKEN = b"1" * 64 + b"\n"


def snapshot(name="original", revision=1):
    record = {"kind": "namespaces", "namespace_": "", "name": name,
              "value": {"metadata": {"name": name, "uid": f"bloodk8s-{revision}",
                                     "resourceVersion": str(revision)}}}
    return json.dumps({"revision": revision, "records": [record],
                       "events": [{"revision": revision, "action": "ADDED",
                                   "record": record}]}).encode()


class StateBackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=backup-test", "-addext",
                        "subjectAltName=IP:127.0.0.1", "-days", "1",
                        "-keyout", str(root / "api.key"), "-out", str(root / "api.crt")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        cls.identity = {"cluster.initialized": b"bloodk8s-state-v1", "auth.token": TOKEN,
                        "api.crt": (root / "api.crt").read_bytes(),
                        "api.key": (root / "api.key").read_bytes()}

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.temp_case = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_case.cleanup)
        self.root = Path(self.temp_case.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.output = self.root / "bundle.json"
        self.restored = self.root / "restored"
        for name, raw in {**self.identity, "cluster.json": snapshot()}.items():
            self.write(self.state / name, raw)
        self.write(self.state / "service-applied.json", b"derived, not part of backup")

    def write(self, path, raw):
        path.write_bytes(raw)
        path.chmod(0o600)

    def call(self, command, *args, state=None, ok=True):
        result = subprocess.run([sys.executable, str(SCRIPT), "--state-dir",
                                 str(state or self.state), command, *map(str, args)],
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode == 0, ok,
                         (result.returncode, result.stdout.decode(), result.stderr.decode()))
        for secret in (TOKEN.strip(), self.identity["api.key"]):
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result

    def export(self):
        self.call("backup", "--output", self.output)

    def test_private_roundtrip_and_excludes_derived_state(self):
        self.export()
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual(stat.S_IMODE(self.restored.stat().st_mode), 0o700)
        self.assertEqual(set(p.name for p in self.restored.iterdir()), set(FILES))
        for name in FILES:
            self.assertEqual((self.restored / name).read_bytes(), (self.state / name).read_bytes())
            self.assertEqual(stat.S_IMODE((self.restored / name).stat().st_mode), 0o600)

    def test_no_backup_overwrite(self):
        self.export()
        old = self.output.read_bytes()
        self.call("backup", "--output", self.output, ok=False)
        self.assertEqual(self.output.read_bytes(), old)

    def test_existing_replace_explicit_and_preserves_identity_lock(self):
        self.export()
        newest = snapshot("new")
        self.write(self.state / "cluster.json", newest)
        self.call("restore", "--input", self.output, ok=False)
        self.assertEqual((self.state / "cluster.json").read_bytes(), newest)
        inode = (self.state / "cluster.lock").stat().st_ino
        self.call("restore", "--input", self.output, "--replace")
        self.assertEqual((self.state / "cluster.json").read_bytes(), snapshot())
        self.assertEqual((self.state / "cluster.lock").stat().st_ino, inode)
        for name, raw in self.identity.items():
            self.assertEqual((self.state / name).read_bytes(), raw)

    def test_different_identity_and_partial_destination_refused(self):
        self.export()
        self.write(self.state / "auth.token", b"2" * 64 + b"\n")
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertEqual((self.state / "auth.token").read_bytes(), b"2" * 64 + b"\n")
        self.restored.mkdir(mode=0o700)
        self.call("restore", "--input", self.output, "--replace", state=self.restored, ok=False)
        self.assertFalse((self.restored / "cluster.json").exists())

    def test_live_lock_blocks_both_operations(self):
        self.export()
        for lock in ("cluster.lock", "tls.lock"):
            with open(self.state / lock, "r+b") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.call("backup", "--output", self.root / "other.json", ok=False)
                self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertFalse((self.root / "other.json").exists())

    def test_checksum_and_semantic_validation_before_mutation(self):
        self.export()
        original = self.output.read_bytes()
        bundle = json.loads(original)
        bundle["files"]["cluster.json"]["data"] = base64.b64encode(b"{}").decode()
        self.write(self.output, json.dumps(bundle).encode())
        self.call("restore", "--input", self.output, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        bundle["files"]["cluster.json"]["sha256"] = hashlib.sha256(b"{}").hexdigest()
        self.write(self.output, json.dumps(bundle).encode())
        self.call("restore", "--input", self.output, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        self.assertEqual((self.state / "cluster.json").read_bytes(), snapshot())

    def test_permissions_and_paths(self):
        self.state.chmod(0o755)
        self.call("backup", "--output", self.output, ok=False)
        self.state.chmod(0o700)
        (self.state / "auth.token").chmod(0o644)
        self.call("backup", "--output", self.output, ok=False)
        (self.state / "auth.token").chmod(0o600)
        alias = self.root / "alias"
        alias.symlink_to(self.state, target_is_directory=True)
        self.call("backup", "--output", self.output, state=alias, ok=False)
        os.link(self.state / "auth.token", self.root / "hardlink")
        self.call("backup", "--output", self.output, ok=False)
        (self.root / "hardlink").unlink()
        self.call("backup", "--output", self.state / "inside", ok=False)
        self.export()
        bad = self.root / "link.json"
        bad.symlink_to(self.output)
        self.call("restore", "--input", bad, state=self.restored, ok=False)
        self.call("backup", "--output", bad, ok=False)
        self.output.chmod(0o644)
        self.call("restore", "--input", self.output, state=self.restored, ok=False)

    def test_symlink_lock_and_missing_initialized_snapshot(self):
        self.export()
        (self.state / "cluster.json").unlink()
        self.call("backup", "--output", self.root / "missing.json", ok=False)
        self.call("restore", "--input", self.output, "--replace")
        self.assertEqual((self.state / "cluster.json").read_bytes(), snapshot())
        (self.state / "cluster.lock").unlink()
        lock_target = self.root / "target"
        self.write(lock_target, b"do not change")
        (self.state / "cluster.lock").symlink_to(lock_target)
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertEqual(lock_target.read_bytes(), b"do not change")


if __name__ == "__main__":
    unittest.main()
