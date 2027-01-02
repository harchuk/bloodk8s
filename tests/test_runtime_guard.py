"""Kernel flock/ancestry tests with disposable private directories; no host CRI."""
import importlib.util
import os
from pathlib import Path
import socket
import select
import time
import subprocess
import sys
import tempfile
import unittest

GUARD = Path(__file__).resolve().parents[1] / "scripts/runtime-guard.py"
spec = importlib.util.spec_from_file_location("runtime_guard", GUARD)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
UID = os.geteuid()
IMPORT = ("import importlib.util;from pathlib import Path;import os,sys;"
          "s=importlib.util.spec_from_file_location('g',sys.argv[1]);"
          "g=importlib.util.module_from_spec(s);s.loader.exec_module(g);"
          "d=Path(sys.argv[2]);")


class RuntimeGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.runtime = self.root / "runtime"
        self.runtime.mkdir(mode=0o700)
        self.args = [str(GUARD), str(self.runtime)]

    def code(self, code, **kwargs):
        return subprocess.run([sys.executable, "-c", IMPORT + code, *self.args],
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=8, **kwargs)

    def test_socketless_closure_requires_inherited_open_lock_description(self):
        # Use actual kernel FLOCK and child ancestry, no root host or CRI.
        child = IMPORT + ("g.verify_closure_owner(d,os.geteuid());"
                          "print('closure-verified',flush=True);"
                          "os.close(int(os.environ[g.FD_ENV]));"
                          "fd=os.open(d/g.LOCK,os.O_RDONLY);"
                          "os.dup2(fd,int(os.environ[g.FD_ENV]));"
                          "g.verify_closure_owner(d,os.geteuid())")
        command = [sys.executable, "-c", IMPORT +
                   "g.launch(d,os.geteuid(),sys.argv[3:],verify_socket=False)",
                   *self.args, "bash", "-c", '"$@"; rc=$?; exit "$rc"', "_", sys.executable, "-c", child, *self.args]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=8)
        self.assertIn("closure-verified", result.stdout)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not inherit the owner", result.stderr)

    def test_stale_owner_cannot_use_closure_proof(self):
        child = IMPORT + ("print('inherited-ready',flush=True);"
                          "import time;time.sleep(0.5);"
                          "g.verify_closure_owner(d,os.geteuid())")
        command = [sys.executable, "-c", IMPORT +
                   "g.launch(d,os.geteuid(),sys.argv[3:],verify_socket=False)",
                   *self.args, "bash", "-c", '"$@" & wait', "_", sys.executable, "-c", child, *self.args]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0], "child never acquired inherited proof")
                self.assertEqual(proc.stdout.readline().strip(), "inherited-ready")
                proc.kill()
                proc.wait(timeout=5)
                self.assertIn("not a live ancestor", proc.stderr.read())
                # New owner may acquire only after the dead owner's child
                # releases the inherited descriptor; old proof is invalid.
                fd = guard.acquire(self.runtime, UID)
                os.close(fd)
            finally:
                if proc.poll() is None:
                    proc.kill(); proc.wait(timeout=5)

    def test_lock_is_kernel_exclusive_and_stable_across_state_directories(self):
        state1, state2 = self.root / "state1", self.root / "state2"
        state1.mkdir(); state2.mkdir()
        child_code = IMPORT + "g.verify_owner(d,os.geteuid());print('verified',flush=True)"
        command = [sys.executable, "-c", IMPORT +
                   "g.launch(d,os.geteuid(),sys.argv[3:],verify_socket=False)",
                   *self.args, "flock", "-n", "-F", str(state1 / "cluster.lock"),
                   "bash", "-c", ' "$@"; read -r _; ', "_",
                   sys.executable, "-c", child_code, *self.args]
        proc = subprocess.Popen(command, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.stdin.close)
        try:
            self.assertTrue(select.select([proc.stdout], [], [], 5)[0], "child did not verify lock")
            self.assertEqual(proc.stdout.readline().strip(), "verified")
            first = (self.runtime / guard.LOCK).stat()
            other = self.code("g.launch(d,os.geteuid(),['flock','-n','-F',sys.argv[3],'true'],verify_socket=False)"
                              .replace("sys.argv[3]", repr(str(state2 / "cluster.lock"))))
            self.assertNotEqual(other.returncode, 0)
            self.assertIn("already has a control-plane owner", other.stderr)
            # Knowing another process's PID and file descriptor is insufficient.
            forged = self.code("g.verify_owner(d,os.geteuid())", env={
                **os.environ, guard.PID_ENV: str(proc.pid), guard.FD_ENV: "3"})
            self.assertNotEqual(forged.returncode, 0)
            self.assertIn("not a live ancestor", forged.stderr)
            proc.stdin.write("\n")
            proc.stdin.flush()
            self.assertEqual(proc.wait(timeout=5), 0, proc.stderr.read())
            fd = guard.acquire(self.runtime, UID)
            os.close(fd)
            self.assertEqual(first.st_ino, (self.runtime / guard.LOCK).stat().st_ino)
        finally:
            if proc.poll() is None:
                proc.kill(); proc.wait(timeout=5)

    def test_inherited_lock_fences_until_surviving_child_exits(self):
        # Model abrupt supervisor death while a runtime child is still alive.
        # A child inherits the descriptor and therefore retains the kernel
        # lock even though supervisor ancestry proof is no longer available.
        command = [sys.executable, "-c", IMPORT +
                   "g.launch(d,os.geteuid(),sys.argv[3:],verify_socket=False)",
                   *self.args, "bash", "-c",
                   "python3 -c 'import time;print(123,flush=True);time.sleep(2)' & wait"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0], "no child")
                self.assertEqual(proc.stdout.readline().strip(), "123")
                proc.kill()
                proc.wait(timeout=5)
                with self.assertRaisesRegex(RuntimeError, "already has a control-plane owner"):
                    guard.acquire(self.runtime, UID)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        fd = guard.acquire(self.runtime, UID)
                    except RuntimeError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
                    else:
                        os.close(fd)
                        break
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_missing_lock_and_unlocked_ancestor_fail(self):
        unconfigured = self.code("g.verify_owner(d,os.geteuid())", env={
            k: v for k, v in os.environ.items() if k not in (guard.PID_ENV, guard.FD_ENV)})
        self.assertNotEqual(unconfigured.returncode, 0)
        self.assertIn("owner proof missing", unconfigured.stderr)
        lock = self.runtime / guard.LOCK
        fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            result = self.code("g.verify_owner(d,os.geteuid())", env={
                **os.environ, guard.PID_ENV: str(os.getpid()), guard.FD_ENV: str(fd)})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not hold the exclusive flock", result.stderr)
        finally:
            os.close(fd)

    def test_refuses_symlink_directory_lock_hardlink_and_wrong_modes(self):
        symlink = self.root / "alias"
        symlink.symlink_to(self.runtime, target_is_directory=True)
        with self.assertRaises(OSError):
            guard.acquire(symlink, UID)
        self.runtime.chmod(0o755)
        with self.assertRaises(RuntimeError):
            guard.acquire(self.runtime, UID)
        self.runtime.chmod(0o700)
        lock = self.runtime / guard.LOCK
        victim = self.root / "victim"
        victim.write_text("unchanged")
        victim.chmod(0o600)
        lock.symlink_to(victim)
        with self.assertRaises(OSError):
            guard.acquire(self.runtime, UID)
        lock.unlink()
        os.link(victim, lock)
        with self.assertRaises(RuntimeError):
            guard.acquire(self.runtime, UID)
        self.assertEqual(victim.read_text(), "unchanged")
        lock.unlink()
        lock.touch(mode=0o644)
        with self.assertRaises(RuntimeError):
            guard.acquire(self.runtime, UID)

    def test_socket_rejects_non_socket_and_symlink(self):
        sockpath = self.runtime / guard.SOCKET
        sockpath.touch(mode=0o600)
        with self.assertRaises(RuntimeError):
            guard.check_socket(self.runtime, UID)
        sockpath.unlink()
        target = self.root / "foreign"
        target.touch(mode=0o600)
        sockpath.symlink_to(target)
        with self.assertRaises(RuntimeError):
            guard.check_socket(self.runtime, UID)

    def test_socket_rejects_foreign_listener(self):
        sockpath = self.runtime / guard.SOCKET
        try:
            foreign = socket.socket(socket.AF_UNIX)
        except PermissionError:
            self.skipTest("executor denies AF_UNIX sockets; real listener exercised by CI")
        with foreign:
            foreign.bind(str(sockpath))
            sockpath.chmod(0o600)
            foreign.listen(1)
            # A real AF_UNIX listener with the right uid and mode is still
            # foreign unless peer credentials identify dedicated containerd.
            with self.assertRaisesRegex(RuntimeError, "not the dedicated containerd"):
                guard.check_socket(self.runtime, UID)
            alias = self.root / "alias-sock"
            sockpath.rename(alias)
            sockpath.symlink_to(alias)
            with self.assertRaises(RuntimeError):
                guard.check_socket(self.runtime, UID)


if __name__ == "__main__":
    unittest.main()
