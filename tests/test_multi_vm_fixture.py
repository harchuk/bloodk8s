"""Pure fixture regression tests: no synthetic VM, Pod or runtime claim."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
FIXTURE=runpy.run_path(str(ROOT/"tests/e2e/multi-vm-ha.py"))
wait=FIXTURE["wait"]
Guest=FIXTURE["Guest"]

class Clock:
    def __init__(self):self.at=0.
    def monotonic(self):return self.at
    def sleep(self,seconds):self.at+=seconds

class MultiVMFixtureTest(unittest.TestCase):
    def test_one_bounded_ssh_timeout_does_not_abort_boot(self):
        clock=Clock();calls=mock.Mock(side_effect=[subprocess.TimeoutExpired(["ssh","private-path"],8),False,True]);output=io.StringIO()
        with mock.patch.dict(wait.__globals__,{"time":clock}),contextlib.redirect_stdout(output):
            self.assertTrue(wait("actual guest SSH",calls,seconds=10,interval=2))
        self.assertEqual(calls.call_count,3)
        self.assertEqual(clock.at,4)
        self.assertIn("attempts=3",output.getvalue())
        self.assertNotIn("private-path",output.getvalue())
    def test_retry_budget_remains_bounded_and_diagnostics_sanitized(self):
        clock=Clock();calls=mock.Mock(side_effect=subprocess.TimeoutExpired(["ssh","private-path"],8));progress=mock.Mock()
        with mock.patch.dict(wait.__globals__,{"time":clock}),self.assertRaisesRegex(AssertionError,r"attempts=3 elapsedSeconds=3 last=TimeoutExpired") as caught:
            wait("guest readiness",calls,seconds=3,interval=1,progress=progress)
        self.assertEqual(calls.call_count,3)
        self.assertEqual(clock.at,3)
        progress.assert_called_once_with(3,3,"TimeoutExpired")
        self.assertNotIn("private-path",str(caught.exception))
    def test_dead_qemu_is_not_treated_as_transient_or_booted(self):
        guest=Guest.__new__(Guest);guest.name="test-guest";guest.process=mock.Mock();guest.process.poll.return_value=9;guest.ssh=mock.Mock()
        with self.assertRaisesRegex(AssertionError,"QEMU guest exited before readiness"):
            guest.boot_probe("true",b"")
        guest.ssh.assert_not_called()
        guest.process.poll.return_value=None;guest.ssh.return_value=b"status: running\n"
        self.assertFalse(guest.boot_probe("cloud-init status",b"status: done"))
        guest.ssh.return_value=b"status: done\n"
        self.assertTrue(guest.boot_probe("cloud-init status",b"status: done"))
        guest.ssh.assert_called_with("cloud-init status",timeout=20)
    def test_actual_guest_http_transport_is_bounded_execsync(self):
        guest=Guest.__new__(Guest);guest.ssh=mock.Mock(return_value=b"response")
        self.assertEqual(guest.pod_request("a"*64,"http://10.244.7.2:8080/"),b"response")
        command=guest.ssh.call_args.args[0]
        self.assertIn("exec --sync --timeout 5 ",command)
        self.assertIn("wget -T 4 -q -O - http://10.244.7.2:8080/",command)
        self.assertEqual(guest.ssh.call_args.kwargs,{"timeout":12})
        with self.assertRaises(AssertionError):guest.pod_request("a"*64,"http://example/;invalid")

if __name__=="__main__":unittest.main()
