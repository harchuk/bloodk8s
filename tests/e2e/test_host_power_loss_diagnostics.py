#!/usr/bin/env python3
"""Pure tests of diagnostic isolation only; never start or interact with a runtime."""
import contextlib
import http.client
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

GUEST = runpy.run_path(str(Path(__file__).with_name("host-power-loss-guest.py")))
SNAPSHOT = GUEST["diagnostic_snapshot"]
NS = SNAPSHOT.__globals__
PRIVATE = "input that must never appear in diagnostic output"


class DiagnosticTests(unittest.TestCase):
    def test_each_probe_failure_does_not_suppress_others(self):
        names = ("boot", "livez", "readyz", "externalCriCheck", "externalDnsCheck",
                 "nodeConditions", "apiPodPhaseCounts", "runtime")
        for broken in names:
            calls = []
            def probe(name):
                calls.append(name)
                if name == broken:
                    raise TypeError(PRIVATE)
                return {"fixedFixtureProbe": True}
            fake = {
                "boot_identity": lambda: probe("boot"),
                "http_observation": lambda _, path: probe("livez" if path == "/livez" else "readyz"),
                "test_status": lambda args: probe("externalCriCheck" if args[-1] == "cri-check" else "externalDnsCheck"),
                "diagnostic_node": lambda _: probe("nodeConditions"),
                "diagnostic_pods": lambda _: probe("apiPodPhaseCounts"),
                "diagnostic_runtime": lambda _: probe("runtime"),
            }
            output = io.StringIO()
            with patch.dict(NS, fake), contextlib.redirect_stdout(output):
                result = SNAPSHOT(object())
            self.assertEqual(calls, list(names))
            self.assertEqual(result[broken], {"probeUnavailable": "TypeError"})
            self.assertEqual(sum(x == {"fixedFixtureProbe": True} for x in result.values()), len(names)-1)
            self.assertIn("DIAGNOSTIC: " + broken + " TypeError", output.getvalue())
            self.assertNotIn(PRIVATE, json.dumps(result)+output.getvalue())

    def test_http_parser_failure_is_fixed_and_not_disclosed(self):
        class Opener:
            def open(self, *args, **kwargs):
                raise http.client.BadStatusLine(PRIVATE)
        class F:
            env = {}
        with patch.dict(NS, {"run": lambda *a, **kw: b"synthetic-token"}), \
                patch.object(NS["ssl"], "create_default_context", return_value=None), \
                patch.object(NS["urllib"].request, "build_opener", return_value=Opener()):
            result = NS["http_observation"](F(), "/livez")
        self.assertEqual(result, {"httpCode": None, "transportUnavailable": True, "category": "BadStatusLine"})
        self.assertNotIn(PRIVATE, json.dumps(result))

    def test_null_pod_status_is_not_a_fatal_diagnostic(self):
        pods={"items":[{"metadata":{"labels":{"fault-fixture":"containerd-sigkill"}},"status": None},
                       {"metadata":{"labels":{"fault-fixture":"containerd-sigkill"}},"status":{"phase":"Running"}}]}
        with patch.dict(NS,{"diagnostic_api_json":lambda *a:pods}):
            self.assertEqual(NS["diagnostic_pods"](object()), {"other": 1, "Running": 1})

    def test_inventory_failure_preserves_runtime_states(self):
        class F:
            def runtime(self):
                return [{"id": "a"*64, "state": "SANDBOX_NOTREADY"}], []
        def unavailable():
            raise OSError(PRIVATE)
        output = io.StringIO()
        with patch.dict(NS, {"receipt_rows": unavailable}), contextlib.redirect_stdout(output):
            result = NS["diagnostic_runtime"](F())
        self.assertEqual(result["sandboxStates"], {"SANDBOX_NOTREADY": 1})
        self.assertEqual(result["runtimeInventory"], {"probeUnavailable": "OSError"})
        self.assertEqual(result["guardVerification"], {})
        self.assertNotIn(PRIVATE, json.dumps(result)+output.getvalue())


    def test_outer_journal_independent_of_guest_and_other_probe_failures(self):
        outer = runpy.run_path(str(Path(__file__).with_name("host-power-loss.py")))
        class Process:
            def poll(self):
                return None
        class Harness:
            proc = Process()
            known_ready = True
            def ssh(self, command, timeout):
                if "systemctl show" in command:
                    if command.endswith("bloodk8s-dns.service"):
                        raise OSError(PRIVATE)
                    return b"ActiveState=active\n"
                if "-n 200" in command:
                    raise OSError(PRIVATE)
                if command.endswith("bloodk8s-containerd.service"):
                    return ("RunPodSandbox failed to create sandbox " + PRIVATE + "\n").encode()
                return b""
            def phase(self, *args, **kwargs):
                raise AssertionError(PRIVATE)
        harness = Harness()
        with tempfile.TemporaryDirectory() as directory:
            harness.work = Path(directory)
            artifacts = harness.work / "output"
            artifacts.mkdir()
            outer["Guest"].diagnostics(harness, artifacts)
            units = json.loads((artifacts / "guest-unit-diagnostics.json").read_text())
            components = json.loads((artifacts / "guest-component-diagnostics.json").read_text())
            self.assertEqual(units["combinedJournalUnavailable"], "OSError")
            self.assertEqual(units["unitStates"]["bloodk8s-dns.service"], {"probeUnavailable": "OSError"})
            self.assertEqual(units["containerdFixedErrorCounts"]["failed to create sandbox"], 1)
            self.assertEqual(units["containerdOperationLineCounts"]["RunPodSandbox"]["failedOrError"], 1)
            self.assertEqual(components, {"componentDiagnosticUnavailable": "AssertionError"})
            self.assertNotIn(PRIVATE, json.dumps(units)+json.dumps(components))


if __name__ == "__main__":
    unittest.main()
