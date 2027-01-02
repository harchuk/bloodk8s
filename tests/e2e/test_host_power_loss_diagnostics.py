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
        with patch.dict(NS, {"receipt_rows": unavailable, "run": lambda *a,**kw:unavailable(),
                             "diagnostic_api_json":lambda *a:unavailable()}), contextlib.redirect_stdout(output):
            result = NS["diagnostic_runtime"](F())
        self.assertEqual(result["sandboxStates"], {"SANDBOX_NOTREADY": 1})
        self.assertEqual(result["runtimeInventory"], {"probeUnavailable": "OSError"})
        self.assertEqual(result["guardVerification"], {})
        self.assertNotIn(PRIVATE, json.dumps(result)+output.getvalue())


    def test_actual_exit_event_order_parser_never_emits_private_ids(self):
        outer=runpy.run_path(str(Path(__file__).with_name("host-power-loss.py")))
        a,b,c,d,e,f=("a"*64,"b"*64,"c"*64,"d"*64,"e"*64,"f"*64)
        def row(ts,msg):
            return json.dumps({"__MONOTONIC_TIMESTAMP":str(ts),"MESSAGE":msg})
        def success(ts,sid):
            return row(ts,f'level=info msg="RunPodSandbox for synthetic returns sandbox id \"{sid}\""')
        def exit_(ts,sid,code,kind="sandbox"):
            # Two real containerd source messages are paired by same ID.
            field="sandbox_id" if kind=="sandbox container" else "container_id"
            suffix="" if code is None else f" exit_status:{code}"
            return row(ts,f'level=info msg="received {kind} exit event {field}:\"{sid}\"{suffix} exited_at:{{seconds:123}}"')
        def stop(ts,sid,op="StopPodSandbox"):
            return row(ts,f'level=info msg="{op} for \"{sid}\""')
        logs=[success(10,a), exit_(20,a,137), exit_(21,a,137,"sandbox container"), stop(30,a),
              success(100,b), stop(110,b), exit_(120,b,0), exit_(121,b,0,"sandbox container"),
              exit_(205,c,None), success(210,c), stop(220,c,"RemovePodSandbox"),
              exit_(300,d,1), success(400,e), exit_(410,e,2), exit_(411,e,3,"sandbox container"),
              success(500,f), "malformed " + PRIVATE]
        result=outer["sandbox_exit_sequence"]("\n".join(logs))
        selected=outer["sandbox_exit_sequence"]("\n".join(logs),only_id=a)
        self.assertEqual(selected["uniqueSandboxExitCodes"],{"137":1})
        self.assertEqual(selected["pairedSandboxExitEventTypes"],1)
        self.assertEqual(selected["monotonicEventOrderCounts"],
                         {"exitAfterObservedRunReturnNoPriorStopObserved":1,"stopOrRemoveObservedAfterFirstExit":1})
        self.assertEqual(result["uniqueSandboxExitCodes"],
                         {"137":1,"0":1,"fieldOmittedOrUnparsed":1,"1":1,"conflictingOrIncompleteEvents":1})
        self.assertEqual(result["monotonicEventOrderCounts"],
                         {"exitAfterObservedRunReturnNoPriorStopObserved":2,
                          "stopOrRemoveObservedAfterFirstExit":2,
                          "stopOrRemoveObservedBeforeOrAtFirstExit":1,
                          "exitBeforeObservedRunReturnNoPriorStopObserved":1,
                          "exitWithoutObservedRunReturn":1})
        self.assertEqual(result["pairedSandboxExitEventTypes"],3)
        self.assertEqual(result["runReturnWithoutObservedExit"],1)
        self.assertEqual(result["rejectedJournalRecords"],1)
        self.assertNotIn(PRIVATE,json.dumps(result))
        for sid in (a,b,c,d,e,f):self.assertNotIn(sid,json.dumps(result))

    def test_direct_runtime_classification_is_diagnostic_not_whole_acceptance(self):
        direct=runpy.run_path(str(Path(__file__).with_name("cri-only-power-loss.py")))
        classify=direct["classify_direct"]
        observed={"allObservationsReady":False,"finalReady":False,"actualFinalProcess":False,
                  "actualExactGuardIpam":True,"samples":30,"actualNotReadyOrAbsentSamples":30,"actualGuardIpamSuccessfulSamples":30}
        seq={"uniqueSandboxExitCodes":{"255":1},"pairedSandboxExitEventTypes":1,
             "monotonicEventOrderCounts":{"exitAfterObservedRunReturnNoPriorStopObserved":1}}
        self.assertEqual(classify(observed,seq),"direct-cri-reproduces-new-sandbox-exit255")
        for changed in (dict(seq,uniqueSandboxExitCodes={"137":1}),
                        dict(seq,pairedSandboxExitEventTypes=0),
                        dict(seq,monotonicEventOrderCounts={"stopOrRemoveObservedBeforeOrAtFirstExit":1}),{}):
            self.assertEqual(classify(observed,changed),"inconclusive")
        self.assertEqual(classify(dict(observed,actualGuardIpamSuccessfulSamples=0),seq),"inconclusive")
        ready=dict(observed,allObservationsReady=True,finalReady=True,actualFinalProcess=True)
        no_exit={"uniqueSandboxExitCodes":{},"runReturnWithoutObservedExit":1}
        self.assertEqual(classify(ready,no_exit),"direct-cri-new-sandbox-remains-ready-30s")
        self.assertEqual(classify(dict(ready,samples=1),no_exit),"inconclusive")
        self.assertEqual(classify(ready,seq),"inconclusive")

    def test_direct_post_probe_preserves_guard_when_inspect_fails(self):
        guest=runpy.run_path(str(Path(__file__).with_name("cri-only-power-loss-guest.py")))
        probe=guest["post_probe"]
        ns=probe.__globals__
        sid="a"*64;uid="bloodk8s-cri-only-after-cut-20270102";ip="10.244.0.2"
        def unavailable(*a,**kw):raise KeyError(PRIVATE)
        def private_file(path):
            if path.name==sid+".json":
                return json.dumps({"containerID":sid,"config":{"durableIPAM":True},"binding":{"ip":ip}}).encode()
            if path.name==ip:return (sid+"\r\neth0").encode()
            raise AssertionError("unexpected fixture file")
        live=[{"id":sid,"metadata":{"uid":uid},"labels":{"io.kubernetes.pod.uid":uid},"state":"SANDBOX_NOTREADY"}]
        with patch.dict(ns,{"all_sandboxes":lambda:live,"cri":unavailable,"run":lambda *a,**kw:b""}),              patch.dict(ns["COMMON"],{"private_file":private_file}):
            result=probe(sid,uid)
        self.assertEqual(result["listState"],"SANDBOX_NOTREADY")
        self.assertEqual(result["inspectError"],"KeyError")
        self.assertEqual(result["guard"],"ok")
        self.assertNotIn(PRIVATE,json.dumps(result))
        self.assertNotIn(sid,json.dumps(result))

    def test_dedicated_restart_refused_without_exact_failed_direct_assignment(self):
        guest=runpy.run_path(str(Path(__file__).with_name("cri-only-power-loss-guest.py")))
        restart=guest["restart_exact_runtime"]
        ns=restart.__globals__
        sid="a"*64;uid="bloodk8s-cri-only-after-cut-20270102"
        from unittest.mock import Mock
        call=Mock()
        for probe in ({"listState":"SANDBOX_READY","guard":"ok"},
                      {"listState":"SANDBOX_NOTREADY","guard":"unavailable"},
                      {"listState":"absent","guard":"ok"},
                      {"listState":"SANDBOX_NOTREADY","guard":"ok","inspectState":"SANDBOX_READY","process":"unavailable"},
                      {"listState":"SANDBOX_NOTREADY","guard":"ok","inspectState":"SANDBOX_NOTREADY","process":"owned"}):
            with patch.dict(ns,{"post_probe":lambda *a:probe,"run":call}):
                with self.assertRaises(AssertionError):
                    restart({"sandboxId":sid,"uid":uid},{},"config")
        with patch.dict(ns,{"run":call}):
            with self.assertRaises(AssertionError):
                restart({"sandboxId":sid,"uid":"foreign"},{},"config")
        call.assert_not_called()

    def test_empty_before_direct_run_rejects_every_nonempty_inventory(self):
        guest=runpy.run_path(str(Path(__file__).with_name("cri-only-power-loss-guest.py")))
        empty=guest["require_exact_empty_inventory"]
        ns=empty.__globals__
        counts={"sandboxCount":0,"receiptCount":0,"vethCount":0,"ipamOwnerCount":0}
        with patch.dict(ns,{"untouched_inventory_counts":lambda:counts}):
            self.assertEqual(empty(),counts)
        for key in counts:
            with patch.dict(ns,{"untouched_inventory_counts":lambda:dict(counts,**{key:1})}):
                with self.assertRaises(AssertionError):empty()
        with patch.dict(ns,{"untouched_inventory_counts":lambda:{"sandboxCount":0}}):
            with self.assertRaises(AssertionError):empty()

    def test_outer_accepts_exact_guest_empty_inventory_wire(self):
        outer=runpy.run_path(str(Path(__file__).with_name("cri-only-power-loss.py")))
        validate=outer["exact_post_cut_empty_inventory"]
        counts={"sandboxCount":0,"receiptCount":0,"vethCount":0,"ipamOwnerCount":0}
        after={"actualOldSandboxCountBeforeRun":0,"actualPostCutEmptyInventoryBeforeRun":counts}
        self.assertEqual(validate(after),counts)
        for key in counts:
            with self.assertRaises(AssertionError):
                validate(dict(after,actualPostCutEmptyInventoryBeforeRun=dict(counts,**{key:1})))
        with self.assertRaises(AssertionError):validate({"actualOldSandboxCountBeforeNewRun":0})
        with self.assertRaises(AssertionError):validate({"actualOldSandboxCountBeforeRun":0})
        with self.assertRaises(AssertionError):validate(dict(after,actualOldSandboxCountBeforeRun=1))

    def test_exact_cached_pause_image_wire_rejects_missing_or_changed_identity(self):
        guest=runpy.run_path(str(Path(__file__).with_name("cri-only-power-loss-guest.py")))
        inspect=guest["exact_cached_pause_image"]
        ns=inspect.__globals__
        image="sha256:"+"a"*64;digest="registry.k8s.io/pause@sha256:"+"b"*64
        status={"id":image,"repoTags":["registry.k8s.io/pause:3.10"],"repoDigests":[digest],"size":"1234"}
        with patch.dict(ns,{"cri":lambda *args:json.dumps({"status":status}).encode()}):
            actual=inspect()
        self.assertEqual(actual,{"imageId":image,"repoDigest":digest,"imageBytes":1234})
        for altered in (dict(status,repoTags=[]),dict(status,id="unknown"),dict(status,repoDigests=[]),dict(status,size="0"),dict(status,size=1234),dict(status,size="18446744073709551616")):
            with patch.dict(ns,{"cri":lambda *args:json.dumps({"status":altered}).encode()}):
                with self.assertRaises(AssertionError):inspect()
        guest_same=guest["require_same_cached_pause_image"]
        with patch.dict(ns,{"exact_cached_pause_image":lambda:actual}):
            self.assertEqual(guest_same(actual),actual)
            for changed in ({},dict(actual,imageId="sha256:"+"c"*64),dict(actual,imageBytes=True)):
                with self.assertRaises(AssertionError):guest_same(changed)
        outer=runpy.run_path(str(Path(__file__).with_name("cri-only-power-loss.py")))
        same=outer["exact_same_cached_image"]
        self.assertEqual(same({"actualCachedPauseImage":actual},{"actualCachedPauseImageBeforeRun":actual}),actual)
        for changed in ({}, {"actualCachedPauseImageBeforeRun":dict(actual,imageId="sha256:"+"c"*64)},
                        {"actualCachedPauseImageBeforeRun":dict(actual,imageBytes=1235)}):
            with self.assertRaises(AssertionError):same({"actualCachedPauseImage":actual},changed)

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
