"""Pure fixture regression tests: no synthetic VM, Pod or runtime claim."""
import contextlib
import copy
import json
import io
from pathlib import Path
import runpy
import subprocess
import tempfile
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
    def test_fresh_reauthorization_requires_new_owner_sequence_and_local_kernel_proof(self):
        validate=FIXTURE["observed_worker_current"];semantic=FIXTURE["semantic_service"];epoch="a"*64;digest="b"*64;node_uid="bloodk8s-4";enrollment_uid="bloodk8s-2"
        node={"metadata":{"name":"worker-a","uid":node_uid,"annotations":{"bloodk8s.io/worker-session-epoch":epoch,"bloodk8s.io/worker-enrollment-uid":enrollment_uid,"bloodk8s.io/worker-enrollment-generation":"1"}}}
        identity={"epoch":epoch,"enrollmentUid":enrollment_uid,"enrollmentGeneration":1,"nodeUID":node_uid}
        plan={"stateRevision":106,"expiresAt":123,"services":[],"podBindings":[]}
        server={"session":dict(identity,sequence=12,lastHeartbeatUnixSeconds=104),"mesh":dict(identity,receiptDigest=digest,plan={"generation":2},ackSequence=13),"capability":{"active":True,"sequence":14,"leaseUntilUnixSeconds":112},"service":plan}
        local={"kernelActive":True,"session":{"node":"worker-a","uid":enrollment_uid,"epoch":epoch,"generation":1,"seq":12},"ack":dict(identity,receiptDigest=digest,meshGeneration=2,sequence=13,observedUnixSeconds=104,leaseUntilUnixSeconds=124),"service":{"applied":True,"dnsReady":True,"stateRevision":105,"expiresAt":122,"meshReceiptDigest":digest,"meshGeneration":2,"local":{"nodeUID":node_uid,"epoch":epoch}},"serviceSemanticDigest":semantic(plan)}
        floor={"sequences":{"heartbeat":11,"mesh":12,"capability":13},"wall":103,"revision":104}
        self.assertTrue(validate(node,server,local,105,floor))
        for mutation in (lambda a,b:a["session"].update(sequence=11),lambda a,b:a["capability"].update(sequence=13),lambda a,b:a["capability"].update(active=False),lambda a,b:b.update(kernelActive=False),lambda a,b:b["ack"].update(observedUnixSeconds=103),lambda a,b:b["service"].update(stateRevision=104),lambda a,b:b["ack"].update(epoch="c"*64),lambda a,b:b.update(serviceSemanticDigest="c"*64)):
            a,b=copy.deepcopy(server),copy.deepcopy(local);mutation(a,b)
            self.assertFalse(validate(node,a,b,105,floor))
        compile(FIXTURE["LOCAL_LEASE_PROBE"],"guest-read-only-probe","exec")
    def test_sampled_availability_does_not_claim_uninterrupted_network(self):
        summarize=FIXTURE["sampled_availability"]
        result=summarize([(0.,1.,True),(1.5,2.5,False),(3.,4.,False),(5.,6.,True)],2.,7.)
        self.assertEqual(result["crossFaultProbes"],1)
        self.assertEqual(result["postFaultProbes"],2)
        self.assertEqual(result["postFaultFailedProbes"],1)
        self.assertEqual(result["firstSuccessfulOriginalClientProbeMs"],4000)
        self.assertEqual(result["reauthorizedTrafficVerifiedMs"],5000)
        self.assertFalse(result["uninterruptedConnectivityClaimed"])
    def test_guest_observation_only_allows_get_operations(self):
        guest=Guest.__new__(Guest);guest.ssh=mock.Mock(return_value=json.dumps({"status":200,"body":{"epoch":"a"*64}}).encode())
        self.assertEqual(guest.node_read("session"),{"epoch":"a"*64})
        self.assertEqual(guest.ssh.call_args.kwargs["input"],b"")
        with self.assertRaises(AssertionError):guest.node_read("mesh-ack","a"*64)
    def test_readiness_summary_omits_freeform_and_private_material(self):
        secret="never-publish-private-body"
        node={"metadata":{"name":"worker-a","annotations":{"private":secret}},"spec":{"podCIDR":"10.244.1.0/24","unschedulable":True},"status":{"allocatable":{"pods":"0"},"conditions":[{"type":"Ready","status":"False","reason":"WorkerCapabilityUnverified","message":secret}]}}
        pod={"metadata":{"name":"probe","annotations":{"bloodk8s.io/node-sandbox-proof":secret}},"spec":{"nodeName":"worker-a","containers":[{"env":[secret]}]},"status":{"phase":"Pending","conditions":[{"type":"Ready","status":"False","reason":"SandboxPending","message":secret}]}}
        summary=FIXTURE["readiness_summary"]([node],[pod])
        self.assertEqual(summary["nodes"][0]["conditions"][0]["reason"],"WorkerCapabilityUnverified")
        self.assertEqual(summary["nodes"][0]["allocatablePods"],"0")
        self.assertTrue(summary["healthPods"][0]["proofPresent"])
        self.assertNotIn(secret,str(summary))
    def test_missing_guest_diagnostic_ssh_is_recorded(self):
        guest=Guest.__new__(Guest);guest.name="worker-a";guest.process=mock.Mock();guest.process.poll.return_value=None
        guest.ssh=mock.Mock(side_effect=subprocess.TimeoutExpired(["ssh","secret-path"],30))
        with tempfile.TemporaryDirectory() as d:
            target=Path(d);guest.collect_worker_diagnostics(target)
            data=(target/"worker-a-worker.log").read_text()
            self.assertIn("TimeoutExpired",data)
            self.assertIn("serial console",data)
            self.assertNotIn("secret-path",data)
            self.assertEqual(guest.ssh.call_args.kwargs,{"timeout":30})
    def test_status_readUsesFixedGetAndPreservesActualHttpStatus(self):
        reader=FIXTURE["status_read"]
        response=mock.Mock(status=503);response.read.return_value=b"not leader"
        conn=mock.Mock();conn.getresponse.return_value=response
        with mock.patch.dict(reader.__globals__,{"StableLBRead":mock.Mock(return_value=conn)}):
            value,timing=reader(16443,mock.Mock(),"private-token","/api/v1/nodes")
            self.assertIsNone(value);self.assertEqual(timing["status"],503)
            self.assertNotIn("private-token",str(timing))
            self.assertEqual(conn.request.call_args.args,("GET","/api/v1/nodes"))
            conn.close.assert_called_once()
            with self.assertRaises(AssertionError):reader(16443,mock.Mock(),"x","/internal/v1/nodes")
    def test_stable_lb_read_keeps_real_server_hostname_verification(self):
        cls=FIXTURE["StableLBRead"];context=FIXTURE["ssl"].create_default_context();raw=mock.Mock()
        self.assertTrue(context.check_hostname)
        conn=cls(FIXTURE["COMMON"],16443,context=context,timeout=8)
        with mock.patch.object(FIXTURE["socket"],"create_connection",return_value=raw) as connect, mock.patch.object(context,"wrap_socket") as wrap:
            conn.connect()
            connect.assert_called_once_with((FIXTURE["API_IP"],16443),8)
            wrap.assert_called_once_with(raw,server_hostname=FIXTURE["COMMON"])
    def test_only_actual_qmp_kvm_enabled_can_select_hardware_acceleration(self):
        choose=FIXTURE["select_accelerator"]
        with mock.patch.dict(FIXTURE["os"].environ,{"BLOODK8S_VM_KVM":"1"}):
            with mock.patch.object(FIXTURE["os"].path,"exists",return_value=False),mock.patch.dict(choose.__globals__,{"run":mock.Mock()}) as env:
                self.assertEqual(choose(),("tcg,thread=multi","max","device-unavailable"))
                env["run"].assert_not_called()
            with mock.patch.object(FIXTURE["os"].path,"exists",return_value=True),mock.patch.object(FIXTURE["os"],"access",return_value=True):
                for output,expected in ((b'{"return":{"present":true,"enabled":true},"id":"actual-kvm"}\n',"kvm"),(b'{"return":{"present":true,"enabled":false},"id":"actual-kvm"}\n',"tcg,thread=multi"),(b'bad response',"tcg,thread=multi")):
                    run=mock.Mock(return_value=output)
                    with mock.patch.dict(choose.__globals__,{"run":run}):self.assertEqual(choose()[0],expected)
                    self.assertIn("-qmp",run.call_args.args)
                    self.assertIn(b"query-kvm",run.call_args.kwargs["input"])
                with mock.patch.dict(choose.__globals__,{"run":mock.Mock(side_effect=subprocess.TimeoutExpired(["qemu"],10))}):self.assertEqual(choose()[0],"tcg,thread=multi")
    def test_actual_guest_http_transport_is_bounded_execsync(self):
        guest=Guest.__new__(Guest);guest.ssh=mock.Mock(return_value=b"response")
        self.assertEqual(guest.pod_request("a"*64,"http://10.244.7.2:8080/"),b"response")
        command=guest.ssh.call_args.args[0]
        self.assertIn("exec --sync --timeout 5 ",command)
        self.assertIn("wget -T 4 -q -O - http://10.244.7.2:8080/",command)
        self.assertEqual(guest.ssh.call_args.kwargs,{"timeout":12})
        with self.assertRaises(AssertionError):guest.pod_request("a"*64,"http://example/;invalid")

if __name__=="__main__":unittest.main()
