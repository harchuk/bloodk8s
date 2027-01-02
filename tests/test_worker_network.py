import base64
import importlib.util
from pathlib import Path
import unittest
import io
from unittest import mock
from contextlib import redirect_stderr
spec=importlib.util.spec_from_file_location("worker_network",Path(__file__).parents[1]/"scripts/worker-network.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def plan():
    return {"clusterID":"c"*64,"generation":4,"local":{
        "nodeName":"worker-a","nodeUID":"bloodk8s-31","epoch":"a"*64,
        "podCIDR":"10.244.7.0/24","transportIPv4":"192.168.50.8","transportPort":51820,
        "publicKey":base64.b64encode(bytes([7])*32).decode()},"peers":[]}
class WorkerNetworkTest(unittest.TestCase):
    def test_opt_in_fixed_stage_only_never_logs_exception_or_masks_failure(self):
        secret="private-address:credential"
        for enabled in ("0","1"):
            with mock.patch.dict(m.os.environ,{"BLOODK8S_WORKER_DIAGNOSTICS":enabled}),redirect_stderr(io.StringIO()) as captured:
                with self.assertRaisesRegex(ValueError,secret):
                    with m.diagnostic_stage("cni-write"):raise ValueError(secret)
                expected="worker network refused stage: cni-write\n" if enabled=="1" else ""
                self.assertEqual(captured.getvalue(),expected)
        with mock.patch.dict(m.os.environ,{"BLOODK8S_WORKER_DIAGNOSTICS":"1"}),mock.patch("builtins.print",side_effect=OSError("stderr closed")):
            with self.assertRaisesRegex(ValueError,secret):
                with m.diagnostic_stage("receipt-identity"):raise ValueError(secret)
    def test_cni_render_exact_identity_and_no_cross_node_snat(self):
        p=plan();cfg=m.cni_config(p)
        bridge,guard=cfg["plugins"]
        self.assertFalse(bridge["ipMasq"])
        self.assertEqual(bridge["ipam"]["ranges"],[[{"subnet":"10.244.7.0/24","gateway":"10.244.7.1"}]])
        self.assertEqual(guard["podCIDR"],"10.244.7.0/24")
        self.assertEqual(guard["meshAssignment"],{"receipt":str(m.MESH/"receipt.json"),"clusterID":"c"*64,"nodeUID":"bloodk8s-31","epoch":"a"*64,"minimumGeneration":4})
        self.assertEqual(m.bridge_identity(p),"bloodk8s-worker:"+("c"*64)+":bloodk8s-31:"+("a"*64))
    def test_legacy_reserved_and_bad_network_assignments_refused(self):
        for cidr in ("10.244.0.0/24","10.244.255.0/24","10.244.7.1/24","10.245.7.0/24","10.244.7.0/25"):
            p=plan();p["local"]["podCIDR"]=cidr
            with self.assertRaises(ValueError):m.cni_config(p)
if __name__=="__main__":unittest.main()
