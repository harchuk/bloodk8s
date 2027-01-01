import importlib.util
import unittest
from pathlib import Path
import copy

spec=importlib.util.spec_from_file_location("mesh_sync", Path(__file__).parent/"mesh-sync.py")
mesh=importlib.util.module_from_spec(spec);spec.loader.exec_module(mesh)

def row(slot,key,uid):
    return {"nodeName":f"node-{uid}","nodeUID":f"uid-{uid}","epoch":uid*64,
            "podCIDR":f"10.244.{slot}.0/24","transportIPv4":f"192.168.50.{slot+1}",
            "transportPort":51820,"publicKey":key}
A=row(1,"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","a")
B=row(2,"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","b")
C=row(3,"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=","c")

def plan(gen=2,peers=None):
    return {"clusterID":"d"*64,"generation":gen,"local":copy.deepcopy(A),"peers":copy.deepcopy([B] if peers is None else peers)}
def receipt(data,seen=None):
    return {"clusterID":data["clusterID"],"generation":data["generation"],"local":data["local"],
            "peers":data["peers"],"seen":data["peers"] if seen is None else seen,"digest":mesh.digest(data),"applied":True}

class MeshTest(unittest.TestCase):
    def test_peer_acceptance_only_exact_non_dnat_scope(self):
        rules=mesh.forward_rules(A,[B])
        self.assertEqual(len(rules),10)
        for offset,ingress,egress,src,dst in ((0,mesh.WG,mesh.BRIDGE,B["podCIDR"],A["podCIDR"]),(3,mesh.BRIDGE,mesh.WG,A["podCIDR"],B["podCIDR"]),(6,mesh.BRIDGE,mesh.BRIDGE,A["podCIDR"],A["podCIDR"])):
            scope=["-i",ingress,"-o",egress,"-s",src,"-d",dst]
            self.assertEqual(rules[offset],[*scope,"-m","conntrack","--ctstate","DNAT","--ctorigdst",str(mesh.SERVICES),"-j","RETURN"])
            self.assertEqual(rules[offset+1],[*scope,"-m","conntrack","--ctstate","DNAT","-j","DROP"])
            self.assertEqual(rules[offset+2],[*scope,"-m","conntrack","--ctstate","NEW,ESTABLISHED,RELATED","-j","ACCEPT"])
        self.assertEqual(rules[-1],["-j","DROP"])
        self.assertEqual(mesh.forward_rules(A,[],False),[["-j","DROP"]])
        self.assertEqual(mesh.forward_rules(A,[B],False),[["-j","DROP"]])
        self.assertIn(("FORWARD",["-i",mesh.BRIDGE,"-o",mesh.BRIDGE],mesh.FWD),mesh.mesh_hook_specs())
        self.assertEqual(mesh.normalized_forward(rules[2]),mesh.normalized_forward([word if word!="NEW,ESTABLISHED,RELATED" else "RELATED,NEW,ESTABLISHED" for word in rules[2]]))
        self.assertEqual({spec[1][0] for spec in mesh.mesh_hook_specs() if spec[2]==mesh.SERVICE_FENCE},{"-i","-o"})
    def test_strict_plan(self):
        self.assertEqual(mesh.validate(plan()),(A,[B]))
        for field,bad in [("transportIPv4","10.244.8.7"),("transportIPv4","127.0.0.2"),("transportPort",True),
                          ("podCIDR","10.244.0.0/24"),("podCIDR","10.244.2.0/25"),("publicKey","bad"),
                          ("epoch","wrong"),("podCIDR","10.244.1.0/24"),("publicKey",A["publicKey"])]:
            broken=plan();broken["peers"][0][field]=bad
            with self.subTest(field=field,bad=bad),self.assertRaises(ValueError):mesh.validate(broken)
    def test_monotonic_exact_identity(self):
        old=receipt(plan())
        mesh.check_transition(old,plan())
        for data in [plan(1),plan(2,[]),dict(plan(3),clusterID="e"*64),dict(plan(3),local=C)]:
            with self.subTest(data=data),self.assertRaises(ValueError):mesh.check_transition(old,data)
        mesh.check_transition(old,plan(3,[]))
        retired=receipt(plan(3,[]),seen=[B])
        with self.assertRaises(ValueError):mesh.check_transition(retired,plan(4,[B]))
        with self.assertRaises(ValueError):mesh.check_transition(retired,plan(4,[dict(C,podCIDR=B["podCIDR"])]))
        mesh.check_transition(retired,plan(4,[C]))
    def test_owned_route_is_narrow(self):
        self.assertTrue(mesh.owned({"protocol":242,"metric":42760,"type":"blackhole","dst":"10.244.0.0/16"}))
        self.assertTrue(mesh.owned({"protocol":"242","metric":42760,"dev":"bloodwg0","dst":"10.244.2.0/24"}))
        self.assertFalse(mesh.owned({"protocol":"static","metric":42760,"dev":"bloodwg0","dst":"10.244.2.0/24"}))
        self.assertFalse(mesh.owned({"protocol":242,"metric":42760,"dev":"eth0","dst":"10.244.2.0/24"}))

if __name__=="__main__":unittest.main()
