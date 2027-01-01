import copy, importlib.util, unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("mesh_service",Path(__file__).with_name("mesh-service-sync.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
A={"nodeName":"node-a","nodeUID":"uid-a","epoch":"a"*64,"podCIDR":"10.244.1.0/24","transportIPv4":"192.168.1.2","transportPort":51820,"publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}
B={"nodeName":"node-b","nodeUID":"uid-b","epoch":"b"*64,"podCIDR":"10.244.2.0/24","transportIPv4":"192.168.1.3","transportPort":51820,"publicKey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="}
R={"applied":True,"clusterID":"c"*64,"generation":2,"local":A,"peers":[B],"digest":"d"*64}
P={"clusterID":"c"*64,"meshGeneration":2,"stateRevision":1,"expiresAt":115,"local":{k:A[k] for k in ("nodeUID","epoch","podCIDR")},"meshReceiptDigest":"d"*64,
   "podBindings":[{"nodeUID":"uid-b","epoch":"b"*64,"podUID":"pod-b","sandboxID":"e"*64,"ip":"10.244.2.2"}],
   "services":[{"name":"web","namespace":"default","clusterIP":"10.96.0.2","ports":[{"protocol":"TCP","port":80,"endpoints":[{"ip":"10.244.2.2","port":8080}]}]}],
   "headlessServices":[{"name":"headless","namespace":"default","addresses":[{"ip":"10.244.2.2","hostname":"server"}],"srv":[{"ip":"10.244.2.2","hostname":"server","name":"http","protocol":"TCP","port":8080}]}]}
class MeshService(unittest.TestCase):
    def test_exact_remote_binding_and_local_hairpin(self):
        local,services,headless,expires=m.validate(P,R,100)
        rules=m.nat(local,services)
        self.assertIn("--to-destination 10.244.2.2:8080",rules)
        self.assertIn("-s 10.244.1.0/24 -d 10.244.1.0/24 -o blood0",rules)
        self.assertNotIn("-d 10.244.2.0/24 -o blood0",rules)
        zone=m.svc.render_zone(services,1,headless,"10.244.1.1")
        self.assertIn("web.default.svc.cluster.local. IN A 10.96.0.2",zone)
        self.assertIn("headless.default.svc.cluster.local. IN A 10.244.2.2",zone)
    def test_narrow_local_service_acceptance_never_broadens_remote(self):
        plan=copy.deepcopy(P)
        plan["podBindings"].append({"nodeUID":"uid-a","epoch":"a"*64,"podUID":"pod-a","sandboxID":"a"*64,"ip":"10.244.1.2"})
        plan["services"][0]["ports"][0]["endpoints"].append({"ip":"10.244.1.2","port":8080})
        local,services,_,expires=m.validate(plan,R,100)
        rules=m.fence_rules(local,services,expires)
        allowed=[r for r in rules if r[-1]=="ACCEPT"]
        self.assertEqual(len(allowed),2)
        for r in allowed:
            for pair in (("-i","blood0"),("-o","blood0"),("--ctorigsrc","10.244.1.0/24"),("--ctorigdst","10.96.0.2/32"),("--ctorigdstport","80"),("--ctstate","DNAT"),("--datestop",m.cutoff(expires))):
                self.assertEqual(r[r.index(pair[0])+1],pair[1])
            self.assertNotIn("10.244.2.2/32",r)
        self.assertIn("ORIGINAL",allowed[0]);self.assertIn("REPLY",allowed[1])
        self.assertIn("--dport",allowed[0]);self.assertIn("--sport",allowed[1]);self.assertIn("10.244.1.2/32",allowed[0]);self.assertIn("10.244.1.2/32",allowed[1])
        self.assertEqual(rules[-3],["-i","blood0","-o","blood0","-j","DROP"])
        self.assertEqual(rules[-2][-1],"RETURN");self.assertEqual(rules[-1],["-j","DROP"])
        self.assertEqual(m.fence_rules(local,services,closed=True),[["-j","DROP"]])
        local,remote,_,expires=m.validate(P,R,100)
        self.assertFalse(any(r[-1]=="ACCEPT" for r in m.fence_rules(local,remote,expires)))
    def test_stale_receipt_expired_lease_unbound_endpoint_wrong_scope(self):
        bad=[]
        for field,value in [("meshGeneration",1),("meshReceiptDigest","e"*64),("expiresAt",100),("expiresAt",131)]:
            bad.append(dict(P,**{field:value}))
        for field,value in [("ip","10.244.1.2"),("epoch","a"*64),("nodeUID","uid-c")]:
            p=copy.deepcopy(P);p["podBindings"][0][field]=value;bad.append(p)
        p=copy.deepcopy(P);p["services"][0]["ports"][0]["endpoints"][0]["ip"]="10.244.2.3";bad.append(p)
        for p in bad:
            with self.subTest(p=p),self.assertRaises(ValueError):m.validate(p,R,100)
        with self.assertRaises(ValueError):m.validate(P,dict(R,applied=False),100)
        with self.assertRaises(ValueError):m.validate(dict(P,ingressPolicies=[]),R,100)
    def test_purge_only_mesh_pod_or_service_vip(self):
        for ip in ["10.244.7.2","10.96.0.2"]:self.assertEqual(m.purge_address(ip),ip)
        for ip in ["192.168.1.2","127.0.0.1","10.244.0.2","10.244.255.2","10.244.7.1","10.244.7.255","10.96.0.255"]:
            with self.subTest(ip=ip),self.assertRaises(ValueError):m.purge_address(ip)
    def test_reused_pod_and_service_change_flushes_conntrack(self):
        p=copy.deepcopy(P);p["podBindings"][0]["podUID"]="pod-c";p["services"][0]["ports"][0]["port"]=81
        self.assertEqual(m.changed_ips(P,p),["10.244.2.2","10.96.0.2"])
        self.assertEqual(m.changed_ips(P,P),[])
if __name__=="__main__":unittest.main()
