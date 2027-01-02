import hashlib
import importlib.util
import pathlib
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("blood_openapi",ROOT/"scripts/generate-openapi.py")
g=importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


def varint(data,offset):
    n=0
    shift=0
    while True:
        byte=data[offset]
        offset+=1
        n|=(byte&0x7f)<<shift
        if byte<128:
            return n,offset
        shift+=7
        if shift>=70:
            raise ValueError("invalid protobuf varint")


def len_fields(data):
    """Parse exact length-delimited field boundaries in generated messages."""
    fields=[]
    offset=0
    while offset<len(data):
        number,offset=varint(data,offset)
        if number&7!=2:
            raise ValueError("unexpected wire type")
        length,offset=varint(data,offset)
        end=offset+length
        if end>len(data):
            raise ValueError("invalid protobuf length")
        fields.append((number>>3,data[offset:end]))
        offset=end
    return fields


def protobuf_paths_defs(body):
    d=dict(len_fields(body))
    # Paths paths=field 2 NamedPathItem; Definitions map=field 1 NamedSchema.
    paths={dict(len_fields(v))[1].decode():dict(len_fields(v))[2] for n,v in len_fields(d[8]) if n==2}
    defs={dict(len_fields(v))[1].decode():dict(len_fields(v))[2] for n,v in len_fields(d[9]) if n==1}
    return paths,defs


class OpenAPIGates(unittest.TestCase):
    def test_independent_v2_json_and_protobuf_scopes(self):
        base_paths,base_defs=protobuf_paths_defs(g.document_pb())
        for secret in (False,True):
            for net in (False,True):
                with self.subTest(secret=secret,network=net):
                    doc=g.v2_document(secret,net)
                    paths,defs=protobuf_paths_defs(g.document_pb(secret,net))
                    self.assertEqual(set(paths),set(doc["paths"]))
                    self.assertEqual(set(defs),set(doc["definitions"]))
                    self.assertEqual("io.bloodk8s.Secret" in defs,secret)
                    self.assertEqual("io.bloodk8s.SecretList" in defs,secret)
                    self.assertEqual("io.bloodk8s.NetworkPolicy" in defs,net)
                    self.assertEqual("io.bloodk8s.NetworkPolicyList" in defs,net)
                    self.assertEqual("/api/v1/namespaces/{ns}/secrets" in paths,secret)
                    self.assertEqual("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies" in paths,net)
                    for k,v in base_paths.items():
                        self.assertEqual(v,paths[k])
                    for k,v in base_defs.items():
                        self.assertEqual(v,defs[k])

    def test_v3_hashes_and_independent_core_network_visibility(self):
        base=g.v3_index()
        for secret in (False,True):
            for net in (False,True):
                with self.subTest(secret=secret,network=net):
                    idx=g.v3_index(secret,net)["paths"]
                    self.assertEqual(g.NETWORK_GROUP in idx,net)
                    core=g.v3_document("api/v1",secret,net)
                    self.assertEqual("io.bloodk8s.Secret" in core["components"]["schemas"],secret)
                    self.assertNotIn("io.bloodk8s.NetworkPolicy",core["components"]["schemas"])
                    for group,entry in idx.items():
                        body=g.compact(g.v3_document(group,secret,net))
                        self.assertEqual(entry["serverRelativeURL"],"/openapi/v3/"+group+"?hash="+hashlib.sha256(body.encode()).hexdigest())
                        if group!="api/v1" and group!=g.NETWORK_GROUP:
                            self.assertEqual(entry,base["paths"][group])
                    if net:
                        np=g.v3_document(g.NETWORK_GROUP,secret,net)
                        self.assertNotIn("io.bloodk8s.Secret",np["components"]["schemas"])
                        self.assertIn("io.bloodk8s.NetworkPolicy",np["components"]["schemas"])
                    else:
                        with self.assertRaises(ValueError):
                            g.v3_document(g.NETWORK_GROUP,secret,net)
                    self.assertEqual(idx["api/v1"]==base["paths"]["api/v1"],not secret)

    def test_schema_describes_only_supported_features(self):
        s=g.v3_document("api/v1",True)["components"]["schemas"]["io.bloodk8s.Secret"]["properties"]
        self.assertEqual(s["data"]["additionalProperties"]["format"],"byte")
        self.assertEqual(s["type"]["enum"],["Opaque"])
        self.assertTrue(s["stringData"]["writeOnly"])
        self.assertNotIn("status",s)
        np=g.v3_document(g.NETWORK_GROUP,False,True)["components"]["schemas"]
        p=np["io.bloodk8s.NetworkPolicySpec"]["properties"]
        self.assertEqual(set(p),{"podSelector","policyTypes","ingress","egress"})
        self.assertEqual(p["policyTypes"]["items"]["enum"],["Ingress","Egress"])
        self.assertEqual(np["io.bloodk8s.NetworkPolicyPort"]["properties"]["protocol"]["enum"],["TCP","UDP"])
        self.assertEqual(set(np["io.bloodk8s.NetworkPolicyPeer"]["properties"]),{"podSelector","namespaceSelector"})
        self.assertNotIn("status",np["io.bloodk8s.NetworkPolicy"]["properties"])

    def test_cluster_rbac_exact_scope(self):
        group="apis/rbac.authorization.k8s.io/v1"
        prefix="/"+group
        for secret in (False,True):
            for network in (False,True):
                v2=g.v2_document(secret,network)
                v3=g.v3_document(group,secret,network)
                for paths,defs in ((v2["paths"],v2["definitions"]),(v3["paths"],v3["components"]["schemas"])):
                    for name,kind in (("clusterroles","ClusterRole"),("clusterrolebindings","ClusterRoleBinding")):
                        self.assertEqual(set(paths[prefix+"/"+name]),{"get","post"})
                        self.assertEqual(set(paths[prefix+"/"+name+"/{name}"]),{"get","put","patch","delete"})
                        self.assertNotIn(prefix+"/namespaces/{ns}/"+name,paths)
                        self.assertIn("io.bloodk8s."+kind+"List",defs)
                    self.assertNotIn("aggregationRule",defs["io.bloodk8s.ClusterRole"]["properties"])
                    self.assertNotIn("nonResourceURLs",defs["io.bloodk8s.PolicyRule"]["properties"])
                    self.assertEqual(defs["io.bloodk8s.ClusterRoleRef"]["properties"]["kind"]["enum"],["ClusterRole"])
    def test_self_subject_review_is_create_only(self):
        group="apis/authorization.k8s.io/v1"
        route="/"+group+"/selfsubjectaccessreviews"
        for doc in (g.v2_document(),g.v3_document(group)):
            self.assertEqual(set(doc["paths"][route]),{"post"})
            defs=doc.get("definitions",doc.get("components",{}).get("schemas"))
            self.assertNotIn("io.bloodk8s.SelfSubjectAccessReviewList",defs)
            review=defs["io.bloodk8s.SelfSubjectAccessReview"]
            self.assertEqual(set(review["properties"]["spec"]["properties"]),{"resourceAttributes"})
            self.assertNotIn("user",review["properties"]["spec"]["properties"])
    def test_dry_run_is_bounded_to_managed_write_routes(self):
        allowed={
            "/api/v1/namespaces/{ns}/configmaps","/api/v1/namespaces/{ns}/configmaps/{name}",
            "/api/v1/namespaces/{ns}/services","/api/v1/namespaces/{ns}/services/{name}",
            "/apis/apps/v1/namespaces/{ns}/deployments","/apis/apps/v1/namespaces/{ns}/deployments/{name}",
        }
        for path,methods in g.v2_document()["paths"].items():
            for method,op in methods.items():
                params=[p for p in op.get("parameters",[]) if p.get("name")=="dryRun"]
                if path in allowed and method in ("post","put","patch"):
                    self.assertEqual(len(params),1)
                    self.assertEqual(params[0]["enum"],["All"])
                    self.assertIn("remote etcd uses exact storage plan capacity",params[0]["description"])
                else:
                    self.assertFalse(params)
    def test_scale_metadata_is_identity_only(self):
        v2=g.v2_document(False,False)
        apps=g.v3_document("apis/apps/v1",False,False)
        for defs in (v2["definitions"],apps["components"]["schemas"]):
            self.assertEqual(set(defs["io.bloodk8s.ScaleMetadata"]["properties"]),{"name","namespace","uid","resourceVersion","creationTimestamp"})

    def test_service_apply_topology(self):
        v2=g.v2_document(False,False)
        v3=g.v3_document("api/v1",False,False)
        for defs in (v2["definitions"],v3["components"]["schemas"]):
            spec=defs["io.bloodk8s.ServiceSpec"]["properties"]
            self.assertEqual(spec["selector"]["x-kubernetes-map-type"],"atomic")
            self.assertEqual(spec["ports"]["x-kubernetes-list-map-keys"],["port","protocol"])
            self.assertEqual(spec["ports"]["x-kubernetes-list-type"],"map")
            self.assertIn("managedFields",defs["io.bloodk8s.ServiceMetadata"]["properties"])
        patch="/api/v1/namespaces/{ns}/services/{name}"
        self.assertIn("application/apply-patch+yaml",v2["paths"][patch]["patch"]["consumes"])
        self.assertIn("application/apply-patch+yaml",v3["paths"][patch]["patch"]["requestBody"]["content"])
        _,defs=protobuf_paths_defs(g.document_pb())
        service=defs["io.bloodk8s.ServiceSpec"]
        self.assertIn(b"x-kubernetes-map-type",service)
        self.assertIn(b"x-kubernetes-list-map-keys",service)

    def test_fragment_generation(self):
        # Render asserts byte-exact fragment reconstruction in all gate modes.
        v2=g.render()
        v3=g.render_v3()
        self.assertIn("secrets_enabled:bool,network_enabled:bool",v2)
        self.assertIn("secrets_enabled:bool,network_enabled:bool",v3)
        self.assertIn("if network_enabled{document(req,path,NETWORK_HASH,NETWORK_DOC)}else{http.Response.text(404",v3)


if __name__=="__main__":
    unittest.main()
