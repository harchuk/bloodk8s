#!/usr/bin/env python3
"""Generate the native OpenAPI v2 document and Kubernetes protobuf representation.

The schemas describe supported API fields, not all upstream Kubernetes fields.
The generated wire format follows google/gnostic-models v0.6.8 OpenAPIv2.proto
(Apache-2.0). No runtime dependency on this generator or gnostic is needed.
"""
import argparse
import json
import re
from pathlib import Path

GVK = "x-kubernetes-group-version-kind"

def primitive(kind, description=None, **fields):
    return {"type": kind, **({"description": description} if description else {}), **fields}

S = primitive("string")
I = primitive("integer", format="int64")
B = primitive("boolean")
Q = primitive("string", "CPU or memory quantity in Kubernetes quantity syntax.", format="quantity")
PORT = primitive("integer", format="int32")
# Kubernetes v2 IntOrString is represented without a primitive type (format alone).
INT_OR_STRING = {"format": "int-or-string", "description": "Numeric port or named container port."}
def array(item):
    return {"type": "array", "items": item}

def mapping(item):
    return {"type": "object", "additionalProperties": item}

def record(properties=None, required=(), description=None):
    return {"type": "object", "properties": properties or {}, **({"required": list(required)} if required else {}), **({"description": description} if description else {})}

def ref(name):
    return {"$ref": "#/definitions/io.bloodk8s." + name}

D = {}
def define(name, schema):
    D["io.bloodk8s." + name] = schema
    return ref(name)

labelmap = mapping(S)
owner = define("OwnerReference", record({"apiVersion": S, "kind": S, "name": S, "uid": S, "controller": B, "blockOwnerDeletion": B}, ["apiVersion","kind","name","uid"]))
meta = define("ObjectMeta", record({"name": S,"namespace": S,"labels": labelmap,"annotations": labelmap,"uid": S,"resourceVersion": S,"creationTimestamp":S,"generation":I,"ownerReferences":array(owner),"finalizers":array(S),"deletionTimestamp":S}, description="Object metadata. UID, owner references, timestamps and other server-owned fields may not be supplied by arbitrary clients."))
resources = define("ResourceRequirements", record({"requests":record({"cpu":Q,"memory":Q}),"limits":record({"cpu":Q,"memory":Q})}, description="CPU and memory requests/limits; other resource types are not implemented."))
env = define("EnvVar", record({"name":S,"value":S}, ["name"]))
container_port = define("ContainerPort", record({"name":S,"containerPort":PORT,"protocol":S}, ["containerPort"]))
container = define("Container", record({"name":S,"image":S,"imagePullPolicy":S,"command":array(S),"args":array(S),"env":array(env),"workingDir":S,"ports":array(container_port),"resources":resources},["name","image"],"Container image, command, environment and resource settings."))
toleration = define("Toleration", record({"key":S,"operator":S,"value":S,"effect":S},description="Equal (default) or Exists for NoSchedule; omitted effect matches all supported taint effects."))
pod_spec = define("PodSpec",record({"containers":array(container),"restartPolicy":S,"nodeName":S,"nodeSelector":labelmap,"tolerations":array(toleration)},["containers"],"Single-node Pod specification. nodeName is scheduler-owned; nodeSelector matches exact labels."))
condition = define("Condition", record({"type": S,"status": S,"reason":S,"message":S,"lastTransitionTime":S,"lastHeartbeatTime":S,"lastProbeTime":S,"lastUpdateTime":S}))
container_state = define("ContainerState", record({"running":record({"startedAt":S}),"waiting":record({"reason":S,"message":S}),"terminated":record({"exitCode":I,"reason":S,"message":S,"startedAt":S,"finishedAt":S,"containerID":S,"signal":I})}))
container_status = define("ContainerStatus", record({"name":S,"image":S,"imageID":S,"containerID":S,"ready":B,"restartCount":I,"state":container_state,"lastState":container_state}))
pod_status = define("PodStatus", record({"phase":S,"podIP":S,"hostIP":S,"podIPs":array(record({"ip":S})),"conditions":array(condition),"containerStatuses":array(container_status),"startTime":S},description="Server-owned observed state."))
template = define("PodTemplateSpec", record({"metadata":meta,"spec":pod_spec}, ["spec"]))
selector = define("LabelSelector", record({"matchLabels":labelmap},["matchLabels"]))
workload_spec = define("WorkloadSpec",record({"replicas":I,"selector":selector,"template":template},["selector","template"],"Replica count and Pod template; the selector must match template labels."))
deployment_spec = define("DeploymentSpec",record({"replicas":I,"selector":selector,"template":template,"strategy":record({"type":S,"rollingUpdate":record({"maxSurge":I,"maxUnavailable":I},["maxSurge","maxUnavailable"])},description="Recreate by default; explicit RollingUpdate requires maxSurge=1 and maxUnavailable=0.")},["selector","template"]))
workload_status = define("WorkloadStatus",record({"observedGeneration":I,"replicas":I,"fullyLabeledReplicas":I,"updatedReplicas":I,"readyReplicas":I,"availableReplicas":I,"unavailableReplicas":I,"conditions":array(condition)}))
service_port = define("ServicePort",record({"name":S,"port":PORT,"targetPort":INT_OR_STRING,"protocol":S},["port"]))
service_spec = define("ServiceSpec",record({"type":S,"selector":labelmap,"ports":array(service_port),"clusterIP":S,"clusterIPs":array(S),"ipFamilies":array(S),"ipFamilyPolicy":S},["selector","ports"],"ClusterIP Services; allocation is server-owned."))
service_status = define("ServiceStatus",record({"loadBalancer":record({})}))
namespace_spec = define("NamespaceSpec",record({}))
namespace_status = define("NamespaceStatus",record({"phase":S}))
taint = define("Taint",record({"key":S,"value":S,"effect":S},["key","effect"],"Operator-configured NoSchedule placement constraint."))
node_spec = define("NodeSpec",record({"podCIDR":S,"podCIDRs":array(S),"unschedulable":B,"taints":array(taint)}))
node_status = define("NodeStatus",record({"capacity":record({"cpu":Q,"memory":Q,"pods":Q}),"allocatable":record({"cpu":Q,"memory":Q,"pods":Q}),"conditions":array(condition)},description="Runtime-managed node state."))
scale_spec = define("ScaleSpec",record({"replicas":I},["replicas"]))
scale_status=define("ScaleStatus",record({"replicas":I,"selector":S}))

def resource(group, kind, spec, status, description, required=True):
    props = {"apiVersion":S,"kind":S,"metadata":meta,"spec":spec,"status":status}
    schema=record(props, ["apiVersion","kind","metadata"]+(["spec"] if required else []),description)
    schema[GVK]=[dict(group=group,version="v1",kind=kind)]
    base=define(kind,schema)
    define(kind+"List",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S}),"items":array(base)},["items"]))
    return base
resource("","Pod",pod_spec,pod_status,"A Pod scheduled and managed by bloodk8s.")
resource("","Namespace",namespace_spec,namespace_status,"A namespace for namespaced resources.",False)
resource("","Node",node_spec,node_status,"Read-only local node.",False)
resource("","Service",service_spec,service_status,"ClusterIP Service with a Pod label selector.")
resource("apps","Deployment",deployment_spec,workload_status,"Deployment reconciled to an owned ReplicaSet.")
resource("apps","ReplicaSet",workload_spec,workload_status,"ReplicaSet reconciled to owned Pods.")
resource("autoscaling","Scale",scale_spec,scale_status,"Replica count subresource.")
rbac_group="rbac.authorization.k8s.io"
rule=define("PolicyRule",record({"apiGroups":array(S),"resources":array(S),"verbs":array(S)},["apiGroups","resources","verbs"],"Explicit group, supported namespaced resources and verbs; wildcards and resourceNames are not supported."))
subject=define("Subject",record({"apiGroup":S,"kind":S,"name":S},["apiGroup","kind","name"],"Local User principal only."))
role_ref=define("RoleRef",record({"apiGroup":S,"kind":S,"name":S},["apiGroup","kind","name"],"Immutable same-namespace Role reference."))
def rbac_resource(kind, props):
    schema=record({"apiVersion":S,"kind":S,"metadata":meta,**props},["apiVersion","kind","metadata",*props])
    schema[GVK]=[dict(group=rbac_group,version="v1",kind=kind)]
    base=define(kind,schema)
    define(kind+"List",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S}),"items":array(base)},["items"]))
rbac_resource("Role",{"rules":array(rule)})
rbac_resource("RoleBinding",{"subjects":array(subject),"roleRef":role_ref})
status=define("Status",record({"apiVersion":S,"kind":S,"status":S,"reason":S,"message":S,"code":I}))
delete_options=define("DeleteOptions",record({"apiVersion":S,"kind":S,"propagationPolicy":S,"preconditions":record({"uid":S,"resourceVersion":S}),"gracePeriodSeconds":I}))
# Paths describe the actual HTTP operations. No fieldValidation parameter is
# advertised: kubectl must validate against the schema client-side.
paths = {}
def operation(path, method, group, kind, result, body=None):
    params=[dict(name=name, **{"in":"path"},required=True,type="string") for name in re.findall(r"\{([^}]+)\}",path)]
    if body is not None:
        params.append(dict(name="body", **{"in":"body"},required=method!="delete",schema=body))
    op={"operationId":method+re.sub(r"[^a-zA-Z0-9]+","_",path),
        "summary":method.upper()+" "+kind, "parameters":params,
        "produces":["application/json"],"responses":{"201" if method=="post" else "200":{"description":"Success","schema":result},"default":{"description":"Kubernetes Status error","schema":status}},
        GVK:dict(group=group,version="v1",kind=kind)}
    if body is not None: op["consumes"]=["application/merge-patch+json" if method=="patch" else "application/json"]
    paths.setdefault(path,{})[method]=op

for group, kind, plural, namespaced, writable in [
    ("","Pod","pods",True,True),("","Service","services",True,True),
    ("","Namespace","namespaces",False,True),("","Node","nodes",False,False),
    ("apps","Deployment","deployments",True,True),("apps","ReplicaSet","replicasets",True,True),
    (rbac_group,"Role","roles",True,True),(rbac_group,"RoleBinding","rolebindings",True,True),
]:
    prefix=f"/apis/{group}/v1" if group else "/api/v1"
    collection=prefix+("/namespaces/{ns}/" if namespaced else "/")+plural
    item=collection+"/{name}"
    operation(collection,"get",group,kind,ref(kind+"List"))
    operation(item,"get",group,kind,ref(kind))
    if namespaced: operation(prefix+"/"+plural,"get",group,kind,ref(kind+"List"))
    if writable:
        operation(collection,"post",group,kind,ref(kind),ref(kind))
        operation(item,"put",group,kind,ref(kind),ref(kind))
        operation(item,"patch",group,kind,ref(kind),{"type":"object","additionalProperties":True,"description":"RFC 7386 JSON merge patch; admission validates the merged resource."})
        operation(item,"delete",group,kind,status,delete_options)
    if kind in ("Deployment","ReplicaSet"):
        for method in ("get","put","patch"):
            operation(item+"/scale",method,"autoscaling","Scale",ref("Scale"),None if method=="get" else ({"type":"object","additionalProperties":True} if method=="patch" else ref("Scale")))
    if kind=="Pod":
        operation(item+"/log","get",group,kind,S)
        paths[item+"/log"]["get"]["produces"]=["text/plain"]

doc={"swagger":"2.0","info":{"title":"bloodk8s Kubernetes API","version":"v1","description":"Supported core/v1, apps/v1 and scoped RBAC v1 schema and operations. Server-side admission is authoritative."},
     "consumes":["application/json"],"produces":["application/json"],"paths":paths,"definitions":D}

# Encoding is intentionally limited to fields actually emitted above. All proto
# field numbers below come from the version-pinned gnostic OpenAPIv2.proto.
def varint(n):
    if n<0: raise ValueError("negative varint")
    b=bytearray()
    while n>127:
        b.append((n&127)|128); n>>=7
    b.append(n)
    return bytes(b)
def wire(n,b):
    if isinstance(b,str): b=b.encode("utf-8")
    return varint(n*8+2)+varint(len(b))+b
def boolean(n,b): return varint(n*8)+varint(int(b))
def named(key,val): return wire(1,key)+wire(2,val)
def ext(name,val): return named(name,wire(2,json.dumps(val,separators=(",",":"))))
def schema(s):
    out=b""
    for key,number in (("$ref",1),("format",2),("description",4)):
        if key in s: out+=wire(number,s[key])
    for req in s.get("required",[]): out+=wire(19,req)
    if "additionalProperties" in s:
        a=s["additionalProperties"]
        out+=wire(21,boolean(2,a) if isinstance(a,bool) else wire(1,schema(a)))
    if "type" in s: out+=wire(22,wire(1,s["type"]))
    if "items" in s: out+=wire(23,wire(1,schema(s["items"])))
    if "properties" in s: out+=wire(25,b"".join(wire(1,named(k,schema(v))) for k,v in s["properties"].items()))
    if GVK in s: out+=wire(31,ext(GVK,s[GVK]))
    return out
def parameter(p):
    if p["in"]=="body":
        body=wire(2,p["name"])+wire(3,"body")+boolean(4,p["required"])+wire(5,schema(p["schema"]))
        return wire(1,wire(1,body))
    path=boolean(1,p["required"])+wire(2,"path")+wire(4,p["name"])+wire(5,"string")
    return wire(1,wire(2,wire(4,path)))
def response(r):
    return wire(1,r["description"])+wire(2,wire(1,schema(r["schema"])))
def operation_pb(o):
    return (wire(2,o["summary"])+wire(5,o["operationId"])+b"".join(wire(6,x) for x in o["produces"])+
            b"".join(wire(7,x) for x in o.get("consumes",[]))+b"".join(wire(8,parameter(p)) for p in o["parameters"])+
            wire(9,b"".join(wire(1,named(k,wire(1,response(v)))) for k,v in o["responses"].items()))+wire(13,ext(GVK,o[GVK])))
def document_pb():
    fields={"get":2,"put":3,"post":4,"delete":5,"patch":8}
    encoded_paths=b"".join(wire(2,named(path,b"".join(wire(fields[m],operation_pb(o)) for m,o in ops.items()))) for path,ops in paths.items())
    definitions=b"".join(wire(1,named(k,schema(v))) for k,v in D.items())
    return (wire(1,"2.0")+wire(2,wire(1,doc["info"]["title"])+wire(2,"v1")+wire(3,doc["info"]["description"]))+
            wire(6,"application/json")+wire(7,"application/json")+wire(8,encoded_paths)+wire(9,definitions))

def render():
    raw=json.dumps(doc,separators=(",",":"),ensure_ascii=True)
    protobuf=document_pb().hex()
    # Split the long protobuf into bounded literals for compiler readability.
    appends="\n".join('    let _=bytes.push_hex_decoded("'+protobuf[i:i+1024]+'")?' for i in range(0,len(protobuf),1024))
    return '''// Generated by scripts/generate-openapi.py. Do not edit by hand.
namespace bloodk8s.openapi
const DOCUMENT:str=r##"'''+raw+'''"##
const PROTO:str="application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
const PROTO_LEGACY:str="application/com.github.proto-openapi.spec.v2@v1.0+protobuf"
pub fn response(req:http.Request)->http.Response fails {std.Malformed} {
    let accept=req.header("Accept") ?? ""
    if !accept.contains(PROTO) && !accept.contains(PROTO_LEGACY) {
        if accept=="" || accept.contains("application/json") || accept.contains("*/*") || accept.contains("application/*") {
            return http.Response.text(200,DOCUMENT.clone()).with_content_type("application/json")
        }
        return http.Response.text(406,"OpenAPI v2 supports JSON and protobuf")
    }
    let bytes:Vec<u8>=[]
'''+appends+'''
    http.Response.bytes(200,move bytes).with_content_type(PROTO)
}
'''

def main():
    output=Path(__file__).resolve().parents[1]/"src/openapi.blood"
    parser=argparse.ArgumentParser()
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    current=render()
    if args.check:
        if not output.is_file() or output.read_text()!=current:
            raise SystemExit("OpenAPI generated source is stale; run scripts/generate-openapi.py")
    else: output.write_text(current)
if __name__=="__main__": main()
