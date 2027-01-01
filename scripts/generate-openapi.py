#!/usr/bin/env python3
"""Generate the native OpenAPI v2 document and Kubernetes protobuf representation.

The schemas describe supported API fields, not all upstream Kubernetes fields.
The generated wire format follows google/gnostic-models v0.6.8 OpenAPIv2.proto
(Apache-2.0). No runtime dependency on this generator or gnostic is needed.
"""
import argparse
import hashlib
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

def merge_array(item, key):
    return {**array(item), "x-kubernetes-patch-strategy": "merge", "x-kubernetes-patch-merge-key": key}

def retain_keys(schema):
    return {**schema, "x-kubernetes-patch-strategy": "retainKeys"}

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
config_ref = define("ConfigMapKeySelector", record({"name":S,"key":S,"optional":B}, ["name","key"]))
env = define("EnvVar", record({"name":S,"value":S,"valueFrom":record({"configMapKeyRef":config_ref},["configMapKeyRef"])}, ["name"]))
container_port = define("ContainerPort", record({"name":S,"containerPort":PORT,"protocol":S}, ["containerPort"]))
seccomp_profile=define("SeccompProfile",record({"type":S},["type"],"Only RuntimeDefault seccomp is supported."))
capabilities=define("Capabilities",record({"drop":array(S)},["drop"],"Only drop: [ALL] is supported; capability additions are rejected."))
security_common={"runAsUser":I,"runAsGroup":I,"runAsNonRoot":B,"seccompProfile":seccomp_profile}
pod_security=define("PodSecurityContext",record(security_common,description="Restrictive numeric UID/GID defaults inherited by workload containers. runAsNonRoot requires explicit effective positive UID."))
container_security=define("SecurityContext",record({**security_common,"privileged":B,"allowPrivilegeEscalation":B,"readOnlyRootFilesystem":B,"capabilities":capabilities},description="Restrictive subset: positive UID/GID, privileged false, privilege escalation false, read-only rootfs true, all capabilities dropped and runtime-default seccomp."))
exec_action=define("ExecAction",record({"command":array(S)},["command"],"Command argv executed in the actual container through CRI ExecSync."))
probe_fields={"exec":exec_action,"initialDelaySeconds":I,"periodSeconds":I,"timeoutSeconds":I,"successThreshold":I,"failureThreshold":I}
readiness_probe=define("ReadinessProbe",record(probe_fields,["exec"],"Exec-only readiness; observed successive successes/failures. Delay 0-600s, period 1-60s, timeout 1-3s, thresholds 1-10."))
liveness_probe=define("LivenessProbe",record(probe_fields,["exec"],"Exec-only liveness; successThreshold=1, failureThreshold 1-10, bounded timeout 1-3s; restart follows Pod policy."))
container = define("Container", record({"name":S,"image":S,"imagePullPolicy":S,"command":array(S),"args":array(S),"env":merge_array(env,"name"),"workingDir":S,"ports":merge_array(container_port,"containerPort"),"resources":resources,"securityContext":container_security,"readinessProbe":readiness_probe,"livenessProbe":liveness_probe},["name","image"],"Container image, command, environment and resource settings."))
toleration = define("Toleration", record({"key":S,"operator":S,"value":S,"effect":S},description="Equal (default) or Exists for NoSchedule; omitted effect matches all supported taint effects."))
pod_spec = define("PodSpec",record({"containers":merge_array(container,"name"),"restartPolicy":S,"nodeName":S,"nodeSelector":labelmap,"tolerations":array(toleration),"securityContext":pod_security,"hostname":S,"subdomain":S},["containers"],"Single-node Pod specification. nodeName is scheduler-owned; nodeSelector matches exact labels."))
condition = define("Condition", record({"type": S,"status": S,"reason":S,"message":S,"lastTransitionTime":S,"lastHeartbeatTime":S,"lastProbeTime":S,"lastUpdateTime":S}))
container_state = define("ContainerState", record({"running":record({"startedAt":S}),"waiting":record({"reason":S,"message":S}),"terminated":record({"exitCode":I,"reason":S,"message":S,"startedAt":S,"finishedAt":S,"containerID":S,"signal":I})}))
container_status = define("ContainerStatus", record({"name":S,"image":S,"imageID":S,"containerID":S,"ready":B,"restartCount":I,"state":container_state,"lastState":container_state}))
pod_status = define("PodStatus", record({"phase":S,"podIP":S,"hostIP":S,"podIPs":array(record({"ip":S})),"conditions":array(condition),"containerStatuses":array(container_status),"startTime":S},description="Server-owned observed state."))
template = define("PodTemplateSpec", record({"metadata":meta,"spec":pod_spec}, ["spec"]))
selector = define("LabelSelector", record({"matchLabels":labelmap},["matchLabels"]))
workload_spec = define("WorkloadSpec",record({"replicas":I,"selector":selector,"template":template},["selector","template"],"Replica count and Pod template; the selector must match template labels."))
deployment_spec = define("DeploymentSpec",record({"replicas":I,"selector":selector,"template":template,"strategy":retain_keys(record({"type":S,"rollingUpdate":record({"maxSurge":I,"maxUnavailable":I},["maxSurge","maxUnavailable"])},description="Recreate by default; explicit RollingUpdate requires maxSurge=1 and maxUnavailable=0."))},["selector","template"]))
daemon_spec=define("DaemonSetSpec",record({"selector":selector,"template":template,"updateStrategy":record({"type":S,"rollingUpdate":record({"maxUnavailable":I,"maxSurge":I})})},["selector","template"],"Single-local-node daemon; zero surge, fixed maxUnavailable 1, selector immutable."))
daemon_status=define("DaemonSetStatus",record({"desiredNumberScheduled":I,"currentNumberScheduled":I,"numberMisscheduled":I,"numberReady":I,"updatedNumberScheduled":I,"numberAvailable":I,"numberUnavailable":I,"observedGeneration":I}))
job_spec=define("JobSpec",record({"completions":I,"parallelism":I,"backoffLimit":I,"completionMode":S,"selector":selector,"template":template},["template"],"NonIndexed completion; 1–128 completions, 0–16 parallelism and 0–32 retry limit. Selector is controller owned."))
job_status=define("JobStatus",record({"active":I,"ready":I,"succeeded":I,"failed":I,"conditions":array(condition)}))
cron_job_template=define("JobTemplateSpec",record({"metadata":meta,"spec":job_spec},["spec"]))
cron_spec=define("CronJobSpec",record({"schedule":S,"timeZone":S,"concurrencyPolicy":S,"startingDeadlineSeconds":I,"suspend":B,"successfulJobsHistoryLimit":I,"failedJobsHistoryLimit":I,"jobTemplate":cron_job_template},["schedule","jobTemplate"],"Bounded numeric five-field UTC cron with Allow/Forbid, starting deadline, suspend and history limits."))
object_reference=define("ObjectReference",record({"apiVersion":S,"kind":S,"name":S,"namespace":S,"uid":S}))
cron_status=define("CronJobStatus",record({"active":array(object_reference),"lastScheduleTime":S}))
workload_status = define("WorkloadStatus",record({"observedGeneration":I,"replicas":I,"fullyLabeledReplicas":I,"updatedReplicas":I,"readyReplicas":I,"availableReplicas":I,"unavailableReplicas":I,"conditions":array(condition)}))
service_port = define("ServicePort",record({"name":S,"port":PORT,"targetPort":INT_OR_STRING,"protocol":S},["port"]))
service_spec = define("ServiceSpec",record({"type":S,"selector":labelmap,"ports":merge_array(service_port,"port"),"clusterIP":S,"clusterIPs":array(S),"ipFamilies":array(S),"ipFamilyPolicy":S,"publishNotReadyAddresses":B},["selector"],"ClusterIP or selector-based headless Service (clusterIP None); only Ready endpoints. VIP allocation is server-owned."))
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
    define(kind+"List",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(base)},["items"]))
    return base
resource("","Pod",pod_spec,pod_status,"A Pod scheduled and managed by bloodk8s.")
resource("","Namespace",namespace_spec,namespace_status,"A namespace for namespaced resources.",False)
resource("","Node",node_spec,node_status,"Read-only local node.",False)
resource("","Service",service_spec,service_status,"ClusterIP Service with a Pod label selector.")
config_schema=record({"apiVersion":S,"kind":S,"metadata":meta,"data":mapping(S),"immutable":B},["apiVersion","kind","metadata"],"Namespaced non-confidential textual configuration; 64 KiB key/value byte budget.")
config_schema[GVK]=[dict(group="",version="v1",kind="ConfigMap")]
config_ref_object=define("ConfigMap",config_schema)
define("ConfigMapList",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(config_ref_object)},["items"]))
resource("apps","Deployment",deployment_spec,workload_status,"Deployment reconciled to an owned ReplicaSet.")
resource("apps","ReplicaSet",workload_spec,workload_status,"ReplicaSet reconciled to owned Pods.")
resource("apps","DaemonSet",daemon_spec,daemon_status,"Single local-node daemon Pod, scheduler-bound and runtime-observed.")
resource("batch","Job",job_spec,job_status,"Non-indexed Job reconciled to finite owned Pods.")
resource("batch","CronJob",cron_spec,cron_status,"UTC schedule creates UID-owned Jobs with durable schedule accounting.")
resource("autoscaling","Scale",scale_spec,scale_status,"Replica count subresource.")
rbac_group="rbac.authorization.k8s.io"
rule=define("PolicyRule",record({"apiGroups":array(S),"resources":array(S),"verbs":array(S)},["apiGroups","resources","verbs"],"Explicit group, supported namespaced resources and verbs; wildcards and resourceNames are not supported."))
subject=define("Subject",record({"apiGroup":S,"kind":S,"name":S},["apiGroup","kind","name"],"Local User principal only."))
role_ref=define("RoleRef",record({"apiGroup":S,"kind":S,"name":S},["apiGroup","kind","name"],"Immutable same-namespace Role reference."))
def rbac_resource(kind, props):
    schema=record({"apiVersion":S,"kind":S,"metadata":meta,**props},["apiVersion","kind","metadata",*props])
    schema[GVK]=[dict(group=rbac_group,version="v1",kind=kind)]
    base=define(kind,schema)
    define(kind+"List",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(base)},["items"]))
rbac_resource("Role",{"rules":array(rule)})
rbac_resource("RoleBinding",{"subjects":array(subject),"roleRef":role_ref})
# Runtime-managed Service endpoint views have root-level fields, not spec/status.
discovery_group="discovery.k8s.io"
target_ref=define("EndpointObjectReference",record({"apiVersion":S,"kind":S,"name":S,"namespace":S,"uid":S}))
endpoint_port=define("EndpointPort",record({"name":S,"protocol":S,"port":PORT},["port"]))
endpoint_address=define("EndpointAddress",record({"ip":S,"nodeName":S,"hostname":S,"targetRef":target_ref},["ip"]))
endpoint_subset=define("EndpointSubset",record({"addresses":array(endpoint_address),"ports":array(endpoint_port)}))
endpoint_conditions=define("EndpointConditions",record({"ready":B,"serving":B,"terminating":B}))
slice_endpoint=define("SliceEndpoint",record({"addresses":array(S),"conditions":endpoint_conditions,"targetRef":target_ref,"nodeName":S,"hostname":S},["addresses"]))
def endpoint_resource(group,kind,props):
    schema=record({"apiVersion":S,"kind":S,"metadata":meta,**props},["apiVersion","kind","metadata",*props],"Read-only controller-managed Service endpoints derived from real Ready Pods.")
    schema[GVK]=[dict(group=group,version="v1",kind=kind)]
    base=define(kind,schema)
    define(kind+"List",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(base)},["items"]))
endpoint_resource("","Endpoints",{"subsets":array(endpoint_subset)})
endpoint_resource(discovery_group,"EndpointSlice",{"addressType":S,"ports":array(endpoint_port),"endpoints":array(slice_endpoint)})
status=define("Status",record({"apiVersion":S,"kind":S,"status":S,"reason":S,"message":S,"code":I}))
delete_options=define("DeleteOptions",record({"apiVersion":S,"kind":S,"propagationPolicy":primitive("string",enum=["Background"]),"preconditions":record({"uid":S,"resourceVersion":S}),"gracePeriodSeconds":primitive("integer",format="int64",enum=[0]),"orphanDependents":primitive("boolean",enum=[False]),"dryRun":{**array(S),"maxItems":0}},description="Immediate desired-state deletion only; Background ownership/runtime cleanup follows reconciliation. Nonzero grace, orphaning, Foreground and dry-run are rejected."))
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
    if body is not None: op["consumes"]=(["application/merge-patch+json"] + ([] if kind=="Scale" else ["application/strategic-merge-patch+json"])) if method=="patch" else ["application/json"]
    paths.setdefault(path,{})[method]=op

for group, kind, plural, namespaced, writable in [
    ("","Pod","pods",True,True),("","Service","services",True,True),("","ConfigMap","configmaps",True,True),
    ("","Namespace","namespaces",False,True),("","Node","nodes",False,False),
    ("batch","Job","jobs",True,True),("batch","CronJob","cronjobs",True,True),("apps","Deployment","deployments",True,True),("apps","ReplicaSet","replicasets",True,True),("apps","DaemonSet","daemonsets",True,True),
    (rbac_group,"Role","roles",True,True),(rbac_group,"RoleBinding","rolebindings",True,True),
    ("","Endpoints","endpoints",True,False),(discovery_group,"EndpointSlice","endpointslices",True,False),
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
        log=paths[item+"/log"]["get"]
        log["produces"]=["text/plain"]
        log["parameters"].extend([
            {"name":"container","in":"query","required":False,"type":"string","description":"Select an existing container."},
            {"name":"tailLines","in":"query","required":False,"type":"integer","format":"int64","minimum":0,"description":"Nonnegative number of final CRI log records; bounded to the current log window."},
            {"name":"timestamps","in":"query","required":False,"type":"boolean","description":"Prefix each logical line with its observed RFC3339 timestamp."},
        ])

doc={"swagger":"2.0","info":{"title":"bloodk8s Kubernetes API","version":"v1","description":"Supported core/v1, apps/v1, discovery.k8s.io/v1 and scoped RBAC v1 schema and operations. Server-side admission is authoritative."},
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
    for key in (GVK,"x-kubernetes-patch-strategy","x-kubernetes-patch-merge-key"):
        if key in s: out+=wire(31,ext(key,s[key]))
    return out
def parameter(p):
    if p["in"]=="body":
        body=wire(2,p["name"])+wire(3,"body")+boolean(4,p["required"])+wire(5,schema(p["schema"]))
        return wire(1,wire(1,body))
    if p["in"]=="query":
        q=boolean(1,p["required"])+wire(2,"query")+wire(3,p.get("description",""))+wire(4,p["name"])+wire(6,p["type"])
        if "format" in p: q+=wire(7,p["format"])
        return wire(1,wire(2,wire(3,q)))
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

# OAS3 documents share the same authoritative field/operation definitions as
# v2, converted to native requestBody/content/components structure. A document
# contains only the routes in its group and their transitive schema references.
GROUPS = ["api/v1", "apis/apps/v1", "apis/rbac.authorization.k8s.io/v1", "apis/discovery.k8s.io/v1", "apis/batch/v1"]

def convert_schema(value):
    if isinstance(value, list):
        return [convert_schema(item) for item in value]
    if not isinstance(value, dict):
        return value
    result = {k:convert_schema(v) for k,v in value.items()}
    if "$ref" in result:
        result["$ref"] = result["$ref"].replace("#/definitions/", "#/components/schemas/")
    if result.get("format") == "int-or-string":
        result.pop("format")
        result["oneOf"] = [{"type":"integer"},{"type":"string"}]
        result["x-kubernetes-int-or-string"] = True
    if result.get("format") == "quantity":
        # Admission accepts numeric JSON quantities or strings in Kubernetes
        # quantity notation. Express the actual union without collapsing it.
        result.pop("format")
        result.pop("type",None)
        result["oneOf"] = [{"type":"number"},{"type":"string"}]
    return result

def convert_operation(operation):
    result = {key:operation[key] for key in ("operationId","summary",GVK)}
    parameters = []
    for p in operation["parameters"]:
        if p["in"] == "body":
            result["requestBody"] = {
                "required":p["required"],
                "content": {media:{"schema":convert_schema(p["schema"])} for media in operation.get("consumes",["application/json"])}
            }
        else:
            param={"name":p["name"],"in":p["in"],"required":p["required"],"schema":{k:p[k] for k in ("type","format","minimum") if k in p}}
            if "description" in p: param["description"]=p["description"]
            parameters.append(param)
    response_ref=operation["responses"].get("200",{}).get("schema",{}).get("$ref","")
    if response_ref.endswith("List"):
        # Only options genuinely supported by collection LIST/WATCH admission.
        # WATCH shares this endpoint and returns a streaming representation.
        # WatchList sendInitialEvents and server-side fieldValidation remain unsupported.
        for name, schema_, description in [
            ("limit", {"type":"integer","format":"int64","minimum":0}, "Maximum matching items in a page."),
            ("continue", {"type":"string"}, "Opaque continuation for the same exact snapshot and query."),
            ("labelSelector", {"type":"string"}, "Filter by labels."),
            ("fieldSelector", {"type":"string"}, "Filter by supported object fields."),
            ("resourceVersion", {"type":"string"}, "Requested durable resource version."),
            ("resourceVersionMatch", {"type":"string","enum":["Exact","NotOlderThan"]}, "Version consistency requirement for LIST only."),
            ("watch", {"type":"boolean"}, "Stream resource changes instead of returning a list."),
            ("allowWatchBookmarks", {"type":"boolean"}, "Request progress bookmarks on WATCH."),
            ("timeoutSeconds", {"type":"integer","format":"int64","minimum":0}, "Watch deadline in seconds; capped at 600.")
        ]:
            parameters.append({"name":name,"in":"query","required":False,"schema":schema_,"description":description})
    if parameters:
        result["parameters"] = parameters
    result["responses"] = {}
    for code,response in operation["responses"].items():
        media = operation["produces"] if code != "default" else ["application/json"]
        result["responses"][code] = {"description":response["description"],
            "content":{t:{"schema":convert_schema(response["schema"])} for t in media}}
    return result

def references(value):
    if isinstance(value, list):
        for item in value:
            yield from references(item)
    elif isinstance(value, dict):
        for key,item in value.items():
            if key == "$ref":
                prefix = "#/components/schemas/"
                if not item.startswith(prefix):
                    raise ValueError("Unsupported OpenAPI v3 reference: "+item)
                yield item[len(prefix):]
            else:
                yield from references(item)

def v3_document(group):
    group_paths={p:{m:convert_operation(o) for m,o in methods.items()}
                 for p,methods in paths.items() if p.startswith("/"+group+"/")}
    if not group_paths:
        raise ValueError("OpenAPI group has no supported routes: "+group)
    components={}
    pending=list(references(group_paths))
    while pending:
        name=pending.pop()
        if name in components:
            continue
        schema=convert_schema(D[name])
        components[name]=schema
        pending.extend(references(schema))
    return {"openapi":"3.0.0","info":doc["info"],"paths":group_paths,
            "components":{"schemas":{k:components[k] for k in sorted(components)}}}

def compact(value):
    return json.dumps(value,separators=(",",":"),ensure_ascii=True)

def render_v3():
    documents={group:compact(v3_document(group)) for group in GROUPS}
    hashes={group:hashlib.sha256(body.encode("utf-8")).hexdigest() for group,body in documents.items()}
    index=compact({"paths":{group:{"serverRelativeURL":"/openapi/v3/"+group+"?hash="+hashes[group]} for group in GROUPS}})
    rows=['// Generated by scripts/generate-openapi.py. Do not edit by hand.',
          'namespace bloodk8s.openapi_v3',
          'const INDEX:str=r##"'+index+'"##']
    for i,group in enumerate(GROUPS):
        rows.append('const DOC_'+str(i)+':str=r##"'+documents[group]+'"##')
        rows.append('const HASH_'+str(i)+':str="'+hashes[group]+'"')
    rows.extend([
        'fn accepts_json(req:http.Request)->bool {',
        '    let accept=req.header("Accept") ?? ""',
        '    if accept==""{return true}',
        '    let specificity=0u64',
        '    let quality=0.0',
        '    for entry in std.text.split(accept,","){',
        '        let parts=std.text.split(entry,";")',
        '        let media=(parts.get(0) ?? "").trim()',
        '        let rank=if media=="application/json"{3u64}else if media=="application/*"{2u64}else if media=="*/*"{1u64}else{0u64}',
        '        if rank==0u64{continue}',
        '        let weight=1.0',
        '        for i in 1u64..parts.len(){',
        '            let param=parts[i].trim()',
        '            if param.starts_with("q=") {',
        '                let q=std.num.parse_f64(param.strip_prefix("q=") ?? "") ?? -1.0',
        '                weight=if std.f64.is_finite(q) && q>=0.0 && q<=1.0{q}else{0.0}',
        '            }',
        '        }',
        '        if rank>specificity{specificity=rank;quality=weight}',
        '        else if rank==specificity && weight>quality{quality=weight}',
        '    }',
        '    specificity>0u64 && quality>0.0',
        '}',
        'fn document(req:http.Request,path:str,hash:str,body:str)->http.Response {',
        '    let raw=std.bytes.to_str(req.query()) ?? ""',
        '    let .Ok(q)=try http.parse_query_pairs(raw) else{return http.Response.text(400,"Malformed OpenAPI query")}',
        '    let requested=""',
        '    let count=0u64',
        '    for pair in q{let (k,v)=pair;if k=="hash"{requested=v.clone();count+=1}}',
        '    if count>1{return http.Response.text(400,"Duplicate OpenAPI hash")}',
        '    if requested!="" && requested!=hash{',
        '        return http.Response.text(301,"").with_added_header("Location","$path?hash=$hash").with_added_header("Cache-Control","no-cache")',
        '    }',
        '    let cache=if requested==hash {"private, max-age=31536000, immutable"} else {"no-cache"}',
        '    http.Response.text(200,body.clone()).with_content_type("application/json").with_added_header("Cache-Control",cache).with_added_header("Vary","Accept")',
        '}',
        'pub fn response(req:http.Request,path:str)->http.Response {',
        '    if !accepts_json(req){return http.Response.text(406,"OpenAPI v3 supports application/json").with_content_type("text/plain")}',
        '    match path {',
        '        "/openapi/v3"=>http.Response.text(200,INDEX.clone()).with_content_type("application/json").with_added_header("Cache-Control","no-cache").with_added_header("Vary","Accept"),'
    ])
    for i,group in enumerate(GROUPS):
        rows.append('        "/openapi/v3/'+group+'"=>document(req,path,HASH_'+str(i)+',DOC_'+str(i)+'),')
    rows.extend(['        _=>http.Response.text(404,"Unknown OpenAPI group/version"),','    }','}',''])
    return "\n".join(rows)


def main():
    src=Path(__file__).resolve().parents[1]/"src"
    parser=argparse.ArgumentParser()
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    for output,current in ((src/"openapi.blood",render()),(src/"openapi_v3.blood",render_v3())):
        if args.check:
            if not output.is_file() or output.read_text()!=current:
                raise SystemExit(f"OpenAPI generated source {output.name} is stale; run scripts/generate-openapi.py")
        else:
            output.write_text(current)
if __name__=="__main__": main()
