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
secret_ref = define("SecretKeySelector", record({"name":S,"key":S,"optional":primitive("boolean", "Required Secret key; true is unsupported.", enum=[False])}, ["name","key"], "Requires activated encrypted Secret storage and explicit namespaced Secret get authorization."))
env = define("EnvVar", record({"name":S,"value":S,"valueFrom":record({"configMapKeyRef":config_ref,"secretKeyRef":secret_ref}, description="Exactly one source. secretKeyRef is accepted only with authenticated encrypted storage and authorized workload provenance.")}, ["name"]))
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
volume_mount=define("VolumeMount",record({"name":S,"mountPath":S,"readOnly":B},["name","mountPath"],"Mount a same-namespace PVC; no subPath or mount propagation."))
volume_ref=define("PersistentVolumeClaimVolumeSource",record({"claimName":S,"readOnly":B},["claimName"]))
volume=define("Volume",record({"name":S,"persistentVolumeClaim":volume_ref},["name","persistentVolumeClaim"],"Only PVC sources are supported."))
container = define("Container", record({"name":S,"image":S,"imagePullPolicy":S,"command":array(S),"args":array(S),"env":merge_array(env,"name"),"workingDir":S,"ports":merge_array(container_port,"containerPort"),"resources":resources,"securityContext":container_security,"readinessProbe":readiness_probe,"livenessProbe":liveness_probe,"volumeMounts":array(volume_mount)},["name","image"],"Container image, command, environment and resource settings."))
toleration = define("Toleration", record({"key":S,"operator":S,"value":S,"effect":S},description="Equal (default) or Exists for NoSchedule; omitted effect matches all supported taint effects."))
pod_spec = define("PodSpec",record({"containers":{**merge_array(container,"name"),"x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["name"]},"restartPolicy":S,"nodeName":S,"nodeSelector":labelmap,"tolerations":array(toleration),"securityContext":pod_security,"hostname":S,"subdomain":S,"volumes":array(volume)},["containers"],"Single-node Pod specification. nodeName is scheduler-owned; nodeSelector matches exact labels."))
condition = define("Condition", record({"type": S,"status": S,"reason":S,"message":S,"lastTransitionTime":S,"lastHeartbeatTime":S,"lastProbeTime":S,"lastUpdateTime":S}))
container_state = define("ContainerState", record({"running":record({"startedAt":S}),"waiting":record({"reason":S,"message":S}),"terminated":record({"exitCode":I,"reason":S,"message":S,"startedAt":S,"finishedAt":S,"containerID":S,"signal":I})}))
container_status = define("ContainerStatus", record({"name":S,"image":S,"imageID":S,"containerID":S,"ready":B,"restartCount":I,"state":container_state,"lastState":container_state}))
pod_status = define("PodStatus", record({"phase":S,"podIP":S,"hostIP":S,"podIPs":array(record({"ip":S})),"conditions":array(condition),"containerStatuses":array(container_status),"startTime":S},description="Server-owned observed state."))
template = define("PodTemplateSpec", record({"metadata":meta,"spec":pod_spec}, ["spec"]))
selector = define("LabelSelector", record({"matchLabels":labelmap},["matchLabels"]))
workload_spec = define("WorkloadSpec",record({"replicas":I,"selector":selector,"template":template},["selector","template"],"Replica count and Pod template; the selector must match template labels."))
deployment_spec = define("DeploymentSpec",record({"replicas":I,"selector":selector,"template":template,"strategy":retain_keys(record({"type":S,"rollingUpdate":record({"maxSurge":I,"maxUnavailable":I},["maxSurge","maxUnavailable"])},description="Recreate by default; explicit RollingUpdate requires maxSurge=1 and maxUnavailable=0."))},["selector","template"]))
daemon_spec=define("DaemonSetSpec",record({"selector":selector,"template":template,"updateStrategy":record({"type":S,"rollingUpdate":record({"maxUnavailable":I,"maxSurge":I})})},["selector","template"],"Single-local-node daemon; zero surge, fixed maxUnavailable 1, selector immutable."))
stateful_spec=define("StatefulSetSpec",record({"serviceName":S,"replicas":I,"selector":selector,"template":template,"podManagementPolicy":S,"updateStrategy":record({"type":S,"rollingUpdate":record({"partition":I})}),"volumeClaimTemplates":array(ref("StatefulClaimTemplate")),"persistentVolumeClaimRetentionPolicy":record({"whenDeleted":primitive("string",enum=["Retain"]),"whenScaled":primitive("string",enum=["Retain"])})},["serviceName","selector","template"],"Up to 32 stable ordinals with governing headless Service, optional retained local claims. OrderedReady or Parallel, descending zero-surge RollingUpdate or OnDelete."))
stateful_status=define("StatefulSetStatus",record({"replicas":I,"readyReplicas":I,"availableReplicas":I,"currentReplicas":I,"updatedReplicas":I,"currentRevision":S,"updateRevision":S,"observedGeneration":I,"conditions":array(condition)}))
daemon_status=define("DaemonSetStatus",record({"desiredNumberScheduled":I,"currentNumberScheduled":I,"numberMisscheduled":I,"numberReady":I,"updatedNumberScheduled":I,"numberAvailable":I,"numberUnavailable":I,"observedGeneration":I}))
job_spec=define("JobSpec",record({"completions":I,"parallelism":I,"backoffLimit":I,"completionMode":S,"selector":selector,"template":template},["template"],"NonIndexed completion; 1–128 completions, 0–16 parallelism and 0–32 retry limit. Selector is controller owned."))
job_status=define("JobStatus",record({"active":I,"ready":I,"succeeded":I,"failed":I,"conditions":array(condition)}))
cron_job_template=define("JobTemplateSpec",record({"metadata":meta,"spec":job_spec},["spec"]))
cron_spec=define("CronJobSpec",record({"schedule":S,"timeZone":S,"concurrencyPolicy":S,"startingDeadlineSeconds":I,"suspend":B,"successfulJobsHistoryLimit":I,"failedJobsHistoryLimit":I,"jobTemplate":cron_job_template},["schedule","jobTemplate"],"Bounded numeric five-field UTC cron with Allow/Forbid, starting deadline, suspend and history limits."))
object_reference=define("ObjectReference",record({"apiVersion":S,"kind":S,"name":S,"namespace":S,"uid":S}))
cron_status=define("CronJobStatus",record({"active":array(object_reference),"lastScheduleTime":S}))
workload_status = define("WorkloadStatus",record({"observedGeneration":I,"replicas":I,"fullyLabeledReplicas":I,"updatedReplicas":I,"readyReplicas":I,"availableReplicas":I,"unavailableReplicas":I,"conditions":array(condition)}))
service_port = define("ServicePort",record({"name":S,"port":PORT,"targetPort":INT_OR_STRING,"protocol":S},["port"]))
service_spec = define("ServiceSpec",record({"type":S,"selector":{**labelmap,"x-kubernetes-map-type":"atomic"},"ports":{**merge_array(service_port,"port"),"x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["port","protocol"]},"clusterIP":S,"clusterIPs":array(S),"ipFamilies":array(S),"ipFamilyPolicy":S,"publishNotReadyAddresses":B},["selector"],"ClusterIP or selector-based headless Service (clusterIP None); only Ready endpoints. VIP allocation is server-owned."))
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
storage_capacity=record({"storage":Q},["storage"])
pvc_spec=define("PersistentVolumeClaimSpec",record({"accessModes":array(S),"resources":record({"requests":storage_capacity},["requests"]),"storageClassName":S,"volumeMode":S,"volumeName":S},["accessModes","resources","storageClassName"],"Immutable, explicit bloodk8s-local, Filesystem, ReadWriteOnce; volumeName is server-owned."))
define("StatefulClaimTemplate",record({"apiVersion":S,"kind":S,"metadata":record({"name":S,"labels":labelmap,"annotations":labelmap,"creationTimestamp":S},["name"]),"spec":pvc_spec,"status":record({})},["metadata","spec"],"Up to four immutable local RWO claim templates; retained on deletion/scale-down."))
pvc_status=define("PersistentVolumeClaimStatus",record({"phase":S,"accessModes":array(S),"capacity":storage_capacity}))
pv_ref=record({"kind":S,"apiVersion":S,"name":S,"namespace":S,"uid":S})
pv_affinity=record({"required":record({"nodeSelectorTerms":array(record({"matchExpressions":array(record({"key":S,"operator":S,"values":array(S)}))}))})})
pv_spec=define("PersistentVolumeSpec",record({"accessModes":array(S),"capacity":storage_capacity,"storageClassName":S,"volumeMode":S,"persistentVolumeReclaimPolicy":S,"local":record({"path":S}),"claimRef":pv_ref,"nodeAffinity":pv_affinity},description="Read-only controller-managed local filesystem volume; Retain only."))
resource("","PersistentVolumeClaim",pvc_spec,pvc_status,"Namespaced claim for a retained local directory.")
resource("","PersistentVolume",pv_spec,record({"phase":S}),"Controller-owned persistent filesystem volume.")
sc_schema=record({"apiVersion":S,"kind":S,"metadata":meta,"provisioner":S,"reclaimPolicy":S,"volumeBindingMode":S,"allowVolumeExpansion":B},["apiVersion","kind","metadata","provisioner"],"Read-only bloodk8s-local storage class.")
sc_schema[GVK]=[dict(group="storage.k8s.io",version="v1",kind="StorageClass")]
sc_ref=define("StorageClass",sc_schema)
define("StorageClassList",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(sc_ref)},["items"]))

managed_entry=define("ManagedFieldsEntry",record({"manager":S,"operation":primitive("string",enum=["Apply","Update"]),"apiVersion":S,"fieldsType":primitive("string",enum=["FieldsV1"]),"fieldsV1":{"type":"object","additionalProperties":True}},["manager","operation","apiVersion","fieldsType","fieldsV1"],"Server-owned granular field ownership for supported Apply resources; do not send in Apply manifests."))
config_meta=define("ConfigMapMetadata",record({**D["io.bloodk8s.ObjectMeta"]["properties"],"managedFields":array(managed_entry)},description="Object identity, labels and annotations, and server-owned managed fields."))
config_schema=record({"apiVersion":S,"kind":S,"metadata":config_meta,"data":mapping(S),"immutable":B},["apiVersion","kind","metadata"],"Namespaced non-confidential textual configuration; 64 KiB key/value byte budget.")
config_schema[GVK]=[dict(group="",version="v1",kind="ConfigMap")]
config_ref_object=define("ConfigMap",config_schema)
define("ConfigMapList",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(config_ref_object)},["items"]))
service_meta=define("ServiceMetadata",record({**D["io.bloodk8s.ObjectMeta"]["properties"],"managedFields":array(managed_entry)},description="Object identity, labels and annotations, and server-owned managed fields."))
D["io.bloodk8s.Service"]["properties"]["metadata"]=service_meta
resource("apps","Deployment",deployment_spec,workload_status,"Deployment reconciled to an owned ReplicaSet.")
deployment_meta=define("DeploymentMetadata",record({**D["io.bloodk8s.ObjectMeta"]["properties"],"managedFields":array(managed_entry)},description="Object identity, labels and annotations, and server-owned managed fields."))
D["io.bloodk8s.Deployment"]["properties"]["metadata"]=deployment_meta
resource("apps","ReplicaSet",workload_spec,workload_status,"ReplicaSet reconciled to owned Pods.")
resource("apps","DaemonSet",daemon_spec,daemon_status,"Single local-node daemon Pod, scheduler-bound and runtime-observed.")
resource("apps","StatefulSet",stateful_spec,stateful_status,"Stable ordinal, headless DNS identity, optional per-ordinal retained local claims.")
resource("batch","Job",job_spec,job_status,"Non-indexed Job reconciled to finite owned Pods.")
resource("batch","CronJob",cron_spec,cron_status,"UTC schedule creates UID-owned Jobs with durable schedule accounting.")
resource("autoscaling","Scale",scale_spec,scale_status,"Independently authorized replica count and selector projection.")
D["io.bloodk8s.Scale"]["properties"]["metadata"]=define("ScaleMetadata",record({k: D["io.bloodk8s.ObjectMeta"]["properties"][k] for k in ("name","namespace","uid","resourceVersion","creationTimestamp")},description="Scale identity only; no parent labels, annotations or managed fields."))
rbac_group="rbac.authorization.k8s.io"
rule=define("PolicyRule",record({"apiGroups":array(S),"resources":array(S),"verbs":array(S)},["apiGroups","resources","verbs"],"Explicit group, supported resource and verb. Role is namespaced; ClusterRole may also grant read-only cluster resources. No wildcards, resourceNames or nonResourceURLs."))
subject=define("Subject",record({"apiGroup":primitive("string",enum=[rbac_group]),"kind":primitive("string",enum=["User"]),"name":S},["apiGroup","kind","name"],"Local User principal only."))
role_ref=define("RoleRef",record({"apiGroup":primitive("string",enum=[rbac_group]),"kind":primitive("string",enum=["Role","ClusterRole"]),"name":S},["apiGroup","kind","name"],"Immutable Role (same namespace) or ClusterRole reference. ClusterRoleBinding requires ClusterRole."))
def rbac_resource(kind, props):
    schema=record({"apiVersion":S,"kind":S,"metadata":meta,**props},["apiVersion","kind","metadata",*props])
    schema[GVK]=[dict(group=rbac_group,version="v1",kind=kind)]
    base=define(kind,schema)
    define(kind+"List",record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(base)},["items"]))
rbac_resource("Role",{"rules":array(rule)})
rbac_resource("RoleBinding",{"subjects":array(subject),"roleRef":role_ref})
rbac_resource("ClusterRole",{"rules":array(rule)})
rbac_resource("ClusterRoleBinding",{"subjects":array(subject),"roleRef":define("ClusterRoleRef",record({"apiGroup":primitive("string",enum=[rbac_group]),"kind":primitive("string",enum=["ClusterRole"]),"name":S},["apiGroup","kind","name"],"Immutable cluster-scoped ClusterRole reference."))})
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
def operation(path, method, group, kind, result, body=None, target=None):
    params=[dict(name=name, **{"in":"path"},required=True,type="string") for name in re.findall(r"\{([^}]+)\}",path)]
    if body is not None:
        params.append(dict(name="body", **{"in":"body"},required=method!="delete",schema=body))
    op={"operationId":method+re.sub(r"[^a-zA-Z0-9]+","_",path),
        "summary":method.upper()+" "+kind, "parameters":params,
        "produces":["application/json"],"responses":{"201" if method=="post" else "200":{"description":"Success","schema":result},"default":{"description":"Kubernetes Status error","schema":status}},
        GVK:dict(group=group,version="v1",kind=kind)}
    if body is not None: op["consumes"]=(["application/merge-patch+json"] + ([] if kind=="Scale" else ["application/strategic-merge-patch+json"])) if method=="patch" else ["application/json"]
    (paths if target is None else target).setdefault(path,{})[method]=op

for group, kind, plural, namespaced, writable in [
    ("","Pod","pods",True,True),("","Service","services",True,True),("","ConfigMap","configmaps",True,True),
    ("","PersistentVolumeClaim","persistentvolumeclaims",True,True),("","PersistentVolume","persistentvolumes",False,False),("storage.k8s.io","StorageClass","storageclasses",False,False),
    ("","Namespace","namespaces",False,True),("","Node","nodes",False,False),
    ("batch","Job","jobs",True,True),("batch","CronJob","cronjobs",True,True),("apps","Deployment","deployments",True,True),("apps","ReplicaSet","replicasets",True,True),("apps","DaemonSet","daemonsets",True,True),("apps","StatefulSet","statefulsets",True,True),
    (rbac_group,"Role","roles",True,True),(rbac_group,"RoleBinding","rolebindings",True,True),(rbac_group,"ClusterRole","clusterroles",False,True),(rbac_group,"ClusterRoleBinding","clusterrolebindings",False,True),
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
    if kind in ("ConfigMap","Deployment","Service"):
        for dry_path,dry_method in ((collection,"post"),(item,"put"),(item,"patch")):
            paths[dry_path][dry_method]["parameters"].append(
                {"name":"dryRun","in":"query","required":False,"type":"string","enum":["All"],"description":"Preview admission and field ownership without durable resource mutation; remote etcd uses exact storage plan capacity and current writer proof."})
        patch=paths[item]["patch"]
        patch["consumes"].append("application/apply-patch+yaml")
        patch["parameters"].extend([
            {"name":"fieldManager","in":"query","required":False,"type":"string","description":"Required for Apply; supported printable ASCII names, 1–128 bytes."},
            {"name":"force","in":"query","required":False,"type":"boolean","description":"Apply-only: transfer conflicting changed fields."},
        ])
        patch["description"]="JSON merge, supported strategic merge, or server-side apply with a JSON object body in application/apply-patch+yaml (kubectl format). "+("ConfigMap granular key ownership only." if kind=="ConfigMap" else "Bounded Service metadata, atomic selector and associative ports by port/protocol; allocated VIP immutable." if kind=="Service" else "Bounded Deployment replicas, selectors, metadata and associative containers by name; consult the Apply contract for unsupported paths.")
    if kind in ("Deployment","ReplicaSet","StatefulSet"):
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

review_group="authorization.k8s.io"
review_attributes=define("ResourceAttributes",record({"namespace":S,"verb":S,"group":S,"version":S,"resource":S,"subresource":S,"name":S},["verb","resource"],"Exact supported resource or subresource, current credential; unsupported actions receive a deny decision. No wildcard or non-resource review."))
review_schema=record({"apiVersion":S,"kind":S,"metadata":record({"creationTimestamp":S},description="Empty typed-client metadata only."),"spec":record({"resourceAttributes":review_attributes},["resourceAttributes"]),"status":record({"allowed":B,"reason":S},["allowed"],"Server-derived authorization decision, not an admission or availability result.")},["apiVersion","kind","spec"],"Non-persisted review of the authenticated caller's resource permission; no arbitrary user or group.")
review_schema[GVK]=[dict(group=review_group,version="v1",kind="SelfSubjectAccessReview")]
review=define("SelfSubjectAccessReview",review_schema)
operation("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews","post",review_group,"SelfSubjectAccessReview",review,review)

doc={"swagger":"2.0","info":{"title":"bloodk8s Kubernetes API","version":"v1","description":"Supported core/v1, apps/v1, discovery.k8s.io/v1 and scoped RBAC v1 schema and operations. Server-side admission is authoritative."},
     "consumes":["application/json"],"produces":["application/json"],"paths":paths,"definitions":D}

# Secret resources are registered in a *separate* schema/route registry.
# Plaintext-mode documents never mention the Secret kind or endpoint.
secret_schema=record({
    "apiVersion":S,"kind":S,"metadata":meta,
    "type":primitive("string", "Opaque only; default Opaque.", enum=["Opaque"]),
    "data":mapping(primitive("string","Canonical padded standard base64.",format="byte")),
    "stringData":{**mapping(S),"description":"Write-only strings, overriding matching data keys; not returned by reads.","x-bloodk8s-write-only":True},
    "immutable":B,
},["apiVersion","kind","metadata"],
   "Opaque Secret; available only with authenticated encrypted storage. 24 KiB decoded key/value and 48 KiB serialized limits. Required secretKeyRef environment consumption only with explicit authorization; no volume, envFrom or imagePullSecrets consumers.")
secret_schema[GVK]=[dict(group="",version="v1",kind="Secret")]
SECRET_D={
    "io.bloodk8s.Secret":secret_schema,
    "io.bloodk8s.SecretList":record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(ref("Secret"))},["items"]),
}
SECRET_PATHS={}
secret_collection="/api/v1/namespaces/{ns}/secrets"
secret_item=secret_collection+"/{name}"
operation(secret_collection,"get","","Secret",ref("SecretList"),target=SECRET_PATHS)
operation(secret_item,"get","","Secret",ref("Secret"),target=SECRET_PATHS)
operation("/api/v1/secrets","get","","Secret",ref("SecretList"),target=SECRET_PATHS)
operation(secret_collection,"post","","Secret",ref("Secret"),ref("Secret"),target=SECRET_PATHS)
operation(secret_item,"put","","Secret",ref("Secret"),ref("Secret"),target=SECRET_PATHS)
operation(secret_item,"patch","","Secret",ref("Secret"),{"type":"object","additionalProperties":True,"description":"JSON merge or supported strategic merge patch; Secret admission canonicalizes stringData."},target=SECRET_PATHS)
operation(secret_item,"delete","","Secret",status,delete_options,target=SECRET_PATHS)

# Independently gated networking.k8s.io/v1 subset; guard-enabled runtime
# is the only source of truth for this discovery and schema visibility.
NETWORK_GROUP="apis/networking.k8s.io/v1"
ngvk="networking.k8s.io"
def nref(name):
    return {"$ref":"#/definitions/io.bloodk8s."+name}
network_selector=record({"matchLabels":{**mapping(S),"maxProperties":32}},description="Empty selector matches all; matchExpressions unsupported.")
network_peer=record({"podSelector":nref("NetworkPolicySelector"),"namespaceSelector":nref("NetworkPolicySelector")},description="At least one selector required by admission; ipBlock unsupported.")
network_port=record({"protocol":primitive("string","TCP by default.",enum=["TCP","UDP"]),"port":primitive("integer",format="int32",minimum=1,maximum=65535)},["port"],"Numeric destination port only; named ports and endPort unsupported.")
network_rule=record({"from":{**array(nref("NetworkPolicyPeer")),"maxItems":32},"ports":{**array(nref("NetworkPolicyPort")),"maxItems":32}},description="Missing or empty from/ports are wildcards.")
network_egress_rule=record({"to":{**array(nref("NetworkPolicyPeer")),"maxItems":32},"ports":{**array(nref("NetworkPolicyPort")),"maxItems":32}},description="Missing or empty to/ports are wildcards.")
network_spec=record({
    "podSelector":nref("NetworkPolicySelector"),
    "policyTypes":{**array(primitive("string",enum=["Ingress","Egress"])),"minItems":1,"maxItems":2,"description":"Unique directions; omission defaults to Ingress plus Egress for a nonempty egress list."},
    "ingress":{**array(nref("NetworkPolicyIngressRule")),"maxItems":32},
    "egress":{**array(nref("NetworkPolicyEgressRule")),"maxItems":32},
},["podSelector"],"Independent IPv4 ingress and egress isolation; each direction is additive.")
network_schema=record({"apiVersion":S,"kind":S,"metadata":meta,"spec":nref("NetworkPolicySpec")},["apiVersion","kind","metadata","spec"],"NetworkPolicy is available only with confirmed guarded runtime enforcement.")
network_schema[GVK]=[dict(group=ngvk,version="v1",kind="NetworkPolicy")]
NETWORK_D={
    "io.bloodk8s.NetworkPolicySelector":network_selector,
    "io.bloodk8s.NetworkPolicyPeer":network_peer,
    "io.bloodk8s.NetworkPolicyPort":network_port,
    "io.bloodk8s.NetworkPolicyIngressRule":network_rule,
    "io.bloodk8s.NetworkPolicyEgressRule":network_egress_rule,
    "io.bloodk8s.NetworkPolicySpec":network_spec,
    "io.bloodk8s.NetworkPolicy":network_schema,
    "io.bloodk8s.NetworkPolicyList":record({"apiVersion":S,"kind":S,"metadata":record({"resourceVersion":S,"continue":S,"remainingItemCount":I}),"items":array(nref("NetworkPolicy"))},["items"]),
}
NETWORK_PATHS={}
network_collection="/"+NETWORK_GROUP+"/namespaces/{ns}/networkpolicies"
network_item=network_collection+"/{name}"
operation(network_collection,"get",ngvk,"NetworkPolicy",nref("NetworkPolicyList"),target=NETWORK_PATHS)
operation(network_item,"get",ngvk,"NetworkPolicy",nref("NetworkPolicy"),target=NETWORK_PATHS)
operation("/"+NETWORK_GROUP+"/networkpolicies","get",ngvk,"NetworkPolicy",nref("NetworkPolicyList"),target=NETWORK_PATHS)
operation(network_collection,"post",ngvk,"NetworkPolicy",nref("NetworkPolicy"),nref("NetworkPolicy"),target=NETWORK_PATHS)
operation(network_item,"put",ngvk,"NetworkPolicy",nref("NetworkPolicy"),nref("NetworkPolicy"),target=NETWORK_PATHS)
operation(network_item,"patch",ngvk,"NetworkPolicy",nref("NetworkPolicy"),{"type":"object","additionalProperties":True,"description":"JSON merge or supported strategic merge patch; NetworkPolicy lists replace."},target=NETWORK_PATHS)
operation(network_item,"delete",ngvk,"NetworkPolicy",status,delete_options,target=NETWORK_PATHS)

def v2_document(secrets_enabled=False,network_enabled=False):
    if not secrets_enabled and not network_enabled:
        return doc
    return {**doc,"paths":{**paths,**(SECRET_PATHS if secrets_enabled else {}),**(NETWORK_PATHS if network_enabled else {})},
            "definitions":{**D,**(SECRET_D if secrets_enabled else {}),**(NETWORK_D if network_enabled else {})}}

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
    for key in (GVK,"x-kubernetes-patch-strategy","x-kubernetes-patch-merge-key","x-kubernetes-list-type","x-kubernetes-list-map-keys","x-kubernetes-map-type","x-bloodk8s-write-only"):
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
def pb_entries(route_map,definitions):
    fields={"get":2,"put":3,"post":4,"delete":5,"patch":8}
    route_bytes=b"".join(wire(2,named(path,b"".join(wire(fields[m],operation_pb(o)) for m,o in ops.items()))) for path,ops in route_map.items())
    definition_bytes=b"".join(wire(1,named(k,schema(v))) for k,v in definitions.items())
    return route_bytes,definition_bytes

def pb_header():
    return (wire(1,"2.0")+wire(2,wire(1,doc["info"]["title"])+wire(2,"v1")+wire(3,doc["info"]["description"]))+
            wire(6,"application/json")+wire(7,"application/json"))

def document_pb(secrets_enabled=False,network_enabled=False):
    routes,definitions=pb_entries(paths,D)
    for enabled,r,d in ((secrets_enabled,SECRET_PATHS,SECRET_D),(network_enabled,NETWORK_PATHS,NETWORK_D)):
        if enabled:
            extra_routes,extra_definitions=pb_entries(r,d)
            routes+=extra_routes
            definitions+=extra_definitions
    return pb_header()+wire(8,routes)+wire(9,definitions)

def field_prefix(n,size):
    return varint(n*8+2)+varint(size)

def insertion_plan(raw, enabled, path_map, definitions, extra_paths, extra_definitions):
    # Both JSON forms are compact ASCII. Splice only the appended path/schema
    # members; do not duplicate the entire large document in native constants.
    path_text=compact(path_map)
    defs_text=compact(definitions)
    path_at=raw.index(path_text)+len(path_text)-1
    defs_at=raw.index(defs_text,path_at)+len(defs_text)-1
    path_fragment=","+compact(extra_paths)[1:-1]
    defs_fragment=","+compact(extra_definitions)[1:-1]
    assert raw[:path_at]+path_fragment+raw[path_at:defs_at]+defs_fragment+raw[defs_at:]==enabled
    return path_at,defs_at,path_fragment,defs_fragment

def append_hex(data,indent="    "):
    h=data.hex()
    return "\n".join(indent+'let _=bytes.push_hex_decoded("'+h[i:i+1024]+'")?' for i in range(0,len(h),1024))

def mode_prefix(field,base,secret,network):
    return ["    if secrets_enabled && network_enabled {",append_hex(field_prefix(field,base+secret+network),"        "),
            "    } else if secrets_enabled {",append_hex(field_prefix(field,base+secret),"        "),
            "    } else if network_enabled {",append_hex(field_prefix(field,base+network),"        "),
            "    } else {",append_hex(field_prefix(field,base),"        "),"    }"]

def render():
    raw=compact(v2_document())
    secret_enabled=compact(v2_document(True,False))
    network_enabled=compact(v2_document(False,True))
    path_at,defs_at,secret_paths,secret_defs=insertion_plan(raw,secret_enabled,paths,D,SECRET_PATHS,SECRET_D)
    np,nd,network_paths,network_defs=insertion_plan(raw,network_enabled,paths,D,NETWORK_PATHS,NETWORK_D)
    assert (np,nd)==(path_at,defs_at)
    assert raw[:path_at]+secret_paths+network_paths+raw[path_at:defs_at]+secret_defs+network_defs+raw[defs_at:]==compact(v2_document(True,True))
    routes,definitions=pb_entries(paths,D)
    secret_route_bytes,secret_def_bytes=pb_entries(SECRET_PATHS,SECRET_D)
    network_route_bytes,network_def_bytes=pb_entries(NETWORK_PATHS,NETWORK_D)
    chunks=[append_hex(pb_header()),*mode_prefix(8,len(routes),len(secret_route_bytes),len(network_route_bytes)),
            append_hex(routes),
            "    if secrets_enabled {",append_hex(secret_route_bytes,"        "),"    }",
            "    if network_enabled {",append_hex(network_route_bytes,"        "),"    }",
            *mode_prefix(9,len(definitions),len(secret_def_bytes),len(network_def_bytes)),
            append_hex(definitions),
            "    if secrets_enabled {",append_hex(secret_def_bytes,"        "),"    }",
            "    if network_enabled {",append_hex(network_def_bytes,"        "),"    }"]
    appends="\n".join(chunks)
    return '''// Generated by scripts/generate-openapi.py. Do not edit by hand.
namespace bloodk8s.openapi
const DOCUMENT:str=r##"'''+raw+'''"##
const SECRET_PATHS:str=r##"'''+secret_paths+'''"##
const SECRET_DEFS:str=r##"'''+secret_defs+'''"##
const NETWORK_PATHS:str=r##"'''+network_paths+'''"##
const NETWORK_DEFS:str=r##"'''+network_defs+'''"##
const PATH_AT:u64='''+str(path_at)+'''u64
const DEFS_AT:u64='''+str(defs_at)+'''u64
const PROTO:str="application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
const PROTO_LEGACY:str="application/com.github.proto-openapi.spec.v2@v1.0+protobuf"
fn document(secrets_enabled:bool,network_enabled:bool)->str {
    if !secrets_enabled && !network_enabled{return DOCUMENT.clone()}
    let out=DOCUMENT[0u64..PATH_AT].clone()
    if secrets_enabled{out.push(SECRET_PATHS)}
    if network_enabled{out.push(NETWORK_PATHS)}
    out.push(DOCUMENT[PATH_AT..DEFS_AT])
    if secrets_enabled{out.push(SECRET_DEFS)}
    if network_enabled{out.push(NETWORK_DEFS)}
    out.push(DOCUMENT[DEFS_AT..DOCUMENT.len])
    move out
}
pub fn response(req:http.Request,secrets_enabled:bool,network_enabled:bool)->http.Response fails {std.Malformed} {
    let accept=req.header("Accept") ?? ""
    if !accept.contains(PROTO) && !accept.contains(PROTO_LEGACY) {
        if accept=="" || accept.contains("application/json") || accept.contains("*/*") || accept.contains("application/*") {
            return http.Response.text(200,document(secrets_enabled,network_enabled)).with_content_type("application/json").with_added_header("Cache-Control","no-cache").with_added_header("Vary","Accept")
        }
        return http.Response.text(406,"OpenAPI v2 supports JSON and protobuf")
    }
    let bytes:Vec<u8>=[]
'''+appends+'''
    http.Response.bytes(200,move bytes).with_content_type(PROTO).with_added_header("Cache-Control","no-cache").with_added_header("Vary","Accept")
}
'''

# OAS3 documents share the same authoritative field/operation definitions as
# v2, converted to native requestBody/content/components structure. A document
# contains only the routes in its group and their transitive schema references.
GROUPS = ["api/v1", "apis/apps/v1", "apis/rbac.authorization.k8s.io/v1", "apis/discovery.k8s.io/v1", "apis/batch/v1", "apis/storage.k8s.io/v1", "apis/authorization.k8s.io/v1"]

def convert_schema(value):
    if isinstance(value, list):
        return [convert_schema(item) for item in value]
    if not isinstance(value, dict):
        return value
    result = {k:convert_schema(v) for k,v in value.items()}
    if result.pop("x-bloodk8s-write-only",False):
        result["writeOnly"]=True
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

def v3_document(group,secrets_enabled=False,network_enabled=False):
    secrets=secrets_enabled and group=="api/v1"
    net=network_enabled and group==NETWORK_GROUP
    routes={**paths,**(SECRET_PATHS if secrets else {}),**(NETWORK_PATHS if net else {})}
    definitions={**D,**(SECRET_D if secrets else {}),**(NETWORK_D if net else {})}
    group_paths={p:{m:convert_operation(o) for m,o in methods.items()}
                 for p,methods in routes.items() if p.startswith("/"+group+"/")}
    if not group_paths:
        raise ValueError("OpenAPI group has no supported routes: "+group)
    components={}
    pending=list(references(group_paths))
    while pending:
        name=pending.pop()
        if name in components:
            continue
        schema=convert_schema(definitions[name])
        components[name]=schema
        pending.extend(references(schema))
    # Append the additional Secret schemas after the original sorted
    # components so native generation can splice without a second full body.
    ordinary={k:components[k] for k in sorted(components) if k not in SECRET_D and k not in NETWORK_D}
    extra={k:components[k] for k in sorted(components) if k in SECRET_D or k in NETWORK_D}
    return {"openapi":"3.0.0","info":doc["info"],"paths":group_paths,
            "components":{"schemas":{**ordinary,**extra}}}

def compact(value):
    return json.dumps(value,separators=(",",":"),ensure_ascii=True)

def v3_index(secrets_enabled=False,network_enabled=False):
    groups=GROUPS+([NETWORK_GROUP] if network_enabled else [])
    return {"paths":{group:{"serverRelativeURL":"/openapi/v3/"+group+"?hash="+hashlib.sha256(compact(v3_document(group,secrets_enabled,network_enabled)).encode("utf-8")).hexdigest()} for group in groups}}

def render_v3():
    documents={group:compact(v3_document(group)) for group in GROUPS}
    hashes={group:hashlib.sha256(body.encode("utf-8")).hexdigest() for group,body in documents.items()}
    index=compact(v3_index())
    core=v3_document("api/v1")
    core_enabled=v3_document("api/v1",True)
    core_hash=hashlib.sha256(compact(core_enabled).encode("utf-8")).hexdigest()
    network_document=compact(v3_document(NETWORK_GROUP,False,True))
    network_hash=hashlib.sha256(network_document.encode("utf-8")).hexdigest()
    enabled_index=compact(v3_index(True,False))
    network_index=compact(v3_index(False,True))
    both_index=compact(v3_index(True,True))
    extra_paths={k:v for k,v in core_enabled["paths"].items() if k not in core["paths"]}
    extra_defs={k:v for k,v in core_enabled["components"]["schemas"].items() if k not in core["components"]["schemas"]}
    path_at,defs_at,path_fragment,defs_fragment=insertion_plan(documents["api/v1"],compact(core_enabled),core["paths"],core["components"]["schemas"],extra_paths,extra_defs)
    core_idx=GROUPS.index("api/v1")
    rows=['// Generated by scripts/generate-openapi.py. Do not edit by hand.',
          'namespace bloodk8s.openapi_v3',
          'const INDEX:str=r##"'+index+'"##',
          'const INDEX_SECRET:str=r##"'+enabled_index+'"##',
          'const INDEX_NETWORK:str=r##"'+network_index+'"##',
          'const INDEX_BOTH:str=r##"'+both_index+'"##',
          'const NETWORK_DOC:str=r##"'+network_document+'"##',
          'const NETWORK_HASH:str="'+network_hash+'"',
          'const CORE_HASH_SECRET:str="'+core_hash+'"',
          'const CORE_EXTRA_PATHS:str=r##"'+path_fragment+'"##',
          'const CORE_EXTRA_DEFS:str=r##"'+defs_fragment+'"##',
          'const CORE_PATH_AT:u64='+str(path_at)+'u64',
          'const CORE_DEFS_AT:u64='+str(defs_at)+'u64']
    for i,group in enumerate(GROUPS):
        rows.append('const DOC_'+str(i)+':str=r##"'+documents[group]+'"##')
        rows.append('const HASH_'+str(i)+':str="'+hashes[group]+'"')
    rows.extend([
        'fn core_with_secrets()->str {',
        '    let out=DOC_'+str(core_idx)+'[0u64..CORE_PATH_AT].clone()',
        '    out.push(CORE_EXTRA_PATHS)',
        '    out.push(DOC_'+str(core_idx)+'[CORE_PATH_AT..CORE_DEFS_AT])',
        '    out.push(CORE_EXTRA_DEFS)',
        '    out.push(DOC_'+str(core_idx)+'[CORE_DEFS_AT..DOC_'+str(core_idx)+'.len])',
        '    move out',
        '}',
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
        'pub fn response(req:http.Request,path:str,secrets_enabled:bool,network_enabled:bool)->http.Response {',
        '    if path=="/openapi/v3/'+NETWORK_GROUP+'" && !network_enabled{return http.Response.text(404,"Unknown OpenAPI group/version")}',
        '    if !accepts_json(req){return http.Response.text(406,"OpenAPI v3 supports application/json").with_content_type("text/plain")}',
        '    match path {',
        '        "/openapi/v3"=>http.Response.text(200,if secrets_enabled && network_enabled{INDEX_BOTH.clone()}else if secrets_enabled{INDEX_SECRET.clone()}else if network_enabled{INDEX_NETWORK.clone()}else{INDEX.clone()}).with_content_type("application/json").with_added_header("Cache-Control","no-cache").with_added_header("Vary","Accept"),'
    ])
    for i,group in enumerate(GROUPS):
        if group=="api/v1":
            rows.append('        "/openapi/v3/'+group+'"=>if secrets_enabled{document(req,path,CORE_HASH_SECRET,core_with_secrets())}else{document(req,path,HASH_'+str(i)+',DOC_'+str(i)+')},')
        else:
            rows.append('        "/openapi/v3/'+group+'"=>document(req,path,HASH_'+str(i)+',DOC_'+str(i)+'),')
    rows.append('        "/openapi/v3/'+NETWORK_GROUP+'"=>if network_enabled{document(req,path,NETWORK_HASH,NETWORK_DOC)}else{http.Response.text(404,"Unknown OpenAPI group/version")},')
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
