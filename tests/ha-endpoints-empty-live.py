#!/usr/bin/env python3
"""Actual encrypted HA API-only empty endpoint and deletion acceptance.

No remote or local worker is started: the real controller must publish
empty discovery objects, never derive backends from a Pending Pod.
"""
import json
import os
import runpy
import subprocess
import tempfile
import time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
HA=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"))
Cluster,Instance,await_leader,require=map(HA.__getitem__,("Cluster","Instance","await_leader","require"))
PREFIX=HA["PREFIX"]
rbac,E=HA["rbac"],HA["E"]

def wait(label,fn,seconds=60):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        try:
            result=fn()
            if result:return result
        except (OSError,ValueError,subprocess.CalledProcessError):pass
        time.sleep(.2)
    raise AssertionError("actual HA endpoint timeout: "+label)

def main():
    require(os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1","explicit disposable HA fixture required")
    runtime=Path("/run/bloodk8s/containerd.sock")
    require(not runtime.exists() and not runtime.is_symlink(),"refuse existing dedicated runtime")
    os.umask(0o077)
    base=Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/ha-test-tmp"))
    base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ha-endpoints-empty-",dir=base) as tmp:
        work=Path(tmp);cluster=Cluster(work);primary=standby=None
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
            cluster.accounts=rbac["provision"](cluster,{"native-writer":PREFIX,"ha-primary":PREFIX,"ha-standby":PREFIX})
            ports=E["free_ports"](4)
            primary=Instance(work/"primary",cluster,ports[:2],initialize=True,layout="records-v1",endpoint=cluster.endpoints[0],account="ha-primary")
            # Production HA requires the durable shared policy marker on
            # both state directories before either candidate starts.
            standby=Instance(work/"standby",cluster,ports[2:],initialize=False,layout="records-v1",endpoint=cluster.endpoints[0],account="ha-standby",keyring=(primary.state/"storage.keys").read_bytes(),auth_source=primary.state)
            primary.start();await_leader(primary,200)
            standby.start();await_leader(standby,503)
            def kubejson(*args):return json.loads(primary.kc(*args,"-o","json"))
            require(kubejson("get","nodes")["items"]==[],"HA synthesized local Node")
            primary.kc("create","deployment","empty-web","--image=nginx","--replicas=1")
            def pending():
                rows=kubejson("get","pods","-l","app=empty-web")["items"]
                return len(rows)==1 and rows[0].get("status",{}).get("phase")=="Pending" and not rows[0].get("spec",{}).get("nodeName")
            wait("actual unscheduled Pending Pod",pending)
            def create_service():
                primary.kc("expose","deployment","empty-web","--port=80")
                return kubejson("get","service","empty-web")["metadata"]["uid"]
            def empty_projection(service_uid):
                endpoints=kubejson("get","endpoints","empty-web")
                slices=kubejson("get","endpointslices","-l","kubernetes.io/service-name=empty-web")["items"]
                if len(slices)!=1:return None
                def owned(value):
                    refs=value.get("metadata",{}).get("ownerReferences",[])
                    return len(refs)==1 and refs[0].get("kind")=="Service" and refs[0].get("uid")==service_uid
                if not owned(endpoints) or not owned(slices[0]):return None
                require(not any(subset.get("addresses") or subset.get("notReadyAddresses") for subset in endpoints.get("subsets",[])),"unverified classic endpoint published")
                require(slices[0].get("addressType")=="IPv4" and slices[0].get("endpoints")==[],"unverified EndpointSlice backend published")
                return endpoints["metadata"]["uid"],slices[0]["metadata"]["uid"]
            service1=create_service()
            old_objects=wait("actual empty Endpoints and EndpointSlice",lambda:empty_projection(service1))
            def delete_service():
                code,_=primary.req("DELETE","/api/v1/namespaces/default/services/empty-web")
                require(code==200,"actual Service deletion refused")
                def gone():
                    code,_=primary.req("GET","/api/v1/namespaces/default/endpoints/empty-web")
                    return code==404 and not kubejson("get","endpointslices","-l","kubernetes.io/service-name=empty-web")["items"]
                wait("exact CAS endpoint cleanup",gone)
            delete_service()
            service2=create_service()
            require(service2!=service1,"Service recreation reused old UID")
            new_objects=wait("new Service-owned empty projection",lambda:empty_projection(service2))
            require(all(a!=b for a,b in zip(old_objects,new_objects)),"stale owned endpoint UID reused")
            delete_service()
            require(not runtime.exists() and not runtime.is_symlink(),"HA endpoint projection created local CRI socket")
            print(json.dumps({"status":"passed","real_etcd_members":3,"encrypted_records":True,"actual_stock_kubectl":True,"no_worker_no_backend":True,"actual_endpoint_slice_created_and_deleted":True,"new_service_owner_uid":True,"local_runtime_mutated":False},sort_keys=True),flush=True)
        finally:
            if standby:standby.stop()
            if primary:primary.stop()
            cluster.cleanup()

if __name__=="__main__":main()
