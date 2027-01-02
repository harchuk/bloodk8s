#!/usr/bin/env python3
"""Real remote dry-run capacity and bytes/RV parity, both etcd formats/modes."""
import argparse
import http.client
import json
import os
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
E = runpy.run_path(str(ROOT / "tests/etcd-encryption-api-live.py"))
BASE = "/api/v1/namespaces/default/"
CM = BASE + "configmaps"
DEP = "/apis/apps/v1/namespaces/default/deployments"
SVC = BASE + "services"
ENDPOINTS = BASE + "endpoints"
SLICES = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"
DRY = "?dryRun=All"


def cm(name, x="one"):
    return {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":name},"data":{"x":x}}


def svc(name):
    return {"apiVersion":"v1","kind":"Service","metadata":{"name":name},"spec":{"selector":{"app":name},"ports":[{"port":80}]}}


def dep(name, replicas=2):
    return {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":name},"spec":{"replicas":replicas,"selector":{"matchLabels":{"app":name}},"template":{"metadata":{"labels":{"app":name}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}}}


def capture(api):
    """Establish one exact durable baseline with an associated logical RV.

    Only baseline establishment may wait for independent controller activity.
    Every subsequent preview equality check is still strict, without retries.
    """
    req=client(api)
    for _ in range(5):
        before=E["durable"](api)
        rv=req("GET",CM,expected=200)[1]["metadata"]["resourceVersion"]
        if E["durable"](api)==before:
            api.dry_run_baseline_rv=int(rv)
            return before
    raise AssertionError("could not capture stable remote bytes and logical RV")


def settled(api):
    before=E["durable"](api)
    for _ in range(10):
        time.sleep(2.2)
        after=E["durable"](api)
        if after==before:
            return capture(api)
        before=after
    raise AssertionError("initial remote resource state never settled")


def diagnose(api,before,after,*,projected=None,actual=None):
    """Only publish identities, event types and revisions, never payloads."""
    print("DURABLE DIFF",json.dumps({
        "beforePhysicalMods":sorted(v[1] for v in before.values()),
        "afterPhysicalMods":sorted(v[1] for v in after.values()),
        "changedMemberCount":sum(before.get(k)!=after.get(k) for k in before.keys()|after.keys()),
        "projectedResourceVersion":projected,
        "actualResourceVersion":actual,
    },sort_keys=True),flush=True)
    since=getattr(api,"dry_run_baseline_rv",None)
    if since is None:
        return
    # Best-effort exact API watch diagnostics for the observed interval. This
    # is not a replacement for byte equality; observation may include later
    # background writes, so it is explicitly a post-failure interval.
    try:
        until=int(client(api)("GET",CM,expected=200)[1]["metadata"]["resourceVersion"])
        context=ssl.create_default_context(cafile=str(api.state/"api.crt"))
        token=(api.state/"auth.token").read_text().strip()
        events=[]
        routes=(CM,SVC,DEP,BASE+"pods",BASE+"replicasets",ENDPOINTS,SLICES,
                "/api/v1/nodes","/api/v1/namespaces",
                "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
                "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings")
        # ReplicaSets belong to apps/v1.
        routes=tuple("/apis/apps/v1/namespaces/default/replicasets" if x==BASE+"replicasets" else x for x in routes)
        for route in routes:
            conn=http.client.HTTPSConnection("127.0.0.1",6443,context=context,timeout=8)
            try:
                conn.request("GET",route+"?watch=true&resourceVersion="+str(since)+"&timeoutSeconds=1",
                             headers={"Authorization":"Bearer "+token})
                response=conn.getresponse()
                raw=response.read(1024*1024+1)
                if response.status!=200 or len(raw)>1024*1024:
                    events.append({"route":route,"watchStatus":response.status,"bounded":len(raw)<=1024*1024})
                    continue
                for line in raw.splitlines():
                    event=json.loads(line)
                    obj=event.get("object",{})
                    meta=obj.get("metadata",{})
                    rv=meta.get("resourceVersion","")
                    if isinstance(rv,str) and rv.isdigit() and since<int(rv)<=until:
                        events.append({"type":event.get("type"),"kind":obj.get("kind"),
                                       "namespace":meta.get("namespace"),"name":meta.get("name"),
                                       "resourceVersion":rv})
            except (OSError,http.client.HTTPException,ValueError):
                events.append({"route":route,"watchDiagnostic":"unavailable"})
            finally:
                conn.close()
        print("POST-FAILURE API WATCH INTERVAL",json.dumps({"afterExclusive":since,
              "untilObserved":until,"events":events[:128],"truncated":len(events)>128},
              sort_keys=True),flush=True)
    except Exception as exc:
        print("POST-FAILURE API WATCH DIAGNOSTIC unavailable",type(exc).__name__,flush=True)


def same(api, before):
    after=E["durable"](api)
    if after!=before:
        diagnose(api,before,after)
        raise AssertionError("preview changed durable bytes or physical revision")
    api.assert_no_local()
    assert not (api.state/"etcd.pending").exists(), "preview left a pending write marker"


def await_service_children(req,service,*,present):
    """Wait for actual exact Service-owned derived state, not a fixed sleep."""
    name=service["metadata"]["name"]
    uid=service["metadata"]["uid"]
    deadline=time.monotonic()+90
    while time.monotonic()<deadline:
        endpoints=req("GET",ENDPOINTS,expected=200)[1].get("items",[])
        slices=req("GET",SLICES,expected=200)[1].get("items",[])
        e=[x for x in endpoints if x["metadata"]["name"]==name or
           any(o.get("uid")==uid for o in x["metadata"].get("ownerReferences",[]))]
        sl=[x for x in slices if x["metadata"].get("labels",{}).get("kubernetes.io/service-name")==name or
            any(o.get("uid")==uid for o in x["metadata"].get("ownerReferences",[]))]
        def exact(x):
            owners=x["metadata"].get("ownerReferences",[])
            return len(owners)==1 and owners[0].get("uid")==uid and owners[0].get("kind")=="Service" and owners[0].get("name")==name and owners[0].get("controller") is True
        if present and len(e)==1 and len(sl)==1 and exact(e[0]) and exact(sl[0]):
            assert not e[0].get("subsets") and not sl[0].get("endpoints")
            print("PASS actual Service derived Endpoint and EndpointSlice convergence",flush=True)
            return
        if not present and not e and not sl:
            print("PASS actual deleted Service dependent Endpoint and EndpointSlice cleanup",flush=True)
            return
        time.sleep(.2)
    raise AssertionError("actual exact Service-owned endpoint convergence/cleanup timed out")


def equivalent_actual(api,before,projected,actual):
    good_data=actual["data"]==projected["data"]
    expected_rv=projected["metadata"]["resourceVersion"]
    actual_rv=actual["metadata"]["resourceVersion"]
    if not good_data or expected_rv!=actual_rv:
        diagnose(api,before,E["durable"](api),projected=expected_rv,actual=actual_rv)
        raise AssertionError("actual write differs from exact preview: data match="+str(good_data))


def client(api):
    context=ssl.create_default_context(cafile=str(api.state/"api.crt"))
    token=(api.state/"auth.token").read_text().strip()
    def req(method,path,obj=None,expected=None,media="application/json",auth=token):
        conn=http.client.HTTPSConnection("127.0.0.1",6443,context=context,timeout=50)
        try:
            conn.request(method,path,None if obj is None else json.dumps(obj).encode(),
                         {"Authorization":"Bearer "+auth,"Content-Type":media})
            response=conn.getresponse()
            body=json.loads(response.read())
            code=response.status
            if expected is not None:
                assert code==expected, (method,path,code,body.get("reason"),str(body.get("message",""))[:100])
            return code,body
        finally:
            conn.close()
    return req


def capacity(api, req, layout):
    name="exact-capacity"
    req("POST",CM,cm(name,"a"*60000),201)
    if layout=="records-v1":
        # The actual event contains current AND previous records. Escaping
        # 60k backslashes plus a 60k prior value exceeds MAX_ITEM in both
        # plaintext and AEAD; both values individually satisfy admission.
        values=["\\"*60000]
    else:
        # Snapshot history retains these exact accepted event bytes. Stop
        # at the observed first native serialized/encrypted envelope limit.
        values=[chr(98+i)*60000 for i in range(15)]
    accepted=0
    for value in values:
        before=capture(api)
        prior=req("GET",CM+"/"+name,expected=200)[1]
        update={"data":{"x":value}}
        code,projected=req("PATCH",CM+"/"+name+DRY,update,media="application/merge-patch+json")
        same(api,before)
        if code==503:
            # Prove this is an actual bounded plan overflow, not merely two
            # generic transient 503s. Snapshot histories here are below the
            # retention threshold; each event adds old+new 60k ASCII data.
            # AEAD increases that retained payload by at least base64 4/3.
            if layout=="snapshot-v2":
                assert accepted>0 and len(before)==1
                prior_wire=len(next(iter(before.values()))[0])
                minimum_growth=160000 if api.config["storage_encryption"]=="aead-v1" else 120000
                assert prior_wire+minimum_growth>786432, ("503 before proven snapshot envelope overflow",prior_wire,accepted)
            else:
                # A record is JSON, then encoded again as envelope payload.
                # Backslashes escape at both layers, already exceeding 128KiB
                # without metadata, previous event body, or AEAD overhead.
                assert len(json.dumps(json.dumps(update)))>131072
            actual,_=req("PATCH",CM+"/"+name,update,503,media="application/merge-patch+json")
            assert actual==503
            same(api,before)
            assert req("GET",CM+"/"+name,expected=200)[1]==prior
            # Capacity is irrelevant to a genuine exact no-op.
            assert req("PATCH",CM+"/"+name+DRY,{"data":prior["data"]},200,media="application/merge-patch+json")[1]==prior
            same(api,before)
            print("PASS actual capacity boundary",layout,"accepted updates",accepted,flush=True)
            return
        assert code==200 and projected["data"]["x"]==value, ("unexpected preview",code)
        live=req("PATCH",CM+"/"+name,update,200,media="application/merge-patch+json")[1]
        equivalent_actual(api,before,projected,live)
        accepted+=1
    raise AssertionError("actual storage capacity boundary not reached")


def exercise(api, layout, encrypted):
    api.start()
    req=client(api)
    before=settled(api)
    results={}
    for route,obj in ((CM,cm("preview-cm")),(DEP,dep("preview-dep")),(SVC,svc("preview-svc"))):
        name=obj["metadata"]["name"]
        _,projected=req("POST",route+DRY,obj,201)
        assert projected["metadata"]["uid"] and int(projected["metadata"]["resourceVersion"])>0
        req("GET",route+"/"+name,expected=404)
        same(api,before)
        _,applied=req("PATCH",route+"/"+name+"?dryRun=All&fieldManager=gitops",obj,201,media="application/apply-patch+yaml")
        assert applied["metadata"]["managedFields"]
        results[name]=projected
        same(api,before)
    # Real stock kubectl, not custom transport/printed imitation.
    value=json.loads(api.kc("create","configmap","stock-preview","--from-literal=x=y","--dry-run=server","-o","json"))
    assert value["data"]=={"x":"y"}
    manifest=api.work/"sample.json"
    manifest.write_text(json.dumps(cm("stock-apply")))
    value=json.loads(api.kc("apply","--server-side","--dry-run=server","--field-manager=gitops","--show-managed-fields","-f",str(manifest),"-o","json"))
    assert value["metadata"]["managedFields"]
    diff=subprocess.run([os.environ.get("KUBECTL","kubectl"),"--request-timeout=35s","diff","--server-side","--field-manager=gitops","-f",str(manifest)],
                        env=api.env,capture_output=True,timeout=60)
    assert diff.returncode==1 and b"stock-apply" in diff.stdout,"real kubectl diff failed"
    time.sleep(3)
    same(api,before)
    assert not json.loads(api.kc("get","replicasets","-o","json")).get("items")
    assert not json.loads(api.kc("get","pods","-o","json")).get("items")
    # Actual write takes one projected VIP, next preview chooses another.
    _,block=req("POST",SVC,svc("vip-blocker"),201)
    assert block["spec"]["clusterIP"]==results["preview-svc"]["spec"]["clusterIP"]
    await_service_children(req,block,present=True)
    before=settled(api)
    _,next_svc=req("POST",SVC+DRY,svc("preview-svc"),201)
    assert next_svc["spec"]["clusterIP"]!=block["spec"]["clusterIP"]
    same(api,before)
    req("GET",SVC+"/preview-svc",expected=404)
    req("DELETE",SVC+"/vip-blocker",expected=200)
    await_service_children(req,block,present=False)
    req("GET",SVC+"/vip-blocker",expected=404)
    # Exact existing ownership, conflict and prospective force.
    _,live=req("PATCH",CM+"/preview-cm?fieldManager=gitops",cm("preview-cm"),201,media="application/apply-patch+yaml")
    before=capture(api)
    _,noop=req("PATCH",CM+"/preview-cm?fieldManager=gitops&dryRun=All",cm("preview-cm"),200,media="application/apply-patch+yaml")
    assert noop==live
    req("PATCH",CM+"/preview-cm?fieldManager=other&dryRun=All",cm("preview-cm","two"),409,media="application/apply-patch+yaml")
    _,forced=req("PATCH",CM+"/preview-cm?fieldManager=other&force=true&dryRun=All",cm("preview-cm","two"),200,media="application/apply-patch+yaml")
    assert forced["data"]["x"]=="two"
    same(api,before)
    _,actual=req("PATCH",CM+"/preview-cm?fieldManager=other&force=true",cm("preview-cm","two"),200,media="application/apply-patch+yaml")
    equivalent_actual(api,before,forced,actual)
    before=capture(api)
    # Existing real resource PUT, merge, strategic: no resourceVersion advance.
    replaced=dict(actual,data={"x":"three"})
    req("PUT",CM+"/preview-cm?fieldManager=operator&dryRun=All",replaced,200)
    for media in ("application/merge-patch+json","application/strategic-merge-patch+json"):
        req("PATCH",CM+"/preview-cm"+DRY,{"data":{"x":"three"}},200,media=media)
    req("POST",CM+"?dryRun=All&dryRun=All",cm("unsupported"),400)
    req("DELETE",CM+"/preview-cm"+DRY,expected=422)
    req("POST",BASE+"pods"+DRY,{"apiVersion":"v1","kind":"Pod","metadata":{"name":"unsupported"}},400)
    same(api,before)
    # Authenticated patch-only principal cannot preview a nonexistent object
    # that would require actual create authority (same denial as real Apply).
    subprocess.run(["bash",str(ROOT/"scripts/auth-readers.sh"),"add-rbac","dry-patcher"],env=api.env,check=True,capture_output=True,timeout=10)
    scope,token=subprocess.check_output(["bash",str(ROOT/"scripts/auth-readers.sh"),"read","dry-patcher"],env=api.env,text=True,timeout=10).split()
    assert scope=="-" and len(token)==64
    api.kc("create","role","dry-patcher","--verb=patch","--resource=configmaps,services,deployments.apps")
    api.kc("create","rolebinding","dry-patcher","--role=dry-patcher","--user=dry-patcher")
    before=settled(api)
    for route,obj in ((CM,cm("forbidden-cm")),(DEP,dep("forbidden-dep")),(SVC,svc("forbidden-svc"))):
        for query in ("?fieldManager=limited&dryRun=All","?fieldManager=limited"):
            req("PATCH",route+"/"+obj["metadata"]["name"]+query,obj,403,media="application/apply-patch+yaml",auth=token)
        req("GET",route+"/"+obj["metadata"]["name"],expected=404)
    same(api,before)
    capacity(api,req,layout)
    print("PASS remote",layout,"encrypted" if encrypted else "plaintext","kubectl create/apply/diff, admission/ownership/no-op, no durable bytes/RV/child/VIP effects",flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--layout",choices=E["FORMATS"],required=True)
    p.add_argument("--encryption",choices=("none","aead-v1"),required=True)
    args=p.parse_args()
    os.umask(0o077)
    runtime=Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080,6443):
        with socket.socket() as s:
            s.settimeout(.5)
            assert s.connect_ex(("127.0.0.1",port))!=0
    with tempfile.TemporaryDirectory(prefix="blood-dry-remote-") as tmp:
        work=Path(tmp)
        cluster=E["Cluster"](work)
        api=None
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0,1,2])
            encrypted=args.encryption=="aead-v1"
            api=E["create_api"](work/"api",cluster,"preview",args.layout,encrypted=encrypted,initialize=True)
            if encrypted:
                E["init_keyring"](api)
            exercise(api,args.layout,encrypted)
        finally:
            if api is not None:
                api.stop()
            cluster.cleanup()


if __name__=="__main__":
    main()
