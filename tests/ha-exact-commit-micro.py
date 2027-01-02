#!/usr/bin/env python3
"""Controlled actual sequential bound HA data-commit A/B; no runtime claim."""
import argparse,base64,collections,hashlib,http.client,json,math,os,pathlib,runpy,socket,statistics,tempfile,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"));E=H["E"];rbac=H["rbac"]
Instance,Cluster,require,owner,private=(H[k] for k in ("Instance","Cluster","require","owner","private"))
PREFIX=H["PREFIX"];OFF={"health_bootstrap":False,"remote_scheduling":False};N=24
BASE="58bd252b95afaaef99e8629b4085773182f35a531130edeb6bbe0c4589baa755"
CAND="1a8384f80287225ddb09bb4a0ca7e4af0f91aef82090008b9be4e734f109d293"
COMMON={"bloodk8s-worker":"bc04140119309b5db0160a3d2c02c323f4fed0b19aa1ac14c66e5aa59b9e2b65","blood-cri":"d952099899d742116aebaba9fc8bd1b12d3a5000779be86a1b8363b679c61d72","blood-tls":"ff3391d7a108ea8fef5b3de4c3e0e9bdd25a88160c5f9487da22d6512bc9b0cb"}
def b64(x):return base64.b64encode(x).decode()
def component(x):return base64.urlsafe_b64encode(x).rstrip(b"=")
def digest(path):return hashlib.file_digest(path.open("rb"),"sha256").hexdigest()
def trace_gateway(work,root,target):
    wrapper=work/"trace-gateway.py";trace=work/"trace.jsonl"
    wrapper.write_text(f'''
import base64,json,pathlib,subprocess,sys,time
raw=sys.stdin.buffer.read();op=sys.argv[-2];req=json.loads(raw);success=req.get("success",[]);compares=req.get("compare",[])
label=op
if op=="txn":
 if success and all("request_range" in x for x in success):label="full-or-range"
 elif not success and any(c.get("target")=="LEASE" for c in compares):
  label="pre" if any(c.get("target")=="VERSION" and c.get("result")=="GREATER" and c.get("key")=={b64(root)!r} for c in compares) else "post-or-owner"
 elif any((x.get("request_put") or x.get("request_delete_range") or {{}}).get("key")=={b64(target)!r} for x in success):label="target-mutation"
 elif success:label="other-mutation"
at=time.monotonic_ns()
p=subprocess.run([sys.executable,{str(ROOT/"adapter/etcd/gateway.py")!r},*sys.argv[1:]],input=raw,capture_output=True)
elapsed=(time.monotonic_ns()-at)/1e6
reply=json.loads(p.stdout) if p.returncode==0 else {{}}
ok=p.returncode==0
if ok and op=="txn":ok=reply.get("succeeded") is True
if ok and op=="lease-keepalive":ok=reply.get("ID")==req.get("ID") and int(reply.get("TTL",0))>0
with pathlib.Path({str(trace)!r}).open("a") as f:f.write(json.dumps({{"op":label,"ok":ok,"gatewayMs":round(elapsed,3)}})+"\\n")
sys.stdout.buffer.write(p.stdout);sys.stderr.buffer.write(p.stderr);sys.exit(p.returncode)
''')
    wrapper.chmod(0o700);return wrapper,trace
def rows(trace):
    return [json.loads(x) for x in trace.read_text().splitlines()] if trace.exists() else []
def patch(instance,target,value):
    conn=http.client.HTTPSConnection("127.0.0.1",instance.tls_port,context=instance.context,timeout=5)
    at=time.monotonic_ns()
    try:
        conn.request("PATCH","/api/v1/namespaces/"+target,json.dumps({"metadata":{"labels":{"iteration":str(value)}}}).encode(),
                     {"Authorization":"Bearer "+instance.token,"Content-Type":"application/merge-patch+json","Accept":"application/json"})
        r=conn.getresponse();result=r.read(1024*1024)
        return r.status,result,round((time.monotonic_ns()-at)/1e6,3)
    finally:conn.close()
def summary(vals):
    x=sorted(vals)
    return {"count":len(x),"p50Ms":round(statistics.median(x),3) if x else None,"p95Ms":x[math.ceil(.95*len(x))-1] if x else None,"maxMs":max(x) if x else None}
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--layout",choices=("records-v1","snapshot-v2"),required=True);ap.add_argument("--variant",choices=("baseline","candidate"),required=True);args=ap.parse_args()
    require(os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1","explicit disposable HA fixture required")
    runtime=pathlib.Path("/run/bloodk8s/containerd.sock");require(not runtime.exists() and not runtime.is_symlink(),"refuse dedicated runtime")
    hashes={name:digest(ROOT/"bin"/name) for name in ("bloodk8s",*COMMON)}
    require(hashes["bloodk8s"]==(BASE if args.variant=="baseline" else CAND) and all(hashes[k]==v for k,v in COMMON.items()),"unexpected binary identity")
    os.umask(0o077);base=pathlib.Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/ha-commit-micro"));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    samples=[];known=[];status="failed";p=q=None;ports=E["free_ports"](4)
    with tempfile.TemporaryDirectory(prefix="ha-commit-micro-",dir=base) as t:
        work=pathlib.Path(t);(work/"etcd").mkdir(mode=0o700);c=Cluster(work/"etcd")
        try:
            for i in range(3):c.start(i)
            c.healthy([0,1,2]);rbac["gateway_client_certificate"](c)
            c.accounts=rbac["provision"](c,{name:PREFIX for name in ("native-writer","ha-primary","ha-standby")})
            name="micro-commit-target";root=PREFIX+(b"snapshot" if args.layout=="snapshot-v2" else b"records-v1/format")
            target=root if args.layout=="snapshot-v2" else PREFIX+b"records-v1/objects/"+component(b"namespaces")+b"//"+component(name.encode())
            wrapper,trace=trace_gateway(work,root,target)
            p=Instance(work/"primary",c,ports[:2],initialize=True,layout=args.layout,endpoint=c.endpoints[0],account="ha-primary",runtime_policy=OFF)
            config=p.state/"etcd.config.json";cfg=json.loads(config.read_bytes());cfg["gateway"]=str(wrapper);private(config,json.dumps(cfg).encode())
            q=Instance(work/"standby",c,ports[2:],initialize=False,layout=args.layout,endpoint=c.endpoints[0],account="ha-standby",keyring=(p.state/"storage.keys").read_bytes(),auth_source=p.state,runtime_policy=OFF)
            p.start();H["await_leader"](p,200);first=owner(c);require(first is not None,"actual active owner missing")
            q.start();H["await_leader"](q,503);require(owner(c)==first,"unexpected owner change")
            p.kc("create","namespace",name);code,initial=H["get"](p,name);require(code==200,"initial target missing")
            uid=initial["uid"];rv=int(initial["rv"])
            for i in range(N):
                start=len(rows(trace))
                code,raw,elapsed=patch(p,name,i+1)
                observed=rows(trace)[start:];labels=[x["op"] for x in observed]
                sample={"iteration":i+1,"httpStatus":code,"elapsedMs":elapsed,"traceCounts":dict(collections.Counter(labels)),"gatewayTrace":observed}
                samples.append(sample)
                require(code==200,"unacknowledged real target update; no retry")
                meta=json.loads(raw)["metadata"];rv+=1
                require(meta["uid"]==uid and int(meta["resourceVersion"])==rv and meta["labels"]["iteration"]==str(i+1),"actual update identity/RV mismatch")
                require(labels.count("target-mutation")==1,"missing or duplicate physical mutation")
                idx=labels.index("target-mutation");expected=["pre","lease-keepalive","post-or-owner","target-mutation"] if args.variant=="baseline" else ["pre","lease-keepalive","target-mutation"]
                suffix=observed[max(0,idx+1-len(expected)):idx+1]
                require([x["op"] for x in suffix]==expected and all(x["ok"] for x in suffix),"exact pre/renew/post/CAS suffix mismatch")
                sample["exactMutationSuffix"]=suffix
                known.append((str(rv),str(i+1)))
            code,raw=p.req("GET","/api/v1/namespaces?watch=true&resourceVersion="+initial["rv"]+"&timeoutSeconds=2",timeout=25)
            require(code==200,"actual watch response failed")
            events=[json.loads(x) for x in raw.splitlines() if x.strip()]
            require(not any(x.get("type")=="ERROR" for x in events),"actual watch error")
            observed=[(e["object"]["metadata"]["resourceVersion"],e["object"]["metadata"]["labels"]["iteration"]) for e in events if e["type"]=="MODIFIED" and e["object"]["metadata"]["uid"]==uid]
            require(observed==known,"actual committed watch loss/duplicate/order mismatch")
            code,raw=p.req("GET","/api/v1/namespaces/"+name)
            meta=json.loads(raw)["metadata"]
            require(code==200 and meta["uid"]==uid and meta["resourceVersion"]==str(rv) and meta["labels"]["iteration"]==str(N),"actual final target mismatch")
            H["await_leader"](p,200);H["await_leader"](q,503);require(owner(c)==first,"actual owner changed")
            require(not (p.state/"etcd.pending").exists(),"unexpected pending mutation")
            status="passed"
        finally:
            suffix=[x for sample in samples for x in sample.get("exactMutationSuffix",[])]
            result={"status":status,"layout":args.layout,"variant":args.variant,"binaryHashes":hashes,"updatesTarget":N,"acknowledgedExact":len(known),"samples":samples,"latency":summary([s["elapsedMs"] for s in samples]),"exactMutationOperationCounts":dict(collections.Counter(x["op"] for x in suffix)),"exactMutationGatewayInvocations":len(suffix),"freshScopedAuthenticationRequiredPerGatewayInvocation":True,"fullScope":"actual private bound HA sequential namespace updates, 3 etcd, 2 replicas, no CRI; trace wrapper process overhead included in both; no SLA"}
            print(json.dumps(result,sort_keys=True),flush=True)
            if p:p.stop()
            if q:q.stop()
            c.cleanup()
            for port in ports:
                with socket.socket() as s:s.settimeout(.2);require(s.connect_ex(("127.0.0.1",port))!=0,"owned API listener survived cleanup")
if __name__=="__main__":main()
