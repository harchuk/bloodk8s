#!/usr/bin/env python3
"""Actual bound HA exact commit proof-fusion safety gate (disposable only)."""
import argparse,base64,http.client,json,os,pathlib,runpy,socket,tempfile,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"));E=H["E"];rbac=H["rbac"]
Instance,Cluster,require,owner,private=(H[k] for k in ("Instance","Cluster","require","owner","private"))
PREFIX=H["PREFIX"];RECORDS=PREFIX+b"records-v1/";EPOCH=PREFIX+b"writer-epoch";POLICY=PREFIX+b"control-plane-runtime-policy"
OFF={"health_bootstrap":False,"remote_scheduling":False}
FAULTS=("positive","policy-aba","target-mod","restore-owner","foreign-lease","revoke","expiry","lost-ack")
def b64(x):return base64.b64encode(x).decode()
def component(x):return base64.urlsafe_b64encode(x).rstrip(b"=")
def vector(c):
    rows=c.transport(0,"range",{"key":b64(PREFIX),"range_end":b64(PREFIX[:-1]+bytes([PREFIX[-1]+1]))}).get("kvs",[])
    return {base64.b64decode(r["key"]):(r["value"],int(r["create_revision"]),int(r["mod_revision"]),int(r["version"]),int(r.get("lease","0"))) for r in rows}
def wait(pred,label,deadline=60):
    end=time.monotonic()+deadline
    while time.monotonic()<end:
        if pred():return
        time.sleep(.2)
    raise AssertionError(label)
def patch(instance,name,body):
    conn=http.client.HTTPSConnection("127.0.0.1",instance.tls_port,context=instance.context,timeout=20)
    try:
        conn.request("PATCH","/api/v1/namespaces/"+name,json.dumps(body).encode(),
                     {"Authorization":"Bearer "+instance.token,"Content-Type":"application/merge-patch+json","Accept":"application/json"})
        response=conn.getresponse();return response.status,response.read(1024*1024)
    finally:conn.close()
def watch_events(instance,anchor):
    code,raw=instance.req("GET","/api/v1/namespaces?watch=true&resourceVersion="+anchor["rv"]+"&timeoutSeconds=2",timeout=30)
    require(code==200,"actual watch failed")
    events=[json.loads(x) for x in raw.splitlines() if x.strip()]
    require(not any(x.get("type")=="ERROR" for x in events),"watch emitted error")
    return events
def trace_rows(work):
    return [json.loads(x) for x in (work/"trace.jsonl").read_text().splitlines()]
def case(work,layout,fault):
    work.mkdir(mode=0o700);(work/"etcd").mkdir(mode=0o700)
    c=Cluster(work/"etcd");a=b=None;ports=E["free_ports"](4)
    target_name="exact-commit-target";anchor_name="exact-commit-anchor";follow_name="exact-commit-after-"+fault
    root=PREFIX+(b"snapshot" if layout=="snapshot-v2" else b"records-v1/format")
    target=root if layout=="snapshot-v2" else RECORDS+b"objects/"+component(b"namespaces")+b"//"+component(target_name.encode())
    wrapper=work/"gateway.py";witness=work/"witness.json";arm=work/"arm"
    private(work/"fault.json",json.dumps({"fault":fault,"target":b64(target),"root":b64(root)}).encode())
    wrapper.write_text("import runpy,pathlib\nrunpy.run_path("+repr(str(ROOT/"tests/fixtures/ha-exact-commit-gateway.py"))+")['run']("+repr(str(work))+","+repr(str(ROOT/"adapter/etcd/gateway.py"))+")\n")
    wrapper.chmod(0o700)
    try:
        for i in range(3):c.start(i)
        c.healthy([0,1,2]);rbac["gateway_client_certificate"](c)
        c.accounts=rbac["provision"](c,{name:PREFIX for name in ("native-writer","ha-primary","ha-standby")})
        a=Instance(work/"primary",c,ports[:2],initialize=True,layout=layout,endpoint=c.endpoints[0],account="ha-primary",runtime_policy=OFF)
        cfg_path=a.state/"etcd.config.json";cfg=json.loads(cfg_path.read_bytes());cfg["gateway"]=str(wrapper)
        if fault=="expiry":cfg["lease_ttl_seconds"]=5
        private(cfg_path,json.dumps(cfg).encode())
        b=Instance(work/"standby",c,ports[2:],initialize=False,layout=layout,endpoint=c.endpoints[0],account="ha-standby",keyring=(a.state/"storage.keys").read_bytes(),auth_source=a.state,runtime_policy=OFF)
        a.start();H["await_leader"](a,200);first=owner(c);require(first is not None,"missing actual first lease")
        # Stock kubectl establishes true acknowledged history.
        a.kc("create","namespace",anchor_name)
        code,anchor=H["get"](a,anchor_name);require(code==200,"anchor missing")
        a.kc("create","namespace",target_name)
        code,initial=H["get"](a,target_name);require(code==200,"target missing")
        before=vector(c);require(target in before,"physical target missing")
        start_trace=len(trace_rows(work));private(arm,b"armed")
        body={"metadata":{"labels":{"fixture":"changed"}}}
        code,raw=patch(a,target_name,body)
        require(witness.exists() and not arm.exists(),"actual target mutation witness missing")
        evidence=json.loads(witness.read_text())
        expected_commit=fault in ("positive","lost-ack")
        require(evidence["actual_cas_succeeded"]==expected_commit and evidence["actual_preproof"] and evidence["actual_keepalive"] and evidence["same_authority_compares"] and evidence["root_mod_compare"],"actual exact proof/commit evidence missing")
        after=vector(c)
        require(sum(x["op"]=="mutation" for x in trace_rows(work)[start_trace:])==1,"actual target CAS submitted more than once")
        if fault=="positive":
            require(code==200 and not (a.state/"etcd.pending").exists(),"positive commit not acknowledged")
            updated=json.loads(raw)["metadata"];require(updated["uid"]==initial["uid"] and int(updated["resourceVersion"])==int(initial["rv"])+1,"positive update identity/RV")
            require(after[target][2]==evidence["actual_cas_revision"],"real target physical revision differs from CAS")
            stable=vector(c)
            stale={"metadata":{"resourceVersion":initial["rv"],"labels":{"fixture":"stale"}}}
            require(patch(a,target_name,stale)[0]==409,"stale client logical conflict not refused")
            require(patch(a,target_name,body)[0]==200,"repeat/no-op failed")
            require(vector(c)==stable and not (a.state/"etcd.pending").exists(),"logical conflict/no-op changed durable state or fenced")
            events=watch_events(a,anchor)
            require(sum(x["type"]=="MODIFIED" and x["object"]["metadata"]["uid"]==initial["uid"] and x["object"]["metadata"]["resourceVersion"]==updated["resourceVersion"] for x in events)==1,"positive mutation journal missing/duplicate")
            return dict(evidence,status="passed",layout=layout,stale_conflict_noop_unchanged=True,exact_watch=True)
        require(code==503 and H["native_fenced"]((code,raw),during_transition=True),"client received success or non-native failure")
        require((a.state/"etcd.pending").exists(),"sticky local pending missing")
        H["await_leader"](a,503)
        require(H["native_fenced"](a.req("GET","/api/v1/namespaces/"+target_name)) and H["native_fenced"](a.req("GET","/api/v1/namespaces?watch=true&timeoutSeconds=1")),"former active read/watch not fenced")
        if fault=="policy-aba":
            require(set(after)-{EPOCH}==set(before)-{EPOCH},"unexpected physical key publication")
            require(after[POLICY][0]==before[POLICY][0] and after[POLICY][2]>before[POLICY][2] and after[POLICY][2]==evidence["fault_revision"],"same-value actual bound policy MOD ABA missing")
            require(all(after[k]==v for k,v in before.items() if k not in (EPOCH,POLICY)),"policy ABA changed actual data/journal")
            wait(lambda:owner(c) is None,"old lease not removed after policy ABA")
            b.start();H["await_leader"](b,503)
            for _ in range(3):
                require(owner(c) is None and H["native_leader"](b.req("GET","/leaderz",leader_probe=True),503),"fresh candidate wrongly adopted immutable policy drift")
                require(not (b.state/"etcd.writer").exists(),"fresh candidate made writer marker")
                time.sleep(.3)
            require((a.state/"etcd.pending").exists(),"old pending vanished")
            return dict(evidence,status="passed",layout=layout,immutable_policy_refused=True,no_data_publication=True,old_pending_fenced=True)
        if fault=="target-mod":
            require(after[target][0]==before[target][0] and after[target][2]==evidence["fault_revision"] and after[target][2]>before[target][2],"actual same-value target MOD change missing")
            require(set(after)-{EPOCH}==set(before)-{EPOCH} and all(after[k]==v for k,v in before.items() if k not in (EPOCH,target)),"failed target CAS changed other physical data")
        elif fault=="lost-ack":
            require(after[target][2]==evidence["actual_cas_revision"] and after[target]!=before[target],"actual committed target missing")
            if layout=="records-v1":
                rv=int(base64.b64decode(after[RECORDS+b"revision"][0]))
                journal=RECORDS+b"journal/"+str(rv).zfill(20).encode()
                require(journal in after and after[journal][2]==after[target][2],"actual object/journal CAS revision differs")
        else:
            require(set(after)-{EPOCH}==set(before)-{EPOCH} and all(after[k]==v for k,v in before.items() if k!=EPOCH),"definite failed CAS changed actual data/journal")
        if fault=="restore-owner":
            require(evidence.get("owner_restored_before_failure_observed") is True,"owner restoration did not precede native failure")
            rows=trace_rows(work)[start_trace:]
            mutation_idx=next(i for i,row in enumerate(rows) if row["op"]=="mutation")
            require(any(row["op"]=="proof" and row["ok"] for row in rows[mutation_idx+1:]),"no actual successful later owner proof after restoration")
        if fault=="foreign-lease":
            foreign=json.loads((work/"foreign.json").read_text())["lease"]
            require(owner(c) is not None and owner(c)[1]==foreign,"old cleanup revoked actual foreign owner")
            a.stop()
            require(owner(c) is not None and owner(c)[1]==foreign,"former supervisor revoked actual foreign lease")
            ttl=c.transport(0,"lease-ttl",{"ID":foreign})
            require(int(ttl.get("TTL",0))>0,"foreign actual lease gone")
            c.transport(0,"lease-revoke",{"ID":foreign})
        else:a.stop()
        wait(lambda:owner(c) is None,"old actual lease not removed")
        b.start();H["await_leader"](b,200);second=owner(c)
        require(second is not None and second!=first,"replacement actual owner claim missing")
        require(H["get"](b,anchor_name)==(200,anchor),"acknowledged anchor lost")
        code,raw=b.req("GET","/api/v1/namespaces/"+target_name,timeout=15)
        require(code==200,"target missing on replacement")
        current=json.loads(raw)["metadata"];require(current["uid"]==initial["uid"],"target recreated")
        if fault=="lost-ack":
            require(current.get("labels",{}).get("fixture")=="changed" and int(current["resourceVersion"])==int(initial["rv"])+1,"ambiguous committed target not reconstructed")
        else:
            require(current["resourceVersion"]==initial["rv"] and current.get("labels",{}).get("fixture")!="changed","definitively failed mutation reconstructed")
        # Actual watch contains initial target ADDED once and exactly the
        # committed ambiguous MODIFIED once (zero on every false CAS).
        events=watch_events(b,anchor)
        require(sum(x["type"]=="ADDED" and x["object"]["metadata"]["uid"]==initial["uid"] and x["object"]["metadata"]["resourceVersion"]==initial["rv"] for x in events)==1,"original target history lost/duplicated")
        require(sum(x["type"]=="MODIFIED" and x["object"]["metadata"]["uid"]==initial["uid"] for x in events)==int(fault=="lost-ack"),"failed/ambiguous mutation journal count incorrect")
        b.kc("create","namespace",follow_name)
        require(H["get"](b,follow_name)[0]==200,"safe replacement actual write missing")
        a.start();H["await_leader"](a,503)
        require((a.state/"etcd.pending").exists() and H["native_fenced"](a.req("POST","/api/v1/namespaces",H["namespace_body"]("stale-must-not-write"))),"former active restart reused pending state")
        require(owner(c)==second and H["get"](b,"stale-must-not-write")[0]==404,"former active changed new owner/data")
        require(sum(x["op"]=="mutation" for x in trace_rows(work)[start_trace:])==1,"native repeated target CAS after acknowledgement loss/failure")
        return dict(evidence,status="passed",layout=layout,exact_uid_rv_watch=True,safe_replacement_write=True,old_pending_restart_fenced=True,foreign_lease_survived= fault=="foreign-lease")
    finally:
        if a:a.stop()
        if b:b.stop()
        c.cleanup()
        for port in ports:
            with socket.socket() as s:s.settimeout(.2);require(s.connect_ex(("127.0.0.1",port))!=0,"owned API listener survived cleanup")


def main():
    ap=argparse.ArgumentParser();ap.add_argument("--layout",choices=("records-v1","snapshot-v2"),required=True)
    ap.add_argument("--fault",choices=(*FAULTS,"all"),default="all");args=ap.parse_args()
    require(os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1","explicit disposable HA gate required")
    runtime=pathlib.Path("/run/bloodk8s/containerd.sock")
    require(not runtime.exists() and not runtime.is_symlink(),"refuse dedicated runtime")
    os.umask(0o077);base=pathlib.Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/ha-exact-commit-tmp"));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ha-exact-commit-",dir=base) as temp:
        for fault in FAULTS if args.fault=="all" else (args.fault,):
            try:print(json.dumps(case(pathlib.Path(temp)/fault,args.layout,fault),sort_keys=True),flush=True)
            except Exception as e:
                print(json.dumps({"status":"failed","layout":args.layout,"fault":fault,"failure_type":type(e).__name__},sort_keys=True),flush=True)
                raise
if __name__=="__main__":main()
