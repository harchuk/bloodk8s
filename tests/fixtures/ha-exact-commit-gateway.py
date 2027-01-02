"""Disposable-only transparent gateway fault injection; no credentials in output."""
import base64, hashlib, json, os, pathlib, subprocess, sys, time

def b64(x): return base64.b64encode(x).decode()
def digest(x): return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def require(ok,label):
    if not ok: raise RuntimeError(label)
def write(path,value):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(value,f);f.flush();os.fsync(f.fileno())

def run(work,real):
    work=pathlib.Path(work);cfg=json.loads((work/"fault.json").read_text())
    prefix=b"/bloodk8s/api-live/";epoch=prefix+b"writer-epoch"
    target=base64.b64decode(cfg["target"]);root=base64.b64decode(cfg["root"]);fault=cfg["fault"]
    trace=work/"trace.jsonl";arm=work/"arm";witness=work/"witness.json"
    raw=sys.stdin.buffer.read();op=sys.argv[-2];req=json.loads(raw)
    args=[sys.executable,str(real),*sys.argv[1:]]
    def call(operation,body):
        p=subprocess.run(args[:-2]+[operation,"-"],input=json.dumps(body).encode(),capture_output=True,timeout=4)
        require(p.returncode==0,"actual disposable fault operation failed")
        return json.loads(p.stdout)
    def exact(key):
        row=call("range",{"key":b64(key)}).get("kvs",[])
        require(len(row)==1,"fault key missing");return row[0]
    def txn(compares,ops):
        response=call("txn",{"compare":compares,"success":ops,"failure":[]})
        require(response.get("succeeded") is True,"fault mutation compare failed")
        return response
    def modcmp(row):
        return {"key":row["key"],"target":"MOD","result":"EQUAL","mod_revision":row["mod_revision"]}
    def put(row,value=None,lease=None):
        obj={"key":row["key"],"value":row["value"] if value is None else value}
        if lease is not None:obj["lease"]=lease
        return {"request_put":obj}
    def append(item):
        with trace.open("a") as f:f.write(json.dumps(item)+"\n");f.flush()
    def prior():
        return [json.loads(x) for x in trace.read_text().splitlines()] if trace.exists() else []
    compares=req.get("compare",[]);success=req.get("success",[])
    pre=op=="txn" and not success and any(c.get("target")=="VERSION" and c.get("result")=="GREATER" and c.get("key")==b64(root) for c in compares)
    proof=op=="txn" and not success and not pre
    mut=op=="txn" and any((x.get("request_put") or x.get("request_delete_range") or {}).get("key")==b64(target) for x in success)
    evidence=None
    if arm.exists() and mut:
        rows=prior();require(len(rows)>=2 and rows[-2]["op"]=="pre" and rows[-1]["op"]=="keepalive" and rows[-2]["ok"] and rows[-1]["ok"],"actual contiguous preproof/renew missing or separate postproof still present")
        guards={digest(c) for c in compares}
        require(set(rows[-2]["authority"])<=guards,"mutation does not reproduce exact owner proof compares")
        require(any(c.get("key")==b64(root) and c.get("target")=="MOD" and int(c.get("mod_revision",0))>0 for c in compares),"physical root MOD missing")
        require(not req.get("failure"),"mutation has nonempty failure branch")
        old=exact(epoch) if fault!="expiry" else None
        if old is not None:require(digest(old["lease"])==rows[-1]["lease"],"actual keepalive/epoch lease mismatch")
        foreign=None;restore=None;fault_rev=None
        if fault=="policy-aba":
            row=exact(prefix+b"control-plane-runtime-policy")
            fault_rev=int(txn([modcmp(row)],[put(row)])["header"]["revision"])
        elif fault=="target-mod":
            row=exact(target)
            fault_rev=int(txn([modcmp(row)],[put(row)])["header"]["revision"])
        elif fault=="restore-owner":
            # Temporarily change only the owner value under the same lease.
            # After a genuinely false CAS, restore original value BEFORE
            # native sees the outcome. The later owner proof can pass.
            changed=txn([modcmp(old)],[put(old,b64(b"f"*64),old["lease"])])
            fault_rev=int(changed["header"]["revision"]);restore=old
        elif fault=="foreign-lease":
            grant=call("lease-grant",{"TTL":"60"});foreign=grant["ID"]
            require(foreign!=old["lease"],"foreign lease collision")
            fault_rev=int(txn([modcmp(old)],[put(old,b64(b"e"*64),foreign)])["header"]["revision"])
        elif fault=="revoke":
            call("lease-revoke",{"ID":old["lease"]})
            require(not call("range",{"key":b64(epoch)}).get("kvs",[]),"old epoch survived actual revoke")
        elif fault=="expiry":
            until=time.monotonic()+2.8
            while time.monotonic()<until:
                if not call("range",{"key":b64(epoch)}).get("kvs",[]):break
                time.sleep(.12)
            else:raise RuntimeError("actual lease expiry not observed within unchanged deadline")
        elif fault not in ("lost-ack","positive"):raise RuntimeError("unknown fixture fault")
        evidence={"fault":fault,"actual_preproof":True,"actual_keepalive":True,"keepalive_ttl":rows[-1]["ttl"],"same_authority_compares":True,"root_mod_compare":True,"fault_revision":fault_rev}
        # Store only synthetic foreign lease in private fixture control file.
        if foreign is not None:write(work/"foreign.json",{"lease":foreign})
    result=subprocess.run(args,input=raw,capture_output=True,timeout=4)
    reply=json.loads(result.stdout) if result.returncode==0 else {}
    if op=="lease-keepalive":
        ok=result.returncode==0 and req.get("ID")==reply.get("ID") and int(reply.get("TTL",0))>0
        append({"op":"keepalive","ok":ok,"ttl":int(reply.get("TTL",0)) if ok else 0,"lease":digest(req.get("ID"))})
        # Real TTL has passed on backend; delay only delivery of positive
        # genuine response, still below native 5s process timeout.
        if fault=="expiry" and arm.exists() and ok:time.sleep(3.8)
    elif pre:
        append({"op":"pre","ok":result.returncode==0 and reply.get("succeeded") is True,
                "authority":[digest(c) for c in compares if not (c.get("key")==b64(root) and c.get("target")=="VERSION" and c.get("result")=="GREATER")]})
    elif proof:append({"op":"proof","ok":result.returncode==0 and reply.get("succeeded") is True})
    else:append({"op":"mutation" if mut else op,"ok":result.returncode==0 and (op!="txn" or reply.get("succeeded") is True)})
    if evidence is not None:
        require(result.returncode==0,"actual data CAS did not return definitive result")
        committed=reply.get("succeeded") is True
        require(committed==(fault in ("positive","lost-ack")),"actual data CAS unexpected verdict")
        if restore is not None:
            now=exact(epoch);txn([modcmp(now)],[put(restore,lease=restore["lease"])])
            require(exact(epoch)["value"]==restore["value"],"fixture owner restore failed")
            evidence["owner_restored_before_failure_observed"]=True
        evidence.update({"actual_cas_succeeded":committed,"actual_cas_revision":int(reply["header"]["revision"]),"actual_cas_submissions":1})
        write(witness,evidence);arm.unlink()
        if fault=="lost-ack":sys.exit(75)
    sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
