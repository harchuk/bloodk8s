#!/usr/bin/env python3
"""Real native offline worker terminal/attempt proof export validation.

Synthetic terminal records only; actual Blood parser validates exact runtime
spec digest and journal transitions. No CRI, API listener or runtime claim.
"""
import copy,hashlib,json,os,runpy,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/"tests/terminal-privacy-live.py"))
M=runpy.run_path(str(ROOT/"scripts/state-backup.py"))
seed,ENC,TERMINAL=H["seed"],H["ENC"],H["TERMINAL"]


def main():
    os.umask(0o077)
    binary=Path(os.environ.get("BLOODK8S_TEST_NATIVE_BIN",str(ROOT/"bin/bloodk8s"))).resolve()
    assert binary.is_file()
    with tempfile.TemporaryDirectory(prefix="terminal-backup-") as tmp:
        work=Path(tmp);state=work/"source";state.mkdir(mode=0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state))
        subprocess.run(["bash",str(ROOT/"scripts/api-tls.sh")],env=env,check=True,capture_output=True,timeout=15)
        n={"kind":"namespaces","namespace_":"","name":"default","value":{
            "apiVersion":"v1","kind":"Namespace","metadata":{"name":"default","uid":"bloodk8s-1","resourceVersion":"1"},"status":{"phase":"Active"}}}
        snap={"revision":1,"records":[n],"events":[{"revision":1,"action":"ADDED","record":n,"previous":None}]}
        def publish(value):
            raw=ENC(value)
            path=state/"cluster.json";path.write_text(ENC({"format":"bloodk8s-snapshot-v2","sha256":hashlib.sha256(raw.encode()).hexdigest(),"payload":raw}));path.chmod(0o600)
        publish(snap)
        (state/"cluster.initialized").write_bytes(b"bloodk8s-state-v2");(state/"cluster.initialized").chmod(0o600)
        def call(action,*args,state_=state,ok=True):
            cmd=[sys.executable,str(ROOT/"scripts/state-backup.py"),"--state-dir",str(state_),"--binary",str(binary),action,*map(str,args)]
            result=subprocess.run(cmd,capture_output=True,timeout=190)
            assert (result.returncode==0)==ok,("backup/restore terminal policy outcome",result.returncode,result.stderr.decode(errors="replace")[:150])
            return result
        baseline=work/"worker-free.json";call("backup","--output",baseline)
        seed(state,"b"*64)
        raw=(state/"cluster.json").read_bytes();snap=json.loads(json.loads(raw)["payload"])
        flag=[False]
        assert M["validate_snapshot"](raw,M["MARKER_V2"],worker_native_validation=flag)==snap["revision"] and flag[0]
        try:M["validate_snapshot"](raw,M["MARKER_V2"],restore_scope=True)
        except M["BackupError"]:pass
        else:raise AssertionError("terminal history authorized restore")
        bundle=work/"terminal.json";call("backup","--output",bundle)
        exported=json.loads(bundle.read_bytes())
        import base64
        assert base64.b64decode(exported["files"]["cluster.json"]["data"])==raw
        target=work/"refused"
        call("restore","--input",bundle,state_=target,ok=False);assert not target.exists()
        call("restore","--input",baseline,"--replace",ok=False)
        assert (state/"cluster.json").read_bytes()==raw
        # Mutate every occurrence consistently so Python shape/history still
        # validates; only the actual native runtime-spec digest check rejects.
        bad=copy.deepcopy(snap)
        def proof_records(value):
            for r in value["records"]:
                if r["kind"]=="pods":yield r
            for e in value["events"]:
                for r in (e["record"],e.get("previous")):
                    if r is not None and r["kind"]=="pods":yield r
        for r in proof_records(bad):
            a=r["value"]["metadata"].get("annotations",{})
            if r["name"]=="terminal-a" and TERMINAL in a:
                proof=json.loads(a[TERMINAL]);proof["runtimeSpecDigest"]="f"*64;a[TERMINAL]=ENC(proof)
        publish(bad)
        flag=[False]
        assert M["validate_snapshot"]((state/"cluster.json").read_bytes(),M["MARKER_V2"],worker_native_validation=flag)==bad["revision"] and flag[0]
        badout=work/"bad-digest.json";result=call("backup","--output",badout,ok=False)
        assert not badout.exists() and b"Native worker terminal/attempt history validation failed" in result.stderr
        # Descriptor malformed before native call also fails closed.
        bad=copy.deepcopy(snap)
        for r in proof_records(bad):
            a=r["value"]["metadata"].get("annotations",{})
            if r["name"]=="terminal-a" and TERMINAL in a:
                proof=json.loads(a[TERMINAL])
                if proof["cleanup"]["state"]=="Complete":
                    proof["cleanup"]["logs"][0]["logBytes"]=65537;a[TERMINAL]=ENC(proof)
        publish(bad);badout=work/"bad-log.json";call("backup","--output",badout,ok=False);assert not badout.exists()
        # A structurally valid terminal proof cannot move cleanup backwards.
        bad=copy.deepcopy(snap)
        old=next(r for r in bad["records"] if r["kind"]=="pods" and r["name"]=="terminal-a")
        updated=copy.deepcopy(old);bad["revision"]+=1;rv=bad["revision"]
        updated["value"]["metadata"]["resourceVersion"]=str(rv)
        a=updated["value"]["metadata"]["annotations"];proof=json.loads(a[TERMINAL]);proof["cleanup"]={"state":"Pending"};a[TERMINAL]=ENC(proof)
        updated["value"]["status"]["podIP"]=proof["podIP"];updated["value"]["status"]["podIPs"]=[{"ip":proof["podIP"]}]
        bad["records"][bad["records"].index(old)]=updated
        bad["events"].append({"revision":rv,"action":"MODIFIED","record":updated,"previous":old})
        publish(bad);badout=work/"bad-regression.json";call("backup","--output",badout,ok=False);assert not badout.exists()
        for name in ("terminal-pending","terminal-unconfirmed"):
            bad=copy.deepcopy(snap)
            old=next(r for r in bad["records"] if r["kind"]=="pods" and r["name"]==name)
            deleted=copy.deepcopy(old);bad["revision"]+=1;rv=bad["revision"]
            deleted["value"]["metadata"]["resourceVersion"]=str(rv);bad["records"].remove(old)
            bad["events"].append({"revision":rv,"action":"DELETED","record":deleted,"previous":old})
            publish(bad);badout=work/("bad-delete-"+name+".json");call("backup","--output",badout,ok=False);assert not badout.exists()
        # Retention confirmation itself is one-way; even otherwise exact
        # descriptor fields cannot revert it to unconfirmed.
        bad=copy.deepcopy(snap)
        old=next(r for r in bad["records"] if r["kind"]=="pods" and r["name"]=="terminal-a")
        updated=copy.deepcopy(old);bad["revision"]+=1;rv=bad["revision"]
        updated["value"]["metadata"]["resourceVersion"]=str(rv)
        a=updated["value"]["metadata"]["annotations"];proof=json.loads(a[TERMINAL]);proof["cleanup"]["retentionConfirmed"]=False;a[TERMINAL]=ENC(proof)
        bad["records"][bad["records"].index(old)]=updated
        bad["events"].append({"revision":rv,"action":"MODIFIED","record":updated,"previous":old})
        publish(bad);badout=work/"bad-retention-regression.json";call("backup","--output",badout,ok=False);assert not badout.exists()
        (state/"cluster.json").write_bytes(raw)
        print("PASS: actual native offline terminal/attempt proof export validation, native digest-tamper refusal, structural retained-log bound and cleanup regression, worker-history source/destination restore refused; synthetic terminal fixture only")

if __name__=="__main__":main()
