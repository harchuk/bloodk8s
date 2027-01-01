#!/usr/bin/env python3
"""Actual offline HA policy rotation, lost committed CAS ACK, exact resume.

Uses the genuine three-member authenticated encrypted etcd fixture. Only
the policy digest changes; current resources and retained journal are
verified byte-for-byte and via stock Kubernetes API. No raw credential
or digest is included in output.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"))
Instance,Cluster,rbac=H["Instance"],H["Cluster"],H["rbac"]
require,private,owner=H["require"],H["private"],H["owner"]
create,get,await_leader=H["create"],H["get"],H["await_leader"]
native_fenced=H["native_fenced"]
E=H["E"];PREFIX=H["PREFIX"];prefix_read=H["prefix_read"]
POLICY=PREFIX+b"control-plane-auth-sha256"


def wrapper(work):
    path=work/"drop-policy-ack.py";arm=work/"arm-policy-ack";evidence=work/"actual-policy-commit.json"
    path.write_text(f'''
import base64,json,os,pathlib,subprocess,sys
raw=sys.stdin.buffer.read()
result=subprocess.run([sys.executable,{str(ROOT/"adapter/etcd/gateway.py")!r},*sys.argv[1:]],input=raw,capture_output=True)
arm=pathlib.Path({str(arm)!r})
if result.returncode==0 and arm.exists() and sys.argv[-2]=="txn":
    request=json.loads(raw);response=json.loads(result.stdout)
    keys=[base64.b64decode(v["request_put"]["key"]) for v in request.get("success",[]) if "request_put" in v]
    if keys==[{POLICY!r}] and response.get("succeeded") is True:
        fd=os.open({str(evidence)!r},os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:
            json.dump({{"actual_etcd_txn_revision":int(response["header"]["revision"])}},f)
            f.flush();os.fsync(f.fileno())
        arm.unlink()
        sys.exit(1)
sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
''')
    path.chmod(0o700)
    return path,arm,evidence


def rotate(primary,standby):
    return subprocess.run(["python3",str(ROOT/"scripts/ha-auth-rotate.py"),"--source",str(primary.state),"--destination",str(standby.state)],
                          env=primary.env,capture_output=True,timeout=180)


def escrow(work):
    cert,key=work/"escrow.crt",work/"escrow.key"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=disposable-ha-rotation-escrow","-days","2","-keyout",str(key),"-out",str(cert)],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    key.chmod(0o600);cert.chmod(0o600)
    return cert


def backup(instance,bundle,certificate):
    return subprocess.run(["python3",str(ROOT/"scripts/remote-backup.py"),"--state-dir",str(instance.state),"--binary",str(ROOT/"bin/bloodk8s"),"backup",str(bundle),"--encrypt-to",str(certificate)],
                          env=instance.env,capture_output=True,timeout=200)


def pending_denied(instance):
    for command in (["bash",str(ROOT/"scripts/run-ha-api.sh"),str(instance.api_port),str(instance.tls_port)],
                    [str(ROOT/"bin/bloodk8s"),"--ha-api",str(instance.api_port)]):
        result=subprocess.run(command,cwd=instance.state,env=instance.env,capture_output=True,timeout=20)
        require(result.returncode!=0 and b"Pending HA API credential provision; resume offline" in result.stderr+result.stdout,
                "Pending rotation allowed an actual native/launcher start")


def refresh(instance):
    instance.token=subprocess.check_output(["bash",str(ROOT/"scripts/auth-token.sh"),"read"],env=instance.env,stderr=subprocess.DEVNULL,timeout=10).decode().strip()
    instance.leader_token=subprocess.check_output(["bash",str(ROOT/"scripts/auth-readers.sh"),"leader-token","ha-probe"],env=instance.env,stderr=subprocess.DEVNULL,timeout=10).decode().strip()
    with (instance.work/"kubeconfig").open("wb") as f:
        subprocess.run(["bash",str(ROOT/"scripts/kubeconfig.sh")],env=instance.env,stdout=f,stderr=subprocess.DEVNULL,check=True,timeout=10)


def run_case(work,cluster,layout):
    primary=standby=stale=None
    ports=E["free_ports"](6)
    try:
        primary=Instance(work/"primary",cluster,ports[:2],initialize=True,layout=layout,endpoint=cluster.endpoints[0],account="ha-primary")
        path,arm,evidence=wrapper(work)
        config_path=primary.state/"etcd.config.json"
        config=json.loads(config_path.read_bytes());config["gateway"]=str(path);private(config_path,json.dumps(config).encode())
        keyring=(primary.state/"storage.keys").read_bytes()
        standby=Instance(work/"standby",cluster,ports[2:4],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account="ha-standby",keyring=keyring,auth_source=primary.state)
        stale=Instance(work/"stale",cluster,ports[4:],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account="ha-stale",keyring=keyring,auth_source=primary.state)
        old_token,old_leader=primary.token,primary.leader_token
        old_digest=(primary.state/"ha-auth.shared").read_bytes()
        primary.start();await_leader(primary,200)
        code,anchor=create(primary,"ha-rotation-anchor");require(code==201 and anchor,"actual anchor creation failed")
        code,known=create(primary,"ha-rotation-before");require(code==201 and known,"actual known write failed")
        current=owner(cluster);require(current is not None,"actual writer missing")
        require(rotate(primary,standby).returncode!=0,"rotation accepted live owner/local lock")
        require(owner(cluster)==current and (primary.state/"ha-auth.shared").read_bytes()==old_digest and not (primary.state/"ha-auth.rotation.json").exists(),"live rotation attempt changed identity")
        primary.stop();require(owner(cluster) is None,"primary epoch did not release")
        before=prefix_read(cluster,PREFIX)
        certificate=escrow(work);bundle=work/"rotation-escrow.cms"
        # Both directions share the kernel TLS lock order. Do not prepare a
        # new credential plan under a real competing TLS lock or pending pair.
        with (standby.state/"tls.lock").open("rb+") as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            require(rotate(primary,standby).returncode!=0,"rotation ignored actual TLS lock")
        marker=standby.state/".tls-rotation";marker.mkdir(mode=0o700)
        require(rotate(primary,standby).returncode!=0,"rotation ignored pending TLS pair")
        marker.rmdir()
        require(prefix_read(cluster,PREFIX)==before and not (primary.state/"ha-auth.rotation.json").exists(),
                "TLS lock/pending refusal modified real state")
        require(before[POLICY][0]==old_digest,"old digest does not match exact local policy")
        private(arm,b"armed")
        result=rotate(primary,standby)
        require(result.returncode!=0 and evidence.exists() and not arm.exists(),"real rotation committed ACK-loss seam not observed")
        require((primary.state/"ha-auth.rotation.json").exists() and all((x.state/"ha-auth.pending").exists() for x in (primary,standby)),"rotation pending plan was not retained")
        after=prefix_read(cluster,PREFIX)
        new_digest=(primary.state/"ha-auth.shared").read_bytes()
        require(new_digest!=old_digest and (standby.state/"ha-auth.shared").read_bytes()==new_digest and after[POLICY][0]==new_digest,"actual committed policy digest missing")
        require(after[POLICY][1]==json.loads(evidence.read_bytes())["actual_etcd_txn_revision"],"actual CAS transaction revision not the policy marker")
        actual=cluster.transport(0,"range",H["read"](POLICY)).get("kvs",[])
        require(len(actual)==1 and int(actual[0].get("lease","0"))==0,"rotated durable policy marker became leased")
        require({k:v for k,v in before.items() if k!=POLICY}=={k:v for k,v in after.items() if k!=POLICY},"rotation changed durable resource/history/mode")
        require(owner(cluster) is None,"rotation acquired a runtime writer")
        for instance in (primary,standby):
            pending_denied(instance)
            pair=((instance.state/"api.crt").read_bytes(),(instance.state/"api.key").read_bytes())
            for action in ("rotate","resume"):
                refused=subprocess.run(["python3",str(ROOT/"scripts/api-tls-rotate.py"),"--state",str(instance.state),action],env=instance.env,capture_output=True,timeout=25)
                require(refused.returncode!=0 and b"HA shared authentication recovery pending" in refused.stderr,
                        "TLS operation did not refuse actual pending shared policy")
            require(pair==((instance.state/"api.crt").read_bytes(),(instance.state/"api.key").read_bytes())
                    and not (instance.state/".tls-rotation").exists(),"TLS identity changed during pending policy rotation")
        blocked=subprocess.run([str(ROOT/"bin/bloodk8s"),"--export-remote-backup"],cwd=primary.state,env=primary.env,capture_output=True,timeout=25)
        require(blocked.returncode!=0 and not blocked.stdout,"pending rotation exported a remote bundle")
        require(backup(primary,bundle,certificate).returncode!=0 and not bundle.exists(),"operator backup exported a pending rotation")
        result=rotate(primary,standby)
        require(result.returncode==0,"exact offline resume after actual committed ACK loss failed")
        require(prefix_read(cluster,PREFIX)==after and owner(cluster) is None,"resume rewrote the actual durable state")
        require(backup(primary,bundle,certificate).returncode==0 and bundle.is_file(),"completed rotation broke actual encrypted escrow")
        require(bundle.stat().st_mode & 0o777==0o600 and b"ha-rotation-anchor" not in bundle.read_bytes(),"escrow was not private/encrypted")
        require(prefix_read(cluster,PREFIX)==after and owner(cluster) is None,"read-only escrow changed actual data")
        for instance in (primary,standby):
            for name in ("ha-auth.pending","ha-auth.rotation.json","ha-auth.rotate.intent"):
                require(not (instance.state/name).exists(),"rotation left pending/secret plan")
            refresh(instance)
        require(primary.token==standby.token and primary.leader_token==standby.leader_token and primary.token!=old_token and primary.leader_token!=old_leader,"new exact shared tokens not rotated")
        # Updating a formerly active directory's policy cannot reset its
        # durable former-writer fence even while the actual epoch is absent.
        primary.start();await_leader(primary,503)
        require(owner(cluster) is None and native_fenced(primary.req("GET","/api/v1/namespaces/ha-rotation-anchor"))
                and prefix_read(cluster,PREFIX)==after,"formerly active rotated identity reacquired writer")
        primary.stop()
        # An otherwise-valid old frozen candidate cannot acquire the new
        # durable policy even with the real writer key absent.
        stale.start();await_leader(stale,503)
        for _ in range(5):
            require(owner(cluster) is None and prefix_read(cluster,PREFIX)==after,"old policy candidate altered remote state")
            require(native_fenced(stale.req("GET","/api/v1/namespaces/ha-rotation-anchor")),"old policy candidate served a resource")
            time.sleep(1)
        standby.start();await_leader(standby,200)
        replacement=owner(cluster);require(replacement is not None,"new policy candidate did not acquire actual epoch")
        saved_admin,saved_leader=standby.token,standby.leader_token
        standby.token=old_token;standby.leader_token=old_leader
        require(standby.req("GET","/api/v1/namespaces")[0] in (401,403),"old admin token remained authorized")
        require(standby.req("GET","/leaderz",leader_probe=True)[0] in (401,403),"old leader token remained authorized")
        standby.token=saved_admin;standby.leader_token=saved_leader
        require(get(standby,"ha-rotation-anchor")== (200,anchor),"anchor UID/RV lost across offline rotation")
        require(get(standby,"ha-rotation-before")== (200,known),"known resource UID/RV lost")
        code,item=create(standby,"ha-rotation-after");require(code==201 and item,"new policy could not mutate")
        lost,duplicate=H["verified_acknowledgements"](standby,anchor,[known,item]);require(lost==0 and duplicate==0,"rotation lost/duplicated journal history")
        stale.stop();require(owner(cluster)==replacement,"old policy supervisor revoked new epoch")
        standby.stop();require(owner(cluster) is None,"new writer failed graceful release")
        return {"status":"passed","layout":layout,"actual_policy_ack_loss_resumed":True,
                "pending_startup_and_backup_denied":True,"post_rotation_encrypted_escrow_verified":True,"live_rotation_refused":True,"actual_tls_lock_and_both_directions_pending_refused":True,
                "old_valid_policy_candidate_denied":True,"old_api_tokens_denied":True,"former_active_with_new_policy_fenced":True,
                "only_policy_key_changed":True,"exact_uid_rv_watch_verified":True}
    finally:
        for instance in (stale,standby,primary):
            if instance is not None:instance.stop()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2)
                require(probe.connect_ex(("127.0.0.1",port))!=0,"fixture API listener survived owned process cleanup")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--layout",choices=("records-v1","snapshot-v2","both"),default="both")
    args=parser.parse_args()
    require(os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1","explicit disposable HA fixture required")
    runtime=Path("/run/bloodk8s/containerd.sock")
    require(not runtime.exists() and not runtime.is_symlink(),"refuse existing dedicated runtime")
    os.umask(0o077)
    temp=Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/ha-rotation-tmp"));temp.mkdir(mode=0o700,parents=True,exist_ok=True)
    layouts=("records-v1","snapshot-v2") if args.layout=="both" else (args.layout,)
    for layout in layouts:
        with tempfile.TemporaryDirectory(prefix="ha-rotation-",dir=temp) as d:
            work=Path(d);cluster=Cluster(work)
            try:
                for i in range(3):cluster.start(i)
                cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
                cluster.accounts=rbac["provision"](cluster,{"native-writer":PREFIX,"ha-primary":PREFIX,"ha-standby":PREFIX,"ha-stale":PREFIX})
                print(json.dumps(run_case(work,cluster,layout),sort_keys=True),flush=True)
            except Exception as err:
                print(json.dumps({"status":"failed","layout":layout,"failure_type":type(err).__name__}),flush=True)
                raise
            finally:cluster.cleanup()


if __name__=="__main__":main()
