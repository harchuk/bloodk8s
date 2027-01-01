#!/usr/bin/env python3
"""Actual independent three-member encrypted etcd API-only HA DR.

Source HA API and its exact-policy standby are genuine native processes.
A second independent etcd cluster receives an explicit offline CMS restore
with a new keyring and shared policy. Worker enrollment history is refused
before any destination mutation. No runtime activation is tested/claimed.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"))
Instance,Cluster,rbac=H["Instance"],H["Cluster"],H["rbac"]
require,private,owner=H["require"],H["private"],H["owner"]
create,get,await_leader=H["create"],H["get"],H["await_leader"]
native_fenced=H["native_fenced"]
E=H["E"];PREFIX=H["PREFIX"];prefix_read=H["prefix_read"]
MODE=PREFIX+b"control-plane-mode";POLICY=PREFIX+b"control-plane-auth-sha256"
NAMESPACE="/api/v1/namespaces/default/"
MAP=NAMESPACE+"configmaps";SECRET=NAMESPACE+"secrets"
DEP="/apis/apps/v1/namespaces/default/deployments/ha-dr-web"


def prepare_cluster(work):
    work.mkdir(mode=0o700)
    cluster=Cluster(work)
    try:
        for i in range(3):cluster.start(i)
        cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
        cluster.accounts=rbac["provision"](cluster,{"native-writer":PREFIX,"ha-primary":PREFIX,"ha-standby":PREFIX,"ha-wrong-primary":PREFIX,"ha-wrong-standby":PREFIX})
        return cluster
    except BaseException:
        cluster.cleanup()
        raise


def escrow(work):
    cert,key=work/"escrow.crt",work/"escrow.key"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=disposable-ha-dr-escrow","-days","2","-keyout",str(key),"-out",str(cert)],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    cert.chmod(0o600);key.chmod(0o600)
    return cert,key


def command(instance,*args,ok=True):
    result=subprocess.run(["python3",str(ROOT/"scripts/remote-backup.py"),"--state-dir",str(instance.state),"--binary",str(ROOT/"bin/bloodk8s"),*map(str,args)],
                          env=instance.env,capture_output=True,timeout=180)
    require((result.returncode==0)==ok,"actual escrow operation unexpected outcome")
    return result.stdout


def request(instance,method,path,value=None,expected=200):
    code,raw=instance.req(method,path,value,timeout=25)
    require(code==expected,"actual API request unexpected status")
    return json.loads(raw)


def revision(instance):
    # kubectl's local List rendering can discard collection metadata RV.
    # Assert the server's actual logical revision via native REST instead.
    rv=request(instance,"GET","/api/v1/namespaces")["metadata"]["resourceVersion"]
    require(isinstance(rv,str) and rv.isdecimal() and str(int(rv))==rv and int(rv)>0,"native collection revision missing")
    return rv


def stable_revision(instance):
    deadline=time.monotonic()+60
    prev=None
    while time.monotonic()<deadline:
        current=revision(instance)
        if current==prev:return current
        prev=current;time.sleep(1)
    raise AssertionError("actual logical state did not stabilize")


def watched(instance,path,rv):
    code,body=instance.req("GET",path+"?watch=true&resourceVersion="+rv+"&timeoutSeconds=2",timeout=30)
    require(code==200,"actual watch could not replay")
    events=[json.loads(line) for line in body.splitlines() if line]
    require(events and not any(e.get("type")=="ERROR" for e in events),"actual watch history missing")
    return events


def desired(instance):
    deadline=time.monotonic()+90
    while time.monotonic()<deadline:
        pods=json.loads(instance.kc("get","pods","-o","json"))["items"]
        rs=json.loads(instance.kc("get","replicasets","-o","json"))["items"]
        if len(pods)==2 and len(rs)==1 and all(p["status"].get("phase")=="Pending" and not p["spec"].get("nodeName") for p in pods):
            dep=request(instance,"GET",DEP)
            if dep.get("status",{}).get("replicas")==2 and dep["status"].get("readyReplicas")==0:
                return (dep,rs,pods)
        time.sleep(.5)
    raise AssertionError("actual desired workload did not converge to unassigned Pending")


def canonical_list(values):
    return sorted(values,key=lambda value:value["metadata"]["uid"])


def data_vector(vector,layout):
    if layout=="snapshot-v2":return {k:v[0] for k,v in vector.items() if k==PREFIX+b"snapshot"}
    stem=PREFIX+b"records-v1/"
    return {k:v[0] for k,v in vector.items() if k.startswith(stem+b"objects/") or k.startswith(stem+b"journal/") or k==stem+b"format"}


def run_case(work,layout):
    src_cluster=dst_cluster=src=src_standby=restore=peer=None
    ports=E["free_ports"](12)
    try:
        certificate,key=escrow(work)
        safe_bundle=work/"safe.cms";unsafe_bundle=work/"unsafe.cms"
        src_cluster=prepare_cluster(work/"source-etcd")
        src_id=str(src_cluster.transport(0,"range",H["read"](PREFIX+b"writer-epoch"))["header"]["cluster_id"])
        src=Instance(work/"source-primary",src_cluster,ports[:2],initialize=True,layout=layout,endpoint=src_cluster.endpoints[0],account="ha-primary")
        src_standby=Instance(work/"source-standby",src_cluster,ports[2:4],initialize=False,layout=layout,endpoint=src_cluster.endpoints[0],account="ha-standby",keyring=(src.state/"storage.keys").read_bytes(),auth_source=src.state)
        old_token=src.token
        old_policy_token=(src.state/"auth.token").read_bytes()
        old_policy_readers=(src.state/"auth.readers").read_bytes()
        old_policy_digest=(src.state/"ha-auth.shared").read_bytes()
        src_keyring=(src.state/"storage.keys").read_bytes()
        src.start();await_leader(src,200)
        code,anchor=create(src,"ha-dr-anchor");require(code==201 and anchor,"actual anchor creation failed")
        cm=request(src,"POST",MAP,{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ha-dr-map"},"data":{"value":"before"}},201)
        cm["data"]["value"]="after"
        request(src,"PUT",MAP+"/ha-dr-map",cm)
        request(src,"POST",SECRET,{"apiVersion":"v1","kind":"Secret","metadata":{"name":"ha-dr-secret"},"type":"Opaque","stringData":{"payload":"disposable-ha-dr"}},201)
        request(src,"POST",MAP,{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ha-dr-ephemeral"},"data":{"value":"temporary"}},201)
        request(src,"DELETE",MAP+"/ha-dr-ephemeral")
        src.kc("create","deployment","ha-dr-web","--image=nginx","--replicas=2")
        desired(src)
        safe_rev=stable_revision(src)
        source_cm=request(src,"GET",MAP+"/ha-dr-map");source_secret=request(src,"GET",SECRET+"/ha-dr-secret")
        source_dep,source_rs,source_pods=desired(src)
        map_events=watched(src,MAP,anchor["rv"]);secret_events=watched(src,SECRET,anchor["rv"])
        require(revision(src)==safe_rev,"source revision changed during verification")
        src.stop();require(owner(src_cluster) is None,"source writer remained")
        source_vector=prefix_read(src_cluster,PREFIX)
        source_data=data_vector(source_vector,layout)
        require(source_data,"actual source data vector missing")
        out=command(src,"backup",safe_bundle,"--encrypt-to",certificate)
        require(("logical_revision="+safe_rev).encode() in out.split() and safe_bundle.is_file(),"safe actual escrow revision mismatch")
        require(prefix_read(src_cluster,PREFIX)==source_vector,"source escrow mutated data")

        # Genuine worker enrollment in the source's next actual writer.
        # Never register/start the worker; the durable identity alone makes
        # this a runtime-DR input that the safe API-only slice must reject.
        src_standby.start();await_leader(src_standby,200)
        request(src_standby,"POST","/internal/v1/node-enrollments/ha-dr-unsafe-worker",{"fingerprint":"a"*64},201)
        unsafe_rev=stable_revision(src_standby)
        src_standby.stop();require(owner(src_cluster) is None,"unsafe source writer remained")
        out=command(src_standby,"backup",unsafe_bundle,"--encrypt-to",certificate)
        require(("logical_revision="+unsafe_rev).encode() in out.split() and unsafe_bundle.is_file(),"unsafe fixture escrow missing")
        src_cluster.cleanup();src_cluster=None

        dst_cluster=prepare_cluster(work/"destination-etcd")
        dst_id=str(dst_cluster.transport(0,"range",H["read"](PREFIX+b"writer-epoch"))["header"]["cluster_id"])
        require(dst_id!=src_id,"actual DR cluster identities not independent")
        # Prepare only new keyring and local policy with initialize:true;
        # no native process enters this destination. Explicit initialize:false
        # is required before offline restore, then provision the fresh peer.
        restore=Instance(work/"restore",dst_cluster,ports[4:6],initialize=True,layout=layout,endpoint=dst_cluster.endpoints[0],account="ha-primary")
        cfg_path=restore.state/"etcd.config.json";cfg=json.loads(cfg_path.read_bytes());cfg["initialize"]=False;private(cfg_path,json.dumps(cfg).encode())
        dst_keyring=(restore.state/"storage.keys").read_bytes()
        require(dst_keyring!=src_keyring and restore.token!=old_token,"DR reused old keyring/API credential")
        peer=Instance(work/"peer",dst_cluster,ports[6:8],initialize=False,layout=layout,endpoint=dst_cluster.endpoints[0],account="ha-standby",keyring=dst_keyring,auth_source=restore.state)
        def args(bundle,rev):
            return [bundle,"--recipient-cert",certificate,"--decrypt-with",key,"--expect-source-cluster","api-live","--expect-source-cluster-id",src_id,"--expect-logical-revision",rev]
        require(not prefix_read(dst_cluster,PREFIX),"destination prefix not fresh")
        command(restore,"restore",*args(safe_bundle,safe_rev),ok=False)
        # A locally valid but reused source identity must be denied even
        # for a distinct real etcd cluster with an independent keyring.
        wrong=Instance(work/"wrong-restore",dst_cluster,ports[8:10],initialize=True,layout=layout,endpoint=dst_cluster.endpoints[0],account="ha-wrong-primary")
        private(wrong.state/"auth.token",old_policy_token)
        private(wrong.state/"auth.readers",old_policy_readers)
        wrong_cfg=wrong.state/"etcd.config.json"
        wrong_data=json.loads(wrong_cfg.read_bytes());wrong_data["initialize"]=False;private(wrong_cfg,json.dumps(wrong_data).encode())
        wrong_peer=Instance(work/"wrong-peer",dst_cluster,ports[10:12],initialize=False,layout=layout,endpoint=dst_cluster.endpoints[0],account="ha-wrong-standby",keyring=(wrong.state/"storage.keys").read_bytes(),auth_source=wrong.state)
        require((wrong_peer.state/"ha-auth.shared").read_bytes()==old_policy_digest,"synthetic source policy recreation failed")
        command(wrong,"restore-ha",*args(safe_bundle,safe_rev),"--standby-state",wrong_peer.state,ok=False)
        require(not prefix_read(dst_cluster,PREFIX) and not any((wrong.state/name).exists() for name in ("cluster.backend","etcd.writer","etcd.lease","etcd.pending","ha.role")),"reused policy restore mutated state")
        # Both candidate control plane locks must remain exclusive.
        with (peer.state/"cluster.lock").open("rb+") as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            command(restore,"restore-ha",*args(safe_bundle,safe_rev),"--standby-state",peer.state,ok=False)
        require(not prefix_read(dst_cluster,PREFIX),"locked standby restore mutated destination")

        command(restore,"restore-ha",*args(unsafe_bundle,unsafe_rev),"--standby-state",peer.state,ok=False)
        require(not prefix_read(dst_cluster,PREFIX) and not any((restore.state/name).exists() for name in ("cluster.backend","etcd.writer","etcd.lease","etcd.pending","ha.role")),"unsafe restore mutated local/remote state")
        out=command(restore,"restore-ha",*args(safe_bundle,safe_rev),"--standby-state",peer.state)
        require(("logical_revision="+safe_rev).encode() in out.split(),"actual HA restore revision mismatch")
        require(owner(dst_cluster) is None,"temporary verification lease survived successful restore")
        restored=prefix_read(dst_cluster,PREFIX)
        require(restored[MODE][0]==b"bloodk8s-control-plane-ha-api-only-v1" and restored[POLICY][0]==(peer.state/"ha-auth.shared").read_bytes(),"restored mode/policy not actual")
        actual_data=data_vector(restored,layout)
        require(actual_data.keys()==source_data.keys() and all(actual_data[k]!=source_data[k] for k in actual_data),"logical encrypted keys not resealed to independent identity/keyring")
        physical={v[1] for v in restored.values()}
        require(len(physical)==1,"restore did not publish data, mode and policy in one actual CAS")
        for key_ in (MODE,POLICY):
            kv=dst_cluster.transport(0,"range",H["read"](key_)).get("kvs",[])
            require(len(kv)==1 and int(kv[0].get("lease","0"))==0,"restored durable key was leased")
        command(restore,"restore-ha",*args(safe_bundle,safe_rev),"--standby-state",peer.state,ok=False)
        require(prefix_read(dst_cluster,PREFIX)==restored,"repeat restore altered authoritative destination")
        # The restore directory has the previous temporary verification
        # owner markers and is not eligible to become a live leader.
        restore.start();await_leader(restore,503)
        require(owner(dst_cluster) is None and native_fenced(restore.req("GET","/api/v1/namespaces")),"restore directory claimed leadership")
        restore.stop()
        peer.start();await_leader(peer,200)
        require(get(peer,"ha-dr-anchor")== (200,anchor),"anchor UID/RV changed")
        require(request(peer,"GET",MAP+"/ha-dr-map")==source_cm and request(peer,"GET",SECRET+"/ha-dr-secret")==source_secret,"restored ConfigMap/Secret changed")
        dep,rs,pods=desired(peer)
        require(dep==source_dep and canonical_list(rs)==canonical_list(source_rs) and canonical_list(pods)==canonical_list(source_pods),"restored desired workload UID/RV/status changed")
        require(json.loads(peer.kc("get","nodes","-o","json"))["items"]==[],"restored HA synthesized a node")
        require(watched(peer,MAP,anchor["rv"])==map_events and watched(peer,SECRET,anchor["rv"])==secret_events,"exact retained watch history changed")
        require(revision(peer)==safe_rev,"restored logical revision drifted")
        token=peer.token;peer.token=old_token
        require(peer.req("GET","/api/v1/namespaces")[0] in (401,403),"old source API policy gained access")
        peer.token=token
        code,new=create(peer,"ha-dr-new");require(code==201 and int(new["rv"])==int(safe_rev)+1,"restored writer did not advance exact logical revision")
        peer.stop();require(owner(dst_cluster) is None,"restored writer release failed")
        return {"status":"passed","layout":layout,"independent_actual_three_member_clusters":True,
                "unsafe_worker_enrollment_refused_before_mutation":True,"ordinary_mode_and_repeat_restore_refused":True,"reused_source_policy_refused":True,"locked_standby_refused":True,
                "atomic_mode_policy_encrypted_data_publication":True,"temporary_verification_lease_released":True,
                "restore_directory_fenced":True,"old_source_api_token_denied":True,
                "exact_uid_rv_and_watch":True,"unassigned_pending_workload_preserved":True,"runtime_dr_verified":False}
    finally:
        for instance in (peer,restore,src_standby,src):
            if instance is not None:instance.stop()
        for cluster in (dst_cluster,src_cluster):
            if cluster is not None:cluster.cleanup()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2)
                require(probe.connect_ex(("127.0.0.1",port))!=0,"owned DR API listener survived cleanup")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--layout",choices=("records-v1","snapshot-v2","both"),default="both")
    args=parser.parse_args()
    require(os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1","explicit disposable HA fixture required")
    runtime=Path("/run/bloodk8s/containerd.sock")
    require(not runtime.exists() and not runtime.is_symlink(),"refuse existing dedicated runtime")
    os.umask(0o077)
    temp=Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/ha-dr-tmp"));temp.mkdir(mode=0o700,parents=True,exist_ok=True)
    layouts=("records-v1","snapshot-v2") if args.layout=="both" else (args.layout,)
    for layout in layouts:
        with tempfile.TemporaryDirectory(prefix="ha-dr-",dir=temp) as d:
            try:print(json.dumps(run_case(Path(d),layout),sort_keys=True),flush=True)
            except Exception as err:
                print(json.dumps({"status":"failed","layout":layout,"failure_type":type(err).__name__}),flush=True)
                raise


if __name__=="__main__":main()
