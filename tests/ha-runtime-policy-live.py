#!/usr/bin/env python3
"""Actual two-candidate HA policy drift, failover and renewal-gap ABA.
API-only fixture; no actual worker runtime activation or readiness claim.
"""
import argparse
import base64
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
E,PREFIX,read,prefix_read=H["E"],H["PREFIX"],H["read"],H["prefix_read"]
POLICY=PREFIX+b"control-plane-runtime-policy"
MODE=PREFIX+b"control-plane-mode";AUTH=PREFIX+b"control-plane-auth-sha256"
FULL={"health_bootstrap":True,"remote_scheduling":True}
BOOTSTRAP={"health_bootstrap":True,"remote_scheduling":False}
VALUE=b"bloodk8s-ha-remote-runtime-policy-v1\nhealth-bootstrap=1\nremote-scheduling=1"


def kv(cluster,key):
    rows=cluster.transport(0,"range",read(key)).get("kvs",[])
    require(len(rows)==1,"required durable key absent")
    return rows[0]


def immutable_policy(cluster,layout):
    mode=kv(cluster,MODE);p=kv(cluster,POLICY);auth=kv(cluster,AUTH)
    root=kv(cluster,PREFIX+(b"snapshot" if layout=="snapshot-v2" else b"records-v1/format"))
    pin=int(root["create_revision"])
    require(base64.b64decode(mode["value"])==b"bloodk8s-control-plane-ha-runtime-policy-v2" and
            base64.b64decode(p["value"])==VALUE,"actual bound mode/policy value differs")
    for row in (mode,p,auth):
        require(int(row.get("lease","0"))==0 and int(row["create_revision"])==int(row["mod_revision"])==pin,
                "initial mode/runtime/auth not one unleased physical publication")
    return pin


def wait_for(predicate,message,deadline=45):
    end=time.monotonic()+deadline
    while time.monotonic()<end:
        if predicate():return
        time.sleep(.2)
    raise AssertionError(message)


def assert_fresh(instance):
    require(not any((instance.state/name).exists() for name in
                    ("cluster.backend","etcd.writer","etcd.lease","etcd.pending","ha-runtime-policy.revision")),
            "mismatched candidate acquired backend/pin/owner")


def local_flag_refusal(instance):
    instance.env["BLOODK8S_REMOTE_SCHEDULING"]="0"
    commands=([str(ROOT/"bin/bloodk8s"),"--ha-api",str(instance.api_port)],
              ["bash",str(ROOT/"scripts/run-ha-api.sh"),str(instance.api_port),str(instance.tls_port)])
    for cmd in commands:
        result=subprocess.run(cmd,env=instance.env,cwd=instance.state,capture_output=True,timeout=25)
        require(result.returncode!=0 and b"HA runtime flags do not match explicit configured policy" in result.stderr+result.stdout,
                "direct/launcher did not refuse local flag drift")
        require(not (instance.state/"ha.role").exists(),"wrong flag created local role")
        assert_fresh(instance)


def aba_wrapper(work):
    """Real preproof ACK then actual same-value runtime put, before keepalive."""
    wrapper=work/"aba-gateway.py";arm=work/"arm-gap";witness=work/"aba-witness.json";renewals=work/"renewals"
    wrapper.write_text(f'''
import base64,json,os,pathlib,subprocess,sys
raw=sys.stdin.buffer.read();op=sys.argv[-2]
args=[sys.executable,{str(ROOT/'adapter/etcd/gateway.py')!r},*sys.argv[1:]]
result=subprocess.run(args,input=raw,capture_output=True)
arm=pathlib.Path({str(arm)!r});witness=pathlib.Path({str(witness)!r});renew=pathlib.Path({str(renewals)!r})
key={POLICY!r};value={VALUE!r}
if op=='txn' and result.returncode==0 and arm.exists():
    req=json.loads(raw);reply=json.loads(result.stdout)
    comparisons=req.get('compare',[])
    pre=any(c.get('target','').upper()=='VERSION' and c.get('result','').upper()=='GREATER' for c in comparisons)
    pin=[c for c in comparisons if base64.b64decode(c['key'])==key and c.get('target','').upper()=='MOD']
    roots=[c['key'] for c in comparisons if c.get('target','').upper()=='VERSION' and c.get('result','').upper()=='GREATER']
    root_proof=len(roots)==1 and req.get('success')==[{{'request_range':{{'key':roots[0],'keys_only':True,'serializable':False,'limit':'1'}}}}]
    if pre and len(pin)==1 and root_proof and reply.get('succeeded') is True:
        actual={{'compare':pin,'success':[{{'request_put':{{'key':base64.b64encode(key).decode(),'value':base64.b64encode(value).decode()}}}}],'failure':[]}}
        changed=subprocess.run(args,input=json.dumps(actual).encode(),capture_output=True)
        assert changed.returncode==0
        outcome=json.loads(changed.stdout)
        assert outcome.get('succeeded') is True
        with witness.open('x') as f:
            json.dump({{'same_value_put':True,'revision':int(outcome['header']['revision'])}},f);f.flush();os.fsync(f.fileno())
        arm.unlink()
if op=='lease-keepalive' and witness.exists():
    with renew.open('a') as f:f.write('1\\n');f.flush();os.fsync(f.fileno())
sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
''')
    wrapper.chmod(0o700)
    return wrapper,arm,witness,renewals


def run_case(work,layout,old_root=None):
    cluster=Cluster(work/"etcd");instances=[]
    try:
        for i in range(3):cluster.start(i)
        cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
        accounts={name:PREFIX for name in ("native-writer","ha-primary","ha-standby","ha-wrong-flags","ha-wrong-config","ha-legacy","ha-old")}
        cluster.accounts=rbac["provision"](cluster,accounts)
        ports=E["free_ports"](12)
        primary=Instance(work/"primary",cluster,ports[:2],initialize=True,layout=layout,
                         endpoint=cluster.endpoints[0],account="ha-primary",runtime_policy=FULL)
        instances.append(primary)
        keyring=(primary.state/"storage.keys").read_bytes()
        def candidate(name,part,account):
            instance=Instance(work/name,cluster,ports[part:part+2],initialize=False,layout=layout,
                endpoint=cluster.endpoints[0],account=account,keyring=keyring,auth_source=primary.state,runtime_policy=FULL)
            instances.append(instance);return instance
        standby=candidate("standby",2,"ha-standby")
        wrong_flag=candidate("wrong-flag",4,"ha-wrong-flags")
        wrong=candidate("wrong-config",6,"ha-wrong-config")
        legacy=candidate("legacy",8,"ha-legacy")
        # Provisioning itself refuses mismatched mode/policy; imitate later
        # local config drift after legitimate offline shared auth provision.
        for instance,legacy_mode in ((wrong,False),(legacy,True)):
            path=instance.state/"etcd.config.json";config=json.loads(path.read_bytes())
            if legacy_mode:
                config["control_plane_mode"]="ha-api-only";config.pop("ha_remote_runtime_policy")
                instance.env.pop("BLOODK8S_REMOTE_HEALTH_BOOTSTRAP",None)
                instance.env.pop("BLOODK8S_REMOTE_SCHEDULING",None)
            else:
                config["ha_remote_runtime_policy"]=BOOTSTRAP
                instance.env["BLOODK8S_REMOTE_SCHEDULING"]="0"
            private(path,json.dumps(config).encode())
        # Native preflight refusal cannot leave even a role marker.
        local_flag_refusal(wrong_flag)
        wrapper,arm,witness,renewals=aba_wrapper(work)
        cfg=standby.state/"etcd.config.json";cfg_data=json.loads(cfg.read_bytes());cfg_data["gateway"]=str(wrapper);private(cfg,json.dumps(cfg_data).encode())
        primary.start();await_leader(primary,200)
        pin=immutable_policy(cluster,layout)
        require((primary.state/"ha-runtime-policy.revision").read_text()==str(pin),"initial local immutable pin differs")
        code,anchor=create(primary,"runtime-policy-anchor");require(code==201 and anchor,"actual anchor create failed")
        code,known=create(primary,"runtime-policy-known");require(code==201 and known,"actual second create failed")
        # Explicit full bound policy authorizes actual transport enrollment,
        # not runtime readiness. No session/worker/container is fabricated.
        endpoint="/internal/v1/node-enrollments/bound-worker"
        desired_enrollment={"fingerprint":"a"*64,"transportIPv4":"192.0.2.20",
            "transportPublicKey":base64.b64encode(bytes([23])*32).decode(),"transportPort":51820}
        code,raw=primary.req("POST",endpoint,desired_enrollment,timeout=25)
        require(code==201,"explicit bound transport enrollment refused")
        enrollment=json.loads(raw)
        require(enrollment["spec"]["transportIPv4"]==desired_enrollment["transportIPv4"],"actual bound enrollment not stored")

        for instance in (wrong,legacy):
            instance.start();await_leader(instance,503);assert_fresh(instance)
        first=owner(cluster);require(first is not None,"primary lost actual owner")
        vector=prefix_read(cluster,PREFIX)
        primary.kill()
        wait_for(lambda:owner(cluster) is None,"old actual writer lease did not expire")
        # With no exact candidate running, drifted candidates cannot win.
        for _ in range(3):
            for instance in (wrong,legacy):
                require(H["native_leader"](instance.req("GET","/leaderz",leader_probe=True),503),"wrong candidate advertised owner")
                require(H["native_fenced"](instance.req("POST","/api/v1/namespaces",H["namespace_body"]("drifted-must-not-write"))),
                        "wrong candidate accepted resource mutation")
                assert_fresh(instance)
            require(owner(cluster) is None,"drifted candidate acquired expired epoch")
            time.sleep(.5)
        # Verify the actual pre-binding executable also refuses the new
        # persistent mode sentinel; no exact candidate is running yet.
        old_binary_refused=False
        wrong.stop();legacy.stop()
        if old_root is not None:
            old=runpy.run_path(str(old_root/"tests/ha-api-failover-live.py"))
            previous=old["Instance"](work/"old-legacy-fresh",cluster,ports[10:12],initialize=False,layout=layout,
                endpoint=cluster.endpoints[0],account="ha-old",keyring=keyring,auth_source=legacy.state)
            instances.append(previous)
            # Fresh independent state/listener, exact old native launcher and
            # supported legacy config. Avoid confounding mode refusal with
            # reuse of a just-stopped listener or new local role state.
            previous.start()
            for _ in range(3):
                require(owner(cluster) is None and H["native_leader"](previous.req("GET","/leaderz",leader_probe=True),503),
                        "older native binary accepted new runtime mode")
                require(H["native_fenced"](previous.req("POST","/api/v1/namespaces",H["namespace_body"]("old-must-not-write"))),
                        "older native candidate accepted resource mutation")
                assert_fresh(previous);time.sleep(.5)
            previous.stop();old_binary_refused=True
        # Existing escrow helpers must refuse the bound mode even offline.
        refused=subprocess.run([str(ROOT/"bin/bloodk8s"),"--export-remote-backup"],cwd=primary.state,
            env=primary.env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
        require(refused.returncode!=0 and refused.stdout==b"","bound mode leaked unversioned backup")
        refused=subprocess.run([str(ROOT/"bin/bloodk8s"),"--restore-ha-remote-backup"],cwd=wrong_flag.state,
            env=wrong_flag.env,input=b"{}",stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
        require(refused.returncode!=0 and refused.stdout==b"","bound mode accepted unversioned restore");assert_fresh(wrong_flag)
        before={k:v for k,v in vector.items() if k!=PREFIX+b"writer-epoch"}
        require(prefix_read(cluster,PREFIX)==before,"wrong candidate changed durable vector")
        standby.start();await_leader(standby,200)
        require((standby.state/"ha-runtime-policy.revision").read_text()==str(pin) and immutable_policy(cluster,layout)==pin,"standby changed immutable policy pin")
        require(owner(cluster) is not None and owner(cluster)!=first,"exact standby did not obtain fresh actual epoch")
        require(get(standby,"runtime-policy-anchor")==(200,anchor),"anchor UID/RV lost")
        code,raw=standby.req("GET",endpoint,timeout=25)
        require(code==200 and json.loads(raw)==enrollment,"exact bound worker enrollment changed across takeover")
        require(H["verified_acknowledgements"](standby,anchor,[known])==(0,0),"acknowledged journal continuity lost")
        primary.start();await_leader(primary,503)
        require(H["native_fenced"](primary.req("GET","/api/v1/namespaces")),"former active restart not fenced")
        primary.stop()
        # Current policy bytes remain identical, but actual mod revision
        # changes in the gap between genuine preproof and keepalive.
        arm.touch(mode=0o600)
        code,_=standby.req("POST","/api/v1/namespaces",H["namespace_body"]("runtime-policy-gap-must-not-write"),timeout=25)
        require(code==503,"mutation succeeded across runtime-policy ABA")
        wait_for(lambda:witness.exists() and (standby.state/"etcd.pending").exists(),"actual gap/pending fence not observed")
        changed=json.loads(witness.read_text())
        require(changed["same_value_put"] and changed["revision"]>pin,"same-value actual write missing")
        row=kv(cluster,POLICY)
        require(base64.b64decode(row["value"])==VALUE and int(row["mod_revision"])==changed["revision"] and
                int(row["create_revision"])==pin,"ABA did not preserve bytes and change immutable mod")
        wait_for(lambda:owner(cluster) is None,"fenced actual old lease not released/expired",deadline=30)
        require(renewals.is_file() and len(renewals.read_text().splitlines())==1,"unexpected repeated or missing actual keepalive across gap")
        require(H["native_leader"](standby.req("GET","/leaderz",leader_probe=True),503),"old runtime-policy writer advertised authority")
        require(H["native_fenced"](standby.req("GET","/api/v1/namespaces"),during_transition=True),"old writer still served resources")

        # Actual old bytes restored cannot make a fresh candidate accept
        # the lost immutable mod pin; use previously refused flag state
        # with exact flags restored and no local owner/pin.
        wrong_flag.env["BLOODK8S_REMOTE_SCHEDULING"]="1"
        wrong_flag.start();await_leader(wrong_flag,503)
        for _ in range(3):
            require(owner(cluster) is None and H["native_leader"](wrong_flag.req("GET","/leaderz",leader_probe=True),503),
                    "fresh exact-config candidate accepted recreated/different immutable revision")
            assert_fresh(wrong_flag);time.sleep(.5)
        require(len(renewals.read_text().splitlines())==1,"fenced writer renewed again")
        # No new logical mutation: authoritative snapshot/records data vector
        # differs only at runtime policy and removed writer epoch, not data.
        current=prefix_read(cluster,PREFIX)
        require(set(current)==set(before) and all(current[k]==v for k,v in before.items() if k!=POLICY),
                "policy gap changed acknowledged data/history")
        return {"status":"passed","layout":layout,"actual_three_member_etcd":True,
            "atomic_bound_mode_auth_runtime_storage":True,"local_flag_drift_refused":True,
            "legacy_and_wrong_policy_no_claim_even_without_owner":True,"actual_old_binary_mode_sentinel_refused":old_binary_refused,
            "exact_policy_new_owner_uid_rv_watch":True,"actual_bound_transport_enrollment_preserved":True,"former_active_restart_fenced":True,
            "same_value_actual_policy_aba_in_renewal_gap":True,"one_actual_keepalive_then_fenced":True,
            "old_lease_released_or_expired":True,"fresh_exact_candidate_refuses_immutable_drift":True,
            "unversioned_bound_backup_restore_refused":True,"runtime_activation_verified":False}
    finally:
        for instance in reversed(instances):instance.stop()
        cluster.cleanup()
        for port in locals().get("ports",[]):
            with socket.socket() as probe:
                probe.settimeout(.2);require(probe.connect_ex(("127.0.0.1",port))!=0,"owned API listener survived cleanup")


def leased_root_case(work,layout):
    # Fresh bound cluster, actual storage root same ciphertext and same
    # create revision re-put under a foreign real lease. Snapshot MOD
    # legitimately changes, so its bounded proof must explicitly reject
    # LEASE!=0 rather than infer safety from the create revision.
    cluster=Cluster(work/"etcd");primary=peer=None
    ports=E["free_ports"](4)
    foreign=None
    try:
        for i in range(3):cluster.start(i)
        cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
        cluster.accounts=rbac["provision"](cluster,{name:PREFIX for name in ("native-writer","ha-primary","ha-standby")})
        primary=Instance(work/"primary",cluster,ports[:2],initialize=True,layout=layout,endpoint=cluster.endpoints[0],
                         account="ha-primary",runtime_policy=FULL)
        peer=Instance(work/"peer",cluster,ports[2:],initialize=False,layout=layout,endpoint=cluster.endpoints[0],
                      account="ha-standby",keyring=(primary.state/"storage.keys").read_bytes(),auth_source=primary.state,runtime_policy=FULL)
        primary.start();await_leader(primary,200)
        pin=immutable_policy(cluster,layout)
        code,anchor=create(primary,"root-lease-anchor");require(code==201 and anchor,"actual root-lease witness failed")
        first=owner(cluster);require(first is not None,"actual owner absent")
        root=PREFIX+(b"snapshot" if layout=="snapshot-v2" else b"records-v1/format")
        original=kv(cluster,root)
        granted=cluster.transport(0,"lease-grant",{"TTL":"120"})
        foreign=str(granted["ID"]);require(foreign not in ("0",first[1]),"fixture foreign lease not independent")
        key=base64.b64encode(root).decode()
        actual=cluster.transport(0,"txn",{"compare":[{"key":key,"target":"MOD","result":"EQUAL","mod_revision":str(original["mod_revision"])}],
            "success":[{"request_put":{"key":key,"value":original["value"],"lease":foreign}}],"failure":[]})
        require(actual.get("succeeded") is True,"actual root lease attach CAS failed")
        attached=kv(cluster,root)
        require(attached["value"]==original["value"] and int(attached["create_revision"])==pin and str(attached.get("lease"))==foreign,
                "root leased fixture changed bytes or create revision")
        await_leader(primary,503)
        # A failed full controller read durably publishes ha.role=fenced
        # without an ambiguous-write pending intent; a failed heartbeat
        # additionally publishes etcd.pending and revokes the exact old
        # lease. Both must stop ownership permanently before any restart.
        wait_for(lambda:(primary.state/"ha.role").read_text()=="fenced" and owner(cluster) is None,
                 "leased root did not permanently fence exact old owner",deadline=30)
        require((primary.state/"etcd.writer").read_bytes()==first[0] and
                (primary.state/"etcd.lease").read_text()==first[1],"old durable owner identity changed")
        require(str(kv(cluster,root).get("lease"))==foreign,"old writer revoked foreign fixture lease")
        require(H["native_fenced"](primary.req("GET","/api/v1/namespaces"),during_transition=True),
                "root-leased old writer still served resource authority")
        require(H["native_fenced"](primary.req("POST","/api/v1/namespaces",H["namespace_body"]("leased-root-must-not-write"))),
                "root-leased old writer still accepted mutation")
        primary.stop();primary.start();await_leader(primary,503)
        require((primary.state/"ha.role").read_text()=="fenced" and
                H["native_fenced"](primary.req("GET","/api/v1/namespaces")),"former owner restarted with authority")
        peer.start();await_leader(peer,503)
        for _ in range(3):
            require(owner(cluster) is None and H["native_leader"](peer.req("GET","/leaderz",leader_probe=True),503),
                    "new candidate accepted root with foreign lease")
            assert_fresh(peer);time.sleep(.5)
        require(str(kv(cluster,root).get("lease"))==foreign,"foreign root lease did not survive complete negative test")
        return {"status":"passed","layout":layout,"scenario":"leased-storage-root",
                "actual_same_value_same_create_root_leased":True,"bounded_leader_proof_denied":True,
                "owner_fenced_lease_released":True,"foreign_lease_not_revoked":True,"same_state_restart_fenced":True,
                "fresh_candidate_refused":True,"runtime_activation_verified":False}
    finally:
        for instance in (peer,primary):
            if instance is not None:instance.stop()
        if foreign is not None:
            try:cluster.transport(0,"lease-revoke",{"ID":foreign})
            except Exception:pass # disposable cluster cleanup follows
        cluster.cleanup()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2);require(probe.connect_ex(("127.0.0.1",port))!=0,"owned root-lease API listener survived")


def legacy_history_case(work,layout,old_root):
    # First prove the new binary still supports genuine legacy API-only
    # identity sessions and takeover, but denies transport authority.
    # Then use a real older native writer on the same legacy prefix to
    # create transport history which the new off candidate must refuse.
    old=runpy.run_path(str(old_root/"tests/ha-api-failover-live.py"))
    cluster=Cluster(work/"etcd");instances=[]
    ports=E["free_ports"](8)
    try:
        for i in range(3):cluster.start(i)
        cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
        cluster.accounts=rbac["provision"](cluster,{name:PREFIX for name in
            ("native-writer","ha-primary","ha-standby","ha-old","ha-new")})
        primary=Instance(work/"legacy-primary",cluster,ports[:2],initialize=True,layout=layout,
            endpoint=cluster.endpoints[0],account="ha-primary")
        instances.append(primary)
        keyring=(primary.state/"storage.keys").read_bytes()
        peer=Instance(work/"legacy-peer",cluster,ports[2:4],initialize=False,layout=layout,
            endpoint=cluster.endpoints[0],account="ha-standby",keyring=keyring,auth_source=primary.state)
        instances.append(peer)
        primary.start();await_leader(primary,200)
        require(H["durable_mode"](cluster)>0 and owner(cluster) is not None,"new actual legacy mode not running")
        code,anchor=create(primary,"legacy-default-anchor");require(code==201 and anchor,"new legacy CRUD failed")
        identity="/internal/v1/node-enrollments/identity-only"
        code,raw=primary.req("POST",identity,{"fingerprint":"a"*64},timeout=25)
        require(code==201 and json.loads(raw)["spec"]["active"] is True,"identity-only legacy enrollment refused")
        enrollment={"fingerprint":"b"*64,"transportIPv4":"192.0.2.10",
                    "transportPublicKey":base64.b64encode(bytes([17])*32).decode(),"transportPort":51820}
        transport="/internal/v1/node-enrollments/legacy-worker"
        code,_=primary.req("POST",transport,enrollment,timeout=25)
        require(code==403 and primary.req("GET",transport,timeout=15)[0]==404,"new legacy granted transport authority")
        primary.stop();require(owner(cluster) is None,"legacy owner release failed")
        peer.start();await_leader(peer,200)
        require(get(peer,"legacy-default-anchor")==(200,anchor) and peer.req("GET",identity,timeout=15)[0]==200,
                "identity-only legacy takeover lost data or refused valid history")
        require(json.loads(peer.kc("get","nodes","-o","json"))["items"]==[],"legacy identity-only state synthesized Node")
        peer.stop();require(owner(cluster) is None,"legacy peer lease remained")
        # Genuine older binary allowed nonzero ambient flags on legacy.
        previous=old["Instance"](work/"old-writer",cluster,ports[4:6],initialize=False,layout=layout,
            endpoint=cluster.endpoints[0],account="ha-old",keyring=keyring,auth_source=primary.state)
        instances.append(previous)
        previous.env["BLOODK8S_REMOTE_HEALTH_BOOTSTRAP"]="1"
        previous.env["BLOODK8S_REMOTE_SCHEDULING"]="1"
        previous.start();old["await_leader"](previous,200)
        code,raw=previous.req("POST",transport,enrollment,timeout=25)
        require(code==201 and json.loads(raw)["spec"]["transportIPv4"]==enrollment["transportIPv4"],
                "old actual transport history not created")
        previous.stop();require(owner(cluster) is None,"old actual writer remained")
        before=prefix_read(cluster,PREFIX)
        candidate=Instance(work/"new-default-off",cluster,ports[6:8],initialize=False,layout=layout,
            endpoint=cluster.endpoints[0],account="ha-new",keyring=keyring,auth_source=primary.state)
        instances.append(candidate)
        candidate.env["BLOODK8S_REMOTE_HEALTH_BOOTSTRAP"]="1"
        candidate.env["BLOODK8S_REMOTE_SCHEDULING"]="1"
        rejected=subprocess.run([str(ROOT/"bin/bloodk8s"),"--ha-api",str(candidate.api_port)],
            env=candidate.env,cwd=candidate.state,capture_output=True,timeout=25)
        require(rejected.returncode!=0 and b"HA runtime flags do not match explicit configured policy" in rejected.stderr+rejected.stdout,
                "new legacy mode accepted nonzero environment flags")
        assert_fresh(candidate);require(not (candidate.state/"ha.role").exists(),"legacy flag failure wrote role")
        candidate.env.pop("BLOODK8S_REMOTE_HEALTH_BOOTSTRAP");candidate.env.pop("BLOODK8S_REMOTE_SCHEDULING")
        candidate.start();await_leader(candidate,503)
        for _ in range(5):
            require(owner(cluster) is None and H["native_leader"](candidate.req("GET","/leaderz",leader_probe=True),503),
                    "new off policy adopted old transport history")
            assert_fresh(candidate)
            require(prefix_read(cluster,PREFIX)==before,"legacy history refusal mutated prefix")
            time.sleep(.5)
        return {"status":"passed","layout":layout,"scenario":"legacy-existing-transport-history",
                "new_legacy_default_off_crud_identity_only_takeover":True,
                "new_legacy_transport_enrollment_denied":True,
                "old_actual_runtime_flags_enabled":True,"old_real_transport_enrollment":True,
                "new_legacy_nonzero_flags_refused":True,"new_default_off_history_refused_before_claim":True,
                "actual_prefix_unchanged":True,"runtime_activation_verified":False}
    finally:
        for instance in reversed(instances):instance.stop()
        cluster.cleanup()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2);require(probe.connect_ex(("127.0.0.1",port))!=0,"owned legacy API listener survived cleanup")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--layout",choices=("records-v1","snapshot-v2","both"),default="both")
    parser.add_argument("--scenario",choices=("bound","legacy-history","leased-root","both"),default="bound")
    parser.add_argument("--legacy-old-root",type=Path,help="Exact pre-binding native/source fixture checkout for legacy-history")
    args=parser.parse_args()
    require(os.environ.get("BLOODK8S_HA_TEST_DISPOSABLE")=="1","disposable fixture required")
    require(args.scenario not in ("legacy-history","both") or args.legacy_old_root is not None,"Actual old native/source required for legacy-history scenario")
    runtime=Path("/run/bloodk8s/containerd.sock")
    require(not runtime.exists() and not runtime.is_symlink(),"existing runtime refused")
    os.umask(0o077)
    temp=Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR",ROOT/".deps/ha-runtime-policy-tmp"));temp.mkdir(mode=0o700,parents=True,exist_ok=True)
    old_root=args.legacy_old_root.resolve(strict=True) if args.legacy_old_root is not None else None
    if old_root is not None:require((old_root/"bin/bloodk8s").is_file(),"actual old native artifact missing")
    for layout in (("records-v1","snapshot-v2") if args.layout=="both" else (args.layout,)):
        if args.scenario in ("bound","both"):
            with tempfile.TemporaryDirectory(prefix="ha-runtime-policy-",dir=temp) as d:
                root=Path(d);(root/"etcd").mkdir(mode=0o700)
                print(json.dumps(run_case(root,layout,old_root),sort_keys=True),flush=True)
        if args.scenario in ("legacy-history","both"):
            with tempfile.TemporaryDirectory(prefix="ha-runtime-legacy-",dir=temp) as d:
                root=Path(d);(root/"etcd").mkdir(mode=0o700)
                print(json.dumps(legacy_history_case(root,layout,old_root),sort_keys=True),flush=True)
        if args.scenario in ("leased-root","both"):
            with tempfile.TemporaryDirectory(prefix="ha-runtime-root-lease-",dir=temp) as d:
                root=Path(d);(root/"etcd").mkdir(mode=0o700)
                print(json.dumps(leased_root_case(root,layout),sort_keys=True),flush=True)


if __name__=="__main__":main()
