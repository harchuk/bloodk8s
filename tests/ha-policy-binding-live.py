#!/usr/bin/env python3
"""Actual old HA prefix migration and durable shared-auth mismatch rejection.

Requires the previously verified old HA binary without remote auth digest,
and new native artifact which supports offline binding. No mock backend.
"""
import argparse
import base64
import hmac
import http.client
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
Instance,Cluster,rbac=H['Instance'],H['Cluster'],H['rbac']
require,owner,create,get,prefix_read=H['require'],H['owner'],H['create'],H['get'],H['prefix_read']
PREFIX=H['PREFIX'];DIGEST=PREFIX+b'control-plane-auth-sha256';E=H['E']


def reused_new_instance(old):
    require(old.process is None,'reuse requires stopped actual old instance')
    result=Instance.__new__(Instance);result.__dict__=old.__dict__.copy()
    result.env=dict(old.env,PATH=str(ROOT/'bin')+':'+os.environ['PATH'])
    return result


def bind_policy(primary,standby):
    cmd=['python3',str(ROOT/'scripts/ha-auth-provision.py'),'--source',str(primary.state),'--destination',str(standby.state),'--binary',str(ROOT/'bin/bloodk8s'),'bind']
    result=subprocess.run(cmd,env=primary.env,capture_output=True,timeout=120)
    require(result.returncode==0,'actual offline durable HA policy bind failed')


def digest_key(cluster,instance):
    entries=cluster.transport(0,'range',E['read'](DIGEST)).get('kvs',[])
    require(len(entries)==1,'actual durable auth digest absent')
    key=entries[0];raw=base64.b64decode(key['value']);local=(instance.state/'ha-auth.shared').read_bytes()
    require(len(raw)==64 and int(key.get('lease','0'))==0 and hmac.compare_digest(raw,local),'durable auth binding differs from exact local policy or is leased')
    return int(key['mod_revision'])


def observe_no_claim(instance,cluster,before,label):
    H['await_leader'](instance,503)
    for _ in range(5):
        require(instance.req('GET','/livez',authenticated=False)[0]==200,'refused contender not process-live')
        require(H['native_leader'](instance.req('GET','/leaderz',leader_probe=True),503),'refused contender advertised active leader')
        require(H['native_fenced'](instance.req('POST','/api/v1/namespaces',H['namespace_body'](label))),'refused contender did not return actual native mutation denial')
        require(owner(cluster) is None and prefix_read(cluster,PREFIX)==before,'refused contender changed actual owner or durable remote vector')
        require(not any((instance.state/file).exists() for file in ('etcd.writer','etcd.lease','etcd.pending')),'refused contender acquired local owner/pending state')
        time.sleep(1)


def authenticated_probe(instance,token,path):
    conn=http.client.HTTPSConnection('127.0.0.1',instance.tls_port,context=instance.context,timeout=8)
    try:
        conn.request('GET',path,headers={'Authorization':'Bearer '+token})
        response=conn.getresponse();raw=response.read(1024*1024+1)
        require(len(raw)<=1024*1024,'oversized actual policy probe')
        return response.status,raw,response.getheader('Content-Length'),response.getheader('Cache-Control')
    finally:conn.close()


def case(work,cluster,layout,old_root,OLD):
    ports=E['free_ports'](8);all_instances=[]
    old_primary=old_standby=new_standby=wrong_source=wrong=None
    try:
        Old=OLD['Instance']
        old_primary=Old(work/'old-primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=cluster.endpoints[0],account='old-primary');all_instances.append(old_primary)
        old_standby=Old(work/'old-standby',cluster,ports[2:4],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='old-standby',keyring=(old_primary.state/'storage.keys').read_bytes(),auth_source=old_primary.state);all_instances.append(old_standby)
        old_primary.start();OLD['await_leader'](old_primary,200);require(owner(cluster) is not None,'old real writer missing')
        code,anchor=OLD['create'](old_primary,'ha-migration-anchor');require(code==201,'old anchor create failed')
        code,known=OLD['create'](old_primary,'ha-migration-known');require(code==201,'old acknowledged create failed')
        old_primary.stop();require(owner(cluster) is None,'old actual lease not released')
        before=prefix_read(cluster,PREFIX);mode=H['durable_mode'](cluster);require(DIGEST not in before,'old implementation unexpectedly already bound durable digest')
        new_standby=reused_new_instance(old_standby);all_instances.append(new_standby)
        new_standby.start();observe_no_claim(new_standby,cluster,before,'ha-unbound-must-not-write');new_standby.stop()
        # Both old local states offline, actual epoch absent; binding must add
        # exactly one durable metadata key with no logical object/journal mutation.
        bind_policy(old_primary,new_standby)
        after=prefix_read(cluster,PREFIX);require(set(after)==set(before)|{DIGEST},'offline bind changed key inventory by more than one digest')
        require(all(after[k]==v for k,v in before.items()),'offline bind rewrote actual old encrypted key/value/revision')
        rev=digest_key(cluster,new_standby);require(H['durable_mode'](cluster)==mode and owner(cluster) is None,'offline bind changed mode or acquired owner')
        bind_policy(old_primary,new_standby);require(prefix_read(cluster,PREFIX)==after and digest_key(cluster,new_standby)==rev,'offline bind retry was not idempotent')
        # Construct a genuinely different but internally valid local credential
        # policy via the real offline helper, independent scoped datastore auth,
        # exact same cluster/keyring. No malformed token/marker shortcut.
        shared_keys=(new_standby.state/'storage.keys').read_bytes()
        wrong_source=Instance(work/'wrong-source',cluster,ports[4:6],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='wrong-source',keyring=shared_keys);all_instances.append(wrong_source)
        wrong=Instance(work/'wrong-candidate',cluster,ports[6:],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='wrong-candidate',keyring=shared_keys,auth_source=wrong_source.state);all_instances.append(wrong)
        require(not hmac.compare_digest(wrong.token,new_standby.token) and not hmac.compare_digest((wrong.state/'ha-auth.shared').read_bytes(),(new_standby.state/'ha-auth.shared').read_bytes()),'wrong candidate does not have intentionally distinct valid local policy')
        wrong.start();observe_no_claim(wrong,cluster,after,'ha-mismatch-must-not-write')
        # The exact-policy candidate may claim, while the independently valid
        # wrong policy stays live/fenced and cannot read/watch/write.
        start=time.monotonic();new_standby.start();H['await_leader'](new_standby,200);replacement=owner(cluster);require(replacement is not None,'exact policy failed actual owner claim')
        require(get(new_standby,'ha-migration-anchor')==(200,anchor) and get(new_standby,'ha-migration-known')==(200,known),'migration lost old exact object identities')
        require(authenticated_probe(new_standby,wrong.token,'/api/v1/namespaces')[0] in (401,403),'mismatched admin credential accepted by exact active')
        require(authenticated_probe(new_standby,wrong.leader_token,'/leaderz')[0] in (401,403),'mismatched leader credential accepted by exact active')
        status,body,content_length,cache=authenticated_probe(new_standby,new_standby.leader_token,'/leaderz')
        require(status==200 and body==b'ok' and 'no-store' in (cache or ''),'actual exact leader health payload differs')
        health_content_length_2=content_length=='2'
        code,new=create(new_standby,'ha-migration-after-bind');require(code==201 and new is not None,'exact policy replacement write failed')
        lost,duplicates=H['verified_acknowledgements'](new_standby,anchor,[known,new]);require(lost==0 and duplicates==0,'migration old/new watch history lost/duplicated')
        require(H['native_leader'](wrong.req('GET','/leaderz',leader_probe=True),503) and H['native_fenced'](wrong.req('GET','/api/v1/namespaces')) and H['native_fenced'](wrong.req('GET','/api/v1/namespaces?watch=true&timeoutSeconds=1')),'mismatched policy contender acquired read/watch')
        require(H['native_fenced'](wrong.req('POST','/api/v1/namespaces',H['namespace_body']('ha-mismatch-after-claim'))),'mismatched policy contender acquired write')
        for name in ('ha-unbound-must-not-write','ha-mismatch-must-not-write','ha-mismatch-after-claim'):require(get(new_standby,name)[0]==404,'refused candidate object persisted')
        require(digest_key(cluster,new_standby)==rev and H['durable_mode'](cluster)==mode and owner(cluster)==replacement,'actual policy or owner changed unexpectedly')
        wrong.stop();require(owner(cluster)==replacement,'wrong policy stop revoked exact owner')
        new_standby.stop();require(owner(cluster) is None and digest_key(cluster,new_standby)==rev,'durable auth key did not survive actual lease release')
        return {'status':'passed','scenario':'offline-migration-and-mismatch','layout':layout,'old_real_prefix_without_binding':True,'unbound_candidate_refused':True,'offline_bind_only_one_unleased_key':True,'offline_bind_preserved_complete_remote_vector':True,'idempotent_bind':True,'different_valid_local_policy_refused_without_owner':True,'exact_policy_claimed':True,'old_anchor_and_acknowledged_uid_rv_preserved':True,'journal_events_verified':2,'journal_events_lost':lost,'journal_events_duplicated':duplicates,'mismatch_denied_after_exact_takeover':True,'foreign_policy_credentials_denied_by_active':True,'actual_leader_health_content_length_2':health_content_length_2,'durable_policy_survived_release':True,'runtime_ha_verified':False}
    finally:
        for instance in reversed(all_instances):instance.stop()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2);require(probe.connect_ex(('127.0.0.1',port))!=0,'policy fixture API listener survived cleanup')


def fresh_case(work,cluster,layout):
    ports=E['free_ports'](4);primary=standby=None
    try:
        primary=Instance(work/'fresh-primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=cluster.endpoints[0],account='fresh-primary')
        standby=Instance(work/'fresh-standby',cluster,ports[2:],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='fresh-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state)
        primary.start();H['await_leader'](primary,200);require(owner(cluster) is not None,'fresh actual owner missing')
        mode_rev=H['durable_mode'](cluster);digest_rev=digest_key(cluster,primary)
        initial_key=PREFIX+(b'records-v1/format' if layout=='records-v1' else b'snapshot')
        kvs=cluster.transport(0,'range',E['read'](initial_key)).get('kvs',[])
        require(len(kvs)==1 and int(kvs[0]['create_revision'])==mode_rev==digest_rev,'fresh policy/mode not in same real initial storage CAS')
        primary.stop();require(owner(cluster) is None and digest_key(cluster,primary)==digest_rev,'fresh policy did not survive actual lease release')
        standby.start();H['await_leader'](standby,200);require(owner(cluster) is not None and digest_key(cluster,standby)==digest_rev,'fresh exact standby did not claim same durable policy')
        code,value=create(standby,'ha-fresh-policy-proof');require(code==201 and get(standby,'ha-fresh-policy-proof')==(200,value),'fresh exact policy write/read failed')
        return {'status':'passed','scenario':'fresh-initial-binding','layout':layout,'initial_policy_mode_storage_same_actual_transaction':True,'durable_policy_nonleased':True,'exact_policy_standby_claimed_and_wrote':True,'runtime_ha_verified':False}
    finally:
        if primary:primary.stop()
        if standby:standby.stop()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2);require(probe.connect_ex(('127.0.0.1',port))!=0,'fresh fixture API listener survived cleanup')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--old-root',type=Path);p.add_argument('--layout',choices=('records-v1','snapshot-v2','both'),default='both');p.add_argument('--scenario',choices=('fresh','migration','both'),default='both');args=p.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse dedicated runtime')
    old_root=None;OLD=None
    if args.scenario in ('migration','both'):
        require(args.old_root is not None,'migration requires separate verified old HA checkout/artifact')
        old_root=args.old_root.resolve();require(old_root!=ROOT and (old_root/'bin/bloodk8s').is_file() and (old_root/'tests/ha-api-failover-live.py').is_file(),'separate verified old HA checkout/artifact required')
        OLD=runpy.run_path(str(old_root/'tests/ha-api-failover-live.py'))
    os.umask(0o077);base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-test-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    layouts=('records-v1','snapshot-v2') if args.layout=='both' else (args.layout,)
    cases=('fresh','migration') if args.scenario=='both' else (args.scenario,)
    for layout in layouts:
        for scenario in cases:
            with tempfile.TemporaryDirectory(prefix='ha-policy-binding-',dir=base) as tmp:
                work=Path(tmp);cluster=Cluster(work)
                try:
                    for i in range(3):cluster.start(i)
                    cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster)
                    roles=('native-writer','fresh-primary','fresh-standby') if scenario=='fresh' else ('native-writer','old-primary','old-standby','wrong-source','wrong-candidate')
                    cluster.accounts=rbac['provision'](cluster,{role:PREFIX for role in roles})
                    result=fresh_case(work,cluster,layout) if scenario=='fresh' else case(work,cluster,layout,old_root,OLD)
                    print(json.dumps(result,sort_keys=True),flush=True)
                except Exception as e:
                    print(json.dumps({'status':'failed','layout':layout,'scenario':scenario,'failure_type':type(e).__name__}),flush=True);raise
                finally:cluster.cleanup()


if __name__=='__main__':main()
