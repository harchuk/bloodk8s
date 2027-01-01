#!/usr/bin/env python3
"""Real encrypted records-v1 CAS commits, one gateway ACK lost, HA takeover.

No mocked store, no deliberate process kill: the old active must fence its
ambiguous pending commit and stop renewing the actual etcd writer lease.
"""
import base64
import json
import os
from pathlib import Path
import runpy
import socket
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
Instance,Cluster,rbac=H['Instance'],H['Cluster'],H['rbac']
require,private,owner,durable_mode=H['require'],H['private'],H['owner'],H['durable_mode']
create,get,native_fenced,native_leader=H['create'],H['get'],H['native_fenced'],H['native_leader']
verified=H['verified_acknowledgements'];E=H['E'];prefix_read=H['prefix_read'];PREFIX=H['PREFIX']
TARGET='ha-ambiguous-committed'
RECORDS=PREFIX+b'records-v1/'


def key_component(value):return base64.urlsafe_b64encode(value.encode()).rstrip(b'=')
TARGET_KEY=RECORDS+b'objects/'+key_component('namespaces')+b'//'+key_component(TARGET)


def gateway_wrapper(work):
    wrapper=work/'drop-ack.py';trigger=work/'arm-drop-ack';evidence=work/'committed-ack-evidence.json'
    # Calls the exact existing genuine etcd adapter, dropping output only after
    # a successful real txn includes the exact encrypted synthetic object and
    # logical journal/revision writes. No plaintext ciphertext inspection.
    wrapper.write_text(f'''
import base64,json,os,pathlib,subprocess,sys,time
raw=sys.stdin.buffer.read()
result=subprocess.run([sys.executable,{str(ROOT/'adapter/etcd/gateway.py')!r},*sys.argv[1:]],input=raw,capture_output=True)
trigger=pathlib.Path({str(trigger)!r})
if result.returncode==0 and trigger.exists() and sys.argv[-2]=='txn':
    request=json.loads(raw);response=json.loads(result.stdout)
    puts={{base64.b64decode(v['request_put']['key']):v['request_put'] for v in request.get('success',[]) if 'request_put' in v}}
    key={TARGET_KEY!r}; prefix={RECORDS!r}
    if key in puts and response.get('succeeded') is True:
        journal=[k for k in puts if k.startswith(prefix+b'journal/')]
        revision=base64.b64decode(puts[prefix+b'revision']['value']).decode()
        assert len(journal)==1 and int(journal[0].rsplit(b'/',1)[1])==int(revision)
        event={{'actual_etcd_txn_revision':int(response['header']['revision']),'logical_revision':int(revision),'observed_committed_ns':time.monotonic_ns()}}
        fd=os.open({str(evidence)!r},os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:
            json.dump(event,f);f.flush();os.fsync(f.fileno())
        trigger.unlink()
        # Simulate a real gateway response lost, not a false transaction result.
        sys.exit(1)
sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
''')
    wrapper.chmod(0o700)
    return wrapper,trigger,evidence


def run_case(work,cluster):
    primary=standby=None;ports=E['free_ports'](4)
    wrapper,trigger,evidence=gateway_wrapper(work)
    try:
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout='records-v1',endpoint=cluster.endpoints[0],account='ha-primary')
        config_path=primary.state/'etcd.config.json';config=json.loads(config_path.read_bytes());config['gateway']=str(wrapper);private(config_path,json.dumps(config).encode())
        standby=Instance(work/'standby',cluster,ports[2:],initialize=False,layout='records-v1',endpoint=cluster.endpoints[0],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state)
        primary.start();H['await_leader'](primary,200);first=owner(cluster);marker=durable_mode(cluster);require(first is not None and int(first[1])!=0,'primary lease missing')
        standby.start();H['await_leader'](standby,503);require(owner(cluster)==first,'standby preempted owner')
        code,anchor=create(primary,'ha-ack-anchor');require(code==201,'anchor create failed')
        known=[]
        for i in range(3):
            code,item=create(primary,f'ha-known-{i}');require(code==201 and item is not None,'known acknowledged write failed');known.append(item)
        require(owner(cluster)==first and not evidence.exists() and TARGET_KEY not in prefix_read(cluster,RECORDS),'target/owner state changed before injection')
        private(trigger,b'armed')
        code,ack=create(primary,TARGET);require(code==503 and ack is None,'client received success instead of ambiguous commit error')
        require(evidence.exists() and not trigger.exists() and (primary.state/'etcd.pending').exists(),'actual lost ACK/pending fence not observed')
        witness=json.loads(evidence.read_bytes());rv=str(witness['logical_revision']);txn_rev=witness['actual_etcd_txn_revision'];journal_key=RECORDS+b'journal/'+rv.zfill(20).encode()
        durable=prefix_read(cluster,RECORDS)
        require(TARGET_KEY in durable and journal_key in durable,'actual committed object/journal key missing')
        require(durable[TARGET_KEY][1]==durable[journal_key][1]==txn_rev,'object and journal are not from observed real successful CAS revision')
        for key in (TARGET_KEY,journal_key):require(json.loads(durable[key][0])['format']=='bloodk8s-aead-v1','actual durable value not encrypted')
        # The ambiguous ACK is not RPO loss: old active must fence, and
        # candidate must acquire only after actual lease expiry.
        require(primary.req('GET','/livez',authenticated=False)[0]==200,'old active died instead of observable fence')
        require(native_fenced(primary.req('POST','/api/v1/namespaces',H['namespace_body']('ha-pending-must-not-write')),during_transition=True),'pending old writer did not deny mutation')
        fault=witness['observed_committed_ns']/1e9;deadline=fault+H['MAX_RTO'];leader_ms=None;replacement=None;attempts=[];unacknowledged=[]
        while time.monotonic()<deadline:
            if native_leader(standby.req('GET','/leaderz',leader_probe=True,timeout=3),200):
                if leader_ms is None:leader_ms=(time.monotonic()-fault)*1000
                name=f'ha-replacement-after-ack-loss-{len(attempts)}';code,replacement=create(standby,name);attempts.append(code)
                if code==201:break
                unacknowledged.append(name)
            time.sleep(.2)
        require(replacement is not None and code==201,'replacement did not acknowledge write after actual lost ACK')
        rto_ms=(time.monotonic()-fault)*1000;require(rto_ms<=H['MAX_RTO']*1000,'replacement exceeded RTO bound')
        new=owner(cluster);require(new is not None and new!=first and durable_mode(cluster)==marker,'replacement epoch/mode not observed')
        code,item=get(standby,TARGET);require(code==200 and item is not None and item['rv']==rv,'ambiguous committed object identity/logical revision lost')
        require(get(standby,'ha-ack-anchor')==(200,anchor),'acknowledged anchor UID/RV lost')
        require(get(standby,'ha-pending-must-not-write')[0]==404,'pending stale writer mutated durable state')
        # Retry same Kubernetes object name: must return conflict, not repeat
        # the logical operation or allocate a different UID/RV.
        require(create(standby,TARGET)[0]==409,'same-name retry after ambiguous ACK was not conflicted')
        require(get(standby,TARGET)==(200,item),'retry changed actual committed resource identity')
        after=prefix_read(cluster,RECORDS);require(after[TARGET_KEY]==durable[TARGET_KEY] and after[journal_key]==durable[journal_key],'retry rewrote actual object/journal record')
        lost,dups=verified(standby,anchor,known+[item,replacement]);require(lost==0 and dups==0,'acknowledged or ambiguous journal identity lost/duplicated')
        uncertain_committed=0
        for name in unacknowledged:
            observed,_=get(standby,name);require(observed in (200,404),'cannot resolve replacement uncertain mutation');uncertain_committed+=int(observed==200)
        H['await_leader'](primary,503)
        require(primary.req('GET','/livez',authenticated=False)[0]==200 and native_fenced(primary.req('GET','/api/v1/namespaces/ha-ack-anchor')),'old writer not live-fenced after ambiguous ACK')
        require(native_fenced(primary.req('GET','/api/v1/namespaces?watch=true&timeoutSeconds=1')),'old pending writer accepted watch')
        require((primary.state/'etcd.pending').exists(),'old pending fence vanished before restart')
        primary.stop();require(owner(cluster)==new,'pending stale supervisor revoked replacement lease')
        primary.start();H['await_leader'](primary,503);require(native_fenced(primary.req('POST','/api/v1/namespaces',H['namespace_body']('ha-pending-restart-must-not-write'))),'pending former active restart regained write authority')
        require((primary.state/'etcd.pending').exists(),'pending marker vanished on stale restart')
        require(owner(cluster)==new and get(standby,'ha-pending-restart-must-not-write')[0]==404,'stale restart altered owner/data')
        return {'status':'passed','layout':'records-v1','mode':'real-committed-gateway-ack-loss','backend_object_and_journal_same_actual_txn_revision':True,'client_ack_lost':True,'old_pending_fenced':True,'leader_observed_ms':round(leader_ms,3),'first_acknowledged_new_write_ms':round(rto_ms,3),'acknowledged_writes_verified':len(known)+2,'replacement_post_statuses':attempts,'other_unacknowledged_replacement_writes':len(unacknowledged),'other_unacknowledged_replacement_committed':uncertain_committed,'acknowledged_writes_lost':0,'ambiguous_committed_objects_verified':1,'duplicate_ack_events':dups,'same_name_retry_conflict':True,'old_pending_restart_denied':True,'actual_owner_changed':True,'runtime_ha_verified':False}
    finally:
        if primary:primary.stop()
        if standby:standby.stop()
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.2);require(probe.connect_ex(('127.0.0.1',port))!=0,'ambiguous fixture API listener survived cleanup')


def main():
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse dedicated runtime')
    os.umask(0o077);base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-test-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-ambiguous-ack-',dir=base) as tmp:
        work=Path(tmp);cluster=Cluster(work)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':PREFIX,'ha-primary':PREFIX,'ha-standby':PREFIX})
            print(json.dumps(run_case(work,cluster),sort_keys=True),flush=True)
        except Exception as e:
            print(json.dumps({'status':'failed','mode':'real-committed-gateway-ack-loss','failure_type':type(e).__name__}),flush=True);raise
        finally:cluster.cleanup()


if __name__=='__main__':main()
