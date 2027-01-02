#!/usr/bin/env python3
"""Actual bound mTLS assignment LIST request shapes, not runtime attestation.

Baseline and candidate use the same protected desired reservation fixture.
Complete current LIST must expose only its own exact projected assignments.
Bound etcd, real TLS authorization, no actual CRI or mesh ACK. Measure only
exact gateway intervals with no unrelated mutation or owner change.
"""
import argparse
import base64
import http.client
import json
import os
import re
from pathlib import Path
import runpy
import secrets
import ssl
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
P=runpy.run_path(str(ROOT/'tests/ha-worker-private-profile.py'))
H=P['H'];N=P['N'];E=P['E'];prefix=P['PREFIX']
Instance,Cluster,rbac,private=P['Instance'],P['Cluster'],P['rbac'],P['private']
require=P['require']


def case(work,cluster,layout,legacy):
    primary=peer=None
    samples=[];expiry_evidence={};owner_loss_evidence={};read_timeouts=0
    expected=['full_reads']*(4 if legacy else 2)
    negative=['full_reads']*(3 if legacy else 2)
    try:
        ports=E['free_ports'](4)
        policy={'health_bootstrap':True,'remote_scheduling':False}
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,
                         endpoint=cluster.endpoints[0],account='ha-primary',runtime_policy=policy)
        peer=Instance(work/'offline-peer',cluster,ports[2:],initialize=False,layout=layout,
                      endpoint=cluster.endpoints[1],account='ha-standby',
                      keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,runtime_policy=policy)
        wrapper,trace=P['gateway_trace'](work)
        arm=work/'list-expiry-arm.json';receipt=work/'list-expiry-receipt.json'
        race_arm=work/'owner-loss-arm.json';race_gate=work/'owner-loss-gate.json';race_release=work/'owner-loss-release';race_call=work/'owner-loss-call.json'
        if not legacy:
            # Hold only the actual successful final full-read reply, after
            # its exact matching observed gateway sequence and before its
            # unmodified bytes return. This is disposable fixture timing,
            # not fake success/authority or a product timeout change.
            raw=wrapper.read_text()
            needle='sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)'
            require(raw.count(needle)==1,'gateway wrapper insertion changed')
            fault=rf"""
from pathlib import Path
arm=Path({str(arm)!r});receipt=Path({str(receipt)!r})
if arm.exists() and result.returncode==0 and op=='txn':
    control=json.loads(arm.read_bytes())
    def full(x):
        return (x['gateway_rc']==0 and x['operation']=='txn'
                and x['range_ops']==x['success_ops']==control['ranges']
                and not x['compare'] and not x['put_ops'] and not x['delete_ops'])
    recent=[json.loads(line) for line in Path({str(trace)!r}).read_bytes().splitlines()[-2:]]
    import re
    log=Path({str(primary.work/'server.log')!r}).read_text(errors='replace')
    active=re.findall(r'Assignment LIST fixture (begin|end) id=(\d+) atNs=(\d+)',log)
    current_begin=int(active[-1][2]) if active and active[-1][0]=='begin' else 0
    if len(recent)==2 and current_begin>=control['arm_ns'] and recent[0]['start_ns']>=current_begin and all(full(x) for x in recent) and json.loads(result.stdout).get('succeeded') is True:
        before=time.time();target=control['expiry']+.1
        if 0<target-before<=3.0 and before<control['expiry']:
            arm.unlink();time.sleep(max(0,target-time.time()))
            evidence={{'actualFinalFullReadSucceeded':True,'proofBeforeExpiry':before<control['expiry'],'returnedAfterExpiry':time.time()>=control['expiry'],'delayMs':round((time.time()-before)*1000,3),'firstNs':recent[0]['start_ns'],'finalNs':row['end_ns'],'returnNs':time.monotonic_ns()}}
            fd=os.open(str(receipt),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            try:os.write(fd,json.dumps(evidence).encode())
            finally:os.close(fd)
"""
            raw=raw.replace(needle,fault+'\n'+needle)
            # Separate real lease-loss fault *before* the candidate
            # handler's final full read. The prior actual outer read has
            # already returned; hold the next read before executing it.
            before_call='result=subprocess.run('
            require(raw.count(before_call)==1,'gateway pre-read insertion changed')
            race=rf"""
from pathlib import Path
race_arm=Path({str(race_arm)!r});race_gate=Path({str(race_gate)!r});race_release=Path({str(race_release)!r});race_call=Path({str(race_call)!r})
if race_arm.exists() and op=='txn':
    control=json.loads(race_arm.read_bytes())
    ops_now=request.get('success',[])
    is_full=(len(ops_now)==control['ranges'] and all('request_range' in x for x in ops_now) and not request.get('compare'))
    history_path=Path({str(trace)!r})
    history=[json.loads(x) for x in history_path.read_bytes().splitlines()[-1:]] if history_path.exists() else []
    import re
    log=Path({str(primary.work/'server.log')!r}).read_text(errors='replace')
    active=re.findall(r'Assignment LIST fixture (begin|end) id=(\d+) atNs=(\d+)',log)
    current_begin=int(active[-1][2]) if active and active[-1][0]=='begin' else 0
    if is_full and history:
        prior=history[0]
        prior_full=(prior['gateway_rc']==0 and prior['operation']=='txn' and prior['range_ops']==prior['success_ops']==control['ranges'] and not prior['compare'] and not prior['put_ops'] and not prior['delete_ops'])
        if prior_full and control['arm_ns']<=current_begin<=prior['start_ns']<=prior['end_ns']<=start:
            race_arm.unlink()
            def publish(path,value):
                tmp=path.with_suffix('.tmp')
                fd=os.open(str(tmp),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                try:os.write(fd,json.dumps(value).encode());os.fsync(fd)
                finally:os.close(fd)
                os.replace(tmp,path)
            publish(race_gate,{{'outerStartNs':prior['start_ns'],'outerEndNs':prior['end_ns'],'handlerStartNs':start}})
            until=time.monotonic()+2.5
            while not race_release.exists() and time.monotonic()<until:time.sleep(.02)
            publish(race_call,{{'released':race_release.exists(),'actualCallStartNs':time.monotonic_ns()}})
"""
            wrapper.write_text(raw.replace(before_call,race+'\n'+before_call))
        config=primary.state/'etcd.config.json';cfg=json.loads(config.read_bytes());cfg['gateway']=str(wrapper)
        private(config,json.dumps(cfg).encode())
        ca=work/'node-ca';N['make_ca'](ca)
        pair=N['cert'](ca,work,'worker-a','worker-a')
        wrong=N['cert'](ca,work,'wrong-cert','worker-a')
        N['run']('python3',ROOT/'scripts/node-transport.py','--state-dir',primary.state,'--ca',ca.with_suffix('.crt'),env=primary.env)
        contexts={'admin':primary.context}
        for label,files in (('worker',pair),('wrong',wrong)):
            ctx=ssl.create_default_context(cafile=primary.state/'api.crt');ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(*map(str,files));contexts[label]=ctx

        def request(method,path,body=None,who='worker'):
            headers={'Accept':'application/json'}
            if who=='admin':headers['Authorization']='Bearer '+primary.token
            if body is not None:headers['Content-Type']='application/json'
            conn=http.client.HTTPSConnection('127.0.0.1',primary.tls_port,context=contexts[who],timeout=5 if who!='admin' else 25)
            try:
                conn.request(method,path,json.dumps(body,separators=(',',':')) if body is not None else None,headers)
                result=conn.getresponse();raw=result.read(1048577)
                require(len(raw)<=1048576,'oversized actual private response')
                return result.status,json.loads(raw) if raw.startswith(b'{') else None
            except (OSError,http.client.HTTPException):return 0,None
            finally:conn.close()

        def expect(codes,method,path,body=None,who='worker'):
            status,v=request(method,path,body,who)
            require(status in codes,f'actual {method} assignment fixture HTTP {status}, expected {codes}')
            return v

        def exact_denial(path,who='worker'):
            nonlocal read_timeouts
            # A lost read is not a denial. Recheck idempotent GET only,
            # keep the native per-request deadline unchanged and never
            # accept a positive or any partial projection.
            for _ in range(3):
                status,value=request('GET',path,who=who)
                if status in (401,403):
                    require(not isinstance(value,dict) or 'items' not in value,'denial carried assignment rows')
                    return status
                require(status in (0,503),'unauthorized LIST returned unexpected result')
                read_timeouts+=1;time.sleep(.3)
            raise AssertionError('actual explicit assignment denial not observed')

        primary.start();H['await_leader'](primary,200)
        original_owner=H['owner'](cluster);require(original_owner is not None,'actual owner missing')
        root='/internal/v1/nodes/worker-a';enrollment='/internal/v1/node-enrollments/worker-a'
        record=expect((201,),'POST',enrollment,{'fingerprint':N['fingerprint'](pair),'transportIPv4':'192.168.1.2','transportPublicKey':base64.b64encode(bytes([1])*32).decode(),'transportPort':51820},'admin')
        identity=expect((200,),'POST',root+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':record['spec']['generation']})
        epoch=identity['epoch'];seq=identity['sequence'];last=0.;last_server=0
        base=root+'/session/'+epoch;path=base+'/workloads'
        obs={'runtimeReady':False,'networkReady':False,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}

        def beat():
            nonlocal seq,last,last_server
            target=seq+1
            code,result=request('POST',root+'/heartbeat',{'epoch':epoch,'sequence':target,'observed':obs})
            if code!=200:
                require(code in (0,409,503),'actual heartbeat rejected')
                # Resolve only from exact authoritative same-session GET.
                # Never retry a mutation with unresolved outcome.
                for _ in range(3):
                    code,result=request('GET',root+'/session')
                    if code==200:break
                    require(code in (0,503),'session recovery refused')
                    time.sleep(.3)
                require(code==200 and result['sequence'] in (seq,target),'actual heartbeat outcome unresolved')
            require(result['epoch']==epoch,'session changed')
            if result['sequence']==target:
                last=time.monotonic();last_server=result['lastHeartbeatUnixSeconds']
            seq=result['sequence']
        def fresh_beat():
            old=seq;beat();require(seq==old+1,'actual fresh heartbeat required')
        fresh_beat()
        limit=time.monotonic()+70;plan=None
        while time.monotonic()<limit:
            if time.monotonic()-last>10:fresh_beat()
            code,value=request('GET',base+'/mesh-plan')
            if code==200:plan=value;break
            require(code in (0,403,409,503),'mesh allocation unexpected status')
            time.sleep(.3)
        require(plan is not None and plan['ackSequence']==0,'actual mesh assignment/no ACK missing')
        node_uid=plan['nodeUID'];health_path=f'/api/v1/namespaces/kube-system/pods/bloodk8s-health-{node_uid}'
        expect((404,),'GET',health_path,who='admin')
        probe=None
        def exact_list(value,nonempty):
            if not isinstance(value,dict) or set(value)!={'apiVersion','kind','metadata','items'} or value['apiVersion']!='internal.bloodk8s.io/v1' or value['kind']!='AssignedWorkloadList':
                return False
            rv=value['metadata'].get('resourceVersion')
            if not isinstance(rv,str) or not rv.isdecimal() or int(rv)<=0 or not isinstance(value['items'],list):return False
            if not nonempty:return value['items']==[]
            if len(value['items'])!=1:return False
            row=value['items'][0];m=probe['metadata']
            return (row['metadata']=={'name':m['name'],'namespace':'kube-system','uid':m['uid'],'resourceVersion':m['resourceVersion']} and
                    row['binding']=={'nodeName':'worker-a','nodeUID':node_uid,'epoch':epoch} and
                    row['containers']==[{'name':'main'}] and row['desiredState']=='Assigned' and
                    row['runtimeSpecAvailable'] is True and row['reportSequence']==0 and
                    'spec' not in row and 'status' not in row and 'annotations' not in row)
        def native_interval(client_start,client_end,status):
            log=(primary.work/'server.log').read_text(errors='replace')
            starts=[(int(i),int(at)) for i,at in re.findall(r'Assignment LIST fixture begin id=(\d+) atNs=(\d+)',log)
                    if client_start<=int(at)<=client_end]
            ends=[(int(i),int(at),int(code)) for i,at,code in re.findall(r'Assignment LIST fixture end id=(\d+) atNs=(\d+) status=(\d+)',log)
                  if client_start<=int(at)<=client_end]
            if len(starts)!=1 or len(ends)!=1:return None
            ident,begin=starts[0];end_id,end,code=ends[0]
            if ident!=end_id or code!=status or not client_start<=begin<=end<=client_end:return None
            return begin,end
        def traced_interval(client_start,client_end,status):
            interval=native_interval(client_start,client_end,status)
            if interval is None:return None,[]
            begin,end=interval
            rows=[x for x in P['P']['rows'](trace) if begin<=x['start_ns'] and x['end_ns']<=end]
            # A partial overlapping operation would contradict the serial
            # marker boundary. Never count or qualify an ambiguous read.
            overlap=[x for x in P['P']['rows'](trace) if x['start_ns']<end and x['end_ns']>begin]
            if rows!=overlap:return None,[]
            return interval,rows
        def measure(kind,target,shape,check):
            for _ in range(16):
                if time.monotonic()-last>10:fresh_beat()
                before=H['prefix_read'](cluster,prefix);owner=H['owner'](cluster)
                t0=time.monotonic_ns();status,value=request('GET',target);t1=time.monotonic_ns()
                interval,traced=traced_interval(t0,t1,status)
                order=[P['classify'](x,layout,True) for x in traced]
                after=H['prefix_read'](cluster,prefix);owner_after=H['owner'](cluster)
                ok=check(status,value)
                unchanged=before==after and owner==owner_after==original_owner
                exact=ok and unchanged and interval is not None and order==shape
                samples.append({'kind':kind,'status':status,'elapsedMs':round((t1-t0)/1e6,3),'gatewayOrder':order,
                                'exactResponse':ok,'noDurableMutationOrOwnerChange':unchanged,'exactOrderedShape':exact,
                                'nativeMarkerUniqueAndContained':interval is not None,'nativeHandlerMs':round((interval[1]-interval[0])/1e6,3) if interval else None})
                if exact:return value
                require(status in (0,200,403,503),'unexpected actual LIST status')
                if status==200:require(ok,'actual LIST projection leaked or changed')
                time.sleep(.25)
            raise AssertionError(f'no exact actual {kind} interval observed')
        measure('empty',path,expected,lambda code,value:code==200 and exact_list(value,False))
        obs['runtimeReady']=obs['networkReady']=True;fresh_beat()
        until=time.monotonic()+70
        while time.monotonic()<until:
            if time.monotonic()-last>10:fresh_beat()
            code,value=request('GET',health_path,who='admin')
            if code==200:probe=value;break
            require(code in (0,404,503),'desired reservation unexpected status')
            time.sleep(.25)
        require(probe is not None and probe['status']=={'phase':'Pending'},'genuine desired-only health reservation unavailable')
        measure('nonempty',path,expected,lambda code,value:code==200 and exact_list(value,True))
        wrong_epoch=path.replace(epoch,'f'*64 if epoch!='f'*64 else 'e'*64)
        measure('wrong-epoch',wrong_epoch,negative,lambda code,value:code==403 and isinstance(value,dict) and 'items' not in value)
        exact_denial(path,who='wrong')
        exact_denial(path,who='admin')
        exact_denial(path.replace('/worker-a/','/worker-other/'))
        # Exact private auth may refuse a query before the handler sees
        # it (actual baseline403), or the handler can return400. Require
        # explicit denial and never accept a projection with malformed input.
        for badpath,body in ((path+'?extra=1',None),(path,{'unused':True})):
            code,value=request('GET',badpath,body)
            require(code in (400,403) and (not isinstance(value,dict) or 'items' not in value),
                    'malformed assignment LIST did not fail closed')
        # This is still a desired-only reservation; no actual ACK was sent.
        meta=probe['metadata']
        runtime=f"{path}/kube-system/{meta['name']}/runtime-spec/{meta['uid']}/{meta['resourceVersion']}"
        expect((403,),'GET',runtime)
        if not legacy:
            # Exact candidate final actual read crosses *real* heartbeat
            # expiry during delivery. Require explicit 403, never HTTP0.
            qualified=False
            for attempt in range(3):
                fresh_beat();expiry=last_server+31
                time.sleep(max(0,expiry-time.time()-3.5))
                arm.unlink(missing_ok=True);receipt.unlink(missing_ok=True)
                control={'expiry':expiry,'arm_ns':time.monotonic_ns(),'ranges':(8 if layout=='records-v1' else 5)+1}
                private(arm,json.dumps(control).encode())
                before=time.monotonic_ns();code,value=request('GET',path);after=time.monotonic_ns()
                arm.unlink(missing_ok=True)
                actual=json.loads(receipt.read_bytes()) if receipt.exists() else {}
                interval,traced=traced_interval(before,after,code)
                exact=(code==403 and isinstance(value,dict) and 'items' not in value and interval is not None and
                       [P['classify'](x,layout,True) for x in traced]==['full_reads','full_reads'] and
                       actual.get('actualFinalFullReadSucceeded') and actual.get('proofBeforeExpiry') and actual.get('returnedAfterExpiry') and
                       interval[0]<=actual.get('firstNs',0)<=actual.get('finalNs',0)<=actual.get('returnNs',0)<=interval[1])
                expiry_evidence={'attempt':attempt+1,'httpStatus':code,'proof':actual,'qualified':bool(exact)}
                require(not(code==200 and actual.get('returnedAfterExpiry')),'stale assignment LIST returned after real heartbeat expiry')
                if exact:qualified=True;break
            require(qualified,'no exact real final full-read plus expiry refusal interval')
        else:
            fresh_beat();time.sleep(max(0,last_server+31-time.time()))
        exact_denial(path)
        fresh_beat()
        recovered=expect((200,),'GET',path);require(exact_list(recovered,True),'fresh own LIST did not recover exact identity')
        expect((200,),'DELETE',enrollment,who='admin')
        exact_denial(path);require(H['owner'](cluster)==original_owner,'unexpected owner change')
        final=expect((200,),'GET',health_path,who='admin')
        require(final['metadata']['uid']==meta['uid'] and final['metadata']['resourceVersion']==meta['resourceVersion'] and final['status']=={'phase':'Pending'},'revoked desired reservation changed')
        if not legacy:
            # Separate authenticated live identity after the earlier
            # enrollment is revoked. No runtime or ACK; prove a real
            # lease loss after the outer read but before the handler
            # observation cannot disclose any assignment rows.
            race_cert=N['cert'](ca,work,'worker-b','worker-b')
            race_context=ssl.create_default_context(cafile=primary.state/'api.crt')
            race_context.minimum_version=ssl.TLSVersion.TLSv1_3
            race_context.load_cert_chain(*map(str,race_cert));contexts['race']=race_context
            race_root='/internal/v1/nodes/worker-b'
            race_enroll=expect((201,),'POST','/internal/v1/node-enrollments/worker-b',
                {'fingerprint':N['fingerprint'](race_cert),'transportIPv4':'192.168.1.3',
                 'transportPublicKey':base64.b64encode(bytes([2])*32).decode(),'transportPort':51820},'admin')
            race_identity=expect((200,),'POST',race_root+'/register',
                {'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':race_enroll['spec']['generation']},'race')
            race_epoch=race_identity['epoch'];race_seq=race_identity['sequence']
            race_obs={'runtimeReady':False,'networkReady':False,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}
            def race_beat():
                nonlocal race_seq
                next_seq=race_seq+1
                code,result=request('POST',race_root+'/heartbeat',{'epoch':race_epoch,'sequence':next_seq,'observed':race_obs},'race')
                if code!=200:
                    require(code in (0,409,503),'race heartbeat rejected')
                    code,result=request('GET',race_root+'/session',who='race')
                require(code==200 and result['sequence']==next_seq and result['epoch']==race_epoch,'race heartbeat outcome unresolved')
                race_seq=next_seq
            race_beat();race_base=race_root+'/session/'+race_epoch;race_path=race_base+'/workloads'
            until=time.monotonic()+70;last_race_beat=time.monotonic()
            while time.monotonic()<until:
                if time.monotonic()-last_race_beat>10:race_beat();last_race_beat=time.monotonic()
                code,value=request('GET',race_path,who='race')
                if code==200:
                    require(exact_list(value,False),'race identity expected actual empty complete LIST')
                    break
                require(code in (0,403,503),'race identity LIST unexpected status')
                time.sleep(.25)
            else:raise AssertionError('race identity never obtained authoritative LIST')
            race_beat()
            require(H['owner'](cluster)==original_owner,'owner changed before controlled race')
            race_result={}
            def in_flight():
                started=time.monotonic_ns()
                private(race_arm,json.dumps({'arm_ns':started,'ranges':(8 if layout=='records-v1' else 5)+1}).encode())
                code,value=request('GET',race_path,who='race')
                race_result.update(startNs=started,endNs=time.monotonic_ns(),status=code,value=value)
            thread=threading.Thread(target=in_flight);thread.start()
            try:
                until=time.monotonic()+3
                while not race_gate.exists() and thread.is_alive() and time.monotonic()<until:time.sleep(.02)
                require(race_gate.exists(),'actual outer read / handler read interposition not reached')
                gate=json.loads(race_gate.read_bytes())
                # Revoke the current *actual* leader lease as the same
                # independently provisioned scoped etcd writer account.
                rbac['invoke'](cluster,cluster.accounts,0,'lease-revoke',{'ID':original_owner[1]},auth='ha-primary')
                require(H['owner'](cluster) is None,'actual owner lease revoke not observed')
                revoked_at=time.monotonic_ns()
            finally:
                race_release.touch(exist_ok=True)
                thread.join(timeout=8)
            require(not thread.is_alive(),'actual in-flight LIST did not complete')
            status=race_result.get('status');value=race_result.get('value')
            interval,traces=traced_interval(race_result['startNs'],race_result['endNs'],status)
            order=[P['classify'](x,layout,True) for x in traces]
            call=json.loads(race_call.read_bytes()) if race_call.exists() else {}
            exact=(interval is not None and len(traces)==2 and order==['full_reads','full_reads'] and
                   traces[0]['start_ns']==gate['outerStartNs'] and traces[0]['end_ns']==gate['outerEndNs'] and
                   traces[1]['start_ns']==gate['handlerStartNs'] and call.get('released') is True and
                   gate['outerEndNs']<=gate['handlerStartNs']<=revoked_at<=call.get('actualCallStartNs',0)<=traces[1]['end_ns'])
            # Outer credential rejection would be401. Exact 403/503
            # after two actual reads demonstrates the outer auth was
            # passed but handler authority was unavailable, not a
            # positive result merely discarded by the test.
            require(exact and status in (403,503) and isinstance(value,dict) and 'items' not in value,
                    'actual owner loss before handler observation not explicitly denied')
            owner_loss_evidence={'qualified':True,'actualLeaseRevoked':True,'actualOuterReadSucceeded':True,
                'leaseRevokedBeforeHandlerReadExecuted':True,'httpStatus':status,'gatewayOrder':order}
        print(json.dumps({'layout':layout,'variant':'baseline' if legacy else 'candidate','actualBoundHA':True,'runtimeAttestation':False,
                          'actualACK':False,'fixtureOnlyNativeRequestMarkers':True,'expectedPositiveFullReads':len(expected),'exactEmptyAndNonempty':True,
                          'realWrongIdentityEpochAndRevokeDenials':True,'freshnessRecovery':True,
                          'idempotentDenialReadTimeouts':read_timeouts,'expiryProof':expiry_evidence,'ownerLossProof':owner_loss_evidence,'samples':samples},sort_keys=True),flush=True)
    except BaseException:
        print(json.dumps({'layout':layout,'variant':'baseline' if legacy else 'candidate','status':'failed',
                          'runtimeAttestation':False,'idempotentDenialReadTimeouts':read_timeouts,'expiryProof':expiry_evidence,'ownerLossProof':owner_loss_evidence,'samples':samples},sort_keys=True),flush=True)
        raise
    finally:
        if primary:primary.stop()
        if peer:peer.stop()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--layout',choices=('records-v1','snapshot-v2'),required=True)
    parser.add_argument('--variant',choices=('baseline','candidate'),required=True)
    args=parser.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock')
    require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    os.umask(0o077)
    base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-assignment-list-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-assignment-list-',dir=base) as temp:
        work=Path(temp);(work/'etcd').mkdir(mode=0o700);cluster=Cluster(work/'etcd')
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster)
            cluster.accounts=rbac['provision'](cluster,{'native-writer':prefix,'ha-primary':prefix,'ha-standby':prefix})
            case(work,cluster,args.layout,args.variant=='baseline')
        finally:cluster.cleanup()


if __name__=='__main__':main()
