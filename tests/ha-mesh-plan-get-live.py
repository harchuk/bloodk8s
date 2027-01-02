#!/usr/bin/env python3
"""Actual bound HA mesh-plan GET qualification; no CRI or ACK fabrication.

One actual enrolled identity and controller-generated mesh plan, encrypted
three-member etcd, actual signed mTLS. Negative and positive GET exact
ordered gateway intervals, no durable cluster mutation, final real owner
renewal retained only for positive. A one-shot fixture delays the *actual*
successful final comparison just across real earliest heartbeat expiry and
requires explicit 503, then current heartbeat recovers. No runtime Ready.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import ssl
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
P=runpy.run_path(str(ROOT/'tests/ha-worker-private-profile.py'))
H=P['H'];N=P['N'];E=P['E'];prefix=P['PREFIX']
Instance,Cluster,rbac,private=P['Instance'],P['Cluster'],P['rbac'],P['private']
require=P['require']

def case(work,cluster,layout,legacy=False):
    primary=peer=None
    samples=[];expiry_evidence={}
    renew=['owner_pre_renew','lease_renewals','owner_compares']
    positive_order=['full_reads']+renew+['full_reads','full_reads']+renew if legacy else ['full_reads']*3+renew
    negative_order=['full_reads']+renew+['full_reads','full_reads'] if legacy else ['full_reads','full_reads']
    try:
        ports=E['free_ports'](4)
        policy={'health_bootstrap':True,'remote_scheduling':False}
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=cluster.endpoints[0],account='ha-primary',runtime_policy=policy)
        peer=Instance(work/'offline-peer',cluster,ports[2:],initialize=False,layout=layout,endpoint=cluster.endpoints[1],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,runtime_policy=policy)
        wrapper,trace=P['gateway_trace'](work)
        arm=work/'mesh-expiry-arm.json';receipt=work/'mesh-expiry-receipt.json'
        if not legacy:
            # Inject only into the disposable fixture trace wrapper, after
            # the real gateway call and before returning its unmodified bytes.
            raw=wrapper.read_text();needle='sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)'
            require(raw.count(needle)==1,'gateway wrapper insertion changed')
            fault=f"""
from pathlib import Path
arm=Path({str(arm)!r});receipt=Path({str(receipt)!r})
if arm.exists() and result.returncode==0 and op=='txn' and row.get('bounded_root') is not None:
    control=json.loads(arm.read_bytes())
    def phase(x):
        if x['gateway_rc']!=0:return 'failed'
        if x['operation']=='lease-keepalive':return 'lease_renewals'
        if x['operation']=='txn' and x['range_ops']==x['success_ops']==control['full_ranges'] and not x['compare'] and not x['put_ops'] and not x['delete_ops']:return 'full_reads'
        if x['operation']=='txn' and x['success_ops']==x['range_ops']==1 and x.get('bounded_root')==control['root'] and set(control['authority']).issubset(x['compare']):
            return 'owner_pre_renew' if control['root']+':VERSION:GREATER' in x['compare_results'] else 'owner_compares'
        return 'other'
    recent=[json.loads(line) for line in Path({str(trace)!r}).read_bytes().splitlines()[-len(control['order']):]]
    if recent and recent[0]['start_ns']>=control['arm_ns'] and [phase(x) for x in recent]==control['order'] and json.loads(result.stdout).get('succeeded') is True:
        before=time.time();target=control['until']+.1
        if 0<target-before<=3.0 and before<control['until']:
            arm.unlink();time.sleep(max(0,target-time.time()))
            evidence={{'actualFinalCompareSucceeded':True,'proofBeforeExpiry':before<control['until'],'returnedAfterExpiry':time.time()>=control['until'],'delayMs':round((time.time()-before)*1000,3),'firstNs':recent[0]['start_ns'],'finalNs':row['end_ns'],'returnNs':time.monotonic_ns()}}
            fd=os.open(str(receipt),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            try:os.write(fd,json.dumps(evidence).encode())
            finally:os.close(fd)
"""
            wrapper.write_text(raw.replace(needle,fault+'\n'+needle))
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
                response=conn.getresponse();raw=response.read(1048577)
                require(len(raw)<=1048576,'oversized actual private response')
                return response.status,json.loads(raw) if raw.startswith(b'{') else None
            except (OSError,http.client.HTTPException):return 0,None
            finally:conn.close()
        def expect(codes,method,path,body=None,who='worker'):
            status,v=request(method,path,body,who)
            require(status in codes,f'actual {method} Mesh-plan fixture HTTP {status}, expected {codes}')
            return v
        primary.start();H['await_leader'](primary,200)
        name='/internal/v1/nodes/worker-a';enrollment='/internal/v1/node-enrollments/worker-a'
        record=expect((201,),'POST',enrollment,{'fingerprint':N['fingerprint'](pair),'transportIPv4':'192.168.1.2','transportPublicKey':base64.b64encode(bytes([1])*32).decode(),'transportPort':51820},'admin')
        identity=expect((200,),'POST',name+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':record['spec']['generation']})
        epoch=identity['epoch'];sequence=identity['sequence'];last_heartbeat=0.0;last_heartbeat_server=0
        obs={'runtimeReady':False,'networkReady':False,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}
        def beat():
            nonlocal sequence,last_heartbeat,last_heartbeat_server
            desired=sequence+1
            code,result=request('POST',name+'/heartbeat',{'epoch':epoch,'sequence':desired,'observed':obs})
            if code!=200:
                require(code in (0,409,503),'heartbeat rejected during safe fixture bootstrap')
                # Resolve any lost response via genuine exact own session read;
                # no blind mutation retransmission or fabricated sequence.
                code,result=request('GET',name+'/session')
                require(code==200 and result['sequence'] in (sequence,desired),'actual heartbeat outcome unresolved')
            require(result['epoch']==epoch,'heartbeat identity changed')
            if result['sequence']==desired:last_heartbeat=time.monotonic();last_heartbeat_server=result['lastHeartbeatUnixSeconds']
            sequence=result['sequence']
        beat();base=name+'/session/'+epoch;mesh=base+'/mesh-plan';wrong_epoch=mesh.replace(epoch,'f'*64 if epoch!='f'*64 else 'e'*64)
        until=time.monotonic()+70;plan=None
        while time.monotonic()<until:
            if time.monotonic()-last_heartbeat>10:beat()
            code,v=request('GET',mesh)
            if code==200:
                require(v['epoch']==epoch and v['enrollmentUid']==record['metadata']['uid'] and v['ackSequence']==0,'actual mesh scope mismatch')
                plan=v;break
            require(code in (0,403,409,503),'unexpected mesh bootstrap response')
            time.sleep(.3)
        require(plan is not None,'actual controller mesh plan did not converge')
        # Actual plan preview never commits ACK. Exact wrong epoch is a
        # signed current enrolled principal but not current attachment.
        require(plan['receiptDigest']==hashlib.sha256(json.dumps(plan['plan'],sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest(),'actual signed mesh plan digest mismatch')
        expected_plan=plan
        expect((401,403),'GET',mesh,who='wrong')
        expect((401,403),'GET',mesh,who='admin')
        expect((401,403),'GET',mesh.replace('/worker-a/','/worker-other/'))
        def exact_preview(result):
            return (isinstance(result,dict) and result==expected_plan and result.get('ackSequence')==0 and
                    'leaseUntilUnixSeconds' not in result and 'leaseSeconds' not in result)
        for kind,target,expected in [('negative',wrong_epoch,negative_order),('positive',mesh,positive_order)]:
            qualified=False
            for _ in range(16):
                if time.monotonic()-last_heartbeat>10:beat()
                before=H['prefix_read'](cluster,prefix);owner=H['owner'](cluster)
                t0=time.monotonic_ns();status,result=request('GET',target);t1=time.monotonic_ns()
                trace_rows=[r for r in P['P']['rows'](trace) if t0<=r['start_ns'] and r['end_ns']<=t1]
                order=[P['classify'](r,layout,True,not legacy) for r in trace_rows]
                after=H['prefix_read'](cluster,prefix);owner_after=H['owner'](cluster)
                response_ok=(status==403 and isinstance(result,dict) and result.get('message')=='Mesh attachment or fresh enrolled session unavailable' and 'plan' not in result) if kind=='negative' else (status==200 and exact_preview(result))
                unchanged=before==after and owner is not None and owner_after==owner
                exact=response_ok and unchanged and order==expected
                samples.append({'kind':kind,'status':status,'elapsedMs':round((t1-t0)/1e6,3),'gatewayOrder':order,'exactResponse':response_ok,'durablePrefixAndOwnerUnchanged':unchanged,'exactOrderedShape':exact})
                if exact:qualified=True;break
                require(status in ((0,403,503) if kind=='negative' else (0,200,403,503)),f'unexpected actual mesh {kind} response')
                if kind=='negative':require(status!=200,'wrong epoch got a plan')
                if kind=='positive' and status==200:require(exact_preview(result),'actual plan changed identity/sequence/generation')
                time.sleep(.3)
            require(qualified,f'no exact actual {kind} mesh GET gateway interval observed')
        if not legacy:
            # Real successful final authority proof must not allow a stale
            # positive preview after the earliest actual peer heartbeat TTL.
            qualified=False
            for attempt in range(3):
                sequence_before=sequence;beat();require(sequence==sequence_before+1 and last_heartbeat_server>0,'fresh actual heartbeat required for expiry gate')
                expiry=last_heartbeat_server+30
                time.sleep(max(0,expiry-time.time()-3.5))
                arm.unlink(missing_ok=True);receipt.unlink(missing_ok=True)
                control={'until':expiry,'arm_ns':time.monotonic_ns(),'full_ranges':(8 if layout=='records-v1' else 5)+1,
                         'authority':sorted(P['required_authority'](layout,True)),'root':'format' if layout=='records-v1' else 'snapshot','order':positive_order}
                private(arm,json.dumps(control).encode())
                before=time.monotonic_ns();code,result=request('GET',mesh);after=time.monotonic_ns();arm.unlink(missing_ok=True)
                actual=json.loads(receipt.read_bytes()) if receipt.exists() else {}
                expiry_evidence={'attempt':attempt+1,'httpStatus':code,'proof':actual,'qualified':False}
                exact_expiry=(code==503 and isinstance(result,dict) and result.get('message')=='Mesh plan freshness unavailable before response' and 'plan' not in result and
                              actual.get('actualFinalCompareSucceeded') and actual.get('proofBeforeExpiry') and actual.get('returnedAfterExpiry') and
                              before<=actual.get('firstNs',0)<=actual.get('finalNs',0)<=actual.get('returnNs',0)<=after)
                if exact_expiry:expiry_evidence['qualified']=True;qualified=True;break
                require(not (code==200 and actual.get('returnedAfterExpiry')),'stale mesh plan returned after actual successful final proof crossed expiry')
            require(qualified,'no exact successful final compare + actual expiry denial interval')
            assert request('GET',mesh)[0] in (403,503)
            sequence_before=sequence;beat();require(sequence==sequence_before+1,'actual heartbeat recovery required')
            renewed=expect((200,),'GET',mesh);require(exact_preview(renewed),'fresh actual heartbeat did not recover exact mesh plan')
        expect((200,),'DELETE',enrollment,who='admin')
        expect((401,403),'GET',mesh)
        expect((401,403),'GET',mesh,who='wrong')
        print(json.dumps({'layout':layout,'actualBoundHA':True,'legacyShapeOnly':legacy,'observedControllerMeshAssignment':True,'runtimeAttestation':False,'actualMeshGetPositiveAndNegativeExactOrderedShapes':True,'wrongCredentialNodeEpochDenied':True,'revokedEnrollmentDenied':True,'finalExpiryProof':expiry_evidence,'samples':samples},sort_keys=True),flush=True)
    except BaseException:
        print(json.dumps({'layout':layout,'status':'failed','samples':samples,'finalExpiryProof':expiry_evidence,'runtimeAttestation':False},sort_keys=True),flush=True)
        raise
    finally:
        if primary:primary.stop()
        if peer:peer.stop()

def main():
    args=argparse.ArgumentParser(description=__doc__);args.add_argument('--layout',choices=('records-v1','snapshot-v2'),required=True);args.add_argument('--expect-legacy-shape',action='store_true',help='measure old GET intervals only; no expiry-fix qualification');config=args.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    os.umask(0o077)
    base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-mesh-plan-get-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-mesh-plan-get-',dir=base) as temp:
        work=Path(temp);cluster=Cluster(work)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':prefix,'ha-primary':prefix,'ha-standby':prefix})
            case(work,cluster,config.layout,config.expect_legacy_shape)
        finally:cluster.cleanup()
if __name__=='__main__':main()
