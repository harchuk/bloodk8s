#!/usr/bin/env python3
"""Measure actual mTLS heartbeat/mesh plan/ACK gateway calls and wall time.

Two authenticated enrolled worker identities and one actual HA control-plane
writer backed by a disposable 3-member encrypted authenticated etcd cluster.
Reported heartbeat/ACK values are protocol fixtures, NOT real CRI/network
readiness. Worker HTTP timeout matches the actual native helper (5 seconds).
No host runtime or kernel operation is performed. Both variants
retain all denials and final owner renewal, mutation CAS and audit checks.
"""
import argparse
import base64
import collections
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import select
import socket
import threading
import ssl
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
P=runpy.run_path(str(ROOT/'tests/ha-leader-probe-profile.py'))
N=runpy.run_path(str(ROOT/'tests/node-identity-live.py'))
C=runpy.run_path(str(ROOT/'tests/worker-credential-live.py'))
Instance,Cluster,rbac,Gate,private=H['Instance'],H['Cluster'],H['rbac'],H['Gate'],H['private']
PREFIX=H['PREFIX'];E=H['E'];require=H['require']
OBS={'runtimeReady':True,'networkReady':True,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}

# Scans include actual epoch/layout/mode/policy and complete protected state;
# compare-only requests include real authority, no data range. Parent/child
# journal/controller operations may overlap a wall interval, so every reported
# sample includes all operations in that interval. We require at least one
# exact expected ordered successful interval of each type; without request-ID
# attribution this is measured interval evidence, not proof of no background.
EXPECTED={
 'baseline':{'heartbeat':(4,1,0,1),'mesh-plan':(3,2,2,0),'mesh-ack':(4,3,2,1)},
 'candidate':{'heartbeat':(3,1,0,1),'mesh-plan':(2,1,2,0),'mesh-ack':(3,3,2,1)},
}
EXPECTED_ORDER={
 'baseline':{'heartbeat':['full_reads']*4+['lease_renewals','mutation_txns'],
             'mesh-plan':['full_reads','lease_renewals','owner_compares','full_reads','full_reads','lease_renewals','owner_compares'],
             'mesh-ack':['full_reads','lease_renewals','owner_compares','full_reads','full_reads','lease_renewals','owner_compares','full_reads','lease_renewals','mutation_txns']},
 'candidate':{'heartbeat':['full_reads']*3+['lease_renewals','mutation_txns'],
              'mesh-plan':['full_reads','owner_compares','full_reads','lease_renewals','owner_compares'],
              'mesh-ack':['full_reads','lease_renewals','owner_compares','full_reads','lease_renewals','owner_compares','full_reads','lease_renewals','mutation_txns']},
}
# Bound storage adds authoritative policy/root compare immediately before
# each actual renewal and again after it, even at commit. Never subtract
# those fences from an expected successful mutation or final plan grant.
BOUND_EXPECTED={
 'baseline':{'heartbeat':(4,1,2,1),'mesh-plan':(3,2,4,0),'mesh-ack':(4,3,6,1)},
 'candidate':{'heartbeat':(3,1,2,1),'mesh-plan':(2,1,3,0),'mesh-ack':(3,3,6,1)},
}
RENEW_FENCED=['owner_pre_renew','lease_renewals','owner_compares']
BOUND_EXPECTED_ORDER={
 'baseline':{'heartbeat':['full_reads']*4+RENEW_FENCED+['mutation_txns'],
             'mesh-plan':['full_reads']+RENEW_FENCED+['full_reads','full_reads']+RENEW_FENCED,
             'mesh-ack':['full_reads']+RENEW_FENCED+['full_reads','full_reads']+RENEW_FENCED+['full_reads']+RENEW_FENCED+['mutation_txns']},
 'candidate':{'heartbeat':['full_reads']*3+RENEW_FENCED+['mutation_txns'],
              'mesh-plan':['full_reads','owner_compares','full_reads']+RENEW_FENCED,
              'mesh-ack':['full_reads']+RENEW_FENCED+['full_reads']+RENEW_FENCED+['full_reads']+RENEW_FENCED+['mutation_txns']},
}
KINDS=('full_reads','lease_renewals','owner_compares','mutation_txns')
AUTHORITY={f'{key}:{target}' for key in ('epoch','mode','policy') for target in ('VALUE','LEASE')}

def gateway_trace(work):
    # Only constant key-class labels and operation counts escape the helper.
    # Use the same instrumented wrapper for both variants of either policy.
    wrapper=work/'worker-trace-gateway.py';trace=work/'worker-gateway-shapes.jsonl'
    wrapper.write_text(f'''
import base64,json,os,subprocess,sys,time
start=time.monotonic_ns();raw=sys.stdin.buffer.read();op=sys.argv[-2];request=json.loads(raw)
result=subprocess.run([sys.executable,{str(ROOT/'adapter/etcd/gateway.py')!r},*sys.argv[1:]],input=raw,capture_output=True)
end=time.monotonic_ns()
known={{b'writer-epoch':'epoch',b'control-plane-mode':'mode',b'control-plane-auth-sha256':'policy',b'control-plane-runtime-policy':'runtime',b'format':'format',b'snapshot':'snapshot'}}
compares=[];compare_results=[]
for cmp in request.get('compare',[]):
    suffix=base64.b64decode(cmp['key']).rsplit(b'/',1)[-1]
    label=known.get(suffix,'other')+':'+str(cmp.get('target','other')).upper()
    compares.append(label);compare_results.append(label+':'+str(cmp.get('result','other')).upper())
ops=request.get('success',[])
bounded_root=None
for label,key in (('snapshot',b'/bloodk8s/api-live/snapshot'),('format',b'/bloodk8s/api-live/records-v1/format')):
    if ops==[{{'request_range':{{'key':base64.b64encode(key).decode(),'keys_only':True,'serializable':False,'limit':'1'}}}}]:bounded_root=label
row={{'start_ns':start,'end_ns':end,'operation':op,'compare':sorted(compares),'compare_results':sorted(compare_results),'bounded_root':bounded_root,
      'range_ops':sum('request_range' in x for x in ops),'put_ops':sum('request_put' in x for x in ops),
      'delete_ops':sum('request_delete_range' in x for x in ops),'success_ops':len(ops),'gateway_rc':result.returncode}}
fd=os.open({str(trace)!r},os.O_WRONLY|os.O_APPEND|os.O_CREAT,0o600)
try:os.write(fd,(json.dumps(row)+'\\n').encode())
finally:os.close(fd)
sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
''');wrapper.chmod(0o700)
    return wrapper,trace

def required_authority(layout,bound):
    if not bound:return AUTHORITY
    root='format' if layout=='records-v1' else 'snapshot'
    extra={f'runtime:{key}' for key in ('VALUE','LEASE','CREATE','MOD')}
    extra.update(f'{key}:{target}' for key in ('mode','policy') for target in ('CREATE','MOD'))
    extra.update((f'{root}:CREATE',f'{root}:LEASE'))
    if layout=='records-v1':extra.add('format:MOD')
    return AUTHORITY|extra

def classify(row,layout,bound=False,root_proof=False):
    authority=required_authority(layout,bound)
    if row['gateway_rc']!=0:return 'failed_gateway'
    if row['operation']=='lease-keepalive':return 'lease_renewals'
    if row['operation']=='txn':
        expected_ranges=(8 if layout=='records-v1' else 5)+int(bound)
        if row['range_ops']==row['success_ops']==expected_ranges and not row['compare'] and not row['put_ops'] and not row['delete_ops']:return 'full_reads'
        root='format' if layout=='records-v1' else 'snapshot'
        exact_proof=(row['success_ops']==row['range_ops']==1 and row.get('bounded_root')==root and row['put_ops']==row['delete_ops']==0) if root_proof else row['success_ops']==0
        if exact_proof and authority.issubset(row['compare']):
            if bound and f'{root}:VERSION:GREATER' in row.get('compare_results',[]):return 'owner_pre_renew'
            return 'owner_compares'
        if row['put_ops']>0 and authority.issubset(row['compare']):return 'mutation_txns'
    return 'other'

def shape_counts(rows,layout,bound=False,root_proof=False):
    counts=collections.Counter(classify(row,layout,bound,root_proof) for row in rows)
    counts['owner_compares']+=counts.pop('owner_pre_renew',0)
    return {key:counts[key] for key in (*KINDS,'failed_gateway','other')}

def exact_shape(counts,expected):
    return tuple(counts[k] for k in KINDS)==expected and not counts['failed_gateway'] and not counts['other']

class ReplyDropRelay:
    """One transparent TLS connection; after handshake drop backend bytes.
    No response synthesized, no request replay and no TLS termination.
    """
    def __init__(self,port):
        self.backend=('127.0.0.1',port);self.listener=socket.socket()
        self.listener.bind(('127.0.0.1',0));self.listener.listen(1);self.listener.settimeout(.2)
        self.port=self.listener.getsockname()[1];self.stop=threading.Event();self.arm=threading.Event()
        self.forwarded=0;self.dropped=0
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def run(self):
        client=backend=None
        try:
            while not self.stop.is_set():
                try:client,_=self.listener.accept();break
                except socket.timeout:continue
            if client is None:return
            backend=socket.create_connection(self.backend,timeout=2)
            client.settimeout(2);backend.settimeout(2)
            while not self.stop.is_set():
                ready,_,_=select.select([client,backend],[],[],.2)
                for source in ready:
                    data=source.recv(65536)
                    if not data:return
                    if source is backend and self.arm.is_set():
                        self.dropped+=len(data);continue
                    target=backend if source is client else client
                    target.sendall(data)
                    if source is client and self.arm.is_set():self.forwarded+=len(data)
        except OSError:pass
        finally:
            for sock in (client,backend):
                if sock:sock.close()
    def close(self):
        self.stop.set();self.listener.close();self.thread.join(5)
        require(not self.thread.is_alive(),'reply-drop TLS relay did not clean up')

def profile_case(work,cluster,layout,variant,bound,isolated=False,ack_loss=False):
    tags=("a",) if isolated else ("a","b")
    gate=Gate(cluster.endpoints[0]);primary=peer=None;foreign=None
    samples=[];skipped=[];setup=[];loss={};phase="startup"
    expected=(BOUND_EXPECTED if bound else EXPECTED)[variant]
    expected_order=(BOUND_EXPECTED_ORDER if bound else EXPECTED_ORDER)[variant]
    try:
        ports=E['free_ports'](4)
        policy={'runtime_policy':{'health_bootstrap':True,'remote_scheduling':False}} if bound else {}
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=gate.endpoint,account='ha-primary',**policy)
        # Offline peer participates in required shared API credential policy
        # provisioning but is never launched; no extra standby probe load.
        peer=Instance(work/'offline-peer',cluster,ports[2:],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,**policy)
        if not bound:
            for flag in ('BLOODK8S_REMOTE_HEALTH_BOOTSTRAP','BLOODK8S_REMOTE_SCHEDULING'):
                primary.env.pop(flag,None) # legacy matched protocol only
        wrapper,trace=gateway_trace(work)
        config=primary.state/'etcd.config.json';cfg=json.loads(config.read_bytes());cfg['gateway']=str(wrapper)
        private(config,json.dumps(cfg).encode())
        ca=work/'node-ca';N['make_ca'](ca)
        pairs={tag:N['cert'](ca,work,'worker-'+tag,'worker-'+tag) for tag in ('a','b')}
        pairs['wrong']=N['cert'](ca,work,'wrong-cert','worker-a')
        pairs['expired'],expiry=C['short_cert'](ca,work)
        N['run']('python3',ROOT/'scripts/node-transport.py','--state-dir',primary.state,'--ca',ca.with_suffix('.crt'),env=primary.env)
        contexts={None:primary.context}
        for tag,pair in pairs.items():
            ctx=ssl.create_default_context(cafile=primary.state/'api.crt');ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(*map(str,pair));contexts[tag]=ctx
        ids={}
        def req(method,path,obj=None,tag=None,admin=False):
            headers={'Accept':'application/json'}
            if admin:headers['Authorization']='Bearer '+primary.token
            if obj is not None:headers['Content-Type']='application/json'
            conn=http.client.HTTPSConnection('127.0.0.1',primary.tls_port,context=contexts[tag],timeout=5 if tag is not None else 25)
            try:
                conn.request(method,path,json.dumps(obj,separators=(',',':')) if obj is not None else None,headers)
                response=conn.getresponse();raw=response.read(1024*1024+1)
                require(len(raw)<=1024*1024,'oversized actual private protocol response')
                return response.status,json.loads(raw) if raw.startswith(b'{') else raw
            except ssl.SSLError:return -1,b'' # actual TLS protocol/cert refusal, distinct from transport absence
            except (OSError,http.client.HTTPException):return 0,b''
            finally:conn.close()
        def expect(codes,method,path,obj=None,tag=None,admin=False):
            code,value=req(method,path,obj,tag,admin)
            require(code in codes, f'actual {method} private route status {code}, expected {codes}')
            return value
        def prefix(tag):return '/internal/v1/nodes/worker-'+tag
        def mesh(tag):return prefix(tag)+'/session/'+ids[tag]['epoch']+'/mesh-plan'
        def grant(tag,pairtag=None,transport=True):
            body={'fingerprint':N['fingerprint'](pairs[pairtag or tag])}
            if transport:
                idx={'a':1,'b':2}[tag];body.update(transportIPv4=f'192.168.1.{idx+1}',transportPublicKey=base64.b64encode(bytes([idx])*32).decode(),transportPort=51820)
            before=time.monotonic_ns();code,result=req('POST','/internal/v1/node-enrollments/worker-'+tag,body,admin=True)
            setup.append({'phase':phase,'route':'admin-enroll','worker':tag,'status':code,'elapsed_ms':round((time.monotonic_ns()-before)/1e6,3)})
            require(code in (200,201),f'actual admin enrollment failed with {code}')
            return result
        def enroll(tag,transport=True):
            record=grant(tag,transport=transport);gen=record['spec']['generation']
            before=time.monotonic_ns();code,session=req('POST',prefix(tag)+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':gen},tag)
            setup.append({'phase':phase,'route':'register','worker':tag,'status':code,'elapsed_ms':round((time.monotonic_ns()-before)/1e6,3)})
            require(code==200,f'actual worker register failed with {code}')
            require(session['sequence']==0 and session['enrollmentGeneration']==gen and session['enrollmentUid']==record['metadata']['uid'],'actual session/enrollment identity mismatch')
            ids[tag]={'epoch':session['epoch'],'seq':0,'generation':gen,'uid':record['metadata']['uid']}
        def measured(kind,tag,work):
            before=time.monotonic_ns();code,value=work();after=time.monotonic_ns()
            # Each actual synchronous gateway invocation appends its sanitized
            # shape before returning to native code; avoid logging any request.
            rows=[row for row in P['rows'](trace) if before<=row['start_ns'] and row['end_ns']<=after]
            counts=shape_counts(rows,layout,bound)
            order=[classify(row,layout,bound) for row in rows]
            samples.append({'phase':phase,'route':kind,'worker':tag,'status':code,'elapsed_ms':round((after-before)/1e6,3),'gateway':counts,'gateway_order':order,'exact_expected_shape':code==200 and exact_shape(counts,expected[kind]) and order==expected_order[kind]})
            if code==200:
                require(all(counts[k]>=v for k,v in zip(KINDS,expected[kind])),f'actual successful {kind} lost required authority/read/commit proof shape')
            return code,value
        def recover_heartbeat(tag):
            pending=ids[tag].get('pending')
            if pending is None:return True
            code,current=req('GET',prefix(tag)+'/session',tag=tag)
            if code!=200:
                skipped.append({'phase':phase,'route':'heartbeat','worker':tag,'reason':'prior-heartbeat-outcome-unresolved','session_status':code})
                return False
            require(current['epoch']==ids[tag]['epoch'] and current['sequence'] in (pending-1,pending),'unexpected recovered session progress')
            ids[tag]['seq']=current['sequence'];ids[tag].pop('pending')
            return True
        def beat(tag,measure=False):
            if not recover_heartbeat(tag):return 0
            seq=ids[tag]['seq']+1
            def call():return req('POST',prefix(tag)+'/heartbeat',{'epoch':ids[tag]['epoch'],'sequence':seq,'observed':OBS},tag)
            code,value=measured('heartbeat',tag,call) if measure else call()
            if code==200:
                require(value['epoch']==ids[tag]['epoch'] and value['sequence']==seq and value['enrollmentGeneration']==ids[tag]['generation'],'actual heartbeat returned a different session')
                ids[tag]['seq']=seq
            else:
                # Treat uncertain outcome as a measured failure; recover only
                # from genuine read of own current session, never replay blind.
                require(code in (0,409,503),f'heartbeat denied with {code}')
                ids[tag]['pending']=seq
                recover_heartbeat(tag)
            return code
        def get_plan(tag,measure=False):
            def call():return req('GET',mesh(tag),tag=tag)
            code,value=measured('mesh-plan',tag,call) if measure else call()
            if code==200:
                wire=json.dumps(value['plan'],sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
                require(hashlib.sha256(wire).hexdigest()==value['receiptDigest'] and value['epoch']==ids[tag]['epoch'] and value['enrollmentUid']==ids[tag]['uid'] and value['enrollmentGeneration']==ids[tag]['generation'],'mesh plan scope or digest mismatch')
            return code,value
        def ack_body(tag,plan):
            return dict(nodeUID=plan['nodeUID'],enrollmentUid=plan['enrollmentUid'],enrollmentGeneration=plan['enrollmentGeneration'],epoch=ids[tag]['epoch'],clusterID=plan['plan']['clusterID'],meshGeneration=plan['plan']['generation'],receiptDigest=plan['receiptDigest'],sequence=plan['ackSequence']+1,applied=True)
        def ack(tag,plan,measure=False):
            body=ack_body(tag,plan)
            def call():return req('POST',mesh(tag)+'/ack',body,tag)
            code,value=measured('mesh-ack',tag,call) if measure else call()
            if code==200:
                require(value['sequence']==body['sequence'] and value['receiptDigest']==body['receiptDigest'] and value['epoch']==body['epoch'] and 0<value['leaseSeconds']<=30 and 0<value['leaseUntilUnixSeconds']-value['observedUnixSeconds']<=30,'actual ACK missing exact bounded authority')
            return code,value
        primary.start();H['await_leader'](primary,200)
        phase='enrollment'
        for tag in tags:enroll(tag)
        phase='bootstrap'
        for tag in tags:beat(tag,True)
        until=time.monotonic()+(35 if isolated else 90);ready=None
        while time.monotonic()<until:
            plans={}
            for tag in tags:
                code,plan=get_plan(tag,True)
                if code==200 and len(plan['plan']['peers'])==len(tags)-1:plans[tag]=plan
            if set(plans)==set(tags):
                require(len({plan['plan']['clusterID'] for plan in plans.values()})==1 and len({plan['nodeUID'] for plan in plans.values()})==len(tags),'not genuine distinct worker mesh scope')
                ready=plans;break
            for tag in tags:beat(tag,True)
            time.sleep(.1)
        require(ready is not None,'materialized worker mesh plan(s) unavailable')
        for tag in tags:
            node=expect((200,),'GET','/api/v1/nodes/worker-'+tag,admin=True)
            require(node['spec']['unschedulable'] is True and not any(c.get('type')=='Ready' and c.get('status')=='True' for c in node['status']['conditions']),'synthetic report fabricated worker readiness')
        # Matched serial offered workload; every failed sample remains in the
        # output. Refresh both worker heartbeats before each pair of plans.
        phase='steady';last_ack={}
        for _ in range(2 if isolated else 4):
            for tag in tags:beat(tag,True)
            for tag in tags:
                code,plan=get_plan(tag,True)
                if code==200:
                    result,_=ack(tag,plan,True)
                    if result==200:last_ack[tag]=ack_body(tag,plan)
                else:require(code in (0,403,409,503),f'plan failed with unexpected status {code}')
        require(set(last_ack)==set(tags),'all measured worker protocol ACKs must actually succeed')
        exact_shapes_verified=all(any(s['phase']=='steady' and s['route']==kind and s['exact_expected_shape'] for s in samples) for kind in expected)
        for kind in expected:
            require({s['worker'] for s in samples if s['phase']=='steady' and s['route']==kind and s['status']==200}==set(tags),f'{kind} was not verified with all measured worker identities')
        # Still exercise actual negative gates when exact interval attribution
        # was inconclusive; report partial measurement, not a performance pass.
        # Actual auth/sequence/epoch negative gates, no stale writer effects.
        phase='negative'
        if isolated:enroll('b',transport=False) # independent valid identity for negative controls only
        require(beat('a')==200 and beat('b')==200,'fresh actual authority required for negative phase')
        expect((401,403),'GET',prefix('a')+'/session',tag='wrong')
        expect((401,403),'GET',mesh('a'),tag='b')
        expect((401,403),'GET',mesh('a'),admin=True)
        if ack_loss:
            # A real successful native commit may be invisible to the worker
            # when TLS response bytes are lost. Establish TLS first, forward
            # exactly one actual ACK, then deny its response delivery without
            # synthesizing any reply. Recover only via genuine fresh plan.
            code,plan=get_plan('a');require(code==200,'fresh actual plan before lost ACK required')
            lost=ack_body('a',plan);relay=ReplyDropRelay(primary.tls_port)
            conn=http.client.HTTPSConnection('127.0.0.1',relay.port,context=contexts['a'],timeout=5)
            try:
                conn.connect();relay.arm.set()
                conn.request('POST',mesh('a')+'/ack',json.dumps(lost,separators=(',',':')),{'Content-Type':'application/json'})
                try:response=conn.getresponse()
                except (OSError,http.client.HTTPException):response=None
                require(response is None,'lost ACK fixture accidentally delivered an HTTP response')
            finally:conn.close();relay.close()
            require(relay.forwarded>0 and relay.dropped>0,'actual TLS bytes not forwarded/dropped')
            code,recovered=get_plan('a');require(code==200 and recovered['receiptDigest']==lost['receiptDigest'] and recovered['ackSequence']==lost['sequence'],'actual lost client response did not leave exactly one durable mesh ACK')
            expect((409,),'POST',mesh('a')+'/ack',lost,tag='a')
            code,unchanged=get_plan('a');require(code==200 and unchanged['ackSequence']==lost['sequence'],'stale ACK replay changed actual durable sequence')
            loss={'actual_transport_loss':True,'durable_ack_recovered_without_replay':True,'replay_refused':True}
        wrong_epoch=dict(epoch='f'*64,sequence=ids['a']['seq']+1,observed=OBS)
        expect((409,),'POST',prefix('a')+'/heartbeat',wrong_epoch,tag='a')
        unchanged_session=expect((200,),'GET',prefix('a')+'/session',tag='a')
        require(unchanged_session['epoch']==ids['a']['epoch'] and unchanged_session['sequence']==ids['a']['seq'],'invalid heartbeat changed durable session')
        code,current=get_plan('a');require(code==200 and current['ackSequence']>0,'current actual mesh authority required for stale sequence proof')
        replay=ack_body('a',current);replay['sequence']=current['ackSequence']
        expect((409,),'POST',mesh('a')+'/ack',replay,tag='a')
        code,unchanged=get_plan('a');require(code==200 and unchanged['ackSequence']==current['ackSequence'] and unchanged['receiptDigest']==current['receiptDigest'],'invalid ACK changed durable mesh sequence')
        expect((200,),'DELETE','/internal/v1/node-enrollments/worker-a',admin=True)
        expect((401,403),'GET',prefix('a')+'/session',tag='a')
        expect((401,403),'POST',mesh('a')+'/ack',replay,tag='a')
        grant('a','expired',transport=False)
        time.sleep(max(0,expiry-time.time()+1))
        require(time.time()>=expiry,'actual short-lived enrolled certificate did not expire')
        expect((-1,401,403),'GET',prefix('a')+'/session',tag='expired')
        expect((-1,401,403),'POST',mesh('a')+'/ack',replay,tag='expired')
        expect((200,),'GET',prefix('b')+'/session',tag='b')
        # Replace the actual writer epoch with a foreign leased one in the
        # disposable datastore. Old process must refuse both read and write.
        old=H['owner'](cluster);require(old is not None,'current real writer missing')
        foreign=cluster.transport(0,'lease-grant',{'TTL':'120'})['ID']
        key=PREFIX+b'writer-epoch'
        result=cluster.transport(0,'txn',E['txn']([E['compare'](key,'VALUE',old[0]),{'key':E['b64'](key),'target':'LEASE','result':'EQUAL','lease':old[1]}],{'request_put':{'key':E['b64'](key),'value':E['b64']('e'*64),'lease':foreign}}))
        require(result.get('succeeded') is True,'actual foreign writer CAS failed')
        # Read exact durable data vector, excluding its intentionally changed
        # writer key. No old worker mutation may be acknowledged or published.
        before={k:v for k,v in H['prefix_read'](cluster,PREFIX).items() if k!=key}
        H['await_leader'](primary,503)
        expect((401,403,503),'GET',prefix('b')+'/session',tag='b')
        expect((401,403,503),'POST',prefix('b')+'/heartbeat',dict(epoch=ids['b']['epoch'],sequence=ids['b']['seq']+1,observed=OBS),tag='b')
        after={k:v for k,v in H['prefix_read'](cluster,PREFIX).items() if k!=key}
        require(before==after,'old writer modified actual durable cluster after fencing')
        summary={}
        for kind in expected:
            group=[s for s in samples if s['phase']=='steady' and s['route']==kind]
            summary[kind]={'status_counts':dict(collections.Counter(str(s['status']) for s in group)),'successful_latency_ms':P['stats']([s['elapsed_ms'] for s in group if s['status']==200]),'exact_shape_samples':sum(s['exact_expected_shape'] for s in group),'expected_exact_shape':dict(zip(KINDS,expected[kind])),'expected_order':expected_order[kind]}
        return {'status':'completed' if exact_shapes_verified else 'partial-measurement','exact_shapes_verified':exact_shapes_verified,'variant':variant,'layout':layout,'runtime_policy_bound':bound,'measured_worker_count':len(tags),'worker_http_timeout_seconds':5,'skipped_unresolved_heartbeats':skipped,'setup':setup,'verified_two_distinct_worker_mtls':not isolated,'single_worker_isolation':isolated,'runtime_attestation':False,'interval_attribution_limit':'Gateway rows are bounded by actual client wall interval and may include queued/background callbacks; exact expected ordered intervals are observed, not tagged request-local traces. All failed/extra samples retained.','actual_foreign_writer_fenced':True,'negative_certificate_and_session_scope':True,'lost_ack_evidence':loss,'summary':summary,'samples':samples}
    except BaseException:
        # Keep failed actual timings as sanitized evidence, not raw credential
        # material or JSON responses. No performance claim on fixture failure.
        startup={}
        if primary is not None:
            startup={'shared_policy_marker_present':(primary.state/'ha-auth.shared').is_file(),'process_exit_code':primary.process.poll() if primary.process is not None else None}
        print(json.dumps({'status':'failed','variant':variant,'layout':layout,'runtime_policy_bound':bound,'measured_worker_count':len(tags),'startup':startup,'worker_http_timeout_seconds':5,'skipped_unresolved_heartbeats':skipped,'setup':setup,'failed_phase':phase,'lost_ack_evidence':loss,'samples':samples},sort_keys=True),flush=True)
        raise
    finally:
        gate.heal()
        if primary:primary.stop()
        if peer:peer.stop()
        if foreign:cluster.transport(0,'lease-revoke',{'ID':foreign})
        gate.close()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--variant',choices=tuple(EXPECTED),required=True);p.add_argument('--layout',choices=('records-v1','snapshot-v2'),required=True);p.add_argument('--runtime-bound',action='store_true',help='Use explicit durable health-bootstrap-only runtime policy; requires matching bound-mode native baseline/candidate');p.add_argument('--isolated-one-worker',action='store_true',help='Separate low-traffic direct sequence; no two-worker availability claim');p.add_argument('--ack-loss',action='store_true',help='Additionally prove actual TLS response loss after committed ACK and exact sequence recovery without replay');args=p.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable actual HA profile required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    os.umask(0o077)
    base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-worker-profile-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-worker-private-profile-',dir=base) as tmp:
        work=Path(tmp);cluster=Cluster(work)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':PREFIX,'ha-primary':PREFIX,'ha-standby':PREFIX})
            result=profile_case(work,cluster,args.layout,args.variant,args.runtime_bound,args.isolated_one_worker,args.ack_loss)
            print(json.dumps(result,sort_keys=True),flush=True)
            require(result['status']=='completed','actual negative gates passed but exact expected ordered intervals were not all observed; partial measurement only')
        finally:cluster.cleanup()

if __name__=='__main__':main()
