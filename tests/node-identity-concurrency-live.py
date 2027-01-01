#!/usr/bin/env python3
"""Actual local native mTLS concurrent enrollment/session journal regression.

No runtime/Ready claim: all heartbeat observations deliberately report
not ready and zero capacity. No mocked identities or injected state.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import hashlib,http.client,json,os,runpy,secrets,socket,ssl,subprocess,tempfile,threading,time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/node-identity-live.py'))
run,cert,make_ca,fingerprint=H['run'],H['cert'],H['make_ca'],H['fingerprint']
OBS={'runtimeReady':False,'networkReady':False,'cpuMilli':0,'memoryBytes':0,'pods':0}
EP='/internal/v1/node-enrollments/worker-a'
AP='/internal/v1/nodes/worker-a'


def parallel(requests):
    """Release separate HTTPS clients simultaneously; every request completes."""
    gate=threading.Barrier(len(requests))
    def execute(fn):
        gate.wait(timeout=10)
        return fn()
    with ThreadPoolExecutor(max_workers=len(requests)) as pool:
        return list(pool.map(execute,requests))


def private_snapshot(state):
    envelope=json.loads((state/'cluster.json').read_bytes())
    assert envelope['format']=='bloodk8s-snapshot-v2'
    payload=envelope['payload']
    assert hashlib.sha256(payload.encode()).hexdigest()==envelope['sha256']
    return json.loads(payload)


def verify_journal(snapshot,uid,epochs,session_uid,accepted_race):
    """Prove operation linearization by durable journal RV, not response order."""
    events=snapshot['events']
    relevant=[e for e in events if e['record']['kind'] in ('nodeenrollments','nodeagents') and e['record']['name']=='worker-a']
    enroll=[e for e in relevant if e['record']['kind']=='nodeenrollments']
    sessions=[e for e in relevant if e['record']['kind']=='nodeagents']
    assert all(e['action'] in ('ADDED','MODIFIED') for e in relevant)
    assert len(enroll)==4 and [e['record']['value']['spec']['generation'] for e in enroll]==[1,2,3,4]
    assert [e['record']['value']['spec']['active'] for e in enroll]==[True,False,True,True]
    assert all(e['record']['value']['metadata']['uid']==uid for e in enroll)
    assert all(e['record']['value']['metadata']['uid']==session_uid for e in sessions)
    assert all(int(e['record']['value']['metadata']['resourceVersion'])==e['revision'] for e in relevant)
    assert all(a['revision']<b['revision'] for a,b in zip(relevant,relevant[1:]))
    boundaries={1:enroll[1]['revision'],3:enroll[3]['revision']}
    seen=set();epoch_resets=[]
    for event in sessions:
        value=event['record']['value'];spec=value['spec'];status=value['status'];seq=status['sequence'];epoch=spec['epoch'];gen=spec['enrollmentGeneration']
        assert spec['enrollmentUid']==uid and gen in (1,3,4)
        assert gen not in boundaries or event['revision']<boundaries[gen], 'old-generation session mutation crossed durable revocation/rotation'
        key=(epoch,seq)
        assert key not in seen,'durable duplicate epoch/sequence write'
        seen.add(key)
        if seq==0:
            epoch_resets.append(epoch)
            assert status['lastHeartbeatUnixSeconds']==0 and status['observed'] is None
        else:
            assert (epoch,seq-1) in seen and status['observed']==OBS and status['lastHeartbeatUnixSeconds']>0
            prior=event['previous']['value'];assert prior['spec']==spec
            assert prior['status']['sequence']==seq-1 and prior['status']['lastHeartbeatUnixSeconds']<=status['lastHeartbeatUnixSeconds']
    assert epoch_resets==epochs,'duplicate, stale or lost registration epoch'
    assert ((epochs[1],2) in seen)==accepted_race[0]
    assert ((epochs[2],2) in seen)==accepted_race[1]
    assert (epochs[-1],1) in seen
    current=[r for r in snapshot['records'] if r['kind']=='nodeagents' and r['name']=='worker-a']
    assert len(current)==1 and current[0]['value']==sessions[-1]['record']['value']
    return len(enroll),len(sessions)


def main():
    os.umask(0o077)
    assert all((ROOT/'bin'/name).is_file() for name in ('bloodk8s','blood-tls','blood-cri'))
    # Alternate-port native/proxy builds can be exercised independently of
    # another local integration job. CI uses the standard default listeners.
    native_port=int(os.environ.get("BLOODK8S_TEST_NATIVE_PORT","8080"))
    tls_port=int(os.environ.get("BLOODK8S_TEST_TLS_PORT","6443"))
    assert 1024<=native_port<=65535 and 1024<=tls_port<=65535 and native_port!=tls_port
    for port in (native_port,tls_port):
        with socket.socket() as s:
            s.settimeout(.2);assert s.connect_ex(('127.0.0.1',port))!=0,'default native/TLS test port occupied'
    runtime=Path('/run/bloodk8s/containerd.sock')
    assert not runtime.exists() and not runtime.is_symlink(),'refuse existing dedicated runtime'
    with tempfile.TemporaryDirectory(prefix='node-cas-live-') as temp:
        work=Path(temp);state=work/'state';state.mkdir(mode=0o700);fakebin=work/'bin';fakebin.mkdir()
        helper=fakebin/'blood-cri'
        helper.write_text(f'#!/bin/sh\nexec "{ROOT/"bin/blood-cri"}" --endpoint "unix://{work}/missing.sock" "$@"\n');helper.chmod(0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f'{fakebin}:{os.environ["PATH"]}')
        for k in ('BLOODK8S_NETWORK_SYNC','BLOODK8S_CRI_ENDPOINT','BLOODK8S_REMOTE_EXECUTION'):env.pop(k,None)
        run('bash',ROOT/'scripts/api-tls.sh',env=env)
        ca=work/'nodeca';make_ca(ca)
        pairs={x:cert(ca,work,x,'worker-a') for x in ('old','second','third')}
        pairs['other']=cert(ca,work,'other','worker-b')
        run('python3',ROOT/'scripts/node-transport.py','--state-dir',state,'--ca',ca.with_suffix('.crt'),env=env)
        admin=(state/'auth.token').read_text().strip()
        contexts={None:ssl.create_default_context(cafile=str(state/'api.crt'))}
        for label,pair in pairs.items():
            context=ssl.create_default_context(cafile=str(state/'api.crt'));context.load_cert_chain(str(pair[0]),str(pair[1]));contexts[label]=context
        def req(method,path,body=None,identity=None,admin_auth=False,headers=None,direct=False):
            h={'Content-Type':'application/json'} if body is not None else {}
            if admin_auth:h['Authorization']='Bearer '+admin
            h.update(headers or {})
            conn=http.client.HTTPConnection('127.0.0.1',native_port,timeout=15) if direct else http.client.HTTPSConnection('127.0.0.1',tls_port,context=contexts[identity],timeout=15)
            try:
                data=None if body is None else (body if isinstance(body,bytes) else json.dumps(body,separators=(',',':')).encode())
                conn.request(method,path,data,h);res=conn.getresponse();raw=res.read(1024*1024+1)
                assert len(raw)<=1024*1024
                return res.status,json.loads(raw) if raw.startswith(b'{') else raw
            finally:conn.close()
        def expect(codes,*args,**kw):
            code,value=req(*args,**kw);assert code in (codes if isinstance(codes,tuple) else (codes,)),(args[0],args[1],code,codes)
            return value
        def start():
            log=(work/'server.log').open('ab')
            p=subprocess.Popen(['flock','-n','-F',str(state/'cluster.lock'),'bash',str(ROOT/'scripts/serve-api.sh'),str(ROOT/'bin/bloodk8s'),str(ROOT/'bin/blood-tls')],cwd=state,env=env,stdout=log,stderr=log,start_new_session=True)
            log.close()
            end=time.monotonic()+30
            while time.monotonic()<end:
                assert p.poll() is None,'native TLS process exited'
                try:
                    if req('GET','/healthz')[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=30);raise AssertionError('actual native TLS startup timeout')
        def stop(p):
            if p and p.poll() is None:p.terminate();p.wait(timeout=30)
        def grant(label):
            return req('POST',EP,{'fingerprint':fingerprint(pairs[label])},admin_auth=True)
        def session(label):return expect(200,'GET',AP+'/session',identity=label)
        def registration(label,previous,nonce,gen):return req('POST',AP+'/register',{'previousEpoch':previous,'nonce':nonce,'enrollmentGeneration':gen},identity=label)
        def beat(label,epoch,seq):return req('POST',AP+'/heartbeat',{'epoch':epoch,'sequence':seq,'observed':OBS},identity=label)
        def same_seq(label,epoch,seq):
            results=parallel([lambda:beat(label,epoch,seq) for _ in range(8)])
            assert sum(c==200 for c,_ in results)==1 and all(c in (200,409) for c,_ in results),[c for c,_ in results]
            assert session(label)['sequence']==seq
        p=start()
        try:
            code,e=grant('old');assert code==201;uid=e['metadata']['uid'];gen=e['spec']['generation'];assert gen==1
            assert session('old')['epoch']==''
            # Multiple last-registration retries may contend (409), but a
            # completed retry must always identify the one committed epoch.
            nonce=secrets.token_hex(32)
            results=parallel([lambda:registration('old','',nonce,gen) for _ in range(8)])
            accepted=[v for code,v in results if code==200]
            assert accepted and all(c in (200,409) for c,_ in results)
            first=accepted[0]['epoch'];assert all(v['epoch']==first and v['sequence']==0 for v in accepted)
            assert registration('old','',nonce,gen)[1]['epoch']==first
            same_seq('old',first,1)
            # Different registrations sharing a predecessor cannot both
            # replace the epoch. A replay of the original nonce is fenced.
            nonces=[secrets.token_hex(32) for _ in range(8)]
            results=parallel([lambda n=n:registration('old',first,n,gen) for n in nonces])
            granted=[v for code,v in results if code==200]
            assert len(granted)==1 and all(c in (200,409) for c,_ in results)
            second_epoch=granted[0]['epoch'];assert second_epoch!=first
            winning_nonce=next(n for n,(code,_) in zip(nonces,results) if code==200)
            assert registration('old','',nonce,gen)[0]==409 and beat('old',first,2)[0]==409
            assert registration('old',second_epoch,winning_nonce,gen)[0]==409
            same_seq('old',second_epoch,1)
            # Valid in-flight old heartbeat may linearize before revocation,
            # never after. Durability is checked against actual journal RV.
            results=parallel([lambda:beat('old',second_epoch,2) for _ in range(6)]+[lambda:req('DELETE',EP,admin_auth=True)])
            revoke=results[-1]
            # The exact global CAS may reject the concurrent admin action.
            # Retry the explicit revocation only after the race completes.
            assert revoke[0] in (200,409)
            if revoke[0]==409:revoke=req('DELETE',EP,admin_auth=True)
            assert revoke[0]==200 and revoke[1]['spec']['generation']==2 and not revoke[1]['spec']['active']
            assert revoke[1]['metadata']['uid']==uid
            r1=sum(c==200 for c,_ in results[:-1]);assert r1<=1 and all(c in (200,401,403,409) for c,_ in results[:-1])
            expect((401,403),'GET',AP+'/session',identity='old')
            assert beat('old',second_epoch,3)[0] in (401,403)
            code,e=grant('second');assert code==200 and e['metadata']['uid']==uid and e['spec']['generation']==3
            assert session('second')['epoch']==''
            assert beat('second',second_epoch,1)[0]==409
            assert registration('second','',winning_nonce,3)[0]==409
            nonce3=secrets.token_hex(32)
            code,new=registration('second','',nonce3,3);assert code==200
            third_epoch=new['epoch'];assert third_epoch not in (first,second_epoch)
            same_seq('second',third_epoch,1)
            # Direct grant rotation, not merely revoke+regrant; stale cert
            # must not write or regain its prior session after new enrollment.
            results=parallel([lambda:beat('second',third_epoch,2) for _ in range(6)]+[lambda:grant('third')])
            rotate=results[-1];assert rotate[0] in (200,409)
            if rotate[0]==409:rotate=grant('third')
            assert rotate[0]==200 and rotate[1]['metadata']['uid']==uid and rotate[1]['spec']['generation']==4 and rotate[1]['spec']['active']
            r2=sum(c==200 for c,_ in results[:-1]);assert r2<=1 and all(c in (200,401,403,409) for c,_ in results[:-1])
            for label in ('old','second'):
                expect((401,403),'GET',AP+'/session',identity=label)
                assert beat(label,third_epoch,3)[0] in (401,403)
            assert session('third')['epoch']==''
            assert registration('third','',nonce3,4)[0]==409
            code,last=registration('third','',secrets.token_hex(32),4);assert code==200 and last['enrollmentUid']==uid
            fourth_epoch=last['epoch'];assert len({first,second_epoch,third_epoch,fourth_epoch})==4
            same_seq('third',fourth_epoch,1)
            # Parallel global uniqueness of enrolled cert fingerprint.
            fp=secrets.token_hex(32)
            dup=parallel([lambda n=n:req('POST','/internal/v1/node-enrollments/'+n,{'fingerprint':fp},admin_auth=True) for n in ('worker-dup-a','worker-dup-b')])
            assert sorted(c for c,_ in dup)==[201,409]
            # Execution capability route must not authorize an old cert,
            # wrong URI SAN, admin bearer, or forged bridge metadata, nor
            # activate a currently enrolled worker with no materialized Node.
            cap=AP+'/session/'+fourth_epoch+'/execution-capability'
            expect((401,403),'GET',cap,identity='old');expect((401,403),'GET',cap,identity='other')
            expect((401,403),'GET',cap,admin_auth=True)
            expect((401,403),'GET',cap,identity='third',admin_auth=True)
            expect((401,403),'GET',cap,direct=True,headers={'X-Blood-Node-Name':'worker-a','X-Blood-Node-Fingerprint':fingerprint(pairs['third']),'X-Blood-Node-Proof':'0'*64})
            expect(403,'GET',cap,identity='third')
            expect(403,'GET',cap+'?x=1',identity='third')
            expect(403,'GET',AP.replace('worker-a','worker-%61')+'/session/'+fourth_epoch+'/execution-capability',identity='third')
            expect(404,'GET','/api/v1/nodecapabilities',admin_auth=True)
            # Raw duplicate JSON keys are ambiguous and cannot advance the
            # session; gateway HMAC authenticates the exact body.
            duplicate=('{"epoch":"'+fourth_epoch+'","sequence":2,"sequence":2,"observed":'+json.dumps(OBS)+'}').encode()
            expect(400,'POST',AP+'/heartbeat',duplicate,identity='third')
            assert session('third')['sequence']==1
            nodes=expect(200,'GET','/api/v1/nodes',admin_auth=True)
            assert all(n['metadata']['name']!='worker-a' for n in nodes['items'])
            stop(p);p=None
            snap=private_snapshot(state)
            session_record=next(r for r in snap['records'] if r['kind']=='nodeagents' and r['name']=='worker-a')
            session_uid=session_record['value']['metadata']['uid']
            counts=verify_journal(snap,uid,[first,second_epoch,third_epoch,fourth_epoch],session_uid,(bool(r1),bool(r2)))
            # Reopen real durable state; exact current identity and sequence,
            # replay denied and rejected requests introduce no identity writes.
            p=start();assert session('third')['epoch']==fourth_epoch and session('third')['sequence']==1
            assert beat('third',fourth_epoch,1)[0]==409
            expect((401,403),'GET',AP+'/session',identity='second')
            stop(p);p=None
            assert verify_journal(private_snapshot(state),uid,[first,second_epoch,third_epoch,fourth_epoch],session_uid,(bool(r1),bool(r2)))==counts
            forbidden=[admin,(state/'node-bridge.token').read_text().strip(),first,second_epoch,third_epoch,fourth_epoch]+[fingerprint(pair) for pair in pairs.values()]
            for path in [work/'server.log',*state.glob('audit*jsonl')]:
                raw=path.read_text();assert all(v not in raw for v in forbidden),'sensitive protocol identity leaked into diagnostics'
            print(json.dumps({'status':'passed','parallel_same_sequence_batches':4,'parallel_per_batch':8,'duplicate_enrollment_fingerprint_denied':True,'exact_enrollment_transitions':counts[0],'exact_session_journal_events':counts[1],'old_heartbeat_committed_before_revoke':bool(r1),'old_heartbeat_committed_before_rotation':bool(r2),'stale_generation_writes_after_fence':0,'durable_uid_epoch_sequence_verified':True,'capability_without_real_node_denied':True,'runtime_ready_claimed':False},sort_keys=True))
        finally:stop(p)

if __name__=='__main__':main()
