#!/usr/bin/env python3
"""Real native mTLS/mesh ACK protocol; paused ledger fixture, no runtime attestation."""
import base64, copy, hashlib, http.client, json, os, runpy, secrets, socket, ssl, subprocess, tempfile, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
helpers=runpy.run_path(str(ROOT/'tests/node-identity-live.py'))
run,cert,make_ca,fingerprint=(helpers[k] for k in ('run','cert','make_ca','fingerprint'))

def modify_snapshot(state,operation):
    path=state/'cluster.json';envelope=json.loads(path.read_text());assert envelope['format']=='bloodk8s-snapshot-v2'
    assert hashlib.sha256(envelope['payload'].encode()).hexdigest()==envelope['sha256']
    snapshot=json.loads(envelope['payload'])
    def put(kind,name,uid,value):
        value=copy.deepcopy(value);snapshot['revision']+=1
        value['metadata'].update(name=name,uid=uid,resourceVersion=str(snapshot['revision']))
        previous=None;record=dict(kind=kind,namespace_='',name=name,value=value)
        for i,r in enumerate(snapshot['records']):
            if r['kind']==kind and r['name']==name and r['namespace_']=='':previous=copy.deepcopy(r);snapshot['records'][i]=record;break
        if previous is None:snapshot['records'].append(record)
        snapshot['events'].append(dict(revision=snapshot['revision'],action='ADDED' if previous is None else 'MODIFIED',record=copy.deepcopy(record),previous=previous))
    operation(snapshot,put)
    assert len(snapshot['events'])<2048
    payload=json.dumps(snapshot,separators=(',',':'),ensure_ascii=False);envelope.update(payload=payload,sha256=hashlib.sha256(payload.encode()).hexdigest());path.write_text(json.dumps(envelope,separators=(',',':')))

def seed_mesh(state,identities,cluster):
    # Test-only paused durable fixture; real enrollment/heartbeat already
    # happened via TLS. No fake Ready Node, no runtime metadata claimed.
    def create(snapshot,put):
        rows=[]
        for tag in ('a','b'):
            name='worker-'+tag;identity=identities[tag];uid='fixture-node-'+tag
            put('nodes',name,uid,dict(apiVersion='v1',kind='Node',metadata={},status={'conditions':[{'type':'Ready','status':'False','reason':'FixtureWithoutRuntime'}]}))
            rows.append(dict(nodeName=name,nodeUID=uid,epoch=identity['epoch'],podCIDR=f'10.244.{len(rows)+1}.0/24',transportIPv4=identity['ip'],transportPort=51820,publicKey=identity['key'],enrollmentUID=identity['uid'],enrollmentGeneration=identity['generation'],slot=len(rows)+1,retired=False))
        for generation in range(3):put('meshledgers','cluster','fixture-ledger',dict(kind='BloodMeshLedger',metadata={},spec=dict(clusterID=cluster,generation=generation,rows=rows[:generation])))
    modify_snapshot(state,create)

def retire_peer(state):
    def retire(snapshot,put):
        r=next(r for r in snapshot['records'] if r['kind']=='meshledgers');v=copy.deepcopy(r['value']);v['spec']['generation']+=1;v['spec']['rows'][1]['retired']=True;put('meshledgers','cluster',v['metadata']['uid'],v)
    modify_snapshot(state,retire)


def expire_session(state,name):
    def expire(snapshot,put):
        r=next(r for r in snapshot['records'] if r['kind']=='nodeagents' and r['name']==name);v=copy.deepcopy(r['value']);v['status']['lastHeartbeatUnixSeconds']=int(time.time())-60;put('nodeagents',name,v['metadata']['uid'],v)
    modify_snapshot(state,expire)


def main():
    os.umask(0o077)
    for port in (8080,6443):
        with socket.socket() as s:s.settimeout(.2);assert s.connect_ex(('127.0.0.1',port))!=0
    with tempfile.TemporaryDirectory(prefix='mesh-protocol-') as temp:
        work=Path(temp);state=work/'state';state.mkdir(mode=0o700);fakebin=work/'bin';fakebin.mkdir()
        server=ROOT/'bin/bloodk8s';proxy=ROOT/'bin/blood-tls';cri=ROOT/'bin/blood-cri'
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f'{fakebin}:{os.environ["PATH"]}')
        for k in ('BLOODK8S_NETWORK_SYNC','BLOODK8S_CRI_ENDPOINT'):env.pop(k,None)
        wrapper=fakebin/'blood-cri';wrapper.write_text(f'#!/bin/sh\nexec "{cri}" --endpoint "unix://{work}/missing.sock" "$@"\n');wrapper.chmod(0o700)
        run('bash',ROOT/'scripts/api-tls.sh',env=env);ca=work/'ca';make_ca(ca)
        clients={tag:cert(ca,work,'worker-'+tag,'worker-'+tag) for tag in ('a','b')}
        run('python3',ROOT/'scripts/node-transport.py','--state-dir',state,'--ca',ca.with_suffix('.crt'),env=env)
        admin=(state/'auth.token').read_text().strip();contexts={None:ssl.create_default_context(cafile=str(state/'api.crt'))}
        for tag,pair in clients.items():
            ctx=ssl.create_default_context(cafile=str(state/'api.crt'));ctx.load_cert_chain(str(pair[0]),str(pair[1]));contexts[tag]=ctx
        def request(method,path,body=None,identity=None,admin_auth=False,direct=False,headers=None):
            h={'Content-Type':'application/json'} if body is not None else {}
            if admin_auth:h['Authorization']='Bearer '+admin
            h.update(headers or {})
            conn=http.client.HTTPConnection('127.0.0.1',8080,timeout=10) if direct else http.client.HTTPSConnection('127.0.0.1',6443,context=contexts[identity],timeout=10)
            try:
                conn.request(method,path,None if body is None else json.dumps(body,separators=(',',':')),headers=h);res=conn.getresponse();raw=res.read();return res.status,json.loads(raw) if raw.startswith(b'{') else raw
            finally:conn.close()
        def want(code,*args,**kw):
            got,value=request(*args,**kw);assert got==code,(args[0],args[1],got,code);return value
        def start():
            out=open(work/'server.log','ab');p=subprocess.Popen(['flock','-w','10','-F',str(state/'cluster.lock'),'bash',str(ROOT/'scripts/serve-api.sh'),str(server),str(proxy)],cwd=state,env=env,stdout=out,stderr=out);out.close()
            for _ in range(150):
                assert p.poll() is None,'mesh native server exited'
                try:
                    if request('GET','/healthz')[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=15);raise AssertionError('health timeout')
        def stop(p):p.terminate();p.wait(timeout=30)
        ids={};cluster=secrets.token_hex(32);obs={'runtimeReady':True,'networkReady':True,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}
        def prefix(tag):return '/internal/v1/nodes/worker-'+tag
        def mesh(tag):return prefix(tag)+'/session/'+ids[tag]['epoch']+'/mesh-plan'
        def beat(tag):
            ids[tag]['seq']+=1;want(200,'POST',prefix(tag)+'/heartbeat',{'epoch':ids[tag]['epoch'],'sequence':ids[tag]['seq'],'observed':obs},identity=tag)
        def receipt(plan):return hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
        def ack_body(v,seq):
            return dict(nodeUID=v['nodeUID'],enrollmentUid=v['enrollmentUid'],enrollmentGeneration=v['enrollmentGeneration'],epoch=v['epoch'],clusterID=v['plan']['clusterID'],meshGeneration=v['plan']['generation'],receiptDigest=v['receiptDigest'],sequence=seq,applied=True)
        def plan(tag):
            v=want(200,'GET',mesh(tag),identity=tag);assert v['receiptDigest']==receipt(v['plan']) and 'leaseUntilUnixSeconds' not in v;return v
        def ack(tag,v,seq):
            got=want(200,'POST',mesh(tag)+'/ack',ack_body(v,seq),identity=tag)
            assert got['sequence']==seq and got['receiptDigest']==v['receiptDigest'] and 0<got['leaseSeconds']<=30
            assert 0<got['leaseUntilUnixSeconds']-got['observedUnixSeconds']<=30 and abs(time.time()-got['observedUnixSeconds'])<=10
            return got
        p=start()
        try:
            for index,tag in enumerate(('a','b'),1):
                ip=f'192.168.1.{index+1}';key=base64.b64encode(bytes([index])*32).decode()
                e=want(201,'POST','/internal/v1/node-enrollments/worker-'+tag,{'fingerprint':fingerprint(clients[tag]),'transportIPv4':ip,'transportPublicKey':key,'transportPort':51820},admin_auth=True)
                gen=e['spec']['generation'];r=want(200,'POST',prefix(tag)+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':gen},identity=tag)
                ids[tag]=dict(epoch=r['epoch'],generation=gen,uid=e['metadata']['uid'],ip=ip,key=key,seq=0);beat(tag)
            want(403,'GET',mesh('a'),identity='a')
            stop(p);seed_mesh(state,ids,cluster);p=start();beat('a');beat('b')
            a=plan('a');b=plan('b');assert a['plan']['local']['podCIDR']=='10.244.1.0/24' and b['plan']['peers'][0]['nodeName']=='worker-a'
            assert a['plan']['generation']==2 and a['ackSequence']==0
            want(401,'GET',mesh('a'));want(403,'GET',mesh('b'),identity='a');want(403,'GET',mesh('a')+'?x=1',identity='a')
            want(403,'POST',mesh('b')+'/ack',ack_body(b,1),identity='a')
            want(401,'GET',mesh('a'),direct=True,headers={'X-Blood-Node-Name':'worker-a','X-Blood-Node-Fingerprint':fingerprint(clients['a']),'X-Blood-Node-Proof':'a'*64})
            body=ack_body(a,1)
            for replacement in ({'nodeUID':'wrong'},{'enrollmentUid':'wrong'},{'enrollmentGeneration':9},{'epoch':'c'*64},{'clusterID':'d'*64},{'meshGeneration':1},{'receiptDigest':'e'*64},{'sequence':2}):want(409,'POST',mesh('a')+'/ack',{**body,**replacement},identity='a')
            want(422,'POST',mesh('a')+'/ack',{**body,'applied':False},identity='a');want(422,'POST',mesh('a')+'/ack',{**body,'runtimeReady':True},identity='a')
            before=want(200,'GET','/api/v1/nodes/worker-a',admin_auth=True)
            ack('a',a,1);want(409,'POST',mesh('a')+'/ack',body,identity='a');assert plan('a')['ackSequence']==1
            assert want(200,'GET','/api/v1/nodes/worker-a',admin_auth=True)==before
            stop(p);p=start();beat('a');beat('b');assert plan('a')['ackSequence']==1;ack('a',plan('a'),2)
            want(409,'POST',mesh('a')+'/ack',body,identity='a')
            # Revoked active peer prevents all lease renewal until retirement.
            want(200,'DELETE','/internal/v1/node-enrollments/worker-b',admin_auth=True);want(403,'GET',mesh('a'),identity='a');want(403,'POST',mesh('a')+'/ack',ack_body(a,3),identity='a')
            stop(p);retire_peer(state);p=start();beat('a');new=plan('a');assert new['plan']['generation']==3 and not new['plan']['peers'] and new['ackSequence']==2
            want(409,'POST',mesh('a')+'/ack',ack_body(a,3),identity='a');ack('a',new,3)
            # A stale own heartbeat cannot be rescued by repeated ACK or GET.
            stop(p);expire_session(state,'worker-a');p=start();want(403,'GET',mesh('a'),identity='a');want(403,'POST',mesh('a')+'/ack',ack_body(new,4),identity='a')
            beat('a');assert plan('a')['ackSequence']==3;ack('a',plan('a'),4)
            # No internal ACK material through generic Kubernetes API/discovery.
            want(404,'GET','/api/v1/meshacks',admin_auth=True)
            bridge=(state/'node-bridge.token').read_text().strip()
            for file in state.glob('audit*jsonl'):
                text=file.read_text();assert bridge not in text and admin not in text and a['receiptDigest'] not in text
        finally:stop(p)
    print('PASS: real mTLS mesh plan canonical digest, exact identity and sequence, durable ACK lease and restart, peer revocation/retirement, stale plan and heartbeat refusal; no Node Ready fabricated')

if __name__=='__main__':main()
