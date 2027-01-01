#!/usr/bin/env python3
"""Real native mTLS Node materialization/mesh allocation and ACK protocol; no runtime attestation."""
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
        clients={tag:cert(ca,work,'worker-'+tag,'worker-'+tag) for tag in ('a','b','c')}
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
        ids={};obs={'runtimeReady':True,'networkReady':True,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}
        def prefix(tag):return '/internal/v1/nodes/worker-'+tag
        def mesh(tag):return prefix(tag)+'/session/'+ids[tag]['epoch']+'/mesh-plan'
        def beat(tag):
            ids[tag]['seq']+=1;want(200,'POST',prefix(tag)+'/heartbeat',{'epoch':ids[tag]['epoch'],'sequence':ids[tag]['seq'],'observed':obs},identity=tag)
        def receipt(plan):return hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
        def ack_body(v,seq):
            return dict(nodeUID=v['nodeUID'],enrollmentUid=v['enrollmentUid'],enrollmentGeneration=v['enrollmentGeneration'],epoch=v['epoch'],clusterID=v['plan']['clusterID'],meshGeneration=v['plan']['generation'],receiptDigest=v['receiptDigest'],sequence=seq,applied=True)
        def plan(tag):
            v=want(200,'GET',mesh(tag),identity=tag);assert v['receiptDigest']==receipt(v['plan']) and 'leaseUntilUnixSeconds' not in v;return v
        def wait_plan(tag,predicate):
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                code,v=request('GET',mesh(tag),identity=tag)
                if code==200 and predicate(v):
                    assert v['receiptDigest']==receipt(v['plan'])
                    return v
                assert code in (200,403,404,409,503),(code,v)
                time.sleep(.15)
            raise AssertionError('materialized mesh plan unavailable')
        def wait_node(tag,predicate):
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                code,v=request('GET','/api/v1/nodes/worker-'+tag,admin_auth=True)
                if code==200 and predicate(v):return v
                assert code in (200,404,503),(code,v)
                time.sleep(.15)
            raise AssertionError('materialized Node unavailable')
        def condition(node,kind):
            return next(c for c in node['status']['conditions'] if c['type']==kind)
        def cordoned(node):
            assert node['spec']['unschedulable'] is True
            assert node['status']['allocatable']=={'cpu':'0m','memory':'0','pods':'0'}
            assert condition(node,'Ready')['status']!='True'
        def enroll(tag,index):
            ip=f'192.168.1.{index+1}';key=base64.b64encode(bytes([index])*32).decode()
            e=want(201,'POST','/internal/v1/node-enrollments/worker-'+tag,{'fingerprint':fingerprint(clients[tag]),'transportIPv4':ip,'transportPublicKey':key,'transportPort':51820},admin_auth=True)
            gen=e['spec']['generation'];r=want(200,'POST',prefix(tag)+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':gen},identity=tag)
            ids[tag]=dict(epoch=r['epoch'],generation=gen,uid=e['metadata']['uid'],ip=ip,key=key,seq=0)
            # Registration/transport enrollment without fresh heartbeat is
            # not sufficient to publish a Node.
            want(404,'GET','/api/v1/nodes/worker-'+tag,admin_auth=True)
            beat(tag)
        def ack(tag,v,seq):
            got=want(200,'POST',mesh(tag)+'/ack',ack_body(v,seq),identity=tag)
            assert got['sequence']==seq and got['receiptDigest']==v['receiptDigest'] and 0<got['leaseSeconds']<=30
            assert 0<got['leaseUntilUnixSeconds']-got['observedUnixSeconds']<=30 and abs(time.time()-got['observedUnixSeconds'])<=10
            return got
        p=start()
        try:
            enroll('a',1);enroll('b',2)
            # No offline Node or ledger seeding: actual authenticated durable
            # enrollment and heartbeats drive native reconciliation.
            a=wait_plan('a',lambda v:v['plan']['generation']==2 and len(v['plan']['peers'])==1)
            b=wait_plan('b',lambda v:v['plan']['generation']==2 and len(v['plan']['peers'])==1)
            assert a['plan']['local']['podCIDR']=='10.244.1.0/24' and b['plan']['local']['podCIDR']=='10.244.2.0/24'
            assert b['plan']['peers'][0]['nodeName']=='worker-a' and a['ackSequence']==0
            assert a['plan']['clusterID']==b['plan']['clusterID']
            node_a=wait_node('a',lambda n:n['spec'].get('podCIDR')=='10.244.1.0/24')
            node_b=wait_node('b',lambda n:n['spec'].get('podCIDR')=='10.244.2.0/24')
            for node,planv in ((node_a,a),(node_b,b)):
                cordoned(node)
                assert node['metadata']['uid']==planv['nodeUID'] and node['metadata']['uid'].startswith('bloodk8s-')
                assert node['status']['capacity']=={'cpu':'1000m','memory':'1048576','pods':'10'}
                assert condition(node,'Bloodk8sMeshLease')['status']=='False'
            assert 'transportPublicKey' not in json.dumps(node_a) and ids['a']['key'] not in json.dumps(node_a)
            want(401,'GET',mesh('a'));want(403,'GET',mesh('b'),identity='a');want(403,'GET',mesh('a')+'?x=1',identity='a')
            want(403,'POST',mesh('b')+'/ack',ack_body(b,1),identity='a')
            want(401,'GET',mesh('a'),direct=True,headers={'X-Blood-Node-Name':'worker-a','X-Blood-Node-Fingerprint':fingerprint(clients['a']),'X-Blood-Node-Proof':'a'*64})
            body=ack_body(a,1)
            for replacement in ({'nodeUID':'wrong'},{'enrollmentUid':'wrong'},{'enrollmentGeneration':9},{'epoch':'c'*64},{'clusterID':'d'*64},{'meshGeneration':1},{'receiptDigest':'e'*64},{'sequence':2}):want(409,'POST',mesh('a')+'/ack',{**body,**replacement},identity='a')
            want(422,'POST',mesh('a')+'/ack',{**body,'applied':False},identity='a');want(422,'POST',mesh('a')+'/ack',{**body,'runtimeReady':True},identity='a')
            ack('a',a,1);want(409,'POST',mesh('a')+'/ack',body,identity='a');assert plan('a')['ackSequence']==1
            # Protocol fixture supplies reported heartbeat and ACK values.
            # Even these matching observations cannot activate Node Ready.
            observed=wait_node('a',lambda n:condition(n,'Bloodk8sMeshLease')['status']=='True')
            assert observed['metadata']['uid']==node_a['metadata']['uid']
            cordoned(observed)
            assert condition(observed,'Ready')['reason']=='RemoteExecutionNotActivated'
            cap=prefix('a')+'/session/'+ids['a']['epoch']+'/execution-capability'
            # This fixture has no reserved real sandbox/Service lease. Even
            # a well-shaped reported owner/inventory claim cannot create an
            # execution capability, and generic Kubernetes API cannot see it.
            first=want(200,'GET',cap,identity='a')
            assert first=={'sequence':0,'leaseUntilUnixSeconds':0,'active':False}
            body_cap={'sequence':1,'meshGeneration':a['plan']['generation'],'meshReceiptDigest':a['receiptDigest'],
                      'serviceProof':{'stateRevision':1,'expiresAt':int(time.time())+5,'servicePlanDigest':'d'*64},
                      'assignmentCount':0,'assignmentDigest':hashlib.sha256(b'[]').hexdigest(),'sandboxCount':0,
                      'ownerGuard':True,'runtimeInventoryVerified':True}
            want(409,'POST',cap,body_cap,identity='a')
            want(403,'POST',cap,body_cap,identity='b')
            want(401,'POST',cap,body_cap,admin_auth=True)
            want(409,'POST',cap,dict(body_cap,sequence=2),identity='a')
            want(422,'POST',cap,dict(body_cap,ready=True),identity='a')
            assert want(200,'GET',cap,identity='a')==first
            want(404,'GET','/api/v1/nodecapabilities',admin_auth=True)
            fake={'apiVersion':'v1','kind':'Pod','metadata':{'name':'bloodk8s-health-user'},'spec':{'containers':[{'name':'main','image':'busybox'}]}}
            want(403,'POST','/api/v1/namespaces/kube-system/pods',fake,admin_auth=True)
            fake['metadata']={'name':'forged','annotations':{'bloodk8s.io/worker-health-probe':'fake/fake'}}
            want(422,'POST','/api/v1/namespaces/kube-system/pods',fake,admin_auth=True)


            stop(p);p=start();beat('a');beat('b');assert plan('a')['ackSequence']==1;ack('a',plan('a'),2)
            want(409,'POST',mesh('a')+'/ack',body,identity='a')
            # Revoked active peer prevents all lease renewal until retirement.
            want(200,'DELETE','/internal/v1/node-enrollments/worker-b',admin_auth=True)
            new=wait_plan('a',lambda v:v['plan']['generation']==3 and not v['plan']['peers'])
            assert new['ackSequence']==2
            fenced=wait_node('b',lambda n:condition(n,'Ready')['reason']=='RemoteIdentityFenced')
            assert fenced['metadata']['uid']==node_b['metadata']['uid']
            cordoned(fenced)
            want(409,'POST',mesh('a')+'/ack',ack_body(a,3),identity='a');ack('a',new,3)
            # A stale own heartbeat cannot be rescued by repeated ACK or GET.
            stop(p);expire_session(state,'worker-a');p=start();want(403,'GET',mesh('a'),identity='a');want(403,'POST',mesh('a')+'/ack',ack_body(new,4),identity='a')
            stale=wait_node('a',lambda n:condition(n,'Ready')['reason']=='RemoteHeartbeatUnavailable')
            assert stale['metadata']['uid']==node_a['metadata']['uid']
            cordoned(stale)
            beat('a');assert plan('a')['ackSequence']==3;ack('a',plan('a'),4)
            # Retired slot 2 must never be reused by a third enrolled worker.
            enroll('c',3)
            third=wait_plan('c',lambda v:v['plan']['generation']==4 and len(v['plan']['peers'])==1)
            assert third['plan']['local']['podCIDR']=='10.244.3.0/24'
            third_node=wait_node('c',lambda n:n['spec'].get('podCIDR')=='10.244.3.0/24')
            cordoned(third_node)
            # Registered new epoch cannot adopt the prior Node UID/binding.
            old_epoch=ids['a']['epoch'];old_uid=node_a['metadata']['uid']
            replaced=want(200,'POST',prefix('a')+'/register',{'previousEpoch':old_epoch,'nonce':secrets.token_hex(32),'enrollmentGeneration':ids['a']['generation']},identity='a')
            ids['a']['epoch']=replaced['epoch'];ids['a']['seq']=0;beat('a')
            assert ids['a']['epoch']!=old_epoch
            want(403,'GET',mesh('a'),identity='a')
            old_node=wait_node('a',lambda n:condition(n,'Ready')['reason']=='RemoteIdentityFenced')
            assert old_node['metadata']['uid']==old_uid and old_node['metadata']['annotations']['bloodk8s.io/worker-session-epoch']==old_epoch
            cordoned(old_node)
            # No internal ACK material through generic Kubernetes API/discovery.
            want(404,'GET','/api/v1/meshacks',admin_auth=True)
            bridge=(state/'node-bridge.token').read_text().strip()
            for file in state.glob('audit*jsonl'):
                text=file.read_text();assert bridge not in text and admin not in text and a['receiptDigest'] not in text
        finally:stop(p)
    print('PASS: real mTLS materializes cordoned Nodes, allocates durable CIDRs without seeded ledger, exact mesh ACK sequence/restart, revocation/retirement, stale heartbeat recovery, no tombstone reuse or UID transfer; no Node Ready fabricated')

if __name__=='__main__':main()
