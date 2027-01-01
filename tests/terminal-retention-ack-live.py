#!/usr/bin/env python3
"""Actual TLS two-phase terminal cleanup/retention tests; synthetic CRI report only.

Real durable enrollment/mesh ACK and scope, no CRI or workload HA claim.
No real containerd or network mutation is permitted in this disposable fixture.
"""
import base64, copy, hashlib, http.client, json, os, runpy, secrets, socket, ssl, subprocess, tempfile, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
helpers=runpy.run_path(str(ROOT/'tests/node-identity-live.py'))
run,cert,make_ca,fingerprint=(helpers[k] for k in ('run','cert','make_ca','fingerprint'))

def main():
    os.umask(0o077)
    backend=int(os.environ.get("BLOODK8S_TEST_NATIVE_PORT","8080"));tls=int(os.environ.get("BLOODK8S_TEST_TLS_PORT","6443"))
    assert backend!=tls and 1024<=backend<=65535 and 1024<=tls<=65535
    assert not Path("/run/bloodk8s/containerd.sock").exists(),"refuse real runtime"
    for port in (backend,tls):
        with socket.socket() as s:s.settimeout(.2);assert s.connect_ex(('127.0.0.1',port))!=0
    with tempfile.TemporaryDirectory(prefix='terminal-ack-qa-') as temp:
        work=Path(temp);state=work/'state';state.mkdir(mode=0o700);fakebin=work/'bin';fakebin.mkdir()
        server=ROOT/'bin/bloodk8s';proxy=ROOT/'bin/blood-tls';cri=ROOT/'bin/blood-cri'
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f'{fakebin}:{os.environ["PATH"]}')
        for k in ('BLOODK8S_NETWORK_SYNC','BLOODK8S_CRI_ENDPOINT','BLOODK8S_RUNTIME_GUARD'):env.pop(k,None)
        wrapper=fakebin/'blood-cri';wrapper.write_text(f'#!/bin/sh\nexec "{cri}" --endpoint "unix://{work}/missing.sock" "$@"\n');wrapper.chmod(0o700)
        run('bash',ROOT/'scripts/api-tls.sh',env=env);ca=work/'ca';make_ca(ca)
        clients={tag:cert(ca,work,'worker-'+tag,'worker-'+tag) for tag in ('a','b')}
        run('python3',ROOT/'scripts/node-transport.py','--state-dir',state,'--ca',ca.with_suffix('.crt'),env=env)
        admin=(state/'auth.token').read_text().strip();contexts={None:ssl.create_default_context(cafile=str(state/'api.crt'))}
        for tag,pair in clients.items():
            ctx=ssl.create_default_context(cafile=str(state/'api.crt'));ctx.load_cert_chain(str(pair[0]),str(pair[1]));contexts[tag]=ctx
        def request(method,path,body=None,identity=None,admin_auth=False,direct=False,headers=None,token=None,raw_response=False):
            h={'Content-Type':'application/json'} if body is not None else {}
            if admin_auth:h['Authorization']='Bearer '+admin
            if token:h['Authorization']='Bearer '+token
            h.update(headers or {})
            conn=http.client.HTTPConnection('127.0.0.1',backend,timeout=30) if direct else http.client.HTTPSConnection('127.0.0.1',tls,context=contexts[identity],timeout=30)
            try:
                conn.request(method,path,None if body is None else json.dumps(body,separators=(',',':')),headers=h);res=conn.getresponse();raw=res.read(2*1024*1024+1);assert len(raw)<=2*1024*1024
                if raw_response:return res.status,raw,dict((k.lower(),v) for k,v in res.getheaders())
                return res.status,json.loads(raw) if raw.startswith(b'{') else raw
            finally:conn.close()
        def want(code,*args,**kw):
            got,value=request(*args,**kw);assert got==code,(args[0],args[1].split('/session/')[0],got,code);return value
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
        def seed_pod(node_uid,epoch):
            ap=state/'cluster.json';doc=json.loads(ap.read_text());assert doc['format']=='bloodk8s-snapshot-v2' and hashlib.sha256(doc['payload'].encode()).hexdigest()==doc['sha256']
            snap=json.loads(doc['payload']);snap['revision']+=1;rv=snap['revision'];uid=f'bloodk8s-{rv}'
            record={'kind':'pods','namespace_':'default','name':'terminal-ack-fixture','value':{'apiVersion':'v1','kind':'Pod','metadata':{'name':'terminal-ack-fixture','namespace':'default','uid':uid,'resourceVersion':str(rv),'annotations':{'bloodk8s.io/binding-node-uid':node_uid,'bloodk8s.io/binding-node-epoch':epoch}},'spec':{'nodeName':'worker-a','restartPolicy':'Never','containers':[{'name':'main','image':'busybox:1.36.1'}]},'status':{'phase':'Pending'}}}
            snap['records'].append(copy.deepcopy(record));snap['events'].append({'revision':rv,'action':'ADDED','record':copy.deepcopy(record),'previous':None});doc['payload']=json.dumps(snap,separators=(',',':'));doc['sha256']=hashlib.sha256(doc['payload'].encode()).hexdigest();ap.write_text(json.dumps(doc,separators=(',',':')))
            return uid
        scope='/api/v1/namespaces/default/pods/terminal-ack-fixture'
        def workload(tag):return prefix(tag)+'/session/'+ids[tag]['epoch']+'/workloads/default/terminal-ack-fixture'
        p=start()
        try:
            enroll('a',1);enroll('b',2)
            a=wait_plan('a',lambda v:v['plan']['generation']==2 and len(v['plan']['peers'])==1)
            b=wait_plan('b',lambda v:v['plan']['generation']==2 and len(v['plan']['peers'])==1)
            cordoned(wait_node('a',lambda n:n['metadata']['uid']==a['nodeUID']))
            stop(p);p=None;uid=seed_pod(a['nodeUID'],ids['a']['epoch']);p=start()
            beat('a');beat('b');a=plan('a');ack('a',a,a['ackSequence']+1)
            item=want(200,'GET',workload('a'),identity='a')
            cid=hashlib.sha256(b'terminal-ack-container').hexdigest();sid=hashlib.sha256(b'terminal-ack-sandbox').hexdigest()
            report={'uid':uid,'resourceVersion':item['metadata']['resourceVersion'],'sequence':1,'meshGeneration':a['plan']['generation'],'receiptDigest':a['receiptDigest'],'sandbox':{'id':sid,'podIP':'10.244.1.2'},'containers':[{'name':'main','id':cid,'state':'EXITED','restartCount':0,'exitCode':0}]}
            pending=want(200,'POST',workload('a')+'/runtime-status',report,identity='a')
            q=pending['terminalCleanup'];assert q['state']=='Pending' and q['terminalReportSequence']==1 and q['sandboxId']==sid
            assert pending['runtimeSpecAvailable'] is False and pending['metadata']['uid']==uid
            assert want(200,'GET',scope,admin_auth=True)['status']['phase']=='Succeeded'
            want(409,'DELETE',scope,admin_auth=True)
            content=b'SYNTHETIC-FINAL-LOG-RETAINED-ONLY-ON-DISPOSABLE-WORKER'
            desc={'name':'main','containerId':cid,'attempt':0,'logDigest':hashlib.sha256(content).hexdigest(),'logBytes':len(content),'truncated':False}
            cleanup={'uid':uid,'resourceVersion':pending['metadata']['resourceVersion'],'terminalReportSequence':1,'meshGeneration':a['plan']['generation'],'receiptDigest':a['receiptDigest'],'sandboxId':sid,'runtimeAbsent':True,'logs':[desc]}
            early={'uid':uid,'resourceVersion':pending['metadata']['resourceVersion'],'terminalReportSequence':1,'meshGeneration':a['plan']['generation'],'receiptDigest':a['receiptDigest'],'logDescriptorDigest':hashlib.sha256(json.dumps([desc],separators=(',',':')).encode()).hexdigest(),'retentionConfirmed':True}
            want(409,'POST',workload('a')+'/retention-ack',early,identity='a')
            path=workload('a')+'/cleanup-ack'
            want(403,'POST',path,cleanup,identity='b');want(404,'POST',workload('b')+'/cleanup-ack',cleanup,identity='b');want(401,'POST',path,cleanup,admin_auth=True)
            for changes,code in (({'uid':'bloodk8s-99999'},409),({'resourceVersion':'1'},409),({'terminalReportSequence':2},409),({'meshGeneration':99},403),({'receiptDigest':'f'*64},403),({'sandboxId':'e'*64},409),({'runtimeAbsent':False},422),({'logs':[]},422),({'logs':[dict(desc,containerId='a'*64)]},422),({'logs':[dict(desc,logBytes=65537)]},422)):
                want(code,'POST',path,cleanup|changes,identity='a')
            complete=want(200,'POST',path,cleanup,identity='a');q=complete['terminalCleanup']
            assert q['state']=='Complete' and q['retentionConfirmed'] is False and q['logs']==[desc]
            assert complete['metadata']['uid']==uid and complete['metadata']['resourceVersion']!=pending['metadata']['resourceVersion']
            assert 'podIP' not in want(200,'GET',scope,admin_auth=True)['status']
            want(409,'DELETE',scope,admin_auth=True)
            want(409,'POST',path,cleanup,identity='a')
            # Real process restart between the two authenticated protocol
            # acknowledgements. The unconfirmed phase must survive exactly.
            stop(p);p=None;p=start();beat('a');beat('b');a=plan('a');ack('a',a,a['ackSequence']+1)
            after=want(200,'GET',workload('a'),identity='a');assert after['terminalCleanup']==q and after['metadata']==complete['metadata']
            want(409,'DELETE',scope,admin_auth=True)
            # Retention wire is exact and independently authorized.
            retention={'uid':uid,'resourceVersion':after['metadata']['resourceVersion'],'terminalReportSequence':1,'meshGeneration':a['plan']['generation'],'receiptDigest':a['receiptDigest'],'logDescriptorDigest':hashlib.sha256(json.dumps(after['terminalCleanup']['logs'],separators=(',',':'),ensure_ascii=False).encode()).hexdigest(),'retentionConfirmed':True}
            path=workload('a')+'/retention-ack'
            want(403,'POST',path,retention,identity='b');want(404,'POST',workload('b')+'/retention-ack',retention,identity='b');want(401,'POST',path,retention,admin_auth=True)
            for changes,code in (({'uid':'bloodk8s-99999'},409),({'resourceVersion':'1'},409),({'terminalReportSequence':2},409),({'meshGeneration':99},403),({'receiptDigest':'e'*64},403),({'logDescriptorDigest':'f'*64},409),({'retentionConfirmed':False},422),({'logDescriptorDigest':'not-hex'},422)):
                want(code,'POST',path,retention|changes,identity='a')
            confirmed=want(200,'POST',path,retention,identity='a');expected=dict(q,retentionConfirmed=True)
            assert confirmed['terminalCleanup']==expected and confirmed['metadata']['uid']==uid
            want(409,'POST',path,retention,identity='a')
            want(200,'DELETE',scope,admin_auth=True);want(404,'GET',scope,admin_auth=True)
            for f in state.glob('audit*jsonl'):
                raw=f.read_bytes();assert content not in raw and desc['logDigest'].encode() not in raw
            print('PASS: actual TLS two-phase terminal cleanup/retention ACK, exact descriptor and cross-node fencing, durable false phase across restart, refusal of premature deletion, final cleanup permits deletion; synthetic CRI observation only')
        finally:
            if p is not None:stop(p)

if __name__=='__main__':main()
