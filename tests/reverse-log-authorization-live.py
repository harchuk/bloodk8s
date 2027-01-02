#!/usr/bin/env python3
"""Actual TLS reverse-log authorization and audit tests; synthetic CRI report only.

Real durable enrollment/mesh ACK and scope, no CRI or workload HA claim.
No real containerd or network mutation is permitted in this disposable fixture.
"""
import base64, concurrent.futures, copy, fcntl, hashlib, http.client, json, os, runpy, secrets, socket, ssl, subprocess, tempfile, time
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
    with tempfile.TemporaryDirectory(prefix='reverse-log-qa-') as temp:
        work=Path(temp);state=work/'state';state.mkdir(mode=0o700);fakebin=work/'bin';fakebin.mkdir()
        server=ROOT/'bin/bloodk8s';proxy=ROOT/'bin/blood-tls';cri=ROOT/'bin/blood-cri'
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f'{fakebin}:{os.environ["PATH"]}')
        for k in ('BLOODK8S_NETWORK_SYNC','BLOODK8S_CRI_ENDPOINT','BLOODK8S_RUNTIME_GUARD'):env.pop(k,None)
        wrapper=fakebin/'blood-cri';wrapper.write_text(f'#!/bin/sh\nexec "{cri}" --endpoint "unix://{work}/missing.sock" "$@"\n');wrapper.chmod(0o700)
        run('bash',ROOT/'scripts/api-tls.sh',env=env);ca=work/'ca';make_ca(ca)
        clients={tag:cert(ca,work,'worker-'+tag,'worker-'+tag) for tag in ('a','b')}
        run('python3',ROOT/'scripts/node-transport.py','--state-dir',state,'--ca',ca.with_suffix('.crt'),env=env)
        users={}
        for name in ('log-reader','pod-reader'):
            run('bash',ROOT/'scripts/auth-readers.sh','add-rbac',name,env=env)
            row=run('bash',ROOT/'scripts/auth-readers.sh','read',name,env=env).decode().split();assert row[0]=='-';users[name]=row[1]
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
        scope='/api/v1/namespaces/default/pods'
        public=scope+'/log-fixture/log?container=main&tailLines=2&timestamps=true'
        rolepath='/apis/rbac.authorization.k8s.io/v1/namespaces/default'
        payload=b'SYNTHETIC-PRIVATE-LOG-PAYLOAD\nline two\n'
        def bind(name):
            return {'apiVersion':'rbac.authorization.k8s.io/v1','kind':'RoleBinding','metadata':{'name':name},'subjects':[{'apiGroup':'rbac.authorization.k8s.io','kind':'User','name':name}],'roleRef':{'apiGroup':'rbac.authorization.k8s.io','kind':'Role','name':name}}
        def role(name,resource):
            return {'apiVersion':'rbac.authorization.k8s.io/v1','kind':'Role','metadata':{'name':name},'rules':[{'apiGroups':[''],'resources':[resource],'verbs':['get']}]}
        def seed_pod(node_uid,epoch):
            ap=state/'cluster.json';doc=json.loads(ap.read_text());assert doc['format']=='bloodk8s-snapshot-v2' and hashlib.sha256(doc['payload'].encode()).hexdigest()==doc['sha256']
            snap=json.loads(doc['payload']);snap['revision']+=1;rv=snap['revision'];uid=f'bloodk8s-{rv}'
            record={'kind':'pods','namespace_':'default','name':'log-fixture','value':{'apiVersion':'v1','kind':'Pod','metadata':{'name':'log-fixture','namespace':'default','uid':uid,'resourceVersion':str(rv),'annotations':{'bloodk8s.io/binding-node-uid':node_uid,'bloodk8s.io/binding-node-epoch':epoch}},'spec':{'nodeName':'worker-a','restartPolicy':'Never','containers':[{'name':'main','image':'busybox:1.36.1'}]},'status':{'phase':'Pending'}}}
            snap['records'].append(copy.deepcopy(record));snap['events'].append({'revision':rv,'action':'ADDED','record':copy.deepcopy(record),'previous':None});doc['payload']=json.dumps(snap,separators=(',',':'));doc['sha256']=hashlib.sha256(doc['payload'].encode()).hexdigest();ap.write_text(json.dumps(doc,separators=(',',':')))
            return uid
        def log_requests(tag):return prefix(tag)+'/session/'+ids[tag]['epoch']+'/log-requests'
        def workload(tag):return prefix(tag)+'/session/'+ids[tag]['epoch']+'/workloads/default/log-fixture'
        def next_request():
            end=time.monotonic()+8
            while time.monotonic()<end:
                got=want(200,'GET',log_requests('a'),identity='a')
                assert got['kind']=='LogRequestList' and len(got['items'])<=1
                if got['items']:return got['items'][0]
                time.sleep(.05)
            raise AssertionError('actual reverse queue request not seen')
        def answer(row,content=payload,result='ok',**changes):
            v={k:row[k] for k in ('nodeUID','epoch','podUID','containerID','attempt')}
            return dict(v,result=result,logBase64=base64.b64encode(content).decode())|changes
        def reply_path(row,tag='a'):return log_requests(tag)+'/'+row['requestId']
        def disclosure_category(code,raw):
            # Only known fixed server error messages are classified. Never
            # print response bodies, log bytes, nonces, session or credentials.
            if code==200:return 'success'
            if code==503:
                try:v=json.loads(raw)
                except (ValueError,UnicodeError):return 'unknown-503'
                if not isinstance(v,dict) or v.get('reason')!='ServiceUnavailable' or v.get('code')!=503:return 'unknown-503'
                message=v.get('message')
                if message=='Audit journal unavailable; mutation not attempted':return 'audit-unavailable'
                if message=='Container log unavailable':return 'container-unavailable'
                if message=='Control-plane writer unavailable':return 'writer-unavailable'
                return 'unknown-503'
            if code==403:return 'forbidden'
            if code==401:return 'unauthorized'
            return 'other-error'
        def safe_response(code,raw,h,row=None,started=None):
            return {'status':code,'category':disclosure_category(code,raw),'bodyBytes':len(raw),
                    'payloadPresent':payload in raw or base64.b64encode(payload) in raw,
                    'noStore':h.get('cache-control')=='no-store','nosniff':h.get('x-content-type-options')=='nosniff',
                    'textPlain':h.get('content-type','').startswith('text/plain'),
                    'elapsedMs':round((time.monotonic()-started)*1000) if started is not None else None,
                    'deadlineRemainingSeconds':row['expiresAt']-int(time.time()) if row is not None else None}
        def successful_log(code,raw,h,expected):
            return code==200 and raw==expected and h.get('cache-control')=='no-store' and h.get('x-content-type-options')=='nosniff' and h.get('content-type','').startswith('text/plain')
        p=start()
        try:
            for name,resource in (('log-reader','pods/log'),('pod-reader','pods')):
                want(201,'POST',rolepath+'/roles',role(name,resource),admin_auth=True)
                want(201,'POST',rolepath+'/rolebindings',bind(name),admin_auth=True)
            enroll('a',1);enroll('b',2)
            a=wait_plan('a',lambda v:v['plan']['generation']==2 and len(v['plan']['peers'])==1)
            b=wait_plan('b',lambda v:v['plan']['generation']==2 and len(v['plan']['peers'])==1)
            cordoned(wait_node('a',lambda n:n['metadata']['uid']==a['nodeUID']))
            stop(p);p=None;uid=seed_pod(a['nodeUID'],ids['a']['epoch']);p=start()
            seq=0;cid=hashlib.sha256(b'log-fixture-container').hexdigest();sid=hashlib.sha256(b'log-fixture-sandbox').hexdigest()
            def renew():
                nonlocal seq
                beat('a');beat('b');a=plan('a');ack('a',a,a['ackSequence']+1)
                item=want(200,'GET',workload('a'),identity='a');seq+=1
                report={'uid':uid,'resourceVersion':item['metadata']['resourceVersion'],'sequence':seq,'meshGeneration':a['plan']['generation'],'receiptDigest':a['receiptDigest'],'sandbox':{'id':sid,'podIP':'10.244.1.2'},'containers':[{'name':'main','id':cid,'state':'RUNNING','restartCount':0}]}
                want(200,'POST',workload('a')+'/runtime-status',report,identity='a')
            renew()
            reader=users['log-reader'];podreader=users['pod-reader']
            want(200,'GET',scope+'/log-fixture',token=podreader)
            want(403,'GET',public,token=podreader);want(403,'GET',scope+'/log-fixture',token=reader)
            want(401,'GET',public);want(403,'GET',public,identity='a')
            assert want(200,'GET',log_requests('a'),identity='a')['items']==[]
            want(403,'GET',log_requests('a'),identity='b');want(401,'GET',log_requests('a'),admin_auth=True)
            # Actual OS-held lock blocks the native audit append, and no
            # request can enter the reverse queue or disclose contents.
            with (state/'audit.lock').open('r+b') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                code,raw,_=request('GET',public,token=reader,raw_response=True)
                assert code==503 and payload not in raw
                fcntl.flock(lock,fcntl.LOCK_UN)
            assert want(200,'GET',log_requests('a'),identity='a')['items']==[]
            (state/'audit.jsonl').chmod(0o644)
            try:
                code,raw,_=request('GET',public,token=reader,raw_response=True);assert code==503 and payload not in raw
            finally:(state/'audit.jsonl').chmod(0o600)
            assert want(200,'GET',log_requests('a'),identity='a')['items']==[]
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                renew();future=pool.submit(request,'GET',public,token=reader,raw_response=True);row=next_request()
                assert row['nodeUID']==a['nodeUID'] and row['podUID']==uid and row['epoch']==ids['a']['epoch'] and row['containerID']==cid and row['attempt']==0
                assert row['tailLines']==2 and row['timestamps'] is True
                assert want(200,'GET',log_requests('b'),identity='b')['items']==[]
                want(403,'POST',reply_path(row),answer(row),identity='b')
                want(409,'POST',reply_path(row,'b'),answer(row),identity='b')
                for changes in ({'podUID':'bloodk8s-99999'},{'containerID':'f'*64},{'attempt':1},{'nodeUID':'bloodk8s-99999'},{'epoch':'e'*64},{'logBase64':'!invalid!'},{'logBase64':base64.b64encode(b'overflow'*9000).decode()}):
                    want(422,'POST',reply_path(row),answer(row,**changes),identity='a')
                want(200,'POST',reply_path(row),answer(row),identity='a')
                code,raw,h=future.result(timeout=25);assert successful_log(code,raw,h,payload),safe_response(code,raw,h,row)
                want(409,'POST',reply_path(row),answer(row),identity='a')
                # Simultaneous asynchronous log disclosure and normal native
                # mutation exercise the *same* OS audit append lock. A lock
                # conflict is allowed to fail closed, but every accepted
                # mutation must have its durable pre-event, and no accepted
                # log may lose its paired pre-event/prepared audit metadata.
                config_scope='/api/v1/namespaces/default/configmaps'
                # Collection POST audit intentionally omits names from body.
                # Precreate, then race named PATCHes to verify exact path IDs
                # and avoid asking the metadata-only audit to log body fields.
                for i in range(4):
                    name=f'audit-race-{i}'
                    body={'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':name},'data':{'key':'before'}}
                    want(201,'POST',config_scope,body,admin_auth=True)
                renew();future=pool.submit(request,'GET',public,token=reader,raw_response=True);row=next_request()
                writes={}
                for i in range(4):
                    name=f'audit-race-{i}'
                    writes[name]=pool.submit(request,'PATCH',config_scope+'/'+name,{'data':{'key':'after'}},admin_auth=True,headers={'Content-Type':'application/merge-patch+json'})
                reply=pool.submit(request,'POST',reply_path(row),answer(row),identity='a')
                accepted=[]
                for name,task in writes.items():
                    status,_=task.result(timeout=15);assert status in (200,503)
                    if status==200:accepted.append(name)
                assert accepted,'no successful concurrent mutation exercised'
                status,_=reply.result(timeout=15)
                if status==503:
                    # Contention can deny the pre-append; retry same nonce
                    # only if no result has committed. A 409 means it already
                    # committed, in which case original request still decides.
                    status,_=request('POST',reply_path(row),answer(row),identity='a')
                assert status in (200,409)
                code,raw,h=future.result(timeout=25)
                assert code in (200,503) and (successful_log(code,raw,h,payload) if code==200 else payload not in raw and base64.b64encode(payload) not in raw),safe_response(code,raw,h,row)
                for name in accepted:assert want(200,'GET',config_scope+'/'+name,admin_auth=True)['data']['key']=='after'
                # A genuinely empty successful response differs from an
                # unavailable worker response; neither is silently fabricated.
                # The reactor's node POST completion audit and the offloaded
                # public prepared audit share one nonblocking exclusive lock.
                # If that exact known refusal races with an accepted node
                # result, use a fresh authenticated request/nonce (never
                # reuse a consumed reply or reinterpret a refusal as success).
                def qualify_empty_or_unavailable(result):
                    prior_nonce=None
                    for retry in range(3):
                        renew();started=time.monotonic()
                        deferred=pool.submit(request,'GET',public,token=reader,raw_response=True)
                        selected=next_request()
                        assert selected['requestId']!=prior_nonce,"fresh log request reused a prior nonce"
                        assert selected['nodeUID']==a['nodeUID'] and selected['podUID']==uid and selected['epoch']==ids['a']['epoch'] and selected['containerID']==cid and selected['attempt']==0
                        want(200,'POST',reply_path(selected),answer(selected,b'',result=result),identity='a')
                        outcome,content,headers=deferred.result(timeout=25)
                        summary=safe_response(outcome,content,headers,selected,started)
                        assert not summary['payloadPresent'],summary
                        category=summary['category']
                        # Node result accepted once. A deferred denial must
                        # not resurrect the consumed broker entry.
                        want(409,'POST',reply_path(selected),answer(selected,b'',result=result),identity='a')
                        if category=='audit-unavailable':
                            prior_nonce=selected['requestId']
                            print(f"Exact synthetic log {result} post-accept audit refusal; bounded fresh request retry={retry+1}",flush=True)
                            continue
                        if result=='ok':
                            assert successful_log(outcome,content,headers,b''),summary
                        else:
                            assert category=='container-unavailable' and headers.get('cache-control')=='no-store',summary
                        print(f"Exact synthetic log {result} distinction verified; audit retries={retry}",flush=True)
                        return
                    raise AssertionError(f"exact synthetic log {result} never qualified after three explicit audit-contention refusals")
                qualify_empty_or_unavailable('ok')
                qualify_empty_or_unavailable('unavailable')
                # Revoke only the RoleBinding while request is pending. A
                # worker cannot resurrect authority by delivering reply data.
                renew();future=pool.submit(request,'GET',public,token=reader,raw_response=True);row=next_request()
                want(200,'DELETE',rolepath+'/rolebindings/log-reader',admin_auth=True)
                assert want(200,'GET',log_requests('a'),identity='a')['items']==[]
                want(409,'POST',reply_path(row),answer(row),identity='a')
                code,raw,h=future.result(timeout=25);assert code==403 and payload not in raw
                want(201,'POST',rolepath+'/rolebindings',bind('log-reader'),admin_auth=True)
                # Node certificate authority is separately revocable. Once
                # removed, the old cert cannot satisfy an in-flight request.
                renew();future=pool.submit(request,'GET',public,token=reader,raw_response=True);row=next_request()
                want(200,'DELETE','/internal/v1/node-enrollments/worker-a',admin_auth=True)
                assert request('POST',reply_path(row),answer(row),identity='a')[0] in (401,403,409)
                code,raw,h=future.result(timeout=25);assert code==503 and payload not in raw
            # Actual metadata-only disclosure audit: successful requests
            # must have paired request/response events, and none may retain
            # raw log content, credential, epoch, request nonce, or query.
            events=[]
            for f in state.glob('audit*jsonl'):
                raw=f.read_bytes()
                for secret in (payload.strip(),base64.b64encode(payload),reader.encode(),admin.encode(),ids['a']['epoch'].encode(),row['requestId'].encode(),b'tailLines',b'logBase64'):
                    assert secret not in raw,'private reverse-log material leaked to audit'
                events.extend(json.loads(line) for line in raw.splitlines())
            disclosed=[e for e in events if e.get('resource')=='pods/log' and e.get('actor')=='log-reader' and e.get('stage') in ('response','prepared') and e.get('status')==200]
            for name in accepted:assert any(e.get('resource')=='configmaps' and e.get('name')==name and e.get('method')=='PATCH' and e.get('stage')=='request' for e in events),'accepted concurrent mutation lost pre-audit'
            assert len(disclosed)>=2
            for e in disclosed:assert any(r.get('requestId')==e.get('requestId') and r.get('stage')=='request' for r in events)
            assert payload not in (state/'cluster.json').read_bytes() and base64.b64encode(payload) not in (state/'cluster.json').read_bytes()
            assert payload not in (work/'server.log').read_bytes()
        finally:
            if p is not None:stop(p)
    print('PASS: actual native TLS reverse-log scope, audit lock refusal, bounded exact reply identity, single delivery, empty/unavailable distinction, RBAC and node revocation; synthetic CRI report only')

if __name__=='__main__':main()
