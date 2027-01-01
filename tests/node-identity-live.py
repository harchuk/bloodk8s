#!/usr/bin/env python3
"""Actual native TLS/CRI-less protocol, no fake Kubernetes Node readiness.

Creates disposable CA+client certificates; no private key/token prints. Requires
built native and TLS binaries, kubectl only for generating local admin config.
"""
from pathlib import Path
import base64, hashlib, http.client, json, os, secrets, ssl, subprocess, tempfile, time, socket
ROOT=Path(__file__).resolve().parents[1]

def run(*args,env=None,stdin=None):
    return subprocess.run([str(a) for a in args],env=env,input=stdin,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout

def cert(ca,work,tag,name,wrong_eku=False):
    key,csr,crt,ext=[work/f'{tag}.{x}' for x in ('key','csr','crt','ext')]
    run('openssl','req','-newkey','rsa:2048','-nodes','-subj',f'/CN={tag}','-keyout',key,'-out',csr)
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage='+('serverAuth' if wrong_eku else 'clientAuth')+'\nsubjectAltName=URI:spiffe://bloodk8s/node/'+name+'\n')
    run('openssl','x509','-req','-in',csr,'-CA',ca.with_suffix('.crt'),'-CAkey',ca.with_suffix('.key'),'-set_serial',secrets.randbits(120),' -days'.strip(),2,'-sha256','-extfile',ext,'-out',crt)
    return (crt,key)

def make_ca(path):
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days',3,'-sha256','-subj','/CN=bloodk8s-disposable-node-ca','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',path.with_suffix('.key'),'-out',path.with_suffix('.crt'))

def fingerprint(pair):return hashlib.sha256(run('openssl','x509','-in',pair[0],'-outform','DER')).hexdigest()

def main():
    os.umask(0o077)
    for port in (8080,6443):
        with socket.socket() as s:
            s.settimeout(.2);assert s.connect_ex(('127.0.0.1',port))!=0,'default test ports occupied'
    with tempfile.TemporaryDirectory(prefix='node-identity-') as temp:
        work=Path(temp);state=work/'state';state.mkdir(mode=0o700)
        fakebin=work/'bin';fakebin.mkdir();server=ROOT/'bin/bloodk8s';proxy=ROOT/'bin/blood-tls';cri=ROOT/'bin/blood-cri'
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f'{fakebin}:{os.environ["PATH"]}')
        env.pop('BLOODK8S_NETWORK_SYNC',None);env.pop('BLOODK8S_CRI_ENDPOINT',None)
        script=fakebin/'blood-cri';script.write_text(f'#!/bin/sh\nexec "{cri}" --endpoint "unix://{work}/missing.sock" "$@"\n');script.chmod(0o700)
        run('bash',ROOT/'scripts/api-tls.sh',env=env)
        ca=work/'nodeca';untrusted=work/'untrusted';make_ca(ca);make_ca(untrusted)
        a=cert(ca,work,'worker-a','worker-a');a2=cert(ca,work,'worker-a2','worker-a');b=cert(ca,work,'worker-b','worker-b');bad=cert(untrusted,work,'worker-invalid','worker-a');wrong=cert(ca,work,'worker-eku','worker-a',True)
        run('python3',ROOT/'scripts/node-transport.py','--state-dir',state,'--ca',ca.with_suffix('.crt'),env=env)
        admin=(state/'auth.token').read_text().strip()
        context=ssl.create_default_context(cafile=str(state/'api.crt'))
        contexts={None:context}
        for label,pair in [('a',a),('a2',a2),('b',b),('bad',bad),('wrong',wrong)]:
            ctx=ssl.create_default_context(cafile=str(state/'api.crt'));ctx.load_cert_chain(str(pair[0]),str(pair[1]));contexts[label]=ctx
        def request(method,path,body=None,identity=None,admin_auth=False,headers=None,direct=False):
            h={'Content-Type':'application/json'} if body is not None else {}
            if admin_auth:h['Authorization']='Bearer '+admin
            h.update(headers or {})
            conn=(http.client.HTTPConnection('127.0.0.1',8080,timeout=5) if direct else http.client.HTTPSConnection('127.0.0.1',6443,context=contexts[identity],timeout=5))
            try:
                conn.request(method,path,None if body is None else json.dumps(body,separators=(',',':')),headers=h)
                res=conn.getresponse();raw=res.read();return res.status,json.loads(raw) if raw.startswith(b'{') else raw
            finally:conn.close()
        def want(code,*args,**kw):
            got,value=request(*args,**kw);assert got==code,(args[0],args[1],got,code);return value
        def start():
            out=open(work/'server.log','ab');p=subprocess.Popen(['flock','-n','-F',str(state/'cluster.lock'),'bash',str(ROOT/'scripts/serve-api.sh'),str(server),str(proxy)],cwd=state,env=env,stdout=out,stderr=out);out.close()
            for _ in range(150):
                if p.poll() is not None:raise AssertionError('native node test server exited')
                try:
                    if request('GET','/healthz')[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=15);raise AssertionError('health timeout')
        def stop(p):p.terminate();p.wait(timeout=30)
        p=start()
        try:
            ep='/internal/v1/node-enrollments/worker-a';ap='/internal/v1/nodes/worker-a';bp='/internal/v1/nodes/worker-b'
            fp=fingerprint(a);fpb=fingerprint(b)
            obs={'runtimeReady':True,'networkReady':True,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}
            want(401,'GET',ap+'/session');want(401,'GET',ap+'/session',identity='a')
            want(401,'GET',ap+'/session',direct=True,headers={'X-Blood-Node-Name':'worker-a','X-Blood-Node-Fingerprint':fp,'X-Blood-Node-Proof':'a'*64})
            want(401,'POST',ep,{'fingerprint':fp})
            want(400,'POST','/internal/v1/node-enrollments/bloodk8s',{'fingerprint':fp},admin_auth=True)
            enr=want(201,'POST',ep,{'fingerprint':fp},admin_auth=True)
            gen=enr['spec']['generation'];uid=enr['metadata']['uid']
            want(409,'POST','/internal/v1/node-enrollments/worker-b',{'fingerprint':fp},admin_auth=True)
            want(201,'POST','/internal/v1/node-enrollments/worker-b',{'fingerprint':fpb},admin_auth=True)
            want(403,'GET',bp+'/session',identity='a');want(401,'GET',ap+'/session',identity='a2')
            want(403,'GET','/api/v1/pods',identity='a',admin_auth=True)
            want(403,'POST',ep,{'fingerprint':fp},identity='a',admin_auth=True)
            want(403,'GET',ap+'/session?x=1',identity='a')
            want(403,'GET',ap+'/session',identity='a',admin_auth=True)
            for identity in ('bad','wrong'):
                try:request('GET',ap+'/session',identity=identity)
                except (ssl.SSLError,http.client.HTTPException,ConnectionError):pass
                else:raise AssertionError('invalid TLS client credential accepted')
            assert want(200,'GET',ap+'/session',identity='a')['epoch']==''
            nonce=secrets.token_hex(32);reg={'previousEpoch':'','nonce':nonce,'enrollmentGeneration':gen}
            ses=want(200,'POST',ap+'/register',reg,identity='a',headers={'X-Blood-Node-Name':'worker-b','X-Blood-Node-Fingerprint':fpb,'X-Blood-Node-Proof':'f'*64})
            epoch=ses['epoch'];assert len(epoch)==64 and ses['enrollmentUid']==uid and ses['enrollmentGeneration']==gen
            assert want(200,'POST',ap+'/register',reg,identity='a')['epoch']==epoch
            hb={'epoch':epoch,'sequence':1,'observed':obs}
            got=want(200,'POST',ap+'/heartbeat',hb,identity='a');assert got['sequence']==1 and 0<=time.time()-got['lastHeartbeatUnixSeconds']<=10
            want(409,'POST',ap+'/heartbeat',hb,identity='a');want(409,'POST',ap+'/heartbeat',{**hb,'sequence':3},identity='a')
            want(400,'POST',ap+'/heartbeat',{**hb,'sequence':2,'observed':{**obs,'capacityVerified':True}},identity='a')
            # No report makes a Kubernetes Node Ready/visible or authorizes a workload.
            nodes=want(200,'GET','/api/v1/nodes',admin_auth=True);assert all(x['metadata']['name']!='worker-a' for x in nodes['items'])
            # Restart retains session and sequence; next boot fences old epoch.
            stop(p);p=start();assert want(200,'GET',ap+'/session',identity='a')['sequence']==1
            reg2={'previousEpoch':epoch,'nonce':secrets.token_hex(32),'enrollmentGeneration':gen};epoch2=want(200,'POST',ap+'/register',reg2,identity='a')['epoch'];assert epoch2!=epoch
            want(409,'POST',ap+'/register',reg,identity='a');want(409,'POST',ap+'/heartbeat',{**hb,'sequence':2},identity='a')
            want(200,'POST',ap+'/heartbeat',{**hb,'epoch':epoch2},identity='a')
            # Enrollment revocation/rotation invalidate all old sessions.
            want(200,'DELETE',ep,admin_auth=True);want(401,'GET',ap+'/session',identity='a')
            re=want(200,'POST',ep,{'fingerprint':fingerprint(a2)},admin_auth=True);assert re['spec']['generation']==gen+2 and re['metadata']['uid']==uid
            want(401,'GET',ap+'/session',identity='a');assert want(200,'GET',ap+'/session',identity='a2')['epoch']==''
            want(409,'POST',ap+'/heartbeat',{**hb,'epoch':epoch2},identity='a2')
            want(409,'POST',ap+'/register',reg,identity='a2')
            epoch3=want(200,'POST',ap+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':re['spec']['generation']},identity='a2')['epoch'];assert epoch3 not in (epoch,epoch2)
            want(200,'POST',ap+'/heartbeat',{**hb,'epoch':epoch3},identity='a2')
            bridge=(state/'node-bridge.token').read_text().strip()
            for file in state.glob('audit*jsonl'):
                text=file.read_text();assert bridge not in text and fp not in text and epoch not in text and admin not in text
            assert bridge not in (work/'server.log').read_text() and admin not in (work/'server.log').read_text()
        finally:stop(p)
    print('PASS: actual dedicated mTLS enrollment, native HMAC boundary, own node only, durable idempotent registration, strict heartbeat replay fencing, restart, grant rotation/revocation, no synthesized Node status')

if __name__=='__main__':main()
