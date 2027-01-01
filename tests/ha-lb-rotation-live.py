#!/usr/bin/env python3
"""Actual standard HAProxy certificate/trust rolling run using independent TLS role fixtures."""
import copy,json,os,runpy,ssl,subprocess,sys,tempfile,time,http.client,fcntl
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-lb-live.py'))
run,cert_server,make_ca,cert=H['run'],H['cert_server'],H['make_ca'],H['cert']
Candidate,connection,send,free_port,COMMON=H['Candidate'],H['connection'],H['send'],H['free_port'],H['COMMON']


def private(path,data):
    path.write_bytes(data);path.chmod(0o600)


def context(bundle,node=None):
    ctx=ssl.create_default_context(cafile=str(bundle));ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    if node:ctx.load_cert_chain(str(node[0]),str(node[1]))
    return ctx


def main():
    os.umask(0o077)
    haproxy=Path(os.environ.get('HAPROXY_BIN',str(ROOT/'.deps/haproxy-3.2.31/haproxy')))
    assert b'HAProxy version 3.2.31' in run(haproxy,'-v')
    with tempfile.TemporaryDirectory(prefix='blood-ha-lb-rotation-') as temp:
        work=Path(temp);state=work/'state';state.mkdir(mode=0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state))
        run('bash',ROOT/'scripts/auth-token.sh','init',env=env)
        run('bash',ROOT/'scripts/auth-readers.sh','add-leader','health-check',env=env)
        grant=work/'leader.grant';private(grant,run('bash',ROOT/'scripts/auth-readers.sh','read','health-check',env=env))
        leader=grant.read_text().split()[1];admin=(state/'auth.token').read_text().strip()
        auth_before=(state/'auth.token').read_bytes(),(state/'auth.readers').read_bytes()
        ca=work/'node-ca';make_ca(ca);node=cert(ca,work,'node-a','worker-a')
        a_pair=cert_server(work,'candidate-a','a.bloodk8s.internal')
        b_pair=cert_server(work,'candidate-b','b.bloodk8s.internal')
        private(state/'api.crt',b_pair[0].read_bytes());private(state/'api.key',b_pair[1].read_bytes())
        b_pair=(state/'api.crt',state/'api.key')
        fallback=cert_server(work,'fallback')
        a=Candidate('a',a_pair,ca.with_suffix('.crt'),leader,admin);b=Candidate('b',b_pair,ca.with_suffix('.crt'),leader,admin)
        a.health=(200,b'ok')
        port=free_port();fp=free_port()
        while fp==port:fp=free_port()
        config={'bind':f'127.0.0.1:{port}','serverName':COMMON,'fallbackPort':fp,'leaderGrantFile':str(grant),'fallbackCert':str(fallback[0]),'fallbackKey':str(fallback[1]),
                'candidates':[{'name':'a','address':f'127.0.0.1:{a.port}','healthName':'a.bloodk8s.internal','certificate':str(a_pair[0])},{'name':'b','address':f'127.0.0.1:{b.port}','healthName':'b.bloodk8s.internal','certificate':str(b_pair[0])}]}
        proc=None
        def stage(cfg,out,prev=None,ok=True):
            path=work/'input.json';private(path,json.dumps(cfg).encode())
            args=[sys.executable,str(ROOT/'scripts/ha-lb-config.py'),'--config',str(path),'--output-dir',str(out)]
            if prev:args+=['--previous-dir',str(prev)]
            res=subprocess.run(args,capture_output=True)
            assert (res.returncode==0)==ok and out.exists()==ok
            assert leader.encode() not in res.stdout+res.stderr and admin.encode() not in res.stdout+res.stderr
        def rotate(*args,ok=True):
            res=subprocess.run([sys.executable,str(ROOT/'scripts/api-tls-rotate.py'),*args],env=env,capture_output=True)
            assert (res.returncode==0)==ok,(args,res.stderr)
            assert b'PRIVATE KEY' not in res.stdout+res.stderr
        def start(out):
            nonlocal proc
            assert proc is None
            run(haproxy,'-c','-q','-f',out/'haproxy.cfg')
            proc=subprocess.Popen([str(haproxy),'-db','-f',str(out/'haproxy.cfg')],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def stop():
            nonlocal proc
            if proc:proc.terminate();proc.wait(timeout=20);proc=None
        def once(ctx,path='/api/v1/nodes',token=admin):
            conn=connection(port,ctx)
            try:return send(conn,path,token)
            finally:conn.close()
        def fallback_response(value):return value[0]==503 and json.loads(value[1])['reason']=='ServiceUnavailable'
        def wait(ctx,pred,label):
            end=time.monotonic()+18
            while time.monotonic()<end:
                assert proc and proc.poll() is None,'HAProxy exited'
                try:
                    if pred(once(ctx)):return
                except (OSError,http.client.HTTPException,ValueError):pass
                time.sleep(.15)
            raise AssertionError(label)
        def tls_refused(ctx):
            try:once(ctx)
            except ssl.SSLCertVerificationError:return
            raise AssertionError('obsolete leaf unexpectedly trusted')
        oldkey=(state/'api.key').read_bytes();oldcert=(state/'api.crt').read_bytes()
        old=work/'old';new=work/'new';next_=work/'next'
        try:
            stage(config,old);start(old)
            oldctx=context(old/'client-ca.pem');wait(oldctx,lambda r:r[:2]==(200,b'a'),'old active A')
            # HA ordinary rotation must not silently discard the health/shared SAN.
            rotate('rotate',ok=False)
            with (state/'cluster.lock').open('wb') as lock:
                os.fchmod(lock.fileno(),0o600);fcntl.flock(lock,fcntl.LOCK_EX)
                rotate('prepare-ha',ok=False)
            marker=state/'ha-auth.pending';marker.symlink_to(state/'missing')
            rotate('prepare-ha',ok=False);marker.unlink()
            bp=b.port;b.close();b=None
            rotate('prepare-ha');assert (state/'api.crt').read_bytes()==oldcert and (state/'api.key').read_bytes()==oldkey
            assert (state/'.tls-rotation/api.key').read_bytes()!=oldkey
            changed=copy.deepcopy(config);changed['candidates'][1]['certificate']=str(state/'.tls-rotation/api.crt')
            stage(changed,new,prev=old)
            # Same endpoints, credential and SANs: forbid two changes, reuse,
            # identity changes, and old generation config tampering.
            for tweak in (lambda c:c.update(fallbackCert=str(a_pair[0]),fallbackKey=str(a_pair[1])),
                          lambda c:c.update(serverName='other.internal'),
                          lambda c:c['candidates'][0].update(address='127.0.0.1:54321')):
                bad=copy.deepcopy(changed);tweak(bad);stage(bad,work/'bad',prev=old,ok=False)
            stage(config,work/'bad',prev=old,ok=False)
            fresh_fallback=cert_server(work,'fallback-new',days=365)
            multi=copy.deepcopy(changed);multi.update(fallbackCert=str(fresh_fallback[0]),fallbackKey=str(fresh_fallback[1]))
            stage(multi,work/'bad',prev=old,ok=False)
            same_key=cert_server(work,'same-key-b','b.bloodk8s.internal',key_from=b_pair[1],days=365)
            reused=copy.deepcopy(config);reused['candidates'][1]['certificate']=str(same_key[0])
            stage(reused,work/'bad',prev=old,ok=False)
            old_cfg=(old/'haproxy.cfg').read_bytes();private(old/'haproxy.cfg',old_cfg+b'\n')
            stage(changed,work/'bad',prev=old,ok=False);private(old/'haproxy.cfg',old_cfg)
            overlap=context(new/'client-ca-overlap.pem')
            assert once(overlap)[:2]==(200,b'a')
            assert once(context(new/'client-ca-overlap.pem',node),'/internal/v1/nodes/worker-a/session',None)[:2]==(200,b'a')
            # Resume preserves policy and deletes staged key copy; old pin
            # cannot route new B even if its authenticated probe reports leader.
            rotate('resume')
            assert (state/'api.key').read_bytes()!=oldkey and (state/'api.crt').read_bytes()!=oldcert
            assert not (state/'.tls-rotation').exists() and not list(state.glob('.tls-retired-*'))
            assert auth_before==((state/'auth.token').read_bytes(),(state/'auth.readers').read_bytes())
            b=Candidate('b',b_pair,ca.with_suffix('.crt'),leader,admin,bp)
            a.health=(503,b'not leader');b.health=(200,b'ok')
            wait(overlap,fallback_response,'old health pin refused changed B')
            assert b.data_hits==0
            stop();start(new)
            wait(overlap,lambda r:r[:2]==(200,b'b'),'new exact B pin')
            assert once(context(new/'client-ca-overlap.pem',node),'/internal/v1/nodes/worker-a/session',None)[:2]==(200,b'b')
            tls_refused(oldctx)
            newctx=context(new/'client-ca.pem')
            assert once(newctx)[:2]==(200,b'b')
            # Advance the fallback leaf only after old client trust retirement.
            changed['candidates'][1]['certificate']=str(state/'api.crt')
            changed.update(fallbackCert=str(fresh_fallback[0]),fallbackKey=str(fresh_fallback[1]))
            stage(changed,next_,prev=new)
            overlap2=context(next_/'client-ca-overlap.pem')
            assert once(overlap2)[:2]==(200,b'b')
            b.health=(503,b'not leader')
            wait(overlap2,fallback_response,'old fallback trust in overlap')
            stop();start(next_)
            wait(overlap2,fallback_response,'fresh fallback trust in overlap')
            tls_refused(newctx)
            assert fallback_response(once(context(next_/'client-ca.pem')))
            assert (next_/'fallback.pem').read_bytes().endswith(fresh_fallback[1].read_bytes())
            assert fallback[1].read_bytes() not in (next_/'fallback.pem').read_bytes()
            assert b'PRIVATE KEY' not in (next_/'client-ca-overlap.pem').read_bytes()
            assert not (next_/'fallback.key').exists() and b.bad_probe==a.bad_probe==0
        finally:
            stop();a.close()
            if b:b.close()
    print('PASS: actual HAProxy single-candidate and fallback key rotation, dual client trust, exact health pin, old trust rejected, native candidate offline guards, mTLS preserved; independent role fixtures')

if __name__=='__main__':main()
