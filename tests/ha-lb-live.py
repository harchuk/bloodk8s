#!/usr/bin/env python3
"""Real HAProxy TLS pass-through acceptance with disposable TLS role fixtures.

The candidates are narrow HTTP/TLS fixtures, not native HA control planes.
Real native etcd failover is a separate acceptance suite; combine both before
claiming load-balanced cluster HA. No host state or public endpoint touched.
"""
import copy, http.client, json, os, runpy, socket, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
helpers=runpy.run_path(str(ROOT/'tests/node-identity-live.py'))
run,make_ca,cert=helpers['run'],helpers['make_ca'],helpers['cert']
COMMON='api.bloodk8s.internal'


def cert_server(work,tag,health=None,shared=COMMON,key_from=None,days=2):
    key=work/f'{tag}.key';crt=work/f'{tag}.crt'
    subject=f'DNS:{shared},IP:127.0.0.1'
    if health:subject+=f',DNS:{health}'
    args=['openssl','req','-x509','-sha256','-days',str(days),'-subj',f'/CN={tag}','-addext','basicConstraints=critical,CA:FALSE','-addext','keyUsage=critical,digitalSignature,keyEncipherment','-addext','extendedKeyUsage=serverAuth','-addext','subjectAltName='+subject,'-out',crt]
    if key_from:args+=['-key',key_from]
    else:args+=['-newkey','rsa:2048','-nodes','-keyout',key]
    run(*args)
    return crt,key_from or key


def free_port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]


class Candidate:
    def __init__(self,tag,pair,ca,leader,admin,port=0):
        self.tag=tag;self.health=(503,b'not leader');self.connection_marker=True;self.data_hits=0;self.probe_hits=0;self.bad_probe=0;self.node_hits=0
        state=self
        class Handler(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def do_GET(self):
                if self.path=='/leaderz':
                    state.probe_hits+=1
                    if self.headers.get('Authorization')!='Bearer '+leader:
                        state.bad_probe+=1;return self.reply(403,b'forbidden')
                    code,body=state.health
                    return self.reply(code,body)
                state.data_hits+=1
                if state.health!=(200,b'ok'):return self.reply(503,b'not leader')
                if self.path=='/internal/v1/nodes/worker-a/session':
                    peer=self.connection.getpeercert() or {}
                    if self.headers.get('Authorization') or ('URI','spiffe://bloodk8s/node/worker-a') not in peer.get('subjectAltName',()):return self.reply(401,b'no node identity')
                    state.node_hits+=1;return self.reply(200,state.tag.encode())
                if self.headers.get('Authorization')!='Bearer '+admin:return self.reply(403,b'forbidden')
                return self.reply(200,state.tag.encode())
            def reply(self,code,body):
                self.send_response(code);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store')
                if self.path=='/leaderz' and state.connection_marker:self.send_header('X-Blood-HA-Connection-Mode','single-request-v1')
                # Independent role fixture models the required connection
                # contract; actual native TLS tests prove the real behavior.
                if state.connection_marker:self.send_header('Connection','close');self.close_connection=True
                self.end_headers()
                try:self.wfile.write(body)
                except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
        self.server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
        self.server.daemon_threads=True
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(pair[0]),str(pair[1]));ctx.load_verify_locations(cafile=str(ca));ctx.verify_mode=ssl.CERT_OPTIONAL
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        self.port=self.server.server_address[1];self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def close(self):self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)


def connection(port,ctx,hostname=COMMON):
    # TCP target is private loopback, TLS identity is the common stable DNS.
    c=http.client.HTTPConnection(hostname,port,timeout=4)
    c.sock=ctx.wrap_socket(socket.create_connection(('127.0.0.1',port),timeout=4),server_hostname=hostname)
    return c


def send(conn,path,token=None):
    headers={'Authorization':'Bearer '+token} if token else {}
    conn.request('GET',path,headers=headers);r=conn.getresponse();return r.status,r.read(),r.getheader('Cache-Control')


def main():
    os.umask(0o077)
    haproxy=Path(os.environ.get('HAPROXY_BIN',str(ROOT/'.deps/haproxy-3.2.31/haproxy')))
    assert haproxy.is_file() and b'HAProxy version 3.2.31' in run(haproxy,'-v'),'verified HAProxy 3.2.31 required'
    with tempfile.TemporaryDirectory(prefix='blood-ha-lb-') as temp:
        work=Path(temp);state=work/'state';state.mkdir(mode=0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state))
        run('bash',ROOT/'scripts/auth-token.sh','init',env=env)
        run('bash',ROOT/'scripts/auth-readers.sh','add-leader','health-check',env=env)
        grant=work/'leader.grant';grant.write_bytes(run('bash',ROOT/'scripts/auth-readers.sh','read','health-check',env=env));grant.chmod(0o600)
        leader=grant.read_text().split()[1];admin=(state/'auth.token').read_text().strip();assert leader!=admin
        ca=work/'node-ca';make_ca(ca);node=cert(ca,work,'node-a','worker-a')
        a_pair=cert_server(work,'candidate-a','a.bloodk8s.internal');b_pair=cert_server(work,'candidate-b','b.bloodk8s.internal')
        fallback_pair=cert_server(work,'fallback');imposter=cert_server(work,'imposter-b','b.bloodk8s.internal')
        a=Candidate('a',a_pair,ca.with_suffix('.crt'),leader,admin);b=Candidate('b',b_pair,ca.with_suffix('.crt'),leader,admin)
        lb_port=free_port();fallback_port=free_port()
        while fallback_port==lb_port:fallback_port=free_port()
        config={'bind':f'127.0.0.1:{lb_port}','serverName':COMMON,'fallbackPort':fallback_port,'leaderGrantFile':str(grant),'fallbackCert':str(fallback_pair[0]),'fallbackKey':str(fallback_pair[1]),
                'candidates':[{'name':'candidate-a','address':f'127.0.0.1:{a.port}','healthName':'a.bloodk8s.internal','certificate':str(a_pair[0])},{'name':'candidate-b','address':f'127.0.0.1:{b.port}','healthName':'b.bloodk8s.internal','certificate':str(b_pair[0])}]}
        cfg=work/'config.json';cfg.write_text(json.dumps(config));cfg.chmod(0o600)
        out=work/'lb';run(sys.executable,ROOT/'scripts/ha-lb-config.py','--config',cfg,'--output-dir',out)
        text=(out/'haproxy.cfg').read_text();assert admin not in text and leader in text and (out/'haproxy.cfg').stat().st_mode&0o777==0o600
        assert 'PRIVATE KEY' not in (out/'client-ca.pem').read_text() and 'PRIVATE KEY' in (out/'fallback.pem').read_text()
        assert not (out/'fallback.key').exists()
        # Bad grants, duplicate keys/certificates, wrong SAN, public bind, key
        # mismatch, path injection and output overwrite must all fail closed.
        invalid=work/'invalid.json'
        raw_admin=work/'bad.grant';raw_admin.write_text(admin+'\n');raw_admin.chmod(0o600)
        wrong_scope=work/'wrong-scope.grant';wrong_scope.write_text('-- '+leader+'\n');wrong_scope.chmod(0o600)
        unsafe=work/'unsafe.grant';unsafe.write_bytes(grant.read_bytes());unsafe.chmod(0o644)
        same_key=cert_server(work,'same-key-b','b.bloodk8s.internal',key_from=a_pair[1])
        wrong_shared=cert_server(work,'wrong-shared','b.bloodk8s.internal',shared='other.bloodk8s.internal')
        def refused(mut):
            changed=copy.deepcopy(config);mut(changed);invalid.write_text(json.dumps(changed));invalid.chmod(0o600)
            badout=work/'bad-lb';p=subprocess.run([sys.executable,str(ROOT/'scripts/ha-lb-config.py'),'--config',str(invalid),'--output-dir',str(badout)],capture_output=True)
            assert p.returncode!=0 and not badout.exists() and admin.encode() not in p.stderr and leader.encode() not in p.stderr
        refused(lambda c:c.update(leaderGrantFile=str(raw_admin)))
        refused(lambda c:c.update(leaderGrantFile=str(wrong_scope)))
        refused(lambda c:c.update(leaderGrantFile=str(unsafe)))
        linked=work/'linked.grant';os.link(grant,linked)
        refused(lambda c:c.update(leaderGrantFile=str(linked)))
        linked.unlink()
        refused(lambda c:c.update(bind='8.8.8.8:6443'))
        writable_cert=work/'writable.crt';writable_cert.write_bytes(a_pair[0].read_bytes());writable_cert.chmod(0o666)
        refused(lambda c:c['candidates'][0].update(certificate=str(writable_cert)))
        refused(lambda c:c.update(fallbackKey=str(a_pair[1])))
        refused(lambda c:c['candidates'][1].update(certificate=str(a_pair[0])))
        refused(lambda c:c['candidates'][1].update(certificate=str(same_key[0])))
        refused(lambda c:c['candidates'][1].update(certificate=str(wrong_shared[0])))
        refused(lambda c:c['candidates'][1].update(healthName='b.bloodk8s.internal\nserver bad'))
        p=subprocess.run([str(haproxy),'-c','-q','-f',str(out/'haproxy.cfg')],capture_output=True)
        if p.returncode!=0:raise AssertionError('HAProxy configuration invalid: '+p.stderr.decode(errors='replace').replace(leader,'[redacted]')[-1500:])
        log=work/'haproxy.log';outlog=open(log,'wb');proc=subprocess.Popen([str(haproxy),'-db','-f',str(out/'haproxy.cfg')],stdout=outlog,stderr=outlog);outlog.close()
        ctx=ssl.create_default_context(cafile=str(out/'client-ca.pem'));ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        node_ctx=ssl.create_default_context(cafile=str(out/'client-ca.pem'));node_ctx.load_cert_chain(str(node[0]),str(node[1]));node_ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        def once(path='/api/v1/nodes',token=admin,context=ctx,hostname=COMMON):
            conn=connection(lb_port,context,hostname)
            try:return send(conn,path,token)
            finally:conn.close()
        def fallback_response(value):return value[0]==503 and json.loads(value[1])['reason']=='ServiceUnavailable' and value[2]=='no-store'
        def wait(predicate,label,seconds=15):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                if proc.poll() is not None:raise AssertionError('HAProxy exited')
                try:
                    result=once()
                    if predicate(result):return
                except (OSError,http.client.HTTPException,ValueError):pass
                time.sleep(.15)
            raise AssertionError('timeout '+label)
        old=None
        try:
            # Both candidates standby: fallback real HTTPS 503; no forwarded data.
            wait(fallback_response,'initial fail closed')
            assert a.data_hits==b.data_hits==0
            # Generic 200 is insufficient: wrong 2-byte body, wrong status.
            a.health=(200,b'no');time.sleep(6.5);assert fallback_response(once())
            a.health=(201,b'ok');time.sleep(6.5);assert fallback_response(once())
            assert a.data_hits==b.data_hits==0
            # Old keepalive-capable candidate cannot become eligible simply
            # by returning the old exact 200/ok body.
            a.connection_marker=False;a.health=(200,b'ok')
            old_checks=a.probe_hits;time.sleep(6.5);assert a.probe_hits>old_checks and fallback_response(once())
            assert a.data_hits==b.data_hits==0
            a.connection_marker=True;wait(lambda v:v[:2]==(200,b'a'),'active A')
            assert b.data_hits==0
            # Node mTLS identity and admin bearer traverse untouched TLS.
            assert once('/internal/v1/nodes/worker-a/session',None,node_ctx)[:2]==(200,b'a') and a.node_hits==1
            assert once('/api/v1/nodes',leader)[:2]==(403,b'forbidden')
            old=connection(lb_port,ctx);assert send(old,'/api/v1/nodes',admin)[:2]==(200,b'a')
            assert old.sock is None,"qualified fixture must close after one HTTP request"
            # Two positive check results: fail closed for NEW connections.
            b.health=(200,b'ok');wait(fallback_response,'ambiguous two leaders')
            assert b.data_hits==0
            a.health=(503,b'not leader');wait(lambda v:v[:2]==(200,b'b'),'active B')
            # The original request connection was already closed by the
            # one-request contract; never use http.client auto-redial as
            # evidence that the OLD socket was closed by HAProxy.
            assert old.sock is None
            old.close();old=None
            # Wrong certificate with same shared/health SAN, but not pinned.
            bp=b.port;b.close();b=Candidate('b',imposter,ca.with_suffix('.crt'),leader,admin,bp);b.health=(200,b'ok')
            wait(fallback_response,'untrusted imposter certificate')
            time.sleep(1.5);assert fallback_response(once()) and b.data_hits==0
            b.close();b=Candidate('b',b_pair,ca.with_suffix('.crt'),leader,admin,bp);b.health=(200,b'ok')
            wait(lambda v:v[:2]==(200,b'b'),'trusted B restored')
            # Client cannot bypass stable identity validation.
            try:once(hostname='wrong.bloodk8s.internal')
            except ssl.SSLCertVerificationError:pass
            else:raise AssertionError('invalid client hostname accepted')
            try:once(context=ssl.create_default_context())
            except ssl.SSLCertVerificationError:pass
            else:raise AssertionError('unknown server cert trusted by default')
            b.health=(503,b'not leader');wait(fallback_response,'both standby again')
            assert a.bad_probe==b.bad_probe==0 and a.probe_hits>0 and b.probe_hits>0
        finally:
            if old:old.close()
            proc.terminate();proc.wait(timeout=20);a.close();b.close()
            raw=log.read_bytes();assert leader.encode() not in raw and admin.encode() not in raw
    print('PASS: standard HAProxy real TLS passthrough, unique authenticated leader, 503 zero/two leader observations, exact probe body/status, distinct pin, client mTLS, one-request capability marker and old-leaf refusal; independent role fixtures, not native HA failover')

if __name__=='__main__':main()
