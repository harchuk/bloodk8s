#!/usr/bin/env python3
"""Actual Blackbox exporter validates the HTTPS leader-probe contract.

The TLS HTTP responses are controlled loopback test fixtures, not HA
cluster telemetry; real native HA leadership is covered separately.
"""
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import os
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request

HERE=Path(__file__).resolve().parent
TOKEN='fixture-only-leader-scope'
OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}))

def assert_ok(condition,message):
    if not condition:raise AssertionError(message)

def cert(work,name):
    crt=work/(name+'.crt');key=work/(name+'.key')
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
        '-subj','/CN=fixture','-addext','subjectAltName=IP:127.0.0.1',
        '-addext','basicConstraints=critical,CA:TRUE','-keyout',str(key),'-out',str(crt)],
        check=True,capture_output=True,timeout=20)
    return crt,key

def serve(crt,key,hits):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_GET(self):
            hits[self.path]+=1
            status,body,cache=200,b'ok','no-store'
            if self.headers.get('Authorization')!='Bearer '+TOKEN or self.path=='/denied':
                status,body=403,b'denied'
            elif self.path=='/standby':status,body=503,b'not leader'
            elif self.path=='/wrong-body':body=b'almost ok'
            elif self.path=='/cacheable':cache='public'
            elif self.path=='/redirect':status,body=302,b''
            self.send_response(status)
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Cache-Control',cache)
            if self.path=='/redirect':
                self.send_header('Location',f'https://127.0.0.1:{self.server.server_port}/recipient')
            self.end_headers();self.wfile.write(body)
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(crt,key)
    server.socket=context.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    return server,thread

def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]

def metric(text,key):
    pattern=re.compile(r'^'+re.escape(key)+r' (\S+)$',re.M)
    result=pattern.search(text)
    assert_ok(result is not None,f'missing actual exporter metric: {key}')
    return float(result.group(1))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('blackbox');a=p.parse_args()
    binary=str(Path(a.blackbox).resolve());os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='bloodk8s-ha-blackbox-') as tmp:
        work=Path(tmp)
        crt,key=cert(work,'trusted');other_crt,other_key=cert(work,'untrusted')
        token=work/'probe.token';token.write_text(TOKEN)
        cfg=work/'blackbox.yml'
        cfg.write_text((HERE/'blackbox-ha.yml.example').read_text()
            .replace('/etc/bloodk8s-monitoring/ha-leader.token',str(token))
            .replace('/etc/bloodk8s-monitoring/api-trust.pem',str(crt)))
        subprocess.run([binary,'--config.file='+str(cfg),'--config.check'],check=True,capture_output=True,timeout=10)
        hits=Counter();untrusted_hits=Counter();servers=[];process=None
        try:
            trusted,thread=serve(crt,key,hits);servers.append((trusted,thread))
            untrusted,thread=serve(other_crt,other_key,untrusted_hits);servers.append((untrusted,thread))
            port=free_port();exporter=f'http://127.0.0.1:{port}'
            with (work/'exporter.log').open('wb') as logs:
                process=subprocess.Popen([binary,'--config.file='+str(cfg),'--web.listen-address=127.0.0.1:'+str(port)],stdout=logs,stderr=logs)
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                assert_ok(process.poll() is None,'blackbox exporter exited')
                try:
                    with OPENER.open(exporter+'/metrics',timeout=1) as r:
                        if r.status==200:break
                except OSError:time.sleep(.15)
            else:raise AssertionError('exporter startup deadline')
            for path,expected,status in (('/active',1,200),('/standby',0,503),('/wrong-body',0,200),('/cacheable',0,200),('/redirect',0,302),('/denied',0,403)):
                target=f'https://127.0.0.1:{trusted.server_port}{path}'
                url=exporter+'/probe?'+urllib.parse.urlencode({'module':'bloodk8s_leader','target':target})
                with OPENER.open(url,timeout=8) as r:text=r.read(256*1024).decode()
                assert_ok(metric(text,'probe_success')==expected and metric(text,'probe_http_status_code')==status,'actual exporter leader contract mismatch: '+path)
            target=f'https://127.0.0.1:{untrusted.server_port}/active'
            with OPENER.open(exporter+'/probe?'+urllib.parse.urlencode({'module':'bloodk8s_leader','target':target}),timeout=8) as r:text=r.read(256*1024).decode()
            assert_ok(metric(text,'probe_success')==0 and metric(text,'probe_http_status_code')==0 and not untrusted_hits,'untrusted TLS reached HTTP')
            assert_ok(hits['/recipient']==0,'redirect followed with credential')
            assert_ok(hits['/active']==1 and hits['/standby']==1,'expected real HTTPS fixture requests absent')
            print('PASS: actual blackbox exporter exact authenticated HTTPS 200/ok/no-store, standby 503, malformed body/cacheability, redirect denial, authorization and untrusted certificate')
        finally:
            if process is not None:
                process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
            for server,thread in servers:
                server.shutdown();server.server_close();thread.join(timeout=3)

if __name__=='__main__':main()
