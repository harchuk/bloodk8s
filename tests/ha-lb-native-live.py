#!/usr/bin/env python3
"""Actual HAProxy + two native Blood HA APIs + 3 real encrypted etcd members.

Uses disposable scoped accounts, ports and independently provisioned TLS
identities. No synthetic leader/readiness. Requires verified HAProxy, built
Bloodk8s, stock kubectl, pinned etcd and explicit disposable consent.
"""
import argparse
import base64
import hashlib
import http.client
import hmac
import json
import os
from pathlib import Path
import runpy
import secrets
import select
import socket
import threading
from urllib.parse import urlsplit,urlencode
import ssl
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
L=runpy.run_path(str(ROOT/'tests/ha-lb-live.py'))
Instance,Cluster,rbac=H['Instance'],H['Cluster'],H['rbac']
require,owner,durable_mode,await_leader,native_fenced=H['require'],H['owner'],H['durable_mode'],H['await_leader'],H['native_fenced']
create,get,verify_acks=H['create'],H['get'],H['verified_acknowledgements']
private,Gate,PREFIX,free_ports=H['private'],H['Gate'],H['PREFIX'],H['E']['free_ports']
cert_server,make_ca,cert,run,COMMON=L['cert_server'],L['make_ca'],L['cert'],L['run'],L['COMMON']


def cert_hash(path):return hashlib.sha256(run('openssl','x509','-in',path,'-outform','DER')).hexdigest()


def provision_candidate(instance,work,tag,ca):
    # Disposable instance never started: replace automatically generated
    # loopback cert with dedicated test leaf, distinct shared+health SAN.
    pair=cert_server(work,tag,tag+'.bloodk8s.internal')
    private(instance.state/'api.crt',pair[0].read_bytes());private(instance.state/'api.key',pair[1].read_bytes())
    instance.context=ssl.create_default_context(cafile=str(instance.state/'api.crt'))
    with (instance.work/'kubeconfig').open('wb') as target:
        subprocess.run(['bash',str(ROOT/'scripts/kubeconfig.sh')],env=instance.env,stdout=target,stderr=subprocess.DEVNULL,check=True,timeout=15)
    run(sys.executable,ROOT/'scripts/node-transport.py','--state-dir',instance.state,'--ca',ca,env=instance.env)
    return instance.state/'api.crt'


def exact_leader_probe(instance):
    conn=http.client.HTTPSConnection('127.0.0.1',instance.tls_port,context=instance.context,timeout=8)
    try:
        conn.request('GET','/leaderz',headers={'Authorization':'Bearer '+instance.leader_token})
        res=conn.getresponse();raw=res.read(1024)
        require(res.status==200 and raw==b'ok' and res.getheader('Content-Length')=='2' and 'no-store' in (res.getheader('Cache-Control') or '') and res.getheader('X-Blood-HA-Connection-Mode')=='single-request-v1','native leader health response is not precise HAProxy contract')
    finally:conn.close()


class LBClient:
    def __init__(self,work,port,bundle,admin,node_pair,kubeconfig):
        self.work=work;self.port=port;self.admin=admin;self.kubeconfig=kubeconfig
        self.context=ssl.create_default_context(cafile=str(bundle));self.context.minimum_version=ssl.TLSVersion.TLSv1_3
        self.node_context=ssl.create_default_context(cafile=str(bundle));self.node_context.minimum_version=ssl.TLSVersion.TLSv1_3
        self.node_context.load_cert_chain(str(node_pair[0]),str(node_pair[1]))
    def detail(self,method,path,obj=None,*,authenticated=True,node=False,timeout=10):
        headers={'Accept':'application/json'};body=None
        if authenticated and not node:headers['Authorization']='Bearer '+self.admin
        if obj is not None:body=json.dumps(obj).encode();headers['Content-Type']='application/json'
        conn=http.client.HTTPConnection(COMMON,self.port,timeout=timeout)
        try:
            tcp=socket.create_connection(('127.0.0.1',self.port),timeout=timeout)
            try:conn.sock=(self.node_context if node else self.context).wrap_socket(tcp,server_hostname=COMMON)
            except BaseException:tcp.close();raise
            peer=hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            conn.request(method,path,body,headers);response=conn.getresponse();raw=response.read(4*1024*1024+1)
            require(len(raw)<=4*1024*1024,'oversized LB response')
            return response.status,raw,peer,response.getheader('Cache-Control') or ''
        except (OSError,http.client.HTTPException):return 0,b'','',''
        finally:conn.close()
    def req(self,method,path,obj=None,*,authenticated=True,timeout=10):
        code,raw,_,_=self.detail(method,path,obj,authenticated=authenticated,timeout=timeout)
        return code,raw
    def kc(self,*args):
        cmd=[os.environ.get('KUBECTL','kubectl'),'--kubeconfig',str(self.kubeconfig),'--request-timeout=20s',f'--cache-dir={self.work/"lb-cache"}',*args]
        try:
            result=subprocess.run(cmd,capture_output=True,timeout=50)
        except subprocess.TimeoutExpired as exc:
            detail=(exc.stderr or b'').decode(errors='replace').replace(self.admin,'[redacted]')[-1200:]
            print('kubectl LB timeout diagnostic: '+detail,file=sys.stderr,flush=True)
            raise
        if result.returncode:
            detail=result.stderr.decode(errors='replace').replace(self.admin,'[redacted]')[-1200:]
            print('kubectl LB diagnostic: '+detail,file=sys.stderr,flush=True)
            raise AssertionError('stock kubectl via LB failed')
        return result.stdout


def fallback_response(detail,fp):
    code,raw,peer,cache=detail
    if code!=503 or peer!=fp or 'no-store' not in cache:return False
    try:v=json.loads(raw)
    except (UnicodeError,ValueError):return False
    return v.get('kind')=='Status' and v.get('reason')=='ServiceUnavailable' and v.get('message')=='No unique healthy control-plane leader'


def wait_detail(client,path,predicate,label,*,node=False,deadline=60):
    until=time.monotonic()+deadline
    while time.monotonic()<until:
        response=client.detail('GET',path,node=node,timeout=3)
        if predicate(response):return response
        time.sleep(.15)
    raise AssertionError(label+' not observed before deadline')


class HealthStallGate(Gate):
    """Transparent fixture-only TLS health relay, no fabricated reply."""
    def __init__(self,endpoint):
        self.stalled=threading.Event();self.entered=threading.Event()
        super().__init__(endpoint)
    def stall(self):
        # Start the fault before a NEW real health connection, not half
        # way through an older check whose deadline is already near.
        until=time.monotonic()+5
        while time.monotonic()<until:
            with self.lock:
                if not self.connections and not self.workers:
                    self.entered.clear();self.stalled.set();return
            time.sleep(.01)
        raise AssertionError('health relay never reached idle check boundary')
    def resume(self):self.stalled.clear()
    def forward(self,source):
        target=None
        try:
            source.settimeout(2);target=socket.create_connection(self.backend,timeout=2);target.settimeout(2)
            with self.lock:
                if self.blocked or self.stopped:return
                self.connections.add((source,target))
            while not self.stopped and not self.blocked:
                if self.stalled.is_set():
                    self.entered.set();time.sleep(.01);continue
                ready,_,_=select.select((source,target),(),(),.1)
                for sock in ready:
                    if self.stalled.is_set():break
                    data=sock.recv(65536)
                    if not data:return
                    (target if sock is source else source).sendall(data)
        except OSError:pass
        finally:
            with self.lock:
                self.connections.discard((source,target));self.workers.discard(threading.current_thread())
            source.close()
            if target is not None:target.close()


def tls_socket(client):
    socket_=socket.create_connection(('127.0.0.1',client.port),timeout=5)
    try:return client.context.wrap_socket(socket_,server_hostname=COMMON)
    except BaseException:socket_.close();raise


def peer_fp(sock):return hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()


def open_watch(client,expected_fp,name):
    code,raw=client.req('GET','/api/v1/namespaces')
    require(code==200,'actual watch initial resourceVersion unavailable')
    rv=json.loads(raw)['metadata']['resourceVersion']
    path='/api/v1/namespaces?'+urlencode({'watch':'true','resourceVersion':rv,'fieldSelector':'metadata.name='+name,'timeoutSeconds':'60'})
    raw_sock=tls_socket(client);raw_sock.settimeout(20)
    require(peer_fp(raw_sock)==expected_fp,'watch connected to wrong actual TLS leaf')
    conn=http.client.HTTPConnection(COMMON,client.port,timeout=20);conn.sock=raw_sock
    conn.request('GET',path,headers={'Authorization':'Bearer '+client.admin})
    response=conn.getresponse()
    require(response.status==200,'actual watch was not admitted')
    require(response.getheader('Connection','').lower()=='close','HA watch is not one-request')
    return raw_sock,response,conn


def read_watch_event(response,wanted):
    for _ in range(16):
        line=response.readline(65537)
        require(line and len(line)<=65536,'actual watch ended before expected event')
        event=json.loads(line)
        if event.get('type')=='BOOKMARK':continue
        require(event.get('type')==wanted,'unexpected actual watch event')
        return event
    raise AssertionError('expected actual watch event not observed')


def assert_no_second_request(sock,client):
    try:
        sock.sendall(('GET /api/v1/namespaces HTTP/1.1\r\nHost: '+COMMON+'\r\nAuthorization: Bearer '+client.admin+'\r\n\r\n').encode())
        again=http.client.HTTPResponse(sock);again.begin()
    except (http.client.RemoteDisconnected,ConnectionResetError,BrokenPipeError,ssl.SSLEOFError):return
    raise AssertionError('old TLS connection accepted a second HTTP request')


def qualify_health_stall(client,primary,cluster,first_owner,healthgate,proxylog,p_fp,f_fp):
    """Actual check timeout while an admitted stream and request remain live."""
    watch_sock,watch_response,watch_conn=open_watch(client,p_fp,'ha-lb-transient-watch')
    request_sock=None
    before=proxylog.stat().st_size
    try:
        healthgate.stall();require(healthgate.entered.wait(timeout=6),'actual health check did not reach transparent stall relay')
        request_sock=tls_socket(client);require(peer_fp(request_sock)==p_fp,'in-flight request connected to wrong actual leaf')
        # Actual transparent TLS stall is a Layer6 connect/check timeout
        # (measured 2.001s), unlike the QEMU Layer7 five-second timeout.
        # Admit headers BEFORE this observed DOWN with ample time for the
        # proxy's unchanged five-second response write bound.
        time.sleep(.7)
        fresh=tls_socket(client)
        try:require(peer_fp(fresh)==p_fp,'health already failed before ordinary HTTP request admission')
        finally:fresh.close()
        payload=json.dumps({'apiVersion':'v1','kind':'Namespace','metadata':{'name':'ha-lb-transient-admitted'}}).encode()
        header=('POST /api/v1/namespaces HTTP/1.1\r\nHost: '+COMMON+'\r\nAuthorization: Bearer '+client.admin+'\r\nContent-Type: application/json\r\nContent-Length: '+str(len(payload))+'\r\nConnection: keep-alive\r\n\r\n').encode()
        middle=len(payload)//2;request_sock.sendall(header+payload[:middle])
        # Prove the bytes were sent on the selected TLS socket while NEW
        # connections still demonstrably routed to the active leaf.
        fresh=tls_socket(client)
        try:require(peer_fp(fresh)==p_fp,'selected request bytes were not admitted before health transition')
        finally:fresh.close()
        deadline=time.monotonic()+4
        while time.monotonic()<deadline:
            fresh=tls_socket(client)
            try:is_fallback=peer_fp(fresh)==f_fp
            finally:fresh.close()
            if is_fallback:break
            time.sleep(.05)
        else:raise AssertionError('new TLS connection did not use fail-closed fallback')
        detail=client.detail('GET','/api/v1/namespaces',timeout=2)
        require(fallback_response(detail,f_fp),'fresh connection not authentic HTTPS503 during stalled health')
        require(owner(cluster)==first_owner,'transient health check changed actual owner')
        request_sock.sendall(payload[middle:])
        result=http.client.HTTPResponse(request_sock);result.begin();body=result.read(65537)
        require(result.status==201 and len(body)<=65536,'admitted mutation did not complete on still-active owner')
        require(result.getheader('Connection','').lower()=='close','HA admitted mutation is not one-request')
        metadata=json.loads(body)['metadata']
        ack={'name':metadata['name'],'uid':metadata['uid'],'rv':metadata['resourceVersion']}
        require(ack['name']=='ha-lb-transient-admitted' and ack['uid'] and int(ack['rv'])>0,'invalid real admitted mutation acknowledgement')
        assert_no_second_request(request_sock,client)
        code,watch_ack=create(primary,'ha-lb-transient-watch')
        require(code==201 and owner(cluster)==first_owner,'actual active writer failed during health-only outage')
        event=read_watch_event(watch_response,'ADDED')['object']['metadata']
        require((event['name'],event['uid'],event['resourceVersion'])==(watch_ack['name'],watch_ack['uid'],watch_ack['rv']),'admitted real watch lost actual UID/RV')
        with proxylog.open('rb') as log:
            log.seek(before);actual=log.read().decode(errors='replace').lower()
        require(any('primary' in row and 'timeout' in row for row in actual.splitlines()),'actual HAProxy health timeout not recorded')
    finally:
        healthgate.resume();watch_response.close();watch_conn.close();watch_sock.close()
        if request_sock is not None:request_sock.close()
    wait_detail(client,'/api/v1/namespaces/'+ack['name'],lambda r:r[0]==200 and r[2]==p_fp,'same actual owner after healed health')
    require(get(client,ack['name'])==(200,ack) and get(client,watch_ack['name'])==(200,watch_ack) and owner(cluster)==first_owner,'actual admitted acknowledgements changed')
    return [ack,watch_ack]


def exercise(work,cluster,layout,haproxy,mode,rotate_standby_tls=False,preserve_existing_sessions=False,qualify_principal_rate=False):
    ports=free_ports(6);gate=Gate(cluster.endpoints[0]);primary=standby=proxy=None;proxylog=None;healthgate=None;old_watch=None;watch_thread=None
    try:
        policy={'health_bootstrap':True,'remote_scheduling':True} if preserve_existing_sessions else None
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=gate.endpoint,account='ha-primary',runtime_policy=policy)
        rate_tokens=None
        if qualify_principal_rate:
            # Provision both exact users before the offline shared policy
            # publication. No uncoordinated live HA credential edits.
            for name in ("ha-rate-a","ha-rate-b"):
                run("bash",ROOT/"scripts/auth-readers.sh","add-rbac",name,env=primary.env)
            rate_tokens=tuple(run("bash",ROOT/"scripts/auth-readers.sh","read",name,env=primary.env).decode().split()[1] for name in ("ha-rate-a","ha-rate-b"))
            for name in ("ha-rate-metrics-a","ha-rate-metrics-b"):
                run("bash",ROOT/"scripts/auth-readers.sh","add-metrics",name,env=primary.env)
            metric_tokens=tuple(run("bash",ROOT/"scripts/auth-readers.sh","metrics-token",name,env=primary.env).decode().strip() for name in ("ha-rate-metrics-a","ha-rate-metrics-b"))

        standby=Instance(work/'standby',cluster,ports[2:4],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,runtime_policy=policy)
        def mode_marker():
            if preserve_existing_sessions:
                return runpy.run_path(str(ROOT/'tests/ha-runtime-policy-live.py'))['immutable_policy'](cluster,layout)
            return durable_mode(cluster)
        require(hmac.compare_digest(primary.token,standby.token) and hmac.compare_digest(primary.leader_token,standby.leader_token),'shared API identity not preserved')
        ca=work/'nodeca';make_ca(ca);worker=cert(ca,work,'worker-a','worker-a')
        ca_file=ca.with_suffix('.crt')
        p_cert=provision_candidate(primary,work,'primary',ca_file);s_cert=provision_candidate(standby,work,'standby',ca_file)
        require((primary.state/'node-bridge.token').read_bytes()!=(standby.state/'node-bridge.token').read_bytes(),'per-replica node bridge was copied')
        fallback=cert_server(work,'fallback');p_fp,s_fp,f_fp=(cert_hash(p_cert),cert_hash(s_cert),cert_hash(fallback[0]))
        require(len({p_fp,s_fp,f_fp})==3,'distinct candidate/fallback TLS leaf required')
        grant=work/'leader.grant';private(grant,run('bash',ROOT/'scripts/auth-readers.sh','read','ha-probe',env=primary.env))
        require(grant.read_bytes().startswith(b'--- '),'least-privilege leader grant export missing')
        cfg={'bind':f'127.0.0.1:{ports[4]}','serverName':COMMON,'fallbackPort':ports[5],'leaderGrantFile':str(grant),'fallbackCert':str(fallback[0]),'fallbackKey':str(fallback[1]),
             'candidates':[{'name':'primary','address':f'127.0.0.1:{primary.tls_port}','healthName':'primary.bloodk8s.internal','certificate':str(p_cert)},{'name':'standby','address':f'127.0.0.1:{standby.tls_port}','healthName':'standby.bloodk8s.internal','certificate':str(s_cert)}]}
        config=work/'lb.json';private(config,json.dumps(cfg).encode());out=work/'lb'
        run(sys.executable,ROOT/'scripts/ha-lb-config.py','--config',config,'--output-dir',out)
        require(primary.token not in (out/'haproxy.cfg').read_text(),'administrator credential leaked into LB config')
        # Fixture-only diagnostics: health state transitions without any
        # request/header capture or credential logging.
        cfg_path=out/'haproxy-diagnostic.cfg';cfg_text=(out/'haproxy.cfg').read_text().replace('global\n','global\n    log stdout format raw local0\n',1).replace('defaults\n','defaults\n    log global\n',1).replace('    option httpchk\n','    option httpchk\n    option log-health-checks\n',1)
        if preserve_existing_sessions:
            require(mode=='transport-partition' and not rotate_standby_tls,'separate inflight qualification mode')
            # Only health TLS travels through this independent transparent
            # relay. Client traffic retains the actual primary backend.
            healthgate=HealthStallGate(f'https://127.0.0.1:{primary.tls_port}')
            needle=f'server primary 127.0.0.1:{primary.tls_port} check check-ssl'
            require(cfg_text.count(needle)==1,'health check override point changed')
            cfg_text=cfg_text.replace(needle,needle.replace(' check check-ssl',f' check port {urlsplit(healthgate.endpoint).port} check-ssl'))
        cfg_path.write_text(cfg_text)
        check=subprocess.run([str(haproxy),'-c','-q','-f',str(cfg_path)],capture_output=True,timeout=15)
        require(check.returncode==0,'HAProxy generated config failed actual binary verification')
        proxylog=work/'haproxy.log';f=proxylog.open('wb');proxy=subprocess.Popen([str(haproxy),'-db','-f',str(cfg_path)],stdout=f,stderr=f,start_new_session=True);f.close()
        kube=work/'lb-kubeconfig';private(kube,(primary.work/'kubeconfig').read_bytes())
        run(os.environ.get('KUBECTL','kubectl'),'--kubeconfig',kube,'config','set-cluster','bloodk8s',f'--server=https://127.0.0.1:{ports[4]}',f'--tls-server-name={COMMON}',f'--certificate-authority={out/"client-ca.pem"}','--embed-certs=true')
        client=LBClient(work,ports[4],out/'client-ca.pem',primary.token,worker,kube)
        wait_detail(client,'/api/v1/namespaces',lambda r:fallback_response(r,f_fp),'initial actual HTTPS no-leader fallback',deadline=10)
        require(proxy.poll() is None,'HAProxy not running')
        # Real active then real standby on encrypted/authenticated remote state.
        primary.start();await_leader(primary,200);first_owner=owner(cluster);require(first_owner is not None,'no actual primary writer lease')
        marker=mode_marker();standby.start();await_leader(standby,503)
        require(owner(cluster)==first_owner,'actual standby preempted primary')
        exact_leader_probe(primary)
        for instance in (primary,standby):
            require(instance.req('GET','/api/v1/namespaces',leader_probe=True)[0]==403,'leader health credential has resource permission')
            require(instance.req('POST','/api/v1/namespaces',{'apiVersion':'v1','kind':'Namespace','metadata':{'name':'ha-lb-probe-must-not-write'}},leader_probe=True)[0]==403,'leader health credential has write permission')
        require(native_fenced(standby.req('GET','/api/v1/namespaces')),'native standby was not fenced independently')
        wait_detail(client,'/api/v1/namespaces',lambda r:r[0]==200 and r[2]==p_fp,'actual primary TLS leaf via LB')
        kc_start=time.monotonic()
        require(json.loads(client.kc('get','--raw','/api/v1/nodes'))['items']==[],'stock raw LB kubeconfig failed before discovery')
        raw_kc_ms=(time.monotonic()-kc_start)*1000
        kc_start=time.monotonic()
        require(json.loads(client.kc('get','nodes','-o','json'))['items']==[],'HA API-only synthesized Node')
        discovery_kc_ms=(time.monotonic()-kc_start)*1000
        print(json.dumps({'phase':'pre-fault-stock-client','raw_kubectl_ms':round(raw_kc_ms,3),'discovery_kubectl_ms':round(discovery_kc_ms,3)}),file=sys.stderr,flush=True)
        code,anchor=create(client,'ha-lb-anchor');require(code==201,'LB primary anchor mutation failed')
        pre=[]
        for i in range(3):
            code,ack=create(client,f'ha-lb-before-{i}');require(code==201,'LB primary mutation failed');pre.append(ack)
        require(json.loads(client.kc('get','namespace',anchor['name'],'-o','json'))['metadata']['uid']==anchor['uid'],'stable stock kubectl before failover failed')
        # Actual native mTLS authentication survives passthrough and active
        # replica change; both gateways have independent private bridge keys.
        enroll=client.detail('POST','/internal/v1/node-enrollments/worker-a',{'fingerprint':cert_hash(worker[0])})
        require(enroll[0]==201 and enroll[2]==p_fp,'actual LB admin enrollment failed')
        generation=json.loads(enroll[1])['spec']['generation'];np='/internal/v1/nodes/worker-a'
        reg=client.detail('POST',np+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':generation},node=True)
        require(reg[0]==200 and reg[2]==p_fp,'actual node mTLS registration via primary LB failed')
        session=json.loads(reg[1]);epoch=session['epoch']
        # The fixture is API only, so report false runtime/network and zero
        # capacity honestly; no Node readiness or workloads are manufactured.
        observation={'runtimeReady':False,'networkReady':False,'cpuMilli':0,'memoryBytes':0,'pods':0}
        hb=client.detail('POST',np+'/heartbeat',{'epoch':epoch,'sequence':1,'observed':observation},node=True)
        require(hb[0]==200 and json.loads(hb[1])['sequence']==1 and hb[2]==p_fp,'actual node heartbeat via primary LB failed')
        # A fallback 503 is fail-closed, not evidence of native node role
        # denial. Count any pre-fault health gap and require a real 403 from
        # the actual primary TLS leaf before inducing the fault.
        pre_fault_fallback=0;pre_fault_transports=0;until=time.monotonic()+45
        while time.monotonic()<until:
            denial=client.detail('GET','/api/v1/namespaces',node=True,timeout=3)
            if denial[0]==403 and denial[2]==p_fp:break
            if fallback_response(denial,f_fp):pre_fault_fallback+=1
            elif denial[0]==0:pre_fault_transports+=1
            else:raise AssertionError('node ordinary API request was not denied by actual candidate')
            time.sleep(.15)
        else:raise AssertionError('actual node client denial unavailable before fault')
        heartbeat_sequence=[1]
        def qualify_rate(active,expected_fp):
            if not qualify_principal_rate:return
            require(rate_tokens is not None,"shared rate subjects were not provisioned")
            S=runpy.run_path(str(ROOT/"tests/principal-rate-scenario.py"))
            req=S["request"];flood=S["flood_shared"];a,b=rate_tokens
            require(active.env.get("BLOODK8S_PRINCIPAL_RATE_LIMIT")=="1","active profile not configured")
            # One real active native process; TLS passthrough, candidate
            # TLS and native loopback share the same actor budget. The
            # direct socket is intentionally isolated, never publicly exposed.
            ops={
                "ha-lb":(lambda i:req(ports[4],"/version",a,context=client.context,servername=COMMON,forwarded=f"198.51.100.{i%254+1}",timeout=12),{200}),
                "ha-candidate-tls":(lambda i:req(active.tls_port,"/version",a,context=active.context,timeout=12),{200}),
                "ha-native-loopback":(lambda i:req(active.api_port,"/version",a,timeout=12),{200}),
            }
            def independent():
                # A second authenticated user and real dedicated leader
                # health proof remain available during measured saturation.
                require(req(ports[4],"/version",b,context=client.context,servername=COMMON,timeout=12)[0]==200,"unrelated HA actor starved during profile load")
                exact_leader_probe(active)
                next_seq=heartbeat_sequence[0]+1
                observed=client.detail("POST",np+"/heartbeat",{"epoch":epoch,"sequence":next_seq,"observed":observation},node=True,timeout=12)
                require(observed[0]==200 and observed[2]==expected_fp and json.loads(observed[1])["sequence"]==next_seq,"actual worker heartbeat failed during independent principal load")
                heartbeat_sequence[0]=next_seq
            flood(ops,independent,max_seconds=16)
            ma,mb=metric_tokens
            require(req(ports[4],"/metrics",ma,context=client.context,servername=COMMON,timeout=12)[0]==200,"ordinary expensive HA scrape failed")
            require(req(ports[4],"/metrics",mb,context=client.context,servername=COMMON,timeout=12)[0]==200,"independent ordinary expensive HA scrape failed")
            def metric_independent():
                independent()
                require(req(ports[4],"/metrics/ha",ma,context=client.context,servername=COMMON,timeout=12)[0]==200,"cheap HA scrape starved by expensive scrape budget")
                require(req(active.tls_port,"/metrics",mb,context=active.context,timeout=12)[0]==200,"unrelated HA monitoring actor starved")
            flood({
                "ha-metrics-lb":(lambda i:req(ports[4],"/metrics",ma,context=client.context,servername=COMMON,timeout=12),{200}),
                "ha-metrics-native":(lambda i:req(active.api_port,"/metrics",ma,timeout=12),{200}),
            },metric_independent,max_seconds=20,rate=2,burst=8)

        qualify_rate(primary,p_fp)
        require(owner(cluster)==first_owner,'owner changed before intended fault')
        print(json.dumps({'phase':'pre-fault-node-role','fallback_503_samples':pre_fault_fallback,'transport_errors':pre_fault_transports}),file=sys.stderr,flush=True)
        tls_rotation_verified=False;old_tls_context=None
        if rotate_standby_tls:
            # Keep the active writer uninterrupted. The standby is truly
            # stopped and offline while its fresh key is staged and installed.
            standby.stop()
            old_leaf=(standby.state/'api.crt').read_bytes();old_key=(standby.state/'api.key').read_bytes()
            policy_before={n:(standby.state/n).read_bytes() for n in ('auth.token','auth.readers','ha-auth.shared')}
            def rotate(*args):
                # An exited supervisor's final inherited gateway FD may
                # briefly hold the flock. Retry only the explicit busy-lock
                # refusal; any key/SAN/pending-policy failure is immediately fatal.
                until=time.monotonic()+12
                while True:
                    res=subprocess.run([sys.executable,str(ROOT/'scripts/api-tls-rotate.py'),*args],env=standby.env,capture_output=True,timeout=35)
                    if res.returncode==0:return
                    if (b'Control plane or TLS provisioning is active; stop it first' not in res.stderr
                            or time.monotonic()>=until):
                        raise AssertionError('offline candidate TLS operation failed: '+res.stderr.decode(errors='replace')[:200])
                    time.sleep(.2)
            rotate('prepare-ha')
            require((standby.state/'api.crt').read_bytes()==old_leaf,'prepare changed active leaf before trust distribution')
            staged=standby.state/'.tls-rotation/api.crt';new_s_fp=cert_hash(staged)
            require(new_s_fp!=s_fp and (standby.state/'.tls-rotation/api.key').read_bytes()!=old_key,'HA rotation reused previous key/leaf')
            cfg['candidates'][1]['certificate']=str(staged);private(config,json.dumps(cfg).encode())
            rotated=work/'lb-rotated'
            run(sys.executable,ROOT/'scripts/ha-lb-config.py','--config',config,'--output-dir',rotated,'--previous-dir',out)
            # Distribute only PUBLIC overlap trust while the original active
            # server still serves. The unchanged endpoint and user identity
            # are retained by the stock client; node identity also unchanged.
            old_tls_context=client.context
            run(os.environ.get('KUBECTL','kubectl'),'--kubeconfig',kube,'config','set-cluster','bloodk8s',
                f'--certificate-authority={rotated/"client-ca-overlap.pem"}','--embed-certs=true')
            client=LBClient(work,ports[4],rotated/'client-ca-overlap.pem',primary.token,worker,kube)
            require(get(client,anchor['name'])==(200,anchor),'overlap trust lost real primary state')
            require(client.detail('GET',np+'/session',node=True)[2]==p_fp,'old primary mTLS lost during overlap')
            rotate('resume')
            require(cert_hash(standby.state/'api.crt')==new_s_fp and not (standby.state/'.tls-rotation').exists()
                    and not list(standby.state.glob('.tls-retired-*')),'TLS replacement not fully published')
            require(policy_before=={n:(standby.state/n).read_bytes() for n in policy_before},'TLS rotation changed shared API policy')
            standby.context=ssl.create_default_context(cafile=standby.state/'api.crt')
            standby.start();await_leader(standby,503)
            require(owner(cluster)==first_owner and native_fenced(standby.req('GET','/api/v1/namespaces')),
                    'rotated standby obtained resource authority')
            # Bounded supervised LB restart, not connection-transparent. No
            # native ownership change and no weakening of health pins.
            run(haproxy,'-c','-q','-f',rotated/'haproxy.cfg')
            proxy.terminate();proxy.wait(timeout=20)
            f=proxylog.open('ab');proxy=subprocess.Popen([str(haproxy),'-db','-f',str(rotated/'haproxy.cfg')],stdout=f,stderr=f,start_new_session=True);f.close()
            wait_detail(client,'/api/v1/namespaces/'+anchor['name'],lambda r:r[0]==200 and r[2]==p_fp,'primary after LB rotation')
            require(owner(cluster)==first_owner,'TLS pin switch changed native ownership')
            s_fp=new_s_fp;tls_rotation_verified=True
        inflight_verified=False
        stale_watch_errors=[]
        if preserve_existing_sessions:
            pre.extend(qualify_health_stall(client,primary,cluster,first_owner,healthgate,proxylog,p_fp,f_fp))
            inflight_verified=True
            old_watch=open_watch(client,p_fp,'ha-lb-after')
            def expect_old_watch_error():
                try:
                    event=read_watch_event(old_watch[1],'ERROR')['object']
                    require(event.get('code')==503 and event.get('reason')=='ServiceUnavailable','old owner watch not explicitly fenced')
                    stale_watch_errors.append(True)
                except (OSError,http.client.HTTPException,ValueError,AssertionError):stale_watch_errors.append(False)
            watch_thread=threading.Thread(target=expect_old_watch_error,daemon=True);watch_thread.start()
        # During actual owner lease loss, observe authentic HTTPS 503 (not a
        # mocked response or merely native process liveness). No write replay.
        fault=time.monotonic()
        if mode=='sigkill':primary.kill()
        else:gate.cut()
        gap=0;transport_errors=0;native_denials=0;first_fallback_ms=None;first_new_ms=None
        deadline=fault+120;resource='/api/v1/namespaces/'+anchor['name']
        while time.monotonic()<deadline:
            r=client.detail('GET',resource,timeout=3)
            if fallback_response(r,f_fp):
                gap+=1
                if first_fallback_ms is None:first_fallback_ms=(time.monotonic()-fault)*1000
            elif r[0]==0:transport_errors+=1
            elif r[0]==503 and r[2] in (p_fp,s_fp):
                require(native_fenced(r[:2],during_transition=True),'unexpected nonfallback 503 during transition');native_denials+=1
            elif r[0]==200:
                m=json.loads(r[1])['metadata'];require(m['uid']==anchor['uid'] and m['resourceVersion']==anchor['rv'],'LB acknowledged anchor changed')
                if r[2]==s_fp:first_new_ms=(time.monotonic()-fault)*1000;break
                # Partition mode may briefly retain the still-current writer;
                # transport health sampling is not a synchronous fence.
                require(mode=='transport-partition' and r[2]==p_fp,'LB routed after SIGKILL to former candidate')
            else:raise AssertionError('unexpected LB failover response')
            time.sleep(.15)
        require(first_new_ms is not None and gap>0,'LB did not observe fallback503 and promoted standby within deadline')
        new_owner=owner(cluster);require(new_owner is not None and new_owner!=first_owner and mode_marker()==marker,'native owner epoch did not change or HA mode marker changed')
        exact_leader_probe(standby)
        if preserve_existing_sessions:
            watch_thread.join(timeout=20)
            require(not watch_thread.is_alive() and stale_watch_errors==[True],'real former owner watch did not explicitly terminate fenced')
            require(native_fenced(primary.req('GET',resource),during_transition=True),'actual former owner read not fenced')
            require(native_fenced(primary.req('POST','/api/v1/namespaces',{'apiVersion':'v1','kind':'Namespace','metadata':{'name':'ha-lb-old-owner-denied'}}),during_transition=True),'actual former owner write not fenced')
            require(get(client,'ha-lb-old-owner-denied')[0]==404,'former owner committed stale write')
        if rotate_standby_tls:
            # A stock client using only retired trust cannot verify the actual
            # new standby leaf. Failure is TLS verification, never insecure retry.
            tcp=socket.create_connection(('127.0.0.1',ports[4]),timeout=5)
            try:
                try: old_tls_context.wrap_socket(tcp,server_hostname=COMMON)
                except ssl.SSLCertVerificationError: pass
                else: raise AssertionError('old-only client trust accepted freshly rotated leader')
            finally: tcp.close()
        code,new_ack=create(client,'ha-lb-after');require(code==201,'promoted LB first mutation failed');write_ms=(time.monotonic()-fault)*1000
        post=[new_ack]
        for i in range(2):
            code,ack=create(client,f'ha-lb-after-{i}');require(code==201,'promoted LB mutation failed');post.append(ack)
        require(get(client,anchor['name'])==(200,anchor),'exact anchor UID/RV lost through stable LB')
        lost,duplicates=verify_acks(client,anchor,pre+post);require(lost==0 and duplicates==0,'acknowledged LB UID/RV or watch journal lost/duplicated')
        require(json.loads(client.kc('get','namespace',new_ack['name'],'-o','json'))['metadata']['uid']==new_ack['uid'],'stock kubectl through unchanged LB identity failed')
        resumed=client.detail('GET',np+'/session',node=True)
        require(resumed[0]==200 and resumed[2]==s_fp and json.loads(resumed[1])['epoch']==epoch and json.loads(resumed[1])['sequence']==heartbeat_sequence[0],'native node identity/session not durable through active LB transition')
        next_seq=heartbeat_sequence[0]+1
        hb=client.detail('POST',np+'/heartbeat',{'epoch':epoch,'sequence':next_seq,'observed':observation},node=True)
        require(hb[0]==200 and hb[2]==s_fp and json.loads(hb[1])['sequence']==next_seq,'native node heartbeat failed via promoted LB')
        heartbeat_sequence[0]=next_seq
        require(client.detail('POST',np+'/heartbeat',{'epoch':epoch,'sequence':next_seq,'observed':observation},node=True)[0]==409,'old node heartbeat replay accepted after HA transition')
        # Promotion intentionally starts a new process-local bucket; verify
        # the profile still works through all three paths on the new owner.
        qualify_rate(standby,s_fp)
        if mode=='transport-partition':
            gate.heal();require(native_fenced(primary.req('POST','/api/v1/namespaces',{'apiVersion':'v1','kind':'Namespace','metadata':{'name':'ha-lb-healed-must-not-write'}}),during_transition=True),'healed stale writer not fenced');primary.stop()
        primary.start();await_leader(primary,503)
        require(native_fenced(primary.req('POST','/api/v1/namespaces',{'apiVersion':'v1','kind':'Namespace','metadata':{'name':'ha-lb-stale-must-not-write'}})),'restarted former primary not native fenced')
        require(get(client,'ha-lb-stale-must-not-write')[0]==404 and owner(cluster)==new_owner,'stale candidate changed actual store')
        require(client.detail('GET',resource)[2]==s_fp,'LB selected former candidate after restart')
        nodes=json.loads(client.kc('get','nodes','-o','json'))['items']
        require(all(n.get('metadata',{}).get('name')!='bloodk8s' and not any(c.get('type')=='Ready' and c.get('status')=='True' for c in n.get('status',{}).get('conditions',[])) for n in nodes),'API-only HA LB synthesized local runtime or Ready Node')
        require(proxy.poll() is None,'HAProxy exited during native transition')
        return {'status':'passed','layout':layout,'fault':mode,'leader_lease_ttl_s':H['LEASE_TTL'],'fallback_503_count':gap,'first_fallback_ms':round(first_fallback_ms,3),'first_new_leader_read_ms':round(first_new_ms,3),'first_acknowledged_replacement_write_ms':round(write_ms,3),'transport_errors_during_transition':transport_errors,'native_fenced_responses':native_denials,'acknowledged_uid_rv_verified':len(pre)+len(post)+1,'acknowledged_writes_lost':lost,'duplicate_watch_events':duplicates,'real_owner_changed':True,'unchanged_kubeconfig_verified':True,'distinct_tls_leaf_verified':True,'native_mtls_node_session_verified':True,'stale_replica_restarted_fenced':True,'raw_kubectl_ms':round(raw_kc_ms,3),'discovery_kubectl_ms':round(discovery_kc_ms,3),'pre_fault_fallback_503_samples':pre_fault_fallback,'pre_fault_transport_errors':pre_fault_transports,'runtime_ha_verified':False, 'rotated_standby_tls_verified':tls_rotation_verified,'actual_transient_probe_timeout_inflight_verified':inflight_verified,'actual_old_owner_watch_fenced':stale_watch_errors==[True],'principal_rate_profile_verified':qualify_principal_rate}
    finally:
        if old_watch is not None:
            old_watch[1].close();old_watch[2].close();old_watch[0].close()
        if healthgate is not None:healthgate.close()
        # Exact owned processes only. Keep logs private and never report raw
        # bearer/cert/session content. Ephemeral paths/ports are not published.
        if proxy is not None and proxy.poll() is None:
            proxy.terminate()
            try:proxy.wait(timeout=20)
            except subprocess.TimeoutExpired:proxy.kill();proxy.wait(timeout=5)
        if primary:primary.stop()
        if standby:standby.stop()
        gate.heal();gate.close()
        if proxylog and proxylog.exists() and primary:
            raw=proxylog.read_bytes();require(primary.token.encode() not in raw and primary.leader_token.encode() not in raw,'LB diagnostic credential leak')
            if sys.exc_info()[0] is not None:print('HAProxy health diagnostic: '+raw.decode(errors='replace')[-2200:],file=sys.stderr,flush=True)
        for port in ports:
            with socket.socket() as probe:probe.settimeout(.2);require(probe.connect_ex(('127.0.0.1',port))!=0,'owned API/LB listener survived cleanup')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--layout',choices=('records-v1','snapshot-v2'),default='records-v1')
    parser.add_argument('--mode',choices=('sigkill','transport-partition'),default='sigkill')
    parser.add_argument('--rotate-standby-tls',action='store_true')
    parser.add_argument('--preserve-existing-sessions',action='store_true')
    parser.add_argument('--qualify-principal-rate-profile',action='store_true')
    args=parser.parse_args();require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable fixture required')
    require((os.environ.get("BLOODK8S_PRINCIPAL_RATE_LIMIT")=="1")==args.qualify_principal_rate_profile,"explicit rate profile and fixture option must agree")
    require(not args.qualify_principal_rate_profile or (not args.rotate_standby_tls and not args.preserve_existing_sessions),"isolate rate qualification from health-stall/TLS-rotation fault scenarios")
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    haproxy=Path(os.environ.get('HAPROXY_BIN',str(ROOT/'.deps/haproxy-3.2.31/haproxy')))
    require(haproxy.is_file() and b'HAProxy version 3.2.31' in run(haproxy,'-v'),'verified HAProxy 3.2.31 required')
    os.umask(0o077);base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-lb-native-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-lb-native-',dir=base) as tmp:
        work=Path(tmp);cluster=Cluster(work)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':PREFIX,'ha-primary':PREFIX,'ha-standby':PREFIX})
            print(json.dumps(exercise(work,cluster,args.layout,haproxy,args.mode,args.rotate_standby_tls,args.preserve_existing_sessions,args.qualify_principal_rate_profile),sort_keys=True),flush=True)
        except Exception as exc:
            print(json.dumps({'status':'failed','layout':args.layout,'fault':args.mode,'failure_type':type(exc).__name__},sort_keys=True),flush=True);raise
        finally:cluster.cleanup()

if __name__=='__main__':main()
