#!/usr/bin/env python3
"""Actual bound etcd + native mTLS Service-plan negative-path proof.

No CRI, host sandbox or runtime attestation is claimed. A disposable enrolled
worker gets an actual controller-generated mesh assignment, but has no
sandbox. A separate rootful worker fixture verifies positive traffic/identity.
Gateway intervals with unrelated/queued operations are retained as failures
or partial measurements; only an exact uncontaminated pair of fully validated
read transactions, no renew/mutation, and unchanged durable state qualify.
"""
import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import ssl
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
P=runpy.run_path(str(ROOT/'tests/ha-worker-private-profile.py'))
H=P['H'];N=P['N'];E=P['E'];prefix=P['PREFIX']
Instance,Cluster,rbac,private=P['Instance'],P['Cluster'],P['rbac'],P['private']
require=P['require']

def case(work,cluster,layout):
    primary=peer=None
    samples=[]
    try:
        ports=E['free_ports'](4)
        policy={'health_bootstrap':True,'remote_scheduling':False}
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=cluster.endpoints[0],account='ha-primary',runtime_policy=policy)
        peer=Instance(work/'offline-peer',cluster,ports[2:],initialize=False,layout=layout,endpoint=cluster.endpoints[1],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,runtime_policy=policy)
        wrapper,trace=P['gateway_trace'](work)
        config=primary.state/'etcd.config.json';cfg=json.loads(config.read_bytes());cfg['gateway']=str(wrapper)
        private(config,json.dumps(cfg).encode())
        ca=work/'node-ca';N['make_ca'](ca)
        pair=N['cert'](ca,work,'worker-a','worker-a')
        wrong=N['cert'](ca,work,'wrong-cert','worker-a')
        N['run']('python3',ROOT/'scripts/node-transport.py','--state-dir',primary.state,'--ca',ca.with_suffix('.crt'),env=primary.env)
        contexts={'admin':primary.context}
        for label,files in (('worker',pair),('wrong',wrong)):
            ctx=ssl.create_default_context(cafile=primary.state/'api.crt');ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(*map(str,files));contexts[label]=ctx
        def request(method,path,body=None,who='worker'):
            headers={'Accept':'application/json'}
            if who=='admin':headers['Authorization']='Bearer '+primary.token
            if body is not None:headers['Content-Type']='application/json'
            conn=http.client.HTTPSConnection('127.0.0.1',primary.tls_port,context=contexts[who],timeout=5 if who!='admin' else 25)
            try:
                conn.request(method,path,json.dumps(body,separators=(',',':')) if body is not None else None,headers)
                response=conn.getresponse();raw=response.read(1048577)
                require(len(raw)<=1048576,'oversized actual private response')
                return response.status,json.loads(raw) if raw.startswith(b'{') else None
            except (OSError,http.client.HTTPException):return 0,None
            finally:conn.close()
        def expect(codes,method,path,body=None,who='worker'):
            status,v=request(method,path,body,who)
            require(status in codes,f'actual {method} Service-plan fixture HTTP {status}, expected {codes}')
            return v
        primary.start();H['await_leader'](primary,200)
        name='/internal/v1/nodes/worker-a';enrollment='/internal/v1/node-enrollments/worker-a'
        record=expect((201,),'POST',enrollment,{'fingerprint':N['fingerprint'](pair),'transportIPv4':'192.168.1.2','transportPublicKey':base64.b64encode(bytes([1])*32).decode(),'transportPort':51820},'admin')
        identity=expect((200,),'POST',name+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),'enrollmentGeneration':record['spec']['generation']})
        epoch=identity['epoch'];sequence=identity['sequence'];last_heartbeat=0.0
        obs={'runtimeReady':False,'networkReady':False,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}
        def beat():
            nonlocal sequence,last_heartbeat
            desired=sequence+1
            code,result=request('POST',name+'/heartbeat',{'epoch':epoch,'sequence':desired,'observed':obs})
            if code!=200:
                require(code in (0,409,503),'heartbeat rejected during safe fixture bootstrap')
                # Resolve any lost response via genuine exact own session read;
                # no blind mutation retransmission or fabricated sequence.
                code,result=request('GET',name+'/session')
                require(code==200 and result['sequence'] in (sequence,desired),'actual heartbeat outcome unresolved')
            require(result['epoch']==epoch,'heartbeat identity changed')
            if result['sequence']==desired:last_heartbeat=time.monotonic()
            sequence=result['sequence']
        beat();base=name+'/session/'+epoch;mesh=base+'/mesh-plan';service=base+'/service-plan'
        until=time.monotonic()+70;plan=None
        while time.monotonic()<until:
            if time.monotonic()-last_heartbeat>10:beat()
            code,v=request('GET',mesh)
            if code==200:
                require(v['epoch']==epoch and v['enrollmentUid']==record['metadata']['uid'] and v['ackSequence']==0,'actual mesh scope mismatch')
                plan=v;break
            require(code in (0,403,409,503),'unexpected mesh bootstrap response')
            time.sleep(.3)
        require(plan is not None,'actual controller mesh plan did not converge')
        # No CRI status/ACK is ever fabricated. A real controller-issued mesh
        # assignment alone is insufficient to entitle a Service plan.
        expect((401,403),'GET',service,who='wrong')
        expect((401,403),'GET',service,who='admin')
        expect((401,403),'GET',service.replace('/worker-a/','/worker-other/'))
        expect((503,),'GET',service.replace(epoch,'f'*64 if epoch!='f'*64 else 'e'*64))
        expected_order=['full_reads','full_reads']
        qualified=False
        for _ in range(16):
            if time.monotonic()-last_heartbeat>10:beat()
            # Actual encrypted durable prefix+logical data before and after;
            # compare privately, never print values or credentials.
            before=H['prefix_read'](cluster,prefix);owner=H['owner'](cluster)
            t0=time.monotonic_ns();status,result=request('GET',service);t1=time.monotonic_ns()
            trace_rows=[r for r in P['P']['rows'](trace) if t0<=r['start_ns'] and r['end_ns']<=t1]
            order=[P['classify'](r,layout,True) for r in trace_rows]
            after=H['prefix_read'](cluster,prefix);owner_after=H['owner'](cluster)
            explicit_denial=status==503 and isinstance(result,dict) and result.get('message')=='Current authenticated Service plan unavailable' and 'podBindings' not in result
            unchanged=before==after and owner is not None and owner_after==owner
            exact=explicit_denial and unchanged and order==expected_order
            samples.append({'status':status,'elapsedMs':round((t1-t0)/1e6,3),'gatewayOrder':order,'explicitNoPlan':explicit_denial,'durablePrefixAndOwnerUnchanged':unchanged,'exactNoRenewNoMutation':exact})
            if exact:qualified=True;break
            require(status in (0,503),'unexpected Service-plan result without actual sandbox')
            time.sleep(.3)
        require(qualified,'no exact actual no-renew/no-mutation negative interval observed')
        expect((200,),'DELETE',enrollment,who='admin')
        expect((401,403),'GET',service)
        expect((401,403),'GET',service,who='wrong')
        print(json.dumps({'layout':layout,'actualBoundHA':True,'observedControllerMeshAssignment':True,'runtimeAttestation':False,'actualServicePlanNegativeWithUnchangedDurableStateAndNoRenewal':True,'wrongCredentialNodeEpochDenied':True,'revokedEnrollmentDenied':True,'samples':samples},sort_keys=True),flush=True)
    except BaseException:
        print(json.dumps({'layout':layout,'status':'failed','samples':samples,'runtimeAttestation':False},sort_keys=True),flush=True)
        raise
    finally:
        if primary:primary.stop()
        if peer:peer.stop()

def main():
    args=argparse.ArgumentParser(description=__doc__);args.add_argument('--layout',choices=('records-v1','snapshot-v2'),required=True);config=args.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    os.umask(0o077)
    base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-service-plan-negative-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-service-plan-negative-',dir=base) as temp:
        work=Path(temp);cluster=Cluster(work)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':prefix,'ha-primary':prefix,'ha-standby':prefix})
            case(work,cluster,config.layout)
        finally:cluster.cleanup()
if __name__=='__main__':main()
