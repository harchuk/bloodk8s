#!/usr/bin/env python3
"""Bound HA pre-ACK desired health reservation; reported-only observations.

Real authenticated native API and encrypted three-member etcd. The fixture
has no CRI, CNI, runtime attestation or actual ACK. Capacity/readiness reports
only drive the desired-state protocol; must not produce executable access,
sandbox proof, Node Ready, Service lease or allocatable capacity.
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
H=P['H'];N=P['N'];E=P['E']
Instance,Cluster,rbac=P['Instance'],P['Cluster'],P['rbac']
require=P['require'];prefix=P['PREFIX']


def case(work,cluster,layout):
    primary=peer=None
    try:
        ports=E['free_ports'](4)
        policy={'health_bootstrap':True,'remote_scheduling':False}
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,
                         endpoint=cluster.endpoints[0],account='ha-primary',runtime_policy=policy)
        # The established bound fixture provisions the offline peer,
        # which binds the primary's actual durable runtime policy before
        # either API starts. Do not start this peer or claim HA failover.
        peer=Instance(work/'offline-peer',cluster,ports[2:],initialize=False,layout=layout,
                      endpoint=cluster.endpoints[1],account='ha-standby',
                      keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state,
                      runtime_policy=policy)
        ca=work/'node-ca'
        N['make_ca'](ca)
        pair=N['cert'](ca,work,'worker-a','worker-a')
        wrong=N['cert'](ca,work,'wrong-cert','worker-a')
        N['run']('python3',ROOT/'scripts/node-transport.py','--state-dir',primary.state,'--ca',ca.with_suffix('.crt'),env=primary.env)
        contexts={'admin':primary.context}
        for label,files in (('worker',pair),('wrong',wrong)):
            ctx=ssl.create_default_context(cafile=primary.state/'api.crt')
            ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(*map(str,files));contexts[label]=ctx

        def request(method,path,body=None,who='worker'):
            headers={'Accept':'application/json'}
            if who=='admin':headers['Authorization']='Bearer '+primary.token
            if body is not None:headers['Content-Type']='application/json'
            conn=http.client.HTTPSConnection('127.0.0.1',primary.tls_port,context=contexts[who],
                                             timeout=5 if who!='admin' else 25)
            try:
                conn.request(method,path,json.dumps(body,separators=(',',':')) if body is not None else None,headers)
                response=conn.getresponse();raw=response.read(1048577)
                require(len(raw)<=1048576,'oversized real response')
                return response.status,json.loads(raw) if raw.startswith(b'{') else None
            except (OSError,http.client.HTTPException):return 0,None
            finally:conn.close()

        def expect(codes,method,path,body=None,who='worker'):
            code,value=request(method,path,body,who)
            require(code in codes,f'actual {method} health-reservation fixture HTTP {code}, expected {codes}')
            return value

        primary.start();H['await_leader'](primary,200)
        owner=H['owner'](cluster);require(owner is not None,'active owner unavailable')
        name='/internal/v1/nodes/worker-a';enrollment='/internal/v1/node-enrollments/worker-a'
        record=expect((201,),'POST',enrollment,{'fingerprint':N['fingerprint'](pair),
            'transportIPv4':'192.168.1.2','transportPublicKey':base64.b64encode(bytes([1])*32).decode(),
            'transportPort':51820},'admin')
        identity=expect((200,),'POST',name+'/register',{'previousEpoch':'','nonce':secrets.token_hex(32),
            'enrollmentGeneration':record['spec']['generation']})
        epoch=identity['epoch'];sequence=identity['sequence'];last=0.0;beat_wall=0
        base=name+'/session/'+epoch
        obs={'runtimeReady':False,'networkReady':False,'cpuMilli':1000,'memoryBytes':1048576,'pods':10}

        def beat():
            nonlocal sequence,last,beat_wall
            target=sequence+1
            code,result=request('POST',name+'/heartbeat',{'epoch':epoch,'sequence':target,'observed':obs})
            if code!=200:
                require(code in (0,409,503),'heartbeat rejected during fixture')
                code,result=request('GET',name+'/session')
                require(code==200 and result['sequence'] in (sequence,target),'actual heartbeat outcome unresolved')
            require(result['epoch']==epoch,'actual heartbeat identity changed')
            if result['sequence']==target:last=time.monotonic();beat_wall=result['lastHeartbeatUnixSeconds']
            sequence=result['sequence']

        beat();limit=time.monotonic()+70;plan=None
        while time.monotonic()<limit:
            if time.monotonic()-last>10:beat()
            code,value=request('GET',base+'/mesh-plan')
            if code==200:plan=value;break
            require(code in (0,403,409,503),'unexpected mesh bootstrap response')
            time.sleep(.3)
        require(plan is not None and plan['ackSequence']==0,'actual allocation / absent ACK unavailable')
        uid=plan['nodeUID']
        podpath=f'/api/v1/namespaces/kube-system/pods/bloodk8s-health-{uid}'
        nodepath='/api/v1/nodes/worker-a'
        expect((404,),'GET',podpath,who='admin')
        # Real mTLS report, deliberately only protocol input; fixture has
        # no actual CRI. Does not assert actual observed host readiness.
        obs['runtimeReady']=obs['networkReady']=True
        previous=sequence;beat();require(sequence==previous+1,'fresh reported observation required')
        limit=time.monotonic()+70;probe=None
        while time.monotonic()<limit:
            if time.monotonic()-last>10:beat()
            code,value=request('GET',podpath,who='admin')
            if code==200:probe=value;break
            require(code in (0,404,503),'unexpected health reservation response')
            time.sleep(.25)
        require(probe is not None,'pre-ACK desired health reservation unavailable')
        m=probe['metadata'];ident=(m['uid'],m['resourceVersion'])
        require(probe['status']=={'phase':'Pending'} and
                m['annotations']['bloodk8s.io/worker-health-probe']==uid+'/'+epoch and
                m['ownerReferences']==[{'apiVersion':'v1','kind':'Node','name':'worker-a','uid':uid,'controller':True}],
                'exact desired-only protected health identity required')
        previous=sequence;beat();require(sequence==previous+1,'fresh actual reported heartbeat for denial matrix')
        node=expect((200,),'GET',nodepath,who='admin')
        require(node['metadata']['uid']==uid and node['spec']['unschedulable'] is True and
                node['status']['allocatable']['pods']=='0' and
                not any(x.get('type')=='Ready' and x.get('status')=='True' for x in node['status']['conditions']),
                'reported-only inputs falsely exposed runtime readiness')
        row=expect((200,),'GET',base+'/workloads')
        require(len(row['items'])==1 and row['items'][0]['metadata']['uid']==ident[0],
                'complete LIST prematurely hid desired health reservation')
        runtime=f"{base}/workloads/kube-system/{m['name']}/runtime-spec/{ident[0]}/{ident[1]}"
        expect((403,),'GET',runtime)
        # Deliberately invalid authority, otherwise valid report shape;
        # no actual CRI here. Must reject before minting Running/proof.
        report={'uid':ident[0],'resourceVersion':ident[1],'sequence':1,
                'meshGeneration':plan['plan']['generation'],'receiptDigest':plan['receiptDigest'],
                'sandbox':{'id':'d'*64,'podIP':'10.244.1.2'},
                'containers':[{'name':'main','id':'e'*64,'state':'RUNNING','restartCount':0}]}
        expect((403,),'POST',f"{base}/workloads/kube-system/{m['name']}/runtime-status",report)
        still_pending=expect((200,),'GET',podpath,who='admin')
        require(still_pending['status']=={'phase':'Pending'} and
                (still_pending['metadata']['uid'],still_pending['metadata']['resourceVersion'])==ident,
                'unacknowledged runtime report mutated desired health Pod')
        expect((401,403),'GET',runtime,who='wrong')
        expect((401,403),'GET',runtime,who='admin')
        expect((401,403),'GET',runtime.replace('/worker-a/','/worker-other/'))
        expect((401,403),'GET',runtime.replace(epoch,'f'*64 if epoch!='f'*64 else 'e'*64))
        expect((503,),'GET',base+'/service-plan')
        cap=None
        for _ in range(6):
            if time.monotonic()-last>10:beat()
            code,value=request('GET',base+'/execution-capability')
            if code==200:cap=value;break
            require(code in (0,409,503),'unexpected capability proof response')
            time.sleep(.3)
        require(cap is not None and cap['active'] is False,'reported observation yielded fake execution capability or no actual proof')
        require(expect((200,),'GET',base+'/mesh-plan')['ackSequence']==0,'fixture produced an ACK')
        # Real heartbeat expiry, no lease/timeouts altered. Old desired
        # object is durable, but no executable path can be authorized.
        time.sleep(max(0,beat_wall+31-time.time()))
        expect((401,403),'GET',runtime)
        expect((401,403),'GET',base+'/workloads')
        previous=sequence;beat();require(sequence==previous+1,'fresh observation recovery required')
        same=expect((200,),'GET',podpath,who='admin')
        require((same['metadata']['uid'],same['metadata']['resourceVersion'])==ident and
                same['status']=={'phase':'Pending'},'lost or reminted desired health reservation')
        expect((403,),'GET',runtime)
        expect((200,),'DELETE',enrollment,who='admin')
        expect((401,403),'GET',runtime)
        expect((401,403),'GET',base+'/workloads')
        final=expect((200,),'GET',podpath,who='admin')
        require((final['metadata']['uid'],final['metadata']['resourceVersion'])==ident and final['status']=={'phase':'Pending'},
                'revoked historical reservation changed identity or status')
        require(H['owner'](cluster)==owner,'unexpected active owner replacement')
        print(json.dumps({'layout':layout,'actualBoundHA':True,'reportedObservationOnly':True,'runtimeAttestation':False,
                          'actualACK':False,'desiredOnlyPreACK':True,'nodeReady':False,'completeListVisible':True,
                          'runtimeSpecDenied':True,'unacknowledgedRuntimeReportDenied':True,'serviceDenied':True,'capabilityInactive':True,
                          'wrongIdentityAndEpochDenied':True,'expiryAndRevokeDenied':True,'sameUIDAndRVRetained':True},
                         sort_keys=True),flush=True)
    except BaseException:
        # Fixed categories only, no raw server logs or credential paths.
        if primary:
            raw=(primary.work/'server.log').read_text(errors='replace') if (primary.work/'server.log').exists() else ''
            labels=('Pending HA API credential provision','HA runtime policy','writer fenced','Control-plane mode','native API process exited')
            print(json.dumps({'layout':layout,'failed':True,'startupDiagnosticCounts':{x:raw.count(x) for x in labels}},sort_keys=True),flush=True)
        raise
    finally:
        if primary:primary.stop()
        if peer:peer.stop()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--layout',choices=('records-v1','snapshot-v2'),required=True)
    args=parser.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock')
    require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    os.umask(0o077)
    base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-early-health-tmp'))
    base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-early-health-',dir=base) as temp:
        work=Path(temp);(work/'etcd').mkdir(mode=0o700);cluster=Cluster(work/'etcd')
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster)
            cluster.accounts=rbac['provision'](cluster,{'native-writer':prefix,'ha-primary':prefix,'ha-standby':prefix})
            case(work,cluster,args.layout)
        finally:cluster.cleanup()


if __name__=='__main__':main()
