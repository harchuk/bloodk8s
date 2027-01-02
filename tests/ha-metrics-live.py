#!/usr/bin/env python3
"""Actual authorized HA-local telemetry on both real API replicas."""
import http.client
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
Instance,Cluster,rbac=H['Instance'],H['Cluster'],H['rbac']
Gate,require,private,E,PREFIX=H['Gate'],H['require'],H['private'],H['E'],H['PREFIX']
PROMTOOL=os.environ.get('PROMTOOL')

def request(instance,path,token=None,method='GET'):
    conn=http.client.HTTPSConnection('127.0.0.1',instance.tls_port,context=instance.context,timeout=15)
    try:
        header={'Authorization':'Bearer '+token} if token else {}
        conn.request(method,path,headers=header)
        resp=conn.getresponse();raw=resp.read(1024*1024+1)
        require(len(raw)<=1024*1024,'oversized HA telemetry')
        return resp.status,raw,resp.getheader('Content-Type') or '',resp.getheader('Cache-Control') or ''
    except (OSError,http.client.HTTPException):return 0,b'','',''
    finally:conn.close()

def sample(instance,token):
    code,raw,ctype,cache=request(instance,'/metrics/ha',token)
    require(code==200 and ctype.startswith('text/plain; version=0.0.4') and 'no-store' in cache,'actual authorized HA telemetry unavailable')
    if PROMTOOL:subprocess.run([PROMTOOL,'check','metrics'],input=raw,check=True,capture_output=True,timeout=10)
    text=raw.decode(); values={}
    for line in text.splitlines():
        if line.startswith('#'):continue
        key,value=line.split();require(key not in values,'duplicate HA metric')
        values[key]=int(value)
    expected={'bloodk8s_ha_local_role{role="'+r+'"}' for r in ('standalone','standby','active','fenced')}|{'bloodk8s_ha_leader_proofs_total{outcome="'+o+'"}' for o in ('success','failure')}|{'bloodk8s_ha_promotions_total','bloodk8s_ha_fences_total'}
    require(set(values)==expected and all(x>=0 for x in values.values()),'unexpected or unbounded HA series')
    require(sum(values['bloodk8s_ha_local_role{role="'+r+'"}'] for r in ('standalone','standby','active','fenced'))==1,'HA role must be one-hot')
    return values

def role(values,name):return values['bloodk8s_ha_local_role{role="'+name+'"}']==1
def proofs(values,outcome):return values['bloodk8s_ha_leader_proofs_total{outcome="'+outcome+'"}']

def wait_role(instance,token,name):
    deadline=time.monotonic()+60
    while time.monotonic()<deadline:
        observed=sample(instance,token)
        if role(observed,name):return observed
        time.sleep(.2)
    raise AssertionError('HA telemetry role deadline exceeded')

def setup_tokens(instance):
    cmd=['bash',str(ROOT/'scripts/auth-readers.sh')]
    for args in (('add-metrics','ha-monitor'),('add','ha-reader','default')):
        subprocess.run(cmd+list(args),env=instance.env,check=True,capture_output=True,timeout=10)
    monitor=subprocess.check_output(cmd+['metrics-token','ha-monitor'],env=instance.env,stderr=subprocess.DEVNULL,timeout=10).decode().strip()
    reader=subprocess.check_output(cmd+['read','ha-reader'],env=instance.env,stderr=subprocess.DEVNULL,timeout=10).decode().strip().split()[-1]
    return monitor,reader

def check_denials(instance,monitor,reader):
    for token,expect in ((None,401),(instance.leader_token,403),(reader,403)):
        require(request(instance,'/metrics/ha',token)[0]==expect,'HA telemetry authorization escaped scope')
    for path in ('/leaderz','/api','/metrics/ha?watch=1','/metrics/ha/'):
        require(request(instance,path,monitor)[0]==403,'monitor escaped dedicated read-only scope')
    for method in ('POST','PUT','PATCH','DELETE'):
        require(request(instance,'/metrics/ha',monitor,method)[0]==403,'monitor mutation escaped scope')

def proof_ack_gate(work):
    # Forward every real request to the actual scoped etcd gateway. A serial
    # Heartbeat pre-renew proof includes data format existence and post-renew
    # proof follows keepalive; do not cut either ownership exchange.
    # The one armed, pure direct-leader comparison loses its actual successful
    # gateway response; no fake backend result is returned to the API server.
    wrapper=work/'proof-gateway.py';last=work/'last-gateway-op';trigger=work/'arm-proof-loss';seen=work/'proof-response-lost'
    wrapper.write_text(f'''
import base64,json,pathlib,subprocess,sys
raw=sys.stdin.buffer.read();op=sys.argv[-2]
last=pathlib.Path({str(last)!r});prev=last.read_text() if last.exists() else ''
last.write_text(op)
result=subprocess.run([sys.executable,{str(ROOT/'adapter/etcd/gateway.py')!r},*sys.argv[1:]],input=raw,capture_output=True)
trigger=pathlib.Path({str(trigger)!r})
if result.returncode==0 and trigger.exists() and op=='txn' and prev!='lease-keepalive':
    req=json.loads(raw);response=json.loads(result.stdout)
    keys=sorted((base64.b64decode(c['key']).rsplit(b'/',1)[-1],c['target'].upper()) for c in req.get('compare',[]))
    expected=sorted([(key,target) for key in (b'writer-epoch',b'control-plane-mode',b'control-plane-auth-sha256') for target in ('VALUE','LEASE')]+[(b'control-plane-runtime-policy','VERSION')])
    root=base64.b64encode(b'/bloodk8s/api-live/records-v1/format').decode()
    root_proof=req.get('success')==[{{'request_range':{{'key':root,'keys_only':True,'serializable':False,'limit':'1'}}}}]
    if keys==expected and root_proof and response.get('succeeded') is True:
        pathlib.Path({str(seen)!r}).write_text(str(response['header']['revision']))
        trigger.unlink()
        sys.exit(1)
sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
''')
    wrapper.chmod(0o700)
    return wrapper,trigger,seen

def case(work,cluster):
    ports=E['free_ports'](4);gate=Gate(cluster.endpoints[0]);primary=standby=None
    try:
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout='records-v1',endpoint=gate.endpoint,account='ha-primary')
        wrapper,trigger,seen=proof_ack_gate(work)
        config_path=primary.state/'etcd.config.json';config=json.loads(config_path.read_bytes());config['gateway']=str(wrapper);private(config_path,json.dumps(config).encode())
        monitor,reader=setup_tokens(primary)
        standby=Instance(work/'standby',cluster,ports[2:],initialize=False,layout='records-v1',endpoint=cluster.endpoints[0],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state)
        primary.start();H['await_leader'](primary,200);standby.start();H['await_leader'](standby,503)
        check_denials(primary,monitor,reader);check_denials(standby,monitor,reader)
        a=sample(primary,monitor);b=sample(standby,monitor)
        require(role(a,'active') and a['bloodk8s_ha_promotions_total']==1,'actual primary promotion missing')
        require(role(b,'standby') and b['bloodk8s_ha_promotions_total']==0 and proofs(b,'success')==proofs(b,'failure')==0,'standby published fake authority/proof')
        require(request(standby,'/metrics',monitor)[0]==503,'standby disclosed cluster metrics')
        require(role(sample(standby,standby.token),'standby'),'admin cannot observe standby')
        # Explicit, real remote comparison succeeds; a prior standby refusal
        # is local and must never increment either attempted-proof counter.
        before=sample(primary,monitor)
        require(primary.req('GET','/leaderz',leader_probe=True,timeout=15)==(200,b'ok'),'actual primary leader proof failed')
        after=sample(primary,monitor)
        require(proofs(after,'success')==proofs(before,'success')+1 and proofs(after,'failure')==proofs(before,'failure'),'actual successful comparison counter incorrect')
        trigger.touch(mode=0o600)
        require(primary.req('GET','/leaderz',leader_probe=True,timeout=15)==(503,b'not leader'),'lost actual leader comparison response did not deny authority')
        require(seen.exists() and not trigger.exists() and int(seen.read_text())>0,'no actual successful compare response lost')
        failed=sample(primary,monitor)
        require(proofs(failed,'failure')==proofs(after,'failure')+1 and proofs(failed,'success')==proofs(after,'success'),'actual failed proof outcome not counted')
        require(primary.req('GET','/leaderz',leader_probe=True,timeout=15)==(200,b'ok'),'leader proof did not recover after lost response')
        after=sample(primary,monitor)
        require(proofs(after,'success')==proofs(failed,'success')+1 and proofs(after,'failure')==proofs(failed,'failure'),'recovered comparison outcome not counted')
        require(standby.req('GET','/leaderz',leader_probe=True,timeout=15)==(503,b'not leader'),'standby advertised authority')
        require(sample(standby,monitor)==b,'standby local refusal incremented proof or promotion counters')
        # Actual transport fault. A heartbeat may fence the old process
        # before a probe gets its API turn; only an attempted proof counts.
        gate.cut();H['await_leader'](primary,503)
        fenced=wait_role(primary,monitor,'fenced')
        require(fenced['bloodk8s_ha_fences_total']==1 and fenced['bloodk8s_ha_promotions_total']==1,'durable fence transition not observed exactly once')
        H['await_leader'](standby,200);replacement=sample(standby,monitor)
        require(role(replacement,'active') and replacement['bloodk8s_ha_promotions_total']==1 and proofs(replacement,'success')>=1,'actual replacement authority/promotion not observed')
        gate.heal();H['await_leader'](primary,503)
        require(sample(primary,monitor)==fenced,'fenced local refusal or scrape changed historical counters')
        require(request(primary,'/metrics',monitor)[0]==503 and primary.req('GET','/livez',authenticated=False)[0]==200,'fenced process not locally observable or cluster metrics exposed')
        primary.stop();primary.start()
        require(role(sample(primary,monitor),'fenced'),'durable fence not reflected after restart')
        reset=sample(primary,monitor)
        require(all(v==0 for k,v in reset.items() if 'local_role' not in k),'process-local counters persisted or repeated an old fence')
        return {'status':'passed','auth_scope_verified':True,'standby_and_fenced_local_metrics':True,'standby_cluster_metrics_denied':True,'successful_remote_proof_delta':1,'actual_lost_compare_response_counted':True,'actual_transport_fault_completed_proof_failures':proofs(fenced,'failure')-proofs(after,'failure'),'primary_promotions':1,'primary_fences':1,'replacement_promotions':1,'restart_counters_reset':True,'promtool_live_verified':bool(PROMTOOL),'runtime_ha_verified':False}
    finally:
        gate.heal()
        if primary:primary.stop()
        if standby:standby.stop()
        gate.close()

def main():
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA fixture required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    os.umask(0o077);base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-metrics-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-metrics-',dir=base) as tmp:
        work=Path(tmp);cluster=Cluster(work)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':PREFIX,'ha-primary':PREFIX,'ha-standby':PREFIX})
            print(json.dumps(case(work,cluster),sort_keys=True),flush=True)
        finally:cluster.cleanup()
if __name__=='__main__':main()
