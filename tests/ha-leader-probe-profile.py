#!/usr/bin/env python3
"""Matched actual HA leader health polling profile; sanitized gateway trace.

Real TLS leader probes at HAProxy-style 3s interval/5s deadline and actual
API operations. No synthetic gateway response. Not a load-balancer SLA.
"""
import argparse
import collections
import concurrent.futures
import json
import math
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
Instance,Cluster,rbac=H['Instance'],H['Cluster'],H['rbac']
Gate,require,private=H['Gate'],H['require'],H['private']
E,PREFIX=H['E'],H['PREFIX']


def gateway_trace(work):
    wrapper=work/'trace-gateway.py';trace=work/'gateway-shapes.jsonl'
    wrapper.write_text(f'''
import base64,json,os,subprocess,sys,time
start=time.monotonic_ns();raw=sys.stdin.buffer.read();op=sys.argv[-2];request=json.loads(raw)
result=subprocess.run([sys.executable,{str(ROOT/'adapter/etcd/gateway.py')!r},*sys.argv[1:]],input=raw,capture_output=True)
end=time.monotonic_ns()
known={{b'writer-epoch':'epoch',b'control-plane-mode':'mode',b'control-plane-auth-sha256':'policy'}}
compares=[]
for cmp in request.get('compare',[]):
    suffix=base64.b64decode(cmp['key']).rsplit(b'/',1)[-1]
    compares.append(known.get(suffix,'other')+':'+str(cmp.get('target','other')).upper())
ops=request.get('success',[])
row={{'start_ns':start,'end_ns':end,'operation':op,'compare':sorted(compares),
      'range_ops':sum('request_range' in x for x in ops),'put_ops':sum('request_put' in x for x in ops),
      'delete_ops':sum('request_delete_range' in x for x in ops),'success_ops':len(ops),'gateway_rc':result.returncode}}
fd=os.open({str(trace)!r},os.O_WRONLY|os.O_APPEND|os.O_CREAT,0o600)
try:os.write(fd,(json.dumps(row)+'\\n').encode())
finally:os.close(fd)
sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
''');wrapper.chmod(0o700)
    return wrapper,trace


def rows(trace):
    if not trace.exists():return []
    return [json.loads(line) for line in trace.read_bytes().splitlines(keepends=True) if line.endswith(b'\n') and line.strip()]


def isolated_probe(primary,trace,optimized):
    shapes=[];codes=collections.Counter();latency=[]
    for _ in range(16):
        start=time.monotonic_ns();code,raw=primary.req('GET','/leaderz',leader_probe=True,timeout=5);end=time.monotonic_ns()
        codes[str(code)]+=1
        if code==200:
            require(raw==b'ok','actual active leader returned wrong body');latency.append((end-start)/1e6)
            gateway=[r for r in rows(trace) if start<=r['start_ns'] and r['end_ns']<=end]
            if len(gateway)==1:
                row=gateway[0];require(row['operation']=='txn' and row['gateway_rc']==0,'isolated real leader proof did not use actual successful transaction')
                if optimized:
                    expected=sorted([f'{key}:{cmp}' for key in ('epoch','mode','policy') for cmp in ('VALUE','LEASE')])
                    require(row['compare']==expected and row['success_ops']==0 and row['range_ops']==row['put_ops']==row['delete_ops']==0,'optimized health probe performed data fetch/mutation or lacked exact ownership compares')
                else:require(row['range_ops']>0 and row['success_ops']==row['range_ops'] and not row['compare'],'baseline health probe not genuine full-data read transaction')
                shapes.append({k:v for k,v in row.items() if k not in ('start_ns','end_ns')})
        if len(shapes)>=3:break
        time.sleep(.2)
    require(len(shapes)>=1,'no isolated actual successful leaderz gateway interval observed')
    return {'isolated_successful_probe_shapes':shapes,'probe_response_status_counts':dict(codes),'successful_probe_latency_ms':stats(latency)}


def isolated_resource_read(primary,trace):
    for _ in range(12):
        start=time.monotonic_ns();code,raw=primary.req('GET','/api/v1/namespaces',timeout=8);end=time.monotonic_ns()
        if code==200:
            require(any(x['metadata']['name']=='ha-health-load' for x in json.loads(raw)['items']),'actual namespace inventory lost')
            shape=[r for r in rows(trace) if start<=r['start_ns'] and r['end_ns']<=end]
            if len(shape)==1:
                row=shape[0];require(row['operation']=='txn' and row['range_ops']>0 and row['success_ops']==row['range_ops'],'ordinary API read bypassed real data validation')
                return {k:v for k,v in row.items() if k not in ('start_ns','end_ns')}
        time.sleep(.2)
    raise AssertionError('no isolated actual ordinary API read gateway interval')


def stats(values):
    if not values:return {'count':0}
    vals=sorted(values);p=lambda q:round(vals[max(0,math.ceil(len(vals)*q)-1)],3)
    return {'count':len(vals),'p50_ms':p(.5),'p95_ms':p(.95),'max_ms':round(vals[-1],3)}


def mixed(primary,standby,trace):
    def health(instance,expected):
        samples=[];codes=collections.Counter();start_times=[]
        for _ in range(6):
            start=time.monotonic();start_times.append(start)
            code,raw=instance.req('GET','/leaderz',leader_probe=True,timeout=5)
            elapsed=(time.monotonic()-start)*1000;codes[str(code)]+=1
            if code==expected:require(raw==(b'ok' if expected==200 else b'not leader'),'actual leader probe body invalid');samples.append(elapsed)
            else:require(code in (0,502,504),'unexpected actual leader status under load')
            # Fixed same 3s between attempts; no hiding timeout, never overlap
            # a candidate's own probe. Match HAProxy configured inter/deadline,
            # not a claim of exact HAProxy scheduler behavior.
            if len(start_times)<6:time.sleep(3)
        return {'status_counts':dict(codes),'expected_response_latency_ms':stats(samples),'observed_start_intervals_ms':[round((b-a)*1000,3) for a,b in zip(start_times,start_times[1:])]}
    def reader():
        samples=[];codes=collections.Counter()
        for _ in range(6):
            start=time.monotonic();code,raw=primary.req('GET','/api/v1/namespaces',timeout=25);elapsed=(time.monotonic()-start)*1000;codes[str(code)]+=1
            if code==200:require(any(x['metadata']['name']=='ha-health-load' for x in json.loads(raw)['items']),'actual API load read identity missing');samples.append(elapsed)
        return samples,codes
    def timed_kubectl(*args):
        start=time.monotonic()
        try:
            result=primary.kc(*args)
            return {'status':'completed','elapsed_ms':round((time.monotonic()-start)*1000,3)},result
        except subprocess.TimeoutExpired:return {'status':'process_timeout','elapsed_ms':round((time.monotonic()-start)*1000,3)},None
        except subprocess.CalledProcessError:return {'status':'kubectl_failed','elapsed_ms':round((time.monotonic()-start)*1000,3)},None
    started=time.monotonic_ns()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        p=pool.submit(health,primary,200);s=pool.submit(health,standby,503);r=[pool.submit(reader) for _ in range(2)]
        discovery,data=timed_kubectl('get','nodes','-o','json')
        if data is not None:require(json.loads(data)['items']==[],'HA API-only invented Node')
        writes=[]
        for i in range(3):
            stat,data=timed_kubectl('label','namespace','ha-health-load',f'profile={i}','--overwrite')
            writes.append(stat)
            if data is not None:
                code,raw=primary.req('GET','/api/v1/namespaces/ha-health-load',timeout=25)
                require(code==200 and json.loads(raw)['metadata']['labels']['profile']==str(i),'acknowledged API label lost')
        readers=[f.result() for f in r];primary_health=p.result();standby_health=s.result()
    end=time.monotonic_ns();codes=collections.Counter()
    for _,c in readers:codes.update(c)
    trace_rows=[r for r in rows(trace) if started<=r['start_ns'] and r['end_ns']<=end]
    summary=collections.Counter('lease-renew' if r['operation']=='lease-keepalive' else 'compare-empty' if r['operation']=='txn' and r['success_ops']==0 else 'with-data-range' if r['range_ops'] else 'other' for r in trace_rows)
    return {'active_health':primary_health,'standby_health':standby_health,'concurrent_api_read_status_counts':dict(codes),'successful_api_read_latency_ms':stats([v for sample,_ in readers for v in sample]),'stock_kubectl_discovery':discovery,'stock_kubectl_label_writes':writes,'gateway_shape_counts_during_mixed_phase':dict(summary),'mixed_phase_wall_ms':round((end-started)/1e6,3)}


def case(work,cluster,layout,optimized):
    ports=E['free_ports'](4);gate=Gate(cluster.endpoints[0]);primary=standby=None
    try:
        primary=Instance(work/'primary',cluster,ports[:2],initialize=True,layout=layout,endpoint=gate.endpoint,account='ha-primary')
        wrapper,trace=gateway_trace(work);config=primary.state/'etcd.config.json';data=json.loads(config.read_bytes());data['gateway']=str(wrapper);private(config,json.dumps(data).encode())
        standby=Instance(work/'standby',cluster,ports[2:],initialize=False,layout=layout,endpoint=cluster.endpoints[0],account='ha-standby',keyring=(primary.state/'storage.keys').read_bytes(),auth_source=primary.state)
        primary.start();H['await_leader'](primary,200);standby.start();H['await_leader'](standby,503)
        code,obj=H['create'](primary,'ha-health-load');require(code==201,'actual namespace fixture creation failed')
        for i in range(12):
            name=f'health-fixture-{i:02d}'
            code,raw=primary.req('POST','/api/v1/namespaces/ha-health-load/configmaps',{'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':name,'namespace':'ha-health-load'},'data':{'payload':'x'*1024}},timeout=25)
            require(code==201 and json.loads(raw)['metadata']['name']==name,'actual encrypted configmap fixture create failed')
        probe=isolated_probe(primary,trace,optimized);read=isolated_resource_read(primary,trace)
        result=mixed(primary,standby,trace)
        # Actual transport cut: ownership proof may never advertise true once
        # its real etcd path is unavailable, regardless of old local marker.
        gate.cut();H['await_leader'](primary,503);require(primary.req('GET','/livez',authenticated=False)[0]==200,'old process did not remain live under isolated proof fault')
        return {'status':'completed','variant':'bounded-proof' if optimized else 'full-data-read','layout':layout,'configmaps_fixture_count':12,'configmap_payload_bytes':1024,'health_interval_s':3,'health_deadline_s':5,'isolation':probe,'ordinary_api_read_shape':read,'mixed':result,'actual_transport_cut_native_leader_denied':True,'runtime_ha_verified':False,'actual_haproxy_test':False}
    finally:
        gate.heal()
        if primary:primary.stop()
        if standby:standby.stop()
        gate.close()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--variant',choices=('full-data-read','bounded-proof'),required=True);p.add_argument('--layout',choices=('records-v1','snapshot-v2'),default='records-v1');a=p.parse_args()
    require(os.environ.get('BLOODK8S_HA_TEST_DISPOSABLE')=='1','explicit disposable HA profile required')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse existing runtime')
    os.umask(0o077);base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/ha-health-profile-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ha-probe-profile-',dir=base) as tmp:
        work=Path(tmp);cluster=Cluster(work)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac['gateway_client_certificate'](cluster);cluster.accounts=rbac['provision'](cluster,{'native-writer':PREFIX,'ha-primary':PREFIX,'ha-standby':PREFIX})
            print(json.dumps(case(work,cluster,a.layout,a.variant=='bounded-proof'),sort_keys=True),flush=True)
        finally:cluster.cleanup()

if __name__=='__main__':main()
