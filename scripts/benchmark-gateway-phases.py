#!/usr/bin/env python3
"""Disposable actual native HA gateway phase profile, not an API SLA."""
import collections
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
B=runpy.run_path(str(ROOT/'scripts/benchmark-scale.py'))

# Generated fixture-only wrapper delegates to the exact actual adapter
# functions, preserving mTLS/private credential checks, auth, operation
# semantics and stdout. Phase timings contain no request/response contents,
# names, keys, credentials, TLS paths or endpoints.
WRAPPER = r'''
import functools,http.client,json,os,runpy,sys,time
start=time.monotonic_ns()
phase={}; shape={}; depth=0
adapter=runpy.run_path(ADAPTER_PATH)
main=adapter["main"]; glob=main.__globals__
def add(name,elapsed):
    values=phase.setdefault(name,[0,0]);values[0]+=1;values[1]+=elapsed
def wrap(name):
    original=glob[name]
    @functools.wraps(original)
    def timed(*args,**kwargs):
        global depth
        t=time.monotonic_ns()
        if name=="authenticate":depth+=1
        try:
            value=original(*args,**kwargs)
            if name=="request_bytes":
                q=json.loads(value)
                shape.update(request_bytes=len(value),compares=len(q.get("compare",[])),
                             range_ops=sum("request_range" in x for x in q.get("success",[])),
                             put_ops=sum("request_put" in x for x in q.get("success",[])),
                             delete_ops=sum("request_delete_range" in x for x in q.get("success",[])))
            return value
        finally:
            add(name,time.monotonic_ns()-t)
            if name=="authenticate":depth-=1
    glob[name]=timed
for name in ("request_bytes","tls_context","auth_request","authenticate","execute"):
    wrap(name)
original_connect=http.client.HTTPSConnection.connect
def connect(*args,**kwargs):
    t=time.monotonic_ns()
    try:return original_connect(*args,**kwargs)
    finally:
        elapsed=time.monotonic_ns()-t;add("connect",elapsed)
        if depth:add("auth_connect",elapsed)
http.client.HTTPSConnection.connect=connect
rc=None
try:
    rc=main()
finally:
    total=time.monotonic_ns()-start
    row=dict(operation=sys.argv[-2],rc=rc,phase=phase,shape=shape,script_ns=total)
    fd=os.open(TRACE_PATH,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
    try:os.write(fd,(json.dumps(row,separators=(",",":"))+"\n").encode())
    finally:os.close(fd)
sys.exit(rc)
'''


def instrument(work,label):
    wrapper=work/(label+'-gateway.py');trace=work/(label+'-phases.jsonl')
    adapter=str(ROOT/'adapter/etcd/gateway.py')
    wrapper.write_text(f'ADAPTER_PATH={adapter!r}\nTRACE_PATH={str(trace)!r}\n'+WRAPPER)
    wrapper.chmod(0o700)
    return wrapper,trace


def summary(path):
    rows=[json.loads(line) for line in path.read_text().splitlines()]
    groups=collections.defaultdict(list)
    for row in rows:
        shape=row['shape'];op=row['operation']
        kind='txn-full-range' if op=='txn' and shape.get('range_ops',0)>=8 else 'txn-compare-only' if op=='txn' and shape.get('range_ops',0)==shape.get('put_ops',0)==shape.get('delete_ops',0)==0 and shape.get('compares',0)>0 else op+'-other'
        groups[kind].append(row)
    result={}
    for kind,items in groups.items():
        successful=[r for r in items if r['rc']==0]
        phase=collections.defaultdict(list)
        for row in successful:
            p=row['phase']
            for name,(_,ns) in p.items():phase[name].append(ns/1e6)
            phase['script_elapsed_excluding_interpreter_start'].append(row['script_ns']/1e6)
            if 'authenticate' in p and 'auth_connect' in p:
                ns=p['authenticate'][1]-p['auth_connect'][1]
                if ns>=0:phase['authenticate_except_nested_connect'].append(ns/1e6)
            if 'execute' in p and 'authenticate' in p:
                ns=p['execute'][1]-p['authenticate'][1]
                if ns>=0:phase['execute_except_nested_authenticate'].append(ns/1e6)
        result[kind]={'actual_calls':len(items),'successful':len(successful),'failed':len(items)-len(successful),'phase_latency':{k:B['percentile'](v) for k,v in phase.items()}}
    return result


def main():
    assert os.environ.get('BLOODK8S_GATEWAY_PROFILE_DISPOSABLE')=='1','explicit disposable profile required'
    assert not Path('/run/bloodk8s/containerd.sock').exists() and not Path('/run/bloodk8s/containerd.sock').is_symlink()
    assert not subprocess.check_output(['git','diff','--','src','adapter'],cwd=ROOT),'require clean native and gateway source'
    os.umask(0o077)
    base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/gateway-phase-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    # Only this private fixture's generated gateway wrappers are instrumented.
    B['HA'].start.__globals__['gateway_trace']=instrument
    with tempfile.TemporaryDirectory(prefix='gateway-profile-',dir=base) as tmp:
        session=B['HA'](Path(tmp));client=None
        try:
            session.start();client=session.factory()
            code,_,_=client.req('POST','/api/v1/namespaces',{'apiVersion':'v1','kind':'Namespace','metadata':{'name':B['NS']}})
            assert code==201
            for i in range(8):
                name=f'phase-cm-{i}'
                code,obj,_=client.req('POST',B['COLLECTION'],{'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':name},'data':{'payload':'fixture'}})
                assert code==201 and obj['metadata']['name']==name
            latencies=[]
            for i in range(12):
                code,obj,ms=client.req('GET',B['COLLECTION']+f'/phase-cm-{i%8}')
                assert code==200 and obj['metadata']['name']==f'phase-cm-{i%8}'
                latencies.append(ms)
            for _ in range(4):
                assert B['H']['native_leader'](session.primary.req('GET','/leaderz',leader_probe=True,timeout=25),200)
            assert session.authority()=={'active_leaderz':200,'standby_leaderz':503,'original_leased_owner_unchanged':True}
            result={'status':'completed','source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
                    'gateway_sha256':hashlib.sha256((ROOT/'adapter/etcd/gateway.py').read_bytes()).hexdigest(),
                    'native_sha256':hashlib.sha256((ROOT/'bin/bloodk8s').read_bytes()).hexdigest(),
                    'actual_seed_acks':8,'actual_named_get_acks':12,'named_get_latency':B['percentile'](latencies),
                    'scope':'actual disposable 3-member encrypted records-v1, two API replicas; overlapping phase timings, no SLA',
                    'phases':{name:summary(path) for name,path in session.traces.items()}}
            print(json.dumps(result,indent=2,sort_keys=True))
        finally:
            if client:client.close()
            session.stop()

if __name__=='__main__':main()
