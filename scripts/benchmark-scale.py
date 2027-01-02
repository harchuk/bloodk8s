#!/usr/bin/env python3
"""Actual API-only scaling: persisted ConfigMaps, TLS concurrency, watch, controller.

Run on a disposable Linux host with a prebuilt pinned source tree. Local
native port may have been changed only at the standalone listener; the
TLS adapter uses its supported explicit loopback arguments. HA uses clean
native source and dynamic native/TLS ports, with real
three-member authenticated encrypted records-v1 and two API processes.
No synthetic datastore seeding, runtime E2E, or production SLA.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import runpy
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
B=runpy.run_path(str(ROOT/'scripts/benchmark-api.py'))
H=runpy.run_path(str(ROOT/'tests/ha-api-failover-live.py'))
NS='scale-profile'
COLLECTION=f'/api/v1/namespaces/{NS}/configmaps'
APP=f'/apis/apps/v1/namespaces/{NS}'
TIMEOUT=25
WORKERS=4
WATCHERS=2
EVENTS=4
STOP=threading.Event()

def stop_requested(path):return STOP.is_set() or (path is not None and path.exists())


def require(x,msg):
    if not x:raise RuntimeError(msg)


def percentile(values):
    if not values:return {'count':0}
    v=sorted(values)
    q=lambda p:round(v[max(0,math.ceil(len(v)*p)-1)],3)
    return {'count':len(v),'p50_ms':q(.5),'p95_ms':q(.95),'p99_ms':q(.99),'max_ms':q(1)}


class Client:
    def __init__(self,port,context,token,timeout=TIMEOUT):
        self.conn=http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=timeout)
        self.headers={'Authorization':'Bearer '+token,'Accept':'application/json'}
    def close(self):self.conn.close()
    def req(self,method,path,obj=None,patch=False):
        headers=dict(self.headers);raw=None
        if obj is not None:
            raw=json.dumps(obj,separators=(',',':')).encode()
            headers['Content-Type']='application/merge-patch+json' if patch else 'application/json'
        t=time.monotonic_ns()
        try:
            self.conn.request(method,path,body=raw,headers=headers)
            response=self.conn.getresponse();data=response.read(16*1024*1024+1)
            require(len(data)<=16*1024*1024,'response-size-limit')
            code=response.status
            body=json.loads(data) if data[:1] in (b'{',b'[') else data
            return code,body,(time.monotonic_ns()-t)/1e6
        except (OSError,http.client.HTTPException,ValueError,RuntimeError) as e:
            self.conn.close()
            return 0,{'transport_error':type(e).__name__},(time.monotonic_ns()-t)/1e6


def status_key(code,obj):
    if code==0:return 'transport:'+obj.get('transport_error','unknown')
    if isinstance(obj,dict) and obj.get('kind')=='Status':
        reason=obj.get('reason','')
        return f'{code}:{reason}' if isinstance(reason,str) and re.fullmatch(r'[A-Za-z]{1,40}',reason) else str(code)
    return str(code)


def item_identity(obj):
    meta=obj['metadata']
    return meta['name'],meta['uid'],int(meta['resourceVersion'])


def names_list(client,query=''):
    code,obj,ms=client.req('GET',COLLECTION+query)
    if code!=200:return None,None,ms,status_key(code,obj),None
    items=obj['items'];ident={x['metadata']['name']:x['metadata']['uid'] for x in items}
    require(len(ident)==len(items),'duplicate-list-item')
    return ident,int(obj['metadata']['resourceVersion']),ms,'200',obj['metadata'].get('continue','')


def seed(factory,start,target,deadline,stop_file=None):
    lock=threading.Lock();next_i=start;outcomes=collections.Counter();acks={};times=[];attempt_times=[];consecutive_failures=0;aborted=False
    started=time.monotonic()
    def worker():
        nonlocal next_i,consecutive_failures,aborted
        cli=factory()
        try:
            while time.monotonic()<deadline and not stop_requested(stop_file):
                with lock:
                    if next_i>=target or aborted or stop_requested(stop_file):break
                    index=next_i;next_i+=1
                name=f'scale-cm-{index:04d}'
                body={'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':name,'namespace':NS,'labels':{'bench':'scale','group':str(index%10)}},'data':{'payload':'scale'}}
                code,obj,ms=cli.req('POST',COLLECTION,body)
                with lock:
                    outcomes[status_key(code,obj)]+=1;attempt_times.append(ms)
                    if code==201:
                        got,uid,rv=item_identity(obj);require(got==name and uid and rv>0,'create-identity')
                        acks[name]=(uid,rv);times.append(ms);consecutive_failures=0
                    else:
                        consecutive_failures+=1
                        if consecutive_failures>=12:aborted=True
                    if len(attempt_times)%25==0:
                        print(f'seed target={target} attempted={len(attempt_times)} acknowledged={len(acks)}',file=__import__('sys').stderr,flush=True)
        finally:cli.close()
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        for f in [pool.submit(worker) for _ in range(WORKERS)]:f.result()
    wall=time.monotonic()-started
    return {'target':target,'starting_index':start,'attempted':sum(outcomes.values()),'acknowledged':len(acks),'status_counts':dict(outcomes),'successful_latency':percentile(times),'all_attempt_latency':percentile(attempt_times),'wall_seconds':round(wall,3),'acknowledged_ops_per_second':round(len(acks)/wall,3) if wall else None,'budget_exhausted':next_i<target and not aborted and not stop_requested(stop_file),'stopped_after_consecutive_failures':aborted,'operator_stop_requested':stop_requested(stop_file)},acks,next_i


def verify_inventory(factory,acks):
    cli=factory()
    try:ident,rv,ms,status,_=names_list(cli)
    finally:cli.close()
    if ident is None:return {'status':status,'latency_ms':round(ms,3)},None,None
    require(all(ident.get(name)==uid for name,(uid,_) in acks.items()),'acknowledged-identity-lost')
    require(all(re.fullmatch(r'scale-cm-[0-9]{4}',name) for name in ident),'unexpected-fixture-object')
    return {'status':'200','exact_observed_count':len(ident),'acknowledged_identities_verified':len(acks),'observed_without_ack':len(set(ident)-set(acks)),'revision':rv,'latency_ms':round(ms,3)},ident,rv


def watch_reader(factory,rv,ready):
    cli=factory();events=[];status='transport'
    try:
        cli.conn.request('GET',COLLECTION+f'?watch=true&resourceVersion={rv}&labelSelector=bench%3Dscale&timeoutSeconds=90',headers=cli.headers)
        ready.set()
        response=cli.conn.getresponse();status=str(response.status)
        if response.status!=200:return {'status':status,'events':events}
        for _ in range(EVENTS):
            line=response.readline(1024*1024)
            if not line or not line.endswith(b'\n'):return {'status':'stream_ended','events':events}
            e=json.loads(line)
            if e.get('type')!='MODIFIED':return {'status':'unexpected_event:'+str(e.get('type','unknown'))[:32],'events':events}
            name,uid,rv=item_identity(e['object'])
            events.append((name,uid,rv,time.monotonic_ns()))
        return {'status':'complete','events':events}
    except (OSError,http.client.HTTPException,ValueError) as e:return {'status':'transport:'+type(e).__name__,'events':events}
    finally:ready.set();cli.close()


def mixed(factory,expected,rv,stop_file=None):
    names=sorted(expected);require(len(names)>=EVENTS,'insufficient-watch-fixture')
    timings=collections.defaultdict(list);outcomes=collections.defaultdict(collections.Counter)
    lock=threading.Lock();ready=[threading.Event() for _ in range(WATCHERS)]
    write_acks={};write_start={};writes=collections.Counter();write_times=[]
    started=time.monotonic()
    def reader(index):
        cli=factory()
        try:
            for i in range(6):
                if stop_requested(stop_file):break
                op=('list','get','page')[i%3]
                if op=='get':
                    name=names[(index*7+i)%len(names)];code,obj,ms=cli.req('GET',COLLECTION+'/'+name)
                    status=status_key(code,obj)
                    if code==200:require(obj['metadata']['uid']==expected[name],'get-identity-mismatch')
                else:
                    query='?limit=50' if op=='page' else ''
                    ident,_,ms,status,cont=names_list(cli,query)
                    if ident is not None:
                        require(all(expected.get(k)==v for k,v in ident.items()),'list-identity-mismatch')
                        if op=='list':require(ident==expected,'list-incomplete')
                        else:require(len(ident)==min(50,len(names)) and bool(cont)==(len(names)>50),'first-page-size-or-continuation')
                with lock:
                    outcomes[op][status]+=1
                    if status=='200':timings[op].append(ms)
        finally:cli.close()
    with concurrent.futures.ThreadPoolExecutor(WORKERS+WATCHERS) as pool:
        watchers=[pool.submit(watch_reader,factory,rv,event) for event in ready]
        for event in ready:require(event.wait(10),'watch-request-start-deadline')
        readers=[pool.submit(reader,i) for i in range(WORKERS)]
        writer=factory()
        try:
            for i,name in enumerate(names[:EVENTS]):
                if stop_requested(stop_file):break
                write_start[name]=time.monotonic_ns()
                obj={'metadata':{'annotations':{'scale-profile/step':str(rv+i+1)}}}
                code,body,ms=writer.req('PATCH',COLLECTION+'/'+name,obj,patch=True)
                writes[status_key(code,body)]+=1
                if code==200:
                    n,uid,r=item_identity(body);require(n==name and uid==expected[name],'patch-identity')
                    write_acks[name]=(uid,r);write_times.append(ms)
        finally:writer.close()
        for f in readers:f.result()
        watched=[f.result() for f in watchers]
    watch_results=[]
    for w in watched:
        events=w.pop('events');known={name:(uid,r) for name,uid,r,_ in events}
        require(len(known)==len(events),'duplicate-watch-event')
        valid_versions=all(events[i][2]<events[i+1][2] for i in range(len(events)-1))
        require(valid_versions,'watch-version-order')
        matched=sum(known.get(name)==value for name,value in write_acks.items())
        require(all(name in expected and uid==expected[name] for name,uid,_,_ in events),'watch-identity')
        latencies=[(arrived-write_start[name])/1e6 for name,_,_,arrived in events if name in write_start]
        watch_results.append({'status':w['status'],'events_observed':len(events),'acknowledged_events_matched':matched,'acknowledged_events_missing':len(write_acks)-matched,'events_without_ack':len(set(known)-set(write_acks)),'ordered_unique':True,'write_to_event_latency':percentile(latencies)})
    return {'wall_seconds':round(time.monotonic()-started,3),'readers':WORKERS,'watchers':WATCHERS,'reads':{op:{'statuses':dict(outcomes[op]),'successful_latency':percentile(timings[op])} for op in ('list','get','page')},'patch_statuses':dict(writes),'patch_successful_latency':percentile(write_times),'watch_results':watch_results}


def controller(factory,stop_file=None):
    cli=factory();result={};name='scale-controller'
    podpath=f'/api/v1/namespaces/{NS}/pods?labelSelector=app%3D{name}'
    rspath=APP+f'/replicasets?labelSelector=app%3D{name}'
    path=APP+'/deployments/'+name
    def inspect(count,uid,deadline):
        polls=0;statuses=collections.Counter()
        while time.monotonic()<deadline:
            if count and stop_requested(stop_file):return {'observed':False,'operator_stop':True,'polls':polls,'statuses':dict(statuses)}
            cp,p,_=cli.req('GET',podpath);cr,r,_=cli.req('GET',rspath);polls+=1
            statuses[str(cp)]+=1;statuses[str(cr)]+=1
            if cp==cr==200:
                pods=p['items'];rs=r['items']
                if len(pods)==count and len(rs)==(1 if count else 0):
                    if count:
                        require(any(x.get('uid')==uid for x in rs[0]['metadata'].get('ownerReferences',[])),'replicaset-owner')
                        rid=rs[0]['metadata']['uid']
                        require(all(x.get('status',{}).get('phase')=='Pending' and any(o.get('uid')==rid for o in x['metadata'].get('ownerReferences',[])) for x in pods),'runtime-or-pod-owner')
                    return {'observed':True,'polls':polls,'statuses':dict(statuses)}
            time.sleep(.25)
        return {'observed':False,'polls':polls,'statuses':dict(statuses)}
    try:
        body={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name,'namespace':NS},'spec':{'replicas':2,'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':{'app':name}},'spec':{'containers':[{'name':'nginx','image':'nginx'}]}}}}
        code,obj,ms=cli.req('POST',APP+'/deployments',body);result['create']={'status':status_key(code,obj),'latency_ms':round(ms,3)}
        if code!=201:return result
        uid=obj['metadata']['uid'];t=time.monotonic()
        result['reconcile_two']=inspect(2,uid,t+90);result['reconcile_two']['wall_ms']=round((time.monotonic()-t)*1000,3)
        if result['reconcile_two']['observed'] and not stop_requested(stop_file):
            code,obj,ms=cli.req('PATCH',path,{'spec':{'replicas':3}},patch=True);result['scale']={'status':status_key(code,obj),'latency_ms':round(ms,3)}
            if code==200:
                t=time.monotonic();result['reconcile_three']=inspect(3,uid,t+90);result['reconcile_three']['wall_ms']=round((time.monotonic()-t)*1000,3)
        code,obj,ms=cli.req('DELETE',path);result['delete']={'status':status_key(code,obj),'latency_ms':round(ms,3)}
        if code==200:
            t=time.monotonic();result['cascade']=inspect(0,uid,t+90);result['cascade']['wall_ms']=round((time.monotonic()-t)*1000,3)
        return result
    finally:cli.close()


def metrics(factory):
    cli=factory()
    try:code,data,ms=cli.req('GET','/metrics')
    finally:cli.close()
    if code!=200 or not isinstance(data,bytes):return {'status':status_key(code,data),'latency_ms':round(ms,3)}
    values={}
    for line in data.decode().splitlines():
        if re.match(r'bloodk8s_(?:api_request_duration_seconds_(?:count|sum)|api_handler_duration_seconds_(?:count|sum)|reconcile_duration_seconds_(?:count|sum)|reconcile_runs_total|store_revision|store_watch_events)(?:\{| )',line):
            key,value=line.rsplit(' ',1)
            try:values[key]=float(value)
            except ValueError:pass
    return {'status':'200','latency_ms':round(ms,3),'samples':values}


def metrics_delta(before,after):
    old=before.get('samples',{});new=after.get('samples',{});diff={}
    for key,value in new.items():
        if ('_sum{' in key or '_count{' in key or 'runs_total{' in key) and key in old:
            diff[key]=round(value-old[key],6)
    return diff


def child_processes(pid):
    result=[]
    try:
        children=Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
    except OSError:return result
    for item in children:
        n=int(item);result.append(n);result.extend(child_processes(n))
    return result


def classify_children(pid,prefix):
    # Launcher uses start_new_session=True. Match exact copied binaries within
    # that disposable process group, even when proc task/children is unavailable.
    result={}
    expected={str((ROOT/'bin'/name).resolve()):name for name in ('bloodk8s','blood-tls')}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():continue
        child=int(entry.name)
        try:
            if os.getpgid(child)!=pid:continue
            name=expected.get(os.readlink(entry/'exe'))
        except OSError:continue
        if name:
            key=prefix+'_'+name
            require(key not in result,'multiple-fixture-binary-processes')
            result[key]=child
    return result


def cpu_ticks(pid):
    # /proc stat comm may contain spaces or parentheses; fields after the
    # final ')' start at field 3, so indices 11 and 12 are utime/stime.
    raw=Path(f'/proc/{pid}/stat').read_text()
    fields=raw.rsplit(')',1)[1].split()
    return int(fields[11])+int(fields[12])


class Memory:
    def __init__(self,pids):
        self.pids=pids;self.stop=threading.Event();self.rows={};self.samples=0;self.errors=collections.Counter()
        self.thread=threading.Thread(target=self.run,daemon=True)
    def run(self):
        while not self.stop.is_set():
            for name,pid in self.pids.items():
                try:rss,hwm=B['process_memory'](pid);ticks=cpu_ticks(pid)
                except (OSError,RuntimeError) as e:self.errors[type(e).__name__]+=1;continue
                row=self.rows.setdefault(name,{'samples':0,'first_rss_bytes':rss,'peak_rss_bytes':0,'kernel_hwm_bytes':0,'first_cpu_ticks':ticks})
                row['samples']+=1;row['last_rss_bytes']=rss;row['peak_rss_bytes']=max(row['peak_rss_bytes'],rss);row['kernel_hwm_bytes']=max(row['kernel_hwm_bytes'],hwm);row['last_cpu_ticks']=ticks;row['observed_cpu_seconds']=round((ticks-row['first_cpu_ticks'])/os.sysconf('SC_CLK_TCK'),3)
            self.samples+=1;self.stop.wait(.25)
    def __enter__(self):self.thread.start();return self
    def __exit__(self,*_):self.stop.set();self.thread.join(timeout=3)
    def result(self):return {'sample_interval_s':.25,'scope':'named native/TLS/etcd processes only; excludes transient children and whole-host memory','iterations':self.samples,'processes':self.rows,'errors':dict(self.errors)}


def gateway_trace(work,label):
    wrapper=work/(label+'-gateway.py');trace=work/(label+'-gateway.jsonl')
    wrapper.write_text(f'''
import json,os,subprocess,sys,time
t=time.monotonic_ns();raw=sys.stdin.buffer.read();op=sys.argv[-2]
request=json.loads(raw);result=subprocess.run([sys.executable,{str(ROOT/'adapter/etcd/gateway.py')!r},*sys.argv[1:]],input=raw,capture_output=True)
end=time.monotonic_ns();ops=request.get('success',[])
row={{'start_ns':t,'end_ns':end,'operation':op,'range_ops':sum('request_range' in o for o in ops),'response_bytes':len(result.stdout),'request_bytes':len(raw),'rc':result.returncode}}
fd=os.open({str(trace)!r},os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
try:os.write(fd,(json.dumps(row)+'\\n').encode())
finally:os.close(fd)
sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr);sys.exit(result.returncode)
''');wrapper.chmod(0o700)
    return wrapper,trace


def trace_window(path,start,end):
    rows=[json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')] if path.exists() else []
    rows=[r for r in rows if start<=r['start_ns'] and r['end_ns']<=end]
    full=[r for r in rows if r['range_ops']>=8]
    return {'gateway_calls':len(rows),'failed_calls':sum(r['rc']!=0 for r in rows),'full_range_calls':len(full),'full_range_response_bytes':sum(r['response_bytes'] for r in full),'full_range_duration':percentile([(r['end_ns']-r['start_ns'])/1e6 for r in full]),'total_gateway_seconds':round(sum(r['end_ns']-r['start_ns'] for r in rows)/1e9,3)}


class Local:
    def __init__(self,work,native,tls):
        self.work=work;self.native=native;self.port=tls;self.processes={}
        self.state=work/'state';self.state.mkdir(mode=0o700)
        self.env={k:v for k,v in os.environ.items() if not k.startswith('BLOODK8S_')}
        self.env.update(BLOODK8S_STATE_DIR=str(self.state),BLOODK8S_TLS_PORT=str(tls),KUBECONFIG=str(work/'kubeconfig'))
        subprocess.run(['bash',str(ROOT/'scripts/api-tls.sh')],env=self.env,check=True,capture_output=True,timeout=15)
        subprocess.run(['bash',str(ROOT/'scripts/auth-readers.sh'),'check'],env=self.env,check=True,capture_output=True,timeout=10)
        self.token=(self.state/'auth.token').read_text().strip()
        wrapper=work/'bin';wrapper.mkdir(mode=0o700)
        self.env.update(BLOODK8S_BENCH_CRI=str(ROOT/'bin/blood-cri'),BLOODK8S_BENCH_SOCKET='unix://'+str(self.state/'absent-cri.sock'),PATH=str(wrapper)+os.pathsep+self.env['PATH'])
        script=wrapper/'blood-cri';script.write_text('#!/bin/sh\nexec "$BLOODK8S_BENCH_CRI" --endpoint "$BLOODK8S_BENCH_SOCKET" --timeout 2s "$@"\n');script.chmod(0o700)
        self.context=ssl.create_default_context(cafile=self.state/'api.crt')
        with (work/'kubeconfig').open('wb') as f:subprocess.run(['bash',str(ROOT/'scripts/kubeconfig.sh')],env=self.env,stdout=f,stderr=subprocess.DEVNULL,check=True,timeout=10)
    def factory(self):return Client(self.port,self.context,self.token)
    def start(self):
        B['port_check'](self.native,self.port)
        for key,args in [('native',[str(ROOT/'bin/bloodk8s')]),('tls',[str(ROOT/'bin/blood-tls'),str(self.state/'api.crt'),str(self.state/'api.key'),str(self.port),str(self.native)])]:
            with (self.work/(key+'.log')).open('wb') as log:self.processes[key]=subprocess.Popen(args,cwd=self.state,env=self.env,stdout=log,stderr=log,start_new_session=True)
        until=time.monotonic()+30
        while time.monotonic()<until:
            require(all(p.poll() is None for p in self.processes.values()),'local-start-exit')
            cli=Client(self.port,self.context,self.token,2)
            try:code,_,_=cli.req('GET','/livez')
            finally:cli.close()
            if code==200:return
            time.sleep(.2)
        raise RuntimeError('local-start-deadline')
    def pids(self):return {k:v.pid for k,v in self.processes.items()}
    def storage(self):return B['snapshot'](self.state)
    def kc(self,*args):return subprocess.check_output([os.environ['KUBECTL'],'--request-timeout=25s',f'--cache-dir={self.work/"kubectl-cache"}',*args],env=self.env,stderr=subprocess.DEVNULL,timeout=32)
    def stop(self):
        for p in self.processes.values():B['terminate'](p)


class HA:
    def __init__(self,work):
        self.work=work;self.cluster=H['Cluster'](work);self.primary=None;self.standby=None;self.traces={};self.initial_owner=None
    def start(self):
        c=self.cluster
        for i in range(3):c.start(i)
        c.healthy([0,1,2]);H['rbac']['gateway_client_certificate'](c)
        c.accounts=H['rbac']['provision'](c,{'native-writer':H['PREFIX'],'ha-primary':H['PREFIX'],'ha-standby':H['PREFIX']})
        ports=H['E']['free_ports'](4);I=H['Instance']
        p=I(self.work/'primary',c,ports[:2],initialize=True,layout='records-v1',endpoint=c.endpoints[0],account='ha-primary');self.primary=p
        self.standby=I(self.work/'standby',c,ports[2:],initialize=False,layout='records-v1',endpoint=c.endpoints[1],account='ha-standby',keyring=(p.state/'storage.keys').read_bytes(),auth_source=p.state)
        for label,instance in [('active',p),('standby',self.standby)]:
            config=instance.state/'etcd.config.json';obj=json.loads(config.read_bytes());wrapper,trace=gateway_trace(self.work,label)
            obj['gateway']=str(wrapper);obj['lease_ttl_seconds']=300 # current documented default; do not shorten lease during load
            H['private'](config,json.dumps(obj).encode());self.traces[label]=trace
        p.start();H['await_leader'](p,200);self.initial_owner=H['owner'](c)
        require(self.initial_owner is not None and int(self.initial_owner[1])!=0,'missing-real-ha-owner')
        self.standby.start();H['await_leader'](self.standby,503)
        require(H['owner'](c)==self.initial_owner,'standby-preempted-owner')
    def authority(self):
        active=self.primary.req('GET','/leaderz',leader_probe=True,timeout=TIMEOUT)[0]
        standby=self.standby.req('GET','/leaderz',leader_probe=True,timeout=TIMEOUT)[0]
        same_owner=H['owner'](self.cluster)==self.initial_owner
        return {'active_leaderz':active,'standby_leaderz':standby,'original_leased_owner_unchanged':same_owner}
    def factory(self):return Client(self.primary.tls_port,self.primary.context,self.primary.token)
    def pids(self):
        p=classify_children(self.primary.process.pid,'active');p.update(classify_children(self.standby.process.pid,'standby'))
        require(len(p)==4,'missing-native-or-tls-pid')
        p.update({f'etcd_{i}':proc.pid for i,proc in self.cluster.procs.items()})
        return p
    def storage(self):
        vals=H['prefix_read'](self.cluster,H['PREFIX']+b'records-v1/')
        base=H['PREFIX']+b'records-v1/'
        records=[v for k,v in vals.items() if k.startswith(base+b'objects/')]
        events=[v for k,v in vals.items() if k.startswith(base+b'journal/')]
        return {'object_records':len(records),'journal_events':len(events),'record_ciphertext_bytes':sum(len(v[0]) for v in records),'journal_ciphertext_bytes':sum(len(v[0]) for v in events),'logical_revision':int(vals[base+b'revision'][0])}
    def kc(self,*args):return self.primary.kc(*args)
    def stop(self):
        if self.primary:self.primary.stop()
        if self.standby:self.standby.stop()
        self.cluster.cleanup()


def checkpoint(path,result):
    if path is None:return
    tmp=path.with_name(path.name+'.tmp')
    tmp.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    os.replace(tmp,path)


def run(mode,session,args):
    result={'mode':mode,'runtime_e2e':False,'source_commit':args.source_commit,'source_variant':args.source_variant,'native_source_diff_sha256':hashlib.sha256(subprocess.check_output(['git','diff','--','src'],cwd=ROOT)).hexdigest(),'native_source_diff_files':subprocess.check_output(['git','diff','--name-only','--','src'],cwd=ROOT,text=True).splitlines(),'targets':args.targets,'seed_budget_per_target_s':args.seed_budget,'request_timeout_s':TIMEOUT,'parallel_seed_clients':WORKERS,'artifact_sha256':{n:hashlib.sha256((ROOT/'bin'/n).read_bytes()).hexdigest() for n in ('bloodk8s','blood-tls','blood-cri')},'host':B['host_info'](),'loadavg_start':list(os.getloadavg()),'stages':[],'status':'in_progress'}
    if mode=='ha-records':result.update({'layout':'records-v1','replicas':2,'etcd_members':3,'lease_ttl_s':300,'gateway_trace_overhead':'one extra local Python subprocess per actual gateway invocation'})
    else:result.update({'native_standalone_port':args.native_port,'tls_port':args.tls_port})
    session.start()
    cli=session.factory()
    try:code,obj,_=cli.req('POST','/api/v1/namespaces',{'apiVersion':'v1','kind':'Namespace','metadata':{'name':NS}})
    finally:cli.close()
    require(code==201,'fixture-namespace-create:'+status_key(code,obj))
    acks={};next_i=0
    for target in args.targets:
        if stop_requested(args.stop_file):break
        stage={'target':target};result['stages'].append(stage)
        t=time.monotonic_ns()
        with Memory(session.pids()) as memory:
            seed_result,new,next_i=seed(session.factory,next_i,target,time.monotonic()+args.seed_budget,args.stop_file)
            acks.update(new);stage['seed']=seed_result
            try:inv,ident,rv=verify_inventory(session.factory,acks)
            except RuntimeError as e:inv,ident,rv={'status':'fixture_error','error':str(e)[:96]},None,None
            stage['inventory']=inv
            seed_end=time.monotonic_ns()
            if ident is not None and len(ident)>=EVENTS and not stop_requested(args.stop_file):
                before=metrics(session.factory);phase_start=time.monotonic_ns()
                try:stage['mixed']=mixed(session.factory,ident,rv,args.stop_file)
                except RuntimeError as e:stage['mixed']={'fixture_error':str(e)[:96]}
                phase_end=time.monotonic_ns()
                if not stop_requested(args.stop_file):
                    try:stage['controller']=controller(session.factory,args.stop_file)
                    except RuntimeError as e:stage['controller']={'fixture_error':str(e)[:96]}
                else:stage['controller']={'operator_stop':True,'mutation_started':False}
                after=metrics(session.factory)
                stage['metrics_before_status']=before['status'];stage['metrics_after_status']=after['status'];stage['histogram_counter_delta']=metrics_delta(before,after)
                try:
                    start=time.monotonic();raw=session.kc('get','configmaps','-n',NS,'-o','json')
                    items=json.loads(raw)['items'];seen={x['metadata']['name']:x['metadata']['uid'] for x in items}
                    require(seen==ident and len(seen)==len(items),'kubectl-list-identity')
                    stage['stock_kubectl_list']={'status':'verified','wall_ms':round((time.monotonic()-start)*1000,3),'count':len(seen)}
                except (subprocess.TimeoutExpired,subprocess.CalledProcessError) as e:stage['stock_kubectl_list']={'status':type(e).__name__}
                try:stage['storage']=session.storage()
                except (OSError,RuntimeError,ValueError,KeyError) as e:stage['storage']={'status':type(e).__name__}
                if mode=='ha-records':
                    stage['gateway_mixed']={name:trace_window(path,phase_start,phase_end) for name,path in session.traces.items()}
            else:
                stage['measurement_unavailable']='operator stop requested after inventory verification' if stop_requested(args.stop_file) else 'exact inventory not verified'
        stage['memory']=memory.result()
        if mode=='ha-records':stage['gateway_seed']={name:trace_window(path,t,seed_end) for name,path in session.traces.items()}
        stage['target_reached']=ident is not None and len(ident)==target
        stage['controller_cleanup_verified']=stage.get('controller',{}).get('cascade',{}).get('observed',False)
        if mode=='ha-records':
            try:stage['authority']=session.authority()
            except (OSError,RuntimeError,AssertionError,subprocess.SubprocessError) as e:stage['authority']={'status':type(e).__name__}
        stage['checks']=qualify_stage(stage,mode,len(acks))
        stage['measurement_complete']=all(stage['checks'].values())
        print(json.dumps({'stage_target':target,'observed':inv.get('exact_observed_count'),'target_reached':stage['target_reached'],'seed_statuses':seed_result['status_counts']},sort_keys=True),file=__import__('sys').stderr,flush=True)
        checkpoint(args.checkpoint_file,result)
        if not stage['measurement_complete'] or stop_requested(args.stop_file):break
    result['loadavg_end']=list(os.getloadavg());result['operator_stop_requested']=stop_requested(args.stop_file);result['status']='completed' if all(s['measurement_complete'] for s in result['stages']) and len(result['stages'])==len(args.targets) else 'partial'
    checkpoint(args.checkpoint_file,result)
    return result



def qualify_stage(stage,mode,acknowledged):
    mixed=stage.get('mixed',{})
    controller=stage.get('controller',{})
    watches=mixed.get('watch_results',[])
    checks={
        'exact_target_inventory':stage.get('target_reached',False),
        'every_create_acknowledged':acknowledged==stage['target'] and stage.get('seed',{}).get('status_counts',{})=={'201':stage.get('seed',{}).get('attempted',0)},
        'all_parallel_reads':all(mixed.get('reads',{}).get(op,{}).get('statuses')=={'200':WORKERS*2} for op in ('list','get','page')),
        'all_patches_acknowledged':mixed.get('patch_statuses')=={'200':EVENTS},
        'exact_watch_delivery':len(watches)==WATCHERS and all(w.get('status')=='complete' and w.get('events_observed')==EVENTS and w.get('acknowledged_events_matched')==EVENTS and w.get('acknowledged_events_missing')==0 and w.get('events_without_ack')==0 and w.get('ordered_unique') for w in watches),
        'controller_two_three_and_cleanup':all(controller.get(key,{}).get('observed') is True for key in ('reconcile_two','reconcile_three','cascade')),
        'stock_kubectl_inventory':stage.get('stock_kubectl_list',{}).get('status')=='verified',
    }
    if mode=='ha-records':
        checks['same_actual_ha_authority']=stage.get('authority')=={'active_leaderz':200,'standby_leaderz':503,'original_leased_owner_unchanged':True}
    return checks


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=('local','ha-records'),required=True)
    p.add_argument('--targets',type=int,nargs='+',default=[100,1000])
    p.add_argument('--seed-budget',type=int,default=900)
    p.add_argument('--native-port',type=int,default=18117);p.add_argument('--tls-port',type=int,default=16517)
    p.add_argument('--stop-file',type=Path);p.add_argument('--checkpoint-file',type=Path);p.add_argument('--source-commit',required=True);p.add_argument('--source-variant',choices=('baseline','local-controller-fast','configmap-admission'),default='baseline');p.add_argument('--candidate-native-diff-sha256');a=p.parse_args()
    require(os.environ.get('BLOODK8S_SCALE_BENCH_DISPOSABLE')=='1','explicit-disposable-scaling-required')
    signal.signal(signal.SIGTERM,lambda *_:STOP.set())
    signal.signal(signal.SIGINT,lambda *_:STOP.set())
    require(a.targets==sorted(set(a.targets)) and 4<=a.targets[0] and a.targets[-1]<=1000,'target-bounds')
    require(30<=a.seed_budget<=1800,'seed-budget-bounds')
    require(re.fullmatch(r'[0-9a-f]{40}',a.source_commit) is not None,'source-commit-required')
    require(subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()==a.source_commit,'source-commit-mismatch')
    diff_files=set(subprocess.check_output(['git','diff','--name-only','--','src'],cwd=ROOT,text=True).splitlines())
    if a.mode=='ha-records':
        if a.source_variant=='baseline':
            require(not diff_files and a.candidate_native_diff_sha256 is None,'ha-baseline-requires-exact-clean-native-source')
        elif a.source_variant=='configmap-admission':
            require(diff_files=={'src/api.blood'},'ha-configmap-candidate-native-delta')
            actual=hashlib.sha256(subprocess.check_output(['git','diff','--','src'],cwd=ROOT)).hexdigest()
            require(a.candidate_native_diff_sha256==actual,'ha-configmap-candidate-diff-sha256-mismatch')
        else:raise RuntimeError('unsupported-ha-source-variant')
        require(not subprocess.check_output(['git','diff','--','adapter','tests/ha-api-failover-live.py'],cwd=ROOT),'ha-requires-exact-adapters-and-fixture')
    else:
        require(diff_files==({'src/main.blood'} if a.source_variant=='baseline' else {'src/main.blood','src/ha_controller.blood'}),'unexpected-native-source-delta')
    if a.mode=='local' and a.source_variant=='baseline':
        original=subprocess.check_output(['git','show','HEAD:src/main.blood'],cwd=ROOT,text=True)
        expected=original.replace('http.serve_exchange(8080,',f'http.serve_exchange({a.native_port},',1).replace('127.0.0.1:8080',f'127.0.0.1:{a.native_port}',1)
        require((ROOT/'src/main.blood').read_text()==expected,'baseline-native-port-only-delta-mismatch')
    runtime=Path('/run/bloodk8s/containerd.sock');require(not runtime.exists() and not runtime.is_symlink(),'refuse-existing-runtime')
    require(all((ROOT/'bin'/n).is_file() for n in ('bloodk8s','blood-tls','blood-cri')),'pinned-artifacts-required')
    require(os.environ.get('KUBECTL'),'pinned-kubectl-required')
    os.umask(0o077);base=Path(os.environ.get('BLOODK8S_ETCD_TEST_TMPDIR',ROOT/'.deps/scale-bench-tmp'));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='scale-bench-',dir=base) as tmp:
        work=Path(tmp);session=Local(work,a.native_port,a.tls_port) if a.mode=='local' else HA(work)
        try:print(json.dumps(run(a.mode,session,a),indent=2,sort_keys=True),flush=True)
        finally:session.stop()

if __name__=='__main__':main()
