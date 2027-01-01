#!/usr/bin/env python3
"""Opt-in measurement of a pre-provisioned, disposable single-node cluster.

Run the same command on separate freshly provisioned equal hosts. Does not
install an orchestrator; does not read or export kubeconfig credentials.
"""
import argparse
import concurrent.futures
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import time
import uuid
from urllib.parse import urlsplit

CGROUP = Path('/sys/fs/cgroup')
IMAGE = re.compile(r'^[a-zA-Z0-9._:/-]+@sha256:[0-9a-f]{64}$')
RESTART = {'bloodk8s':'bloodk8s-api.service','k3s':'k3s.service'}


def require(ok,msg):
    if not ok: raise RuntimeError(msg)


def run(argv, *, payload=None, timeout=40):
    result=subprocess.run(argv,input=payload,capture_output=True,timeout=timeout)
    require(result.returncode==0, f'command failed ({Path(argv[0]).name}, rc={result.returncode})')
    return result.stdout


def latency(samples):
    vals=sorted(samples)
    require(vals,'missing latency samples')
    q=lambda n: round(vals[max(0, math.ceil(len(vals)*n)-1)]/1e6,3)
    return {'count':len(vals),'p50_ms':q(.5),'p95_ms':q(.95),'p99_ms':q(.99),'max_ms':q(1)}


def group_paths(specs):
    result={}
    for spec in specs:
        role,sep,path=spec.partition('=')
        require(sep and re.fullmatch(r'[a-z][a-z0-9_-]{0,31}',role) and role not in result, 'invalid cgroup role')
        # Accept explicit cgroup-relative names (as systemctl ControlGroup reports).
        p=(CGROUP/path.lstrip('/')).resolve()
        require(p!=CGROUP and CGROUP in p.parents and (p/'memory.current').is_file() and (p/'cpu.stat').is_file(), 'invalid cgroup v2 path')
        require(all(p!=q and p not in q.parents and q not in p.parents for q in result.values()),'overlapping cgroups would double count')
        result[role]=p
    require({'control','runtime','dns'} <= result.keys(), 'explicit control/runtime/dns cgroups required')
    return result


def state_paths(specs):
    result={}
    for spec in specs:
        role,sep,path=spec.partition('=');p=Path(path).resolve()
        require(sep and re.fullmatch(r'[a-z][a-z0-9_-]{0,31}',role) and role not in result and p.is_dir() and len(p.parts)>=4, 'explicit dedicated state directory required')
        require(all(p!=q and p not in q.parents and q not in p.parents for q in result.values()),'overlapping state directories would double count')
        result[role]=p
    require({'control','runtime'} <= result.keys(),'explicit control/runtime state directories required')
    return result


def allocated_disk(paths):
    return {role:int(run(['du','-s','-B1','--one-file-system','--',str(path)],timeout=90).split()[0]) for role,path in paths.items()}


def kv(path):
    return {k:int(v) for k,v,*_ in (line.split() for line in path.read_text().splitlines())}


def group_sample(path):
    mem=kv(path/'memory.stat'); cpu=kv(path/'cpu.stat'); pids=set()
    for p in [path/'cgroup.procs',*path.rglob('cgroup.procs')]:
        try: pids.update(int(v) for v in p.read_text().split())
        except FileNotFoundError: pass  # process/cgroup may exit during sampling
    pss=0; readable=0
    for pid in pids:
        try:
            lines=Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines()
            pss+=int(next(line.split()[1] for line in lines if line.startswith('Pss:')))*1024; readable+=1
        except (FileNotFoundError,ProcessLookupError,PermissionError,StopIteration): pass
    return {'memory_current_bytes':int((path/'memory.current').read_text()),
            'anon_bytes':mem.get('anon'),'file_bytes':mem.get('file'),
            'cpu_usage_usec':cpu['usage_usec'],'process_count':len(pids),
            'pss_bytes':pss if readable==len(pids) else None,'pss_unreadable_processes':len(pids)-readable}


def sample(groups,seconds):
    samples=[]
    start=time.monotonic()
    for i in range(seconds+1):
        observed={role:group_sample(p) for role,p in groups.items()}
        require(all(observed[role]['process_count']>0 for role in ('control','runtime','dns')),'essential infrastructure cgroup is empty')
        samples.append({'elapsed_s':round(time.monotonic()-start,3),'groups':observed})
        if i!=seconds: time.sleep(1)
    return samples


class Cluster:
    def __init__(self,a): self.a=a; self.ns='bloodk8s-compare-'+uuid.uuid4().hex[:10]
    def kc(self,*args,payload=None):
        return run([self.a.kubectl,'--kubeconfig',self.a.kubeconfig,'--cache-dir',self.a.cache,'--request-timeout=25s',*args],payload=payload)
    def get(self,*args): return json.loads(self.kc('get',*args,'-o','json'))
    def obj(self,obj): return self.kc('create','-f','-',payload=json.dumps(obj).encode())
    def ready(self,n):
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            try:
                pods=self.get('pods','-n',self.ns,'-l','app=compare-web')['items']
                ready=[p for p in pods if p.get('status',{}).get('phase')=='Running' and any(c['type']=='Ready' and c['status']=='True' for c in p['status'].get('conditions',[]))]
                if len(pods)==len(ready)==n:
                    actual=self.cri_ids();require(len(actual)==n,'CRI count differs from Ready Pods')
                    return sorted(p['metadata']['uid'] for p in ready),actual
            except (RuntimeError,subprocess.TimeoutExpired): pass
            time.sleep(.5)
        raise RuntimeError('workload readiness deadline exceeded')
    def cri(self,*args):
        return json.loads(run([self.a.crictl,'--runtime-endpoint',self.a.runtime,'--image-endpoint',self.a.runtime,*args,'-o','json']))
    def cri_ids(self):
        return sorted(c['id'] for c in self.cri('ps')['containers'] if c.get('labels',{}).get('io.kubernetes.pod.namespace')==self.ns and c.get('labels',{}).get('io.kubernetes.container.name')=='web')
    def exclude_workload_cgroups(self,ids,groups):
        # Compare infrastructure, not accidental inclusion of one profile's
        # user container cgroups in a delegated containerd service subtree.
        for cid in ids:
            inspected=json.loads(run([self.a.crictl,'--runtime-endpoint',self.a.runtime,'inspect',cid]))
            pid=int(inspected['info']['pid']);require(pid>0,'CRI did not expose actual workload PID')
            entries=[line.split(':',2)[2] for line in Path(f'/proc/{pid}/cgroup').read_text().splitlines() if line.startswith('0::')]
            require(len(entries)==1,'workload PID does not use cgroup v2')
            p=(CGROUP/entries[0].lstrip('/')).resolve()
            require(all(p!=g and g not in p.parents for g in groups.values()),'measured infrastructure scope includes application workload cgroup; use disjoint scopes')
    def cri_cleanup(self):
        containers=self.cri('ps','-a')['containers']
        sandboxes=self.cri('pods').get('items',[])
        return not any(c.get('labels',{}).get('io.kubernetes.pod.namespace')==self.ns for c in containers) and not any(s.get('metadata',{}).get('namespace')==self.ns for s in sandboxes)
    def probe(self,name):
        self.obj({'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':self.ns},'spec':{'restartPolicy':'Never','containers':[{'name':'probe','image':self.a.probe_image,'imagePullPolicy':'Never','command':['sh','-ec',f'wget -T 10 -qO /dev/null http://compare-web.{self.ns}.svc.cluster.local:80/; echo comparison-ok']}]}})
        deadline=time.monotonic()+120
        while time.monotonic()<deadline:
            p=self.get('pod',name,'-n',self.ns);phase=p.get('status',{}).get('phase')
            require(phase!='Failed','real Service/DNS probe failed')
            if phase=='Succeeded':
                require(b'comparison-ok' in self.kc('logs',name,'-n',self.ns),'missing successful HTTP probe log');return
            time.sleep(.5)
        raise RuntimeError('Service/DNS probe deadline exceeded')


def execute(a):
    require(os.environ.get('BLOODK8S_COMPARISON_DISPOSABLE')=='1','dedicated disposable single-node host required')
    require(os.geteuid()==0,'root needed for accurate cgroup/PSS and dedicated CRI verification')
    require(IMAGE.fullmatch(a.web_image) and IMAGE.fullmatch(a.probe_image),'both OCI image references must include a sha256 digest')
    require(a.runtime.startswith('unix:///') and Path(a.runtime[7:]).is_socket(),'explicit dedicated local CRI socket required')
    groups=group_paths(a.cgroup)
    disk=state_paths(a.state_dir)
    c=Cluster(a)
    digests={d.split('@')[-1] for i in c.cri('images').get('images',[]) for d in i.get('repoDigests',[])}
    require(all(image.split('@')[-1] in digests for image in (a.web_image,a.probe_image)), 'both exact image digests must be pre-pulled for the warm-image comparison')
    endpoint=urlsplit(c.kc('config','view','--minify','-o','jsonpath={.clusters[0].cluster.server}').decode())
    require(endpoint.scheme=='https' and endpoint.hostname in ('127.0.0.1','::1','localhost') and not endpoint.username,'refuse nonlocal or non-TLS API')
    nodes=c.get('nodes')['items'];require(len(nodes)==1 and any(x['type']=='Ready' and x['status']=='True' for x in nodes[0]['status'].get('conditions',[])),'exactly one Ready node required')
    names={n['metadata']['name'] for n in c.get('namespaces')['items']}
    require(names <= {'default','kube-system','kube-public','kube-node-lease','local-path-storage'},'refuse occupied cluster namespace inventory')
    # No unrelated workloads allowed outside infrastructure namespace.
    require(not any(p['metadata']['namespace'] not in ('kube-system','local-path-storage') for p in c.get('pods','-A')['items']),'refuse existing user workloads')
    mem=next(x for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemTotal:'))
    cpu=next((x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),platform.machine())
    result={'schema':1,'profile':a.profile,'trial':a.trial,'server_version':json.loads(c.kc('version','-o','json'))['serverVersion']['gitVersion'],
            'host':{'kernel':platform.release(),'arch':platform.machine(),'cpu_model':cpu,'cpus':os.cpu_count(),'allowed_cpu_count':len(os.sched_getaffinity(0)),'memory_kib':int(mem.split()[1])},
            'runtime_version':run([a.crictl,'--runtime-endpoint',a.runtime,'version']).decode().strip(),
            'kubectl_version':json.loads(c.kc('version','--client','-o','json'))['clientVersion']['gitVersion'],
            'limits':{role:{key:(path/key).read_text().strip() for key in ('cpu.max','memory.max','cpuset.cpus.effective')} for role,path in groups.items()},
            'workload':{'pre_pulled':True,'web_image':a.web_image,'probe_image':a.probe_image,'replicas':a.replicas,'workers':a.workers,'reads_per_worker':a.reads,'writes':a.writes,'sample_seconds':a.sample_seconds},'idle':sample(groups,a.sample_seconds),'disk_idle_allocated_bytes':allocated_disk(disk)}
    if a.restart:
        require(a.profile in RESTART,'restart is supported only by named equivalent systemd units')
        active=run(['systemctl','show','--property=ControlGroup','--value',RESTART[a.profile]]).decode().strip()
        require(active and (CGROUP/active.lstrip('/')).resolve()==groups['control'],'restart unit must be the explicitly measured control cgroup')
    created=False
    try:
        created=True  # unique namespace may commit even if create response is lost
        c.obj({'apiVersion':'v1','kind':'Namespace','metadata':{'name':c.ns}})
        deploy={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'compare-web','namespace':c.ns},'spec':{'replicas':1,'selector':{'matchLabels':{'app':'compare-web'}},'template':{'metadata':{'labels':{'app':'compare-web'}},'spec':{'containers':[{'name':'web','image':a.web_image,'imagePullPolicy':'Never','ports':[{'containerPort':80}],'resources':{'requests':{'cpu':'10m','memory':'16Mi'}}}]}}}}
        start=time.monotonic();c.obj(deploy);c.ready(1);result['initial_ready_s']=round(time.monotonic()-start,3)
        c.obj({'apiVersion':'v1','kind':'Service','metadata':{'name':'compare-web','namespace':c.ns},'spec':{'selector':{'app':'compare-web'},'ports':[{'port':80,'targetPort':80}]}})
        c.probe('probe-first')
        start=time.monotonic();c.kc('scale','deployment','compare-web','-n',c.ns,f'--replicas={a.replicas}');uids,ids=c.ready(a.replicas);result['scale_ready_s']=round(time.monotonic()-start,3)
        c.probe('probe-scaled')
        c.exclude_workload_cgroups(ids,groups)
        def reader(_):
            t=[]
            for _ in range(a.reads):
                started=time.perf_counter_ns(); v=c.get('deployment','compare-web','-n',c.ns);require(v['spec']['replicas']==a.replicas,'unexpected workload state');t.append(time.perf_counter_ns()-started)
            return t,time.monotonic()
        start=time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(a.workers+1) as pool:
            sampling=pool.submit(sample,groups,a.sample_seconds)
            futures=[pool.submit(reader,i) for i in range(a.workers)]
            writes={key:[] for key in ('create','label','get','delete')}
            for i in range(a.writes):
                name=f'compare-cm-{i}'
                ops=[('create',lambda:c.obj({'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':name,'namespace':c.ns},'data':{'key':'value'}})),
                     ('label',lambda:c.kc('label','configmap',name,'-n',c.ns,'profile=verified')),
                     ('get',lambda:c.get('configmap',name,'-n',c.ns)),
                     ('delete',lambda:c.kc('delete','configmap',name,'-n',c.ns,'--wait=false'))]
                for kind,op in ops:
                    tick=time.perf_counter_ns();v=op();writes[kind].append(time.perf_counter_ns()-tick)
                    if kind=='get':require(v['data']['key']=='value' and v['metadata']['labels']['profile']=='verified','ConfigMap mutation did not round-trip')
            read_results=[future.result() for future in futures]
            readings=[n for samples,_ in read_results for n in samples]
            read_end=max(finished for _,finished in read_results)
            result['api_cli_wall']=latency(readings);result['api_reads_per_second']=round(len(readings)/(read_end-start),3)
            result['api_mutation_cli_wall']={kind:latency(v) for kind,v in writes.items()}
            result['load']=sampling.result()
        # A real observed workload recovery, no host-wide kill. Both compared
        # services retain their separate containerd process across API restart.
        if a.restart:
            require(a.profile in RESTART,'restart is supported only by named equivalent systemd units')
            start=time.monotonic();run(['systemctl','restart',RESTART[a.profile]],timeout=90)
            new_uids,new_ids=c.ready(a.replicas);c.probe('probe-recovered')
            result['recovery']={'ready_and_service_s':round(time.monotonic()-start,3),'pod_uid_preserved':uids==new_uids,'running_cri_ids_preserved':ids==new_ids}
        result['disk_loaded_allocated_bytes']=allocated_disk(disk)
        result['service_dns_http_verified']=True
    finally:
        if created:
            c.kc('delete','namespace',c.ns,'--wait=false','--ignore-not-found')
            deadline=time.monotonic()+180
            while time.monotonic()<deadline:
                if c.ns not in {x['metadata']['name'] for x in c.get('namespaces')['items']} and c.cri_cleanup():break
                time.sleep(.5)
            else: raise RuntimeError('own namespace/runtime cleanup not observed')
    result['disk_after_cleanup_allocated_bytes']=allocated_disk(disk)
    result['cleanup_verified']=True
    result['status']='completed'
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',choices=('bloodk8s','k3s','kubeadm'),required=True);p.add_argument('--trial',type=int,required=True)
    p.add_argument('--kubeconfig',required=True);p.add_argument('--kubectl',default='kubectl');p.add_argument('--crictl',default='crictl');p.add_argument('--runtime',required=True)
    p.add_argument('--web-image',required=True);p.add_argument('--probe-image',required=True);p.add_argument('--cgroup',action='append',required=True)
    p.add_argument('--state-dir',action='append',required=True,help='dedicated role=directory for allocated disk usage')
    p.add_argument('--replicas',type=int,default=4);p.add_argument('--workers',type=int,default=4);p.add_argument('--reads',type=int,default=10);p.add_argument('--writes',type=int,default=4);p.add_argument('--sample-seconds',type=int,default=10)
    p.add_argument('--restart',action='store_true');p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    require(1<=a.trial<=100 and 2<=a.replicas<=16 and 1<=a.workers<=8 and 1<=a.reads<=100 and 1<=a.writes<=20 and 3<=a.sample_seconds<=60,'benchmark parameters out of bounds')
    require(os.environ.get('BLOODK8S_COMPARISON_DISPOSABLE')=='1','dedicated disposable single-node host required')
    require(not a.output.exists(),'refuse overwriting previous evidence')
    try:
        with tempfile.TemporaryDirectory(prefix='bloodk8s-compare-cache-') as cache:
            a.cache=cache
            result=execute(a)
    except (RuntimeError,subprocess.TimeoutExpired,OSError) as exc:
        # A failed run is evidence, never an apparently successful empty trial.
        # Keep raw command arguments/credentials out of the artifact.
        result={'schema':1,'profile':a.profile,'trial':a.trial,'status':'failed','failure_type':type(exc).__name__}
        with a.output.open('x') as f:json.dump(result,f,indent=2,sort_keys=True);f.write('\n')
        raise
    with a.output.open('x') as f:json.dump(result,f,indent=2,sort_keys=True);f.write('\n')

if __name__=='__main__':main()
