#!/usr/bin/env python3
"""Disposable authenticated native API / real three-member etcd latency profile.

No external cluster, credentials, runtime or mutations outside fixture paths.
Run with original API test tools/binary; process and request timeouts unchanged.
"""
import collections
import concurrent.futures
import json
import os
from pathlib import Path
import re
import runpy
import socket
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
api_fixture = runpy.run_path(str(ROOT / 'tests/etcd-api-live.py'))
rbac_fixture = runpy.run_path(str(ROOT / 'tests/etcd-rbac-live.py'))
scoped_fixture = runpy.run_path(str(ROOT / 'tests/etcd-rbac-api-live.py'))
API, Cluster = api_fixture['API'], scoped_fixture['ScopedCluster']


def summary(values):
    if not values:
        return {'count': 0}
    v = sorted(values)
    return {'count': len(v), 'mean_ms': round(statistics.mean(v), 3),
            'p50_ms': round(statistics.median(v), 3),
            'p95_ms': round(v[max(0, (len(v)*95+99)//100-1)], 3),
            'max_ms': round(v[-1], 3)}


def histogram(raw):
    result = collections.defaultdict(dict)
    for line in raw.decode().splitlines():
        m = re.fullmatch(r'(bloodk8s_(?:api_request|api_handler|reconcile)_duration_seconds)_(sum|count)\{([^}]+)\} ([0-9.]+)', line)
        if m:
            result[m[1]+'{'+m[3]+'}'][m[2]] = float(m[4])
    return {key: {'count': int(v['count']), 'sum_s': v['sum'], 'mean_ms': round(v['sum']*1000/v['count'], 3) if v['count'] else None} for key,v in result.items() if v.keys() >= {'sum','count'} and v['count']}


def main():
    os.umask(0o077)
    assert os.environ.get('BLOODK8S_ETCD_PROFILE_DISPOSABLE')=='1', 'dedicated disposable API profile required'
    runtime=Path('/run/bloodk8s/containerd.sock')
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080, 6443):
        with socket.socket() as s:
            s.settimeout(.5)
            assert s.connect_ex(('127.0.0.1',port)) != 0
    result={'profile':'three-member authenticated etcd snapshot, no CRI runtime', 'request_timeout_s':25, 'process_timeout_s':32, 'requests':{}, 'errors':[]}
    times=collections.defaultdict(list)
    with tempfile.TemporaryDirectory(prefix='etcd-latency-', dir=os.environ['BLOODK8S_ETCD_TEST_TMPDIR']) as tmp:
        work=Path(tmp); cluster=Cluster(work);api=None
        def kc(label,*args):
            start=time.monotonic()
            try:
                data=api.kc(*args)
                return data
            except subprocess.TimeoutExpired:
                result['errors'].append({'operation':label,'reason':'process_timeout'})
            except AssertionError:
                result['errors'].append({'operation':label,'reason':'request_failed'})
            finally:
                times[label].append((time.monotonic()-start)*1000)
        try:
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]); rbac_fixture['gateway_client_certificate'](cluster)
            cluster.accounts=rbac_fixture['provision'](cluster, {'native-writer':b'/bloodk8s/api-live/'})
            api=API(work,cluster);api.config['auth_file']=str(cluster.accounts['native-writer'][0]);api.write_config()
            elapsed=time.monotonic();api.start();result['startup_ms']=round((time.monotonic()-elapsed)*1000,3)
            assert (api.state/'etcd.auth-required').exists()
            name='latency-profile'
            if kc('namespace_create','create','namespace',name) is None:
                # A timed out create might have committed. Reconcile by reading
                # the actual identity before issuing further mutations.
                existing=kc('namespace_create_lookup','get','namespace',name,'-o','json')
                if existing is None: raise RuntimeError('fixture namespace not observed')
                assert json.loads(existing)['metadata']['name']==name
            def reader():
                for _ in range(4):
                    live=kc('concurrent_liveness','get','--raw','/livez')
                    if live is not None: assert live.strip()==b'ok'
                    value=kc('concurrent_list','get','--raw','/api/v1/namespaces')
                    if value is not None: assert any(i['metadata']['name']==name for i in json.loads(value)['items'])
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                readers=[pool.submit(reader) for _ in range(2)]
                for i in range(4):
                    if kc('namespace_label','label','namespace',name,f'profile={i}','--overwrite') is not None:
                        value=kc('namespace_get','get','namespace',name,'-o','json')
                        if value is not None:
                            assert json.loads(value)['metadata']['labels']['profile']==str(i)
                for task in readers: task.result()
            snapshot=api.raw_snapshot()
            result['snapshot_bytes']=len(snapshot[0]);assert any(r['name']==name for r in snapshot[1]['records'])
            raw=kc('metrics_scrape','get','--raw','/metrics')
            if raw is not None:result['histograms']=histogram(raw)
            api.assert_no_local()
        except (AssertionError, RuntimeError, subprocess.TimeoutExpired) as e:
            result['errors'].append({'operation':'fixture','reason':type(e).__name__})
        finally:
            if api:api.stop()
            cluster.cleanup()
    result['requests']={name:summary(v) for name,v in times.items()}
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__=='__main__': main()
