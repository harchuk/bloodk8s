#!/usr/bin/env python3
"""Pure harness guard/aggregation tests, not a cluster performance run."""
import copy
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
RUNNER=runpy.run_path(str(ROOT/'scripts/compare-single-node.py'))
RESULTS=runpy.run_path(str(ROOT/'scripts/compare-single-node-results.py'))


def synthetic(profile,trial):
    sample=lambda t,c:{'elapsed_s':t,'groups':{'control':{'memory_current_bytes':100,'cpu_usage_usec':c}}}
    return {'schema':1,'profile':profile,'trial':trial,'status':'completed','cleanup_verified':True,'service_dns_http_verified':True,
            'host':{'cpus':2},'workload':{'replicas':4},'runtime_version':'synthetic-runtime','kubectl_version':'synthetic-client','server_version':profile+'-synthetic',
            'limits':{'control':{'cpu.max':'max 100000'}},'idle':[sample(0,0),sample(1,500000)],'load':[sample(0,500000),sample(1,1500000)],
            'api_cli_wall':{'p95_ms':10},'api_reads_per_second':20,'api_mutation_cli_wall':{'create':{'p95_ms':20}},'initial_ready_s':1,'scale_ready_s':2,
            'disk_idle_allocated_bytes':{'control':1},'disk_loaded_allocated_bytes':{'control':2},'disk_after_cleanup_allocated_bytes':{'control':1}}


class PureComparisonTests(unittest.TestCase):
    def test_guard_runs_before_any_cluster_command(self):
        with patch.dict(os.environ,{},clear=True),self.assertRaisesRegex(RuntimeError,'disposable'):
            RUNNER['execute'](None)
    def test_latency_nearest_rank(self):
        self.assertEqual(RUNNER['latency']([1_000_000,10_000_000,2_000_000]),{'count':3,'p50_ms':2,'p95_ms':10,'p99_ms':10,'max_ms':10})
    def test_disjoint_scopes(self):
        func=RUNNER['group_paths']
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ('ctl','runtime','dns','ctl/child'):
                p=root/name;p.mkdir();(p/'memory.current').write_text('1');(p/'cpu.stat').write_text('usage_usec 1')
            with patch.dict(func.__globals__,{'CGROUP':root}):
                self.assertEqual(set(func(['control=/ctl','runtime=/runtime','dns=/dns'])),{'control','runtime','dns'})
                with self.assertRaisesRegex(RuntimeError,'overlapping'):
                    func(['control=/ctl','runtime=/ctl/child','dns=/dns'])
                with self.assertRaisesRegex(RuntimeError,'invalid'):
                    func(['control=/../etc','runtime=/runtime','dns=/dns'])
    def test_aggregate_refuses_false_comparison(self):
        runs=[synthetic(p,i) for p in ('bloodk8s','k3s') for i in (1,2,3)]
        out=RESULTS['aggregate'](runs)
        self.assertEqual(out['profiles']['k3s']['median_trial_idle_cpu_cores'],.5)
        self.assertEqual(out['profiles']['bloodk8s']['median_trial_api_read_p95_ms'],10)
        for key,value in [('host',{'cpus':4}),('runtime_version','different'),('status','failed'),('kubectl_version','different')]:
            changed=copy.deepcopy(runs);changed[0][key]=value
            with self.assertRaises(ValueError):RESULTS['aggregate'](changed)
        with self.assertRaisesRegex(ValueError,'three distinct'):
            RESULTS['aggregate'](runs[:-1])


if __name__=='__main__':unittest.main()
