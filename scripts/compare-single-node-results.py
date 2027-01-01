#!/usr/bin/env python3
"""Summarize repeated actual comparable trials; refuse mismatched or failed runs."""
import argparse
import json
from pathlib import Path
import statistics


def require(ok,msg):
    if not ok: raise ValueError(msg)


def aggregate(trials):
    require(trials,'no trial evidence')
    first=trials[0]
    for trial in trials:
        require(trial['schema']==1 and trial['status']=='completed' and trial['cleanup_verified'] and trial['service_dns_http_verified'],'failed/incomplete trial must not be averaged')
        for key in ('host','workload','runtime_version','kubectl_version'):
            require(trial[key]==first[key],f'non-comparable {key}')
    profiles={t['profile'] for t in trials}
    require(len(profiles)>=2,'at least two distinct profiles required')
    output={'host':first['host'],'workload':first['workload'],'runtime_version':first['runtime_version'],'kubectl_version':first['kubectl_version'],'profiles':{}}
    for profile in sorted(profiles):
        runs=[t for t in trials if t['profile']==profile]
        require(len(runs)>=3 and len({t['trial'] for t in runs})==len(runs),'at least three distinct trials per profile required')
        require(len({t['server_version'] for t in runs})==1,'server version changed within profile')
        require(all(t['limits']==runs[0]['limits'] for t in runs),'cgroup limits changed within profile')
        require(all(('recovery' in t)==('recovery' in runs[0]) for t in runs),'recovery protocol differs within profile')
        def med(values):return round(statistics.median(values),3)
        def peak(t,key):return max(sum(v['memory_current_bytes'] for v in s['groups'].values()) for s in t[key])
        def cpu(t,key):
            before,after=t[key][0],t[key][-1]
            return (sum(v['cpu_usage_usec'] for v in after['groups'].values())-sum(v['cpu_usage_usec'] for v in before['groups'].values()))/1e6/(after['elapsed_s']-before['elapsed_s'])
        def disk(t,key):return sum(t[key].values())
        report={'trials':len(runs),'server_version':runs[0]['server_version'],'cgroup_limits':runs[0]['limits'],
                'median_trial_idle_peak_memory_bytes':med([peak(t,'idle') for t in runs]),'median_trial_load_peak_memory_bytes':med([peak(t,'load') for t in runs]),
                'median_trial_idle_cpu_cores':med([cpu(t,'idle') for t in runs]),'median_trial_load_cpu_cores':med([cpu(t,'load') for t in runs]),
                'median_trial_api_read_p95_ms':med([t['api_cli_wall']['p95_ms'] for t in runs]),
                'median_trial_api_completed_reads_per_second':med([t['api_reads_per_second'] for t in runs]),
                'median_trial_mutation_p95_ms':{key:med([t['api_mutation_cli_wall'][key]['p95_ms'] for t in runs]) for key in runs[0]['api_mutation_cli_wall']},
                'median_trial_initial_ready_s':med([t['initial_ready_s'] for t in runs]),'median_trial_scale_ready_s':med([t['scale_ready_s'] for t in runs]),
                'median_trial_idle_allocated_disk_bytes':med([disk(t,'disk_idle_allocated_bytes') for t in runs]),
                'median_trial_load_allocated_disk_bytes':med([disk(t,'disk_loaded_allocated_bytes') for t in runs]),
                'median_trial_after_cleanup_allocated_disk_bytes':med([disk(t,'disk_after_cleanup_allocated_bytes') for t in runs])}
        if 'recovery' in runs[0]:report['median_trial_recovery_s']=med([t['recovery']['ready_and_service_s'] for t in runs]);report['recovery_pod_uid_preserved_trials']=sum(t['recovery']['pod_uid_preserved'] for t in runs);report['recovery_cri_ids_preserved_trials']=sum(t['recovery']['running_cri_ids_preserved'] for t in runs)
        output['profiles'][profile]=report
    output['limits_warning']='Compare only equivalent enabled functionality and host/component resource limits. Different per-component cgroup caps are shown; investigate them before asserting superiority. Median trial p95 is not pooled p95.'
    return output


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('trial',type=Path,nargs='+');a=p.parse_args()
    print(json.dumps(aggregate([json.loads(f.read_text()) for f in a.trial]),indent=2,sort_keys=True))
