"""Check report qualification logic, not the real HA dataplane."""
import copy
from pathlib import Path
import runpy
import unittest

RUNNER=runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/benchmark-scale.py'))
qualify=RUNNER['qualify_stage']


class QualificationTest(unittest.TestCase):
    def fixture(self):
        watcher=dict(status='complete',events_observed=4,acknowledged_events_matched=4,
                     acknowledged_events_missing=0,events_without_ack=0,ordered_unique=True)
        return dict(target=100,target_reached=True,seed=dict(status_counts={'201':100},attempted=100),
                    mixed=dict(reads={op:dict(statuses={'200':8}) for op in ('list','get','page')},patch_statuses={'200':4},watch_results=[copy.deepcopy(watcher),watcher]),
                    controller={k:dict(observed=True) for k in ('reconcile_two','reconcile_three','cascade')},
                    stock_kubectl_list=dict(status='verified'),authority=dict(active_leaderz=200,standby_leaderz=503,original_leased_owner_unchanged=True))

    def test_exact_completed(self):
        self.assertTrue(all(qualify(self.fixture(),'ha-records',100).values()))

    def test_ack_ambiguity_and_incomplete_reads(self):
        stage=self.fixture()
        stage['seed']['status_counts']={'201':98,'transport:TimeoutError':2}
        stage['mixed']['reads']['list']['statuses']={'200':7,'transport:TimeoutError':1}
        checks=qualify(stage,'ha-records',98)
        self.assertFalse(checks['every_create_acknowledged'])
        self.assertFalse(checks['all_parallel_reads'])
        self.assertTrue(checks['exact_target_inventory'])

    def test_watch_and_controller(self):
        stage=self.fixture()
        stage['mixed']['watch_results'][0]['acknowledged_events_missing']=1
        stage['controller']['reconcile_three']['observed']=False
        checks=qualify(stage,'ha-records',100)
        self.assertFalse(checks['exact_watch_delivery'])
        self.assertFalse(checks['controller_two_three_and_cleanup'])

    def test_authority_required_only_ha(self):
        stage=self.fixture()
        stage['authority']['original_leased_owner_unchanged']=False
        self.assertFalse(qualify(stage,'ha-records',100)['same_actual_ha_authority'])
        self.assertTrue(all(qualify(stage,'local',100).values()))


if __name__=='__main__':unittest.main()
