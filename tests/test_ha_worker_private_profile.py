import collections
from pathlib import Path
import runpy
import unittest

M=runpy.run_path(str(Path(__file__).with_name("ha-worker-private-profile.py")))

class PrivateProfileShapeTest(unittest.TestCase):
    def test_expected_order_counts_match_declared_structural_paths(self):
        for order_name,expected_name in (("EXPECTED_ORDER","EXPECTED"),("BOUND_EXPECTED_ORDER","BOUND_EXPECTED")):
            for variant,paths in M[order_name].items():
                for route,order in paths.items():
                    counts=collections.Counter(order)
                    counts["owner_compares"]+=counts.pop("owner_pre_renew",0)
                    self.assertEqual(tuple(counts[k] for k in M["KINDS"]),M[expected_name][variant][route])
    def test_actual_shape_classification_requires_bound_authority_and_layout(self):
        for layout,ranges in (("records-v1",8),("snapshot-v2",5)):
            for bound in (False,True):
                complete=M["required_authority"](layout,bound)
                full={"gateway_rc":0,"operation":"txn","range_ops":ranges+bound,"success_ops":ranges+bound,"compare":[],"put_ops":0,"delete_ops":0}
                cmp={**full,"range_ops":0,"success_ops":0,"compare":list(complete)}
                cas={**cmp,"success_ops":3,"put_ops":3}
                self.assertEqual(M["classify"](full,layout,bound),"full_reads")
                self.assertEqual(M["classify"](cmp,layout,bound),"owner_compares")
                root="format" if layout=="records-v1" else "snapshot"
                bounded={**cmp,"range_ops":1,"success_ops":1,"bounded_root":root}
                self.assertEqual(M["classify"](bounded,layout,bound,True),"owner_compares")
                self.assertEqual(M["classify"](cmp,layout,bound,True),"other")
                self.assertEqual(M["classify"]({**bounded,"bounded_root":"wrong"},layout,bound,True),"other")
                self.assertEqual(M["classify"](cas,layout,bound),"mutation_txns")
                self.assertEqual(M["classify"]({**cas,"compare":[]},layout,bound),"other")
                self.assertEqual(M["classify"]({**full,"range_ops":1},layout,bound),"other")
                self.assertEqual(M["classify"]({**cas,"gateway_rc":1},layout,bound),"failed_gateway")
                if bound:
                    root="format" if layout=="records-v1" else "snapshot"
                    pre={**cmp,"compare_results":[f"{root}:VERSION:GREATER"]}
                    self.assertEqual(M["classify"](pre,layout,bound),"owner_pre_renew")
                    self.assertEqual(M["shape_counts"]([pre,cmp],layout,bound)["owner_compares"],2)
                    self.assertEqual(M["classify"]({**cmp,"compare":list(M["AUTHORITY"])},layout,bound),"other")

if __name__=="__main__":unittest.main()
