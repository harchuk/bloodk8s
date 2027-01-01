"""Regression: assigned-only helpers must not shadow shared imported modules."""
import runpy
import symtable
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
FIXTURE=ROOT/"tests/e2e/worker-mesh-live.py"

class WorkerFixtureScopeTest(unittest.TestCase):
    def test_nonexecute_branches_keep_shared_imports_global(self):
        # Import definitions only: no privileged main, fake worker or status.
        namespace=runpy.run_path(str(FIXTURE))
        self.assertTrue(callable(namespace["main"]))
        symbols=symtable.symtable(FIXTURE.read_text(),str(FIXTURE),"exec")
        main=next(t for t in symbols.get_children() if t.get_name()=="main")
        module_aliases={s.get_name() for s in symbols.get_symbols() if s.is_imported()}
        self.assertFalse(set(main.get_locals()) & module_aliases)
        # Python closure resolution is independent of which conditional
        # branch executes. Both health and mesh-only use these helpers.
        for name in ("request","start"):
            child=next(t for t in main.get_children() if t.get_name()==name)
            self.assertTrue(child.lookup("http").is_global())
            self.assertFalse(child.lookup("http").is_free())
        self.assertIn("pod_http",main.get_locals())

if __name__=="__main__":unittest.main()
