import copy
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from guard import Guard, verify_export

class TestGuard(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"guard.sqlite"
        self.g=Guard(self.path)
        self.g.create_scope("root","A",10,max_depth=2,threshold=2)
    def tearDown(self):
        self.g.close()
        self.tmp.cleanup()
    def reserve(self,id="1",parent=None,caller="A",recipient="B",amount=6,asset="TEST",intent="report"):
        return self.g.reserve("root",id,parent,caller,recipient,amount,asset,intent)
    def test_parallel_fanout_reservation_atomic(self):
        barrier=threading.Barrier(2)
        def worker(id):
            g=Guard(self.path)
            try:
                barrier.wait(timeout=5)
                return g.reserve("root",id,None,"A","B",6,"TEST","report")
            finally:
                g.close()
        with ThreadPoolExecutor(2) as pool:
            outcomes=list(pool.map(worker,["1","2"]))
        self.assertCountEqual(outcomes,["RESERVED","DENY_BUDGET"])
        self.assertEqual(self.g.exposure("root"),6)
    def test_stable_execution_and_changed_terms(self):
        self.assertEqual(self.reserve(),"RESERVED")
        self.assertEqual(self.reserve(),"EXISTING_RESERVED")
        self.assertEqual(self.reserve(amount=7),"DENY_CONFLICT")
        self.assertEqual(self.g.exposure("root"),6)
    def test_cross_worker_restart_unknown_holds_budget(self):
        self.reserve()
        self.g.outcome("root","1","UNKNOWN")
        self.g.close()
        self.g=Guard(self.path)
        self.assertEqual(self.reserve(),"EXISTING_UNKNOWN")
        self.assertEqual(self.reserve(id="2",recipient="C",amount=5),"DENY_BUDGET")
        self.assertEqual(self.g.exposure("root"),6)
    def test_cycle_does_not_consume_budget(self):
        self.reserve(amount=2)
        self.assertEqual(self.reserve(id="2",parent="1",caller="B",recipient="A",amount=2),"DENY_CYCLE")
        self.assertEqual(self.g.exposure("root"),2)
    def test_depth_is_derived_and_bounded(self):
        self.reserve(amount=2)
        self.assertEqual(self.reserve(id="2",parent="1",caller="B",recipient="C",amount=2),"RESERVED")
        self.assertEqual(self.reserve(id="3",parent="2",caller="C",recipient="D",amount=2),"DENY_DEPTH")
    def test_unrelated_agent_cannot_inherit_scope(self):
        self.reserve(amount=2)
        self.assertEqual(self.reserve(id="2",parent="1",caller="X",recipient="C",amount=2),"DENY_PARENT")
        self.assertEqual(self.reserve(id="3",caller="X",recipient="C",amount=2),"DENY_CALLER")
    def test_sibling_fanout_shares_root_cap(self):
        self.reserve(amount=2)
        self.assertEqual(self.reserve(id="2",parent="1",caller="B",recipient="C",amount=5),"RESERVED")
        self.assertEqual(self.reserve(id="3",parent="1",caller="B",recipient="D",amount=4),"DENY_BUDGET")
    def test_latched_circuit_and_late_settlement(self):
        self.reserve(amount=2)
        self.reserve(id="2",recipient="C",amount=2)
        self.g.outcome("root","1","UNKNOWN")
        self.g.outcome("root","1","UNKNOWN") # duplicate observation is not a new error
        self.assertEqual(self.reserve(id="3",recipient="D",amount=2),"RESERVED")
        self.g.outcome("root","2","UNKNOWN")
        self.g.outcome("root","1","SETTLED",evidence="synthetic:receipt")
        self.assertEqual(self.reserve(id="4",recipient="E",amount=1),"DENY_CIRCUIT_OPEN")
    def test_release_requires_terminal_evidence(self):
        self.reserve()
        self.g.outcome("root","1","UNKNOWN")
        with self.assertRaises(ValueError):
            self.g.outcome("root","1","FAILED_PROVEN")
        self.assertEqual(self.g.exposure("root"),6)
        self.g.outcome("root","1","FAILED_PROVEN",evidence="synthetic:terminal-proof")
        self.assertEqual(self.g.exposure("root"),0)
        self.assertEqual(self.reserve(id="2",amount=6),"RESERVED")
    def test_invalid_units_and_asset(self):
        self.assertEqual(self.reserve(amount=-1),"DENY_TERMS")
        self.assertEqual(self.reserve(amount=1.5),"DENY_TERMS")
        self.assertEqual(self.reserve(asset="OTHER"),"DENY_TERMS")
    def test_evidence_lineage_integrity_and_truncation(self):
        self.reserve(amount=2)
        self.reserve(id="2",parent="1",caller="B",recipient="C",amount=2)
        self.g.outcome("root","2","SETTLED",evidence="synthetic:receipt")
        evidence=self.g.export()
        head=evidence[-1]["hash"]
        self.assertTrue(verify_export(evidence,head))
        altered=copy.deepcopy(evidence); altered[1]["body"]["parent"]="other"
        self.assertFalse(verify_export(altered,head))
        self.assertFalse(verify_export(evidence[:-1],head))

if __name__=="__main__":
    unittest.main()
