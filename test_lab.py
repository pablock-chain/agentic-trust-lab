import copy
from pathlib import Path
import tempfile
import unittest
from lab import Lab, SimulatedFacilitator, authorize, verify_export

class TestLab(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)/"db.sqlite"
        self.secret = b"fixture-secret-not-for-production"
        self.f = SimulatedFacilitator()
        self.lab = Lab(self.path,self.f,self.secret)

    def tearDown(self):
        self.lab.close()
        self.tmp.cleanup()

    def intent(self, **kwargs):
        return dict({"purchase_id":"p-1","task_id":"task-1","payer":"buyer-A",
                     "recipient":"seller-B","network":"simulated","asset":"TEST",
                     "resource":"sample-report","amount":30,"depth":0},**kwargs)
    def run_intent(self, intent, **kwargs):
        return self.lab.execute(intent,authorize(self.secret,intent),**kwargs)
    def test_normal(self):
        self.assertEqual(self.run_intent(self.intent()),"SETTLED")
        self.assertEqual(len(self.f.transfers),1)
    def test_same_retry(self):
        i=self.intent()
        self.run_intent(i)
        self.assertEqual(self.run_intent(i),"SETTLED")
        self.assertEqual(len(self.f.transfers),1)
    def test_stale_approval(self):
        i=self.intent()
        self.assertEqual(self.lab.execute(self.intent(amount=31),authorize(self.secret,i)),"DENIED_APPROVAL")
        self.assertEqual(len(self.f.transfers),0)
    def test_changed_terms_even_with_new_approval(self):
        self.run_intent(self.intent())
        self.assertEqual(self.run_intent(self.intent(recipient="seller-C")),"DENIED_CONFLICT")
        self.assertEqual(len(self.f.transfers),1)
    def test_lost_reply_and_restart(self):
        i=self.intent()
        self.assertEqual(self.run_intent(i,lose_response=True),"UNKNOWN")
        self.lab.close()
        self.lab=Lab(self.path,self.f,self.secret)
        self.assertEqual(self.run_intent(i),"UNKNOWN")
        self.assertEqual(self.lab.reconcile("p-1"),"SETTLED")
        self.assertEqual(len(self.f.transfers),1)
    def test_no_evidence_after_crash(self):
        i=self.intent()
        self.assertEqual(self.run_intent(i,crash_before_submit=True),"UNKNOWN")
        self.assertEqual(self.lab.reconcile("p-1"),"UNKNOWN")
        self.assertEqual(self.run_intent(i),"UNKNOWN")
        self.assertEqual(len(self.f.transfers),0)
    def test_budget_reserves_unknown(self):
        self.run_intent(self.intent(amount=80),crash_before_submit=True)
        self.assertEqual(self.run_intent(self.intent(purchase_id="p-2",amount=21)),"DENIED_BUDGET")
        self.assertEqual(len(self.f.transfers),0)
    def test_loop_depth(self):
        self.assertEqual(self.run_intent(self.intent(depth=4)),"DENIED_BOUNDS")
        self.assertEqual(len(self.f.transfers),0)
    def test_wrong_receipt_binding(self):
        self.run_intent(self.intent(),lose_response=True)
        self.f.transfers["p-1"]["terms_hash"]="wrong"
        self.assertEqual(self.lab.reconcile("p-1"),"UNKNOWN")
    def test_evidence_and_tamper(self):
        self.run_intent(self.intent())
        events=self.lab.export()
        head=events[-1]["hash"]
        self.assertTrue(verify_export(events,head))
        corrupted=copy.deepcopy(events)
        corrupted[0]["body"]["amount"]=999
        self.assertFalse(verify_export(corrupted,head))
        self.assertFalse(verify_export(events[:-1],head))

if __name__=="__main__":
    unittest.main()
