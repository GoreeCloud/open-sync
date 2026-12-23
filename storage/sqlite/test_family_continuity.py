import json
import tempfile
import unittest
from pathlib import Path

from queue_store import Queue, MAX_POSITION
from test_queue import SCOPE, m


class FamilyContinuityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"queue.sqlite"
        self.q=Queue(self.path,SCOPE,1)
        self.addCleanup(self.q.close)
        self.q.claim_dispatch()

    def receipt(self,epoch=1):
        before=self.path.read_bytes()
        r=self.q.continuity_snapshot(SCOPE,epoch)
        self.assertEqual(before,self.path.read_bytes())
        self.assertFalse(self.q.db.in_transaction)
        for name in ("remote_state_verified","application_state_verified","backup_verified",
                     "restore_tested","identity_authenticated","consent_verified",
                     "dispatch_authorized","repair_authorized","production_authorized",
                     "logical_writes_performed"):
            self.assertFalse(r[name])
        return r

    def ready(self,epoch=1):
        self.q.begin_bootstrap(epoch)
        self.q.apply_page(SCOPE,epoch,0,[],0,False)
        self.q.acknowledge_bootstrap(SCOPE,epoch,0)

    def test_bootstrap_and_acknowledgement(self):
        self.assertEqual(self.receipt()["checkpoint_state"],"bootstrap-required")
        self.q.begin_bootstrap(1)
        self.assertEqual(self.receipt()["checkpoint_state"],"partial")
        self.q.apply_page(SCOPE,1,0,[],0,False)
        self.assertEqual(self.receipt()["checkpoint_state"],"awaiting-acknowledgement")
        self.assertFalse(self.receipt()["local_queue_settled"])
        self.q.acknowledge_bootstrap(SCOPE,1,0)
        self.assertTrue(self.receipt()["local_queue_settled"])

    def test_pending_frozen_ack_and_redaction(self):
        self.ready()
        self.q.enqueue(1,m("private-mutation",record="private-record",payload="fefdfc"))
        self.assertEqual(self.receipt()["state"],"local-changes-pending")
        token,batch=self.q.issue_attempt(1)
        r=self.receipt()
        self.assertEqual(r["state"],"receipt-unresolved")
        self.assertEqual(r["frozen_mutations"],1)
        self.assertTrue(r["incomplete_attempt_observed"])
        raw=json.dumps(r)
        for forbidden in ("private-mutation","private-record","fefdfc",token,str(self.path),SCOPE[0]):
            self.assertNotIn(forbidden,raw)
        self.q.acknowledge(SCOPE,1,[("private-mutation",1,1)],attempt=token)
        r=self.receipt()
        self.assertTrue(r["local_queue_settled"])
        self.assertEqual(r["queue_counts"]["acked"],1)

    def test_conflict_and_epoch_quarantine(self):
        self.ready()
        self.q.enqueue(1,m())
        token,_=self.q.issue_attempt(1)
        self.q.mark_conflict(SCOPE,1,"one","r",1,1,attempt=token)
        self.assertEqual(self.receipt()["state"],"review-required")
        self.assertEqual(self.receipt()["queue_counts"]["conflict"],1)
        self.q.advance(2)
        self.ready(2)
        r=self.receipt(2)
        self.assertEqual(r["state"],"review-required")
        self.assertEqual(r["queue_counts"]["quarantined"],1)
        self.assertFalse(r["local_queue_settled"])

    def test_wrong_scope_epoch_and_nested_transaction(self):
        for scope,epoch in ((("other",*SCOPE[1:]),1),(SCOPE,2),(SCOPE,True),(None,1)):
            with self.assertRaises(ValueError):
                self.q.continuity_snapshot(scope,epoch)
            self.assertFalse(self.q.db.in_transaction)
        with self.q.tx():
            with self.assertRaises(ValueError):
                self.q.continuity_snapshot(SCOPE,1)
            self.assertTrue(self.q.db.in_transaction)

    def test_reopen_retains_uncertain_dispatch(self):
        self.ready()
        self.q.enqueue(1,m())
        self.q.issue_attempt(1)
        self.q.release_dispatch()
        other=Queue(self.path,SCOPE,1)
        try:
            r=other.continuity_snapshot(SCOPE,1)
            self.assertEqual(r["state"],"receipt-unresolved")
            self.assertFalse(r["dispatch_authorized"])
        finally:
            other.close()

    def test_invalid_inventory_fails_closed(self):
        self.ready()
        self.q.enqueue(1,m())
        self.q.db.execute("UPDATE queue SET epoch=2")
        with self.assertRaises(ValueError):
            self.q.continuity_snapshot(SCOPE,1)
        self.assertFalse(self.q.db.in_transaction)

    def test_missing_acknowledgement_metadata_is_not_settled(self):
        self.ready()
        self.q.enqueue(1,m())
        token,_=self.q.issue_attempt(1)
        self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=token)
        self.assertTrue(self.receipt()["local_queue_settled"])
        # Rebootstrap invalidates the completed attempt, but retained receipts
        # must still be structurally consistent for a settled observation.
        self.ready()
        self.q.db.execute("UPDATE queue SET receipt_cursor=NULL WHERE id='one'")
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.q.continuity_snapshot(SCOPE,1)
        self.assertEqual(before,self.path.read_bytes())
        self.assertFalse(self.q.db.in_transaction)

    def test_malformed_receipts_fail_closed(self):
        self.ready()
        self.q.enqueue(1,m())
        self.q.enqueue(1,m("two",record="another"))
        token,_=self.q.issue_attempt(1)
        self.q.acknowledge(SCOPE,1,[("one",1,1),("two",2,1)],attempt=token)
        self.ready()
        for sql,reset in (
            ("UPDATE queue SET receipt_revision=2 WHERE id='one'",
             "UPDATE queue SET receipt_revision=1 WHERE id='one'"),
            ("UPDATE queue SET receipt_cursor=1 WHERE id='two'",
             "UPDATE queue SET receipt_cursor=2 WHERE id='two'"),
            ("UPDATE queue SET status='pending' WHERE id='two'",
             "UPDATE queue SET status='acked' WHERE id='two'"),
        ):
            with self.subTest(sql=sql):
                self.q.db.execute(sql)
                before=self.path.read_bytes()
                try:
                    with self.assertRaises(ValueError):
                        self.q.continuity_snapshot(SCOPE,1)
                    self.assertEqual(before,self.path.read_bytes())
                    self.assertFalse(self.q.db.in_transaction)
                finally:
                    self.q.db.execute(reset)
        self.assertTrue(self.receipt()["local_queue_settled"])

    def test_receipt_cursor_reuse_across_epochs_is_valid(self):
        self.ready()
        self.q.enqueue(1,m())
        token,_=self.q.issue_attempt(1)
        self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=token)
        self.q.advance(2)
        self.ready(2)
        self.q.enqueue(2,m("two",record="another"))
        token,_=self.q.issue_attempt(2)
        self.q.acknowledge(SCOPE,2,[("two",1,1)],attempt=token)
        self.assertTrue(self.receipt(2)["local_queue_settled"])
        self.assertEqual(self.receipt(2)["queue_counts"]["acked"],2)

    def test_retained_mutation_body_mismatch_fails_closed(self):
        self.ready()
        self.q.enqueue(1,m())
        original=self.q.db.execute("SELECT body FROM queue").fetchone()[0]
        for body in ("not-json", json.dumps(m("different-id"))):
            with self.subTest(body=body):
                self.q.db.execute("UPDATE queue SET body=?",(body,))
                before=self.path.read_bytes()
                try:
                    with self.assertRaises(ValueError):
                        self.q.continuity_snapshot(SCOPE,1)
                    self.assertEqual(before,self.path.read_bytes())
                    self.assertFalse(self.q.db.in_transaction)
                finally:
                    self.q.db.execute("UPDATE queue SET body=?",(original,))
        self.assertEqual(self.receipt()["state"],"local-changes-pending")

    def test_impossible_retained_receipt_not_reported_settled(self):
        self.ready()
        self.q.enqueue(1,m(base=2))
        token,_=self.q.issue_attempt(1)
        self.q.acknowledge(SCOPE,1,[("one",3,3)],attempt=token)
        self.ready()
        for cursor in (2,MAX_POSITION+1):
            with self.subTest(cursor=cursor):
                self.q.db.execute("UPDATE queue SET receipt_cursor=?",(cursor,))
                before=self.path.read_bytes()
                try:
                    with self.assertRaises(ValueError):
                        self.q.continuity_snapshot(SCOPE,1)
                    self.assertEqual(before,self.path.read_bytes())
                    self.assertFalse(self.q.db.in_transaction)
                finally:
                    self.q.db.execute("UPDATE queue SET receipt_cursor=3")
        self.assertTrue(self.receipt()["local_queue_settled"])
