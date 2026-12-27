from contextlib import closing
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from queue_store import Queue, MAX_ITEMS, MAX_POSITION, MAX_PAYLOAD, MAX_BYTES

SCOPE=("fixture-instance","account","device","browser","default","settings")
def m(mid="one",base=0,record="r",payload="01"):
    return dict(id=mid,record=record,base=base,schema=1,op="put",payload=payload)

class QueueTests(unittest.TestCase):
    def setUp(self):
        self.attempts={}
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/"queue.sqlite"
        self.q=Queue(self.path,SCOPE,1)
        self.q.claim_dispatch()
    def tearDown(self):
        self.q.close()
        self.temp.cleanup()
    def reopen(self,epoch=1):
        self.q.close()
        self.q=Queue(self.path,SCOPE,epoch)
        self.q.claim_dispatch()
    def issue(self,q,epoch,limit=32):
        token,batch=q.issue_attempt(epoch,limit)
        if token is not None:self.attempts[q]=token
        return batch
    def ack(self,q,scope,epoch,receipts):
        q.acknowledge(scope,epoch,receipts,attempt=self.attempts.get(q))
    def conflict(self,q,scope,epoch,*args):
        q.mark_conflict(scope,epoch,*args,attempt=self.attempts.get(q))
    def ready(self,epoch=1):
        self.q.begin_bootstrap(epoch)
        self.q.apply_page(SCOPE,epoch,0,[],0,False)
        self.q.acknowledge_bootstrap(SCOPE,epoch,0)
    def test_reopen_and_retry(self):
        self.q.enqueue(1,m());self.ready()
        self.reopen()
        self.assertEqual(self.issue(self.q,1),[m()])
        self.assertFalse(self.q.enqueue(1,m()))
        with self.assertRaises(ValueError):self.q.enqueue(1,m(payload="02"))
        self.assertEqual(self.issue(self.q,1),[m()])
    def test_legacy_unbound_queue_is_not_reinterpreted(self):
        self.q.db.execute("UPDATE meta SET scope=?", (json.dumps(list(SCOPE[1:])),))
        self.q.close()
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            Queue(self.path,SCOPE,1)
        self.assertEqual(self.path.read_bytes(),before)
        # Restore only this synthetic fixture for normal teardown.
        import sqlite3
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE meta SET scope=?", (json.dumps(list(SCOPE)),))
        self.q=Queue(self.path,SCOPE,1)
        self.q.claim_dispatch()

    def test_scope_and_permission(self):
        with self.assertRaises(ValueError):Queue(self.path,("other",*SCOPE[1:]),1)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):Queue(self.path,SCOPE,1)
        self.path.chmod(0o600)
    def test_foreign_pages_receipts_and_conflict_cannot_mutate_local_queue(self):
        foreign=("fixture-other",*SCOPE[1:])
        wrong_device=(*SCOPE[:2],"other-device",*SCOPE[3:])
        other=Queue(Path(self.temp.name)/"other.sqlite",foreign,1)
        other.claim_dispatch()
        try:
            # Deliberately identical account, device, epoch, record and mutation IDs.
            self.q.enqueue(1,m());other.enqueue(1,m())
            self.q.begin_bootstrap(1);other.begin_bootstrap(1)
            event=self.event(1,1)
            other.apply_page(foreign,1,0,[event],1,False)
            other.acknowledge_bootstrap(foreign,1,1)
            self.issue(other,1)
            self.ack(other,foreign,1,[("one",1,1)])
            before=self.path.read_bytes()
            for scope in (foreign,wrong_device,None,SCOPE[1:],list(SCOPE[:-1])):
                with self.assertRaises(ValueError):
                    self.q.apply_page(scope,1,0,[event],1,False)
            self.assertEqual(self.path.read_bytes(),before)
            with self.assertRaises(ValueError):self.q.replica_snapshot(1)
            self.q.apply_page(SCOPE,1,0,[event],1,False)
            for scope in (foreign,wrong_device,None):
                with self.assertRaises(ValueError):self.q.acknowledge_bootstrap(scope,1,1)
            with self.assertRaises(ValueError):self.issue(self.q,1)
            self.q.acknowledge_bootstrap(SCOPE,1,1)
            before=self.path.read_bytes()
            for scope in (foreign,wrong_device,None):
                with self.assertRaises(ValueError):self.ack(self.q,scope,1,[("one",1,1)])
                with self.assertRaises(ValueError):self.conflict(self.q,scope,1,"one","r",1,1)
                with self.assertRaises(ValueError):self.q.apply_delta(scope,1,1,[self.event(2,2)],2,False)
            self.assertEqual(self.path.read_bytes(),before)
            self.assertEqual(self.issue(self.q,1),[m()])
            self.assertEqual(self.q.replica_snapshot(1),(1,[("r",1,b"\x01",0)]))
            self.ack(self.q,SCOPE,1,[("one",1,1)])
            self.q.apply_delta(SCOPE,1,1,[self.event(2,2)],2,False)
            self.assertEqual(self.issue(self.q,1),[])
            self.assertEqual(self.q.replica_snapshot(1),(2,[("r",2,b"\x01",0)]))
            self.assertEqual(other.statuses(),[("one",1,"acked")])
        finally:
            other.close()

    def test_inbound_source_scope_cannot_be_omitted_or_changed_in_store(self):
        self.q.enqueue(1,m());self.ready()
        with self.assertRaises(TypeError):self.ack(self.q,1,[("one",1,1)])
        with self.q.tx():
            self.q.db.execute("UPDATE meta SET scope=?", (json.dumps(["foreign",*SCOPE[1:]]),))
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,1)])
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])

    def test_recovery_quarantine_persists(self):
        self.q.enqueue(1,m());self.ready();self.reopen(2)
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined")])
        with self.assertRaises(ValueError):self.issue(self.q,2)
        with self.assertRaises(ValueError):self.q.enqueue(1,m("old"))
        self.ready(2)
        self.assertEqual(self.issue(self.q,2),[])
        self.reopen(2)
        with self.assertRaises(ValueError):Queue(self.path,SCOPE,1)
    def test_ack_and_replay(self):
        self.q.enqueue(1,m());self.ready()
        self.issue(self.q,1)
        ack=[("one",1,1)]
        token=self.attempts[self.q]
        self.ack(self.q,SCOPE,1,ack)
        self.ack(self.q,SCOPE,1,ack)
        self.reopen()
        with self.assertRaises(ValueError):self.q.acknowledge(SCOPE,1,ack,attempt=token)
        self.assertEqual(self.issue(self.q,1),[])
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",2,1)])
    def test_atomic_invalid_ack(self):
        self.q.enqueue(1,m());self.q.enqueue(1,m("two",1));self.ready()
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,1),("wrong",2,2)])
        self.assertEqual(self.issue(self.q,1),[m(),m("two",1)])
        self.ack(self.q,SCOPE,1,[("one",1,1),("two",2,2)])
        self.assertEqual(self.issue(self.q,1),[])
    def test_conflict_blocks_and_explicit_review(self):
        self.q.enqueue(1,m());self.q.enqueue(1,m("two",1));self.ready()
        self.issue(self.q,1)
        self.conflict(self.q,SCOPE,1,"one","r",1,1);self.reopen()
        self.assertEqual(self.issue(self.q,1),[])
        with self.assertRaises(ValueError):self.q.resolve(1,"one",m("one",3))
        with self.assertRaises(ValueError):self.q.resolve(1,"one",m("new",3,record="other"))
        self.q.resolve(1,"one",m("new",3))
        self.assertEqual(self.q.statuses(),[("one",1,"superseded"),("two",1,"quarantined"),("new",1,"pending")])
        self.assertEqual(self.issue(self.q,1),[m("new",3)])
    def test_recovery_rebase_requires_new_id(self):
        self.q.enqueue(1,m());self.q.advance(2)
        with self.assertRaises(ValueError):self.q.resolve(2,"one",m("new",3))
        self.ready(2)
        self.q.resolve(2,"one",m("new",3));self.reopen(2)
        self.assertEqual(self.issue(self.q,2),[m("new",3)])
    def test_hold_keeps_everything_and_sends_nothing(self):
        for i in range(3):self.q.enqueue(1,m(f"m{i}",record=f"r{i}"))
        self.ready()
        self.assertEqual(len(self.issue(self.q,1,2)),2)
        before=self.q.db.execute("SELECT id,body FROM queue ORDER BY seq").fetchall()
        for wrong in (0,2,None):
            with self.assertRaises(ValueError):self.q.hold(wrong)
        self.assertEqual(len(self.issue(self.q,1)),2)
        self.q.hold(1)
        for _ in range(2):
            self.assertEqual(self.q.db.execute("SELECT id,body FROM queue ORDER BY seq").fetchall(),before)
            self.assertEqual([s for _,_,s in self.q.statuses()],["quarantined"]*3)
            # A late answer changes nothing, and nothing goes out before the
            # device has caught up from the beginning.
            with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("m0",1,1),("m1",2,1)])
            with self.assertRaises(ValueError):self.issue(self.q,1)
            with self.assertRaises(ValueError):self.q.acknowledge_bootstrap(SCOPE,1,0)
            with self.assertRaises(ValueError):self.q.resolve(1,"m0",m("n0",record="r0"))
            self.reopen()
        self.ready()
        self.assertEqual(self.issue(self.q,1),[])
        for i in range(3):
            self.q.resolve(1,f"m{i}",m(f"n{i}",record=f"r{i}",payload="02"))
            self.assertEqual(self.issue(self.q,1),[m(f"n{i}",record=f"r{i}",payload="02")])
            self.ack(self.q,SCOPE,1,[(f"n{i}",i+1,1)])
        self.assertEqual([s for _,_,s in self.q.statuses()],["superseded"]*3+["acked"]*3)
        # Sent changes stay sent.
        self.q.hold(1)
        self.assertEqual([s for _,_,s in self.q.statuses()],["superseded"]*3+["acked"]*3)
    def test_hold_after_a_conflict_and_without_ownership(self):
        self.q.enqueue(1,m());self.q.enqueue(1,m("two",1));self.ready()
        self.issue(self.q,1)
        self.conflict(self.q,SCOPE,1,"one","r",1,1)
        self.q.release_dispatch()
        with self.assertRaises(PermissionError):self.q.hold(1)
        self.assertEqual([s for _,_,s in self.q.statuses()],["conflict","quarantined"])
        self.q.claim_dispatch()
        self.q.hold(1);self.reopen();self.ready()
        self.assertEqual([s for _,_,s in self.q.statuses()],["quarantined"]*2)
        self.q.resolve(1,"two",m("new",3))
        self.assertEqual(self.issue(self.q,1),[m("new",3)])
    def test_capacity_and_validation(self):
        with self.assertRaises(ValueError):self.q.enqueue(1,m(payload="A1"))
        with self.assertRaises(ValueError):self.q.enqueue(1,m(base=True))
        for i in range(MAX_ITEMS):self.q.enqueue(1,m(str(i)))
        with self.assertRaises(ValueError):self.q.enqueue(1,m("overflow"))
        self.assertEqual(len(self.q.statuses()),MAX_ITEMS)
    def test_abrupt_process_exit_rolls_back(self):
        self.q.enqueue(1,m());self.ready()
        code="""import os,sys,sqlite3
c=sqlite3.connect(sys.argv[1],isolation_level=None)
c.execute('BEGIN IMMEDIATE')
c.execute("UPDATE queue SET status='acked' WHERE id='one'")
os._exit(17)
"""
        p=subprocess.run([sys.executable,"-c",code,str(self.path)],check=False)
        self.assertEqual(p.returncode,17)
        self.reopen()
        self.assertEqual(self.issue(self.q,1),[m()])
    def test_second_connection_epoch_observed(self):
        self.q.enqueue(1,m());self.ready()
        other=Queue(self.path,SCOPE,2);other.close()
        with self.assertRaises(ValueError):self.issue(self.q,1)
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined")])

    def test_receipt_revision_and_cursor_validation(self):
        self.q.enqueue(1,m());self.q.enqueue(1,m("two",1));self.ready()
        self.issue(self.q,1,1)
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,2)])
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,1),("two",1,2)])
        self.ack(self.q,SCOPE,1,[("one",1,1)])
        self.issue(self.q,1)
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("two",1,2)])
        self.assertEqual(self.issue(self.q,1),[m("two",1)])
    def test_stale_ack_and_invalid_epoch(self):
        self.q.enqueue(1,m());self.ready()
        with self.assertRaises(ValueError):self.issue(self.q,True)
        self.q.advance(2);self.ready(2)
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,1)])
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined")])

    def event(self,cursor,revision,record="r",payload="01",op="put"):
        return dict(cursor=cursor,record=record,revision=revision,schema=1,op=op,payload=payload)

    def test_partial_snapshot_hidden_and_restart(self):
        self.q.enqueue(1,m())
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1)],1,True)
        self.reopen()
        with self.assertRaises(ValueError):self.q.replica_snapshot(1)
        with self.assertRaises(ValueError):self.q.acknowledge_bootstrap(SCOPE,1,1)
        with self.assertRaises(ValueError):self.issue(self.q,1)
        self.q.apply_page(SCOPE,1,1,[self.event(2,2,payload=None,op="delete")],2,False)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(2,[("r",2,None,1)]))
        with self.assertRaises(ValueError):self.issue(self.q,1)
        self.q.acknowledge_bootstrap(SCOPE,1,2)
        self.assertEqual(self.issue(self.q,1),[m()])

    def test_invalid_page_atomic_rollback(self):
        self.q.begin_bootstrap(1)
        with self.assertRaises(ValueError):
            self.q.apply_page(SCOPE,1,0,[self.event(1,1),self.event(2,3)],2,False)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1),self.event(2,2,payload="beef")],2,False)
        self.assertEqual(self.q.replica_snapshot(1),(2,[("r",2,b"\xbe\xef",0)]))

    def test_epoch_rotation_hides_snapshot_and_preserves_queue(self):
        self.q.enqueue(1,m())
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1)],1,False)
        self.q.acknowledge_bootstrap(SCOPE,1,1)
        self.q.advance(2)
        with self.assertRaises(ValueError):self.q.replica_snapshot(1)
        with self.assertRaises(ValueError):self.q.replica_snapshot(2)
        with self.assertRaises(ValueError):self.q.apply_page(SCOPE,1,1,[],1,False)
        self.ready(2)
        self.assertEqual(self.q.replica_snapshot(2),(0,[]))
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined")])

    def test_legacy_schema_migration_forces_bootstrap(self):
        self.q.enqueue(1,m());self.ready()
        with self.q.tx():
            for table in ("applied","dispatch_attempt","conflict_detail","dispatch","replica","staging","checkpoint"):
                self.q.db.execute("DROP TABLE "+table)
            self.q.db.execute("UPDATE meta SET version=1,ready=1")
        self.reopen()
        with self.assertRaises(ValueError):self.issue(self.q,1)
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])
        self.ready()
        self.assertEqual(self.issue(self.q,1),[m()])

    def test_restart_bootstrap_discards_only_partial_stage(self):
        self.q.enqueue(1,m())
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1)],1,True)
        self.reopen()
        self.q.begin_bootstrap(1)
        with self.assertRaises(ValueError):self.q.apply_page(SCOPE,1,1,[],1,False)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1,record="fresh",payload="ff")],1,False)
        self.assertEqual(self.q.replica_snapshot(1),(1,[("fresh",1,b"\xff",0)]))
        with self.assertRaises(ValueError):self.q.acknowledge_bootstrap(SCOPE,1,0)
        self.q.acknowledge_bootstrap(SCOPE,1,1)
        self.assertEqual(self.issue(self.q,1),[m()])

    def test_incremental_page_commit_and_reopen(self):
        self.ready()
        self.q.enqueue(1,m("pending"))
        self.q.apply_delta(SCOPE,1,0,[self.event(1,1,payload="ab")],1,True)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(1,[("r",1,b"\xab",0)]))
        self.q.apply_delta(SCOPE,1,1,[self.event(2,2,payload=None,op="delete")],2,False)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(2,[("r",2,None,1)]))
        self.assertEqual(self.issue(self.q,1),[m("pending")])

    def test_incremental_malformed_page_rolls_back_checkpoint(self):
        self.ready()
        with self.assertRaises(ValueError):
            self.q.apply_delta(SCOPE,1,0,[self.event(1,1),self.event(2,3)],2,False)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(0,[]))
        self.q.apply_delta(SCOPE,1,0,[self.event(1,1)],1,False)
        with self.assertRaises(ValueError):
            self.q.apply_delta(SCOPE,1,0,[self.event(1,1)],1,False)
        self.assertEqual(self.q.replica_snapshot(1),(1,[("r",1,b"\x01",0)]))

    def test_delta_requires_current_acknowledged_bootstrap(self):
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[],0,False)
        with self.assertRaises(ValueError):
            self.q.apply_delta(SCOPE,1,0,[self.event(1,1)],1,False)
        self.q.acknowledge_bootstrap(SCOPE,1,0)
        self.q.advance(2)
        with self.assertRaises(ValueError):
            self.q.apply_delta(SCOPE,1,0,[self.event(1,1)],1,False)
        with self.assertRaises(ValueError):
            self.q.apply_delta(SCOPE,2,0,[self.event(1,1)],1,False)

    def test_dispatch_frozen_across_reopen_enqueue_and_smaller_limit(self):
        self.ready()
        self.q.enqueue(1,m())
        self.q.enqueue(1,m("two",1))
        first=self.issue(self.q,1)
        self.q.enqueue(1,m("three",2))
        self.reopen()
        self.assertEqual(self.issue(self.q,1),first)
        with self.assertRaises(ValueError):self.issue(self.q,1,1)
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,1)])
        self.assertEqual(self.issue(self.q,1),first)
        self.ack(self.q,SCOPE,1,[("one",1,1),("two",2,2)])
        self.assertEqual(self.issue(self.q,1),[m("three",2)])

    def test_unissued_receipt_and_conflict_rejected(self):
        self.ready();self.q.enqueue(1,m())
        with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,1)])
        with self.assertRaises(ValueError):self.conflict(self.q,SCOPE,1,"one","r",1,1)
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])
        self.assertEqual(self.issue(self.q,1),[m()])
        self.ack(self.q,SCOPE,1,[("one",1,1)])

    def test_dispatch_shared_by_connections_and_cleared_on_epoch(self):
        self.ready();self.q.enqueue(1,m())
        self.issue(self.q,1)
        other=Queue(self.path,SCOPE,1)
        try:
            other.enqueue(1,m("two",1))
            with self.assertRaises(PermissionError):other.claim_dispatch()
            with self.assertRaises(PermissionError):self.issue(other,1)
            self.q.release_dispatch()
            other.claim_dispatch()
            self.assertEqual(self.issue(other,1),[m()])
            other.advance(2)
            other.release_dispatch()
            self.q.claim_dispatch()
            with self.assertRaises(ValueError):self.ack(self.q,SCOPE,1,[("one",1,1)])
        finally:
            other.close()
        self.reopen(2);self.ready(2)
        self.assertEqual(self.issue(self.q,2),[])
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined"),("two",1,"quarantined")])

    def test_v2_dispatch_migration_preserves_pending_ids(self):
        self.ready();self.q.enqueue(1,m())
        with self.q.tx():
            for table in ("applied","dispatch_attempt","conflict_detail","dispatch"):
                self.q.db.execute("DROP TABLE "+table)
            self.q.db.execute("UPDATE meta SET version=2")
        self.reopen()
        with self.assertRaises(ValueError):self.issue(self.q,1)
        self.ready()
        self.assertEqual(self.issue(self.q,1),[m()])
        self.ack(self.q,SCOPE,1,[("one",1,1)])

    def test_same_epoch_rebootstrap_preserves_dispatch(self):
        self.ready();self.q.enqueue(1,m())
        self.issue(self.q,1)
        self.q.enqueue(1,m("two",1))
        self.ready()
        self.assertEqual(self.issue(self.q,1),[m()])
        self.ack(self.q,SCOPE,1,[("one",1,1)])
        self.assertEqual(self.issue(self.q,1),[m("two",1)])

    def test_later_conflict_preserves_detail_and_quarantines_dependencies(self):
        self.ready()
        self.q.enqueue(1,m("first"))
        self.q.enqueue(1,m("failed"))
        self.issue(self.q,1)
        self.q.enqueue(1,m("later",2))
        self.conflict(self.q,SCOPE,1,"failed","r",1,0)
        self.reopen()
        self.assertEqual(self.q.conflict_details(1),[("failed","r",1,0)])
        self.assertEqual(self.q.statuses(),[("first",1,"quarantined"),("failed",1,"conflict"),("later",1,"quarantined")])
        self.q.enqueue(1,m("new"))
        self.assertEqual(self.issue(self.q,1),[])
        with self.assertRaises(ValueError):self.q.resolve(1,"first",m("premature"))
        self.q.resolve(1,"failed",m("reviewed"))
        self.assertEqual(self.issue(self.q,1),[m("reviewed")])
        self.assertEqual(self.q.conflict_details(1),[("failed","r",1,0)])

    def test_invalid_conflict_diagnostics_leave_dispatch_unchanged(self):
        self.ready();self.q.enqueue(1,m("first"));self.q.enqueue(1,m("second"))
        batch=self.issue(self.q,1)
        for args in (("missing","r",1,0),("second","other",1,0),("second","r",0,0),("second","r",1,2),("second","r",2,0),("first","r",1,0)):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):self.conflict(self.q,SCOPE,1,*args)
                self.assertEqual(self.issue(self.q,1),batch)
                self.assertEqual(self.q.conflict_details(1),[])
        self.conflict(self.q,SCOPE,1,"second","r",1,0)
        self.assertEqual(self.issue(self.q,1),[])

    def test_v3_migration_preserves_outstanding_dispatch(self):
        self.ready();self.q.enqueue(1,m("first"));self.issue(self.q,1)
        self.q.enqueue(1,m("later",1))
        with self.q.tx():
            for table in ("applied","dispatch_attempt","conflict_detail"):
                self.q.db.execute("DROP TABLE "+table)
            self.q.db.execute("UPDATE meta SET version=3")
        self.reopen()
        self.assertEqual(self.issue(self.q,1),[m("first")])
        self.assertEqual(self.q.conflict_details(1),[])
        self.ack(self.q,SCOPE,1,[("first",1,1)])
        self.assertEqual(self.issue(self.q,1),[m("later",1)])

    def test_dispatch_owner_excludes_other_connection_until_release(self):
        self.ready();self.q.enqueue(1,m())
        batch=self.issue(self.q,1)
        other=Queue(self.path,SCOPE,1)
        try:
            for attempt in (other.claim_dispatch,lambda:self.issue(other,1),
                            lambda:self.ack(other,SCOPE,1,[("one",1,1)]),
                            lambda:self.conflict(other,SCOPE,1,"one","r",1,1),
                            lambda:other.resolve(1,"one",m("replacement"))):
                with self.assertRaises(PermissionError):attempt()
            self.q.release_dispatch()
            other.claim_dispatch()
            with self.assertRaises(PermissionError):self.ack(self.q,SCOPE,1,[("one",1,1)])
            self.assertEqual(self.issue(other,1),batch)
            self.ack(other,SCOPE,1,[("one",1,1)])
            self.assertEqual(self.issue(other,1),[])
        finally:
            other.close()
        self.q.claim_dispatch()

    def test_dispatch_process_exit_preserves_frozen_batch_and_releases_lock(self):
        self.ready();self.q.enqueue(1,m())
        self.q.release_dispatch()
        code="""import os,sys
sys.path.insert(0,sys.argv[2])
from queue_store import Queue
q=Queue(sys.argv[1],("fixture-instance","account","device","browser","default","settings"),1)
q.claim_dispatch()
assert q.issue_attempt(1)[1][0]["id"]=="one"
os._exit(17)
"""
        # A distinct process acquires and freezes the original batch, then
        # terminates without releasing its ownership or closing SQLite.
        p=subprocess.run([sys.executable,"-c",code,str(self.path),str(Path(__file__).resolve().parent)],check=False,timeout=10)
        self.assertEqual(p.returncode,17)
        self.q.enqueue(1,m("two",1))
        self.q.claim_dispatch()
        self.assertEqual(self.issue(self.q,1),[m()])
        self.ack(self.q,SCOPE,1,[("one",1,1)])
        self.assertEqual(self.issue(self.q,1),[m("two",1)])

    def test_dispatch_lock_denies_separate_process_while_held(self):
        code="""import sys
sys.path.insert(0,sys.argv[2])
from queue_store import Queue
q=Queue(sys.argv[1],("fixture-instance","account","device","browser","default","settings"),1)
try:
    q.claim_dispatch()
except PermissionError:
    sys.exit(23)
finally:
    q.close()
sys.exit(0)
"""
        args=[sys.executable,"-c",code,str(self.path),str(Path(__file__).resolve().parent)]
        self.assertEqual(subprocess.run(args,timeout=10).returncode,23)
        self.q.release_dispatch()
        self.assertEqual(subprocess.run(args,timeout=10).returncode,0)
        self.q.claim_dispatch()

    def test_dispatch_lock_alias_refused_without_target_mutation(self):
        self.q.release_dispatch()
        lock=Path(str(self.path)+"-dispatch-lock")
        lock.unlink()
        target=self.path.parent/"sentinel"
        target.write_bytes(b"synthetic sentinel")
        target.chmod(0o600)
        for create in (lambda:lock.symlink_to(target),lambda:os.link(target,lock)):
            create()
            try:
                with self.assertRaises(PermissionError):self.q.claim_dispatch()
                self.assertEqual(target.read_bytes(),b"synthetic sentinel")
            finally:
                lock.unlink()
        self.q.claim_dispatch()
        self.assertEqual(lock.stat().st_mode&0o777,0o600)

    def test_delayed_ack_and_conflict_after_retry_rejected(self):
        self.ready();self.q.enqueue(1,m())
        old,batch=self.q.issue_attempt(1)
        new,retry=self.q.issue_attempt(1)
        self.assertNotEqual(old,new);self.assertEqual(batch,retry)
        for token in (old,None,"x"*64):
            with self.assertRaises(ValueError):self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=token)
            with self.assertRaises(ValueError):self.q.mark_conflict(SCOPE,1,"one","r",1,1,attempt=token)
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])
        self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=new)
        self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=new)
        with self.assertRaises(ValueError):self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=old)

    def test_replacement_owner_cannot_accept_previous_attempt(self):
        self.ready();self.q.enqueue(1,m())
        old,batch=self.q.issue_attempt(1)
        self.q.release_dispatch();self.q.claim_dispatch()
        with self.assertRaises(ValueError):self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=old)
        new,retry=self.q.issue_attempt(1)
        self.assertNotEqual(old,new);self.assertEqual(batch,retry)
        with self.assertRaises(ValueError):self.q.mark_conflict(SCOPE,1,"one","r",1,1,attempt=old)
        self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=new)

    def test_bootstrap_invalidates_attempt_but_preserves_batch(self):
        self.ready();self.q.enqueue(1,m())
        old,batch=self.q.issue_attempt(1)
        self.ready()
        with self.assertRaises(ValueError):self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=old)
        new,retry=self.q.issue_attempt(1)
        self.assertNotEqual(old,new);self.assertEqual(batch,retry)
        self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=new)

    def test_v4_migration_retains_batch_without_prior_attempt_authority(self):
        self.ready();self.q.enqueue(1,m())
        old,batch=self.q.issue_attempt(1)
        self.q.enqueue(1,m("later",1))
        with self.q.tx():
            self.q.db.execute("DROP TABLE applied")
            self.q.db.execute("DROP TABLE dispatch_attempt")
            self.q.db.execute("UPDATE meta SET version=4")
        self.reopen()
        with self.assertRaises(ValueError):self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=old)
        new,retry=self.q.issue_attempt(1)
        self.assertEqual(batch,retry)
        self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=new)
        self.assertEqual(self.q.issue_attempt(1)[1],[m("later",1)])

    def test_missing_existing_table_refuses_open_without_repair(self):
        import sqlite3
        self.ready();self.q.enqueue(1,m())
        self.q.issue_attempt(1);self.q.close()
        for table in ("meta","queue","checkpoint","replica","staging","dispatch","conflict_detail","dispatch_attempt","applied"):
            copy=self.path.parent/("missing-"+table+".sqlite")
            copy.write_bytes(self.path.read_bytes());copy.chmod(0o600)
            with closing(sqlite3.connect(copy)) as db, db:db.execute("DROP TABLE "+table)
            before=copy.read_bytes()
            with self.subTest(table=table):
                with self.assertRaises((ValueError,sqlite3.DatabaseError)):Queue(copy,SCOPE,1)
                self.assertEqual(copy.read_bytes(),before)
        self.q=Queue(self.path,SCOPE,1);self.q.claim_dispatch()
        self.assertEqual(self.q.issue_attempt(1)[1],[m()])

    def test_missing_checkpoint_or_meta_row_refuses_open(self):
        import sqlite3
        self.ready();self.q.enqueue(1,m());self.q.close()
        for table in ("meta","checkpoint","applied"):
            copy=self.path.parent/(table+"-row.sqlite")
            copy.write_bytes(self.path.read_bytes());copy.chmod(0o600)
            with closing(sqlite3.connect(copy)) as db, db:db.execute("DELETE FROM "+table)
            before=copy.read_bytes()
            with self.subTest(table=table):
                with self.assertRaises(ValueError):Queue(copy,SCOPE,1)
                self.assertEqual(copy.read_bytes(),before)
        self.q=Queue(self.path,SCOPE,1);self.q.claim_dispatch()

    def test_existing_empty_file_is_not_a_new_queue(self):
        empty=self.path.parent/"empty.sqlite"
        empty.touch(mode=0o600)
        with self.assertRaises(ValueError):Queue(empty,SCOPE,1)
        self.assertEqual(empty.read_bytes(),b"")

    def test_lost_dispatch_boundary_rejected_before_reissue_or_reopen(self):
        self.ready();self.q.enqueue(1,m())
        old,batch=self.q.issue_attempt(1)
        with self.q.tx():self.q.db.execute("DELETE FROM dispatch")
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):self.q.issue_attempt(1)
        with self.assertRaises(ValueError):self.q.acknowledge(SCOPE,1,[("one",1,1)],attempt=old)
        with self.assertRaises(ValueError):Queue(self.path,SCOPE,2)
        with self.assertRaises(ValueError):self.q.advance(2)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])

    def test_missing_applied_record_refuses_dispatch_and_reopen(self):
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1)],1,False)
        self.q.acknowledge_bootstrap(SCOPE,1,1)
        self.q.enqueue(1,m("later",1))
        with self.q.tx():self.q.db.execute("DELETE FROM replica")
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):self.q.issue_attempt(1)
        with self.assertRaises(ValueError):Queue(self.path,SCOPE,1)
        with self.assertRaises(ValueError):self.q.replica_snapshot(1)
        with self.assertRaises(ValueError):self.q.begin_bootstrap(1)
        self.assertEqual(self.path.read_bytes(),before)

    def test_unexpected_schema_trigger_refused_before_update(self):
        self.ready();self.q.enqueue(1,m())
        with self.q.tx():
            self.q.db.execute("CREATE TRIGGER unexpected AFTER UPDATE ON meta BEGIN DELETE FROM queue; END")
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):Queue(self.path,SCOPE,2)
        with self.assertRaises(ValueError):self.q.advance(2)
        with self.assertRaises(ValueError):self.q.enqueue(1,m("later"))
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])

    def test_unexpected_wal_mode_is_not_silently_changed(self):
        import sqlite3
        self.q.close()
        db=sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(),("wal",))
        finally:
            db.close()
        with self.assertRaises(ValueError):Queue(self.path,SCOPE,1)
        db=sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(),("wal",))
            db.execute("PRAGMA journal_mode=DELETE")
        finally:
            db.close()
        self.q=Queue(self.path,SCOPE,1);self.q.claim_dispatch()

    def _receipt_bounds_fixture(self):
        self.ready()
        self.q.enqueue(1,m())
        self.q.enqueue(1,m("two",base=2,record="other"))
        token,_=self.q.issue_attempt(1)
        return token

    def _assert_invalid_receipts_preserve_batch(self,receipts):
        token=self._receipt_bounds_fixture()
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.q.acknowledge(SCOPE,1,receipts,attempt=token)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(self.q.db.in_transaction)
        self.assertEqual(self.q.statuses(),[("one",1,"pending"),("two",1,"pending")])
        self.q.acknowledge(SCOPE,1,[("one",MAX_POSITION,1),("two",3,3)],attempt=token)
        self.assertEqual(self.q.statuses(),[("one",1,"acked"),("two",1,"acked")])

    def test_receipt_cursor_above_reference_history_refused(self):
        self._assert_invalid_receipts_preserve_batch([("one",MAX_POSITION+1,1),("two",4,3)])

    def test_receipt_revision_above_cursor_refused(self):
        self._assert_invalid_receipts_preserve_batch([("one",2,1),("two",1,3)])

    def test_receipt_replay_may_be_out_of_cursor_order(self):
        token=self._receipt_bounds_fixture()
        # A replay may follow a newer receipt in the same returned batch.
        valid=[("one",MAX_POSITION,1),("two",3,3)]
        self.q.acknowledge(SCOPE,1,valid,attempt=token)
        self.q.acknowledge(SCOPE,1,valid,attempt=token)
        self.assertEqual(self.q.statuses(),[("one",1,"acked"),("two",1,"acked")])


    def test_corrupt_replica_rows_refuse_reopen_and_dispatch(self):
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1)],1,False)
        self.q.acknowledge_bootstrap(SCOPE,1,1)
        self.q.enqueue(1,m("later",1))
        for record,payload,deleted in (
            ("r","text",0),("r",b"",0),("r",None,0),
            ("r",b"x",1),("r",b"x"*(MAX_PAYLOAD+1),0),
            ("bad record",b"x",0),("r\x00hidden",b"x",0),
        ):
            with self.subTest(record=record,kind=type(payload).__name__,deleted=deleted):
                self.q.db.execute("UPDATE replica SET record=?,payload=?,deleted=?",(record,payload,deleted))
                before=self.path.read_bytes()
                try:
                    for operation in (lambda:self.q.replica_snapshot(1),
                                      lambda:self.q.issue_attempt(1),
                                      lambda:self.q.continuity_snapshot(SCOPE,1),
                                      lambda:self.q.advance(2)):
                        with self.assertRaises(ValueError):
                            operation()
                        self.assertEqual(self.path.read_bytes(),before)
                        self.assertFalse(self.q.db.in_transaction)
                    with self.assertRaises(ValueError):
                        with closing(Queue(self.path,SCOPE,1)):
                            pass
                    self.assertEqual(self.path.read_bytes(),before)
                finally:
                    self.q.db.execute("UPDATE replica SET record='r',payload=x'01',deleted=0")
        self.assertEqual(self.q.replica_snapshot(1),(1,[("r",1,b"\x01",0)]))
        self.assertEqual(self.q.issue_attempt(1)[1],[m("later",1)])

    def test_corrupt_staging_cannot_be_published(self):
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1)],1,True)
        self.q.db.execute("UPDATE staging SET payload=NULL")
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.q.apply_page(SCOPE,1,1,[],1,False)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(self.q.db.in_transaction)
        self.assertEqual(self.q.db.execute("SELECT count(*) FROM replica").fetchone(),(0,))

    def test_replica_aggregate_budget_checked_before_snapshot(self):
        self.ready()
        events=[self.event(i,1,record=f"record{i}") for i in range(1,130)]
        self.q.apply_delta(SCOPE,1,0,events[:100],100,True)
        self.q.apply_delta(SCOPE,1,100,events[100:],129,False)
        self.q.db.execute("UPDATE replica SET payload=zeroblob(?)",(MAX_PAYLOAD,))
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.q.replica_snapshot(1)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(self.q.db.in_transaction)

    def test_exact_replica_budget_and_hidden_previous_snapshot(self):
        self.ready()
        count=MAX_BYTES//MAX_PAYLOAD
        payload="ab"*MAX_PAYLOAD
        events=[self.event(i,1,record=f"record{i}",payload=payload) for i in range(1,count+1)]
        self.q.apply_delta(SCOPE,1,0,events[:100],100,True)
        self.q.apply_delta(SCOPE,1,100,events[100:],count,False)
        position,rows=self.q.replica_snapshot(1)
        self.assertEqual(position,count)
        self.assertEqual(sum(len(row[2]) for row in rows),MAX_BYTES)
        self.q.begin_bootstrap(1)
        self.reopen()
        with self.assertRaises(ValueError):
            self.q.replica_snapshot(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1,payload=None,op="delete")],1,False)
        self.assertEqual(self.q.replica_snapshot(1),(1,[("r",1,None,1)]))

    def test_inactive_stage_must_not_be_ignored(self):
        self.ready()
        self.q.db.execute("INSERT INTO staging VALUES('unexpected',1,x'01',0)")
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.q.continuity_snapshot(SCOPE,1)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(self.q.db.in_transaction)

    # The server forgets replaced versions, so positions and revisions can skip.
    def test_long_absent_device_skips_forgotten_versions(self):
        self.ready()
        self.q.apply_delta(SCOPE,1,0,[self.event(1,1),self.event(2,1,record="gone")],2,False)
        self.q.enqueue(1,m("mine",record="new"))
        # 5,000 changes later only three records and their newest versions exist.
        self.q.apply_delta(SCOPE,1,2,[self.event(9,2,record="gone",payload=None,op="delete")],9,True)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1)[0],9)
        self.q.apply_delta(SCOPE,1,9,[self.event(4000,90,record="late"),self.event(5000,4908,payload="beef")],5000,False)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(5000,[
            ("gone",2,None,1),("late",90,b"\x01",0),("r",4908,b"\xbe\xef",0)]))
        self.q.apply_delta(SCOPE,1,5000,[],5000,False)
        self.assertEqual(self.issue(self.q,1),[m("mine",record="new")])

    def test_interrupted_bootstrap_meets_newer_versions(self):
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,[self.event(1,1),self.event(4,2,record="other")],4,True)
        self.reopen()
        self.q.apply_page(SCOPE,1,4,[self.event(7,5,payload="ff")],7,False)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(7,[("other",2,b"\x01",0),("r",5,b"\xff",0)]))

    def test_left_out_record_is_noticed_and_changes_nothing(self):
        # Three changes, but the page shows records that account for only two.
        short=[self.event(1,1),self.event(3,1,record="other")]
        self.q.begin_bootstrap(1)
        with self.assertRaises(ValueError):self.q.apply_page(SCOPE,1,0,short,3,False)
        with self.assertRaises(ValueError):self.q.apply_page(SCOPE,1,0,[],3,False)
        self.assertEqual(self.q.db.execute("SELECT count(*) FROM staging").fetchone(),(0,))
        self.q.apply_page(SCOPE,1,0,short,3,True)
        with self.assertRaises(ValueError):self.q.apply_page(SCOPE,1,3,[],3,False)
        with self.assertRaises(ValueError):self.q.replica_snapshot(1)
        self.ready()
        with self.assertRaises(ValueError):self.q.apply_delta(SCOPE,1,0,short,3,False)
        self.assertEqual(self.q.replica_snapshot(1),(0,[]))
        self.q.apply_delta(SCOPE,1,0,short,3,True)
        with self.assertRaises(ValueError):self.q.apply_delta(SCOPE,1,3,[],3,False)
        self.assertEqual(self.q.replica_snapshot(1)[0],3)

    def test_impossible_positions_and_revisions_refused(self):
        self.ready()
        e=self.event
        for events,position,more in (
            ([e(2,1),e(1,1,record="b")],1,True),       # goes back
            ([e(2,1),e(2,1,record="b")],2,False),      # one position twice
            ([e(3,2),e(5,2)],5,True),                  # a version that is not newer
            ([e(3,3),e(5,2)],5,True),                  # an older version
            ([e(2,3)],2,True),                         # more versions than positions
            ([e(2,3),e(5,1,record="b")],5,True),       # even if the page makes up for it
            ([e(3,3),e(4,2,record="b")],4,True),       # more changes than positions
            ([e(3,3)],4,True),([e(3,3)],2,False),      # another end than the last event
            ([],0,True),([],1,False),                  # no progress, or out of nowhere
            ([e(MAX_POSITION,1)],MAX_POSITION,True),
            ([e(MAX_POSITION+1,MAX_POSITION+1)],MAX_POSITION+1,False),
        ):
            with self.subTest(events=events,position=position):
                with self.assertRaises(ValueError):self.q.apply_delta(SCOPE,1,0,events,position,more)
                self.assertEqual(self.q.replica_snapshot(1),(0,[]))
        self.q.apply_delta(SCOPE,1,0,[e(MAX_POSITION,MAX_POSITION)],MAX_POSITION,False)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1)[0],MAX_POSITION)

    def test_more_records_than_a_collection_holds_refused(self):
        self.ready()
        for start in range(1,2048,100):
            stop=min(start+100,2049)
            self.q.apply_delta(SCOPE,1,start-1,[self.event(i,1,record=f"r{i}") for i in range(start,stop)],stop-1,True)
        with self.assertRaises(ValueError):
            self.q.apply_delta(SCOPE,1,2048,[self.event(2049,1,record="r2049")],2049,False)
        self.q.apply_delta(SCOPE,1,2048,[self.event(2049,2,record="r1")],2049,False)
        self.assertEqual(len(self.q.replica_snapshot(1)[1]),2048)

    def test_page_beyond_the_size_limit_changes_nothing(self):
        self.ready()
        count=MAX_BYTES//MAX_PAYLOAD;payload="ab"*MAX_PAYLOAD
        events=[self.event(i,1,record=f"r{i}",payload=payload) for i in range(1,count+1)]
        self.q.apply_delta(SCOPE,1,0,events[:100],100,True)
        with self.assertRaises(ValueError):
            self.q.apply_delta(SCOPE,1,100,events[100:]+[self.event(count+1,1,record="more")],count+1,False)
        self.assertEqual(self.q.replica_snapshot(1)[0],100)
        self.q.apply_delta(SCOPE,1,100,events[100:],count,False)

    def test_version_five_file_upgrades_with_its_exact_state(self):
        self.ready()
        self.q.apply_delta(SCOPE,1,0,[self.event(1,1),self.event(2,2),self.event(3,1,record="other")],3,False)
        self.q.enqueue(1,m("mine",2));issued=self.issue(self.q,1)
        with self.q.tx():
            self.q.db.execute("DROP TABLE applied")
            self.q.db.execute("UPDATE meta SET version=5")
        self.reopen()
        self.assertEqual(self.q.db.execute("SELECT version,ready FROM meta").fetchone(),(7,1))
        self.assertEqual(self.q.replica_snapshot(1),(3,[("other",1,b"\x01",0),("r",2,b"\x01",0)]))
        self.assertEqual(self.issue(self.q,1),issued)
        self.q.apply_delta(SCOPE,1,3,[self.event(9,8)],9,False)
        # A version 5 file that lost a record is refused, not upgraded.
        with self.q.tx():
            self.q.db.execute("DROP TABLE applied")
            self.q.db.execute("UPDATE meta SET version=5")
            self.q.db.execute("DELETE FROM replica WHERE record='other'")
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):Queue(self.path,SCOPE,1)
        self.assertEqual(self.path.read_bytes(),before)

    def test_altered_count_of_changes_refused(self):
        self.ready()
        self.q.apply_delta(SCOPE,1,0,[self.event(5,3)],5,True)
        for changes in (0,2,4,6):
            with self.subTest(changes=changes):
                self.q.db.execute("UPDATE applied SET changes=?",(changes,))
                with self.assertRaises(ValueError):self.q.replica_snapshot(1)
                with self.assertRaises(ValueError):Queue(self.path,SCOPE,1)
        # Records and count agree, but no server position allows them.
        self.q.db.execute("UPDATE applied SET changes=6");self.q.db.execute("UPDATE replica SET revision=6")
        with self.assertRaises(ValueError):self.q.replica_snapshot(1)
        self.q.db.execute("UPDATE applied SET changes=3");self.q.db.execute("UPDATE replica SET revision=3")
        self.assertEqual(self.q.replica_snapshot(1),(5,[("r",3,b"\x01",0)]))

class DeletionTests(QueueTests):
    """One request elsewhere deleted the collection. Runs without the inherited tests."""
    def events(self,start,*rows):
        return [dict(cursor=start+n,record=r,revision=v,schema=1,op="put",payload=p) for n,r,v,p in rows]
    def catch_up(self,start,*rows,epoch=1):
        self.q.begin_bootstrap(epoch)
        last=start+(rows[-1][0] if rows else 0)
        self.q.apply_page(SCOPE,epoch,0,self.events(start,*rows),last,False,start)
        return last
    def rows(self,table):
        return self.q.db.execute("SELECT count(*) FROM "+table).fetchone()[0]

    def filled(self):
        """Two records here, one change acknowledged, one conflict, two waiting."""
        self.catch_up(0,(1,"r",1,"c0ffee"),(2,"s",1,"02"))
        self.q.acknowledge_bootstrap(SCOPE,1,2)
        self.q.enqueue(1,m("sent",1,"r","feedface"))
        self.issue(self.q,1)
        self.ack(self.q,SCOPE,1,[("sent",3,2)])
        self.q.enqueue(1,m("stale",0,"s","03"))
        self.issue(self.q,1)
        self.conflict(self.q,SCOPE,1,"stale","s",1,1)
        self.q.resolve(1,"stale",m("fixed",1,"s","04"))
        self.q.enqueue(1,m("later",0,"t","05"))
        self.issue(self.q,1)

    def test_a_deletion_removes_settled_copies_and_sends_nothing(self):
        self.filled()
        # Until the server says so, nothing changes; a delta cannot say it.
        with self.assertRaises(ValueError):self.q.apply_delta(SCOPE,1,2,[],9,False,9)
        self.assertEqual(self.rows("replica"),2)
        self.assertEqual(self.catch_up(9),9)
        self.q.acknowledge_bootstrap(SCOPE,1,9)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(9,[]))
        self.assertEqual(self.q.statuses(),[("fixed",1,"quarantined"),("later",1,"quarantined")])
        self.assertEqual(self.issue(self.q,1),[])
        for table in ("dispatch","dispatch_attempt","conflict_detail","staging"):self.assertEqual(self.rows(table),0)
        self.q.close()
        # Nothing of it is left in the file either.
        content=self.path.read_bytes()
        for gone in (b"\xc0\xff\xee",b"feedface"):self.assertNotIn(gone,content)
        self.reopen()
        # Only a person's explicit decision sends such a change again.
        self.assertTrue(self.q.continuity_snapshot(SCOPE,1)["state"],"review-required")
        self.q.resolve(1,"later",m("again",0,"t","05"))
        self.assertEqual([x["id"] for x in self.issue(self.q,1)],["again"])
        self.ack(self.q,SCOPE,1,[("again",10,1)])
        self.q.apply_delta(SCOPE,1,9,self.events(9,(1,"t",1,"05")),10,False,9)
        self.assertEqual(self.q.replica_snapshot(1),(10,[("t",1,b"\x05",0)]))

    def test_the_same_deletion_is_learned_only_once(self):
        self.filled()
        self.catch_up(9)
        self.q.acknowledge_bootstrap(SCOPE,1,9)
        self.q.enqueue(1,m("new",0,"u"))
        for epoch in (1,2):
            if epoch==2:
                self.q.advance(2)
                self.q.enqueue(2,m("newer",0,"u"))
            self.catch_up(9,(1,"x",1,"01"),(3,"y",2,"02"),epoch=epoch)
            self.q.acknowledge_bootstrap(SCOPE,epoch,12)
            self.assertEqual([x["id"] for x in self.issue(self.q,epoch)],[["new"],["newer"]][epoch-1])

    def test_a_device_that_was_away_or_is_new_learns_it_too(self):
        self.filled()
        # The old copy goes with the first page, not with the last.
        self.q.begin_bootstrap(1)
        self.q.apply_page(SCOPE,1,0,self.events(5,(1,"x",1,"01")),6,True,5)
        self.assertEqual((self.rows("replica"),self.rows("staging")),(0,1))
        self.reopen(5)
        self.q.enqueue(5,m("offline",0,"u"))
        self.catch_up(9,(1,"x",1,"01"),epoch=5)
        self.q.acknowledge_bootstrap(SCOPE,5,10)
        self.assertEqual(self.issue(self.q,5),[])
        self.assertEqual({s for _,_,s in self.q.statuses()},{"quarantined"})
        self.assertEqual(self.q.replica_snapshot(5),(10,[("x",1,b"\x01",0)]))

    def test_pages_that_do_not_fit_the_deletion_change_nothing(self):
        self.filled()
        self.catch_up(9,(1,"x",1,"01"))
        self.q.begin_bootstrap(1)
        before=list(self.q.db.iterdump())
        one=self.events(9,(1,"x",1,"01"))
        for start,events,last,more in ((8,one,10,False),(0,[],0,False),(0,one,10,False),   # an undone deletion
                (11,one,10,False),(-1,one,10,False),(True,one,10,False),(9,[],10,False),
                (9,self.events(9,(0,"x",1,"01")),9,False),        # content from before
                (9,self.events(9,(1,"x",2,"01")),10,False),       # more versions than positions
                (9,self.events(9,(2,"x",1,"01")),11,False)):      # something is missing
            with self.subTest(start=start,last=last),self.assertRaises(ValueError):
                self.q.apply_page(SCOPE,1,0,events,last,more,start)
            self.assertEqual(list(self.q.db.iterdump()),before)
        # Deleted again between two pages: start over.
        self.q.apply_page(SCOPE,1,0,one,10,True,9)
        with self.assertRaises(ValueError):self.q.apply_page(SCOPE,1,10,[],12,False,12)
        for start in (0,10):
            with self.assertRaises(ValueError):self.q.apply_page(SCOPE,1,10,[],10,False,start)
        self.assertEqual(self.catch_up(12),12)
        self.q.acknowledge_bootstrap(SCOPE,1,12)
        for start in (0,11,13):
            with self.assertRaises(ValueError):self.q.apply_delta(SCOPE,1,12,self.events(12,(1,"x",1,"01")),13,True,start)
        self.q.apply_delta(SCOPE,1,12,self.events(12,(1,"x",1,"01")),13,True,12)

    def test_damaged_or_older_files(self):
        self.catch_up(0,(1,"r",1,"01"))
        self.q.acknowledge_bootstrap(SCOPE,1,1)
        with self.q.tx():
            self.q.db.execute("ALTER TABLE applied DROP COLUMN start")
            self.q.db.execute("UPDATE meta SET version=6")
        self.reopen()
        self.assertEqual(self.q.db.execute("SELECT version,ready FROM meta").fetchone(),(7,1))
        self.assertEqual(self.q.db.execute("SELECT changes,start FROM applied").fetchone(),(1,0))
        self.catch_up(9,(1,"r",1,"01"))
        for bad in (10,11,2**52):
            self.q.db.execute("UPDATE applied SET start=?",(bad,))
            with self.subTest(bad=bad),self.assertRaises(ValueError):self.q.replica_snapshot(1)
        self.q.db.execute("UPDATE applied SET start=9")
        self.assertEqual(self.q.replica_snapshot(1)[0],10)

    def test_conflicts_of_often_changed_records(self):
        self.ready()
        self.q.enqueue(1,m("x",4000))
        self.issue(self.q,1)
        self.conflict(self.q,SCOPE,1,"x","r",5000,5000)
        self.assertEqual(self.q.conflict_details(1),[("x","r",5000,5000)])
# Inherited tests already ran above.
for name in dir(QueueTests):
    if name.startswith("test_"):setattr(DeletionTests,name,None)

if __name__=="__main__":unittest.main()
