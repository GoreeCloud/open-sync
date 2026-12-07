import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from queue_store import Queue, MAX_ITEMS

SCOPE=("account","device","browser","default","settings")
def m(mid="one",base=0,record="r",payload="01"):
    return dict(id=mid,record=record,base=base,schema=1,op="put",payload=payload)

class QueueTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/"queue.sqlite"
        self.q=Queue(self.path,SCOPE,1)
    def tearDown(self):
        self.q.close()
        self.temp.cleanup()
    def reopen(self,epoch=1):
        self.q.close()
        self.q=Queue(self.path,SCOPE,epoch)
    def ready(self):
        self.q.acknowledge_bootstrap(1)
    def test_reopen_and_retry(self):
        self.q.enqueue(1,m());self.ready()
        self.reopen()
        self.assertEqual(self.q.next_batch(1),[m()])
        self.assertFalse(self.q.enqueue(1,m()))
        with self.assertRaises(ValueError):self.q.enqueue(1,m(payload="02"))
        self.assertEqual(self.q.next_batch(1),[m()])
    def test_scope_and_permission(self):
        with self.assertRaises(ValueError):Queue(self.path,("other",*SCOPE[1:]),1)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):Queue(self.path,SCOPE,1)
        self.path.chmod(0o600)
    def test_recovery_quarantine_persists(self):
        self.q.enqueue(1,m());self.ready();self.reopen(2)
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined")])
        with self.assertRaises(ValueError):self.q.next_batch(2)
        with self.assertRaises(ValueError):self.q.enqueue(1,m("old"))
        self.q.acknowledge_bootstrap(2)
        self.assertEqual(self.q.next_batch(2),[])
        self.reopen(2)
        with self.assertRaises(ValueError):Queue(self.path,SCOPE,1)
    def test_ack_and_replay(self):
        self.q.enqueue(1,m());self.ready()
        ack=[("one",1,1)]
        self.q.acknowledge(1,ack);self.reopen()
        self.q.acknowledge(1,ack)
        self.assertEqual(self.q.next_batch(1),[])
        with self.assertRaises(ValueError):self.q.acknowledge(1,[("one",2,1)])
    def test_atomic_invalid_ack(self):
        self.q.enqueue(1,m());self.q.enqueue(1,m("two",1));self.ready()
        with self.assertRaises(ValueError):self.q.acknowledge(1,[("one",1,1),("wrong",2,2)])
        self.assertEqual(self.q.next_batch(1),[m(),m("two",1)])
        self.q.acknowledge(1,[("one",1,1),("two",2,2)])
        self.assertEqual(self.q.next_batch(1),[])
    def test_conflict_blocks_and_explicit_review(self):
        self.q.enqueue(1,m());self.q.enqueue(1,m("two",1));self.ready()
        self.q.mark_conflict(1,"one");self.reopen()
        self.assertEqual(self.q.next_batch(1),[])
        with self.assertRaises(ValueError):self.q.resolve(1,"one",m("one",3))
        with self.assertRaises(ValueError):self.q.resolve(1,"one",m("new",3,record="other"))
        self.q.resolve(1,"one",m("new",3))
        self.assertEqual(self.q.statuses(),[("one",1,"superseded"),("two",1,"quarantined"),("new",1,"pending")])
        self.assertEqual(self.q.next_batch(1),[m("new",3)])
    def test_recovery_rebase_requires_new_id(self):
        self.q.enqueue(1,m());self.q.advance(2)
        with self.assertRaises(ValueError):self.q.resolve(2,"one",m("new",3))
        self.q.acknowledge_bootstrap(2)
        self.q.resolve(2,"one",m("new",3));self.reopen(2)
        self.assertEqual(self.q.next_batch(2),[m("new",3)])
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
        self.assertEqual(self.q.next_batch(1),[m()])
    def test_second_connection_epoch_observed(self):
        self.q.enqueue(1,m());self.ready()
        other=Queue(self.path,SCOPE,2);other.close()
        with self.assertRaises(ValueError):self.q.next_batch(1)
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined")])

    def test_receipt_revision_and_cursor_validation(self):
        self.q.enqueue(1,m());self.q.enqueue(1,m("two",1));self.ready()
        with self.assertRaises(ValueError):self.q.acknowledge(1,[("one",1,2)])
        with self.assertRaises(ValueError):self.q.acknowledge(1,[("one",1,1),("two",1,2)])
        self.q.acknowledge(1,[("one",1,1)])
        with self.assertRaises(ValueError):self.q.acknowledge(1,[("two",1,2)])
        self.assertEqual(self.q.next_batch(1),[m("two",1)])
    def test_stale_ack_and_invalid_epoch(self):
        self.q.enqueue(1,m());self.ready()
        with self.assertRaises(ValueError):self.q.next_batch(True)
        self.q.advance(2);self.q.acknowledge_bootstrap(2)
        with self.assertRaises(ValueError):self.q.acknowledge(1,[("one",1,1)])
        self.assertEqual(self.q.statuses(),[("one",1,"quarantined")])

if __name__=="__main__":unittest.main()
