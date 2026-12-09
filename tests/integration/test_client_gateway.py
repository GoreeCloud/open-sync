"""Cross-language synthetic integration tests. No sockets, credentials or real data."""
import pathlib
import select
import subprocess
import tempfile
import unittest
import sys

ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"storage"/"sqlite"))
from queue_store import Queue

def m(mid,base=0,record="r",payload="01",op="put"):
    return dict(id=mid,record=record,base=base,schema=1,op=op,payload=payload)

class AttemptBatch(list):
    def __init__(self,token,batch):
        super().__init__(batch)
        self.attempt=token

class AttemptReceipts(list):
    def __init__(self,token,receipts):
        super().__init__(receipts)
        self.attempt=token
    def __getitem__(self,index):
        result=super().__getitem__(index)
        return AttemptReceipts(self.attempt,result) if isinstance(index,slice) else result

class AttemptError(str):
    def __new__(cls,token,value):
        obj=super().__new__(cls,value)
        obj.attempt=token
        return obj

class Integration(unittest.TestCase):
    def fixture_args(self):
        return []

    def account(self):
        return "account"

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=pathlib.Path(self.temp.name)/"queue.sqlite"
        self.scope=("fixture-instance",self.account(),"d1","browser","default","settings")
        self.q=Queue(self.path,self.scope,1)
        self.q.claim_dispatch()
        self.proc=subprocess.Popen([str(ROOT/"target"/"debug"/"examples"/"sync_fixture"),*self.fixture_args()],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
        self.assertEqual(self.call("recover 1"),"ok")
    def tearDown(self):
        self.q.close()
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.proc.stdout.close()
        self.temp.cleanup()
    def call(self,cmd):
        self.proc.stdin.write(cmd+"\n")
        self.proc.stdin.flush()
        if not select.select([self.proc.stdout],[],[],25)[0]:
            self.fail("fixture response timeout")
        response=self.proc.stdout.readline().strip()
        self.assertTrue(response,"fixture exited")
        return response
    def bootstrap(self,epoch=1):
        self.q.begin_bootstrap(epoch)
        after=0
        mode="start"
        while True:
            result=self.call("page d1 "+mode)
            self.assertTrue(result.startswith("ok "),result)
            parts=result.split()
            position,more=int(parts[1]),bool(int(parts[2]))
            events=[]
            for i in range(3,len(parts),6):
                cursor,record,revision,schema,op,payload=parts[i:i+6]
                events.append(dict(cursor=int(cursor),record=record,revision=int(revision),schema=int(schema),op=op,payload=None if op=="delete" else payload))
            self.q.apply_page(self.scope,epoch,after,events,position,more)
            after=position
            if not more:
                break
            mode="next"
        # Reopen the actual SQLite database before acknowledging to the gateway.
        self.reopen(epoch)
        self.assertEqual(self.q.replica_snapshot(epoch)[0],after)
        self.assertEqual(self.call("ack d1"),"ok")
        self.q.acknowledge_bootstrap(self.scope,epoch,after)
        return after,after
    def issue(self,epoch,limit=32):
        token,batch=self.q.issue_attempt(epoch,limit)
        return AttemptBatch(token,batch)
    def ack(self,scope,epoch,receipts):
        self.q.acknowledge(scope,epoch,receipts,attempt=getattr(receipts,"attempt",None))
    def send(self,mutations,epoch=1,device="d1"):
        cmd=["push",device,str(epoch)]
        for v in mutations:
            cmd.extend([v["id"],v["record"],str(v["base"]),v["op"],v["payload"] if v["payload"] is not None else "-"])
        token=getattr(mutations,"attempt",None)
        if token is not None:cmd=["attempt",token,*cmd]
        result=self.call(" ".join(cmd))
        if token is not None:
            envelope,echo,result=result.split(" ",2)
            self.assertEqual((envelope,echo),("attempt",token))
        if result.startswith("err "):
            return AttemptError(token,result)
        self.assertTrue(result.startswith("ok "))
        vals=result.split()[1:]
        self.assertEqual(len(vals),len(mutations))
        return AttemptReceipts(token,[(v["id"],*map(int,r.split(":"))) for v,r in zip(mutations,vals)])
    def record_conflict(self,result,epoch=1):
        parts=result.split()
        self.assertEqual(parts[:2],["err","Conflict"])
        self.assertEqual(len(parts),6)
        _,_,mid,record,staged,committed=parts
        self.q.mark_conflict(self.scope,epoch,mid,record,int(staged),int(committed),attempt=result.attempt)
    def reopen(self,epoch=1):
        self.q.close()
        self.q=Queue(self.path,self.scope,epoch)
        self.q.claim_dispatch()
    def test_lost_ack_retry_and_reopen(self):
        self.q.enqueue(1,m("one"))
        self.assertIn("BootstrapRequired",self.send([m("one")]))
        self.assertEqual(self.bootstrap(),(0,0))
        batch=self.issue(1)
        first=self.send(batch)
        self.assertEqual(first,[("one",1,1)])
        self.reopen()
        second=self.send(self.issue(1))
        self.assertEqual(first,second)
        self.ack(self.scope,1,second)
        self.ack(self.scope,1,second)
        self.assertEqual(self.issue(1),[])
        self.assertEqual(self.call("bootstrap d2"),"ok 1 1")
    def test_epoch_quarantine_and_inflight_rejection(self):
        self.bootstrap()
        self.q.enqueue(1,m("old"))
        in_flight=self.issue(1)
        self.assertEqual(self.call("recover 2"),"ok")
        self.reopen(2)
        self.assertEqual(self.q.statuses(),[("old",1,"quarantined")])
        self.bootstrap(2)
        self.assertIn("StaleBatch",self.send(in_flight,1))
        self.assertEqual(self.issue(2),[])
        self.q.resolve(2,"old",m("reviewed"))
        ack=self.send(self.issue(2),2)
        self.assertEqual(ack,[("reviewed",1,1)])
        self.ack(self.scope,2,ack)
        self.assertEqual(self.issue(2),[])
    def test_conflict_and_explicit_rebase(self):
        self.bootstrap()
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.assertEqual(self.send([m("remote")],device="d2"),[("remote",1,1)])
        self.q.enqueue(1,m("local"))
        self.q.enqueue(1,m("dependent",1))
        result=self.send(self.issue(1))
        self.assertIn("Conflict",result)
        self.record_conflict(result)
        self.reopen()
        self.assertEqual(self.issue(1),[])
        self.q.resolve(1,"local",m("reviewed",1))
        ack=self.send(self.issue(1))
        self.assertEqual(ack,[("reviewed",2,2)])
        self.ack(self.scope,1,ack)
        self.assertEqual(self.q.statuses(),[("local",1,"superseded"),("dependent",1,"quarantined"),("reviewed",1,"acked")])
    def test_atomic_batch_and_tombstone(self):
        self.bootstrap()
        self.q.enqueue(1,m("put"))
        self.q.enqueue(1,m("bad",0))
        batch=self.issue(1)
        self.assertEqual(len(batch),2)
        result=self.send(batch)
        self.assertIn("Conflict",result)
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.record_conflict(result)
        self.reopen()
        self.assertEqual(self.q.conflict_details(1),[("bad","r",1,0)])
        self.assertEqual(self.q.statuses(),[("put",1,"quarantined"),("bad",1,"conflict")])
        self.q.resolve(1,"bad",m("reviewed"))
        self.ack(self.scope,1,self.send(self.issue(1)))
        self.q.resolve(1,"put",m("delete",1,payload=None,op="delete"))
        ack=self.send(self.issue(1))
        self.assertEqual(ack,[("delete",2,2)])
        self.ack(self.scope,1,ack)
        self.assertIn("Conflict",self.send([m("stale",1)],device="d2"))
    def test_revoked_device_keeps_pending(self):
        self.bootstrap()
        self.q.enqueue(1,m("one"))
        self.assertEqual(self.call("revoke d1"),"ok")
        self.assertIn("Denied",self.send(self.issue(1)))
        self.reopen()
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])

    def test_real_download_applies_payloads_and_tombstones(self):
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.assertEqual(self.send([m("one",payload="aabb"),m("two",record="keep",payload="ff"),m("three",1,payload=None,op="delete")],device="d2"),[("one",1,1),("two",2,1),("three",3,2)])
        self.assertEqual(self.bootstrap(),(3,3))
        self.assertEqual(self.q.replica_snapshot(1),(3,[("keep",1,b"\xff",0),("r",2,None,1)]))
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(3,[("keep",1,b"\xff",0),("r",2,None,1)]))

    def test_rebootstrap_closes_server_and_local_write_gates(self):
        self.bootstrap()
        self.q.enqueue(1,m("pending"))
        batch=self.issue(1)
        self.q.begin_bootstrap(1)
        self.assertEqual(self.call("page d1 start"),"ok 0 0")
        self.assertIn("BootstrapRequired",self.send(batch))
        with self.assertRaises(ValueError):self.issue(1)
        self.q.apply_page(self.scope,1,0,[],0,False)
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(0,[]))
        self.assertIn("BootstrapRequired",self.send(batch))
        self.assertEqual(self.call("ack d1"),"ok")
        self.q.acknowledge_bootstrap(self.scope,1,0)
        self.assertEqual(self.send(self.issue(1)),[("pending",1,1)])

    def apply_delta_response(self,epoch,after,result):
        self.assertTrue(result.startswith("ok "),result)
        parts=result.split()
        position,more=int(parts[1]),bool(int(parts[2]))
        events=[]
        for i in range(3,len(parts),6):
            cursor,record,revision,schema,op,payload=parts[i:i+6]
            events.append(dict(cursor=int(cursor),record=record,revision=int(revision),schema=int(schema),op=op,payload=None if op=="delete" else payload))
        self.q.apply_delta(self.scope,epoch,after,events,position,more)
        return position,more

    def test_incremental_cross_device_updates_and_lost_page(self):
        self.bootstrap()
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.assertEqual(self.send([m("one",payload="ab"),m("two",1,payload=None,op="delete"),m("three",record="keep",payload="ff")],device="d2"),[("one",1,1),("two",2,2),("three",3,1)])
        first=self.call("delta d1 0")
        # Simulate response loss before local commit; request the durable cursor again.
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(0,[]))
        self.assertEqual(first,self.call("delta d1 0"))
        self.assertEqual(self.apply_delta_response(1,0,first),(1,True))
        self.reopen()
        self.assertEqual(self.apply_delta_response(1,1,self.call("delta d1 1")),(2,True))
        self.assertEqual(self.apply_delta_response(1,2,self.call("delta d1 2")),(3,False))
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(3,[("keep",1,b"\xff",0),("r",2,None,1)]))
        self.assertEqual(self.apply_delta_response(1,3,self.call("delta d1 3")),(3,False))

    def test_delta_after_revocation_and_recovery_denied(self):
        self.bootstrap()
        self.assertEqual(self.call("revoke d1"),"ok")
        self.assertTrue(self.call("delta d1 0").startswith("err "))
        self.assertEqual(self.call("recover 2"),"ok")
        self.reopen(2)
        self.assertTrue(self.call("delta d1 0").startswith("err "))
        self.bootstrap(2)
        self.assertEqual(self.apply_delta_response(2,0,self.call("delta d1 0")),(0,False))

    def test_conflict_identifies_failed_mutation_and_committed_revision(self):
        self.bootstrap()
        response=self.send([m("first"),m("second")])
        self.assertEqual(response,"err Conflict second r 1 0")
        self.assertEqual(self.call("delta d1 0"),"ok 0 0")
        self.assertEqual(self.send([m("first")]),[("first",1,1)])
        response=self.send([m("stale")])
        self.assertEqual(response,"err Conflict stale r 1 1")

    def test_lost_receipt_retry_excludes_newly_queued_work(self):
        self.bootstrap()
        self.q.enqueue(1,m("first"))
        self.q.enqueue(1,m("second",1))
        batch=self.issue(1)
        receipts=self.send(batch)
        self.assertEqual(receipts,[("first",1,1),("second",2,2)])
        self.q.enqueue(1,m("later",2))
        self.reopen()
        retry=self.issue(1)
        self.assertEqual(retry,batch)
        with self.assertRaises(ValueError):
            self.ack(self.scope,1,receipts)
        fresh=self.send(retry)
        self.assertEqual(fresh,receipts)
        with self.assertRaises(ValueError):
            self.ack(self.scope,1,fresh[:1])
        self.ack(self.scope,1,fresh)
        later=self.issue(1)
        self.assertEqual(later,[m("later",2)])
        self.ack(self.scope,1,self.send(later))
        self.assertEqual(self.issue(1),[])
        self.assertEqual(self.call("bootstrap d2"),"ok 3 3")

    def test_delayed_receipt_after_dispatcher_reopen_is_rejected(self):
        self.bootstrap()
        self.q.enqueue(1,m("one"))
        batch=self.issue(1)
        delayed=self.send(batch)
        self.reopen()
        self.q.enqueue(1,m("later",1))
        retry=self.issue(1)
        self.assertEqual(batch,retry)
        self.assertNotEqual(batch.attempt,retry.attempt)
        with self.assertRaises(ValueError):self.ack(self.scope,1,delayed)
        fresh=self.send(retry)
        self.assertEqual(fresh,delayed)
        self.ack(self.scope,1,fresh)
        self.assertEqual(self.issue(1),[m("later",1)])

if __name__=="__main__":unittest.main()
