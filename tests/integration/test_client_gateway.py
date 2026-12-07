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

class Integration(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=pathlib.Path(self.temp.name)/"queue.sqlite"
        self.scope=("account","d1","browser","default","settings")
        self.q=Queue(self.path,self.scope,1)
        self.proc=subprocess.Popen([str(ROOT/"target"/"debug"/"examples"/"sync_fixture")],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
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
        if not select.select([self.proc.stdout],[],[],5)[0]:
            self.fail("fixture response timeout")
        response=self.proc.stdout.readline().strip()
        self.assertTrue(response,"fixture exited")
        return response
    def bootstrap(self,epoch=1):
        result=self.call("bootstrap d1")
        self.assertTrue(result.startswith("ok "))
        self.q.acknowledge_bootstrap(epoch)
        return tuple(map(int,result.split()[1:]))
    def send(self,mutations,epoch=1,device="d1"):
        cmd=["push",device,str(epoch)]
        for v in mutations:
            cmd.extend([v["id"],v["record"],str(v["base"]),v["op"],v["payload"] if v["payload"] is not None else "-"])
        result=self.call(" ".join(cmd))
        if result.startswith("err "):
            return result
        self.assertTrue(result.startswith("ok "))
        vals=result.split()[1:]
        self.assertEqual(len(vals),len(mutations))
        return [(v["id"],*map(int,r.split(":"))) for v,r in zip(mutations,vals)]
    def reopen(self,epoch=1):
        self.q.close()
        self.q=Queue(self.path,self.scope,epoch)
    def test_lost_ack_retry_and_reopen(self):
        self.q.enqueue(1,m("one"))
        self.assertIn("BootstrapRequired",self.send([m("one")]))
        self.assertEqual(self.bootstrap(),(0,0))
        batch=self.q.next_batch(1)
        first=self.send(batch)
        self.assertEqual(first,[("one",1,1)])
        self.reopen()
        second=self.send(self.q.next_batch(1))
        self.assertEqual(first,second)
        self.q.acknowledge(1,second)
        self.q.acknowledge(1,second)
        self.assertEqual(self.q.next_batch(1),[])
        self.assertEqual(self.call("bootstrap d2"),"ok 1 1")
    def test_epoch_quarantine_and_inflight_rejection(self):
        self.bootstrap()
        self.q.enqueue(1,m("old"))
        in_flight=self.q.next_batch(1)
        self.assertEqual(self.call("recover 2"),"ok")
        self.reopen(2)
        self.assertEqual(self.q.statuses(),[("old",1,"quarantined")])
        self.bootstrap(2)
        self.assertIn("StaleBatch",self.send(in_flight,1))
        self.assertEqual(self.q.next_batch(2),[])
        self.q.resolve(2,"old",m("reviewed"))
        ack=self.send(self.q.next_batch(2),2)
        self.assertEqual(ack,[("reviewed",1,1)])
        self.q.acknowledge(2,ack)
        self.assertEqual(self.q.next_batch(2),[])
    def test_conflict_and_explicit_rebase(self):
        self.bootstrap()
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.assertEqual(self.send([m("remote")],device="d2"),[("remote",1,1)])
        self.q.enqueue(1,m("local"))
        self.q.enqueue(1,m("dependent",1))
        result=self.send(self.q.next_batch(1))
        self.assertIn("Conflict",result)
        self.q.mark_conflict(1,"local")
        self.reopen()
        self.assertEqual(self.q.next_batch(1),[])
        self.q.resolve(1,"local",m("reviewed",1))
        ack=self.send(self.q.next_batch(1))
        self.assertEqual(ack,[("reviewed",2,2)])
        self.q.acknowledge(1,ack)
        self.assertEqual(self.q.statuses(),[("local",1,"superseded"),("dependent",1,"quarantined"),("reviewed",1,"acked")])
    def test_atomic_batch_and_tombstone(self):
        self.bootstrap()
        self.q.enqueue(1,m("put"))
        self.q.enqueue(1,m("bad",0))
        self.assertIn("Conflict",self.send(self.q.next_batch(1)))
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.assertEqual(len(self.q.next_batch(1)),2)
        # Treat the whole failed batch as requiring review; no silent prefix ACK.
        self.q.mark_conflict(1,"put")
        self.q.resolve(1,"put",m("reviewed"))
        self.q.acknowledge(1,self.send(self.q.next_batch(1)))
        self.q.resolve(1,"bad",m("delete",1,payload=None,op="delete"))
        ack=self.send(self.q.next_batch(1))
        self.assertEqual(ack,[("delete",2,2)])
        self.q.acknowledge(1,ack)
        self.assertIn("Conflict",self.send([m("stale",1)],device="d2"))
    def test_revoked_device_keeps_pending(self):
        self.bootstrap()
        self.q.enqueue(1,m("one"))
        self.assertEqual(self.call("revoke d1"),"ok")
        self.assertIn("Denied",self.send(self.q.next_batch(1)))
        self.reopen()
        self.assertEqual(self.q.statuses(),[("one",1,"pending")])

if __name__=="__main__":unittest.main()
