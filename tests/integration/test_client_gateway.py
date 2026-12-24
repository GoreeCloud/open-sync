"""Cross-language synthetic integration tests. No sockets, credentials or real data."""
import os
import pathlib
import secrets
import select
import subprocess
import tempfile
import unittest
import sys

ROOT=pathlib.Path(__file__).resolve().parents[2]
# Reviewed harness override only: the same scenarios over another local backend.
FIXTURE=os.environ.get("OPEN_SYNC_CLIENT_FIXTURE") or str(ROOT/"target"/"debug"/"examples"/"sync_fixture")
sys.path.insert(0,str(ROOT/"storage"/"sqlite"))
from queue_store import Queue
from recovery_witness import WitnessedAuthority
from recovery_admission import RecoveryAdmission, RecoveryIssuer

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
        self.recovery_key=secrets.token_bytes(32)
        self.issuer=RecoveryIssuer(self.recovery_key)
        self.proc=self.start_gateway(0)
        self.assertEqual(self.call("recover 1"),"ok")
    def tearDown(self):
        self.q.close()
        self.stop_gateway()
        self.temp.cleanup()
    def start_gateway(self,floor):
        return subprocess.Popen([FIXTURE,"--authority-floor",str(floor),*self.fixture_args()],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
    def stop_gateway(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.proc.stdout.close()
    def restart_gateway(self,floor):
        self.stop_gateway()
        self.admission=RecoveryAdmission(self.recovery_key,self.scope[0],floor)
        self.proc=self.start_gateway(floor)
    def apply_authority(self,authority,snapshot):
        try:
            envelope=self.issuer.issue(authority,self.admission.challenge())
            self.assertEqual(envelope.snapshot,snapshot)
        except BaseException:
            self.stop_gateway()
            raise
        return self.admission.admit(authority,envelope,self._apply_snapshot,self.stop_gateway)
    def _apply_snapshot(self,snapshot):
        self.assertEqual(snapshot.instance,self.scope[0])
        devices=[]
        for account,device,app,profile,collection in snapshot.grants:
            self.assertEqual((account,app,profile,collection),(self.account(),*self.scope[3:]))
            self.assertIn(device,("d1","d2"))
            devices.append(device)
        self.assertEqual(self.call(" ".join(["recover-grants",str(snapshot.epoch),*devices])),"ok")
    def authority(self):
        root=pathlib.Path(self.temp.name)
        for d in ("authority","witness"):
            (root/d).mkdir(mode=0o700)
        paths=(root/"authority"/"ledger.sqlite",root/"witness"/"witness.sqlite")
        grants=[(self.account(),d,*self.scope[3:]) for d in ("d1","d2")]
        return paths,WitnessedAuthority.provision(*paths,self.scope[0],grants)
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
            position,more,start=int(parts[1]),bool(int(parts[2])),int(parts[3])
            events=[]
            for i in range(4,len(parts),6):
                cursor,record,revision,schema,op,payload=parts[i:i+6]
                events.append(dict(cursor=int(cursor),record=record,revision=int(revision),schema=int(schema),op=op,payload=None if op=="delete" else payload))
            self.q.apply_page(self.scope,epoch,after,events,position,more,start)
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
        self.assertEqual(self.call("page d1 start"),"ok 0 0 0")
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
        position,more,start=int(parts[1]),bool(int(parts[2])),int(parts[3])
        events=[]
        for i in range(4,len(parts),6):
            cursor,record,revision,schema,op,payload=parts[i:i+6]
            events.append(dict(cursor=int(cursor),record=record,revision=int(revision),schema=int(schema),op=op,payload=None if op=="delete" else payload))
        self.q.apply_delta(self.scope,epoch,after,events,position,more,start)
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
        # The deleted record's first version is forgotten: position 1 is skipped.
        self.assertEqual(self.apply_delta_response(1,0,first),(2,True))
        self.reopen()
        self.assertEqual(self.apply_delta_response(1,2,self.call("delta d1 2")),(3,False))
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(3,[("keep",1,b"\xff",0),("r",2,None,1)]))
        self.assertEqual(self.apply_delta_response(1,3,self.call("delta d1 3")),(3,False))

    def test_everyone_learns_of_a_deletion_and_nothing_comes_back(self):
        self.bootstrap()
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.q.enqueue(1,m("one",payload="ab"))
        self.ack(self.scope,1,self.send(self.issue(1)))
        self.q.enqueue(1,m("two",1,payload="cd"))
        self.assertEqual(self.apply_delta_response(1,0,self.call("delta d1 0")),(1,False))
        waiting=self.issue(1)
        # The other device deletes. A lost answer is repeated without harm.
        for _ in range(2):self.assertEqual(self.call("forget d2"),"ok")
        self.assertEqual(self.send(waiting),"err BootstrapRequired")
        self.assertEqual(self.call("delta d1 1"),"err InvalidCursor")
        self.assertEqual(self.bootstrap(),(2,2))
        self.assertEqual(self.q.replica_snapshot(1),(2,[]))
        self.assertEqual((self.issue(1),self.q.statuses()),([],[("two",1,"quarantined")]))
        # New work starts over, for both.
        self.q.enqueue(1,m("three",payload="ef"))
        self.assertEqual(self.send(self.issue(1)),[("three",3,1)])
        self.assertEqual(self.call("bootstrap d2"),"ok 1 3")
        self.assertEqual(self.apply_delta_response(1,2,self.call("delta d1 2")),(3,False))
        self.assertEqual(self.call("revoke d2"),"ok")
        self.assertEqual(self.call("forget d2"),"err Denied")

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
        self.assertEqual(self.call("delta d1 0"),"ok 0 0 0")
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
        # Three changes of one record: only the newest is still there.
        self.assertEqual(self.call("bootstrap d2"),"ok 1 3")

    def test_replacing_a_record_never_fills_up_and_an_absent_device_catches_up(self):
        self.bootstrap()
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        d2=lambda batch:self.send(batch,device="d2")
        d2([m("a"),m("b",record="gone"),m("c",1,record="gone",payload=None,op="delete")])
        self.assertEqual(self.apply_delta_response(1,0,self.call("delta d1 0")),(1,True))
        # d1 is away while d2 replaces one record more often than a collection
        # used to hold versions.
        first=None
        for base in range(1,2113,32):
            batch=[m(f"n{i}",i,payload=f"{i:08x}") for i in range(base,base+32)]
            receipts=d2(batch)
            first=first or (batch,receipts)
        self.assertEqual(receipts[-1],("n2112",2115,2113))
        # The last batch can still be retried exactly. The first is long forgotten:
        # it conflicts, and is never applied again.
        self.assertEqual(d2(batch),receipts)
        self.assertEqual(d2(first[0]),"err Conflict n1 r 2113 2113")
        self.reopen()
        self.assertEqual(self.apply_delta_response(1,1,self.call("delta d1 1")),(3,True))
        self.assertEqual(self.apply_delta_response(1,3,self.call("delta d1 3")),(2115,False))
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(2115,[("gone",2,None,1),("r",2113,bytes.fromhex("00000840"),0)]))
        self.q.enqueue(1,m("mine",2113))
        self.assertEqual(self.send(self.issue(1)),[("mine",2116,2114)])

    def test_bootstrap_finishes_while_records_are_replaced(self):
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.send([m("a"),m("b",record="b"),m("c",record="c")],device="d2")
        self.q.begin_bootstrap(1)
        pages=[]
        for step,(mode,later) in enumerate((("start",[m("d",1),m("e",1,record="c")]),("next",[m("f",1,record="b")]),
                                            ("next",[]),("next",[]),("next",[]))):
            parts=self.call("page d1 "+mode).split()
            position,more=int(parts[1]),parts[2]=="1"
            cursor,record,revision,schema,op,payload=parts[4:10]
            self.q.apply_page(self.scope,1,pages[-1][0] if pages else 0,
                [dict(cursor=int(cursor),record=record,revision=int(revision),schema=int(schema),op=op,payload=payload)],position,more)
            pages.append((position,record,int(revision)))
            if later:self.send(later,device="d2")
            if not more:break
        self.assertEqual(pages,[(1,"r",1),(2,"b",1),(4,"r",2),(5,"c",2),(6,"b",2)])
        self.reopen()
        self.assertEqual([(r,v) for r,v,_,_ in self.q.replica_snapshot(1)[1]],[("b",2),("c",2),("r",2)])
        self.assertEqual(self.call("ack d1"),"ok")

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

    def test_independent_authority_reserves_epochs_and_preserves_revocation(self):
        path,a=self.authority()
        try:
            self.restart_gateway(a.current().epoch)
            first=a.reserve(0)
            self.apply_authority(a,first)
            self.assertEqual(first.epoch,1)
            self.bootstrap()
            self.q.enqueue(1,m("old"))
            old=self.issue(1)
            current=a.replace_grants(1,[first.grants[0]])
            self.apply_authority(a,current)
            self.reopen(2);self.bootstrap(2)
            self.assertIn("StaleBatch",self.send(old,1))
            self.assertTrue(self.call("bootstrap d2").startswith("err "))
        finally:
            a.close()
        a=WitnessedAuthority(*path,self.scope[0])
        try:
            floor=a.current().epoch
            self.restart_gateway(floor)
            self.assertIn("StaleEpoch",self.call("recover-grants 2 d1 d2"))
            fresh=a.reserve(floor)
            self.assertEqual(fresh.grants,current.grants)
            self.apply_authority(a,fresh)
            self.reopen(3);self.bootstrap(3)
            self.assertTrue(self.call("bootstrap d2").startswith("err "))
            self.assertEqual(self.q.statuses(),[("old",1,"quarantined")])
            self.apply_authority(a,a.replace_grants(3,[]))
            self.assertTrue(self.call("bootstrap d1").startswith("err "))
            self.assertTrue(self.call("bootstrap d2").startswith("err "))
        finally:
            a.close()

    def test_witness_blocks_rolled_back_authority_before_gateway_reopen(self):
        paths,a=self.authority()
        ledger,witness=paths
        try:
            self.restart_gateway(a.current().epoch)
            first=a.reserve(0)
            self.apply_authority(a,first)
        finally:
            a.close()
        stale=ledger.read_bytes()
        a=WitnessedAuthority(*paths,self.scope[0])
        try:
            current=a.replace_grants(1,[first.grants[0]])
            self.apply_authority(a,current)
        finally:
            a.close()
        # Stop the old gateway, restore the actual older ledger bytes while
        # retaining the current witness, then refuse to open the authority.
        self.stop_gateway()
        latest=ledger.read_bytes()
        retained=witness.read_bytes()
        ledger.write_bytes(stale)
        with self.assertRaisesRegex(ValueError,"witness mismatch"):
            WitnessedAuthority(*paths,self.scope[0])
        self.assertEqual(ledger.read_bytes(),stale)
        self.assertEqual(witness.read_bytes(),retained)
        self.assertIsNotNone(self.proc.poll())
        # Synthetic test-only restoration of the known current copy, not
        # automatic repair. Only a verified pair may admit a fresh epoch.
        ledger.write_bytes(latest)
        a=WitnessedAuthority(*paths,self.scope[0])
        try:
            self.restart_gateway(a.current().epoch)
            fresh=a.reserve(current.epoch)
            self.apply_authority(a,fresh)
            self.reopen(fresh.epoch);self.bootstrap(fresh.epoch)
            self.assertTrue(self.call("bootstrap d2").startswith("err "))
        finally:
            a.close()

    def test_admission_rejects_superseded_authenticated_snapshot(self):
        paths,a=self.authority()
        try:
            self.restart_gateway(a.current().epoch)
            a.reserve(0)
            envelope=self.issuer.issue(a,self.admission.challenge())
            current=a.replace_grants(1,[envelope.snapshot.grants[0]])
            with self.assertRaisesRegex(ValueError,"no longer current"):
                self.admission.admit(a,envelope,self._apply_snapshot,self.stop_gateway)
            self.assertIsNotNone(self.proc.poll())
            self.restart_gateway(current.epoch)
            fresh=a.reserve(current.epoch)
            self.apply_authority(a,fresh)
            self.reopen(fresh.epoch);self.bootstrap(fresh.epoch)
            self.assertTrue(self.call("bootstrap d2").startswith("err "))
        finally:
            a.close()

if __name__=="__main__":unittest.main()
