import json
import unittest
from enqueue_broker import decode, MAX_FRAME, AdmissionBudget, EnqueueBroker

def payload():
    return {"op":"enqueue","mutation":dict(id="one",record="r",base=0,schema=1,op="put",payload="01")}

class BrokerParsingTests(unittest.TestCase):
    def test_valid_enqueue(self):
        value=payload()
        self.assertEqual(decode(json.dumps(value).encode()),value["mutation"])

    def test_forbidden_fields_and_operations(self):
        for extra in ({"op":"acknowledge"},{"scope":["foreign"]},{"epoch":2},{"path":"/synthetic"}):
            with self.subTest(extra=extra):
                with self.assertRaises(ValueError):decode(json.dumps(payload()|extra).encode())

    def test_duplicate_and_malformed_json(self):
        for body in (b'{"op":"enqueue","op":"enqueue"}',b'\xff',b'{}',b'[]',b'{'):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):decode(body)

    def test_frame_and_payload_bound(self):
        for body in (b"",b"x"*(MAX_FRAME+1),json.dumps(payload()|{"mutation":payload()["mutation"]|{"payload":"bad"}}).encode()):
            with self.assertRaises(ValueError):decode(body)

class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.b=AdmissionBudget(2,1,10,4,clock=lambda:self.now)
    def test_request_burst_and_monotonic_refill(self):
        self.assertTrue(self.b.request());self.assertTrue(self.b.request())
        self.assertFalse(self.b.request())
        self.now=999_999_999
        self.assertFalse(self.b.request())
        self.now=1_000_000_000
        self.assertTrue(self.b.request());self.assertFalse(self.b.request())
        self.now=100_000_000_000
        self.assertTrue(self.b.request());self.assertTrue(self.b.request())
        self.assertFalse(self.b.request())
    def test_body_budget_independent_and_no_refund(self):
        self.assertTrue(self.b.body(7));self.assertFalse(self.b.body(4))
        self.assertTrue(self.b.body(3));self.assertFalse(self.b.body(1))
        self.assertTrue(self.b.request())
        self.now=500_000_000
        self.assertTrue(self.b.body(2));self.assertFalse(self.b.body(1))
    def test_invalid_sizes_and_configuration(self):
        for size in (0,-1,True,MAX_FRAME+1):
            with self.assertRaises(ValueError):self.b.body(size)
        for bad in (0,-1,True,2**30+1):
            with self.assertRaises(ValueError):AdmissionBudget(request_burst=bad)
    def test_clock_regression_cannot_refill(self):
        self.assertTrue(self.b.request());self.assertTrue(self.b.request())
        self.now=-1_000_000_000
        self.assertFalse(self.b.request())
        self.now=0
        self.assertFalse(self.b.request())

class LifecycleTests(unittest.TestCase):
    def test_idle_stop_closes_owned_endpoint(self):
        import os,tempfile,time
        from pathlib import Path
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"owner").mkdir(mode=0o700)
            uid=65534 if os.getuid()!=65534 else 65533
            broker=EnqueueBroker(Mock(),root/"enqueue.sock",uid,1)
            end=time.monotonic()+0.1
            broker.serve_until(lambda:time.monotonic()>=end)
            self.assertFalse((root/"enqueue.sock").exists())
            broker.close()
    def test_stop_callback_failure_closes_owned_endpoint(self):
        import os,tempfile
        from pathlib import Path
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"owner").mkdir(mode=0o700)
            uid=65534 if os.getuid()!=65534 else 65533
            broker=EnqueueBroker(Mock(),root/"enqueue.sock",uid,1)
            with self.assertRaises(RuntimeError):
                broker.serve_until(Mock(side_effect=RuntimeError("synthetic stop failure")))
            self.assertFalse((root/"enqueue.sock").exists())

    def test_invalid_connection_limits_refused(self):
        from pathlib import Path
        from unittest.mock import Mock
        import os
        uid=65534 if os.getuid()!=65534 else 65533
        for n in (0,9,True,-1):
            with self.assertRaises(ValueError):
                EnqueueBroker(Mock(),Path("/unused/enqueue.sock"),uid,1,max_connections=n)

class StorageFaultTests(unittest.TestCase):
    """Drive the real owner loop; only the distinct-UID check is substituted."""
    def setUp(self):
        import os,tempfile
        from pathlib import Path
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        for name in ("owner","data"):
            (self.root/name).mkdir(mode=0o700)
        self.uid=65534 if os.getuid()!=65534 else 65533

    def request(self,mid):
        import socket,struct
        body=json.dumps({"op":"enqueue","mutation":payload()["mutation"]|{"id":mid}}).encode()
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(5)
            conn.connect(str(self.root/"enqueue.sock"))
            conn.sendall(struct.pack("!I",len(body))+body)
            conn.shutdown(socket.SHUT_WR)
            return conn.recv(1)

    def serve(self,queue,script):
        import threading
        broker=EnqueueBroker(queue,self.root/"enqueue.sock",self.uid,1)
        broker._admit_peer=lambda conn:broker.budget.request()
        done,out=threading.Event(),[]
        def client():
            try:
                script(out)
            except OSError as exc:
                out.append(type(exc))
            finally:
                done.set()
        thread=threading.Thread(target=client)
        thread.start()
        try:
            broker.serve_until(done.is_set)
        finally:
            thread.join()
        return out

    def test_contended_storage_refuses_one_request_and_keeps_serving(self):
        import contextlib,sqlite3
        from queue_store import Queue
        path=self.root/"data"/"queue.sqlite"
        queue=Queue(path,("i","a","d","app","p","c"),1)
        self.addCleanup(queue.close)
        queue.db.execute("PRAGMA busy_timeout=50")
        with contextlib.closing(sqlite3.connect(path,isolation_level=None,check_same_thread=False)) as other:
            def script(out):
                other.execute("BEGIN IMMEDIATE")
                try:
                    out.append(self.request("one"))
                finally:
                    other.execute("ROLLBACK")
                out.extend(self.request(mid) for mid in ("one","one","two"))
            self.assertEqual(self.serve(queue,script),[b"N",b"I",b"R",b"I"])
        self.assertEqual([x[0] for x in queue.statuses()],["one","two"])

    def test_full_storage_refuses_and_unknown_faults_stop_the_service(self):
        import sqlite3
        from unittest.mock import Mock
        full=sqlite3.OperationalError("synthetic")
        full.sqlite_errorcode=sqlite3.SQLITE_FULL
        self.assertEqual(self.serve(Mock(enqueue=Mock(side_effect=full)),
                                    lambda out:out.append(self.request("one"))),[b"N"])
        damaged=sqlite3.OperationalError("synthetic")
        damaged.sqlite_errorcode=sqlite3.SQLITE_IOERR
        for fault in (damaged,sqlite3.OperationalError("no code"),sqlite3.DatabaseError("synthetic")):
            with self.subTest(fault=fault),self.assertRaises(sqlite3.DatabaseError):
                self.serve(Mock(enqueue=Mock(side_effect=fault)),lambda out:out.append(self.request("one")))
            self.assertFalse((self.root/"enqueue.sock").exists())
