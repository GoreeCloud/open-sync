"""Run only from storage/postgres/test.sh or adapters/postgres/test.sh.

Arguments: disposable container ID, then the private socket directory when the
native adapter is under test.
"""
import json
import pathlib
import subprocess
import sys
import time
import unittest
import uuid

from test_client_gateway import Integration, m
from recovery_witness import WitnessedAuthority

CID=sys.argv.pop(1)
SOCKET=sys.argv.pop(1) if len(sys.argv)>1 else None
IMAGE="postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
def verify():
    if len(CID)!=64 or any(c not in "0123456789abcdef" for c in CID):
        raise RuntimeError("fixture ID required")
    info=json.loads(subprocess.check_output(["docker","inspect",CID],timeout=10))[0]
    if not (info["Name"].startswith("/open-sync-fixture-") and info["Config"]["Image"]==IMAGE
            and info["HostConfig"]["NetworkMode"]=="none" and (info["HostConfig"]["Binds"] or [])==([f"{SOCKET}:/var/run/postgresql"] if SOCKET else [])
            and not info["HostConfig"]["PortBindings"]):
        raise RuntimeError("not an isolated Open Sync fixture")
def docker(*args):
    return subprocess.run(["docker",*args],check=True,capture_output=True,text=True,timeout=25).stdout
def sql(query):
    return subprocess.run(["docker","exec","-i",CID,"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-U","postgres","-d","opensync_fixture"],input=query,check=True,capture_output=True,text=True,timeout=25).stdout.strip()

class Persistent(Integration):
    def account(self):
        return self.synthetic_account
    def fixture_args(self):
        if SOCKET:
            return ["--postgres-native",SOCKET,self.synthetic_account]
        return ["--postgres-fixture",CID,self.synthetic_account]
    def fence(self,epoch):
        """Advance the database as the separate recovery authority."""
        try:
            sql(f"SET ROLE open_sync_recovery; SELECT open_sync.advance_recovery_epoch({epoch});")
        except subprocess.CalledProcessError as exc:
            # The gateway under test must still see and refuse the stale epoch.
            if "stale epoch" not in exc.stderr:
                raise
    def call(self,cmd):
        words=cmd.split()
        if words[0] in ("recover","recover-grants"):
            self.fence(int(words[1]))
        return super().call(cmd)
    def setUp(self):
        verify()
        sql("UPDATE open_sync.recovery_fence SET epoch=0,origin=NULL;")
        self.synthetic_account="pgref-"+uuid.uuid4().hex
        sql(f"""INSERT INTO open_sync.scopes(account,app,profile,collection)
        VALUES ('{self.synthetic_account}','browser','default','settings');
        INSERT INTO open_sync.grants(scope_id,device)
        SELECT id,device FROM open_sync.scopes CROSS JOIN (VALUES ('d1'),('d2')) AS d(device)
        WHERE account='{self.synthetic_account}';""")
        super().setUp()
    def stop_database(self):
        verify()
        docker("kill","--signal","KILL",CID)
    def start_database(self):
        docker("start",CID)
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            p=subprocess.run(["docker","exec",CID,"pg_isready","-q","-U","postgres","-d","opensync_fixture"],capture_output=True,timeout=5)
            if p.returncode==0:
                try:
                    if sql("SELECT 1;")=="1":
                        return
                except subprocess.SubprocessError:
                    pass
            time.sleep(.25)
        self.fail("isolated database did not restart")

    def test_committed_lost_ack_survives_database_crash(self):
        self.bootstrap()
        self.q.enqueue(1,m("durable",payload="deadbeef"))
        receipt=self.send(self.issue(1))
        self.assertEqual(receipt,[("durable",1,1)])
        # Do not acknowledge locally. Abruptly restart the same fixture database.
        self.stop_database()
        self.start_database()
        self.reopen()
        self.assertEqual(self.issue(1),[m("durable",payload="deadbeef")])
        retry=self.send(self.issue(1))
        self.assertEqual(retry,receipt)
        self.ack(self.scope,1,retry)
        self.assertEqual(self.apply_delta_response(1,0,self.call("delta d1 0")),(1,False))
        self.reopen()
        self.assertEqual(self.q.replica_snapshot(1),(1,[("r",1,bytes.fromhex("deadbeef"),0)]))
        self.assertEqual(self.issue(1),[])

    def test_superseded_gateway_is_fenced_and_its_queue_survives(self):
        self.bootstrap()
        self.q.enqueue(1,m("old"))
        old=new=self.proc
        try:
            # Recovery elsewhere, while the first gateway keeps running.
            self.proc=self.start_gateway(1)
            new=self.proc
            self.assertEqual(self.call("recover 2"),"ok")
            self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
            self.assertEqual(self.send([m("new")],epoch=2,device="d2"),[("new",1,1)])
            self.proc=old
            self.assertIn("StaleEpoch",self.send(self.issue(1)))
            self.assertIn("Closed",self.call("delta d1 0"))
            self.stop_gateway()
        finally:
            self.proc=new
        self.assertEqual(self.issue(1),[m("old")])
        self.assertEqual(self.q.replica_snapshot(1),(0,[]))
        self.assertEqual(sql(f"""SELECT string_agg(mutation_id,',') FROM open_sync.receipts
            WHERE scope_id=(SELECT id FROM open_sync.scopes
            WHERE account='{self.synthetic_account}');"""),"new")

    def test_unavailable_database_preserves_queue_and_checkpoint(self):
        self.bootstrap()
        self.q.enqueue(1,m("pending"))
        self.stop_database()
        try:
            self.assertIn("BackendUncertain",self.send(self.issue(1)))
            self.assertIn("BackendUncertain",self.call("delta d1 0"))
            self.reopen()
            self.assertEqual(self.issue(1),[m("pending")])
            self.assertEqual(self.q.replica_snapshot(1),(0,[]))
        finally:
            self.start_database()
        receipt=self.send(self.issue(1))
        self.assertEqual(receipt,[("pending",1,1)])
        self.ack(self.scope,1,receipt)
        self.assertEqual(self.apply_delta_response(1,0,self.call("delta d1 0")),(1,False))

    def test_database_revocation_denies_even_with_local_gateway_grant(self):
        self.bootstrap()
        self.q.enqueue(1,m("pending"))
        sql(f"""UPDATE open_sync.grants SET active=false WHERE device='d1'
        AND scope_id=(SELECT id FROM open_sync.scopes WHERE account='{self.synthetic_account}');""")
        self.assertIn("Denied",self.send(self.issue(1)))
        self.assertIn("Denied",self.call("delta d1 0"))
        self.reopen()
        self.assertEqual(self.issue(1),[m("pending")])
        self.assertEqual(self.q.replica_snapshot(1),(0,[]))

    def test_authority_survives_database_restart_with_stale_database_grants(self):
        path,a=self.authority()
        try:
            self.restart_gateway(a.current().epoch)
            first=a.reserve(0)
            self.apply_authority(a,first)
            self.bootstrap()
            self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
            self.assertEqual(self.send([m("persisted")],device="d2"),[("persisted",1,1)])
            # Independent revocation is committed before recovery. The database
            # intentionally retains the old d2 grant and previously committed data.
            updated=a.replace_grants(1,[first.grants[0]])
            self.apply_authority(a,updated)
            self.stop_database();self.start_database()
        finally:
            a.close()
        a=WitnessedAuthority(*path,self.scope[0])
        try:
            floor=a.current().epoch
            self.restart_gateway(floor)
            self.assertIn("StaleEpoch",self.call("recover-grants 2 d1 d2"))
            fresh=a.reserve(floor)
            self.apply_authority(a,fresh)
            self.assertEqual(fresh.grants,updated.grants)
            self.reopen(fresh.epoch)
            self.assertEqual(self.bootstrap(fresh.epoch),(1,1))
            self.assertEqual(self.q.replica_snapshot(fresh.epoch),(1,[("r",1,b"\x01",0)]))
            self.assertTrue(self.call("bootstrap d2").startswith("err "))
            self.assertEqual(sql(f"""SELECT active FROM open_sync.grants
                WHERE device='d2' AND scope_id=(SELECT id FROM open_sync.scopes
                WHERE account='{self.synthetic_account}');"""),"t")
        finally:
            a.close()

if __name__=="__main__":
    verify()
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Persistent)
    sys.exit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)
