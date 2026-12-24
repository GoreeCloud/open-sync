"""Run only from storage/postgres/test.sh or adapters/postgres/test.sh.

Arguments: disposable container ID, then the private socket directory when the
native adapter is under test.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import unittest
import uuid

from test_client_gateway import Integration, m
from recovery_witness import WitnessedAuthority
from recovery_supervisor import FenceCommand, RecoveryHalted, RecoverySupervisor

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

LOGIN="open_sync_recoverer"
CRASH="""import os,sys
sys.path.insert(0,sys.argv[1])
from recovery_supervisor import FenceCommand,RecoverySupervisor
class Crash(RecoverySupervisor):
    def _step(self,name):
        if name==sys.argv[6]:os._exit(17)
Crash(sys.argv[2],sys.argv[3],"fixture-instance",
      FenceCommand(sys.argv[4],sys.argv[5],"opensync_fixture","open_sync_recoverer")).release("operator-1")
"""
class SupervisedGateway:
    """Launches the fixture gateway for the supervisor under test."""
    def __init__(self,test):
        self.test=test
    def open(self,snapshot):
        self.test.proc=self.test.start_gateway(snapshot.epoch-1)
        self.test._apply_snapshot(snapshot)
    def close(self):
        self.test.stop_gateway()

class Persistent(Integration):
    supervised=False
    def account(self):
        return self.synthetic_account
    def fixture_args(self):
        if SOCKET:
            return ["--postgres-native",SOCKET,self.synthetic_account]
        return ["--postgres-fixture",CID,self.synthetic_account]
    def fence(self,epoch):
        """Advance the database as the separate recovery authority."""
        try:
            sql(f"""SET ROLE open_sync_recovery; SELECT open_sync.advance_recovery_epoch('fixture-instance',{epoch});
                RESET ROLE; UPDATE open_sync.recovery_fence SET grants_epoch=epoch;""")
        except subprocess.CalledProcessError as exc:
            # The gateway under test must still see and refuse the stale epoch.
            if "stale epoch" not in exc.stderr:
                raise
    def call(self,cmd):
        words=cmd.split()
        if not self.supervised and words[0] in ("recover","recover-grants"):
            self.fence(int(words[1]))
        return super().call(cmd)
    def setUp(self):
        verify()
        sql("UPDATE open_sync.recovery_fence SET epoch=0,grants_epoch=0,origin=NULL,instance=NULL;")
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

    @unittest.skipUnless(SOCKET,"needs the native recovery client")
    def test_supervised_recovery_end_to_end(self):
        paths,a=self.authority()
        a.reserve(0)
        a.close()
        self.bootstrap()
        self.q.enqueue(1,m("old"))
        # From here only the supervisor and its own login may move the fence.
        self.supervised=True
        program=os.environ["OPEN_SYNC_FENCE_PROGRAM"]
        sup=RecoverySupervisor(*paths,self.scope[0],FenceCommand(program,SOCKET,"opensync_fixture",LOGIN))
        storage=str(pathlib.Path(__file__).resolve().parents[2]/"storage"/"sqlite")
        def crash(step):
            self.assertEqual(subprocess.run([sys.executable,"-B","-c",CRASH,storage,*map(str,paths),
                program,SOCKET,step],timeout=40).returncode,17)
        def recover(**kw):
            return sup.recover(self.issuer,self.recovery_key,SupervisedGateway(self),**kw)
        old=self.proc
        self.assertEqual(sup.assess().state,"open")
        # Killed before the database moved: the old gateway is still the owner.
        crash("reserved")
        self.assertEqual(sup.assess().state,"interrupted-recovery")
        self.assertEqual(self.call("delta d1 0"),"ok 0 0 0")
        # Killed afterwards: nobody can use the database until recovery runs again.
        crash("fenced")
        self.assertIn("StaleEpoch",self.send(self.issue(1)))
        report=recover()
        new=self.proc
        try:
            self.assertEqual((report.state,report.authority_epoch,report.database_epoch),("open",4,4))
            self.proc=old
            self.assertIn("Closed",self.call("delta d1 0"))
            self.stop_gateway()
        finally:
            self.proc=new
        self.assertEqual(self.call("bootstrap d2"),"ok 0 0")
        self.assertEqual(self.send([m("new")],epoch=4,device="d2"),[("new",1,1)])
        # The offline client keeps its old work for review and rejoins.
        self.reopen(4)
        self.assertEqual(self.bootstrap(4),(1,1))
        self.assertEqual([x[2] for x in self.q.statuses()],["quarantined"])
        # Restore ledger and witness together, forgetting a revocation of d2.
        saved=pathlib.Path(self.temp.name)/"saved"
        saved.mkdir(mode=0o700)
        for p in paths:shutil.copy2(p,saved/p.name)
        previous=self.proc
        grants=[(self.account(),"d1",*self.scope[3:])]
        self.assertEqual(recover(grants=grants,operator="operator-1").authority_epoch,5)
        current=self.proc
        self.proc=previous
        self.stop_gateway()
        self.proc=current
        for p in paths:shutil.copy2(saved/p.name,p)
        with self.assertRaises(RecoveryHalted) as caught:recover()
        self.assertEqual(caught.exception.report.state,"authority-behind")
        self.assertIs(self.proc,current)
        self.assertEqual(self.call("bootstrap d1"),"ok 1 1")
        self.assertTrue(self.call("bootstrap d2").startswith("err "))

    @unittest.skipUnless(SOCKET,"needs the native recovery client")
    def test_lock_out_command_and_wrong_database(self):
        paths,a=self.authority()
        a.reserve(0)
        a.close()
        self.bootstrap()
        script=pathlib.Path(__file__).resolve().parents[2]/"storage"/"sqlite"/"recovery_supervisor.py"
        def run(command):
            p=subprocess.run([sys.executable,"-B",str(script),command,"--ledger",str(paths[0]),
                "--witness",str(paths[1]),"--instance",self.scope[0],"--fence-program",
                os.environ["OPEN_SYNC_FENCE_PROGRAM"],"--socket",SOCKET,"--database","opensync_fixture",
                "--login",LOGIN],capture_output=True,text=True,timeout=40)
            return p.returncode,json.loads(p.stdout)["state"]
        self.assertEqual(run("status"),(0,"open"))
        self.assertEqual(run("lock-out"),(0,"locked-out"))
        self.assertIn("StaleEpoch",self.call("delta d1 0"))
        self.assertEqual(run("status"),(0,"locked-out"))
        sql("UPDATE open_sync.recovery_fence SET instance='another-instance';")
        self.assertEqual(run("status"),(1,"wrong-database"))
        self.assertEqual(run("lock-out"),(1,"wrong-database"))
        self.assertEqual(sql("SELECT epoch FROM open_sync.recovery_fence;"),"2")
        # Stopped database: refused before the ledger consumes an epoch.
        sql("UPDATE open_sync.recovery_fence SET instance='fixture-instance';")
        self.stop_database()
        try:
            self.assertEqual(run("lock-out"),(1,"database-unavailable"))
        finally:
            self.start_database()
        self.assertEqual(run("status"),(0,"locked-out"))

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
