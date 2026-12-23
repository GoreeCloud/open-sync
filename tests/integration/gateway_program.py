"""Run only from gateway/test.sh. Synthetic people, a disposable database and a
stand-in Identity server drive the real program, launcher and commands."""
import base64
import hashlib
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[2]
STORAGE=ROOT/"storage"/"sqlite"
sys.path.insert(0,str(STORAGE))
from queue_store import Queue
from recovery_witness import WitnessedAuthority

CID,DATABASE,PROGRAMS,IDENTITY=(sys.argv.pop(1) for _ in range(4))
INSTANCE="fixture-instance"
SCOPE={"app":"browser","profile":"default","name":"settings"}
COLLECTION="/".join(SCOPE.values())

def docker(*args,**kw):
    return subprocess.run(["docker",*args],check=True,capture_output=True,text=True,timeout=40,**kw).stdout.strip()
def sql(query):
    return docker("exec","-i",CID,"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-U","postgres",
                  "-d","opensync_fixture",input=query)

class Identity:
    def __init__(self,folder):
        self.child=subprocess.Popen([IDENTITY,str(folder)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        self.issuer=self.child.stdout.readline().strip()
    def ask(self,*words):
        self.child.stdin.write(" ".join(words)+"\n")
        self.child.stdin.flush()
        return self.child.stdout.readline().strip()
    def close(self):
        self.child.stdin.close()
        self.child.wait(timeout=10)
        self.child.stdout.close()

class Device:
    def __init__(self,test,person,name):
        self.test,self.person,self.name=test,person,name
        self.secret=os.urandom(32).hex()
        self.digest=hashlib.sha256(bytes.fromhex(self.secret)).hexdigest()
        self.token=None
    def sign_in(self):
        self.token=self.test.identity.ask("token","subject-"+self.person)
        return self
    def ask(self,ask,**change):
        return self.test.send({"token":self.token,"device":self.name,"secret":self.secret,"ask":ask,**change})
    def epoch(self):
        return self.ask("epoch")["ok"]["epoch"]
    def read(self):
        """Catch up from the beginning and confirm it."""
        got,at=[],None
        begun=self.ask({"begin":{"collection":SCOPE}})
        if begun!={"ok":{}}:return begun
        while True:
            found=self.ask({"pull":{"collection":SCOPE,"from":at,"limit":2}})
            if "ok" not in found:return found
            got+=[c["record"] for c in found["ok"]["changes"]]
            at=found["ok"]["next"]
            if not found["ok"]["more"]:break
        done=self.ask({"acknowledge":{"collection":SCOPE,"at":at}})
        return got if done=={"ok":{}} else done
    def write(self,record,epoch=None,base=0,mid=None,body=b"synthetic"):
        epoch=self.test.epoch if epoch is None else epoch
        return self.ask({"push":{"collection":SCOPE,"epoch":epoch,"changes":[{"id":mid or record,
            "record":record,"base":base,"schema":1,"op":{"put":base64.b64encode(body).decode()}}]}})

class Program(unittest.TestCase):
    def setUp(self):
        info=json.loads(docker("inspect",CID))[0]
        if not info["Name"].startswith("/open-sync-fixture-") or info["HostConfig"]["NetworkMode"]!="none":
            raise RuntimeError("not an isolated Open Sync fixture")
        sql("UPDATE open_sync.recovery_fence SET epoch=0,grants_epoch=0,origin=NULL,instance=NULL;")
        temp=tempfile.TemporaryDirectory(prefix="osg-")
        self.addCleanup(temp.cleanup)
        self.root=pathlib.Path(temp.name)
        for d in ("ledger","witness","run","identity"):(self.root/d).mkdir(mode=0o700)
        self.paths=(self.root/"ledger"/"l.sqlite",self.root/"witness"/"w.sqlite")
        WitnessedAuthority.provision(*self.paths,INSTANCE,[]).close()
        self.identity=Identity(self.root/"identity")
        self.addCleanup(self.identity.close)
        self.endpoint=self.root/"run"/"gateway.sock"
        self.config=self.root/"gateway.json"
        self.settings={"instance":INSTANCE,"listen":str(self.endpoint),
            "postgres":{"socket":DATABASE,"port":5432,"database":"opensync_fixture","login":"open_sync_native","deadline_seconds":5},
            "identity":{"issuer":self.identity.issuer,"audience":"opensync-api","read_scope":"opensync.state.read",
                "write_scope":"opensync.state.write","clients":["sync-desktop"],
                "key_file":str(self.root/"identity"/"client.key"),"roots_file":str(self.root/"identity"/"roots.pem")}}
        self.configure()
        # Accounts are unique per test because the database outlives it.
        self.tag=os.urandom(4).hex()
        self.phone=Device(self,"alex","phone")
        self.laptop=Device(self,"alex","laptop")
        self.blair=Device(self,"blair","phone")
        self.launchers=[]
        self.addCleanup(self.stop_all)
        self.epoch=None

    def configure(self,**changes):
        self.config.write_text(json.dumps({**self.settings,**changes}))
        self.config.chmod(0o600)

    def options(self):
        return ["--ledger",str(self.paths[0]),"--witness",str(self.paths[1]),"--instance",INSTANCE,
            "--fence-program",PROGRAMS+"/open-sync-fence","--socket",DATABASE,
            "--database","opensync_fixture","--login","open_sync_recoverer"]
    def supervise(self,command,*more):
        p=subprocess.run([sys.executable,"-B",str(STORAGE/"recovery_supervisor.py"),command,*self.options(),*more],
            capture_output=True,text=True,timeout=40)
        return p.returncode,p.stdout and json.loads(p.stdout)
    def account(self,device):
        return f"{device.person}-{self.tag}"
    def approve(self,device):
        """One command. Everything else follows from the ledger."""
        code,out=self.supervise("approve-device","--subject","subject-"+device.person,"--account",self.account(device),
            "--device",device.name,"--digest",device.digest,"--collection",COLLECTION)
        self.assertEqual((code,out["state"]),(0,"approved"))
    def granted(self):
        """Active grants of this test's accounts, as the database sees them."""
        return sql(f"""SELECT string_agg(s.account||'/'||g.device,' ' ORDER BY s.account,g.device)
            FROM open_sync.grants g JOIN open_sync.scopes s ON s.id=g.scope_id
            WHERE g.active AND s.account LIKE '%-{self.tag}';""")
    def launch(self):
        p=subprocess.Popen([sys.executable,"-B",str(STORAGE/"gateway_launcher.py"),*self.options(),
            "--gateway-program",PROGRAMS+"/open-sync-gateway","--config",str(self.config),"--interval","1"],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.launchers.append(p)
        return p,json.loads(p.stdout.readline() or "null")
    def serve(self):
        p,said=self.launch()
        self.assertEqual(said and said["state"],"serving",p.poll() is not None and p.stderr.read())
        self.epoch=said["authority_epoch"]
        return p
    def ended(self,p):
        """(last state, exit code) once a launcher has stopped by itself."""
        out,_=p.communicate(timeout=20)
        return json.loads(out.splitlines()[-1])["state"],p.returncode
    def stop_all(self):
        for p in self.launchers:
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=20)
            p.stdout.close()
            p.stderr.close()
    def ledger_epoch(self):
        return self.supervise("devices")[1]["epoch"]

    def raw(self,data,wait=20):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(wait)
            s.connect(str(self.endpoint))
            s.sendall(data)
            got=b""
            while part:=s.recv(1<<20):got+=part
        return json.loads(got) if got else None
    def send(self,request):
        return self.raw(json.dumps(request).encode()+b"\n")
    def unreachable(self):
        with self.assertRaises((ConnectionRefusedError,FileNotFoundError)):self.raw(b"{}\n")
    def eventually(self,check,wait=15):
        until=time.monotonic()+wait
        while not check():
            self.assertLess(time.monotonic(),until,"did not happen in time")
            time.sleep(.2)

    def test_a_family_syncs_and_changes_its_devices(self):
        self.approve(self.phone);self.approve(self.blair)
        self.unreachable()
        first=self.serve()
        phone,laptop,blair=(d.sign_in() for d in (self.phone,self.laptop,self.blair))
        self.assertEqual(phone.epoch(),self.epoch)
        self.assertEqual(phone.write("early"),{"error":"catch_up_first"})
        self.assertEqual(phone.read(),[])
        self.assertEqual(phone.write("one"),{"ok":{"receipts":[{"position":1,"revision":1}]}})
        # A lost answer is retried with the same change and gets the same receipt.
        self.assertEqual(phone.write("one"),{"ok":{"receipts":[{"position":1,"revision":1}]}})
        self.assertEqual(phone.write("one",body=b"other"),{"error":"replay_mismatch"})
        self.assertEqual(phone.write("one",mid="again"),
            {"error":"conflict","id":"again","record":"one","current":1,"committed":1})
        self.assertEqual(blair.read(),[])
        self.assertEqual(blair.write("hers")["ok"]["receipts"][0]["position"],1)

        # A new device joins the running gateway. Nobody else notices.
        alex,hers=self.account(phone),self.account(blair)
        self.assertEqual(self.granted(),f"{alex}/phone {hers}/phone")
        self.assertEqual(laptop.read(),{"error":"unauthenticated"})
        self.approve(laptop)
        self.eventually(lambda:laptop.read()==["one"])
        self.assertEqual(self.granted(),f"{alex}/laptop {alex}/phone {hers}/phone")
        self.assertIn("ok",laptop.write("two"))
        self.assertIn("ok",phone.write("three"))
        self.assertEqual(phone.read(),["one","two","three"])
        self.assertEqual(blair.read(),["hers"])
        self.assertEqual(first.poll(),None)

        # A sign-in alone is not enough, and a sign-out counts at once.
        for wrong in ({"secret":blair.secret},{"device":"tablet"},{"token":blair.token},{"token":phone.token+"x"}):
            self.assertEqual(phone.ask("epoch",**wrong),{"error":"unauthenticated"})
        self.assertEqual(self.identity.ask("revoke",phone.token),"ok")
        self.assertEqual(phone.ask("epoch"),{"error":"unauthenticated"})
        self.assertEqual(phone.sign_in().epoch(),self.epoch)

        # Removing the laptop ends this gateway. The next one no longer knows it.
        old=self.epoch
        code,out=self.supervise("remove-device","--account",self.account(laptop),"--device","laptop")
        self.assertEqual((code,out["state"]),(0,"locked-out"))
        self.assertEqual(self.ended(first),("superseded",1))
        self.unreachable()
        self.assertEqual(self.supervise("status")[1]["state"],"locked-out")
        self.serve()
        self.assertEqual(self.epoch,old+2)
        self.assertEqual(self.granted(),f"{alex}/phone {hers}/phone")
        self.assertEqual(laptop.read(),{"error":"unauthenticated"})
        self.assertEqual(phone.read(),["one","two","three"])
        self.assertEqual(phone.write("queued-before",epoch=old),{"error":"stale_batch"})
        self.assertIn("ok",phone.write("four"))

    def test_the_real_client_queue_syncs_through_the_program(self):
        self.approve(self.phone);self.approve(self.laptop)
        self.serve()
        phone,laptop=self.phone.sign_in(),self.laptop.sign_in()
        scope=(INSTANCE,self.account(phone),"phone",*SCOPE.values())
        q=Queue(self.root/"queue.sqlite",scope,self.epoch)
        self.addCleanup(q.close)
        q.claim_dispatch()
        for i in range(3):
            q.enqueue(self.epoch,dict(id=f"m{i}",record=f"r{i}",base=0,schema=1,op="put",payload="0"+str(i)))
        self.assertEqual(laptop.read(),[])
        self.assertIn("ok",laptop.write("from-laptop"))
        def page(at):
            found=phone.ask({"pull":{"collection":SCOPE,"from":at,"limit":10}})["ok"]
            events=[dict(cursor=c["position"],record=c["record"],revision=c["revision"],schema=c["schema"],op="put",
                payload=base64.b64decode(c["op"]["put"]).hex()) for c in found["changes"]]
            return events,found["next"],found["more"]
        q.begin_bootstrap(self.epoch)
        events,at,more=page(None)
        self.assertFalse(more)
        q.apply_page(scope,self.epoch,0,events,at["position"],more)
        self.assertEqual(phone.ask({"acknowledge":{"collection":SCOPE,"at":at}}),{"ok":{}})
        q.acknowledge_bootstrap(scope,self.epoch,at["position"])
        token,batch=q.issue_attempt(self.epoch)
        push={"push":{"collection":SCOPE,"epoch":self.epoch,"changes":[dict(id=b["id"],record=b["record"],base=b["base"],
            schema=b["schema"],op={"put":base64.b64encode(bytes.fromhex(b["payload"])).decode()}) for b in batch]}}
        got=phone.ask(push)["ok"]["receipts"]
        self.assertEqual(phone.ask(push)["ok"]["receipts"],got)
        q.acknowledge(scope,self.epoch,[(b["id"],r["position"],r["revision"]) for b,r in zip(batch,got)],attempt=token)
        events,then,more=page(at)
        q.apply_delta(scope,self.epoch,at["position"],events,then["position"],more)
        position,records=q.replica_snapshot(self.epoch)
        self.assertEqual((position,[r[0] for r in records]),(4,["from-laptop","r0","r1","r2"]))
        self.assertEqual(laptop.read(),["from-laptop","r0","r1","r2"])

    def test_an_outage_never_admits_anyone_and_ends_by_itself(self):
        self.approve(self.phone)
        self.serve()
        phone=self.phone.sign_in()
        self.assertEqual(phone.read(),[])
        self.identity.ask("down","yes")
        for ask in ("epoch",{"pull":{"collection":SCOPE,"limit":1}}):
            self.assertEqual(phone.ask(ask),{"error":"identity_unavailable"})
        self.assertEqual(phone.write("lost"),{"error":"identity_unavailable"})
        self.identity.ask("down","no")
        self.assertIn("ok",phone.write("one"))
        docker("kill","--signal","KILL",CID)
        try:
            self.assertEqual(phone.write("two"),{"error":"uncertain"})
        finally:
            docker("start",CID)
        self.eventually(lambda:"ok" in phone.write("two"),30)
        self.assertEqual(phone.read(),["one","two"])

    def test_it_starts_only_when_everything_is_ready(self):
        self.approve(self.phone)
        def fails(reason):
            p,said=self.launch()
            self.assertEqual((said["state"],said["reason"],p.wait(timeout=20)),("not-started",reason,3))
            self.assertFalse(self.endpoint.is_socket())
            self.assertEqual(self.ledger_epoch(),0)
        self.identity.ask("down","yes")
        fails("unavailable")
        self.identity.ask("down","no")
        for key,value in (("listen",os.path.relpath(self.endpoint)),("listen",str(self.root/"shared"/"g.sock")),("extra",1),
                ("postgres",{**self.settings["postgres"],"login":"postgres"}),
                ("postgres",{**self.settings["postgres"],"deadline_seconds":11}),
                ("identity",{**self.settings["identity"],"audience":"other"}),
                ("identity",{**self.settings["identity"],"key_file":str(self.config)})):
            (self.root/"shared").mkdir(exist_ok=True)
            (self.root/"shared").chmod(0o755)
            self.configure(**{key:value})
            with self.subTest(key=key):fails("configuration")
        self.configure()
        self.config.chmod(0o620)
        fails("configuration")
        self.config.chmod(0o600)
        self.endpoint.write_text("not a socket")
        fails("configuration")
        self.endpoint.unlink()
        self.serve()

    def test_one_gateway_at_a_time_and_none_without_its_launcher(self):
        self.approve(self.phone)
        first=self.serve()
        phone=self.phone.sign_in()
        self.assertEqual(phone.read(),[])
        # A second start is refused before it could lock out the first.
        p,said=self.launch()
        self.assertEqual((said["state"],said["reason"],p.wait(timeout=20)),("not-started","already-running",3))
        self.assertIn("ok",phone.write("one"))
        self.assertEqual(self.ledger_epoch(),self.epoch)
        # The launcher dies without warning.
        first.send_signal(signal.SIGKILL)
        first.wait(timeout=10)
        self.eventually(lambda:not self.endpoint.exists())
        self.unreachable()
        # A program that was itself killed leaves its socket behind.
        second=self.serve()
        child=subprocess.run(["pgrep","-P",str(second.pid)],capture_output=True,text=True).stdout.split()
        self.assertEqual(len(child),1)
        os.kill(int(child[0]),signal.SIGKILL)
        self.assertEqual(self.ended(second),("gateway-failed",1))
        self.assertTrue(self.endpoint.exists())
        self.unreachable()
        third=self.serve()
        self.assertEqual(phone.read(),["one"])
        third.terminate()
        self.assertEqual(self.ended(third),("stopped",0))
        self.unreachable()
        # An old copy of the ledger and its witness cannot start a gateway.
        for path in self.paths:shutil.copy2(path,str(path)+".old")
        self.assertEqual(self.supervise("lock-out")[0],0)
        for path in self.paths:shutil.copy2(str(path)+".old",path)
        p,said=self.launch()
        self.assertEqual((said["state"],p.wait(timeout=20)),("authority-behind",1))

    def test_bad_slow_and_too_many_clients_do_not_stop_the_others(self):
        self.approve(self.phone)
        self.serve()
        phone=self.phone.sign_in()
        self.assertEqual(self.endpoint.stat().st_mode&0o777,0o600)
        for data in (b"\n",b"{}\n",b"[1]\n",b"\xff\n",b"{}\n{}\n",b"[" * 5000+b"\n"):
            self.assertEqual(self.raw(data),{"error":"malformed"},data[:20])
        try:
            self.assertEqual(self.raw(b"x"*(4<<20)),{"error":"malformed"})
        except (BrokenPipeError,ConnectionResetError):
            pass # Refused while still sending.
        good=json.dumps({"token":phone.token,"device":"phone","secret":phone.secret,"ask":"epoch"}).encode()+b"\n"
        self.assertEqual(self.raw(good),{"ok":{"epoch":self.epoch}})
        self.assertEqual(self.raw(good+good),{"error":"malformed"})
        big=phone.read()==[] and phone.write("big",body=os.urandom(64*1024))
        self.assertIn("ok",big)
        slow=[]
        try:
            for _ in range(7):
                s=socket.socket(socket.AF_UNIX);s.connect(str(self.endpoint));s.sendall(b"{");slow.append(s)
            time.sleep(.3)
            self.assertEqual(phone.epoch(),self.epoch)
            s=socket.socket(socket.AF_UNIX);s.connect(str(self.endpoint));s.sendall(b"{");slow.append(s)
            time.sleep(.3)
            try:
                self.assertEqual(phone.ask("epoch"),{"error":"busy"})
            except (BrokenPipeError,ConnectionResetError):
                pass
            # Unfinished requests are dropped after ten seconds.
            self.eventually(lambda:self.free(phone),15)
        finally:
            for s in slow:s.close()
        done=[]
        threads=[threading.Thread(target=lambda:done.append(phone.epoch())) for _ in range(6)]
        for t in threads:t.start()
        for t in threads:t.join(30)
        self.assertEqual(done,[self.epoch]*6)
    def free(self,phone):
        try:return "ok" in phone.ask("epoch")
        except OSError:return False

if __name__=="__main__":
    unittest.main(verbosity=2)
