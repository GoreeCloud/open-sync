"""Run only from gateway/test.sh. Synthetic people, a disposable database, a
stand-in Identity server and a disposable HTTPS proxy drive the real program,
launcher and commands."""
import base64
import contextlib
import hashlib
import http.client
import json
import os
import pathlib
import shutil
import signal
import socket
import ssl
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

CID,DATABASE,PROGRAMS,IDENTITY,CADDY=(sys.argv.pop(1) for _ in range(5))
INSTANCE="fixture-instance"
SCOPE={"app":"browser","profile":"default","name":"settings"}
COLLECTION="/".join(SCOPE.values())

def docker(*args,**kw):
    return subprocess.run(["docker",*args],check=True,capture_output=True,text=True,timeout=40,**kw).stdout.strip()
def sql(query):
    return docker("exec","-i",CID,"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-U","postgres",
                  "-d","opensync_fixture",input=query)

class Http(http.client.HTTPConnection):
    """HTTP over a Unix socket, with TLS inside for the proxy."""
    def __init__(self,path,tls=None,wait=20):
        super().__init__("gateway.test",timeout=wait)
        self.path,self.tls=str(path),tls
    def connect(self):
        s=socket.socket(socket.AF_UNIX)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self.sock=self.tls.wrap_socket(s,server_hostname="gateway.test") if self.tls else s

class Proxy:
    """Caddy with the documented settings. It has no network, only two sockets."""
    def __init__(self,test):
        self.folder=test.root/"proxy"
        self.folder.mkdir(mode=0o700)
        cert,key=self.folder/"cert.pem",self.folder/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes","-days","1",
            "-subj","/CN=gateway.test","-addext","subjectAltName=DNS:gateway.test","-addext","basicConstraints=critical,CA:FALSE",
            "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
        shutil.copy(ROOT/"gateway"/"open-sync.caddy",self.folder)
        (self.folder/"Caddyfile").write_text("""{
            admin off
            auto_https disable_redirects
            persist_config off
            servers {
                protocols h1 h2
                timeouts {
                    read_header 5s
                    read_body 20s
                }
            }
        }
        https://gateway.test {
            bind unix//proxy/proxy.sock
            tls /proxy/cert.pem /proxy/key.pem
            log
            import /proxy/open-sync.caddy /run/open-sync/gateway.sock
        }
        """)
        self.name="open-sync-fixture-proxy-"+os.urandom(8).hex()
        test.addCleanup(subprocess.run,["docker","rm","-f","-v",self.name],capture_output=True)
        docker("run","-d","--pull","never","--name",self.name,"--network","none","--memory","512m","--pids-limit","128",
            "--read-only","--cap-drop","ALL","--cap-add","NET_BIND_SERVICE","--security-opt","no-new-privileges",
            "--user",f"{os.getuid()}:{os.getgid()}","-e","XDG_DATA_HOME=/tmp","-e","XDG_CONFIG_HOME=/tmp","--tmpfs","/tmp",
            "-v",f"{self.folder}:/proxy","-v",f"{test.endpoint.parent}:/run/open-sync",
            CADDY,"caddy","run","--config","/proxy/Caddyfile","--adapter","caddyfile")
        self.path,self.tls=self.folder/"proxy.sock",ssl.create_default_context(cafile=str(cert))
        test.eventually(self.path.is_socket)
    def logs(self):
        p=subprocess.run(["docker","logs",self.name],check=True,capture_output=True,text=True,timeout=20)
        return p.stdout+p.stderr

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
                "key_file":str(self.root/"identity"/"client.key"),"roots_file":str(self.root/"identity"/"roots.pem")},
            "consent":{"address":self.identity.issuer.removesuffix("/a"),"audience":"shield-api","scope":"shield.consent.read",
                "purposes":{"browser":"demo-app-sync"},"roots_file":str(self.root/"identity"/"roots.pem")}}
        self.configure()
        self.operators=self.root/"operators.json"
        self.operators.write_text(json.dumps({"issuer":self.identity.issuer,"audience":"opensync-api",
            "scope":"opensync.devices.manage","clients":["sync-admin"],"operators":["operator-1"],
            "key_file":str(self.root/"identity"/"client.key"),"roots_file":str(self.root/"identity"/"roots.pem")}))
        self.operators.chmod(0o600)
        # Accounts are unique per test because the database outlives it.
        self.tag=os.urandom(4).hex()
        self.phone=Device(self,"alex","phone")
        self.laptop=Device(self,"alex","laptop")
        self.blair=Device(self,"blair","phone")
        self.launchers=[]
        self.addCleanup(self.stop_all)
        self.proxy=None
        self.epoch=None

    def configure(self,**changes):
        self.config.write_text(json.dumps({**self.settings,**changes}))
        self.config.chmod(0o600)

    def options(self):
        return ["--ledger",str(self.paths[0]),"--witness",str(self.paths[1]),"--instance",INSTANCE,
            "--fence-program",PROGRAMS+"/open-sync-fence","--socket",DATABASE,
            "--database","opensync_fixture","--login","open_sync_recoverer"]
    def supervise(self,command,*more,token=None):
        """Commands that change who may sync get a fresh operator sign-in."""
        if command in ("approve-device","remove-device","release"):
            more=("--operator-program",PROGRAMS+"/open-sync-operator","--operator-config",str(self.operators),*more)
            if token is None:token=self.identity.ask("operator","operator-1","0")
        p=subprocess.run([sys.executable,"-B",str(STORAGE/"recovery_supervisor.py"),command,*self.options(),*more],
            input=token or "",capture_output=True,text=True,timeout=40)
        if token:self.assertNotIn(token,p.stdout+p.stderr)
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

    def post(self,body,address="/v1",kind="application/json",proxy=None):
        """(status, answer) for one request, through the proxy if there is one."""
        proxy=self.proxy if proxy is None else proxy
        link=Http(proxy.path,proxy.tls) if proxy else Http(self.endpoint)
        try:
            link.request("POST",address,body,{"Content-Type":kind})
            answer=link.getresponse()
            return answer.status,answer.read()
        finally:
            link.close()
    def raw(self,data,wait=20):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(wait)
            s.connect(str(self.endpoint))
            s.sendall(data)
            got=b""
            while part:=s.recv(1<<20):got+=part
        return got
    def send(self,request):
        status,answer=self.post(json.dumps(request))
        self.assertEqual(status,200)
        return json.loads(answer)
    def unreachable(self):
        with self.assertRaises((ConnectionRefusedError,FileNotFoundError)):self.raw(b"\r\n")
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
        self.assertEqual((code,out["state"]),(0,"closed"))
        self.assertEqual(self.ended(first),("superseded",1))
        self.unreachable()
        self.assertEqual(self.supervise("status")[1]["state"],"closed")
        self.serve()
        self.assertEqual(self.epoch,old+2)
        self.assertEqual(self.granted(),f"{alex}/phone {hers}/phone")
        self.assertEqual(laptop.read(),{"error":"unauthenticated"})
        self.assertEqual(phone.read(),["one","two","three"])
        self.assertEqual(phone.write("queued-before",epoch=old),{"error":"stale_batch"})
        self.assertIn("ok",phone.write("four"))

    def test_only_a_signed_in_operator_changes_who_may_sync(self):
        self.approve(self.phone)
        gateway=self.serve()
        phone=self.phone.sign_in()
        self.assertEqual(phone.read(),[])
        self.assertIn("ok",phone.write("one"))
        ask=self.identity.ask
        revoked=ask("operator","operator-1","0")
        self.assertEqual(ask("revoke",revoked),"ok")
        account=self.account(phone)
        remove=("remove-device","--account",account,"--device","phone")
        add=("approve-device","--subject","subject-blair","--account",self.account(self.blair),"--device","phone",
            "--digest",self.blair.digest,"--collection",COLLECTION)
        def refused(state,token):
            before=self.supervise("devices")
            for command in (remove,add,("release",)):
                self.assertEqual(self.supervise(*command,token=token),(3,{"state":state}))
            self.assertEqual(self.supervise("devices"),before)
        # A family member's sign-in, someone who was not named, an old, an
        # ended, a changed and a missing sign-in.
        for token in (phone.token,ask("operator","subject-alex","0"),ask("operator","operator-1","400"),
                revoked,ask("operator","operator-1","0")+"x","nonsense"):
            with self.subTest(token=token[:12]):refused("not-signed-in",token)
        good=ask("operator","operator-1","0")
        # Gone altogether, or only when asked about the token itself.
        for outage in ("down","mute"):
            ask(outage,"yes")
            refused("identity-unavailable",good)
            ask(outage,"no")
        # An operator's token opens no one's data.
        self.assertEqual(phone.ask("epoch",token=good),{"error":"unauthenticated"})
        self.assertEqual(phone.read(),["one"])
        self.assertEqual(gateway.poll(),None)

        # Locking out works without Identity, and survives every restart.
        ask("down","yes")
        self.assertEqual(self.supervise("lock-out")[1]["state"],"locked-out")
        ask("down","no")
        self.assertEqual(self.ended(gateway),("superseded",1))
        for _ in range(2):
            p,said=self.launch()
            self.assertEqual((said["state"],p.wait(timeout=20)),("locked-out",1))
        self.unreachable()
        self.assertEqual(self.supervise("release",token=phone.token)[0],3)
        self.assertEqual(self.supervise("release")[1]["state"],"closed")
        self.serve()
        self.assertEqual(phone.read(),["one"])
        rows=[(h["action"],h["operator"]) for h in self.supervise("devices")[1]["history"]]
        self.assertEqual(rows,[("provision",None),("approve","operator-1"),("recover",None),
            ("lock-out",None),("release","operator-1"),("recover",None)])

    def test_nothing_syncs_unless_its_owner_agrees(self):
        for device in (self.phone,self.laptop,self.blair):self.approve(device)
        self.identity.ask("consent","subject-alex","no")
        # The gateway starts without GoreeShield and refuses until it answers.
        self.identity.ask("shield-down","yes")
        gateway=self.serve()
        phone,laptop,blair=(d.sign_in() for d in (self.phone,self.laptop,self.blair))
        at={"epoch":self.epoch,"generation":1,"position":0}
        change={"id":"m","record":"r","base":0,"schema":1,"op":"delete"}
        everything=({"begin":{"collection":SCOPE}},{"pull":{"collection":SCOPE,"limit":1}},
            {"acknowledge":{"collection":SCOPE,"at":at}},{"push":{"collection":SCOPE,"epoch":self.epoch,"changes":[change]}})
        def refused(device,why):
            for ask in everything:self.assertEqual(device.ask(ask),{"error":why})
            self.assertEqual(device.epoch(),self.epoch)
        refused(blair,"consent_unavailable")
        self.identity.ask("shield-down","no")
        self.assertEqual(blair.read(),[])
        self.assertIn("ok",blair.write("hers"))
        for device in (phone,laptop):refused(device,"consent_required")
        stored=lambda:sql(f"""SELECT count(*) FROM open_sync.events e JOIN open_sync.scopes s ON s.id=e.scope_id
            WHERE s.account='{self.account(phone)}';""")
        self.assertEqual(stored(),"0")

        self.identity.ask("consent","subject-alex","yes")
        self.assertEqual(phone.read(),[])
        self.assertIn("ok",phone.write("one"))
        self.assertEqual(laptop.read(),["one"])
        # Withdrawing counts at the next request, on every device, and only for Alex.
        self.identity.ask("consent","subject-alex","no")
        for device in (phone,laptop):refused(device,"consent_required")
        self.assertEqual(blair.read(),["hers"])
        # What was already stored stays, and agreeing again continues from there.
        self.assertEqual(stored(),"1")
        self.identity.ask("shield-down","yes")
        refused(phone,"consent_unavailable")
        self.identity.ask("shield-down","no")
        self.identity.ask("consent","subject-alex","yes")
        self.assertIn("ok",phone.write("two"))
        self.assertEqual(laptop.read(),["one","two"])
        self.assertEqual(gateway.poll(),None)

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
        # Identity is not even asked about a device that was never approved.
        self.assertEqual(self.blair.sign_in().ask("epoch"),{"error":"unauthenticated"})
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
                ("consent",None),("consent",{**self.settings["consent"],"purposes":{}}),
                ("consent",{**self.settings["consent"],"scope":"shield.choices.write"}),
                ("consent",{**self.settings["consent"],"address":"http://localhost"}),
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
        malformed=(400,b'{"error":"malformed"}')
        good=json.dumps({"token":phone.token,"device":"phone","secret":phone.secret,"ask":"epoch"}).encode()
        for data in (b"",b"{}",b"[1]",b"\xff",b"{}{}",b"["*5000,good+good):
            self.assertEqual(self.post(data),malformed,data[:20])
        self.assertEqual(self.post(good),(200,b'{"ok":{"epoch":%d}}'%self.epoch))
        self.assertEqual(self.post(good,address="/v1?token="+phone.token)[0],404)
        self.assertEqual(self.post(good,kind="text/plain")[0],415)
        self.assertTrue(self.raw(b"nonsense\r\n\r\n").startswith(b"HTTP/1.1 400 "))
        big=phone.read()==[] and phone.write("big",body=os.urandom(64*1024))
        self.assertIn("ok",big)
        # Sixteen unfinished requests take every place, for ten seconds at most.
        with self.unfinished(Http,self.endpoint,16):
            start=time.monotonic()
            self.assertEqual(phone.epoch(),self.epoch)
            self.assertLess(time.monotonic()-start,14)

    def test_nobody_can_use_up_the_turns_of_others(self):
        for device in (self.phone,self.laptop,self.blair):self.approve(device)
        self.serve()
        phone,laptop,blair=(d.sign_in() for d in (self.phone,self.laptop,self.blair))
        stranger=Device(self,"alex","phone")
        stranger.token=phone.token
        # Every accepted request now takes more than 0.3 seconds, one at a time.
        self.identity.ask("slow","300")
        stop,answers=threading.Event(),{"phone":[],"stranger":[]}
        def insist(name,device):
            while not stop.is_set():answers[name].append(json.dumps(device.ask("epoch")))
        threads=[threading.Thread(target=insist,args=who) for who in [("phone",phone)]*8+[("stranger",stranger)]*8]
        try:
            for t in threads:t.start()
            time.sleep(1)
            waits=[]
            for device in (blair,laptop)*4:
                start=time.monotonic()
                self.assertEqual(device.ask("epoch"),{"ok":{"epoch":self.epoch}})
                waits.append(time.monotonic()-start)
        finally:
            stop.set()
            for t in threads:t.join(30)
        # Their own request and the one before it, with room for a busy machine.
        self.assertLess(max(waits),1.5,waits)
        good,busy=json.dumps({"ok":{"epoch":self.epoch}}),json.dumps({"error":"busy","retry_after":1})
        self.assertEqual(set(answers["phone"]),{good,busy})
        self.assertEqual(set(answers["stranger"]),{json.dumps({"error":"unauthenticated"})})
        # Strangers never waited for a turn.
        self.assertGreater(len(answers["stranger"]),answers["phone"].count(good)*4)
        self.identity.ask("slow","0")
        self.assertEqual(phone.epoch(),self.epoch)

    @contextlib.contextmanager
    def unfinished(self,kind,path,count,tls=None):
        """Clients that announce a request and then stop sending."""
        links=[kind(path,tls) for _ in range(count)]
        try:
            for link in links:
                link.putrequest("POST","/v1")
                link.putheader("Content-Type","application/json")
                link.putheader("Content-Length","2000000")
                link.endheaders(b"{" * 70000)
            time.sleep(.5)
            yield
        finally:
            for link in links:link.close()

    def test_devices_elsewhere_sync_through_an_https_proxy(self):
        self.approve(self.phone);self.approve(self.laptop)
        self.proxy=Proxy(self)
        self.assertEqual(self.post(b"{}")[0],502)
        first=self.serve()
        phone,laptop=self.phone.sign_in(),self.laptop.sign_in()
        self.assertEqual(phone.read(),[])
        # The largest batch there is, sent and read back.
        bodies=[os.urandom(64*1024) for _ in range(32)]
        changes=[{"id":f"m{i}","record":f"r{i}","base":0,"schema":1,"op":{"put":base64.b64encode(b).decode()}}
            for i,b in enumerate(bodies)]
        push={"push":{"collection":SCOPE,"epoch":self.epoch,"changes":changes}}
        receipts=phone.ask(push)
        self.assertEqual([r["position"] for r in receipts["ok"]["receipts"]],list(range(1,33)))
        self.assertEqual(phone.ask(push),receipts)
        self.assertEqual(laptop.read(),[f"r{i}" for i in range(32)])
        everything={"pull":{"collection":SCOPE,"limit":100}}
        got=laptop.ask(everything)["ok"]["changes"]
        self.assertEqual([base64.b64decode(c["op"]["put"]) for c in got],bodies)
        # Refusals arrive unchanged, and what the gateway never sees has another status.
        self.assertEqual(laptop.ask("epoch",secret=phone.secret),{"error":"unauthenticated"})
        self.assertEqual(self.post(b"{}"),(400,b'{"error":"malformed"}'))
        self.assertEqual(self.post(b"x"*2_990_000)[0],413)
        # The proxy refuses anything larger by its announced size alone.
        link=Http(self.proxy.path,self.proxy.tls)
        link.putrequest("POST","/v1")
        link.putheader("Content-Length","3000001")
        link.endheaders()
        self.assertEqual(link.getresponse().status,413)
        link.close()

        # Slow devices wait at the proxy, not in the gateway's few places.
        def prompt(seconds):
            start=time.monotonic()
            self.assertEqual(phone.epoch(),self.epoch)
            self.assertLess(time.monotonic()-start,seconds)
        with self.unfinished(Http,self.proxy.path,40,self.proxy.tls):
            for _ in range(5):prompt(3)
        some={"pull":{"collection":SCOPE,"limit":8}}
        request=json.dumps({"token":laptop.token,"device":"laptop","secret":laptop.secret,"ask":some})
        readers=[Http(self.proxy.path,self.proxy.tls) for _ in range(24)]
        waits=[]
        try:
            for link in readers:
                start=time.monotonic()
                link.request("POST","/v1",request,{"Content-Type":"application/json"})
                answer=link.getresponse()
                waits.append(time.monotonic()-start)
                self.assertGreater(int(answer.headers["Content-Length"]),500_000)
            # Unread answers would otherwise hold every place for ten seconds.
            self.assertLess(max(waits),5,waits)
            prompt(5)
        finally:
            for link in readers:link.close()

        # A stopped gateway is an error of the proxy, and a new one needs no change there.
        first.terminate()
        self.assertEqual(self.ended(first),("stopped",0))
        self.assertEqual(self.post(b"{}")[0],502)
        self.serve()
        self.assertEqual(phone.read(),[f"r{i}" for i in range(32)])

        logs=self.proxy.logs()
        self.assertIn('"uri":"/v1"',logs)
        for secret in (phone.token,phone.secret,laptop.token,laptop.secret,changes[0]["op"]["put"][:40],"r31"):
            self.assertNotIn(secret,logs)

if __name__=="__main__":
    unittest.main(verbosity=2)
