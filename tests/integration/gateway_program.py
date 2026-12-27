"""Run only from gateway/test.sh. Synthetic people, a disposable database, a
stand-in Identity server and a disposable HTTPS proxy drive the real program,
launcher and commands."""
import base64
import contextlib
import hashlib
import html
import http.client
import json
import os
import pathlib
import re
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
import urllib.parse

ROOT=pathlib.Path(__file__).resolve().parents[2]
STORAGE=ROOT/"storage"/"sqlite"
sys.path.insert(0,str(STORAGE))
from queue_store import Queue
from recovery_witness import WitnessedAuthority

CID,DATABASE,PROGRAMS,IDENTITY,CADDY,SEALING=(sys.argv.pop(1) for _ in range(6))
INSTANCE="fixture-instance"
SCOPE={"app":"browser","profile":"default","name":"settings"}
COLLECTION="/".join(SCOPE.values())

def docker(*args,**kw):
    return subprocess.run(["docker",*args],check=True,capture_output=True,text=True,timeout=40,**kw).stdout.strip()
def sql(query):
    return docker("exec","-i",CID,"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-U","postgres",
                  "-d","opensync_fixture",input=query)

def locked(content):
    """Has the form of a locked value and is none. The server cannot tell; that
    real ones work as well is shown with the real library."""
    seed=hashlib.sha512(content).digest()
    filled=content+b"\x80"
    return b"GCSYNC\x01\x01"+seed[:40]+filled+bytes(-len(filled)%256)+seed[40:56]
# The most that fits into one record.
FULL=65279

class Sealing:
    """The real library, as an app on one device would use it."""
    def __init__(self,code=None):
        self.code=code or self.run(dict(ask="code"))
        self.keys=self.run(dict(ask="keys",code=self.code,app=SCOPE["app"]))
        self.name=bytes.fromhex(self.keys)[3+32:3+48]
    def run(self,ask):
        p=subprocess.run([SEALING],input=json.dumps(ask)+"\n",check=True,capture_output=True,text=True,timeout=20)
        return json.loads(p.stdout)
    def place(self,record,revision):
        return dict(keys=self.keys,app=SCOPE["app"],profile=SCOPE["profile"],collection=SCOPE["name"],
            record=record,revision=revision,schema=1)
    def seal(self,record,revision,content):
        return bytes.fromhex(self.run({**self.place(record,revision),"ask":"seal","content":content.hex()})["value"])
    def look(self,change,held=None):
        """What a value from the server is, and its content. `held` is what this
        device had before, as revision and value."""
        got=self.run({**self.place(change["record"],change["revision"]),"ask":"open","value":value(change).hex(),
            "held":held and dict(revision=held[0],value=held[1].hex())})
        (what,found),=got.items()
        return what,found if what=="error" else bytes.fromhex(found)
    def open(self,change):
        what,found=self.look(change)
        return found if what=="current" else None
    def again(self,record,revision,body,to,all=()):
        """The value, locked again as revision `to`, or the unknown keys in `all`."""
        got=self.run({**self.place(record,revision),"ask":"again","value":body.hex(),"to":to,"all":[v.hex() for v in all]})
        return bytes.fromhex(got["value"]) if "value" in got else got
    def change(self,how,code,all=()):
        """The device keeps the answer, or stays as it was."""
        keys=self.run(dict(ask=how,keys=self.keys,app=SCOPE["app"],code=code,all=[v.hex() for v in all]))
        self.keys=keys or self.keys
        return keys is not None

def value(change):
    return base64.b64decode(change["op"]["put"])

class Http(http.client.HTTPConnection):
    """HTTP over a Unix socket."""
    def __init__(self,path,wait=20):
        super().__init__("gateway.test",timeout=wait)
        self.path=str(path)
    def connect(self):
        s=socket.socket(socket.AF_UNIX)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self.sock=s

class Https(http.client.HTTPConnection):
    """One client of the proxy, with an address of its own."""
    def __init__(self,proxy,address,wait):
        super().__init__("gateway.test",timeout=wait)
        self.proxy,self.address=proxy,address
    def connect(self):
        s=socket.create_connection(("127.0.0.1",self.proxy.port),self.timeout,(self.address,0))
        self.sock=self.proxy.tls.wrap_socket(s,server_hostname="gateway.test")

class Proxy:
    """Caddy with the documented settings, on a port of this computer only. Every
    address that starts with 127 is this computer, so each client can have its own."""
    def __init__(self,test,log=True):
        self.folder=test.root/"proxy"
        self.folder.mkdir(mode=0o700)
        cert,key=self.folder/"cert.pem",self.folder/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes","-days","1",
            "-subj","/CN=gateway.test","-addext","subjectAltName=DNS:gateway.test","-addext","basicConstraints=critical,CA:FALSE",
            "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
        shutil.copy(ROOT/"gateway"/"open-sync.caddy",self.folder)
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            self.port=s.getsockname()[1]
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
        https://gateway.test:PORT {
            bind 127.0.0.1
            tls /proxy/cert.pem /proxy/key.pem
            LOG
            import /proxy/open-sync.caddy /run/open-sync/gateway.sock
        }
        """.replace("PORT",str(self.port)).replace("LOG","log" if log else ""))
        self.name="open-sync-fixture-proxy-"+os.urandom(8).hex()
        test.addCleanup(subprocess.run,["docker","rm","-f","-v",self.name],capture_output=True)
        docker("run","-d","--pull","never","--name",self.name,"--network","host","--memory","256m","--pids-limit","128",
            "--read-only","--cap-drop","ALL","--cap-add","NET_BIND_SERVICE","--security-opt","no-new-privileges",
            "--user",f"{os.getuid()}:{os.getgid()}","-e","XDG_DATA_HOME=/tmp","-e","XDG_CONFIG_HOME=/tmp","--tmpfs","/tmp",
            "-v",f"{self.folder}:/proxy","-v",f"{test.endpoint.parent}:/run/open-sync",
            CADDY,"caddy","run","--config","/proxy/Caddyfile","--adapter","caddyfile")
        self.tls=ssl.create_default_context(cafile=str(cert))
        test.eventually(self.listens)
    def listens(self):
        with socket.socket() as s:return s.connect_ex(("127.0.0.1",self.port))==0
    def link(self,address="127.0.0.1",wait=20):
        return Https(self,address,wait)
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
        self.token,self.address=None,"127.0.0.1"
    def sign_in(self):
        self.token=self.test.identity.ask("token","subject-"+self.person)
        return self
    def ask(self,ask,**change):
        return self.test.send({"token":self.token,"device":self.name,"secret":self.secret,"ask":ask,**change},self.address)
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
    def write(self,record,epoch=None,base=0,mid=None,body=locked(b"synthetic")):
        epoch=self.test.epoch if epoch is None else epoch
        return self.ask({"push":{"collection":SCOPE,"epoch":epoch,"changes":[{"id":mid or record,
            "record":record,"base":base,"schema":1,"op":{"put":base64.b64encode(body).decode()}}]}})

class Program(unittest.TestCase):
    def setUp(self):
        info=json.loads(docker("inspect",CID))[0]
        if not info["Name"].startswith("/open-sync-fixture-") or info["HostConfig"]["NetworkMode"]!="none":
            raise RuntimeError("not an isolated Open Sync fixture")
        # A database belongs to one ledger, and every test has a new one.
        sql("""TRUNCATE open_sync.scopes CASCADE;
            UPDATE open_sync.recovery_fence SET epoch=0,grants_epoch=0,origin=NULL,instance=NULL;""")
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
                "purposes":{"browser":"demo-app-sync"},"roots_file":str(self.root/"identity"/"roots.pem")},
            "withdrawals":{"client":"opensync-cleanup","scope":"shield.withdrawals.read","key_file":str(self.root/"identity"/"cleaner.key")},
            "locked_by_app":[]}
        self.configure()
        self.operators=self.root/"operators.json"
        self.operators.write_text(json.dumps({"issuer":self.identity.issuer,"audience":"opensync-api",
            "scope":"opensync.devices.manage","clients":["sync-admin"],"operators":["operator-1"],
            "sign_in":{"client":"sync-admin","port":self.sign_in_port()},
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

    def sign_in_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            self.port=s.getsockname()[1]
        return self.port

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
            more=("--operator-program",PROGRAMS+"/open-sync-operator","--operator-config",str(self.operators),
                "--operator-token-stdin",*more)
            if token is None:token=self.identity.ask("operator","operator-1","0")
        p=subprocess.run([sys.executable,"-B",str(STORAGE/"recovery_supervisor.py"),command,*self.options(),*more],
            input=token or "",capture_output=True,text=True,timeout=40)
        if token:self.assertNotIn(token,p.stdout+p.stderr)
        return p.returncode,p.stdout and json.loads(p.stdout)
    def with_browser(self,command,*more):
        """Starts a command that waits for an operator. Returns it and its link."""
        p=subprocess.Popen([sys.executable,"-B",str(STORAGE/"recovery_supervisor.py"),command,*self.options(),
            "--operator-program",PROGRAMS+"/open-sync-operator","--operator-config",str(self.operators),*more],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
            # A test runner in the background ignores Ctrl+C, and its children would too.
            preexec_fn=lambda:signal.signal(signal.SIGINT,signal.default_int_handler))
        def tidy():
            if p.poll() is None:p.kill()
            p.communicate()
        self.addCleanup(tidy)
        for line in p.stderr:
            if "http://" in line:return p,line.strip()
        self.fail("no link: "+p.stdout.read())
    def result(self,p):
        out,err=p.communicate(timeout=20)
        return p.returncode,json.loads(out),err
    def get(self,address,method="GET",**headers):
        """(status, text, headers), as a browser on this computer would."""
        at=urllib.parse.urlsplit(address)
        if at.scheme=="https":
            # The stand-in's certificate has no names that OpenSSL could follow.
            trust=ssl._create_unverified_context()
            link=http.client.HTTPSConnection(at.hostname,at.port,timeout=20,context=trust)
        else:
            self.assertEqual(at.netloc,f"127.0.0.1:{self.port}")
            link=http.client.HTTPConnection(at.hostname,at.port,timeout=20)
        with contextlib.closing(link):
            link.request(method,at.path+("?"+at.query if at.query else ""),headers=headers)
            answer=link.getresponse()
            return answer.status,answer.read().decode(),answer.headers
    def sign_in_there(self,link):
        """Reads the page, presses its button and returns where Identity sends the browser."""
        status,shown,_=self.get(link)
        self.assertEqual(status,200)
        button=re.findall(r'<a class="main" href="([^"]+)"',shown)
        self.assertEqual(len(button),1)
        status,_,headers=self.get(html.unescape(button[0]))
        self.assertEqual(status,302)
        return shown,headers["Location"]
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

    def post(self,body,address="/v1",kind="application/json",source="127.0.0.1"):
        """(status, answer) for one request, through the proxy if there is one."""
        link=self.proxy.link(source) if self.proxy else Http(self.endpoint)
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
    def flood_once(self,body,source="127.0.0.1"):
        """The status, or None if the request was cut off while it was sent."""
        try:return self.post(body,source=source)[0]
        except (OSError,http.client.HTTPException):return None
    def send(self,request,source="127.0.0.1"):
        status,answer=self.post(json.dumps(request),source=source)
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
        self.assertEqual(phone.write("one",body=locked(b"other")),{"error":"replay_mismatch"})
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

    def test_an_operator_signs_in_with_the_browser(self):
        ask,account=self.identity.ask,self.account(self.phone)
        add=("approve-device","--subject","subject-alex","--account",account,"--device","phone",
            "--digest",self.phone.digest,"--collection",COLLECTION)
        ask("browser","operator-1","0")
        p,link=self.with_browser(*add)
        # The page says what the sign-in is for, and nothing on it comes from elsewhere.
        status,shown,headers=self.get(link)
        for words in ("Let phone sync?",account,"browser: settings","Sign in with Identity"):self.assertIn(words,shown)
        self.assertNotIn(self.phone.digest,shown)
        self.assertIn("default-src 'none'",headers["Content-Security-Policy"])
        self.assertEqual((headers["Cache-Control"],headers["Referrer-Policy"]),("no-store","no-referrer"))
        for name in ("page.css","art.svg","band.svg","icon.svg"):
            self.assertEqual(self.get(f"http://127.0.0.1:{self.port}/{name}")[0],200)
        # Whatever else arrives changes nothing and does not end the sign-in.
        _,back=self.sign_in_there(link)
        here=f"http://127.0.0.1:{self.port}"
        other=re.sub("state=[^&]+","state=guessed",back)
        elsewhere=re.sub("iss=[^&]+","iss=https%3A%2F%2Felsewhere.invalid",back)
        for address,more in ((here+"/",{}),(link[:-1],{}),(here+"/callback",{}),(other,{}),(elsewhere,{}),
                (back+"&code=second",{}),(back,{"Host":"localhost:%d"%self.port}),(back,{"Host":"evil.invalid"})):
            with self.subTest(address=address,more=more):
                status,text,_=self.get(address,**more)
                self.assertIn(status,(400,404))
                self.assertIn("This link does not work",text)
        self.assertEqual(self.get(back,method="POST")[0],404)
        self.assertEqual(p.poll(),None)
        # Browsers open connections that they never use.
        idle=[socket.create_connection(("127.0.0.1",self.port)) for _ in range(5)]
        busy,_=self.supervise_busy(*add)
        self.assertEqual(busy,(3,{"state":"sign-in-busy"}))
        status,text,_=self.get(back)
        self.assertEqual((status,"You are signed in" in text),(200,True))
        for s in idle:s.close()
        code,out,err=self.result(p)
        self.assertEqual((code,out["state"]),(0,"approved"))
        # Nobody has seen the token, and the session at Identity is over.
        self.assertNotIn("eyJ",json.dumps(out)+err+text+shown)
        self.assertEqual(ask("ended"),"[refresh-1]")
        listed=self.supervise("devices")[1]
        self.assertEqual([(d["account"],d["device"]) for d in listed["devices"]],[(account,"phone")])
        self.assertEqual(listed["history"][-1]["operator"],"operator-1")
        with self.assertRaises(ConnectionRefusedError):self.get(back)

        def refused(state,status,words,*command):
            p,link=self.with_browser(*command)
            _,back=self.sign_in_there(link)
            got,text,_=self.get(back)
            self.assertEqual((got,words in text,"Nothing was changed" in text),(status,True,True))
            code,out,_=self.result(p)
            self.assertEqual((code,out),(3,{"state":state}))
            self.assertEqual(self.supervise("devices")[1],listed)
        remove=("remove-device","--account",account,"--device","phone")
        for who,age in (("subject-alex","0"),("operator-1","400")):
            ask("browser",who,age)
            refused("not-signed-in",403,"not allowed",*remove)
        self.assertEqual(ask("ended"),"[refresh-1 refresh-1 refresh-1]")
        ask("browser","nobody")
        refused("not-signed-in",200,"was not finished","release")
        ask("browser","operator-1","0")
        ask("mute","yes")
        refused("identity-unavailable",503,"did not answer",*remove)
        ask("mute","no")

        # Stopping the command changes nothing. Mistakes are found before anyone signs in.
        p,link=self.with_browser(*remove)
        p.send_signal(signal.SIGINT)
        code,out,err=self.result(p)
        self.assertEqual((code,out,"Traceback" in err),(3,{"state":"not-signed-in"},False))
        self.assertEqual(self.supervise("devices")[1],listed)
        # Even a killed command takes its page with it.
        p,link=self.with_browser(*remove)
        p.kill()
        def gone():
            try:self.get(link)
            except ConnectionRefusedError:return True
        self.eventually(gone)
        for wrong in (("remove-device","--account",account,"--device","two words"),(*add[:-1],"only-one")):
            p=subprocess.run([sys.executable,"-B",str(STORAGE/"recovery_supervisor.py"),wrong[0],*self.options(),
                "--operator-program",PROGRAMS+"/open-sync-operator","--operator-config",str(self.operators),*wrong[1:]],
                capture_output=True,text=True,timeout=20)
            self.assertEqual((p.returncode,p.stdout,"http" in p.stderr),(2,"",False))
        p,link=self.with_browser(*remove)
        shown,back=self.sign_in_there(link)
        self.assertIn("Stop phone from syncing?",shown)
        self.assertEqual(self.get(back)[0],200)
        self.assertEqual(self.result(p)[0],0)
        self.assertEqual(self.supervise("devices")[1]["devices"],[])

    def supervise_busy(self,*command):
        """The same command again while the first one waits."""
        p=subprocess.run([sys.executable,"-B",str(STORAGE/"recovery_supervisor.py"),command[0],*self.options(),
            "--operator-program",PROGRAMS+"/open-sync-operator","--operator-config",str(self.operators),*command[1:]],
            stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=40)
        return (p.returncode,json.loads(p.stdout)),p.stderr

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

    def forget(self,device,app="browser"):
        return device.ask({"forget":{"app":app}})
    def stored(self,device):
        return sql(f"""SELECT count(*) FROM open_sync.events e JOIN open_sync.scopes s ON s.id=e.scope_id
            WHERE s.account='{self.account(device)}';""")
    def written_down(self):
        return self.supervise("devices")[1]["deletions"]

    def test_one_request_deletes_one_persons_application_for_good(self):
        for device in (self.phone,self.laptop,self.blair):self.approve(device)
        gateway=self.serve()
        phone,laptop,blair=(d.sign_in() for d in (self.phone,self.laptop,self.blair))
        for device in (phone,laptop,blair):self.assertEqual(device.read(),[])
        self.assertIn("ok",phone.write("one"))
        self.assertIn("ok",laptop.write("two"))
        self.assertIn("ok",blair.write("hers"))
        backup=docker("exec",CID,"pg_dump","-U","postgres","-d","opensync_fixture","--schema=open_sync","--clean")
        place=laptop.ask({"pull":{"collection":SCOPE,"limit":9}})["ok"]
        self.assertEqual((place["start"],place["next"]["position"]),(0,2))

        # Another application, somebody else's sign-in, no sign-in.
        self.assertEqual(self.forget(phone,"keyboard"),{"error":"denied"})
        for wrong in ({"token":blair.token},{"token":"x"},{"secret":blair.secret}):
            self.assertEqual(phone.ask({"forget":{"app":"browser"}},**wrong),{"error":"unauthenticated"})
        self.assertEqual((self.stored(phone),self.written_down()),("2",[]))

        # It works after withdrawing consent, and even without GoreeShield.
        self.identity.ask("consent","subject-alex","no")
        self.identity.ask("shield-down","yes")
        for _ in range(2):self.assertEqual(self.forget(phone),{"ok":{}})
        self.identity.ask("shield-down","no")
        self.assertEqual((self.stored(phone),self.stored(blair)),("0","1"))
        self.identity.ask("consent","subject-alex","yes")
        # The other device is told before it can send anything.
        self.assertEqual(laptop.write("three"),{"error":"catch_up_first"})
        self.assertEqual(laptop.ask({"pull":{"collection":SCOPE,"from":place["next"],"limit":9}}),{"error":"invalid_position"})
        self.assertEqual(laptop.read(),[])
        found=laptop.ask({"pull":{"collection":SCOPE,"limit":9}})["ok"]
        self.assertEqual((found["start"],found["next"]["position"]),(3,3))
        self.assertIn("ok",blair.write("later"))
        known=[{"account":self.account(phone),"collection":COLLECTION,"position":3}]
        self.eventually(lambda:self.written_down()==known)
        self.assertEqual(gateway.poll(),None)

        # Yesterday's backup still has everything. It is gone again before anyone connects.
        gateway.terminate()
        self.assertEqual(self.ended(gateway),("stopped",0))
        sql(backup)
        self.assertEqual(self.stored(phone),"2")
        self.serve()
        self.assertEqual((self.stored(phone),self.stored(blair)),("0","1"))
        self.assertEqual(phone.read(),[])
        self.assertEqual(blair.read(),["hers"])
        self.assertIn("ok",phone.write("one"))
        self.assertEqual(laptop.read(),["one"])
        self.assertEqual(self.written_down(),known)

    def restart(self,gateway):
        """The program looks for old withdrawals right after every start."""
        gateway.terminate()
        self.ended(gateway)
        self.identity.ask("asked")
        return self.serve()

    def test_thirty_days_after_a_withdrawal_the_data_is_gone(self):
        DAY,ask=24*60*60,self.identity.ask
        for device in (self.phone,self.laptop,self.blair):self.approve(device)
        phone,laptop,blair=(d.sign_in() for d in (self.phone,self.laptop,self.blair))
        gateway=self.serve()
        stored=lambda:(self.stored(phone),self.stored(blair))
        def asked_about(*people):
            seen=[]
            def enough():
                seen.extend(ask("asked").strip("[]").split())
                return len(seen)>=len(people)
            self.eventually(enough)
            self.assertEqual(seen,list(people))
        everyone=("subject-alex","subject-blair")
        # Nobody has anything here yet, so GoreeShield is asked about nobody.
        time.sleep(1)
        self.assertEqual(ask("asked"),"[]")
        for device in (phone,laptop,blair):self.assertEqual(device.read(),[])
        for device in (phone,blair):self.assertIn("ok",device.write("one"))

        ask("consent","subject-alex","no")
        # A minute too early, and agreed again in time.
        for since in (str(30*DAY-60),"no"):
            ask("since","subject-alex",since)
            gateway=self.restart(gateway)
            asked_about(*everyone)
            self.assertEqual(stored(),("1","1"))
        # No date, a date in the future, and no answer at all.
        for order in (("since","subject-alex","at","0"),("since","subject-alex","-3600"),("shield-down","yes")):
            with self.subTest(order=order):
                ask(*order)
                gateway=self.restart(gateway)
                line=gateway.stderr.readline()
                self.assertIn("nothing was deleted",line)
                self.assertNotIn("alex",line)
                self.assertEqual((stored(),gateway.poll()),(("1","1"),None))
        self.assertEqual(self.written_down(),[])
        ask("shield-down","no")

        # Thirty days. Alex's devices are off, and nobody asks for anything.
        ask("since","subject-alex",str(30*DAY))
        gateway=self.restart(gateway)
        asked_about(*everyone)
        self.assertEqual(stored(),("0","1"))
        known=[{"account":self.account(phone),"collection":COLLECTION,"position":2}]
        self.eventually(lambda:self.written_down()==known)
        # Agreeing again starts empty, and nothing comes back by itself.
        ask("since","subject-alex","no")
        ask("consent","subject-alex","yes")
        self.assertEqual(phone.write("late"),{"error":"catch_up_first"})
        self.assertEqual((phone.read(),laptop.read(),blair.read()),([],[],["one"]))
        self.assertIn("ok",phone.write("fresh"))

        # Without any device left Alex can still be asked about, and nobody else gets the account.
        for name in ("phone","laptop"):
            self.assertEqual(self.supervise("remove-device","--account",self.account(phone),"--device",name)[0],0)
        self.assertEqual(self.ended(gateway),("superseded",1))
        self.assertEqual(self.supervise("approve-device","--subject","subject-blair","--account",self.account(phone),
            "--device","tablet","--digest","a"*64,"--collection",COLLECTION),(2,""))
        ask("asked")
        ask("since","subject-alex",str(31*DAY))
        gateway=self.serve()
        asked_about(*everyone)
        self.assertEqual(stored(),("0","1"))
        self.eventually(lambda:[d["position"] for d in self.written_down()]==[4])
        self.assertEqual(blair.read(),["one"])
        self.assertEqual(gateway.poll(),None)

    def test_a_deletion_that_nobody_wrote_down_is_found_at_the_next_start(self):
        self.approve(self.phone)
        gateway=self.serve()
        phone=self.phone.sign_in()
        self.assertEqual(phone.read(),[])
        self.assertIn("ok",phone.write("one"))
        # The launcher stops looking, and both end without warning.
        gateway.send_signal(signal.SIGSTOP)
        self.assertEqual(self.forget(phone),{"ok":{}})
        self.assertEqual(self.written_down(),[])
        gateway.kill()
        gateway.wait(timeout=10)
        self.eventually(lambda:not self.endpoint.exists())
        self.serve()
        self.assertEqual([d["position"] for d in self.written_down()],[2])
        self.assertEqual(phone.read(),[])
        # An outage in the middle leaves it whole or gone, never half, and it can be repeated.
        self.assertIn("ok",phone.write("two"))
        docker("kill","--signal","KILL",CID)
        try:
            self.assertEqual(self.forget(phone),{"error":"uncertain"})
        finally:
            docker("start",CID)
        self.eventually(lambda:self.forget(phone)=={"ok":{}},30)
        self.assertEqual(phone.read(),[])
        self.eventually(lambda:[d["position"] for d in self.written_down()]==[4])

    def test_the_real_client_queue_syncs_through_the_program(self):
        self.approve(self.phone);self.approve(self.laptop)
        self.serve()
        phone,laptop=self.phone.sign_in(),self.laptop.sign_in()
        scope=(INSTANCE,self.account(phone),"phone",*SCOPE.values())
        q=Queue(self.root/"queue.sqlite",scope,self.epoch)
        self.addCleanup(q.close)
        q.claim_dispatch()
        for i in range(3):
            q.enqueue(self.epoch,dict(id=f"m{i}",record=f"r{i}",base=0,schema=1,op="put",payload=locked(b"%d"%i).hex()))
        self.assertEqual(laptop.read(),[])
        self.assertIn("ok",laptop.write("from-laptop"))
        def page(at):
            found=phone.ask({"pull":{"collection":SCOPE,"from":at,"limit":10}})["ok"]
            events=[dict(cursor=c["position"],record=c["record"],revision=c["revision"],schema=c["schema"],op="put",
                payload=base64.b64decode(c["op"]["put"]).hex()) for c in found["changes"]]
            return events,found["next"],found["more"],found["start"]
        q.begin_bootstrap(self.epoch)
        events,at,more,start=page(None)
        self.assertFalse(more)
        q.apply_page(scope,self.epoch,0,events,at["position"],more,start)
        self.assertEqual(phone.ask({"acknowledge":{"collection":SCOPE,"at":at}}),{"ok":{}})
        q.acknowledge_bootstrap(scope,self.epoch,at["position"])
        token,batch=q.issue_attempt(self.epoch)
        push={"push":{"collection":SCOPE,"epoch":self.epoch,"changes":[dict(id=b["id"],record=b["record"],base=b["base"],
            schema=b["schema"],op={"put":base64.b64encode(bytes.fromhex(b["payload"])).decode()}) for b in batch]}}
        got=phone.ask(push)["ok"]["receipts"]
        self.assertEqual(phone.ask(push)["ok"]["receipts"],got)
        q.acknowledge(scope,self.epoch,[(b["id"],r["position"],r["revision"]) for b,r in zip(batch,got)],attempt=token)
        events,then,more,start=page(at)
        q.apply_delta(scope,self.epoch,at["position"],events,then["position"],more,start)
        position,records=q.replica_snapshot(self.epoch)
        self.assertEqual((position,[r[0] for r in records]),(4,["from-laptop","r0","r1","r2"]))
        self.assertEqual(laptop.read(),["from-laptop","r0","r1","r2"])
        # The laptop deletes everything while the phone still has something to send.
        q.enqueue(self.epoch,dict(id="late",record="r9",base=0,schema=1,op="put",payload=locked(b"9").hex()))
        self.assertEqual(self.forget(laptop),{"ok":{}})
        q.begin_bootstrap(self.epoch)
        events,at,more,start=page(None)
        q.apply_page(scope,self.epoch,0,events,at["position"],more,start)
        self.assertEqual(phone.ask({"acknowledge":{"collection":SCOPE,"at":at}}),{"ok":{}})
        q.acknowledge_bootstrap(scope,self.epoch,at["position"])
        self.assertEqual(q.replica_snapshot(self.epoch),(5,[]))
        self.assertEqual((q.issue_attempt(self.epoch),q.statuses()),((None,[]),[("late",self.epoch,"quarantined")]))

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
        for key,value in (("listen",os.path.relpath(self.endpoint)),("listen",str(self.root/"shared"/"g.sock")),("extra",1),("locked_by_app",None),("locked_by_app","vault"),
                ("postgres",{**self.settings["postgres"],"login":"postgres"}),
                ("postgres",{**self.settings["postgres"],"deadline_seconds":11}),
                ("identity",{**self.settings["identity"],"audience":"other"}),
                ("consent",None),("consent",{**self.settings["consent"],"purposes":{}}),
                ("consent",{**self.settings["consent"],"scope":"shield.choices.write"}),
                ("consent",{**self.settings["consent"],"address":"http://localhost"}),
                ("withdrawals",None),("withdrawals",{**self.settings["withdrawals"],"client":"opensync-api"}),
                ("withdrawals",{**self.settings["withdrawals"],"scope":"opensync.state.write"}),
                ("withdrawals",{**self.settings["withdrawals"],"key_file":str(self.config)}),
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

    def stored_bytes(self):
        """Everything the database keeps, as one text."""
        return docker("exec",CID,"pg_dump","-U","postgres","--data-only","--schema=open_sync","opensync_fixture")

    def test_the_server_stores_only_what_it_cannot_read(self):
        self.approve(self.phone);self.approve(self.laptop)
        self.serve()
        phone,laptop=self.phone.sign_in(),self.laptop.sign_in()
        self.assertEqual((phone.read(),laptop.read()),([],[]))
        content=b"https://example.invalid/a-private-address"
        # An app that forgot to lock its content cannot leave it on the server.
        for body in (content,b"{}",b"GCSYNC"+content,locked(content)[:-1]):
            self.assertEqual(phone.write("theme",body=body),{"error":"not_locked"})
        self.assertEqual(phone.read(),[])
        # One person, two devices, one code. Another device changes what the first one wrote.
        mine=Sealing()
        hers=Sealing(mine.code)
        first=mine.seal("theme",1,content)
        self.assertIn("ok",phone.write("theme",body=first))
        def changes(device):
            return device.ask({"pull":{"collection":SCOPE,"limit":10}})["ok"]["changes"]
        self.assertEqual([hers.open(c) for c in changes(laptop)],[content])
        self.assertIn("ok",laptop.write("theme",base=1,mid="next",body=hers.seal("theme",2,b"second-"+content)))
        found,=changes(phone)
        self.assertEqual(mine.open(found),b"second-"+content)
        # Somebody else's code opens nothing, and the old value does not pass for the new one.
        self.assertIsNone(Sealing().open(found))
        self.assertIsNone(mine.open({**found,"op":{"put":base64.b64encode(first).decode()}}))
        kept=self.stored_bytes()
        self.assertIn(b"GCSYNC".hex(),kept)
        for text in (content,b"private-address",mine.code.encode(),mine.code.replace("-","").encode()):
            self.assertNotIn(text.decode(),kept)
            self.assertNotIn(text.hex(),kept)

    def everything(self,device):
        """Catch up, and give the newest change of each record."""
        self.assertIsInstance(device.read(),list)
        return {c["record"]:c for c in device.ask({"pull":{"collection":SCOPE,"limit":20}})["ok"]["changes"]}
    def catch_up(self,q,scope,device):
        q.begin_bootstrap(self.epoch)
        got=device.ask({"begin":{"collection":SCOPE}})
        self.assertEqual(got,{"ok":{}})
        found=device.ask({"pull":{"collection":SCOPE,"from":None,"limit":20}})["ok"]
        self.assertFalse(found["more"])
        events=[dict(cursor=c["position"],record=c["record"],revision=c["revision"],schema=c["schema"],op="put",
            payload=value(c).hex()) for c in found["changes"]]
        at=found["next"]
        q.apply_page(scope,self.epoch,0,events,at["position"],False,found["start"])
        self.assertEqual(device.ask({"acknowledge":{"collection":SCOPE,"at":at}}),{"ok":{}})
        q.acknowledge_bootstrap(scope,self.epoch,at["position"])
        return {c["record"]:c for c in found["changes"]}
    def push(self,q,device,limit=32):
        token,batch=q.issue_attempt(self.epoch,limit)
        return token,batch,device.ask({"push":{"collection":SCOPE,"epoch":self.epoch,"changes":[dict(id=b["id"],record=b["record"],
            base=b["base"],schema=1,op={"put":base64.b64encode(bytes.fromhex(b["payload"])).decode()}) for b in batch]}})

    def test_a_new_code_after_a_loss_loses_nothing(self):
        tablet=Device(self,"alex","tablet")
        for device in (self.phone,self.laptop,tablet):self.approve(device)
        first_gateway=self.serve()
        phone,laptop=self.phone.sign_in(),self.laptop.sign_in()
        tablet.sign_in()
        first=Sealing()
        old=first.code
        on_phone,on_laptop,on_tablet=first,Sealing(old),Sealing(old)
        self.assertEqual(phone.read(),[])
        for record in ("home","theme","zoom"):
            self.assertIn("ok",phone.write(record,body=on_phone.seal(record,1,b"first "+record.encode())))

        # The laptop changes two things. The first arrives, but its answer does
        # not. Then the laptop is away.
        scope=(INSTANCE,self.account(laptop),"laptop",*SCOPE.values())
        q=Queue(self.root/"queue.sqlite",scope,self.epoch)
        self.addCleanup(q.close)
        q.claim_dispatch()
        kept={r:(c["revision"],value(c)) for r,c in self.catch_up(q,scope,laptop).items()}
        sent=on_laptop.seal("theme",2,b"from the laptop")
        unsent=on_laptop.seal("tabs",1,b"made on the train")
        q.enqueue(self.epoch,dict(id="a",record="theme",base=1,schema=1,op="put",payload=sent.hex()))
        q.enqueue(self.epoch,dict(id="b",record="tabs",base=0,schema=1,op="put",payload=unsent.hex()))
        self.assertIn("ok",self.push(q,laptop,1)[2])

        # The tablet is lost. It is removed, and the phone makes a new code.
        self.assertEqual(self.supervise("remove-device","--account",self.account(tablet),"--device","tablet")[0],0)
        # There is only ever one gateway, so the next one waits for this.
        self.assertEqual(self.ended(first_gateway),("superseded",1))
        self.serve()
        self.assertEqual(tablet.read(),{"error":"unauthenticated"})
        held={}
        for record,c in self.everything(phone).items():
            self.assertEqual(on_phone.look(c)[0],"current")
            held[record]=(c["revision"],value(c))
        self.assertEqual(sorted(held),["home","theme","zoom"])
        new=on_phone.run(dict(ask="code"))
        self.assertTrue(on_phone.change("start",new,[v for _,v in held.values()]))
        self.assertFalse(on_phone.change("join",old))
        def move(record):
            """The phone locks one record again and writes it."""
            revision,body=held[record]
            body=on_phone.again(record,revision,body,revision+1,[v for _,v in held.values()])
            self.assertIn("ok",phone.write(record,base=revision,mid=f"{record}-{revision+1}",body=body))
            held[record]=(revision+1,body)
        # The phone stops after one record.
        move("home")

        # The server lets somebody in who has only the tablet.
        self.assertIn("ok",phone.write("zoom",base=1,mid="thief",body=on_tablet.seal("zoom",2,b"not from the family")))

        # The laptop is back. It cannot open what is new and sends nothing.
        q.advance(self.epoch)
        found=self.catch_up(q,scope,laptop)
        self.assertEqual(on_laptop.look(found["home"])[0],"error")
        values=[value(c) for c in found.values()]
        name=on_phone.seal("x",1,b"")[8:24]
        self.assertEqual(on_laptop.again("tabs",1,unsent,1,values),{"unknown":[name.hex()]})
        self.assertFalse(on_laptop.change("start",on_laptop.run(dict(ask="code")),values))
        # It has already taken what the thief wrote, as nobody could tell. The
        # new code ends that.
        self.assertEqual(on_laptop.look(found["zoom"]),("current",b"not from the family"))
        kept={r:(c["revision"],value(c)) for r,c in found.items() if r!="home"}|{"home":kept["home"]}
        q.hold(self.epoch)
        self.assertTrue(on_laptop.change("join",new))
        found=self.catch_up(q,scope,laptop)
        self.assertEqual({r:on_laptop.look(c,kept.get(r)) for r,c in found.items()},{"home":("current",b"first home"),
            "theme":("waiting",b"from the laptop"),"zoom":("waiting",b"not from the family")})
        # What had arrived is not sent twice. What had not is locked again.
        self.assertEqual(value(found["theme"]),sent)
        self.assertEqual([s for _,_,s in q.statuses()],["quarantined"]*2)
        body=on_laptop.again("tabs",1,unsent,1,[value(c) for c in found.values()])
        q.resolve(self.epoch,"b",dict(id="b2",record="tabs",base=0,schema=1,op="put",payload=body.hex()))
        token,batch,got=self.push(q,laptop)
        self.assertEqual([b["id"] for b in batch],["b2"])
        q.acknowledge(scope,self.epoch,[("b2",r["position"],r["revision"]) for r in got["ok"]["receipts"]],attempt=token)

        # The phone goes on where it stopped. The thief's change is new to it, so
        # the person sees it, and what was there before stays.
        found=self.everything(phone)
        self.assertEqual({r:on_phone.look(c,held.get(r)) for r,c in found.items()},{"home":("current",b"first home"),
            "theme":("before",b"from the laptop"),"tabs":("current",b"made on the train"),"zoom":("late",b"not from the family")})
        move("theme")
        body=on_phone.again("zoom",*held["zoom"],3)
        self.assertIn("ok",phone.write("zoom",base=2,mid="zoom-3",body=body))

        # Both devices have the same, and only the new code opens it.
        want={"home":b"first home","theme":b"from the laptop","tabs":b"made on the train","zoom":b"first zoom"}
        for device,keys in ((phone,on_phone),(laptop,on_laptop),(laptop,Sealing(new))):
            self.assertEqual({r:keys.open(c) for r,c in self.everything(device).items()},want)
        for c in self.everything(phone).values():
            self.assertEqual(on_tablet.look(c)[0],"error")
        stored=self.stored_bytes()
        self.assertIn(name.hex(),stored)
        self.assertNotIn(first.name.hex(),stored)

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
        big=phone.read()==[] and phone.write("big",body=locked(os.urandom(FULL)))
        self.assertIn("ok",big)
        # Unfinished requests of other programs here leave room for this one.
        with self.unfinished([Http(self.endpoint) for _ in range(20)]):
            start=time.monotonic()
            self.assertEqual(phone.epoch(),self.epoch)
            self.assertLess(time.monotonic()-start,3)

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
    def unfinished(self,links):
        """Clients that announce a request and then stop sending."""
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
        bodies=[locked(os.urandom(FULL)) for _ in range(32)]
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
        # Anything larger is refused before it is sent in full, so some clients
        # only see that the connection ends.
        for size in (2_990_000,3_000_001):self.assertIn(self.flood_once(b"x"*size),(413,None))

        # Slow devices of one home do not hold up the others there.
        def prompt(seconds):
            start=time.monotonic()
            self.assertEqual(phone.epoch(),self.epoch)
            self.assertLess(time.monotonic()-start,seconds)
        with self.unfinished([self.proxy.link() for _ in range(20)]):
            for _ in range(5):prompt(3)
        some={"pull":{"collection":SCOPE,"limit":8}}
        request=json.dumps({"token":laptop.token,"device":"laptop","secret":laptop.secret,"ask":some})
        readers=[self.proxy.link() for _ in range(24)]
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

    def test_a_flood_of_strangers_does_not_stop_a_family(self):
        for device in (self.phone,self.laptop,self.blair):self.approve(device)
        self.proxy=Proxy(self,log=False)
        first=self.serve()
        phone,laptop,blair=(d.sign_in() for d in (self.phone,self.laptop,self.blair))
        phone.address,laptop.address,blair.address="127.0.1.1","127.0.1.2","127.0.1.3"
        self.assertEqual(phone.epoch(),self.epoch)

        # One stranger sends everything there is, from one address, as fast as possible.
        guess={"token":"x"*3000,"device":"phone","secret":"0"*64,"ask":"epoch"}
        large=json.dumps({**guess,"ask":{"push":{"collection":SCOPE,"epoch":1,"changes":[
            {"id":f"m{i}","record":"r","base":0,"schema":1,"op":{"put":"A"*87380}} for i in range(32)]}}}).encode()
        kinds=[json.dumps(guess).encode(),large,b"{"*2_800_000,b"nonsense"]
        stop,seen,lock=threading.Event(),{},threading.Lock()
        def flood(source,body):
            while not stop.is_set():
                status=self.flood_once(body,source)
                with lock:seen[status]=seen.get(status,0)+1
        def during(sources,check):
            stop.clear();seen.clear()
            threads=[threading.Thread(target=flood,args=(s,b)) for s in sources for b in kinds]
            for t in threads:t.start()
            try:
                time.sleep(1)
                return check()
            finally:
                stop.set()
                for t in threads:t.join(40)
        def family(*devices):
            waits=[]
            for device in devices*5:
                start=time.monotonic()
                self.assertEqual(device.epoch(),self.epoch)
                waits.append(time.monotonic()-start)
            return max(waits)
        # The laptop and Blair are new at their addresses, and get in as well.
        self.assertLess(during(["127.0.2.1"]*3,lambda:family(phone,laptop,blair)),3)
        self.assertGreater(seen.get(429,0),seen.get(200,0)+seen.get(400,0),seen)
        self.assertLessEqual(seen.get(200,0)+seen.get(400,0),60,seen)
        # One stranger who is slow on purpose leaves room for another new address.
        with self.unfinished([self.proxy.link("127.0.5.1") for _ in range(20)]):
            self.assertEqual(self.post(kinds[0],source="127.0.5.2"),(200,b'{"error":"unauthenticated"}'))
        # From many addresses at once, whoever has been here keeps their places.
        crowd=[f"127.0.3.{n}" for n in range(1,13)]
        self.assertLess(during(crowd,lambda:family(phone,laptop,blair)),3)
        # Slow ones from yet other addresses take every place there is for strangers.
        with self.unfinished([self.proxy.link(f"127.0.6.{n}") for n in range(1,13)]):
            self.assertLess(family(phone),3)
            self.assertEqual(self.post(kinds[0],source="127.0.4.1"),(503,b'{"error":"crowded"}'))
            self.assertLess(family(laptop,blair),3)
        self.eventually(lambda:self.post(kinds[0],source="127.0.4.1")[0]==200)
        # The proxy wrote nothing down, not even while the gateway was stopped.
        written=self.proxy.logs()
        first.terminate()
        self.assertEqual(self.ended(first),("stopped",0))
        during(["127.0.2.1"],lambda:time.sleep(2))
        self.assertGreater(seen.get(502,0),100,seen)
        self.assertLessEqual(set(seen),{502,None})
        self.assertEqual(self.proxy.logs(),written)
        # After a restart nobody is known. A family gets in when a place is free.
        self.serve()
        self.assertEqual(phone.epoch(),self.epoch)

if __name__=="__main__":
    unittest.main(verbosity=2)
