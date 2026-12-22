"""Real separate-process and separate-UID enqueue broker qualification."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from confinement_fixture import require, ready, SCOPE
from queue_store import Queue

IMAGE="python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
UID=65534
SERVER=r"""
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from queue_store import Queue
from enqueue_broker import EnqueueBroker, AdmissionBudget
root=Path(sys.argv[2])
scope=("fixture-instance","account","device","browser","default","settings")
q=Queue(root/"owner"/"queue.sqlite",scope,1)
try:
    budget=None
    if sys.argv[3]=="budget":
        import json
        m=dict(id="one",record="r",base=0,schema=1,op="put",payload="01")
        size=len(json.dumps({"op":"enqueue","mutation":m}).encode())
        budget=AdmissionBudget(2,1,size,1,clock=lambda:0)
    broker=EnqueueBroker(q,root/"enqueue.sock",65534,1,budget=budget,max_connections=2 if sys.argv[3]=="multiplex" else 8)
    try:
        print("ready",flush=True)
        import select
        broker.serve_until(lambda:bool(select.select([sys.stdin],[],[],0)[0]))
    finally:broker.close()
finally:q.close()
"""
CLIENT=r"""
import errno,json,os,socket,struct,sys
from pathlib import Path
def request(value=None,raw=None,size=None,denied=False,finish=True):
    s=socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    with s:
        s.connect("/fixture/enqueue.sock")
        if not denied:
            body=json.dumps(value).encode() if raw is None else raw
            s.sendall(struct.pack("!I",len(body) if size is None else size)+body)
            if finish:s.shutdown(socket.SHUT_WR)
        return s.recv(1)
def require(value):
    if not value:raise RuntimeError("client check failed")
require(os.getuid()==int(sys.argv[1]))
if sys.argv[2]=="denied":
    require(request(denied=True)==b"N")
else:
    m=dict(id="one",record="r",base=0,schema=1,op="put",payload="01")
    v={"op":"enqueue","mutation":m}
    try:os.unlink("/fixture/enqueue.sock")
    except OSError as exc:
        if exc.errno not in (errno.EACCES,errno.EPERM,errno.EROFS):raise
    else:raise RuntimeError("endpoint removable")
    require(request(v)==(b"I" if sys.argv[2]=="initial" else b"R"))
    if sys.argv[2]=="multiplex":
        import select
        fresh=json.dumps(v|{"mutation":m|{"id":"unissued"}}).encode()
        def stalled():
            s=socket.socket(socket.AF_UNIX)
            s.settimeout(5)
            s.connect("/fixture/enqueue.sock")
            s.sendall(struct.pack("!I",len(fresh))+fresh)
            return s
        with stalled() as first:
            # Replay completes while the incomplete request is still open.
            require(request(v)==b"R")
            require(not select.select([first],[],[],0)[0])
            with stalled() as second:
                require(request(denied=True)==b"N")
                # Finish second with invalid trailing data; no enqueue.
                second.sendall(b"x");second.shutdown(socket.SHUT_WR)
                require(second.recv(1)==b"N")
            require(request(v)==b"R")
            require(first.recv(1)==b"N")
    if sys.argv[2]=="budget":
        # First replay consumed the full body budget. The second attempt
        # reserves a request credit but must be refused before body receipt.
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect("/fixture/enqueue.sock")
            body=json.dumps(v|{"mutation":m|{"id":"unissued"}}).encode()
            s.sendall(struct.pack("!I",len(body)))
            require(s.recv(1)==b"N")
        # Both attempt credits are consumed; no further frame is admitted.
        require(request(denied=True)==b"N")
    if sys.argv[2]=="initial":
        require(request(v)==b"R")
        require(request(v|{"op":"acknowledge"})==b"N")
        require(request(v|{"epoch":2})==b"N")
        require(request(v|{"mutation":m|{"payload":"02"}})==b"N")
        require(request(raw=b'{"op":"enqueue","op":"enqueue"}')==b"N")
        require(request(raw=b"",size=1000000)==b"N")
        require(request(raw=b"{",size=20)==b"N")
        require(request(raw=b'{"op":"enqueue","mutation":{"id":"one","id":"two"}}')==b"N")
        # A valid prefix with trailing bytes or without write EOF must not
        # enqueue a different mutation. A stalled peer is bounded by deadline.
        fresh=json.dumps(v|{"mutation":m|{"id":"unissued"}}).encode()
        require(request(raw=fresh+b"x",size=len(fresh))==b"N")
        require(request(raw=fresh,finish=False)==b"N")
    for action in ("read","write"):
        try:
            with open("/fixture/owner/queue.sqlite","rb" if action=="read" else "ab") as f:
                if action=="write":f.write(b"forbidden")
                else:f.read(1)
        except PermissionError:pass
        else:raise RuntimeError("private queue accessible")
"""
def client(root,uid,mode):
    name="open-sync-broker-"+uuid.uuid4().hex
    cmd=["docker","run","--rm","--pull","never","--name",name,
         "--network","none","--read-only","--memory","64m","--cpus","0.5",
         "--pids-limit","32","--user",f"{uid}:{uid}","--cap-drop","ALL",
         "--security-opt","no-new-privileges",
         "--mount",f"type=bind,src={root},dst=/fixture",
         "--entrypoint","python3",IMAGE,"-I","-B","-c",CLIENT,str(uid),mode]
    try:
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        require(result.returncode==0,f"isolated broker client failed: {result.returncode}: {result.stderr[-1000:]}")
    except subprocess.TimeoutExpired:
        subprocess.run(["docker","rm","-f","-v",name],capture_output=True,timeout=15)
        raise

def phase(root,mode):
    import select
    proc=subprocess.Popen([sys.executable,"-B","-c",SERVER,str(Path(__file__).resolve().parent),str(root),mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        require(bool(select.select([proc.stdout],[],[],10)[0]),"broker readiness timeout")
        require(proc.stdout.readline()=="ready\n","broker failed to start")
        if mode in ("initial","budget"):client(root,65533,"denied")
        client(root,UID,mode)
        proc.stdin.close()
        require(proc.wait(timeout=15)==0,"broker failed")
    finally:
        if proc.poll() is None:proc.kill();proc.wait(timeout=5)
        proc.stdin.close();proc.stdout.close();proc.stderr.close()
    require(not (root/"enqueue.sock").exists(),"endpoint cleanup failed")

def run():
    require(sys.platform.startswith("linux") and os.getuid() not in (0,65533,UID),
            "distinct non-root Linux fixture owner required")
    subprocess.run(["docker","image","inspect",IMAGE],check=True,stdout=subprocess.DEVNULL,timeout=15)
    with tempfile.TemporaryDirectory(prefix="open-sync-broker-",dir="/tmp") as tmp:
        root=Path(tmp)
        require(root.parent==Path("/tmp") and root.name.startswith("open-sync-broker-"),
                "unexpected synthetic fixture path")
        root.chmod(0o711)
        (root/"owner").mkdir(mode=0o700)
        phase(root,"initial")
        phase(root,"restart")
        phase(root,"budget")
        phase(root,"multiplex")
        q=Queue(root/"owner"/"queue.sqlite",SCOPE,1)
        try:
            require(q.statuses()==[("one",1,"pending")],"unexpected queued state")
            q.claim_dispatch()
            ready(q,1)
            _,batch=q.issue_attempt(1)
            require(batch==[dict(id="one",record="r",base=0,schema=1,op="put",payload="01")],"unexpected mutation")
        finally:q.close()
        print("PASS peer UID admission, enqueue-only IPC, malformed request refusal, durable replay, admission budgets, multiplexed admission and private storage")
    print("Storage broker synthetic fixture passed; disposable data removed")

if __name__=="__main__":
    if len(sys.argv)!=1:raise SystemExit("no external fixture arguments accepted")
    run()
