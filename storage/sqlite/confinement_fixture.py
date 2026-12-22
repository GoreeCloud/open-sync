"""Disposable Linux OS-identity, hot-journal and backup recovery qualification.

No external fixture paths accepted. Run only on a trusted Linux test host with
the pinned PostgreSQL fixture image already cached and an authorized local
Docker daemon. No production accounts, credentials, data or host changes.
"""
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import uuid

from queue_store import Queue

IMAGE="postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
SCOPE=("fixture-instance","account","device","browser","default","settings")
OUTSIDER=65534
MAGIC=bytes.fromhex("d9d505f920a163d7")

def require(condition,message):
    if not condition:
        raise RuntimeError(message)

def digest_files(directory):
    return {p.name:hashlib.sha256(p.read_bytes()).hexdigest()
            for p in directory.iterdir() if p.is_file()}

def outsider(root,hot_journal,backup=False):
    """A distinct unprivileged identity must fail every protected operation."""
    before=digest_files(root/"owner")
    name="open-sync-confinement-"+uuid.uuid4().hex
    checks=r'''
test "$(id -u)" = 65534
test "$(id -g)" = 65534
printf control > /fixture/control/probe
test "$(cat /fixture/control/probe)" = control
rm /fixture/control/probe
if cat /fixture/owner/queue.sqlite >/dev/null 2>&1; then exit 11; fi
if sh -c 'printf x >> /fixture/owner/queue.sqlite' 2>/dev/null; then exit 12; fi
if touch /fixture/owner/queue.sqlite-journal 2>/dev/null; then exit 13; fi
if rm /fixture/owner/queue.sqlite-dispatch-lock 2>/dev/null; then exit 14; fi
if mv /fixture/owner /fixture/replacement 2>/dev/null; then exit 15; fi
if ln /fixture/owner/queue.sqlite /fixture/control/link 2>/dev/null; then exit 16; fi
if test "$2" = backup; then
    if cat /fixture/owner/restored.sqlite >/dev/null 2>&1; then exit 20; fi
    if sh -c 'printf x >> /fixture/owner/restored.sqlite' 2>/dev/null; then exit 21; fi
    if rm /fixture/owner/restored.sqlite 2>/dev/null; then exit 22; fi
fi
if test "$1" = hot; then
    if cat /fixture/owner/queue.sqlite-journal >/dev/null 2>&1; then exit 17; fi
    if sh -c 'printf x >> /fixture/owner/queue.sqlite-journal' 2>/dev/null; then exit 18; fi
    if rm /fixture/owner/queue.sqlite-journal 2>/dev/null; then exit 19; fi
fi
'''
    command=["docker","run","--rm","--pull","never","--name",name,
             "--network","none","--read-only","--memory","64m","--cpus","0.5",
             "--pids-limit","32","--user",f"{OUTSIDER}:{OUTSIDER}","--cap-drop","ALL",
             "--security-opt","no-new-privileges",
             "--mount",f"type=bind,src={root},dst=/fixture",
             "--entrypoint","/bin/sh",IMAGE,"-ec",checks,"fixture",
             "hot" if hot_journal else "normal","backup" if backup else "none"]
    try:
        result=subprocess.run(command,capture_output=True,text=True,timeout=30)
        require(result.returncode==0,f"isolated identity fixture failed: {result.returncode}")
    except subprocess.TimeoutExpired:
        # This exact randomly named container is created only by this run.
        subprocess.run(["docker","rm","-f","-v",name],capture_output=True,timeout=15)
        raise
    require(before==digest_files(root/"owner"),"outsider changed protected files")
    require(not (root/"replacement").exists(),"owner directory replaced")
    require(not list((root/"control").iterdir()),"unexpected control files")

def ready(queue,epoch):
    queue.begin_bootstrap(epoch)
    queue.apply_page(SCOPE,epoch,0,[],0,False)
    queue.acknowledge_bootstrap(SCOPE,epoch,0)

def interrupted_write(path):
    # Simulate abrupt loss during a real SQLite write transaction. Small cache
    # forces dirty pages to spill, producing a hot rollback journal.
    code=r"""
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[2])
from queue_store import Queue
q=Queue(sys.argv[1],("fixture-instance","account","device","browser","default","settings"),1)
q.claim_dispatch()
q.db.execute("PRAGMA cache_size=1")
q.db.execute("BEGIN IMMEDIATE")
q.db.execute("UPDATE queue SET body=?",("synthetic-uncommitted-"+"x"*32768,))
journal=Path(sys.argv[1]+"-journal")
if not journal.is_file() or journal.read_bytes()[:8]!=bytes.fromhex("d9d505f920a163d7"):
    os._exit(24)
os._exit(17)
"""
    result=subprocess.run([sys.executable,"-B","-c",code,str(path),
                           str(Path(__file__).resolve().parent)],timeout=15)
    require(result.returncode==17,"could not create qualified hot rollback journal")
    journal=Path(str(path)+"-journal")
    require(journal.is_file() and journal.read_bytes()[:8]==MAGIC,
            "hot rollback journal missing")

def run():
    require(sys.platform.startswith("linux"),"Linux required")
    require(os.getuid() not in (0,OUTSIDER),"distinct non-root fixture owner required")
    subprocess.run(["docker","image","inspect",IMAGE],check=True,
                   stdout=subprocess.DEVNULL,timeout=15)
    with tempfile.TemporaryDirectory(prefix="open-sync-confinement-",dir="/tmp") as tmp:
        root=Path(tmp)
        require(root.parent==Path("/tmp") and root.name.startswith("open-sync-confinement-"),
                "unexpected synthetic fixture path")
        root.chmod(0o711)
        private=root/"owner";private.mkdir(mode=0o700)
        control=root/"control";control.mkdir(mode=0o700);control.chmod(0o777)
        path=private/"queue.sqlite"
        expected=[dict(id=f"mutation{i}",record=f"record{i}",base=0,schema=1,
                       op="put",payload="01"*16384) for i in range(8)]
        q=Queue(path,SCOPE,1)
        try:
            q.claim_dispatch()
            ready(q,1)
            for m in expected:q.enqueue(1,m)
            old,batch=q.issue_attempt(1)
            require(batch==expected,"unexpected issued batch")
            outsider(root,False)
        finally:q.close()
        print("PASS distinct identity: primary, sidecar, lock, directory and link isolation")

        interrupted_write(path)
        outsider(root,True)
        q=Queue(path,SCOPE,1)
        try:
            q.claim_dispatch()
            attempt,batch=q.issue_attempt(1)
            require(attempt!=old and batch==expected,"hot journal lost frozen batch")
            require(q.statuses()==[(m["id"],1,"pending") for m in expected],
                    "hot journal lost pending work")
        finally:q.close()
        require(not Path(str(path)+"-journal").exists(),"rollback journal not recovered")
        print("PASS protected hot journal and abrupt-exit rollback; exact batch preserved")

        # SQLite's backup API, not a copy of a live database or journal.
        restored=private/"restored.sqlite"
        fd=os.open(restored,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.close(fd)
        source=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)
        destination=sqlite3.connect(restored)
        try:source.backup(destination)
        finally:
            destination.close()
            source.close()
        outsider(root,False,backup=True)
        q=Queue(restored,SCOPE,1)
        try:
            q.claim_dispatch()
            receipts=[(m["id"],i+1,1) for i,m in enumerate(expected)]
            try:q.acknowledge(SCOPE,1,receipts,attempt=attempt)
            except ValueError:pass
            else:raise RuntimeError("restored queue accepted prior-owner receipt")
            fresh,retry=q.issue_attempt(1)
            require(fresh!=attempt and retry==expected,"restored batch changed")
            q.advance(2)
            ready(q,2)
            require(q.issue_attempt(2)==(None,[]),"old work issued after recovery")
            require(q.statuses()==[(m["id"],1,"quarantined") for m in expected],
                    "restored pending work not quarantined")
        finally:q.close()
        print("PASS independent SQLite backup/reopen; old attempt denied; epoch quarantine")
    print("SQLite confinement and recovery fixture passed; disposable data removed")

if __name__=="__main__":
    if len(sys.argv)!=1:
        raise SystemExit("no external fixture arguments accepted")
    run()
