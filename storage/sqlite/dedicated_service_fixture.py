"""Disposable dedicated-UID container service and socket-only client fixture."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

from broker_fixture import IMAGE, CLIENT
from confinement_fixture import require

OWNER=65532
CALLER=65534
FOREIGN=65533
# The helper runs only on two freshly allocated, empty local volumes.
SETUP=r"""
import os
from pathlib import Path
ipc=Path("/ipc")
data=Path("/data")
assert not list(ipc.iterdir()) and not list(data.iterdir())
(ipc/"owner").mkdir(mode=0o700)
for p,mode in ((ipc/"owner",0o700),(ipc,0o711),(data,0o700)):
    p.chmod(mode)
    os.chown(p,65532,65532)
"""
SERVICE=r"""
import os,signal,sys
from pathlib import Path
sys.path.insert(0,"/src")
from queue_store import Queue
from enqueue_broker import EnqueueBroker
from service_lease import ServiceLease
assert os.getuid()==65532 and os.getgid()==65532
os.umask(0o077)
root=Path("/fixture")
path=root/"owner"/"queue.sqlite"
if sys.argv[1]=="provision":
    assert not path.exists()
else:
    assert path.is_file() and not path.is_symlink()
scope=("fixture-instance","account","device","browser","default","settings")
with ServiceLease(root/"enqueue.sock") as lease:
    if sys.argv[1]=="crash-recover":
        assert lease.recover_endpoint()
    q=Queue(path,scope,1)
    try:
        broker=EnqueueBroker(q,root/"enqueue.sock",65534,1)
        try:
            stopping=False
            def stop(*_):
                global stopping
                stopping=True
            signal.signal(signal.SIGTERM,stop)
            signal.signal(signal.SIGINT,stop)
            print("ready",flush=True)
            broker.serve_until(lambda:stopping)
            print("stopped",flush=True)
        finally:broker.close()
    finally:q.close()
"""
AUDIT=r"""
import os,sys
from pathlib import Path
sys.path.insert(0,"/src")
from queue_store import Queue
assert os.getuid()==65532
scope=("fixture-instance","account","device","browser","default","settings")
root=Path("/fixture")
assert not (root/"enqueue.sock").exists()
path=root/"owner"/"queue.sqlite"
assert path.is_file()
q=Queue(path,scope,1)
try:
    assert q.statuses()==[("one",1,"pending")]
    q.claim_dispatch()
    q.begin_bootstrap(1)
    q.apply_page(scope,1,0,[],0,False)
    q.acknowledge_bootstrap(scope,1,0)
    _,batch=q.issue_attempt(1)
    assert batch==[dict(id="one",record="r",base=0,schema=1,op="put",payload="01")]
finally:q.close()
print("exact durable mutation verified")
"""
def docker(*args,timeout=30,check=True):
    r=subprocess.run(["docker",*args],capture_output=True,text=True,timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"synthetic docker {args[0]} failed ({r.returncode}): {r.stderr[-1000:]}")
    return r

def base(name,uid):
    return ["run","--name",name,"--pull","never","--network","none","--read-only",
            "--memory","96m","--cpus","0.5","--pids-limit","32","--cap-drop","ALL",
            "--security-opt","no-new-privileges","--user",f"{uid}:{uid}"]

def volume(name,target,readonly=False):
    return f"type=volume,src={name},dst={target},volume-nocopy"+(",readonly" if readonly else "")

def source(path):
    return f"type=bind,src={path},dst=/src,readonly"

def run():
    require(sys.platform.startswith("linux") and os.getuid() not in (0,OWNER,CALLER,FOREIGN),
            "distinct non-root Linux test host required")
    docker("image","inspect",IMAGE)
    prefix="open-sync-service-"+uuid.uuid4().hex
    data=prefix+"-data"
    ipc=prefix+"-ipc"
    volumes=[]
    containers=[]
    with tempfile.TemporaryDirectory(prefix="open-sync-service-src-",dir="/tmp") as temp:
        src=Path(temp)
        require(src.parent==Path("/tmp") and src.name.startswith("open-sync-service-src-"),
                "unexpected source fixture path")
        src.chmod(0o755)
        for name in ("queue_store.py","enqueue_broker.py","service_lease.py"):
            shutil.copyfile(Path(__file__).resolve().parent/name,src/name)
            (src/name).chmod(0o444)
        try:
            for name in (data,ipc):
                require(docker("volume","inspect",name,check=False).returncode!=0,
                        "fixture volume already exists")
                docker("volume","create","--driver","local",name)
                volumes.append(name)
            name=prefix+"-setup"
            containers.append(name)
            docker(*base(name,0),"--cap-add","CHOWN","--mount",volume(data,"/data"),
                   "--mount",volume(ipc,"/ipc"),"--entrypoint","python3",IMAGE,"-I","-B","-c",SETUP)
            for mode in ("provision","restart","crash-recover"):
                name=prefix+"-"+mode
                containers.append(name)
                docker(*base(name,OWNER),"-d","--mount",volume(ipc,"/fixture"),
                       "--mount",volume(data,"/fixture/owner"),"--mount",source(src),
                       "--entrypoint","python3",IMAGE,"-I","-B","-c",SERVICE,mode)
                deadline=time.monotonic()+15
                while "ready" not in docker("logs",name).stdout.splitlines():
                    require(time.monotonic()<deadline,"service readiness timeout")
                    require(docker("inspect","--format","{{.State.Running}}",name).stdout.strip()=="true",
                            "service exited before readiness")
                    time.sleep(0.1)
                if mode=="provision":
                    contender=prefix+"-contender"
                    containers.append(contender)
                    result=docker(*base(contender,OWNER),"--mount",volume(ipc,"/fixture"),
                                  "--mount",volume(data,"/fixture/owner"),"--mount",source(src),
                                  "--entrypoint","python3",IMAGE,"-I","-B","-c",SERVICE,"crash-recover",
                                  check=False)
                    require(result.returncode!=0 and "BlockingIOError" in result.stderr,
                            "second cooperative owner not denied")
                    print("PASS concurrent owner refused before endpoint recovery")
                # No data or source mount for clients, only read-only IPC volume.
                for uid,client_mode in ((FOREIGN,"denied"),(CALLER,"initial" if mode=="provision" else "restart")):
                    cname=prefix+f"-{mode}-{uid}"
                    containers.append(cname)
                    docker(*base(cname,uid),"--mount",volume(ipc,"/fixture",True),
                           "--entrypoint","python3",IMAGE,"-I","-B","-c",CLIENT,str(uid),client_mode)
                    observed=json.loads(docker("inspect",cname).stdout)[0]
                    mounts=observed["Mounts"]
                    require(observed["Config"]["User"]==f"{uid}:{uid}"
                            and observed["HostConfig"]["ReadonlyRootfs"]
                            and observed["HostConfig"]["NetworkMode"]=="none"
                            and observed["HostConfig"]["CapDrop"]==["ALL"]
                            and len(mounts)==1 and mounts[0]["Destination"]=="/fixture"
                            and mounts[0]["Name"]==ipc and not mounts[0]["RW"],
                            "client not socket-only")
                if mode=="restart":
                    docker("kill","--signal","KILL",name)
                    require(docker("wait",name).stdout.strip()=="137","abrupt exit not observed")
                    require("stopped" not in docker("logs",name).stdout.splitlines(),
                            "unexpected graceful stop")
                    # Ordinary startup must not silently remove the stale socket.
                    blocked=prefix+"-stale-normal"
                    containers.append(blocked)
                    result=docker(*base(blocked,OWNER),"--mount",volume(ipc,"/fixture"),
                                  "--mount",volume(data,"/fixture/owner"),"--mount",source(src),
                                  "--entrypoint","python3",IMAGE,"-I","-B","-c",SERVICE,"restart",
                                  check=False)
                    require(result.returncode!=0 and "Address already in use" in result.stderr,
                            "ordinary startup did not refuse stale endpoint")
                    print("PASS abrupt exit and ordinary stale-endpoint refusal")
                else:
                    docker("stop","-t","10",name,timeout=20)
                    require(docker("wait",name).stdout.strip()=="0","service failed graceful stop")
                    require("stopped" in docker("logs",name).stdout.splitlines(),"stop callback not observed")
                observed=json.loads(docker("inspect",name).stdout)[0]
                require(observed["Config"]["User"]==f"{OWNER}:{OWNER}"
                        and observed["HostConfig"]["ReadonlyRootfs"]
                        and observed["HostConfig"]["NetworkMode"]=="none"
                        and observed["HostConfig"]["CapDrop"]==["ALL"],
                        "unexpected owner runtime confinement")
                mounts={m["Destination"]:m for m in observed["Mounts"]}
                require(set(mounts)=={"/fixture","/fixture/owner","/src"}
                        and mounts["/fixture"]["Name"]==ipc
                        and mounts["/fixture/owner"]["Name"]==data
                        and not mounts["/src"]["RW"],"unexpected owner mounts")
                print(f"PASS dedicated owner {mode}: socket-only clients and verified lifecycle")
            name=prefix+"-audit"
            containers.append(name)
            result=docker(*base(name,OWNER),"--mount",volume(ipc,"/fixture"),
                          "--mount",volume(data,"/fixture/owner"),"--mount",source(src),
                          "--entrypoint","python3",IMAGE,"-I","-B","-c",AUDIT)
            require("exact durable mutation verified" in result.stdout,"owner audit failed")
            print("PASS dedicated identity restart and exact durable mutation")
        finally:
            for name in reversed(containers):
                docker("rm","-f","-v",name,check=False,timeout=20)
            for name in reversed(volumes):
                docker("volume","rm",name,timeout=20)
    print("Dedicated service fixture passed; isolated containers and volumes removed")

if __name__=="__main__":
    if len(sys.argv)!=1:raise SystemExit("no external fixture arguments accepted")
    run()
