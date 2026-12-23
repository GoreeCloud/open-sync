"""Supervised recovery: join the witnessed authority to the database fence.

Order is fixed: assess, reserve a new epoch, lock out every older gateway in
the database, set the database's grants, then admit one new gateway. Each run consumes a new epoch, so a
crash anywhere is handled by running it again. Disagreement between the
ledger, the witness and the database is reported and never repaired here.

Trusted local supervisor only. Synthetic reference: no authentication of the
operator, no remote database and no production gateway launcher.
"""
import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import time

from queue_store import ident, integer
from recovery_admission import RecoveryAdmission
from recovery_authority import StaleState, UnknownDevice
from recovery_witness import WitnessedAuthority

ATTEMPTS=3
MAX_OUTPUT=4096

class FenceError(Exception):
    """Base class. Never carries server text, paths or credentials."""
class FenceRefused(FenceError):
    """The database is already at this or a newer epoch."""
class FenceWrongInstance(FenceError):
    """The database belongs to another Open Sync instance."""
class FenceUncertain(FenceError):
    """Unavailable, timed out or unreadable: an advance may have committed."""
class FenceUnqualified(FenceError):
    """Configuration, login or server was refused before any request."""

@dataclass(frozen=True)
class FenceStatus:
    instance: str|None
    epoch: int
    open_here: bool
    # Whether the grants of this epoch are in place; until then nobody can connect.
    granted: bool=False

@dataclass(frozen=True)
class Report:
    """Safe to log: states and epochs only."""
    state: str
    authority_epoch: int|None=None
    database_epoch: int|None=None
    step: str="assess"

# States in which recovery must not touch anything.
BLOCKING=frozenset(("authority-unusable","database-unavailable","database-unqualified",
                    "wrong-database","authority-behind"))

class RecoveryHalted(Exception):
    def __init__(self,report):
        super().__init__(f"recovery halted at {report.step}: {report.state}")
        self.report=report

def fence_status(value):
    if (type(value) is not dict or set(value)!={"version","instance","epoch","open_here","granted"}
            or value["version"]!=2 or not integer(value["epoch"])
            or type(value["open_here"]) is not bool or type(value["granted"]) is not bool
            or not (value["instance"] is None or ident(value["instance"]))
            or (value["epoch"]==0)!=(value["instance"] is None)
            or (value["epoch"]==0 and (value["open_here"] or value["granted"]))):
        raise FenceUncertain
    return FenceStatus(value["instance"],value["epoch"],value["open_here"],value["granted"])

def trusted_program(program):
    """An absolute path to a program that no other user can replace."""
    program=Path(program)
    info=program.lstat()
    if (not program.is_absolute() or not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (0,os.getuid()) or info.st_mode&0o022):
        raise PermissionError("trusted program required")
    return str(program)

class FenceCommand:
    """Runs the reviewed open-sync-fence program; it holds the recovery login."""
    ERRORS={2:FenceUnqualified,3:FenceRefused,4:FenceUncertain,5:FenceWrongInstance}

    def __init__(self,program,socket,database,login,port=5432,deadline=10):
        program=trusted_program(program)
        if not integer(deadline,1) or deadline>60:
            raise ValueError("invalid fence deadline")
        self._argv=[program,"--socket",str(socket),"--port",str(port),
                    "--database",database,"--login",login,"--deadline",str(deadline)]
        self._timeout=deadline+5

    def _run(self,*request,given=""):
        try:
            done=subprocess.run([*self._argv,*request],input=given.encode("ascii"),
                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                env={},timeout=self._timeout)
        except (OSError,subprocess.TimeoutExpired):
            raise FenceUncertain from None
        if done.returncode:
            raise self.ERRORS.get(done.returncode,FenceUncertain)
        try:
            if len(done.stdout)>MAX_OUTPUT:
                raise ValueError
            return fence_status(json.loads(done.stdout))
        except (ValueError,TypeError,RecursionError):
            raise FenceUncertain from None

    def status(self):
        return self._run("status")

    def advance(self,instance,epoch):
        got=self._run("advance","--instance",instance,"--epoch",str(epoch))
        if (got.instance,got.epoch,got.open_here)!=(instance,epoch,True):
            raise FenceUncertain
        return got

    def grant(self,instance,epoch,grants):
        """Set the complete grants of this epoch, or add to them later."""
        got=self._run("grant","--instance",instance,"--epoch",str(epoch),
                      given=json.dumps(grants,separators=(",",":")))
        if got!=FenceStatus(instance,epoch,True,True):
            raise FenceUncertain
        return got

class RecoverySupervisor:
    def __init__(self,ledger,witness,instance,fence,*,pause=time.sleep):
        if not ident(instance) or instance in (".",".."):
            raise ValueError("invalid instance")
        self.paths=(ledger,witness)
        self.instance=instance
        self.fence=fence
        self._pause=pause

    def _step(self,name):
        """Crash-injection point for tests; deliberately does nothing."""

    def _authority(self):
        return WitnessedAuthority(*self.paths,self.instance)

    def assess(self):
        """Read-only comparison of the ledger, the witness and the database."""
        try:
            authority=self._authority()
            try:
                epoch=authority.current().epoch
            finally:
                authority.close()
        except (ValueError,OSError,sqlite3.Error):
            # Includes an interrupted reservation: the stores disagree.
            return Report("authority-unusable")
        try:
            db=self.fence.status()
        except FenceUnqualified:
            return Report("database-unqualified",epoch)
        except FenceError:
            return Report("database-unavailable",epoch)
        if db.instance is not None and db.instance!=self.instance:
            return Report("wrong-database",epoch)
        if db.epoch>epoch:
            # The authority was rolled back or replaced. Reusing its numbers
            # could repeat an epoch, so a person has to decide.
            state="authority-behind"
        elif db.epoch==0:
            state="never-opened"
        elif not db.open_here:
            state="restored-database"
        elif db.epoch<epoch:
            state="interrupted-recovery"
        elif not db.granted:
            # Deliberately, or because a recovery stopped before its grants.
            state="locked-out"
        else:
            state="open"
        return Report(state,epoch,db.epoch)

    def _lock_out(self,authority,change):
        found=self.assess()
        if found.state in BLOCKING:
            raise RecoveryHalted(found)
        self._step("assessed")
        old=found.authority_epoch
        try:
            new=change(authority,old)
        except ValueError:
            raise RecoveryHalted(Report("concurrent-recovery",old,found.database_epoch,"reserve")) from None
        self._step("reserved")
        self._settle("fence",new.epoch,lambda:self.fence.advance(self.instance,new.epoch))
        self._step("fenced")
        return old,new

    def _settle(self,step,epoch,change):
        """Both database changes are harmless to repeat if the first one landed."""
        for attempt in range(ATTEMPTS):
            try:
                return change()
            except FenceUncertain:
                if attempt+1==ATTEMPTS:
                    raise RecoveryHalted(Report("fence-uncertain",epoch,None,step)) from None
                self._pause(0.2*2**attempt)
            except FenceRefused:
                raise RecoveryHalted(Report("superseded",epoch,None,step)) from None
            except FenceWrongInstance:
                raise RecoveryHalted(Report("wrong-database",epoch,None,step)) from None
            except FenceError:
                raise RecoveryHalted(Report("database-unqualified",epoch,None,step)) from None

    def lock_out(self,remove=None):
        """Refuse every existing gateway and leave the database closed.

        With remove=(account,device), that device is removed in the same step.
        Opening it again always takes recover(), which uses a newer epoch.
        """
        authority=self._open_authority()
        try:
            _,new=self._lock_out(authority,self._transition(None,remove))
            return Report("locked-out",new.epoch,new.epoch,"fence")
        finally:
            authority.close()

    @staticmethod
    def _transition(grants,remove):
        if grants is not None and remove is not None:
            raise ValueError("replace grants or remove a device, not both")
        if remove is not None:
            account,device=remove
            return lambda a,epoch:a.remove_device(epoch,account,device)
        if grants is not None:
            return lambda a,epoch:a.replace_grants(epoch,grants)
        return lambda a,epoch:a.reserve(epoch)

    def approve(self,subject,account,device,digest,collections):
        """Record one new device. Returns the new snapshot.

        Nothing is locked out. A running gateway does not know the device until
        its supervisor hands over the new enrollments and grant.
        """
        authority=self._open_authority()
        try:
            revision=authority.current().revision
            # A rolled-back or foreign authority must not be built upon.
            found=self.assess()
            if found.state in BLOCKING:
                raise RecoveryHalted(found)
            try:
                return authority.approve_device(revision,subject,account,device,digest,collections)
            except StaleState:
                raise RecoveryHalted(Report("concurrent-recovery",found.authority_epoch,
                                            found.database_epoch,"approve")) from None
        finally:
            authority.close()

    def _open_authority(self):
        try:
            return self._authority()
        except (ValueError,OSError,sqlite3.Error):
            raise RecoveryHalted(Report("authority-unusable")) from None

    def recover(self,issuer,key,gateway,grants=None,remove=None):
        """Run every step. gateway.open(snapshot) must raise unless it opened.

        remove=(account,device) removes that device as part of this recovery.

        gateway.close() is called on any failure from admission onwards. A
        halted or interrupted run is never resumed: run recover() again.
        """
        authority=self._open_authority()
        try:
            old,new=self._lock_out(authority,self._transition(grants,remove))
            self._settle("grant",new.epoch,lambda:self.fence.grant(self.instance,new.epoch,new.grants))
            self._step("granted")
            admission=RecoveryAdmission(key,self.instance,old)
            try:
                envelope=issuer.issue(authority,admission.challenge())
                if envelope.snapshot!=new:
                    raise ValueError("newer reservation exists")
            except BaseException as exc:
                gateway.close()
                if isinstance(exc,ValueError):
                    raise RecoveryHalted(Report("superseded",new.epoch,new.epoch,"admit")) from None
                raise
            admission.admit(authority,envelope,gateway.open,gateway.close)
            self._step("admitted")
            return Report("open",new.epoch,new.epoch,"admit")
        finally:
            authority.close()

def listing(authority):
    """For the operator. Digests are left out; they are not needed to decide."""
    now=authority.current()
    grants={}
    for account,device,*collection in now.grants:
        grants.setdefault((account,device),[]).append("/".join(collection))
    return {"epoch":now.epoch,"revision":now.revision,
        "devices":[{"account":a,"device":d,"subject":s,"collections":grants.get((a,d),[])}
                   for a,d,s,_ in now.devices],
        "history":[dict(zip(("revision","epoch","action","account","device","at"),row))
                   for row in authority.history()]}

def main(argv=None):
    p=argparse.ArgumentParser(description="Inspect or lock out Open Sync gateways, and "
        "approve or remove devices. Admitting a gateway needs its admission key and is a library call.")
    p.add_argument("command",choices=("status","lock-out","devices","approve-device","remove-device"))
    for name in ("ledger","witness","instance","fence-program","socket","database","login"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--port",type=int,default=5432)
    for name in ("subject","account","device","digest"):
        p.add_argument("--"+name)
    p.add_argument("--collection",action="append",metavar="APP/PROFILE/NAME")
    a=p.parse_args(argv)
    needed={"approve-device":("subject","account","device","digest","collection"),
            "remove-device":("account","device")}.get(a.command,())
    given={n for n in ("subject","account","device","digest","collection") if getattr(a,n) is not None}
    if given!=set(needed):
        p.error(a.command+" takes "+(", ".join("--"+n for n in needed) or "no device options"))
    try:
        fence=FenceCommand(a.fence_program,a.socket,a.database,a.login,a.port)
        supervisor=RecoverySupervisor(a.ledger,a.witness,a.instance,fence)
    except (ValueError,OSError):
        print("invalid supervisor configuration",file=sys.stderr)
        return 2
    try:
        if a.command=="devices":
            authority=supervisor._open_authority()
            try:
                print(json.dumps(listing(authority),separators=(",",":")))
            finally:
                authority.close()
            return 0
        if a.command=="approve-device":
            new=supervisor.approve(a.subject,a.account,a.device,a.digest,
                                   [tuple(c.split("/")) for c in a.collection])
            print(json.dumps({"state":"approved","authority_epoch":new.epoch,
                              "revision":new.revision},separators=(",",":")))
            return 0
        if a.command=="status":
            report=supervisor.assess()
        else:
            report=supervisor.lock_out((a.account,a.device) if a.command=="remove-device" else None)
        halted=report.state in BLOCKING
    except RecoveryHalted as exc:
        report,halted=exc.report,True
    except (UnknownDevice,ValueError) as exc:
        # These messages are fixed texts; they never repeat the input.
        print(exc,file=sys.stderr)
        return 2
    print(json.dumps(asdict(report),separators=(",",":")))
    return 1 if halted else 0

if __name__=="__main__":
    raise SystemExit(main())
