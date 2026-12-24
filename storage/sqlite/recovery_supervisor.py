"""Supervised recovery: join the witnessed authority to the database fence.

Order is fixed: assess, reserve a new epoch, lock out every older gateway in
the database, repeat every recorded deletion that the database lost, set the
database's grants, then admit one new gateway. Each run consumes a new epoch, so
a crash anywhere is handled by running it again. Disagreement between the
ledger, the witness and the database is reported and never repaired here.

Approving or removing a device and ending a lock-out need a signed-in
operator. Locking out does not, because it only takes access away, and an
ordinary restart does not either. Whoever may write the ledger's files is
trusted; the sign-in decides who may use these commands and names them.
Synthetic reference: no remote database and no production deployment.
"""
import argparse
from contextlib import closing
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
from recovery_authority import (LockedOut, StaleState, UnknownDevice, canonical_deletions,
    merged_deletions, MAX_GRANT_BYTES)
from recovery_witness import WitnessedAuthority

ATTEMPTS=3
MAX_OUTPUT=4096
MAX_TOKEN=8192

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
# States that a person has to end, with release().
WAITING=frozenset(("locked-out","new-database","restored-database"))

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

    def _run(self,*request,given="",read=fence_status,limit=MAX_OUTPUT):
        try:
            done=subprocess.run([*self._argv,*request],input=given.encode("ascii"),
                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                env={},timeout=self._timeout)
        except (OSError,subprocess.TimeoutExpired):
            raise FenceUncertain from None
        if done.returncode:
            raise self.ERRORS.get(done.returncode,FenceUncertain)
        try:
            if len(done.stdout)>limit:
                raise ValueError
            return read(json.loads(done.stdout))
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

    @staticmethod
    def _deleted(value):
        if type(value) is not dict or set(value)!={"version","deletions"} or value["version"]!=1:
            raise ValueError
        return canonical_deletions(value["deletions"])

    def deletions(self,instance,epoch):
        """What people deleted: names and positions only."""
        return self._run("deletions","--instance",instance,"--epoch",str(epoch),
                         read=self._deleted,limit=MAX_GRANT_BYTES)

    def restore_deletions(self,instance,epoch,known):
        """Repeat what a restored database lost, before grant(). Returns everything."""
        return self._run("restore-deletions","--instance",instance,"--epoch",str(epoch),
                         given=json.dumps(known,separators=(",",":")),
                         read=self._deleted,limit=MAX_GRANT_BYTES)

class NotSignedIn(Exception):
    """Nothing was changed. The text is fixed and safe to log."""
    def __init__(self,state,text):
        super().__init__(text)
        self.state=state

class OperatorCheck:
    """Asks the reviewed open-sync-operator program who is signed in."""
    ERRORS={3:("identity-unavailable","Identity is unavailable, so nobody can be checked"),
            4:("not-signed-in","this needs a recent sign-in of an operator"),
            5:("sign-in-busy","another sign-in, or another program, uses the sign-in port")}

    def __init__(self,program,config,*,timeout=30,patience=340):
        self._argv=[trusted_program(program),"--config",str(config)]
        self._timeout=timeout
        # A little longer than the program itself waits for a person.
        self._patience=patience

    def sign_in(self,token):
        """The Identity subject behind this access token, or NotSignedIn."""
        if type(token) is not bytes or not 0<len(token)<=MAX_TOKEN:
            raise NotSignedIn(*self.ERRORS[4])
        # Its reasons are for the program's own log, not for whoever sent this.
        return self._ask([],token,self._timeout,subprocess.DEVNULL)

    def sign_in_with_browser(self,change):
        """Lets a person sign in for this one change. The link goes to standard
        error, and the token never comes here."""
        return self._ask(["--sign-in"],json.dumps(change).encode("ascii"),self._patience,None)

    def _ask(self,how,given,timeout,errors):
        failed=("operator-check-failed","the operator check did not work")
        try:
            done=subprocess.run([*self._argv,*how],input=given,stdout=subprocess.PIPE,
                                stderr=errors,env={},timeout=timeout)
        except KeyboardInterrupt:
            raise NotSignedIn("not-signed-in","stopped; nothing was changed") from None
        except (OSError,subprocess.TimeoutExpired):
            raise NotSignedIn(*failed) from None
        if done.returncode:
            raise NotSignedIn(*self.ERRORS.get(done.returncode,failed))
        try:
            if len(done.stdout)>MAX_OUTPUT:
                raise ValueError
            found=json.loads(done.stdout)
        except (ValueError,RecursionError):
            raise NotSignedIn(*failed) from None
        if type(found) is not dict or set(found)!={"version","operator"} or found["version"]!=1 or not ident(found["operator"]):
            raise NotSignedIn(*failed)
        return found["operator"]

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
                now=authority.current()
                epoch=now.epoch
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
        elif now.held:
            state="locked-out"
        elif db.epoch==0:
            # An empty database under a used ledger was swapped or lost.
            state="new-database" if epoch else "never-opened"
        elif not db.open_here:
            state="restored-database"
        elif db.epoch<epoch:
            state="interrupted-recovery"
        elif not db.granted:
            # After a removal or a release, or a recovery stopped before its grants.
            state="closed"
        else:
            state="open"
        return Report(state,epoch,db.epoch)

    def _advance(self,authority,change,halt=BLOCKING):
        found=self.assess()
        if found.state in halt:
            raise RecoveryHalted(found)
        self._step("assessed")
        old=found.authority_epoch
        try:
            new=change(authority,old)
        except LockedOut:
            raise RecoveryHalted(Report("locked-out",old,found.database_epoch,"reserve")) from None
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

    def _close(self,change,state):
        """A new epoch for the ledger and the database, and nobody admitted."""
        with closing(self._open_authority()) as authority:
            _,new=self._advance(authority,change)
            return Report(state,new.epoch,new.epoch,"fence")

    def lock_out(self):
        """Refuse every existing gateway and stay closed, across restarts too.

        Needs no operator: it only takes access away. Only release() ends it.
        """
        return self._close(lambda a,epoch:a.lock_out(epoch),"locked-out")

    def release(self,operator):
        """End a lock-out, or accept a new or restored database.

        The database stays closed until the next recovery.
        """
        self._named(operator)
        return self._close(lambda a,epoch:a.release(epoch,operator),"closed")

    def remove(self,operator,account,device):
        """Remove one device and refuse every existing gateway.

        The next recovery opens again without it.
        """
        self._named(operator)
        return self._close(lambda a,epoch:a.remove_device(epoch,account,device,operator),"closed")

    @staticmethod
    def _named(operator):
        if not ident(operator):
            raise ValueError("a signed-in operator is required")

    @classmethod
    def _transition(cls,grants,remove,operator):
        if grants is not None and remove is not None:
            raise ValueError("replace grants or remove a device, not both")
        if grants is None and remove is None:
            return lambda a,epoch:a.reserve(epoch)
        cls._named(operator)
        if remove is not None:
            account,device=remove
            return lambda a,epoch:a.remove_device(epoch,account,device,operator)
        return lambda a,epoch:a.replace_grants(epoch,grants,operator)

    def approve(self,operator,subject,account,device,digest,collections):
        """Record one new device. Returns the new snapshot.

        Nothing is locked out. A running gateway does not know the device until
        its supervisor hands over the new enrollments and grant.
        """
        self._named(operator)
        authority=self._open_authority()
        try:
            revision=authority.current().revision
            # A rolled-back or foreign authority must not be built upon.
            found=self.assess()
            if found.state in BLOCKING:
                raise RecoveryHalted(found)
            try:
                return authority.approve_device(revision,subject,account,device,digest,collections,operator)
            except StaleState:
                raise RecoveryHalted(Report("concurrent-recovery",found.authority_epoch,
                                            found.database_epoch,"approve")) from None
        finally:
            authority.close()

    @staticmethod
    def _remember(authority,now,found):
        if merged_deletions(now.deletions,found)==now.deletions:
            return now
        return authority.record_deletions(now.revision,found)

    def keep_deletions(self,epoch):
        """Copy what people deleted since from the open database into the ledger."""
        found=self.fence.deletions(self.instance,epoch)
        with closing(self._open_authority()) as authority:
            now=authority.current()
            if now.epoch!=epoch:
                raise StaleState("a newer epoch exists")
            self._remember(authority,now,found)

    def _open_authority(self):
        try:
            return self._authority()
        except (ValueError,OSError,sqlite3.Error):
            raise RecoveryHalted(Report("authority-unusable")) from None

    def recover(self,issuer,key,gateway,grants=None,remove=None,operator=None):
        """Run every step. gateway.open(snapshot) must raise unless it opened.

        A deliberate lock-out and a new or restored database need release()
        first. grants= replaces every grant and remove=(account,device) removes
        that device as part of this recovery; both need the operator.

        gateway.close() is called on any failure from admission onwards. A
        halted or interrupted run is never resumed: run recover() again.
        """
        authority=self._open_authority()
        try:
            old,new=self._advance(authority,self._transition(grants,remove,operator),BLOCKING|WAITING)
            found=self._settle("deletions",new.epoch,
                lambda:self.fence.restore_deletions(self.instance,new.epoch,new.deletions))
            self._step("deleted")
            try:
                new=self._remember(authority,new,found)
            except StaleState:
                raise RecoveryHalted(Report("concurrent-recovery",new.epoch,new.epoch,"deletions")) from None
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
        "locked_out":now.held,
        "people":[{"account":a,"subject":s} for a,s in now.people],
        "deletions":[{"account":a,"collection":"/".join(name),"position":start}
                     for a,*name,start in now.deletions],
        "history":[dict(zip(("revision","epoch","action","account","device","at","operator"),row))
                   for row in authority.history()]}

SIGNED_IN=("approve-device","remove-device","release")

def read_token(stream):
    """From standard input only: arguments and files would leave it behind."""
    token=stream.buffer.read(MAX_TOKEN+2)
    return token[:-1] if token.endswith(b"\n") else token

def described(a):
    """What the operator is asked to sign in for. Checked first, so that nobody
    signs in for a command that could never work."""
    change={"action":a.command}
    for name in ("account","device"):
        if getattr(a,name) is not None:
            if not ident(getattr(a,name)):raise ValueError("invalid "+name)
            change[name]=getattr(a,name)
    if a.collection is not None:
        change["collections"]=[c.split("/") for c in a.collection]
        if any(len(c)!=3 or not all(map(ident,c)) for c in change["collections"]):
            raise ValueError("invalid collection")
    return change

def main(argv=None):
    p=argparse.ArgumentParser(description="Inspect or lock out Open Sync gateways, and "
        "approve or remove devices. "+", ".join(SIGNED_IN)+" print a link where an operator "
        "signs in with the browser. Admitting a gateway is the launcher's job.")
    p.add_argument("command",choices=("status","lock-out","devices",*SIGNED_IN))
    for name in ("ledger","witness","instance","fence-program","socket","database","login"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--port",type=int,default=5432)
    for name in ("operator-program","operator-config","subject","account","device","digest"):
        p.add_argument("--"+name)
    p.add_argument("--collection",action="append",metavar="APP/PROFILE/NAME")
    p.add_argument("--operator-token-stdin",action="store_true",
        help="for tests: read an operator's access token from standard input instead")
    a=p.parse_args(argv)
    needed={"approve-device":("subject","account","device","digest","collection"),
            "remove-device":("account","device")}.get(a.command,())
    if a.command in SIGNED_IN:
        needed=("operator_program","operator_config",*needed)
    given={n for n in ("operator_program","operator_config","subject","account","device","digest","collection")
           if getattr(a,n) is not None}
    if given!=set(needed):
        p.error(a.command+" takes "+(", ".join("--"+n.replace("_","-") for n in needed) or "no other options"))
    if a.operator_token_stdin and a.command not in SIGNED_IN:
        p.error(a.command+" needs no operator")
    try:
        change=described(a)
        fence=FenceCommand(a.fence_program,a.socket,a.database,a.login,a.port)
        supervisor=RecoverySupervisor(a.ledger,a.witness,a.instance,fence)
        check=OperatorCheck(a.operator_program,a.operator_config) if a.command in SIGNED_IN else None
    except (ValueError,OSError):
        print("invalid supervisor configuration",file=sys.stderr)
        return 2
    def say(**found):
        print(json.dumps(found,separators=(",",":")))
    try:
        operator=check and (check.sign_in(read_token(sys.stdin)) if a.operator_token_stdin
                            else check.sign_in_with_browser(change))
        if a.command=="devices":
            with closing(supervisor._open_authority()) as authority:
                say(**listing(authority))
            return 0
        if a.command=="approve-device":
            new=supervisor.approve(operator,a.subject,a.account,a.device,a.digest,
                                   [tuple(c.split("/")) for c in a.collection])
            say(state="approved",authority_epoch=new.epoch,revision=new.revision)
            return 0
        report={"status":supervisor.assess,"lock-out":supervisor.lock_out,
                "release":lambda:supervisor.release(operator),
                "remove-device":lambda:supervisor.remove(operator,a.account,a.device)}[a.command]()
        halted=report.state in BLOCKING
    except NotSignedIn as exc:
        print(exc,file=sys.stderr)
        say(state=exc.state)
        return 3
    except RecoveryHalted as exc:
        report,halted=exc.report,True
    except (UnknownDevice,ValueError) as exc:
        # These messages are fixed texts; they never repeat the input.
        print(exc,file=sys.stderr)
        return 2
    say(**asdict(report))
    return 1 if halted else 0

if __name__=="__main__":
    raise SystemExit(main())
