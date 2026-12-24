"""Runs one Open Sync gateway under the recovery supervisor.

Order: compare the stores, start the program and let it reach Identity and the
database, only then reserve a new epoch, lock out older gateways and hand over
the grants and approved devices. Afterwards the ledger is watched: a newly
approved device is added to the database's grants and passed on, and any newer
epoch ends this gateway. What people delete is copied into the ledger, so that no
restored database can bring it back.

The program is a child that stops when this process goes away. Trusted local
operator only. Experimental: synthetic data, no deployment.
"""
import argparse
from dataclasses import asdict
import json
import os
import select
import secrets
import signal
import sqlite3
import subprocess
import sys
import time

from queue_store import integer
from recovery_admission import RecoveryIssuer
from recovery_authority import StaleState, enrollment_document
from recovery_supervisor import (BLOCKING, WAITING, FenceCommand, FenceError, FenceRefused,
    FenceUncertain, FenceWrongInstance, RecoveryHalted, RecoverySupervisor,
    Report, trusted_program)

MAX_REPLY=64*1024

class GatewayFailed(Exception):
    """Carries only a fixed reason, and the exit code of a failed start."""
    exit_code=None

class GatewayProcess:
    """The gateway callbacks for RecoverySupervisor, backed by the program."""
    def __init__(self,program,config,floor,*,timeout=30):
        self._timeout=timeout
        self._left=b""
        self.revision=None
        self._child=subprocess.Popen([trusted_program(program),"--config",str(config),
            "--floor",str(floor)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,env={},bufsize=0)
        try:
            if self._reply()!={"ready":True}:
                raise GatewayFailed("unexpected answer")
        except BaseException as exc:
            self.close()
            if isinstance(exc,GatewayFailed):
                exc.exit_code=self.exit_code
            raise

    def _reply(self):
        """One bounded line. Anything late, long or unreadable is a failure."""
        until=time.monotonic()+self._timeout
        out=self._child.stdout
        while b"\n" not in self._left:
            wait=until-time.monotonic()
            if wait<=0 or not select.select([out],[],[],wait)[0]:
                raise GatewayFailed("no answer in time")
            part=os.read(out.fileno(),MAX_REPLY)
            if not part:
                raise GatewayFailed("gateway stopped")
            self._left+=part
            if len(self._left)>MAX_REPLY:
                raise GatewayFailed("unexpected answer")
        line,self._left=self._left.split(b"\n",1)
        try:
            return json.loads(line)
        except (ValueError,RecursionError):
            raise GatewayFailed("unexpected answer") from None

    def _order(self,order):
        try:
            self._child.stdin.write(json.dumps(order,separators=(",",":")).encode()+b"\n")
        except OSError:
            raise GatewayFailed("gateway stopped") from None
        return self._reply()

    def _hand_over(self,kind,snapshot):
        if self._order({kind:{"epoch":snapshot.epoch,"grants":snapshot.grants,
                "enrollments":enrollment_document(snapshot),"people":snapshot.people}})!={"done":True}:
            raise GatewayFailed("handover refused")
        self.revision=snapshot.revision

    def open(self,snapshot):
        self._hand_over("open",snapshot)

    def update(self,snapshot):
        self._hand_over("update",snapshot)

    def status(self):
        """{"open": bool, "refusals": {reason: count}, "deletions": count}"""
        found=self._order("status")
        if (type(found) is not dict or type(found.get("open")) is not bool
                or not integer(found.get("deletions"))):
            raise GatewayFailed("unexpected answer")
        return found

    @property
    def exit_code(self):
        return self._child.poll()

    def close(self):
        """Closing its input ends the program; it gets no chance to linger."""
        child=self._child
        if not child.stdin.closed:
            child.stdin.close()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        child.stdout.close()

class Launcher:
    def __init__(self,supervisor,program,config,*,start=GatewayProcess):
        self.supervisor=supervisor
        self._start=start
        self._program,self._config=program,config
        self.gateway=None
        self.epoch=None
        # How many of this gateway's deletions the ledger certainly knows.
        self.kept=0

    def launch(self):
        """Returns the recovery report. Nothing changes unless the program is ready.

        An ordinary restart needs nobody. A lock-out stays one until an operator
        releases it.
        """
        found=self.supervisor.assess()
        if found.state in BLOCKING|WAITING:
            raise RecoveryHalted(found)
        self.gateway=self._start(self._program,self._config,found.authority_epoch)
        self.kept=0
        # One process issues and admits here, so the key lives only this long.
        key=secrets.token_bytes(32)
        try:
            report=self.supervisor.recover(RecoveryIssuer(key),key,self.gateway)
        except BaseException:
            self.gateway.close()
            raise
        self.epoch=report.authority_epoch
        return report

    def check(self):
        """One look at the ledger and the program. Returns why to stop, or None."""
        try:
            authority=self.supervisor._authority()
            try:
                now=authority.current()
            finally:
                authority.close()
        except (ValueError,OSError,sqlite3.Error):
            return "authority-unusable"
        if now.epoch!=self.epoch:
            return "superseded"
        try:
            if now.revision!=self.gateway.revision and self._grant(now):
                self.gateway.update(now)
            status=self.gateway.status()
            if not status["open"]:
                return "superseded"
            if status["deletions"]!=self.kept:
                self._keep(status["deletions"])
        except (RecoveryHalted,ValueError,OSError,sqlite3.Error):
            return "authority-unusable"
        except (FenceRefused,FenceWrongInstance):
            return "superseded"
        except (GatewayFailed,FenceError):
            return "gateway-failed"
        return None

    def _keep(self,count):
        """Unless it is certain that the ledger has them, the next look tries again."""
        try:
            self.supervisor.keep_deletions(self.epoch)
        except (FenceUncertain,StaleState):
            return
        self.kept=count

    def _grant(self,now):
        """The database first, so that the gateway never knows a device it refuses.

        An unclear answer is not a failure: everyone else is still being served,
        and the next look repeats exactly the same change.
        """
        try:
            self.supervisor.fence.grant(self.supervisor.instance,now.epoch,now.grants)
        except FenceUncertain:
            return False
        return True

    def close(self):
        if self.gateway is not None:
            self.gateway.close()

def main(argv=None):
    p=argparse.ArgumentParser(description="Recover and run one Open Sync gateway until it is "
        "superseded or interrupted.")
    for name in ("ledger","witness","instance","fence-program","socket","database","login",
                 "gateway-program","config"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--port",type=int,default=5432)
    p.add_argument("--interval",type=int,default=5,help="seconds between looks at the ledger")
    a=p.parse_args(argv)
    if not integer(a.interval,1) or a.interval>60:
        p.error("--interval must be 1 to 60")
    def say(state,**more):
        print(json.dumps({"state":state,**more},separators=(",",":")),flush=True)
    def interrupt(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupt)
    launcher=None
    try:
        fence=FenceCommand(a.fence_program,a.socket,a.database,a.login,a.port)
        supervisor=RecoverySupervisor(a.ledger,a.witness,a.instance,fence)
        launcher=Launcher(supervisor,a.gateway_program,a.config)
        report=launcher.launch()
        say("serving",authority_epoch=report.authority_epoch)
        while True:
            time.sleep(a.interval)
            why=launcher.check()
            if why:
                say(why)
                return 1
    except KeyboardInterrupt:
        say("stopped")
        return 0
    except RecoveryHalted as exc:
        say(**asdict(exc.report))
        return 1
    except GatewayFailed as exc:
        say("not-started",reason={2:"configuration",3:"unavailable",4:"already-running"}
            .get(exc.exit_code,"gateway"))
        return 3
    except (ValueError,OSError):
        print("invalid launcher configuration",file=sys.stderr)
        return 2
    finally:
        if launcher:
            launcher.close()

if __name__=="__main__":
    raise SystemExit(main())
