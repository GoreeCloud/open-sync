import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from recovery_admission import RecoveryIssuer
from recovery_authority import LockedOut, StaleState, UnknownDevice
from recovery_supervisor import (FenceCommand, FenceRefused, FenceStatus, FenceUncertain,
    FenceUnqualified, FenceWrongInstance, NotSignedIn, OperatorCheck, RecoveryHalted,
    RecoverySupervisor, fence_status, main)
from recovery_witness import WitnessedAuthority

HERE=pathlib.Path(__file__).resolve().parent
INSTANCE="fixture-instance"
D1=("account","d1","browser","default","settings")
D2=("account","d2","browser","default","settings")
KEY=b"k"*32
OPERATOR="operator-1"

class FileFence:
    """The SQL fence rules over one file, so that subprocesses can share it."""
    def __init__(self,path):
        self.path=pathlib.Path(path)
        self.lose_replies=0
        self.fail=None
        self.calls=[]
        self.lose_grants=0
        self.grants=[]
        # {collection: last deleted position}, as in the database.
        self.deleted={}
        self.lose_deletions=0
        self.order=[]
        if not self.path.exists():
            self._save(FenceStatus(None,0,False))
    def _save(self,s):
        self.path.write_text(json.dumps([s.instance,s.epoch,s.open_here,s.granted]))
    def status(self):
        if self.fail:raise self.fail
        return FenceStatus(*json.loads(self.path.read_text()))
    def advance(self,instance,epoch):
        self.calls.append(epoch)
        s=self.status()
        if s.instance not in (None,instance):raise FenceWrongInstance
        if epoch<s.epoch or (epoch==s.epoch and not s.open_here):raise FenceRefused
        new=FenceStatus(instance,epoch,True,epoch==s.epoch and s.granted)
        self._save(new)
        if self.lose_replies:
            self.lose_replies-=1
            raise FenceUncertain
        return new
    def deletions(self,instance,epoch):
        s=self.status()
        if s.instance!=instance:raise FenceWrongInstance
        if epoch!=s.epoch or not s.open_here:raise FenceRefused
        if self.lose_deletions:
            self.lose_deletions-=1
            raise FenceUncertain
        return tuple(sorted((*name,start) for name,start in self.deleted.items()))
    def restore_deletions(self,instance,epoch,known):
        self.order.append("deletions")
        if self.status().granted:raise FenceRefused
        for *name,start in known:self.deleted[tuple(name)]=max(start,self.deleted.get(tuple(name),0))
        return self.deletions(instance,epoch)
    def grant(self,instance,epoch,grants):
        self.order.append("grants")
        s=self.status()
        if s.instance!=instance:raise FenceWrongInstance
        if epoch!=s.epoch or not s.open_here:raise FenceRefused
        if s.granted and not set(self.grants)<=set(grants):raise FenceUnqualified
        self.grants=list(grants)
        new=FenceStatus(instance,epoch,True,True)
        self._save(new)
        if self.lose_grants:
            self.lose_grants-=1
            raise FenceUncertain
        return new
    def restore_elsewhere(self):
        s=self.status()
        self._save(FenceStatus(s.instance,s.epoch,False,s.granted))

class Gateway:
    def __init__(self,fence):
        self.fence=fence
        self.opened=None
        self.closed=0
    def open(self,snapshot):
        if self.fence.status()!=FenceStatus(snapshot.instance,snapshot.epoch,True,True):
            raise RuntimeError("storage refused the epoch")
        self.opened=snapshot
    def close(self):
        self.opened=None
        self.closed+=1

CRASH="""import os,sys
sys.path.insert(0,sys.argv[1])
from recovery_admission import RecoveryIssuer
from recovery_supervisor import RecoverySupervisor
from test_recovery_supervisor import FileFence,Gateway,INSTANCE,KEY
class Crash(RecoverySupervisor):
    def _step(self,name):
        if name==sys.argv[5]:os._exit(17)
f=FileFence(sys.argv[4])
Crash(sys.argv[2],sys.argv[3],INSTANCE,f).recover(RecoveryIssuer(KEY),KEY,Gateway(f))
"""

class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
        for d in ("authority","witness"):
            (self.root/d).mkdir(mode=0o700)
        self.ledger=self.root/"authority"/"ledger.sqlite"
        self.witness=self.root/"witness"/"witness.sqlite"
        WitnessedAuthority.provision(self.ledger,self.witness,INSTANCE,[D1,D2]).close()
        self.fence=FileFence(self.root/"fence.json")
        self.pauses=[]
        self.s=self.supervisor()

    def supervisor(self,cls=RecoverySupervisor,instance=INSTANCE):
        return cls(self.ledger,self.witness,instance,self.fence,pause=self.pauses.append)

    def recover(self,s=None,**kw):
        g=Gateway(self.fence)
        if kw:kw.setdefault("operator",OPERATOR)
        return (s or self.s).recover(RecoveryIssuer(KEY),KEY,g,**kw),g

    def halted(self,state,step="assess",s=None,**kw):
        g=Gateway(self.fence)
        with self.assertRaises(RecoveryHalted) as caught:
            (s or self.s).recover(RecoveryIssuer(KEY),KEY,g,**kw)
        self.assertEqual((caught.exception.report.state,caught.exception.report.step),(state,step))
        self.assertIsNone(g.opened)
        return caught.exception.report

    def stores(self):
        return self.ledger.read_bytes(),self.witness.read_bytes(),self.fence.path.read_bytes()

    def test_first_recovery_then_revocation(self):
        self.assertEqual(self.s.assess().state,"never-opened")
        report,g=self.recover()
        self.assertEqual((report.state,report.authority_epoch,report.database_epoch),("open",1,1))
        self.assertEqual(g.opened.grants,(D1,D2))
        self.assertEqual(self.s.assess().state,"open")
        report,g=self.recover(grants=[D1])
        self.assertEqual((report.authority_epoch,g.opened.grants),(2,(D1,)))
        # A later recovery keeps the revocation without being told again.
        self.assertEqual(self.recover()[1].opened.grants,(D1,))

    def test_approving_a_device_does_not_disturb_running_gateways(self):
        self.recover()
        fence=self.fence.path.read_bytes()
        new=self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]])
        self.assertEqual((new.epoch,new.revision),(1,2))
        self.assertEqual(self.fence.path.read_bytes(),fence)
        self.assertEqual(self.s.assess().state,"open")
        self.assertEqual(self.recover()[1].opened.devices,new.devices)

    GONE=("account","browser","default","settings")
    def remembered(self):
        with contextlib.closing(WitnessedAuthority(self.ledger,self.witness,INSTANCE)) as a:
            return a.current().deletions,[r[2] for r in a.history()]

    def test_a_deletion_survives_every_restored_database(self):
        self.recover()
        self.fence.deleted[self.GONE]=7
        self.s.keep_deletions(1)
        self.s.keep_deletions(1)
        self.assertEqual(self.remembered(),(((*self.GONE,7),),["provision","recover","delete"]))
        # An older backup comes back, here and in another database.
        for moved in (False,True):
            self.fence.deleted.clear()
            if moved:
                self.fence.restore_elsewhere()
                self.s.release(OPERATOR)
            self.fence.order.clear()
            report,g=self.recover()
            self.assertEqual(self.fence.deleted,{self.GONE:7})
            # Before anybody could read what came back.
            self.assertEqual(self.fence.order,["deletions","grants"])
            self.assertEqual(g.opened.deletions,((*self.GONE,7),))

    def test_a_recovery_remembers_what_nobody_wrote_down(self):
        self.recover()
        other=("account","browser","default","tabs")
        self.fence.deleted={self.GONE:7,other:3}
        report,g=self.recover()
        self.assertEqual(report.state,"open")
        self.assertEqual(g.opened.deletions,((*self.GONE,7),(*other,3)))
        self.assertEqual(self.remembered()[1],["provision","recover","recover","delete"])
        # The later deletion of two counts, whoever knows it.
        self.fence.deleted={self.GONE:9,other:1}
        self.assertEqual(self.recover()[1].opened.deletions,((*self.GONE,9),(*other,3)))
        self.assertEqual(self.fence.deleted,{self.GONE:9,other:3})

    def test_no_gateway_opens_while_deletions_are_unclear(self):
        self.recover()
        self.fence.lose_deletions=2
        self.assertEqual(self.recover()[0].state,"open")
        self.fence.lose_deletions=3
        self.halted("fence-uncertain","deletions")
        self.assertFalse(self.fence.status().granted)
        self.assertEqual(self.recover()[0].state,"open")
        epoch=self.fence.status().epoch
        for old in (epoch-1,epoch+1):
            with self.assertRaises(FenceRefused):self.s.keep_deletions(old)
        # A recovery that has just begun is not disturbed.
        self.fence.deleted[self.GONE]=7
        with contextlib.closing(WitnessedAuthority(self.ledger,self.witness,INSTANCE)) as a:a.reserve(epoch)
        with self.assertRaises(StaleState):self.s.keep_deletions(epoch)
        self.assertEqual(self.remembered()[0],())

    def test_removed_device_stays_out_even_if_both_stores_are_rolled_back(self):
        self.recover()
        self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]])
        old=self.ledger.read_bytes(),self.witness.read_bytes()
        report,g=self.recover(remove=("account","d3"))
        self.assertEqual((report.authority_epoch,g.opened.devices,g.opened.grants),(2,(),(D1,D2)))
        self.ledger.write_bytes(old[0]);self.witness.write_bytes(old[1])
        # The restored pair agrees with itself; only the database can tell.
        self.assertEqual(self.halted("authority-behind").database_epoch,2)
        with self.assertRaises(RecoveryHalted) as caught:
            self.s.approve(OPERATOR,"subject-1","account","d4","b"*64,[D1[2:]])
        self.assertEqual(caught.exception.report.state,"authority-behind")
        self.assertEqual((self.ledger.read_bytes(),self.witness.read_bytes()),old)

    def test_rolling_back_an_approval_only_loses_the_approval(self):
        self.recover()
        old=self.ledger.read_bytes(),self.witness.read_bytes()
        self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]])
        self.ledger.write_bytes(old[0]);self.witness.write_bytes(old[1])
        self.assertEqual(self.recover()[1].opened.devices,())
        self.assertEqual(len(self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]]).devices),1)

    def test_a_removal_interrupted_after_it_was_recorded_is_finished_by_recovery(self):
        self.recover()
        self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]])
        class Stop(RecoverySupervisor):
            def _step(self,name):
                if name=="reserved":raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.supervisor(Stop).recover(RecoveryIssuer(KEY),KEY,Gateway(self.fence),
                                          remove=("account","d3"),operator=OPERATOR)
        self.assertEqual(self.s.assess().state,"interrupted-recovery")
        before=self.stores()
        with self.assertRaises(UnknownDevice):self.s.remove(OPERATOR,"account","d3")
        self.assertEqual(self.stores(),before)
        self.assertEqual(self.recover()[1].opened.devices,())

    def test_grants_and_removal_cannot_be_combined(self):
        before=self.stores()
        with self.assertRaises(ValueError):self.recover(grants=[D1],remove=("account","d2"))
        self.assertEqual(self.stores(),before)

    def test_crash_after_every_step_is_repeatable_with_a_new_epoch(self):
        self.recover()
        expected=1
        for step,state in (("assessed","open"),("reserved","interrupted-recovery"),
                           ("fenced","closed"),("deleted","closed"),("granted","open"),("admitted","open")):
            with self.subTest(step=step):
                before=self.fence.status().epoch
                args=[sys.executable,"-B","-c",CRASH,str(HERE),str(self.ledger),
                      str(self.witness),str(self.fence.path),step]
                self.assertEqual(subprocess.run(args,timeout=20).returncode,17)
                expected+=step!="assessed"
                found=self.s.assess()
                self.assertEqual((found.state,found.authority_epoch),(state,expected))
                # The database either did not move or already refuses the old epoch.
                self.assertEqual(found.database_epoch,before if step in ("assessed","reserved") else expected)
                report,g=self.recover()
                expected+=1
                self.assertEqual((report.authority_epoch,g.opened.epoch),(expected,expected))

    def test_interrupted_reservation_is_reported_and_left_alone(self):
        self.recover()
        class Torn(WitnessedAuthority):
            def _commit_witness(self,old,new):
                super()._commit_witness(old,new)
                raise KeyboardInterrupt
        a=Torn(self.ledger,self.witness,INSTANCE)
        try:
            with self.assertRaises(KeyboardInterrupt):a.reserve(1)
        finally:a.close()
        before=self.stores()
        self.assertEqual(self.s.assess().state,"authority-unusable")
        self.halted("authority-unusable")
        with self.assertRaises(RecoveryHalted):self.s.lock_out()
        self.assertEqual(self.stores(),before)

    def test_lost_fence_replies_repeat_the_same_epoch(self):
        self.fence.lose_replies=2
        report,_=self.recover()
        self.assertEqual((report.authority_epoch,self.fence.calls),(1,[1,1,1]))
        self.assertEqual(len(self.pauses),2)
        self.fence.lose_grants=2
        self.assertEqual(self.recover()[0].authority_epoch,2)
        self.fence.lose_replies=3
        self.halted("fence-uncertain","fence")
        # It had landed, so older gateways are out; the next run still moves on.
        self.assertEqual(self.fence.status().epoch,3)
        self.assertEqual(self.recover()[0].authority_epoch,4)
        self.fence.lose_grants=3
        self.halted("fence-uncertain","grant")
        self.assertEqual(self.recover()[0].authority_epoch,6)

    def test_the_database_gets_the_same_grants_as_the_gateway(self):
        self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]])
        self.assertEqual(self.recover()[1].opened.grants,tuple(self.fence.grants))
        self.assertEqual([g[1] for g in self.fence.grants],["d1","d2","d3"])
        self.recover(remove=("account","d3"))
        self.assertEqual(self.fence.grants,[D1,D2])
        # A lock-out leaves the database without grants for its epoch.
        self.s.lock_out()
        self.assertEqual((self.s.assess().state,self.fence.status().granted),("locked-out",False))
        self.s.release(OPERATOR)
        self.assertEqual((self.s.assess().state,self.fence.status().granted),("closed",False))
        self.recover()
        self.assertEqual(self.s.assess().state,"open")

    def test_rolled_back_authority_is_detected_by_the_database(self):
        self.recover()
        saved=self.root/"saved"
        saved.mkdir(mode=0o700)
        for f in (self.ledger,self.witness):shutil.copy2(f,saved/f.name)
        self.recover(grants=[D1])
        # Both stores restored together agree with each other, so only the
        # database can tell that a revocation has been forgotten.
        for f in (self.ledger,self.witness):shutil.copy2(saved/f.name,f)
        before=self.stores()
        report=self.halted("authority-behind")
        self.assertEqual((report.authority_epoch,report.database_epoch),(1,2))
        self.assertEqual(self.stores(),before)

    def test_restored_database_needs_a_newer_epoch(self):
        self.recover()
        self.fence.restore_elsewhere()
        self.assertEqual(self.s.assess().state,"restored-database")
        with self.assertRaises(FenceRefused):self.fence.advance(INSTANCE,1)
        # Which data is right is for a person to decide.
        before=self.stores()
        self.halted("restored-database")
        self.assertEqual(self.stores(),before)
        self.assertEqual(self.s.release(OPERATOR).state,"closed")
        self.assertEqual(self.recover()[0].authority_epoch,3)

    def test_an_empty_database_under_a_used_ledger_needs_a_person(self):
        self.recover()
        self.fence._save(FenceStatus(None,0,False))
        self.halted("new-database")
        self.s.release(OPERATOR)
        self.assertEqual(self.recover()[0].authority_epoch,3)

    def test_blocking_database_states_change_nothing(self):
        self.recover()
        before=self.stores()
        for error,state in ((FenceUncertain(),"database-unavailable"),
                            (FenceUnqualified(),"database-unqualified")):
            self.fence.fail=error
            self.halted(state)
        self.fence.fail=None
        self.fence._save(FenceStatus("another-instance",1,True))
        foreign=self.fence.path.read_bytes()
        report=self.halted("wrong-database")
        self.assertIsNone(report.database_epoch)
        self.assertEqual(self.stores(),(*before[:2],foreign))

    def test_competing_supervisors_leave_only_the_newest_open(self):
        outer=self
        class Overtaken(RecoverySupervisor):
            at=None
            def _step(self,name):
                if name==self.at:
                    self.at=None
                    outer.recover()
        for at,state,step in (("assessed","concurrent-recovery","reserve"),
                              ("reserved","superseded","fence"),("fenced","superseded","deletions"),("deleted","superseded","grant"),
                              ("granted","superseded","admit")):
            with self.subTest(at=at):
                s=self.supervisor(Overtaken)
                s.at=at
                self.halted(state,step,s)
                found=self.s.assess()
                self.assertEqual((found.state,found.authority_epoch),("open",found.database_epoch))

    def test_gateway_refusal_closes_it_and_keeps_old_ones_out(self):
        self.recover()
        class Broken(Gateway):
            def open(self,snapshot):raise RuntimeError("synthetic")
        g=Broken(self.fence)
        with self.assertRaisesRegex(RuntimeError,"synthetic"):
            self.s.recover(RecoveryIssuer(KEY),KEY,g)
        self.assertEqual((g.closed,self.fence.status().epoch),(1,2))
        # A supervisor holding the wrong admission key cannot open one either.
        g=Gateway(self.fence)
        with self.assertRaises(ValueError):self.s.recover(RecoveryIssuer(KEY),b"x"*32,g)
        self.assertEqual((g.opened,g.closed),(None,1))
        self.assertEqual(self.recover()[0].authority_epoch,4)

    def test_lock_out_closes_without_admitting(self):
        self.recover()
        self.assertEqual(self.s.lock_out().database_epoch,2)
        before=self.stores()
        for _ in range(2):self.halted("locked-out")
        self.assertEqual(self.stores(),before)
        # Changes during a lock-out are recorded and do not end it.
        self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]])
        self.assertEqual(self.s.remove(OPERATOR,"account","d3").state,"closed")
        self.assertEqual(self.s.assess().state,"locked-out")
        self.assertEqual(self.s.lock_out().state,"locked-out")
        self.assertEqual(self.s.release(OPERATOR).authority_epoch,5)
        self.assertEqual(self.recover()[0].authority_epoch,6)

    def test_a_lock_out_during_a_recovery_wins(self):
        self.recover()
        outer=self
        class Locked(RecoverySupervisor):
            at=None
            def _step(self,name):
                if name==self.at:
                    self.at=None
                    outer.s.lock_out()
        for at,state,step in (("assessed","locked-out","reserve"),("reserved","superseded","fence"),
                              ("fenced","superseded","deletions"),("deleted","superseded","grant"),("granted","superseded","admit")):
            with self.subTest(at=at):
                s=self.supervisor(Locked)
                s.at=at
                self.halted(state,step,s)
                self.assertEqual((self.s.assess().state,self.fence.status().granted),("locked-out",False))
                self.s.release(OPERATOR)

    def test_a_rolled_back_lock_out_is_noticed(self):
        self.recover()
        old=self.ledger.read_bytes(),self.witness.read_bytes()
        self.s.lock_out()
        self.ledger.write_bytes(old[0]);self.witness.write_bytes(old[1])
        self.halted("authority-behind")
        with self.assertRaises(RecoveryHalted):self.s.release(OPERATOR)

    def test_every_change_by_a_person_names_the_operator(self):
        before=self.stores()
        for nobody in (None,"","not an ident",7):
            for change in (lambda:self.s.approve(nobody,"subject-1","account","d3","a"*64,[D1[2:]]),
                    lambda:self.s.remove(nobody,"account","d2"),lambda:self.s.release(nobody),
                    lambda:self.recover(remove=("account","d2"),operator=nobody),
                    lambda:self.recover(grants=[D1],operator=nobody)):
                with self.assertRaisesRegex(ValueError,"operator"):change()
        self.assertEqual(self.stores(),before)
        self.recover()
        self.s.approve(OPERATOR,"subject-1","account","d3","a"*64,[D1[2:]])
        self.s.remove("operator-2","account","d3")
        self.s.lock_out()
        self.s.release(OPERATOR)
        self.recover(grants=[D1])
        a=WitnessedAuthority(self.ledger,self.witness,INSTANCE)
        try:rows=[(r[2],r[6]) for r in a.history()]
        finally:a.close()
        self.assertEqual(rows,[("provision",None),("recover",None),("approve",OPERATOR),
            ("remove","operator-2"),("lock-out",None),("release",OPERATOR),("replace",OPERATOR)])

class FenceCommandTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)

    def program(self,body,mode=0o700):
        p=self.root/"fence"
        p.write_text("#!/bin/sh\n"+body+"\n")
        p.chmod(mode)
        return p

    def command(self,body,**kw):
        return FenceCommand(self.program(body),"/run/x","db","login",**kw)

    def test_exit_codes_and_output_are_strict(self):
        good='{"version":2,"instance":"i","epoch":3,"open_here":true,"granted":true}'
        c=self.command(f"echo '{good}'")
        self.assertEqual(c.status(),FenceStatus("i",3,True,True))
        self.assertEqual(c.advance("i",3).epoch,3)
        self.assertEqual(c.grant("i",3,[]).epoch,3)
        with self.assertRaises(FenceUncertain):
            self.command(f"echo '{good.replace(':true}',':false}')}'").grant("i",3,[])
        # A success that describes something else is not a success.
        for instance,epoch in (("i",4),("j",3)):
            with self.assertRaises(FenceUncertain):c.advance(instance,epoch)
            with self.assertRaises(FenceUncertain):c.grant(instance,epoch,[])
        for code,error in ((2,FenceUnqualified),(3,FenceRefused),(4,FenceUncertain),
                           (5,FenceWrongInstance),(99,FenceUncertain)):
            with self.subTest(code=code),self.assertRaises(error):
                self.command(f"echo '{good}'; exit {code}").status()
        for body in ("true","echo '[]'","echo nonsense","head -c 5000 /dev/zero | tr '\\\\0' 1"):
            with self.subTest(body=body),self.assertRaises(FenceUncertain):
                self.command(body).status()

    def test_grants_travel_on_standard_input_only(self):
        seen=self.root/"seen"
        answer='{"version":2,"instance":"i","epoch":3,"open_here":true,"granted":true}'
        self.command(f"echo \"$*\" > {seen}; cat >> {seen}; echo '{answer}'").grant("i",3,(D1,D2))
        line,given=seen.read_text().split("\n",1)
        self.assertTrue(line.endswith("grant --instance i --epoch 3"))
        self.assertEqual(json.loads(given),[list(D1),list(D2)])

    def test_status_shape(self):
        base=dict(version=2,instance="i",epoch=3,open_here=True,granted=True)
        self.assertEqual(fence_status(base).epoch,3)
        for bad in (dict(version=1),dict(granted=1),dict(granted=None),dict(epoch=-1),dict(epoch=True),dict(open_here=1),
                    dict(instance=None),dict(epoch=0),dict(instance="a b"),dict(extra=1)):
            with self.subTest(bad=bad),self.assertRaises(FenceUncertain):fence_status(base|bad)
        with self.assertRaises(FenceUncertain):
            fence_status(dict(version=2,instance=None,epoch=0,open_here=True,granted=False))
        with self.assertRaises(FenceUncertain):
            fence_status(dict(version=2,instance=None,epoch=0,open_here=False,granted=True))

    def test_environment_is_empty_and_program_must_be_trusted(self):
        os.environ["OPEN_SYNC_SYNTHETIC_LEAK"]="1"
        self.addCleanup(os.environ.pop,"OPEN_SYNC_SYNTHETIC_LEAK")
        with self.assertRaises(FenceRefused):
            self.command('[ -z "$OPEN_SYNC_SYNTHETIC_LEAK" ] && exit 3; exit 9').status()
        with self.assertRaises(PermissionError):
            FenceCommand(self.program("true",0o722),"/run/x","db","login")
        link=self.root/"link"
        link.symlink_to(self.program("true"))
        with self.assertRaises(PermissionError):FenceCommand(link,"/run/x","db","login")

    def test_command_line_reports_safely(self):
        for d in ("a","w"):(self.root/d).mkdir(mode=0o700)
        paths=(self.root/"a"/"l.sqlite",self.root/"w"/"w.sqlite")
        WitnessedAuthority.provision(*paths,"i",[]).close()
        def run(command,body):
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                code=main([command,"--ledger",str(paths[0]),"--witness",str(paths[1]),"--instance","i",
                    "--fence-program",str(self.program(body)),"--socket","/run/x","--database","db","--login","l"])
            return code,json.loads(out.getvalue())
        closed='{"version":2,"instance":null,"epoch":0,"open_here":false,"granted":false}'
        self.assertEqual(run("status",f"echo '{closed}'"),
            (0,{"state":"never-opened","authority_epoch":0,"database_epoch":0,"step":"assess"}))
        self.assertEqual(run("status","exit 4")[0],1)
        opened='{"version":2,"instance":"i","epoch":1,"open_here":true,"granted":false}'
        body=f'case "$*" in *status*) echo \'{closed}\';; *) echo \'{opened}\';; esac'
        self.assertEqual(run("lock-out",body)[1]["state"],"locked-out")

    def operator(self,body):
        """A stand-in for open-sync-operator that writes down what it was given."""
        p=self.root/"operator"
        p.write_text(f"#!/bin/sh\necho \"$*\" > {self.root}/asked\ncat > {self.root}/token\n{body}\n")
        p.chmod(0o700)
        return p

    def test_the_operator_check_is_strict_and_keeps_the_token_private(self):
        def check(body):return OperatorCheck(self.operator(body),"/config")
        good=check("echo '{\"version\":1,\"operator\":\"person-1\"}'")
        self.assertEqual(good.sign_in(b"the-token"),"person-1")
        self.assertEqual((self.root/"asked").read_text(),"--config /config\n")
        self.assertEqual((self.root/"token").read_bytes(),b"the-token")
        for body,state in (("exit 4","not-signed-in"),("exit 3","identity-unavailable"),
                ("exit 2","operator-check-failed"),("exit 9","operator-check-failed"),("true","operator-check-failed"),
                ("echo '{\"version\":1,\"operator\":\"a b\"}'","operator-check-failed"),
                ("echo '{\"version\":2,\"operator\":\"person-1\"}'","operator-check-failed"),
                ("echo '{\"operator\":\"person-1\"}'","operator-check-failed"),("echo '[1]'","operator-check-failed"),
                ("echo '{\"version\":1,\"operator\":\"person-1\"}'; exit 4","not-signed-in")):
            with self.subTest(body=body),self.assertRaises(NotSignedIn) as caught:check(body).sign_in(b"the-token")
            self.assertEqual(caught.exception.state,state)
        (self.root/"asked").unlink()
        for token in (b"",b"x"*8193,None,"text"):
            with self.assertRaises(NotSignedIn):good.sign_in(token)
        self.assertFalse((self.root/"asked").exists())
        with self.assertRaises(NotSignedIn):OperatorCheck(self.operator("sleep 9"),"/c",timeout=.2).sign_in(b"t")
        self.root.joinpath("operator").chmod(0o722)
        with self.assertRaises(PermissionError):OperatorCheck(self.root/"operator","/config")

    def test_the_browser_sign_in_gets_the_change_and_returns_only_a_name(self):
        check=OperatorCheck(self.operator("echo '{\"version\":1,\"operator\":\"person-1\"}'"),"/config")
        change={"action":"remove-device","account":"a","device":"d1"}
        self.assertEqual(check.sign_in_with_browser(change),"person-1")
        self.assertEqual((self.root/"asked").read_text(),"--config /config --sign-in\n")
        self.assertEqual(json.loads((self.root/"token").read_text()),change)
        for body,state in (("exit 5","sign-in-busy"),("exit 4","not-signed-in"),("exit 3","identity-unavailable"),
                ("exit 2","operator-check-failed"),("true","operator-check-failed")):
            self.operator(body)
            with self.subTest(body=body),self.assertRaises(NotSignedIn) as caught:check.sign_in_with_browser(change)
            self.assertEqual(caught.exception.state,state)
        with self.assertRaises(NotSignedIn):
            OperatorCheck(self.operator("exec sleep 9"),"/c",patience=.2).sign_in_with_browser(change)

    def test_command_line_approves_lists_and_removes_a_device(self):
        for d in ("a","w"):(self.root/d).mkdir(mode=0o700)
        paths=(self.root/"a"/"l.sqlite",self.root/"w"/"w.sqlite")
        WitnessedAuthority.provision(*paths,"i",[]).close()
        opened='{"version":2,"instance":"i","epoch":1,"open_here":true,"granted":false}'
        closed='{"version":2,"instance":null,"epoch":0,"open_here":false,"granted":false}'
        body=f'case "$*" in *status*) echo \'{closed}\';; *) echo \'{opened}\';; esac'
        program=self.program(body)
        operator=self.operator("echo '{\"version\":1,\"operator\":\"person-1\"}'")
        signed=("--operator-program",str(operator),"--operator-config","/config")
        def run(command,*more,token=b"the-token\n",signed=signed):
            out,err=io.StringIO(),io.StringIO()
            if command in ("approve-device","remove-device","release"):more=(*signed,"--operator-token-stdin",*more)
            stdin=io.TextIOWrapper(io.BytesIO(token))
            with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err),patch("sys.stdin",stdin):
                try:
                    code=main([command,"--ledger",str(paths[0]),"--witness",str(paths[1]),"--instance","i",
                        "--fence-program",str(program),"--socket","/run/x","--database","db","--login","l",*more])
                except SystemExit as exc:
                    code=exc.code
            return code,out.getvalue(),err.getvalue()
        who=("--account","a","--device","d1")
        mark="e"*64
        approve=("--subject","s-1",*who,"--digest",mark,"--collection","browser/default/settings",
                 "--collection","browser/default/bookmarks")
        code,out,_=run("approve-device",*approve)
        self.assertEqual((code,json.loads(out)),(0,{"state":"approved","authority_epoch":0,"revision":1}))
        code,out,_=run("devices")
        self.assertEqual(code,0)
        self.assertNotIn(mark,out)
        listed=json.loads(out)
        self.assertEqual(listed["devices"],[{"account":"a","device":"d1","subject":"s-1",
            "collections":["browser/default/bookmarks","browser/default/settings"]}])
        self.assertEqual([(h["action"],h["operator"]) for h in listed["history"]],
            [("provision",None),("approve","person-1")])
        self.assertEqual((self.root/"token").read_bytes(),b"the-token")
        self.assertIs(listed["locked_out"],False)
        # Mistakes are refused, change nothing and do not repeat the input.
        before=[p.read_bytes() for p in paths]
        for command,args in (("approve-device",approve),("approve-device",approve[:-4]),
                ("approve-device",(*approve,"--collection","only-one")),
                ("remove-device",("--account","a","--device","typo-d9")),("remove-device",()),
                ("devices",who),("lock-out",who),("status",("--digest",mark)),("release",who),
                ("lock-out",signed),("status",signed),("devices",signed)):
            with self.subTest(command=command,args=args):
                code,out,err=run(command,*args)
                self.assertEqual((code,out),(2,""))
                self.assertNotIn(mark,err)
                self.assertNotIn("typo-d9",err)
        self.assertEqual([p.read_bytes() for p in paths],before)
        # Without a sign-in nothing happens, whatever the reason.
        for command,args in (("approve-device",("--subject","s-2","--account","b","--device","d2","--digest","f"*64,
                "--collection","browser/default/settings")),("remove-device",who),("release",())):
            code,out,_=run(command,*args,token=b"")
            self.assertEqual((code,json.loads(out)),(3,{"state":"not-signed-in"}))
            for body,state in (("exit 4","not-signed-in"),("exit 3","identity-unavailable")):
                self.operator(body)
                code,out,err=run(command,*args)
                self.assertEqual((code,json.loads(out)),(3,{"state":state}))
                self.assertNotIn("the-token",out+err)
            self.operator("echo '{\"version\":1,\"operator\":\"person-1\"}'")
            self.assertEqual(run(command,*args,signed=())[0],2)
        self.assertEqual([p.read_bytes() for p in paths],before)
        # A lock-out is always possible.
        self.operator("exit 3")
        self.assertEqual(json.loads(run("lock-out")[1])["state"],"locked-out")
        self.assertIs(json.loads(run("devices")[1])["locked_out"],True)
        self.operator("echo '{\"version\":1,\"operator\":\"person-1\"}'")
        program.write_text(program.read_text().replace('"epoch":1,','"epoch":2,'))
        code,out,_=run("remove-device",*who)
        self.assertEqual((code,json.loads(out)["state"]),(0,"closed"))
        listed=json.loads(run("devices")[1])
        self.assertEqual((listed["devices"],listed["locked_out"]),([],True))
        program.write_text(program.read_text().replace('"epoch":2,','"epoch":3,'))
        self.assertEqual(json.loads(run("release")[1])["state"],"closed")
        self.assertIs(json.loads(run("devices")[1])["locked_out"],False)

if __name__=="__main__":
    unittest.main()
