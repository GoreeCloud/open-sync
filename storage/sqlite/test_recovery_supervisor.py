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

from recovery_admission import RecoveryIssuer
from recovery_authority import UnknownDevice
from recovery_supervisor import (FenceCommand, FenceRefused, FenceStatus, FenceUncertain,
    FenceUnqualified, FenceWrongInstance, RecoveryHalted, RecoverySupervisor, fence_status, main)
from recovery_witness import WitnessedAuthority

HERE=pathlib.Path(__file__).resolve().parent
INSTANCE="fixture-instance"
D1=("account","d1","browser","default","settings")
D2=("account","d2","browser","default","settings")
KEY=b"k"*32

class FileFence:
    """The SQL fence rules over one file, so that subprocesses can share it."""
    def __init__(self,path):
        self.path=pathlib.Path(path)
        self.lose_replies=0
        self.fail=None
        self.calls=[]
        self.lose_grants=0
        self.grants=[]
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
    def grant(self,instance,epoch,grants):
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
        new=self.s.approve("subject-1","account","d3","a"*64,[D1[2:]])
        self.assertEqual((new.epoch,new.revision),(1,2))
        self.assertEqual(self.fence.path.read_bytes(),fence)
        self.assertEqual(self.s.assess().state,"open")
        self.assertEqual(self.recover()[1].opened.devices,new.devices)

    def test_removed_device_stays_out_even_if_both_stores_are_rolled_back(self):
        self.recover()
        self.s.approve("subject-1","account","d3","a"*64,[D1[2:]])
        old=self.ledger.read_bytes(),self.witness.read_bytes()
        report,g=self.recover(remove=("account","d3"))
        self.assertEqual((report.authority_epoch,g.opened.devices,g.opened.grants),(2,(),(D1,D2)))
        self.ledger.write_bytes(old[0]);self.witness.write_bytes(old[1])
        # The restored pair agrees with itself; only the database can tell.
        self.assertEqual(self.halted("authority-behind").database_epoch,2)
        with self.assertRaises(RecoveryHalted) as caught:
            self.s.approve("subject-1","account","d4","b"*64,[D1[2:]])
        self.assertEqual(caught.exception.report.state,"authority-behind")
        self.assertEqual((self.ledger.read_bytes(),self.witness.read_bytes()),old)

    def test_rolling_back_an_approval_only_loses_the_approval(self):
        self.recover()
        old=self.ledger.read_bytes(),self.witness.read_bytes()
        self.s.approve("subject-1","account","d3","a"*64,[D1[2:]])
        self.ledger.write_bytes(old[0]);self.witness.write_bytes(old[1])
        self.assertEqual(self.recover()[1].opened.devices,())
        self.assertEqual(len(self.s.approve("subject-1","account","d3","a"*64,[D1[2:]]).devices),1)

    def test_a_removal_interrupted_after_it_was_recorded_is_finished_by_recovery(self):
        self.recover()
        self.s.approve("subject-1","account","d3","a"*64,[D1[2:]])
        class Stop(RecoverySupervisor):
            def _step(self,name):
                if name=="reserved":raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.supervisor(Stop).recover(RecoveryIssuer(KEY),KEY,Gateway(self.fence),
                                          remove=("account","d3"))
        self.assertEqual(self.s.assess().state,"interrupted-recovery")
        before=self.stores()
        with self.assertRaises(UnknownDevice):self.s.lock_out(("account","d3"))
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
                           ("fenced","locked-out"),("granted","open"),("admitted","open")):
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
        self.s.approve("subject-1","account","d3","a"*64,[D1[2:]])
        self.assertEqual(self.recover()[1].opened.grants,tuple(self.fence.grants))
        self.assertEqual([g[1] for g in self.fence.grants],["d1","d2","d3"])
        self.recover(remove=("account","d3"))
        self.assertEqual(self.fence.grants,[D1,D2])
        # A lock-out leaves the database without grants for its epoch.
        self.s.lock_out()
        self.assertEqual((self.s.assess().state,self.fence.status().granted),("locked-out",False))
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
        self.assertEqual(self.recover()[0].authority_epoch,2)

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
                              ("reserved","superseded","fence"),("fenced","superseded","grant"),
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
        self.assertEqual(self.recover()[0].authority_epoch,3)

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

    def test_command_line_approves_lists_and_removes_a_device(self):
        for d in ("a","w"):(self.root/d).mkdir(mode=0o700)
        paths=(self.root/"a"/"l.sqlite",self.root/"w"/"w.sqlite")
        WitnessedAuthority.provision(*paths,"i",[]).close()
        opened='{"version":2,"instance":"i","epoch":1,"open_here":true,"granted":false}'
        closed='{"version":2,"instance":null,"epoch":0,"open_here":false,"granted":false}'
        body=f'case "$*" in *status*) echo \'{closed}\';; *) echo \'{opened}\';; esac'
        program=self.program(body)
        def run(command,*more):
            out,err=io.StringIO(),io.StringIO()
            with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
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
        self.assertEqual([h["action"] for h in listed["history"]],["provision","approve"])
        # Mistakes are refused, change nothing and do not repeat the input.
        before=[p.read_bytes() for p in paths]
        for command,args in (("approve-device",approve),("approve-device",approve[:-4]),
                ("approve-device",(*approve,"--collection","only-one")),
                ("remove-device",("--account","a","--device","typo-d9")),("remove-device",()),
                ("devices",who),("lock-out",who),("status",("--digest",mark))):
            with self.subTest(command=command,args=args):
                code,out,err=run(command,*args)
                self.assertEqual((code,out),(2,""))
                self.assertNotIn(mark,err)
                self.assertNotIn("typo-d9",err)
        self.assertEqual([p.read_bytes() for p in paths],before)
        code,out,_=run("remove-device",*who)
        self.assertEqual((code,json.loads(out)["state"]),(0,"locked-out"))
        self.assertEqual(json.loads(run("devices")[1])["devices"],[])

if __name__=="__main__":
    unittest.main()
