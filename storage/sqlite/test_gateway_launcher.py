import contextlib
import json
import os
import pathlib
import sys
import tempfile
import unittest

from gateway_launcher import GatewayFailed, GatewayProcess, Launcher
from recovery_supervisor import FenceStatus, RecoveryHalted, RecoverySupervisor
from recovery_witness import WitnessedAuthority
from test_recovery_supervisor import FileFence, INSTANCE

D1=("a","d1","browser","default","settings")
# A stand-in program: writes down every order and answers as told.
PROGRAM="""#!{python} -B
import json,sys
mode=open({mode!r}).read()
log=open({log!r},"a")
log.write(json.dumps(sys.argv[1:])+"\\n");log.flush()
if mode=="late":import time;time.sleep(60)
if mode=="exit":sys.exit(3)
deletions=0
if mode=="long":print("x"*200000,end="",flush=True);import time;time.sleep(60)
print(json.dumps({{"ready":True}}),flush=True)
for line in sys.stdin:
    order=json.loads(line)
    log.write(line);log.flush()
    mode=open({mode!r}).read()
    if mode.startswith("deleted"):deletions=int(mode[7:])
    if order=="status":print(json.dumps({{"open":mode!="closed","refusals":{{}},"deletions":deletions}}),flush=True)
    elif mode=="refuse":print(json.dumps({{"refused":"grants"}}),flush=True);sys.exit(5)
    elif mode=="garbage":print("{{",flush=True)
    else:print(json.dumps({{"done":True}}),flush=True)
"""

class LauncherTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=pathlib.Path(temp.name)
        for d in ("authority","witness"):(root/d).mkdir(mode=0o700)
        self.paths=(root/"authority"/"l.sqlite",root/"witness"/"w.sqlite")
        WitnessedAuthority.provision(*self.paths,INSTANCE,[]).close()
        self.fence=FileFence(root/"fence.json")
        self.s=RecoverySupervisor(*self.paths,INSTANCE,self.fence)
        self.mode,self.log=root/"mode",root/"log"
        self.mode.write_text("good")
        self.program=root/"program"
        self.program.write_text(PROGRAM.format(python=sys.executable,mode=str(self.mode),log=str(self.log)))
        self.program.chmod(0o700)

    def launcher(self,**kw):
        start=lambda *a:GatewayProcess(*a,**{"timeout":5,**kw})
        l=Launcher(self.s,self.program,"/config",start=start)
        self.addCleanup(l.close)
        return l

    def orders(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def epochs(self):
        a=WitnessedAuthority(*self.paths,INSTANCE)
        try:return a.current().epoch,self.fence.status().epoch
        finally:a.close()

    def approve(self,device="d1",byte="1"):
        return self.s.approve("operator-1","subject-1","a",device,byte*64,[D1[2:]])

    def test_hands_over_the_reserved_epoch_and_later_approvals(self):
        self.approve()
        l=self.launcher()
        report=l.launch()
        self.assertEqual((report.state,report.authority_epoch),("open",1))
        args,opened=self.orders()
        self.assertEqual(args,["--config","/config","--floor","0"])
        self.assertEqual((opened["open"]["epoch"],opened["open"]["grants"]),(1,[list(D1)]))
        self.assertEqual(json.loads(opened["open"]["enrollments"])["epoch"],1)
        self.assertEqual(opened["open"]["people"],[["a","subject-1"]])
        self.assertIsNone(l.check())
        self.approve("d2","2")
        self.assertIsNone(l.check())
        self.assertIsNone(l.check())
        later=self.orders()[2:]
        self.assertEqual([o if o=="status" else list(o) for o in later],["status",["update"],"status","status"])
        self.assertEqual([g[1] for g in later[1]["update"]["grants"]],["d1","d2"])
        self.assertEqual([g[1] for g in self.fence.grants],["d1","d2"])
        self.assertEqual(l.gateway.exit_code,None)
        l.close()
        self.assertEqual(l.gateway.exit_code,0)

    def test_an_unclear_database_answer_delays_a_new_device_only(self):
        l=self.launcher()
        l.launch()
        self.approve()
        self.fence.lose_grants=1
        self.assertIsNone(l.check())
        self.assertEqual(self.orders()[2:],["status"])
        self.assertIsNone(l.check())
        self.assertEqual(list(self.orders()[3]),["update"])
        # A definite refusal is different.
        self.approve("d2","2")
        self.fence.grants.append(("x",)*5)
        self.assertEqual(l.check(),"gateway-failed")

    def test_deletions_are_written_down_until_it_is_certain(self):
        l=self.launcher()
        l.launch()
        name=("a","browser","default","settings")
        def known():
            with contextlib.closing(WitnessedAuthority(*self.paths,INSTANCE)) as a:return a.current().deletions
        self.fence.deleted[name]=4
        self.assertIsNone(l.check())
        self.assertEqual(known(),())
        self.mode.write_text("deleted1")
        self.fence.lose_deletions=1
        self.assertIsNone(l.check())
        self.assertEqual(known(),())
        self.assertIsNone(l.check())
        self.assertEqual(known(),((*name,4),))
        # Nothing more to do, although the ledger's revision is handed over once.
        self.fence.lose_deletions=1
        self.assertIsNone(l.check())
        self.assertEqual(self.fence.lose_deletions,1)
        self.fence.lose_deletions=0
        self.fence.deleted[name]=9
        self.mode.write_text("deleted2")
        self.assertIsNone(l.check())
        self.assertEqual(known(),((*name,9),))
        # Whatever the program did not report is found at the next start.
        self.fence.deleted[name]=12
        l.close()
        self.launcher().launch()
        self.assertEqual(known(),((*name,12),))

    def test_nothing_changes_when_the_program_cannot_start(self):
        for mode in ("exit","late","long"):
            with self.subTest(mode=mode):
                self.mode.write_text(mode)
                l=self.launcher(timeout=1)
                with self.assertRaises(GatewayFailed) as caught:l.launch()
                self.assertEqual(caught.exception.exit_code==3,mode=="exit")
                self.assertEqual(str(caught.exception),{"exit":"gateway stopped","late":"no answer in time",
                    "long":"unexpected answer"}[mode])
                self.assertEqual(self.epochs(),(0,0))

    def test_a_refused_handover_ends_the_program(self):
        for mode in ("refuse","garbage"):
            with self.subTest(mode=mode):
                self.mode.write_text(mode)
                l=self.launcher()
                with self.assertRaises(GatewayFailed):l.launch()
                self.assertIsNotNone(l.gateway.exit_code)
                self.mode.write_text("good")
        # The epoch was used up; starting again uses a newer one.
        self.assertEqual(self.launcher().launch().authority_epoch,3)

    def test_a_recovery_that_halts_halfway_ends_the_program(self):
        self.fence.lose_replies=3
        l=self.launcher()
        with self.assertRaises(RecoveryHalted) as caught:l.launch()
        self.assertEqual(caught.exception.report.state,"fence-uncertain")
        self.assertIsNotNone(l.gateway.exit_code)

    def test_stops_when_superseded_unusable_or_failed(self):
        def running():
            self.mode.write_text("good")
            l=self.launcher()
            l.launch()
            self.assertIsNone(l.check())
            return l
        l=running()
        self.s.lock_out()
        self.assertEqual(l.check(),"superseded")
        self.s.release("operator-1")
        l=running()
        self.mode.write_text("closed")
        self.assertEqual(l.check(),"superseded")
        l=running()
        self.mode.write_text("refuse")
        self.approve()
        self.assertEqual(l.check(),"gateway-failed")
        l=running()
        l.gateway._child.kill()
        l.gateway._child.wait()
        self.assertEqual(l.check(),"gateway-failed")
        l=running()
        os.truncate(self.paths[1],0)
        self.assertEqual(l.check(),"authority-unusable")

    def test_a_restart_never_ends_a_lock_out(self):
        self.launcher().launch()
        self.s.lock_out()
        self.log.unlink()
        for _ in range(2):
            with self.assertRaises(RecoveryHalted) as caught:self.launcher().launch()
            self.assertEqual(caught.exception.report.state,"locked-out")
        self.assertFalse(self.log.exists())
        self.assertEqual(self.epochs(),(2,2))
        self.s.release("operator-1")
        self.assertEqual(self.launcher().launch().authority_epoch,4)
        # After removing a device the restart needs nobody.
        self.approve()
        self.s.remove("operator-1","a","d1")
        self.assertEqual(self.launcher().launch().authority_epoch,6)

    def test_blocked_recovery_never_starts_the_program(self):
        self.launcher().launch()
        self.log.unlink()
        self.fence._save(FenceStatus(INSTANCE,9,True,True))
        with self.assertRaises(RecoveryHalted):self.launcher().launch()
        self.assertFalse(self.log.exists())

    def test_untrusted_program_is_refused(self):
        self.program.chmod(0o722)
        with self.assertRaises(PermissionError):self.launcher().launch()
        self.assertEqual(self.epochs(),(0,0))

if __name__=="__main__":
    unittest.main()
