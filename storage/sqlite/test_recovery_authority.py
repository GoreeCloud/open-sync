from contextlib import closing
import hashlib
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from recovery_authority import (LockedOut, RecoveryAuthority, Snapshot, StaleState, UnknownDevice,
    enrollment_document, MAX_INT, MAX_GRANT_BYTES)

D1=("account","d1","browser","default","settings")
D2=("account","d2","browser","default","settings")

BROWSER=("browser","default","settings")
def digest(byte):
    return hashlib.sha256(bytes([byte])*32).hexdigest()
VECTOR=pathlib.Path(__file__).resolve().parents[2]/"adapters/identity/tests/enrollments.json"

class RecoveryAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=pathlib.Path(self.temp.name)/"authority.sqlite"
        self.a=RecoveryAuthority.provision(self.path,"fixture-instance",[D2,D1])
        self.addCleanup(self.a.close)

    def test_monotonic_reservation_and_reopen(self):
        first=self.a.reserve(0)
        self.assertEqual((first.epoch,first.grants),(1,(D1,D2)))
        other=RecoveryAuthority(self.path,"fixture-instance")
        try:
            self.assertEqual(other.current(),first)
            self.assertEqual(other.reserve(1).epoch,2)
            with self.assertRaises(ValueError):self.a.reserve(1)
        finally:
            other.close()
        self.assertEqual(self.a.current().epoch,2)

    def test_revoked_grant_not_reintroduced_by_recovery(self):
        self.a.reserve(0)
        revoked=self.a.replace_grants(1,[D1])
        self.assertEqual(revoked.grants,(D1,))
        with self.assertRaises(ValueError):self.a.replace_grants(1,[D1,D2])
        self.assertEqual(self.a.reserve(2).grants,(D1,))
        self.assertEqual(self.a.replace_grants(3,[]).grants,())
        self.assertEqual(self.a.reserve(4).grants,())

    def test_invalid_snapshot_leaves_state_unchanged(self):
        before=self.a.current()
        for grants in ([D1,D1],[("bad scope","d1","browser","default","settings")],
                       [(f"account{i}","d1","browser","default","settings") for i in range(129)],
                       [("account","d1","browser","default",f"c{i}") for i in range(33)]):
            with self.assertRaises(ValueError):self.a.replace_grants(0,grants)
            self.assertEqual(self.a.current(),before)

    def test_existing_or_missing_authority_not_recreated(self):
        before=self.path.read_bytes()
        with self.assertRaises(FileExistsError):RecoveryAuthority.provision(self.path,"fixture-instance",[])
        with self.assertRaises(ValueError):RecoveryAuthority(self.path,"foreign-instance")
        missing=self.path.parent/"missing.sqlite"
        with self.assertRaises(FileNotFoundError):RecoveryAuthority(missing,"fixture-instance")
        self.assertFalse(missing.exists())
        self.assertEqual(self.path.read_bytes(),before)

    def test_missing_row_or_unexpected_schema_refused(self):
        for stmt in ("DELETE FROM authority","CREATE TABLE unexpected (x TEXT)"):
            copy=self.path.parent/("copy"+str(len(stmt))+".sqlite")
            copy.write_bytes(self.path.read_bytes());copy.chmod(0o600)
            with closing(sqlite3.connect(copy)) as db, db:db.execute(stmt)
            before=copy.read_bytes()
            with self.assertRaises(ValueError):RecoveryAuthority(copy,"fixture-instance")
            self.assertEqual(copy.read_bytes(),before)

    def test_consumed_epoch_survives_supervisor_abrupt_exit(self):
        code="""import os,sys
sys.path.insert(0,sys.argv[2])
from recovery_authority import RecoveryAuthority
a=RecoveryAuthority(sys.argv[1],"fixture-instance")
assert a.reserve(0).epoch==1
os._exit(17)
"""
        r=subprocess.run([sys.executable,"-B","-c",code,str(self.path),str(pathlib.Path(__file__).parent)],timeout=10)
        self.assertEqual(r.returncode,17)
        self.assertEqual(self.a.current().epoch,1)
        with self.assertRaises(ValueError):self.a.reserve(0)
        self.assertEqual(self.a.reserve(1).epoch,2)

    def test_exhaustion_and_invalid_epoch_fail_closed(self):
        with self.a.tx():
            self.a.db.execute("UPDATE authority SET epoch=?,revision=?",(MAX_INT,MAX_INT))
            self.a.db.execute("DELETE FROM history")
            self.a.db.execute("INSERT INTO history VALUES(?,?,'recover',NULL,NULL,0,NULL)",(MAX_INT,MAX_INT))
        # A single remaining record cannot stand for that many changes.
        with self.assertRaises(ValueError):self.a.current()
        real=self.a._read
        self.a._read=lambda:Snapshot("fixture-instance",MAX_INT,(D1,D2),(),MAX_INT)
        self.addCleanup(setattr,self.a,"_read",real)
        for epoch in (MAX_INT,True,-1):
            with self.assertRaises(ValueError):self.a.reserve(epoch)
        self.assertEqual(self.a.current().epoch,MAX_INT)

    def test_unsafe_alias_refused(self):
        alias=self.path.parent/"alias.sqlite"
        before=self.path.read_bytes()
        alias.symlink_to(self.path)
        with self.assertRaises(PermissionError):RecoveryAuthority(alias,"fixture-instance")
        alias.unlink()
        os.link(self.path,alias)
        with self.assertRaises(PermissionError):RecoveryAuthority(self.path,"fixture-instance")
        alias.unlink()
        self.assertEqual(self.path.read_bytes(),before)

    def test_concurrent_supervisors_cannot_reserve_same_epoch(self):
        code="""import sys
sys.path.insert(0,sys.argv[2])
from recovery_authority import RecoveryAuthority
a=RecoveryAuthority(sys.argv[1],"fixture-instance")
try:
    a.reserve(0)
except ValueError:
    sys.exit(23)
finally:
    a.close()
"""
        args=[sys.executable,"-B","-c",code,str(self.path),str(pathlib.Path(__file__).parent)]
        children=[subprocess.Popen(args) for _ in range(2)]
        try:
            self.assertEqual(sorted(p.wait(timeout=10) for p in children),[0,23])
        finally:
            for p in children:
                if p.poll() is None:p.kill();p.wait(timeout=5)
        self.assertEqual(self.a.current().epoch,1)

    def test_oversized_or_nontext_grants_not_decoded(self):
        # Only synthetic damaged on-disk values; never modify a real ledger.
        original=self.a.db.execute("SELECT grants FROM authority").fetchone()[0]
        for encoded in (" "*(MAX_GRANT_BYTES+1), b"[]"):
            with self.subTest(kind=type(encoded).__name__):
                with self.a.tx():
                    self.a.db.execute("UPDATE authority SET grants=?",(encoded,))
                before=self.path.read_bytes()
                try:
                    with patch("recovery_authority.json.loads",side_effect=AssertionError("invalid value reached decoder")):
                        with self.assertRaises(ValueError):
                            self.a.current()
                    self.assertEqual(self.path.read_bytes(),before)
                    self.assertFalse(self.a.db.in_transaction)
                finally:
                    with self.a.tx():
                        self.a.db.execute("UPDATE authority SET grants=?",(original,))
        self.assertEqual(self.a.current().grants,(D1,D2))

    def test_deeply_nested_grants_denied_without_decoder_exception(self):
        with self.a.tx():
            self.a.db.execute("UPDATE authority SET grants=?",("["*2000+"]"*2000,))
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.a.current()
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(self.a.db.in_transaction)

    def test_maximum_valid_grant_snapshot_round_trip(self):
        def ident(prefix,n):
            return (prefix+str(n)).ljust(96,"x")
        grants=[(ident("account",i),ident("device",0),ident("app",0),
                 ident("profile",0),ident("collection",j))
                for i in range(128) for j in range(32)]
        self.assertEqual(self.a.replace_grants(0,grants).grants,tuple(sorted(grants)))
        self.assertEqual(self.a.current().grants,tuple(sorted(grants)))

class DeviceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=pathlib.Path(self.temp.name)/"authority.sqlite"
        self.a=RecoveryAuthority.provision(self.path,"fixture-instance",[])
        self.addCleanup(self.a.close)

    def approve(self,subject,account,device,byte,revision=None):
        if revision is None:revision=self.a.current().revision
        return self.a.approve_device(revision,subject,account,device,digest(byte),[BROWSER])

    def family(self):
        self.approve("subject-1","a","d1",1)
        self.approve("subject-1","a","d2",2)
        return self.approve("subject-2","b","d1",3)

    def test_approval_adds_one_device_without_a_new_epoch(self):
        self.a.reserve(0)
        new=self.approve("subject-1","a","d1",1)
        self.assertEqual((new.epoch,new.revision),(1,2))
        self.assertEqual(new.devices,(("a","d1","subject-1",digest(1)),))
        self.assertEqual(new.grants,(("a","d1",*BROWSER),))
        other=RecoveryAuthority(self.path,"fixture-instance")
        self.addCleanup(other.close)
        self.assertEqual(other.current(),new)
        self.assertEqual(self.a.reserve(1).devices,new.devices)

    def test_removal_takes_the_grants_and_a_new_epoch(self):
        self.family()
        new=self.a.remove_device(0,"a","d1")
        self.assertEqual((new.epoch,new.revision),(1,4))
        self.assertEqual([row[:2] for row in new.devices],[("a","d2"),("b","d1")])
        self.assertEqual([row[:2] for row in new.grants],[("a","d2"),("b","d1")])
        with self.assertRaises(UnknownDevice):self.a.remove_device(1,"a","d1")
        with self.assertRaises(StaleState):self.a.remove_device(0,"a","d2")
        self.assertEqual(self.a.current(),new)

    def test_unsafe_or_ambiguous_approvals_change_nothing(self):
        before=self.family()
        r=before.revision
        good=("subject-3","c","d1",digest(9),[BROWSER])
        for change in ({0:""},{0:"person@example.invalid"},{1:"bad scope"},{2:None},
                       {3:digest(9).upper()},{3:digest(9)[:-1]},{3:None},{3:digest(1)},
                       {0:"subject-1"},{1:"a"},{0:"subject-1",1:"a"},
                       {4:[]},{4:["abc"]},{4:[("browser","default")]},{4:[BROWSER,BROWSER]}):
            args=[change.get(i,x) for i,x in enumerate(good)]
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.a.approve_device(r,*args)
            self.assertEqual(self.a.current(),before)
        for revision in (r-1,r+1,None):
            with self.assertRaises(StaleState):self.a.approve_device(revision,*good)
        self.assertEqual(self.a.approve_device(r,*good).revision,r+1)

    def test_a_known_device_is_never_approved_again_over_its_old_state(self):
        # Enrolled, but its grants were taken away.
        self.family()
        self.a.replace_grants(0,[])
        with self.assertRaisesRegex(ValueError,"enrolled twice"):
            self.approve("subject-1","a","d1",9)
        # Granted earlier, but never enrolled: its old grants must not be inherited.
        self.a.replace_grants(1,[("c","d1","notes","default","private")])
        with self.assertRaisesRegex(ValueError,"already has grants"):
            self.approve("subject-3","c","d1",9)

    def test_history_keeps_one_record_for_each_change(self):
        self.family()
        self.a.remove_device(0,"a","d1")
        self.a.reserve(1)
        rows=self.a.history()
        self.assertEqual([row[:5] for row in rows],[
            (0,0,"provision",None,None),(1,0,"approve","a","d1"),(2,0,"approve","a","d2"),
            (3,0,"approve","b","d1"),(4,1,"remove","a","d1"),(5,2,"recover",None,None)])
        self.assertTrue(all(type(row[5]) is int for row in rows))
        # No digest is ever recorded there.
        self.assertNotIn(digest(1),str(rows))

    def test_a_lock_out_lasts_until_a_named_release(self):
        self.family()
        held=self.a.lock_out(0)
        self.assertEqual((held.epoch,held.held,len(held.devices)),(1,True,3))
        with self.assertRaises(LockedOut):self.a.reserve(1)
        with self.assertRaises(StaleState):self.a.release(0,"operator-1")
        with self.assertRaisesRegex(ValueError,"invalid operator"):self.a.release(1,"not an ident")
        self.assertIs(self.a.remove_device(1,"a","d1","operator-1").held,True)
        other=RecoveryAuthority(self.path,"fixture-instance")
        self.addCleanup(other.close)
        self.assertIs(other.current().held,True)
        self.assertIs(self.a.release(2,"operator-2").held,False)
        self.assertEqual(self.a.reserve(3).epoch,4)
        self.assertEqual([(r[2],r[6]) for r in self.a.history()][4:],[("lock-out",None),
            ("remove","operator-1"),("release","operator-2"),("recover",None)])

    def test_a_person_is_remembered_and_keeps_the_account(self):
        def approve(subject,account,device,byte):
            return self.a.approve_device(self.a.current().revision,subject,account,device,digest(byte),[BROWSER])
        approve("s1","a","d1",1);approve("s1","a","d2",2)
        self.assertEqual(approve("s2","b","d1",3).people,(("a","s1"),("b","s2")))
        for device in ("d1","d2"):self.a.remove_device(self.a.current().epoch,"a",device)
        now=self.a.current()
        self.assertEqual((now.people,len(now.devices)),((("a","s1"),("b","s2")),1))
        # What the account still holds never becomes somebody else's.
        for subject,account in (("s3","a"),("s1","c"),("s2","a")):
            with self.assertRaisesRegex(ValueError,"exactly one account"):approve(subject,account,"d9",9)
        self.assertEqual(self.a.current(),now)
        self.assertEqual(approve("s1","a","d3",4).people,now.people)
        good=self.a.db.execute("SELECT people FROM authority").fetchone()[0]
        for damage in ("[]",'[["a","s1"]]','[["a","s1"],["b","s1"]]','[["b","s2"],["a","s1"]]',b"[]","x"):
            self.a.db.execute("UPDATE authority SET people=?",(damage,))
            with self.subTest(damage=damage),self.assertRaises(ValueError):self.a.current()
        self.a.db.execute("UPDATE authority SET people=?",(good,))
        self.assertEqual(len(self.a.current().people),2)

    def test_deletions_only_ever_grow(self):
        one,two=("a","browser","main","x",5),("a","browser","main","y",3)
        revision=self.a.current().revision
        new=self.a.record_deletions(revision,[one])
        self.assertEqual((new.deletions,new.epoch,new.revision),((one,),self.a.current().epoch,revision+1))
        with self.assertRaises(StaleState):self.a.record_deletions(revision,[two])
        self.assertEqual(self.a.record_deletions(new.revision,[(*one[:4],4),two]).deletions,(one,two))
        for epoch_change in (self.a.reserve,self.a.lock_out,lambda e:self.a.release(e,"op")):
            self.assertEqual(epoch_change(self.a.current().epoch).deletions,(one,two))
        now=self.a.current()
        for bad in ([one[:4]],[(*one[:4],0)],[(*one[:4],-1)],[(*one[:4],2**52)],[(*one[:4],True)],[(*one[:4],"5")],
                [("a b",*one[1:])],[one,(*one[:4],9)],"x",None,[("a","b","p","c%d"%n,1) for n in range(4097)]):
            with self.subTest(bad=str(bad)[:60]),self.assertRaises(ValueError):self.a.record_deletions(now.revision,bad)
        self.assertEqual(self.a.current(),now)
        for damage in ("[]x",b"[]",'[["a","browser","main","y",3],["a","browser","main","x",5]]'):
            self.a.db.execute("UPDATE authority SET deletions=?",(damage,))
            with self.subTest(damage=damage),self.assertRaises(ValueError):self.a.current()

    def test_damaged_devices_or_history_admit_nobody(self):
        self.family()
        original=self.path.read_bytes()
        rows=self.a.db.execute("SELECT devices FROM authority").fetchone()[0]
        for stmt,value in (("UPDATE authority SET devices=?","[]x"),
                ("UPDATE authority SET devices=?",b"[]"),
                ("UPDATE authority SET devices=?",rows.replace('","','", "',1)),
                ("UPDATE authority SET devices=?",rows.replace(digest(2),digest(1))),
                ("UPDATE authority SET devices=?",rows[:-1]),
                ("UPDATE authority SET revision=?",2),
                ("UPDATE authority SET epoch=?",1),
                ("DELETE FROM history WHERE revision=?",3),
                ("DELETE FROM history WHERE revision=?",1)):
            with self.subTest(stmt=stmt,value=value):
                with self.a.tx():self.a.db.execute(stmt,(value,))
                with self.assertRaises(ValueError):RecoveryAuthority(self.path,"fixture-instance")
                self.path.write_bytes(original)
        self.assertEqual(len(self.a.current().devices),3)

    def test_document_matches_the_adapters_shared_vector(self):
        self.family()
        self.approve("subject-2","b","d2",4)
        new=self.a.remove_device(0,"b","d2")
        self.assertEqual(enrollment_document(new),VECTOR.read_text())
