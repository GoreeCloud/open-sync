from contextlib import closing
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from recovery_witness import WitnessedAuthority

D1=("account","d1","browser","default","settings")
D2=("account","d2","browser","default","settings")
INSTANCE="fixture-instance"

class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root=pathlib.Path(self.temp.name)
        for d in ("authority","witness"):
            (root/d).mkdir(mode=0o700)
        self.ledger=root/"authority"/"ledger.sqlite"
        self.witness=root/"witness"/"witness.sqlite"

    def provision(self):
        return WitnessedAuthority.provision(self.ledger,self.witness,INSTANCE,[D1,D2])

    def reopen(self):
        return WitnessedAuthority(self.ledger,self.witness,INSTANCE)

    def test_reservation_and_revocation_survive_reopen(self):
        a=self.provision()
        try:
            self.assertEqual(a.reserve(0).epoch,1)
            self.assertEqual(a.replace_grants(1,[D1]).grants,(D1,))
        finally:
            a.close()
        a=self.reopen()
        try:
            self.assertEqual(a.reserve(2).grants,(D1,))
            with self.assertRaises(ValueError):a.reserve(2)
            self.assertEqual(a.replace_grants(3,[]).grants,())
        finally:
            a.close()

    def test_actual_older_ledger_copy_is_refused(self):
        a=self.provision()
        a.reserve(0);a.close()
        stale=self.ledger.read_bytes()
        a=self.reopen()
        a.replace_grants(1,[D1]);a.close()
        latest=self.witness.read_bytes()
        self.ledger.write_bytes(stale)
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()
        self.assertEqual(self.ledger.read_bytes(),stale)
        self.assertEqual(self.witness.read_bytes(),latest)

    def test_older_witness_copy_is_refused(self):
        a=self.provision()
        a.reserve(0);a.close()
        stale=self.witness.read_bytes()
        a=self.reopen()
        a.replace_grants(1,[D1]);a.close()
        latest=self.ledger.read_bytes()
        self.witness.write_bytes(stale)
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()
        self.assertEqual(self.ledger.read_bytes(),latest)
        self.assertEqual(self.witness.read_bytes(),stale)

    def test_same_epoch_altered_grants_are_refused(self):
        a=self.provision()
        a.replace_grants(0,[D1]);a.close()
        import json
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("UPDATE authority SET grants=?",(json.dumps([D1,D2],separators=(",",":")),))
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()

    def test_missing_witness_does_not_reprovision(self):
        a=self.provision();a.close()
        self.witness.unlink()
        with self.assertRaises(FileNotFoundError):self.reopen()
        with self.assertRaises(FileExistsError):self.provision()
        self.assertFalse(self.witness.exists())

    def test_separate_directories_and_aliases_required(self):
        with self.assertRaises(ValueError):
            WitnessedAuthority.provision(self.ledger,self.ledger.parent/"other.sqlite",INSTANCE,[])
        self.assertFalse(self.ledger.exists())
        a=self.provision();a.close()
        alias=self.witness.parent/"alias.sqlite"
        alias.symlink_to(self.witness)
        with self.assertRaises(PermissionError):
            WitnessedAuthority(self.ledger,alias,INSTANCE)

    def test_crash_between_independent_commits_fails_closed(self):
        a=self.provision();a.reserve(0);a.close()
        code="""import os,sys
sys.path.insert(0,sys.argv[3])
from recovery_witness import WitnessedAuthority
class Crash(WitnessedAuthority):
    def _commit_witness(self,old,new):
        super()._commit_witness(old,new)
        os._exit(17)
a=Crash(sys.argv[1],sys.argv[2],"fixture-instance")
a.reserve(1)
"""
        args=[sys.executable,"-B","-c",code,str(self.ledger),str(self.witness),str(pathlib.Path(__file__).parent)]
        self.assertEqual(subprocess.run(args,timeout=10).returncode,17)
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()
        with closing(sqlite3.connect(self.ledger)) as db, db:
            self.assertEqual(db.execute("SELECT epoch FROM authority").fetchone(),(1,))
        with closing(sqlite3.connect(self.witness)) as db, db:
            self.assertEqual(db.execute("SELECT epoch FROM witness").fetchone(),(2,))

    def test_competing_reservations_do_not_split_stores(self):
        a=self.provision();a.close()
        code="""import sys
sys.path.insert(0,sys.argv[3])
from recovery_witness import WitnessedAuthority
a=WitnessedAuthority(sys.argv[1],sys.argv[2],"fixture-instance")
try:
    a.reserve(0)
except ValueError:
    sys.exit(23)
finally:
    a.close()
"""
        args=[sys.executable,"-B","-c",code,str(self.ledger),str(self.witness),str(pathlib.Path(__file__).parent)]
        children=[subprocess.Popen(args) for _ in range(2)]
        try:
            self.assertEqual(sorted(p.wait(timeout=10) for p in children),[0,23])
        finally:
            for p in children:
                if p.poll() is None:p.kill();p.wait(timeout=5)
        a=self.reopen()
        try:self.assertEqual(a.current().epoch,1)
        finally:a.close()

    def test_restoring_either_store_cannot_bring_back_a_removed_device(self):
        a=self.provision()
        for n,name in enumerate(("d3","d4")):
            a.approve_device(n,"subject-1","account",name,str(n)*64,[D1[2:]])
        a.close()
        old=[p.read_bytes() for p in (self.ledger,self.witness)]
        a=self.reopen()
        a.remove_device(0,"account","d3")
        self.assertEqual([r[2] for r in a.history()],["provision","approve","approve","remove"])
        a.close()
        new=[p.read_bytes() for p in (self.ledger,self.witness)]
        for ledger,witness in ((old[0],new[1]),(new[0],old[1])):
            self.ledger.write_bytes(ledger);self.witness.write_bytes(witness)
            with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()
        self.ledger.write_bytes(new[0]);self.witness.write_bytes(new[1])
        a=self.reopen()
        try:self.assertEqual([r[1] for r in a.current().devices],["d4"])
        finally:a.close()

    def test_changed_enrollment_with_the_same_numbers_is_refused(self):
        a=self.provision()
        a.approve_device(0,"subject-1","account","d3","1"*64,[D1[2:]]);a.close()
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("UPDATE authority SET devices=replace(devices,?,?)",("1"*64,"2"*64))
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()

    def test_a_person_cannot_be_forgotten_in_one_store(self):
        a=self.provision()
        a.approve_device(0,"subject-1","account","d3","1"*64,[D1[2:]])
        a.remove_device(0,"account","d3");a.close()
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("UPDATE authority SET people='[]'")
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()

    def test_a_deletion_cannot_be_changed_in_one_store(self):
        a=self.provision()
        a.record_deletions(0,[("account","browser","default","settings",7)]);a.close()
        good=self.ledger.read_bytes()
        for wrong in ("[]",'[["account","browser","default","settings",6]]'):
            self.ledger.write_bytes(good)
            with closing(sqlite3.connect(self.ledger)) as db, db:
                db.execute("UPDATE authority SET deletions=?",(wrong,))
            with self.subTest(wrong=wrong),self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()

    def test_a_lock_out_cannot_be_lifted_in_one_store(self):
        a=self.provision()
        a.lock_out(0);a.close()
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("UPDATE authority SET held=0")
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()

    def test_invented_change_record_is_refused(self):
        a=self.provision();a.close()
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("UPDATE authority SET revision=1")
            db.execute("INSERT INTO history VALUES(1,0,'approve','account','d9',0,NULL)")
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.reopen()
