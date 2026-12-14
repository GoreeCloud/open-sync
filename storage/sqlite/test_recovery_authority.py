from contextlib import closing
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from recovery_authority import RecoveryAuthority, MAX_INT, MAX_GRANT_BYTES

D1=("account","d1","browser","default","settings")
D2=("account","d2","browser","default","settings")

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
        with self.a.tx():self.a.db.execute("UPDATE authority SET epoch=?",(MAX_INT,))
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
