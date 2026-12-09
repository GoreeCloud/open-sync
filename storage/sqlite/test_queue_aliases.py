"""Regression tests for static unsafe aliases in a trusted private queue directory."""
import os
from pathlib import Path
import tempfile
import unittest

from queue_store import Queue

SCOPE=("fixture-instance","account","device","browser","default","settings")

class QueueAliasTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/"queue.sqlite"
        Queue(self.path,SCOPE,1).close()

    def test_hardlinked_database_rejected_without_mutation(self):
        original=self.path.read_bytes()
        alias=self.root/"alias.sqlite"
        os.link(self.path,alias)
        for path in (self.path,alias):
            with self.assertRaises(PermissionError):
                Queue(path,SCOPE,1)
        self.assertEqual(self.path.read_bytes(),original)
        alias.unlink()
        Queue(self.path,SCOPE,1).close()

    def test_symlink_database_rejected_without_mutation(self):
        original=self.path.read_bytes()
        alias=self.root/"alias.sqlite"
        alias.symlink_to(self.path)
        with self.assertRaises(PermissionError):
            Queue(alias,SCOPE,1)
        self.assertEqual(self.path.read_bytes(),original)

    def test_sidecar_aliases_rejected_without_mutation(self):
        target=self.root/"unrelated"
        target.write_bytes(b"synthetic sentinel")
        target.chmod(0o600)
        before=self.path.read_bytes()
        for suffix in ("-journal","-wal","-shm"):
            sidecar=Path(str(self.path)+suffix)
            for create in (lambda: sidecar.symlink_to(target), lambda: os.link(target,sidecar)):
                with self.subTest(suffix=suffix):
                    create()
                    try:
                        with self.assertRaises(PermissionError):
                            Queue(self.path,SCOPE,1)
                        self.assertEqual(target.read_bytes(),b"synthetic sentinel")
                        self.assertEqual(self.path.read_bytes(),before)
                    finally:
                        sidecar.unlink()
        Queue(self.path,SCOPE,1).close()

    def test_reserved_sidecar_database_names_rejected(self):
        for suffix in ("-journal", "-wal", "-shm", "-dispatch-lock"):
            candidate=Path(str(self.path)+suffix)
            with self.assertRaises(ValueError):
                Queue(candidate,SCOPE,1)
            self.assertFalse(candidate.exists())

    def test_symlinked_ancestor_rejected_without_mutation(self):
        real=self.root/"real"
        real.mkdir(mode=0o700)
        private=real/"private"
        private.mkdir(mode=0o700)
        db=private/"queue.sqlite"
        Queue(db,SCOPE,1).close()
        before=db.read_bytes()
        alias=self.root/"ancestor-alias"
        alias.symlink_to(real,target_is_directory=True)
        with self.assertRaises(PermissionError):
            Queue(alias/"private"/"queue.sqlite",SCOPE,2)
        self.assertEqual(db.read_bytes(),before)

    def test_writable_ancestor_rejected_before_creation(self):
        outer=self.root/"shared"
        outer.mkdir(mode=0o700)
        inner=outer/"private"
        inner.mkdir(mode=0o700)
        for mode in (0o770,0o707,0o1777):
            with self.subTest(mode=mode):
                outer.chmod(mode)
                # Sticky directories owned by an ordinary user are not allowed.
                if os.getuid()==0 and mode==0o1777:
                    continue
                with self.assertRaises(PermissionError):
                    Queue(inner/"queue.sqlite",SCOPE,1)
                self.assertFalse((inner/"queue.sqlite").exists())
        outer.chmod(0o700)
        Queue(inner/"queue.sqlite",SCOPE,1).close()

    def test_parent_traversal_rejected_before_creation(self):
        nested=self.root/"nested"
        nested.mkdir(mode=0o700)
        with self.assertRaises(PermissionError):
            Queue(nested/".."/"new.sqlite",SCOPE,1)
        self.assertFalse((self.root/"new.sqlite").exists())

    def test_private_nested_path_reopens_normally(self):
        nested=self.root/"nested"
        nested.mkdir(mode=0o700)
        db=nested/"queue.sqlite"
        Queue(db,SCOPE,1).close()
        q=Queue(db,SCOPE,2)
        try:
            self.assertEqual(q.statuses(),[])
        finally:
            q.close()
