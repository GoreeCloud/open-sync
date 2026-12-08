"""Regression tests for static unsafe aliases in a trusted private queue directory."""
import os
from pathlib import Path
import tempfile
import unittest

from queue_store import Queue

SCOPE=("account","device","browser","default","settings")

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
        for suffix in ("-journal", "-wal", "-shm"):
            candidate=Path(str(self.path)+suffix)
            with self.assertRaises(ValueError):
                Queue(candidate,SCOPE,1)
            self.assertFalse(candidate.exists())
