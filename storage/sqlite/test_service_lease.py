import os
from pathlib import Path
import socket
import tempfile
import unittest

from service_lease import ServiceLease

class ServiceLeaseTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        (root/"owner").mkdir(mode=0o700)
        self.endpoint=root/"enqueue.sock"
        self.path=root/"owner"/"broker-service.lock"

    def test_exclusive_lease_and_reacquisition(self):
        with ServiceLease(self.endpoint):
            with self.assertRaises(BlockingIOError):ServiceLease(self.endpoint)
        with ServiceLease(self.endpoint) as lease:
            self.assertFalse(lease.recover_endpoint())
        self.assertTrue(self.path.is_file())

    def test_live_socket_refused(self):
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(str(self.endpoint));s.listen(1)
            with ServiceLease(self.endpoint) as lease:
                with self.assertRaisesRegex(RuntimeError,"still serving"):
                    lease.recover_endpoint()
            self.assertTrue(self.endpoint.exists())

    def test_explicit_stale_socket_recovery(self):
        with socket.socket(socket.AF_UNIX) as s:s.bind(str(self.endpoint))
        with ServiceLease(self.endpoint) as lease:
            self.assertTrue(lease.recover_endpoint())
            self.assertFalse(lease.recover_endpoint())
        self.assertFalse(self.endpoint.exists())

    def test_non_socket_and_alias_preserved(self):
        self.endpoint.write_text("synthetic")
        with ServiceLease(self.endpoint) as lease:
            with self.assertRaises(PermissionError):lease.recover_endpoint()
        self.assertEqual(self.endpoint.read_text(),"synthetic")
        self.endpoint.unlink()
        self.endpoint.symlink_to(self.path)
        with ServiceLease(self.endpoint) as lease:
            with self.assertRaises(PermissionError):lease.recover_endpoint()
        self.assertTrue(self.endpoint.is_symlink())

    def test_unsafe_lease_alias_denied(self):
        target=self.path.with_name("other")
        target.write_text("synthetic");target.chmod(0o600)
        self.path.symlink_to(target)
        with self.assertRaises(OSError):ServiceLease(self.endpoint)
        self.path.unlink();os.link(target,self.path)
        with self.assertRaises(PermissionError):ServiceLease(self.endpoint)

    def test_closed_lease_cannot_recover(self):
        lease=ServiceLease(self.endpoint)
        lease.close();lease.close()
        with self.assertRaises(PermissionError):lease.recover_endpoint()

    def test_replaced_lease_path_denies_recovery(self):
        with socket.socket(socket.AF_UNIX) as s:s.bind(str(self.endpoint))
        with ServiceLease(self.endpoint) as lease:
            self.path.rename(self.path.with_name("original"))
            self.path.touch(mode=0o600)
            with self.assertRaises(PermissionError):lease.recover_endpoint()
            self.assertTrue(self.endpoint.exists())
