"""Reference cooperative owner lease for explicit stale socket recovery.

Only a trusted supervisor of a dedicated local storage identity may use this.
All service instances must share the same private lease directory and endpoint.
Never use on a hostile filesystem or as a distributed lock.
"""
import errno
import fcntl
import os
from pathlib import Path
import socket
import stat

from queue_store import private_parent

class ServiceLease:
    def __init__(self,endpoint):
        self.endpoint=Path(endpoint)
        if not self.endpoint.is_absolute() or self.endpoint.name!="enqueue.sock":
            raise ValueError("invalid endpoint")
        parent=self.endpoint.parent
        self.path=private_parent(parent/"owner"/"broker-service.lock")
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o022:
            raise PermissionError("untrusted endpoint directory")
        self.fd=None
        self.pid=os.getpid()
        fd=os.open(self.path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,0o600)
        try:
            self._verify(fd)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self._verify(fd)
        except BaseException:
            os.close(fd)
            raise
        self.fd=fd

    def _verify(self,fd):
        held=os.fstat(fd)
        named=self.path.lstat()
        if (not stat.S_ISREG(held.st_mode) or held.st_uid!=os.getuid()
                or held.st_mode&0o077 or held.st_nlink!=1
                or (held.st_dev,held.st_ino)!=(named.st_dev,named.st_ino)):
            raise PermissionError("unsafe service lease")

    def recover_endpoint(self):
        """Explicitly remove only an owner-owned stale socket under held lease.

        A failed bind, a timeout, or a missing lease alone is not authority.
        A live listener or any ambiguous error is refused. All cooperative
        owners hold this lease until after closing their broker.
        """
        if self.fd is None or self.pid!=os.getpid():
            raise PermissionError("service lease not held")
        self._verify(self.fd)
        try:
            before=self.endpoint.lstat()
        except FileNotFoundError:
            return False
        if (not stat.S_ISSOCK(before.st_mode) or before.st_uid!=os.getuid()
                or before.st_nlink!=1):
            raise PermissionError("unsafe stale endpoint")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
            probe.settimeout(0.25)
            try:
                probe.connect(str(self.endpoint))
            except OSError as exc:
                if exc.errno!=errno.ECONNREFUSED:
                    raise
            else:
                raise RuntimeError("endpoint still serving")
        self._verify(self.fd)
        after=self.endpoint.lstat()
        if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino):
            raise PermissionError("endpoint changed")
        self.endpoint.unlink()
        return True

    def close(self):
        fd=self.fd
        self.fd=None
        if fd is not None:
            os.close(fd)  # no explicit unlock; inherited descriptors retain lock

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()
