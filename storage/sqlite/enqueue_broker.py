"""Linux reference enqueue-only IPC boundary for a trusted queue owner.

Not a general SDK or production authorization service. A trusted supervisor
chooses one queue, epoch and distinct allowed OS identity. No caller-controlled
path, scope, epoch, receipt, recovery or dispatch operations.
"""
import contextlib
import json
import os
from pathlib import Path
import socket
import stat
import struct
import time

from queue_store import MAX_PAYLOAD, integer, mutation, private_parent

MAX_FRAME=2*MAX_PAYLOAD+1024
TIMEOUT=3

def unique_object(pairs):
    out={}
    for key,value in pairs:
        if key in out:
            raise ValueError("duplicate field")
        out[key]=value
    return out

def decode(body):
    if not 1<=len(body)<=MAX_FRAME:
        raise ValueError("invalid frame size")
    value=json.loads(body.decode("utf-8"),object_pairs_hook=unique_object)
    if type(value) is not dict or set(value)!={"op","mutation"} or value["op"]!="enqueue":
        raise ValueError("operation not admitted")
    mutation(value["mutation"])
    return value["mutation"]

def receive_exact(conn,size,deadline):
    data=bytearray()
    while len(data)<size:
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise TimeoutError("request deadline")
        conn.settimeout(remaining)
        chunk=conn.recv(min(size-len(data),8192))
        if not chunk:
            raise ValueError("truncated frame")
        data.extend(chunk)
    return bytes(data)

class EnqueueBroker:
    """Sequential bounded local requests, peer UID checked by Linux kernel."""
    def __init__(self,queue,endpoint,allowed_uid,epoch):
        if not integer(epoch,1) or type(allowed_uid) is not int or not 0<allowed_uid<2**32-1 or allowed_uid==os.getuid():
            raise ValueError("distinct caller identity required")
        self.queue=queue
        self.epoch=epoch
        self.uid=allowed_uid
        # Validate ancestors using a private sibling directory. The socket
        # directory is trusted, traversable by the client, never writable by it.
        self.endpoint=Path(endpoint)
        parent=self.endpoint.parent
        if (not self.endpoint.is_absolute() or ".." in self.endpoint.parts
                or self.endpoint.name!="enqueue.sock"):
            raise ValueError("invalid endpoint")
        private_parent(parent/"owner"/"check")
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o022:
            raise PermissionError("untrusted socket directory")
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.identity=None
        try:
            self.sock.bind(str(self.endpoint))
            info=self.endpoint.lstat()
            self.identity=(info.st_dev,info.st_ino)
            # Linux SO_PEERCRED enforces admission; traversal does not confer
            # authorization. Never put this socket in a caller-writable parent.
            self.endpoint.chmod(0o666)
            self.sock.listen(8)
            self.sock.settimeout(10)
        except BaseException:
            self.close()
            raise

    def serve_one(self):
        conn,_=self.sock.accept()
        with conn:
            conn.settimeout(TIMEOUT)
            result=b"N"
            try:
                _,uid,_=struct.unpack("iII",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                if uid==self.uid:
                    deadline=time.monotonic()+TIMEOUT
                    size=struct.unpack("!I",receive_exact(conn,4,deadline))[0]
                    if not 1<=size<=MAX_FRAME:
                        raise ValueError("invalid frame size")
                    value=decode(receive_exact(conn,size,deadline))
                    remaining=deadline-time.monotonic()
                    if remaining<=0:
                        raise TimeoutError("request deadline")
                    conn.settimeout(remaining)
                    # One complete frame followed by peer write EOF. Do not
                    # accept an otherwise valid prefix of a malformed request.
                    if conn.recv(1):
                        raise ValueError("trailing frame data")
                    result=b"I" if self.queue.enqueue(self.epoch,value) else b"R"
            except (ValueError,UnicodeError,RecursionError,OSError):
                # Never disclose queue metadata, contents, paths or diagnostics.
                pass
            # A committed enqueue with a lost response is safe to retry by ID.
            try:
                conn.settimeout(TIMEOUT)
                conn.sendall(result)
            except OSError:pass

    def close(self):
        self.sock.close()
        identity=self.identity
        self.identity=None
        if identity is not None:
            with contextlib.suppress(FileNotFoundError):
                info=self.endpoint.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev,info.st_ino)==identity:
                    self.endpoint.unlink()
