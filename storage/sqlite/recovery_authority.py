"""Synthetic recovery authority, separate from sync database backups.

Trusted local supervisor only. No authentication, remote service or rollback
protection if this authority itself is restored or replaced.
"""
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import stat
from dataclasses import dataclass

from queue_store import ident, integer, private_parent, MAX_INT

MAX_PRINCIPALS=128
MAX_COLLECTIONS=32
# 4096 grants of five 96-byte ASCII identifiers fit within this bound.
MAX_GRANT_BYTES=2*1024*1024

@dataclass(frozen=True)
class Snapshot:
    instance: str
    epoch: int
    grants: tuple

def canonical_grants(grants):
    if not isinstance(grants,(tuple,list)) or len(grants)>MAX_PRINCIPALS*MAX_COLLECTIONS:
        raise ValueError("invalid grant snapshot")
    result=[]
    counts={}
    for row in grants:
        if not isinstance(row,(tuple,list)) or len(row)!=5 or not all(ident(x) for x in row):
            raise ValueError("invalid scoped grant")
        row=tuple(row)
        result.append(row)
        key=row[:2]
        counts[key]=counts.get(key,0)+1
        if len(counts)>MAX_PRINCIPALS or counts[key]>MAX_COLLECTIONS:
            raise ValueError("grant capacity")
    if len(set(result))!=len(result):
        raise ValueError("duplicate grant")
    return tuple(sorted(result))

def private_file(path):
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid()
            or info.st_mode&0o077 or info.st_nlink!=1):
        raise PermissionError("private unaliased authority file required")

class RecoveryAuthority:
    """One explicitly provisioned ledger per synthetic instance.

    reserve() consumes a new epoch before a supervisor attempts gateway
    reconciliation. A lost result is never reused. replace_grants() is an
    explicit trusted-supervisor action, not an authorization decision.
    """
    @classmethod
    def provision(cls,path,instance,grants):
        if not ident(instance) or instance in (".",".."):
            raise ValueError("invalid instance")
        grants=canonical_grants(grants)
        path=private_parent(Path(path))
        cls._check_name(path)
        # Refuse stale sidecars even if the primary file disappeared.
        for suffix in ("-journal","-wal","-shm"):
            side=Path(str(path)+suffix)
            if side.exists() or side.is_symlink():
                raise PermissionError("existing authority sidecar")
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        os.close(fd)
        # Failed initialization deliberately leaves evidence; never overwrite.
        db=sqlite3.connect(path,isolation_level=None,timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE authority (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                version INTEGER NOT NULL CHECK(version=1),
                instance TEXT NOT NULL,
                epoch INTEGER NOT NULL CHECK(epoch>=0),
                grants TEXT NOT NULL)""")
            db.execute("INSERT INTO authority VALUES(1,1,?,?,?)",
                       (instance,0,json.dumps(grants,separators=(",",":"))))
            db.execute("COMMIT")
        finally:
            db.close()
        # Persist creation of the directory entry on this trusted local FS.
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return cls(path,instance)

    @staticmethod
    def _check_name(path):
        if not path.name or path.name.endswith(("-journal","-wal","-shm","-dispatch-lock")):
            raise ValueError("invalid authority filename")

    def __init__(self,path,instance):
        if not ident(instance) or instance in (".",".."):
            raise ValueError("invalid instance")
        self.instance=instance
        self.path=private_parent(Path(path))
        self._check_name(self.path)
        private_file(self.path)
        for suffix in ("-journal","-wal","-shm"):
            side=Path(str(self.path)+suffix)
            try:
                private_file(side)
            except FileNotFoundError:
                pass
        # mode=rw prevents implicit recreation even after a missing-file race.
        self.db=sqlite3.connect(self.path.as_uri()+"?mode=rw",uri=True,
                                isolation_level=None,timeout=5)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            if self.db.execute("PRAGMA journal_mode").fetchone()!=("delete",):
                raise ValueError("unsupported authority journal mode")
            with self.tx():
                self._read()
        except BaseException:
            self.db.close()
            raise

    @contextlib.contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _read(self):
        objects=self.db.execute("SELECT type,name FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").fetchall()
        if objects!=[("table","authority")]:
            raise ValueError("invalid authority schema")
        # Filter storage type and serialized size in SQLite before transferring
        # a damaged value to Python's JSON decoder. Limit the singleton read
        # as well; a malformed table must not cause an unbounded row fetch.
        rows=self.db.execute("""SELECT singleton,version,instance,epoch,
            CASE WHEN typeof(grants)='text' AND
                length(CAST(grants AS BLOB)) BETWEEN 2 AND ? THEN grants END
            FROM authority LIMIT 2""",(MAX_GRANT_BYTES,)).fetchall()
        if len(rows)!=1:
            raise ValueError("missing or duplicate authority state")
        one,version,instance,epoch,encoded=rows[0]
        if (one,version,instance)!=(1,1,self.instance) or not integer(epoch):
            raise ValueError("authority instance or epoch mismatch")
        if type(encoded) is not str:
            raise ValueError("invalid authority snapshot storage")
        try:
            grants=canonical_grants(json.loads(encoded))
        except (ValueError,TypeError,RecursionError):
            raise ValueError("invalid authority snapshot") from None
        if encoded!=json.dumps(grants,separators=(",",":")):
            raise ValueError("noncanonical authority snapshot")
        return Snapshot(instance,epoch,grants)

    def current(self):
        with self.tx():
            return self._read()

    def reserve(self,expected_epoch):
        """Carry forward the independently stored current grants."""
        return self._advance(expected_epoch,None)

    def replace_grants(self,expected_epoch,grants):
        """Consume a new epoch and replace the complete reviewed snapshot."""
        return self._advance(expected_epoch,canonical_grants(grants))

    def _advance(self,expected_epoch,grants):
        if not integer(expected_epoch):
            raise ValueError("invalid expected epoch")
        with self.tx():
            old=self._read()
            if old.epoch!=expected_epoch or old.epoch==MAX_INT:
                raise ValueError("stale or exhausted authority epoch")
            new=Snapshot(self.instance,old.epoch+1,old.grants if grants is None else grants)
            self.db.execute("UPDATE authority SET epoch=?,grants=? WHERE singleton=1",
                            (new.epoch,json.dumps(new.grants,separators=(",",":"))))
        return new

    def close(self):
        self.db.close()
