"""Test-only independent recovery witness.

Detect rollback of either one of two separately retained stores. Not protection
against coordinated rollback, malicious privileged writers or unauthenticated
supervisor actions. Never automatically repair divergent stores.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

from recovery_authority import Changes, RecoveryAuthority, private_file
from queue_store import private_parent, integer

def fingerprint(snapshot):
    body=json.dumps(["open-sync-recovery-witness-v5",snapshot.instance,snapshot.epoch,
                     snapshot.revision,snapshot.held,snapshot.grants,snapshot.devices,
                     snapshot.deletions,snapshot.people],separators=(",",":"))
    return hashlib.sha256(body.encode("ascii")).hexdigest()

def locations(ledger,witness):
    ledger=private_parent(Path(ledger))
    witness=private_parent(Path(witness))
    RecoveryAuthority._check_name(ledger)
    RecoveryAuthority._check_name(witness)
    if (ledger.parent==witness.parent or ledger.parent in witness.parent.parents
            or witness.parent in ledger.parent.parents):
        raise ValueError("separate nonnested authority and witness directories required")
    return ledger,witness

class WitnessedAuthority(Changes):
    """Mandatory matching witness for this reference recovery path.

    Lock ordering: ledger transaction, then witness transaction. Commit the
    witness first; a crash between commits leaves a mismatch and denies recovery.
    The trusted supervisor must stop old gateways before any recovery operation.
    """
    @classmethod
    def provision(cls,ledger,witness,instance,grants,devices=()):
        ledger,witness=locations(ledger,witness)
        for path in (ledger,witness):
            if path.exists() or path.is_symlink():
                raise FileExistsError("existing recovery store")
            for suffix in ("-journal","-wal","-shm"):
                side=Path(str(path)+suffix)
                if side.exists() or side.is_symlink():
                    raise PermissionError("existing recovery sidecar")
        a=RecoveryAuthority.provision(ledger,instance,grants,devices)
        try:
            initial=a.current()
            fd=os.open(witness,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            os.close(fd)
            db=sqlite3.connect(witness,isolation_level=None,timeout=5)
            try:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                db.execute("""CREATE TABLE witness (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    version INTEGER NOT NULL CHECK(version=1),
                    instance TEXT NOT NULL, epoch INTEGER NOT NULL,
                    digest TEXT NOT NULL)""")
                db.execute("INSERT INTO witness VALUES(1,1,?,?,?)",
                           (instance,0,fingerprint(initial)))
                db.execute("COMMIT")
            finally:
                db.close()
            fd=os.open(witness.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            a.close()
        return cls(ledger,witness,instance)

    def __init__(self,ledger,witness,instance):
        ledger,witness=locations(ledger,witness)
        self.authority=RecoveryAuthority(ledger,instance)
        self.db=None
        try:
            private_file(witness)
            for suffix in ("-journal","-wal","-shm"):
                try:
                    private_file(Path(str(witness)+suffix))
                except FileNotFoundError:
                    pass
            self.db=sqlite3.connect(witness.as_uri()+"?mode=rw",uri=True,
                                    isolation_level=None,timeout=5)
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            if self.db.execute("PRAGMA journal_mode").fetchone()!=("delete",):
                raise ValueError("unsupported witness journal mode")
            self.current()
        except BaseException:
            self.close()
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

    def _match(self,snapshot):
        objects=self.db.execute("SELECT type,name FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").fetchall()
        if objects!=[("table","witness")]:
            raise ValueError("invalid witness schema")
        rows=self.db.execute("SELECT singleton,version,instance,epoch,digest FROM witness").fetchall()
        if len(rows)!=1:
            raise ValueError("missing witness state")
        one,version,instance,epoch,digest=rows[0]
        if ((one,version,instance)!=(1,1,snapshot.instance)
                or not integer(epoch) or type(digest) is not str
                or re.fullmatch(r"[0-9a-f]{64}",digest) is None
                or epoch!=snapshot.epoch or digest!=fingerprint(snapshot)):
            raise ValueError("recovery witness mismatch")

    @contextlib.contextmanager
    def locked_snapshot(self):
        # Trusted bounded local admission callbacks only. Never call back
        # into the authority while these transactions are held.
        with self.authority.tx():
            snapshot=self.authority._read()
            with self.tx():
                self._match(snapshot)
                yield snapshot

    def current(self):
        with self.locked_snapshot() as snapshot:
            return snapshot

    def history(self):
        self.current()
        return self.authority.history()

    def _commit_witness(self,old,new):
        with self.tx():
            self._match(old)
            self.db.execute("UPDATE witness SET epoch=?,digest=? WHERE singleton=1",
                            (new.epoch,fingerprint(new)))

    def _change(self,make,action,account=None,device=None,operator=None):
        # Stage the ledger update, commit the witness independently, then commit
        # the ledger. An interrupted cross-store transition is intentionally NOT
        # repaired.
        return self.authority._change(make,action,account,device,operator,confirm=self._commit_witness)

    def close(self):
        try:
            if self.db is not None:
                self.db.close()
        finally:
            self.authority.close()
