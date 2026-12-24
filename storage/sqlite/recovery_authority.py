"""Synthetic recovery authority, separate from sync database backups.

Trusted local supervisor only. No authentication, remote service or rollback
protection if this authority itself is restored or replaced.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from dataclasses import dataclass, replace

from queue_store import ident, integer, private_parent, MAX_INT, MAX_POSITION

MAX_PRINCIPALS=128
MAX_COLLECTIONS=32
# 4096 grants of five 96-byte ASCII identifiers fit within this bound.
MAX_GRANT_BYTES=2*1024*1024
# 128 devices of three 96-byte identifiers and one digest.
MAX_DEVICE_BYTES=64*1024
# Everyone who ever had a device, so more than there can be devices.
MAX_PEOPLE=1024
MAX_PEOPLE_BYTES=256*1024
DIGEST=re.compile(r"[0-9a-f]{64}")

class StaleState(ValueError):
    """Someone else changed the authority first, or its numbers ran out."""
class LockedOut(ValueError):
    """Closed on purpose. Only an operator's release ends it."""
class UnknownDevice(LookupError):
    """Not enrolled. An interrupted removal may already have removed it."""

@dataclass(frozen=True)
class Snapshot:
    instance: str
    epoch: int
    grants: tuple
    # (account, device, subject, SHA-256 digest of the device's secret)
    devices: tuple=()
    # Counts every change; the epoch only counts those that lock gateways out.
    revision: int=0
    # Locked out on purpose: no recovery may open a gateway until a release.
    held: bool=False
    # (account, app, profile, collection, last deleted position)
    deletions: tuple=()
    # (account, subject) of everyone who ever had a device. Without this, nobody
    # could be asked about data that outlived its owner's last device.
    people: tuple=()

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

def canonical_devices(devices):
    """One person per account, one digest per device, nothing left implicit."""
    if not isinstance(devices,(tuple,list)) or len(devices)>MAX_PRINCIPALS:
        raise ValueError("invalid device enrollments")
    result=[]
    for row in devices:
        if (not isinstance(row,(tuple,list)) or len(row)!=4 or not all(ident(x) for x in row[:3])
                or type(row[3]) is not str or DIGEST.fullmatch(row[3]) is None):
            raise ValueError("invalid device enrollment")
        result.append(tuple(row))
    canonical_people({(row[0],row[2]) for row in result})
    if len({row[:2] for row in result})!=len(result):
        raise ValueError("device enrolled twice")
    if len({row[3] for row in result})!=len(result):
        raise ValueError("two devices share a secret")
    return tuple(sorted(result))

def canonical_people(rows):
    """One person per account and one account per person, for good."""
    if not isinstance(rows,(tuple,list,set)) or len(rows)>MAX_PEOPLE:
        raise ValueError("invalid people")
    for row in rows:
        if not isinstance(row,(tuple,list)) or len(row)!=2 or not all(ident(x) for x in row):
            raise ValueError("invalid person")
    rows=sorted(map(tuple,rows))
    if any(len({row[i] for row in rows})!=len(rows) for i in (0,1)):
        raise ValueError("one person must have exactly one account")
    return tuple(rows)

def canonical_deletions(rows):
    """At most as many as there can be grants, one position per collection."""
    if not isinstance(rows,(tuple,list)) or len(rows)>MAX_PRINCIPALS*MAX_COLLECTIONS:
        raise ValueError("invalid deletions")
    for row in rows:
        if (not isinstance(row,(tuple,list)) or len(row)!=5 or not all(ident(x) for x in row[:4])
                or not integer(row[4],1) or row[4]>MAX_POSITION):
            raise ValueError("invalid deletion")
    if len({tuple(row[:4]) for row in rows})!=len(rows):
        raise ValueError("collection deleted twice")
    return tuple(sorted(map(tuple,rows)))

def merged_deletions(known,found):
    """The latest deletion of every collection. None is ever dropped."""
    latest={}
    for *name,start in (*known,*canonical_deletions(found)):
        latest[tuple(name)]=max(start,latest.get(tuple(name),0))
    return canonical_deletions([(*name,start) for name,start in latest.items()])

def enrollment_document(snapshot):
    """What the Identity adapter loads for exactly this epoch."""
    return json.dumps({"version":1,"instance":snapshot.instance,"epoch":snapshot.epoch,
                       "devices":snapshot.devices},separators=(",",":"))

def next_epoch(old,expected_epoch,**changes):
    if not integer(expected_epoch):
        raise ValueError("invalid expected epoch")
    if old.epoch!=expected_epoch or MAX_INT in (old.epoch,old.revision):
        raise StaleState("stale or exhausted authority epoch")
    return replace(old,epoch=old.epoch+1,revision=old.revision+1,**changes)

class Changes:
    """Every way the authority can change; each is one recorded action.

    Subclasses supply _change(make,action,account,device,operator), which must
    apply make(old) atomically or not at all. operator is the Identity subject
    of the person who asked for it, checked by the caller, or None.
    """
    def reserve(self,expected_epoch):
        """Carry forward the independently stored current state."""
        def make(old):
            if old.held:
                raise LockedOut("locked out until an operator releases it")
            return next_epoch(old,expected_epoch)
        return self._change(make,"recover")

    def lock_out(self,expected_epoch):
        """Consume a new epoch and stay closed until release()."""
        return self._change(lambda old:next_epoch(old,expected_epoch,held=True),"lock-out")

    def release(self,expected_epoch,operator):
        """End a lock-out. The new epoch still has to be opened by a recovery."""
        return self._change(lambda old:next_epoch(old,expected_epoch,held=False),"release",
                            operator=operator)

    def replace_grants(self,expected_epoch,grants,operator=None):
        """Consume a new epoch and replace the complete reviewed grants."""
        grants=canonical_grants(grants)
        return self._change(lambda old:next_epoch(old,expected_epoch,grants=grants),"replace",
                            operator=operator)

    def approve_device(self,expected_revision,subject,account,device,digest,collections,operator=None):
        """Add one new device and its grants within the current epoch.

        Only ever adds. If this change were rolled back the device would simply
        have to be approved again, so it does not need a new epoch.
        """
        if not collections or not all(isinstance(c,(tuple,list)) and len(c)==3 for c in collections):
            raise ValueError("name at least one app, profile and collection")
        def make(old):
            if old.revision!=expected_revision or old.revision==MAX_INT:
                raise StaleState("stale or exhausted authority revision")
            if any(row[:2]==(account,device) for row in old.grants):
                raise ValueError("device already has grants")
            return replace(old,revision=old.revision+1,
                people=canonical_people({*old.people,(account,subject)}),
                devices=canonical_devices((*old.devices,(account,device,subject,digest))),
                grants=canonical_grants((*old.grants,*((account,device,*c) for c in collections))))
        return self._change(make,"approve",account,device,operator)

    def record_deletions(self,expected_revision,found):
        """Remember what people deleted, so that no restored database brings it back.

        Only ever adds, within the current epoch. It needs no operator: the
        people themselves decided it, and the database already did it.
        """
        def make(old):
            if old.revision!=expected_revision or old.revision==MAX_INT:
                raise StaleState("stale or exhausted authority revision")
            return replace(old,revision=old.revision+1,deletions=merged_deletions(old.deletions,found))
        return self._change(make,"delete")

    def remove_device(self,expected_epoch,account,device,operator=None):
        """Consume a new epoch and drop the device with all its grants.

        The new epoch locks out running gateways and makes a later rollback of
        this removal visible to the database.
        """
        def make(old):
            keep=tuple(row for row in old.devices if row[:2]!=(account,device))
            if keep==old.devices:
                raise UnknownDevice("device is not enrolled")
            return next_epoch(old,expected_epoch,devices=keep,
                grants=tuple(row for row in old.grants if row[:2]!=(account,device)))
        return self._change(make,"remove",account,device,operator)

def private_file(path):
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid()
            or info.st_mode&0o077 or info.st_nlink!=1):
        raise PermissionError("private unaliased authority file required")

class RecoveryAuthority(Changes):
    """One explicitly provisioned ledger per synthetic instance.

    reserve() consumes a new epoch before a supervisor attempts gateway
    reconciliation. A lost result is never reused. Every other change is an
    explicit trusted-supervisor action, not an authorization decision.
    """
    @classmethod
    def provision(cls,path,instance,grants,devices=()):
        if not ident(instance) or instance in (".",".."):
            raise ValueError("invalid instance")
        first=Snapshot(instance,0,canonical_grants(grants),canonical_devices(devices))
        people=canonical_people({(row[0],row[2]) for row in first.devices})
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
                version INTEGER NOT NULL CHECK(version=5),
                instance TEXT NOT NULL,
                epoch INTEGER NOT NULL CHECK(epoch>=0),
                revision INTEGER NOT NULL CHECK(revision>=0),
                held INTEGER NOT NULL CHECK(held IN (0,1)),
                grants TEXT NOT NULL,
                devices TEXT NOT NULL,
                deletions TEXT NOT NULL,
                people TEXT NOT NULL)""")
            db.execute("""CREATE TABLE history (
                revision INTEGER PRIMARY KEY,
                epoch INTEGER NOT NULL,
                action TEXT NOT NULL,
                account TEXT, device TEXT,
                at INTEGER NOT NULL,
                operator TEXT)""")
            db.execute("INSERT INTO authority VALUES(1,5,?,0,0,0,?,?,'[]',?)",
                       (instance,cls._encode(first.grants),cls._encode(first.devices),cls._encode(people)))
            db.execute("INSERT INTO history VALUES(0,0,'provision',NULL,NULL,?,NULL)",(int(time.time()),))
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
    def _encode(rows):
        return json.dumps(rows,separators=(",",":"))

    @classmethod
    def _decode(cls,encoded,canonical):
        if type(encoded) is not str:
            raise ValueError("invalid authority snapshot storage")
        try:
            rows=canonical(json.loads(encoded))
        except (ValueError,TypeError,RecursionError):
            raise ValueError("invalid authority snapshot") from None
        if encoded!=cls._encode(rows):
            raise ValueError("noncanonical authority snapshot")
        return rows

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
        if sorted(objects)!=[("table","authority"),("table","history")]:
            raise ValueError("invalid authority schema")
        # Filter storage type and serialized size in SQLite before transferring
        # a damaged value to Python's JSON decoder. Limit the singleton read
        # as well; a malformed table must not cause an unbounded row fetch.
        rows=self.db.execute("""SELECT singleton,version,instance,epoch,revision,held,
            CASE WHEN typeof(grants)='text' AND
                length(CAST(grants AS BLOB)) BETWEEN 2 AND ? THEN grants END,
            CASE WHEN typeof(devices)='text' AND
                length(CAST(devices AS BLOB)) BETWEEN 2 AND ? THEN devices END,
            CASE WHEN typeof(deletions)='text' AND
                length(CAST(deletions AS BLOB)) BETWEEN 2 AND ? THEN deletions END,
            CASE WHEN typeof(people)='text' AND
                length(CAST(people AS BLOB)) BETWEEN 2 AND ? THEN people END
            FROM authority LIMIT 2""",(MAX_GRANT_BYTES,MAX_DEVICE_BYTES,MAX_GRANT_BYTES,MAX_PEOPLE_BYTES)).fetchall()
        if len(rows)!=1:
            raise ValueError("missing or duplicate authority state")
        one,version,instance,epoch,revision,held,grants,devices,deletions,people=rows[0]
        if ((one,version,instance)!=(1,5,self.instance) or not integer(epoch)
                or not integer(revision,epoch) or type(held) is not int or held not in (0,1)):
            raise ValueError("authority instance, version or epoch mismatch")
        # Every change left exactly one record, and the last one is this state.
        kept=self.db.execute("""SELECT count(*),max(revision),
            (SELECT epoch FROM history ORDER BY revision DESC LIMIT 1) FROM history""").fetchone()
        if kept!=(revision+1,revision,epoch):
            raise ValueError("authority history mismatch")
        found=Snapshot(instance,epoch,self._decode(grants,canonical_grants),
                       self._decode(devices,canonical_devices),revision,held==1,
                       self._decode(deletions,canonical_deletions),self._decode(people,canonical_people))
        if not {(row[0],row[2]) for row in found.devices}<=set(found.people):
            raise ValueError("a device belongs to nobody")
        return found

    def current(self):
        with self.tx():
            return self._read()

    def history(self):
        """Oldest first: (revision, epoch, action, account, device, Unix time, operator).

        A record for people. It is not tamper evidence.
        """
        with self.tx():
            self._read()
            return self.db.execute("""SELECT revision,epoch,action,account,device,at,operator
                FROM history ORDER BY revision""").fetchall()

    def _change(self,make,action,account=None,device=None,operator=None,confirm=None):
        if operator is not None and not ident(operator):
            raise ValueError("invalid operator")
        with self.tx():
            old=self._read()
            new=make(old)
            self.db.execute("""UPDATE authority SET epoch=?,revision=?,held=?,grants=?,devices=?,deletions=?,people=?
                WHERE singleton=1""",(new.epoch,new.revision,int(new.held),self._encode(new.grants),
                                      self._encode(new.devices),self._encode(new.deletions),
                                      self._encode(new.people)))
            self.db.execute("INSERT INTO history VALUES(?,?,?,?,?,?,?)",
                            (new.revision,new.epoch,action,account,device,int(time.time()),operator))
            if confirm is not None:
                confirm(old,new)
        return new

    def close(self):
        self.db.close()
