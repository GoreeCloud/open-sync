"""Synthetic durable offline queue. No credentials, real payloads or production SDK."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat

MAX_ITEMS = 256
MAX_PAYLOAD = 65536
MAX_BYTES = 8 * 1024 * 1024
MAX_INT = 2**63 - 1
# The server keeps only the newest change of a record, so this is also the most
# records one collection holds, deleted ones included.
MAX_EVENTS = 2048
# Positions rise without limit up to here: exact in JSON, and the revisions of a
# full collection still add up within SQLite's 64-bit integers.
MAX_POSITION = 2**52 - 1
MAX_PAGE = 100

def ident(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", value) is not None

def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_INT

def receipt_position(cursor,revision):
    """Reference history bounds shared by inbound and retained receipts."""
    return (integer(cursor,1) and integer(revision,1)
            and revision<=cursor<=MAX_POSITION)

def mutation(value):
    if not isinstance(value, dict) or set(value) != {"id","record","base","schema","op","payload"}:
        raise ValueError("invalid mutation")
    if not ident(value["id"]) or not ident(value["record"]) or not integer(value["base"]) or type(value["schema"]) is not int or value["schema"] != 1:
        raise ValueError("invalid mutation")
    payload = value["payload"]
    if value["op"] == "put":
        if not isinstance(payload,str) or len(payload) not in range(2,2*MAX_PAYLOAD+1) or len(payload)%2 or re.fullmatch(r"[0-9a-f]+",payload) is None:
            raise ValueError("invalid payload")
    elif value["op"] != "delete" or payload is not None:
        raise ValueError("invalid operation")
    return json.dumps(value, sort_keys=True, separators=(",",":"))

def private_parent(path):
    """Validate absolute ancestor chain without following symlinks.

    Root-owned sticky ancestors such as /tmp are allowed: their entries cannot
    be renamed by unrelated unprivileged users. All other ancestors must be
    owner/root controlled and not group/world writable. The final parent must
    be private and owned by this user. Same-UID/root concurrent mutation and
    hostile filesystems remain outside the reference threat model.
    """
    if ".." in path.parts:
        raise PermissionError("parent traversal refused")
    if not path.is_absolute():
        path=Path.cwd()/path
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open("/",flags)
    try:
        for part in path.parent.parts[1:]:
            child=os.open(part,flags,dir_fd=fd)
            os.close(fd)
            fd=child
            info=os.fstat(fd)
            if info.st_uid not in (0,os.getuid()):
                raise PermissionError("untrusted queue ancestor")
            if info.st_mode & 0o022 and not (info.st_uid==0 and info.st_mode & stat.S_ISVTX):
                raise PermissionError("writable queue ancestor")
        directory=os.fstat(fd)
        if directory.st_uid != os.getuid() or directory.st_mode & 0o077:
            raise PermissionError("private queue directory required")
        return path
    except OSError as exc:
        raise PermissionError("untrusted queue ancestor") from exc
    finally:
        os.close(fd)

class Queue:
    """One instance/account/device/app/profile/collection per private database.
    Caller must use a trusted owner-only directory and current authenticated epoch.
    No encryption, network transport or proof of local application.
    """
    def __init__(self, path, scope, epoch):
        if not isinstance(scope,(tuple,list)) or len(scope)!=6 or not all(ident(x) for x in scope) or scope[0] in (".","..") or not integer(epoch,1):
            raise ValueError("invalid scope or epoch")
        self._scope=tuple(scope)
        path=Path(path)
        # A database name must not collide with SQLite's own sidecar namespace.
        if not path.name or path.name.endswith(("-journal", "-wal", "-shm", "-dispatch-lock")):
            raise ValueError("invalid queue filename")
        path=private_parent(path)
        # SQLite reopens files by path. This validates the ancestor chain but
        # does not defend against concurrent path swaps by the same owner/root.
        def check_existing(candidate):
            try:
                info=candidate.lstat()
            except FileNotFoundError:
                return
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise PermissionError("private unaliased queue file required")
        # A stale rollback journal may be legitimate recovery evidence.
        # Do not delete it; refuse unsafe aliases before SQLite opens them.
        for suffix in ("-journal","-wal","-shm"):
            check_existing(Path(str(path)+suffix))
        created=False
        try:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            os.close(fd)
            created=True
        except FileExistsError:
            pass
        check_existing(path)
        self._lock_path=Path(str(path)+"-dispatch-lock")
        self._lease_fd=None
        self._lease_pid=None
        self._owner_token=None
        self.db=sqlite3.connect(path,timeout=5,isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA synchronous=FULL")
            # Deleted content is overwritten in this file, not only unlinked.
            self.db.execute("PRAGMA secure_delete=ON")
            if self.db.execute("PRAGMA journal_mode").fetchone()!=("delete",):
                raise ValueError("unexpected queue journal mode")
            with self.tx():
                # An existing file is never interpreted as a fresh queue.
                # Validate before CREATE or INSERT can conceal missing state.
                if not created:
                    self._validate_existing_schema(scope,epoch)
                self.db.execute("""CREATE TABLE IF NOT EXISTS meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    version INTEGER NOT NULL, scope TEXT NOT NULL,
                    epoch INTEGER NOT NULL CHECK(epoch>0), ready INTEGER NOT NULL CHECK(ready IN(0,1)))""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS queue (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
                    epoch INTEGER NOT NULL, body TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN('pending','quarantined','conflict','acked','superseded')),
                    receipt_cursor INTEGER, receipt_revision INTEGER)""")
                self.db.execute("INSERT OR IGNORE INTO meta VALUES(1,1,?,?,0)",(json.dumps(list(scope)),epoch))
                version,stored_scope,stored_epoch=self.db.execute("SELECT version,scope,epoch FROM meta WHERE singleton=1").fetchone()
                if version not in (1,2,3,4,5,6,7) or stored_scope!=json.dumps(list(scope)):
                    raise ValueError("queue scope or version mismatch")
                if epoch < stored_epoch:
                    raise ValueError("stale epoch")
                # Version 1 contained no applied-state proof. Preserve all queue
                # rows but require a fresh bootstrap on migration.
                self.db.execute("""CREATE TABLE IF NOT EXISTS replica (
                    record TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                    payload BLOB, deleted INTEGER NOT NULL CHECK(deleted IN(0,1)))""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS staging (
                    record TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                    payload BLOB, deleted INTEGER NOT NULL CHECK(deleted IN(0,1)))""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS checkpoint (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    epoch INTEGER NOT NULL, position INTEGER NOT NULL,
                    started INTEGER NOT NULL CHECK(started IN(0,1)),
                    complete INTEGER NOT NULL CHECK(complete IN(0,1)))""")
                self.db.execute("INSERT OR IGNORE INTO checkpoint VALUES(1,?,0,0,0)",(stored_epoch,))
                self.db.execute("""CREATE TABLE IF NOT EXISTS dispatch (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    epoch INTEGER NOT NULL, ids TEXT NOT NULL)""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS conflict_detail (
                    id TEXT PRIMARY KEY REFERENCES queue(id), epoch INTEGER NOT NULL,
                    record TEXT NOT NULL, staged INTEGER NOT NULL,
                    committed INTEGER NOT NULL)""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS dispatch_attempt (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    epoch INTEGER NOT NULL, owner TEXT NOT NULL, token TEXT NOT NULL,
                    ids TEXT NOT NULL, completed INTEGER NOT NULL CHECK(completed IN(0,1)))""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS applied (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    changes INTEGER NOT NULL CHECK(changes>=0),
                    start INTEGER NOT NULL DEFAULT 0 CHECK(start>=0))""")
                if version<6:
                    # Older versions only accepted a complete history, where the
                    # changes held always equal the position.
                    self.db.execute("INSERT INTO applied(singleton,changes) SELECT 1,position FROM checkpoint WHERE singleton=1")
                if version==6:
                    self.db.execute("ALTER TABLE applied ADD COLUMN start INTEGER NOT NULL DEFAULT 0 CHECK(start>=0)")
                if version in (3,4):
                    self.db.execute("DELETE FROM dispatch_attempt")
                if version in (3,4,5,6):
                    self.db.execute("UPDATE meta SET version=7 WHERE singleton=1")
                if version in (1,2):
                    # Older versions did not retain an exact dispatch boundary.
                    # Pending work may have reached the server; preserve IDs
                    # and require fresh bootstrap before any retry.
                    self.db.execute("DELETE FROM dispatch")
                    self.db.execute("UPDATE meta SET version=7,ready=0 WHERE singleton=1")
                if epoch > stored_epoch:
                    self._advance(epoch)
                self._validate_existing_schema(scope,epoch)
        except BaseException:
            self.db.close()
            raise

    def _validate_existing_schema(self,scope,requested_epoch):
        """Structural recovery admission for a trusted private SQLite file.

        No missing state is synthesized from caller metadata. This is not a
        cryptographic integrity check or an arbitrary hostile-file validator.
        """
        if not integer(requested_epoch,1):
            raise ValueError("invalid requested epoch")
        versions={
            1:{"meta","queue"},
            2:{"meta","queue","replica","staging","checkpoint"},
            3:{"meta","queue","replica","staging","checkpoint","dispatch"},
            4:{"meta","queue","replica","staging","checkpoint","dispatch","conflict_detail"},
            5:{"meta","queue","replica","staging","checkpoint","dispatch","conflict_detail","dispatch_attempt"},
            6:{"meta","queue","replica","staging","checkpoint","dispatch","conflict_detail","dispatch_attempt","applied"},
        }
        versions[7]=versions[6]
        tables={r[0] for r in self.db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*'")}
        if "meta" not in tables or "queue" not in tables:
            raise ValueError("missing queue metadata or storage")
        if self.db.execute("SELECT 1 FROM sqlite_schema WHERE type IN ('trigger','view') LIMIT 1").fetchone():
            raise ValueError("unexpected queue schema objects")
        rows=self.db.execute("SELECT singleton,version,scope,epoch,ready FROM meta").fetchall()
        if len(rows)!=1:
            raise ValueError("missing or duplicate queue metadata")
        singleton,version,stored_scope,epoch,ready=rows[0]
        if (singleton!=1 or type(version) is not int or version not in versions
                or tables!=versions[version] or stored_scope!=json.dumps(list(scope))
                or not integer(epoch,1) or requested_epoch<epoch or ready not in (0,1)):
            raise ValueError("queue schema, scope or epoch mismatch")
        if version>=2:
            checkpoint=self.db.execute("SELECT singleton,epoch,position,started,complete FROM checkpoint").fetchall()
            if len(checkpoint)!=1:
                raise ValueError("missing or duplicate checkpoint")
            one,cp_epoch,pos,started,complete=checkpoint[0]
            if (one!=1 or cp_epoch!=epoch or not integer(pos) or pos>MAX_POSITION
                    or started not in (0,1) or complete not in (0,1)
                    or (not started and (pos or complete)) or (ready and not (started and complete))):
                raise ValueError("inconsistent checkpoint")
            held=pos
            if version>=6:
                rows=self.db.execute(f"SELECT singleton,changes,{'start' if version>=7 else 0} FROM applied").fetchall()
                if len(rows)!=1 or rows[0][0]!=1 or not integer(rows[0][1]) or not integer(rows[0][2]):
                    raise ValueError("inconsistent applied changes")
                _,held,start=rows[0]
                # Nothing held yet, or a position after the last known deletion.
                if start>MAX_POSITION or held>max(pos-start,0) or (pos<start and (pos or complete)):
                    raise ValueError("inconsistent applied changes")
            # A prior complete replica may remain hidden during rebootstrap.
            # Validate both stores, but bind only the active one to its changes.
            self._validate_replica_rows("replica",held if complete else None if started else 0)
            self._validate_replica_rows("staging",held if started and not complete else 0)
        if version>=3:
            ids=self._dispatch_ids(epoch)
            if ids is not None:
                rows=self._pending_prefix(epoch,len(ids))
                if [(mid,status) for mid,status,_ in rows]!=[(mid,"pending") for mid in ids]:
                    raise ValueError("dispatch no longer matches pending queue")
        if version>=4 and self.db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("broken queue foreign key")
        if version>=5:
            attempts=self.db.execute("SELECT singleton,epoch,owner,token,ids,completed FROM dispatch_attempt").fetchall()
            if len(attempts)>1:
                raise ValueError("duplicate dispatch attempt")
            if attempts:
                one,attempt_epoch,owner,token,encoded,completed=attempts[0]
                ids=json.loads(encoded)
                if (one!=1 or attempt_epoch!=epoch or not ready
                        or any(type(x) is not str or re.fullmatch(r"[0-9a-f]{64}",x) is None for x in (owner,token))
                        or type(ids) is not list or not 1<=len(ids)<=32
                        or not all(ident(mid) for mid in ids) or len(set(ids))!=len(ids)
                        or completed not in (0,1)):
                    raise ValueError("inconsistent attempt metadata")
                frozen=self._dispatch_ids(epoch)
                if not completed and frozen!=ids:
                    raise ValueError("attempt lost its dispatch boundary")
                if completed and (frozen is not None or any(
                    self.db.execute("SELECT epoch,status FROM queue WHERE id=?",(mid,)).fetchone()!=(epoch,"acked")
                    for mid in ids)):
                    raise ValueError("completed attempt lost its receipts")

    def _validate_replica_rows(self,table,held):
        """Validate stored record shapes and byte limits without loading payloads.

        Every change raises one record's revision by one, so the revisions add up
        to the changes held. A lost or altered record breaks that sum.
        """
        assert table in ("replica","staging")
        # Limit arithmetic to valid bounded rows before aggregating. SQLite
        # length(BLOB) measures bytes, unlike length(TEXT), and no payload
        # contents are returned to Python on this path.
        count=self.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        if count>MAX_EVENTS or (held is not None and count>held):
            raise ValueError("invalid replica inventory")
        if self.db.execute(f"""SELECT 1 FROM {table} WHERE
                typeof(record)<>'text' OR length(record) NOT BETWEEN 1 AND 96
                OR length(CAST(record AS BLOB))<>length(record)
                OR record GLOB '*[^A-Za-z0-9_.-]*'
                OR typeof(revision)<>'integer' OR revision NOT BETWEEN 1 AND ?
                OR typeof(deleted)<>'integer' OR deleted NOT IN (0,1)
                OR (deleted=1 AND payload IS NOT NULL)
                OR (deleted=0 AND (typeof(payload)<>'blob'
                    OR length(payload) NOT BETWEEN 1 AND ?))
                LIMIT 1""",(MAX_POSITION,MAX_PAYLOAD)).fetchone():
            raise ValueError("invalid replica record")
        distinct,total,size=self.db.execute(f"""SELECT count(DISTINCT record),
            coalesce(sum(revision),0),coalesce(sum(length(payload)),0)
            FROM {table}""").fetchone()
        if (distinct!=count or size>MAX_BYTES
                or (held is not None and total!=held)):
            raise ValueError("checkpoint and replica disagree")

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

    @staticmethod
    def _private_lock(info):
        return (stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid()
                and not info.st_mode & 0o077 and info.st_nlink==1)

    def claim_dispatch(self):
        """Acquire a nonexpiring, nonblocking advisory lock for trusted senders.
        The owner must hold it continuously from issuance through response
        admission. Never unlink the lock file; process exit releases the lock.
        """
        if self.db.in_transaction:
            raise ValueError("claim outside transaction")
        if self._lease_fd is not None:
            self._require_dispatch_owner()
            return
        private_parent(self._lock_path)
        try:
            info=self._lock_path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not self._private_lock(info):
                raise PermissionError("unsafe dispatch lock")
        fd=os.open(self._lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,0o600)
        try:
            info=os.fstat(fd)
            if not self._private_lock(info):
                raise PermissionError("unsafe dispatch lock")
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise PermissionError("dispatcher already owns queue") from exc
            named=self._lock_path.lstat()
            if not self._private_lock(named) or (named.st_dev,named.st_ino)!=(info.st_dev,info.st_ino):
                raise PermissionError("dispatch lock identity changed")
            self._lease_fd=fd
            self._lease_pid=os.getpid()
            self._owner_token=secrets.token_hex(32)
        except BaseException:
            os.close(fd)
            raise

    def _require_dispatch_owner(self):
        if self._lease_fd is None or self._lease_pid!=os.getpid():
            raise PermissionError("dispatch ownership required")
        info=os.fstat(self._lease_fd)
        try:
            named=self._lock_path.lstat()
        except FileNotFoundError as exc:
            raise PermissionError("dispatch lock identity changed") from exc
        if (not self._private_lock(info) or not self._private_lock(named)
                or (info.st_dev,info.st_ino)!=(named.st_dev,named.st_ino)):
            raise PermissionError("dispatch lock identity changed")

    def release_dispatch(self):
        """Release only after the caller stops sending; preserve issued work."""
        if self.db.in_transaction:
            raise ValueError("release outside transaction")
        self._close_dispatch_fd()

    def _close_dispatch_fd(self):
        if self._lease_fd is not None:
            fd=self._lease_fd
            self._lease_fd=None
            self._lease_pid=None
            self._owner_token=None
            # Closing this description rather than explicit LOCK_UN avoids
            # releasing the parent's ownership from a forked child.
            os.close(fd)

    def close(self):
        try:
            self.db.close()
        finally:
            self._close_dispatch_fd()

    def _require_source(self,source_scope):
        """Require the trusted caller to supply the independently bound source scope.

        Called inside the same transaction as the page or receipt mutation.
        This does not authenticate the caller or the remote result.
        """
        if (type(source_scope) not in (tuple,list) or len(source_scope)!=6
                or any(type(value) is not str for value in source_scope)
                or tuple(source_scope)!=self._scope):
            raise ValueError("foreign or missing source scope")
        stored=self.db.execute("SELECT scope FROM meta WHERE singleton=1").fetchone()
        if stored!=(json.dumps(list(self._scope)),):
            raise ValueError("queue scope changed")

    def _meta(self):
        return self.db.execute("SELECT epoch,ready FROM meta WHERE singleton=1").fetchone()

    def _advance(self,epoch):
        self.db.execute("DELETE FROM dispatch_attempt")
        self.db.execute("DELETE FROM dispatch")
        self.db.execute("UPDATE queue SET status='quarantined' WHERE status IN ('pending','conflict')")
        self.db.execute("UPDATE meta SET epoch=?,ready=0 WHERE singleton=1",(epoch,))
        self.db.execute("DELETE FROM staging")
        self.db.execute("DELETE FROM replica")
        self.db.execute("UPDATE checkpoint SET epoch=?,position=0,started=0,complete=0 WHERE singleton=1",(epoch,))
        self.db.execute("UPDATE applied SET changes=0 WHERE singleton=1")

    def advance(self,epoch):
        with self.tx():
            self._validate_existing_schema(self._scope,epoch)
            if not integer(epoch,1) or epoch <= self._meta()[0]:
                raise ValueError("non-increasing epoch")
            self._advance(epoch)

    def begin_bootstrap(self,epoch):
        """Start a fresh zero-origin snapshot; old queued mutations are preserved."""
        with self.tx():
            self._validate_existing_schema(self._scope,epoch)
            if not integer(epoch,1) or epoch!=self._meta()[0]:
                raise ValueError("stale bootstrap")
            self._begin(epoch)

    def _begin(self,epoch):
        self.db.execute("UPDATE meta SET ready=0 WHERE singleton=1")
        self.db.execute("DELETE FROM dispatch_attempt")
        self.db.execute("DELETE FROM staging")
        self.db.execute("UPDATE checkpoint SET epoch=?,position=0,started=1,complete=0 WHERE singleton=1",(epoch,))
        self.db.execute("UPDATE applied SET changes=0 WHERE singleton=1")

    def hold(self,epoch):
        """Send nothing that is queued as it is, because the sync code changes.
        Call this before the device keeps its new keys, so that no crash leaves
        something queued that is locked with an ended code. Then catch up from the
        beginning: an issued batch may have arrived although its answer was lost.
        Lock what did not arrive again and queue it with resolve, one by one.
        """
        with self.tx():
            self._require_dispatch_owner()
            self._validate_existing_schema(self._scope,epoch)
            if epoch!=self._meta()[0]:
                raise ValueError("stale hold")
            self._begin(epoch)
            self.db.execute("DELETE FROM dispatch")
            self.db.execute("UPDATE queue SET status='quarantined' WHERE status IN ('pending','conflict')")

    @staticmethod
    def _validate_page(epoch,after,events,next_cursor,has_more,start):
        if (not integer(epoch,1) or not integer(after) or not integer(next_cursor)
                or not integer(start) or start>next_cursor or 0<after<start
                or next_cursor>MAX_POSITION or type(has_more) is not bool
                or not isinstance(events,list) or len(events)>MAX_PAGE
                or (has_more and (not events or next_cursor==MAX_POSITION))):
            raise ValueError("invalid page")

    def _forget(self,start):
        """Everything up to start was deleted for good, so drop every settled copy.

        Changes that were never sent stay for review. Sending them again takes
        an explicit resolve() with a new ID.
        """
        for table in ("dispatch_attempt","dispatch","staging","replica"):
            self.db.execute("DELETE FROM "+table)
        settled="status IN ('acked','superseded')"
        self.db.execute(f"DELETE FROM conflict_detail WHERE id IN (SELECT id FROM queue WHERE {settled})")
        self.db.execute("DELETE FROM queue WHERE "+settled)
        self.db.execute("UPDATE queue SET status='quarantined' WHERE status IN ('pending','conflict')")
        self.db.execute("UPDATE applied SET start=? WHERE singleton=1",(start,))

    def _start(self):
        return self.db.execute("SELECT start FROM applied WHERE singleton=1").fetchone()[0]

    def _apply_events(self,table,after,events,next_cursor,has_more,start):
        # The table name is internal and never supplied by external input.
        assert table in ("staging","replica")
        position=max(after,start)
        for event in events:
            if not isinstance(event,dict) or set(event)!={"cursor","record","revision","schema","op","payload"}:
                raise ValueError("invalid event")
            # Positions may skip: a skipped one held a version that was replaced.
            if not integer(event["cursor"],1) or event["cursor"]<=position or not receipt_position(event["cursor"],event["revision"]):
                raise ValueError("invalid event position or revision")
            position=event["cursor"]
            # Reuse exact mutation validation for record, operation, schema and payload.
            mutation(dict(id="event",record=event["record"],base=event["revision"]-1,schema=event["schema"],op=event["op"],payload=event["payload"]))
            old=self.db.execute(f"SELECT revision FROM {table} WHERE record=?",(event["record"],)).fetchone()
            if old and event["revision"]<=old[0]:
                raise ValueError("invalid record revision sequence")
            deleted=event["op"]=="delete"
            body=None if deleted else bytes.fromhex(event["payload"])
            self.db.execute(f"""INSERT INTO {table} VALUES(?,?,?,?)
                ON CONFLICT(record) DO UPDATE SET revision=excluded.revision,payload=excluded.payload,deleted=excluded.deleted""",
                (event["record"],event["revision"],body,int(deleted)))
        if position!=next_cursor:
            raise ValueError("page and position disagree")
        count,size=self.db.execute(f"SELECT count(*),coalesce(sum(length(payload)),0) FROM {table}").fetchone()
        if count>MAX_EVENTS or size>MAX_BYTES:
            raise ValueError("replica capacity")
        # Every change raises one record's revision by one, so on the server the
        # revisions of all records add up to the position, counted from the last
        # deletion. Between pages some are still to come. At the end a difference
        # means that a record was left out.
        changes=self.db.execute(f"SELECT coalesce(sum(revision),0) FROM {table}").fetchone()[0]
        if changes>next_cursor-start or (not has_more and changes!=next_cursor-start):
            raise ValueError("records and position disagree")
        self.db.execute("UPDATE applied SET changes=? WHERE singleton=1",(changes,))

    def apply_page(self,source_scope,epoch,after,events,next_cursor,has_more,start=0):
        """Stage bootstrap pages and publish the complete snapshot atomically.

        A higher start than before means that the collection was deleted. The
        local copy goes at once, and unsent changes are kept for review only.
        """
        self._validate_page(epoch,after,events,next_cursor,has_more,start)
        with self.tx():
            self._validate_existing_schema(self._scope,epoch)
            self._require_source(source_scope)
            checkpoint=self.db.execute("SELECT epoch,position,started,complete FROM checkpoint WHERE singleton=1").fetchone()
            if self._meta()[0]!=epoch or checkpoint!=(epoch,after,1,0):
                raise ValueError("stale or out-of-order page")
            known=self._start()
            if start<known:
                raise ValueError("a known deletion was undone")
            if start>known:
                if after:
                    raise ValueError("deleted between two pages")
                self._forget(start)
            self._apply_events("staging",after,events,next_cursor,has_more,start)
            if not has_more:
                self.db.execute("DELETE FROM replica")
                self.db.execute("INSERT INTO replica SELECT * FROM staging")
                self.db.execute("DELETE FROM staging")
            self.db.execute("UPDATE checkpoint SET position=?,complete=? WHERE singleton=1",(next_cursor,int(not has_more)))

    def apply_delta(self,source_scope,epoch,after,events,next_cursor,has_more,start=0):
        """Apply a committed-history prefix and advance its cursor atomically.
        A retry must fetch from the durable cursor; already-applied pages are rejected.
        Does not rewrite pending mutations or imply that catch-up has finished.
        """
        self._validate_page(epoch,after,events,next_cursor,has_more,start)
        with self.tx():
            self._validate_existing_schema(self._scope,epoch)
            self._require_source(source_scope)
            checkpoint=self.db.execute("SELECT epoch,position,started,complete FROM checkpoint WHERE singleton=1").fetchone()
            if self._meta()!=(epoch,1) or checkpoint!=(epoch,after,1,1) or self._start()!=start:
                raise ValueError("bootstrap required or stale delta")
            self._apply_events("replica",after,events,next_cursor,has_more,start)
            self.db.execute("UPDATE checkpoint SET position=? WHERE singleton=1",(next_cursor,))

    def acknowledge_bootstrap(self,source_scope,epoch,cursor):
        """Enable dispatch only after a complete local commit and synthetic server ACK."""
        with self.tx():
            self._validate_existing_schema(self._scope,epoch)
            self._require_source(source_scope)
            if not integer(epoch,1) or not integer(cursor) or epoch!=self._meta()[0]:
                raise ValueError("stale bootstrap")
            checkpoint=self.db.execute("SELECT epoch,position,started,complete FROM checkpoint WHERE singleton=1").fetchone()
            if checkpoint!=(epoch,cursor,1,1):
                raise ValueError("durable bootstrap required")
            self.db.execute("UPDATE meta SET ready=1 WHERE singleton=1")

    def replica_snapshot(self,epoch):
        """Return the fully committed synthetic snapshot; incomplete snapshots stay hidden."""
        with self.tx():
            self._validate_existing_schema(self._scope,epoch)
            current,position,started,complete=self.db.execute("SELECT epoch,position,started,complete FROM checkpoint WHERE singleton=1").fetchone()
            if not integer(epoch,1) or current!=epoch or self._meta()[0]!=epoch or not started or not complete:
                raise ValueError("complete replica required")
            return position,self.db.execute("SELECT record,revision,payload,deleted FROM replica ORDER BY record").fetchall()

    def _insert(self,epoch,body):
        value=json.loads(body)
        existing=self.db.execute("SELECT epoch,body FROM queue WHERE id=?",(value["id"],)).fetchone()
        if existing:
            if existing!=(epoch,body):
                raise ValueError("mutation id reuse")
            return False
        count,size=self.db.execute("SELECT count(*),coalesce(sum(length(body)),0) FROM queue").fetchone()
        if count>=MAX_ITEMS or size+len(body)>MAX_BYTES:
            raise ValueError("queue capacity")
        self.db.execute("INSERT INTO queue(id,epoch,body,status) VALUES(?,?,?,'pending')",(value["id"],epoch,body))
        return True

    def enqueue(self,epoch,value):
        body=mutation(value)
        with self.tx():
            self._validate_existing_schema(self._scope,epoch)
            if not integer(epoch,1) or epoch!=self._meta()[0]:
                raise ValueError("stale enqueue")
            return self._insert(epoch,body)

    def _dispatch_ids(self,epoch):
        row=self.db.execute("SELECT epoch,ids FROM dispatch WHERE singleton=1").fetchone()
        if row is None:
            return None
        ids=json.loads(row[1])
        if (row[0]!=epoch or type(ids) is not list or not 1<=len(ids)<=32
                or not all(ident(mid) for mid in ids) or len(set(ids))!=len(ids)):
            raise ValueError("invalid durable dispatch")
        return ids

    def _pending_prefix(self,epoch,limit):
        return self.db.execute("SELECT id,status,body FROM queue WHERE epoch=? AND status IN ('pending','conflict') ORDER BY seq LIMIT ?",(epoch,limit)).fetchall()

    def issue_attempt(self,epoch,limit=32):
        """Return (attempt token, exact batch) after durable issuance.
        Every nonempty issuance rotates the attempt, even for identical retries.
        A response must retain the original token; never derive it at admission.
        """
        if not integer(limit,1) or limit>32:
            raise ValueError("batch limit")
        with self.tx():
            self._require_dispatch_owner()
            self._validate_existing_schema(self._scope,epoch)
            self._require_source(self._scope)
            if not integer(epoch,1) or self._meta()!=(epoch,1):
                raise ValueError("bootstrap required or stale epoch")
            ids=self._dispatch_ids(epoch)
            if self.db.execute("SELECT 1 FROM queue WHERE epoch=? AND status='conflict'",(epoch,)).fetchone():
                if ids is not None:
                    raise ValueError("conflict and dispatch overlap")
                return None,[]
            if ids is not None:
                if len(ids)>limit:
                    raise ValueError("retry limit smaller than frozen dispatch")
                rows=self._pending_prefix(epoch,len(ids))
                if [(mid,status) for mid,status,_ in rows]!=[(mid,"pending") for mid in ids]:
                    raise ValueError("dispatch no longer matches pending queue")
                return self._new_attempt(epoch,ids,[json.loads(body) for _,_,body in rows])
            result=[]
            ids=[]
            for mid,status,body in self._pending_prefix(epoch,limit):
                if status=="conflict":
                    break
                ids.append(mid)
                result.append(json.loads(body))
            if ids:
                self.db.execute("INSERT INTO dispatch VALUES(1,?,?)",(epoch,json.dumps(ids)))
            return self._new_attempt(epoch,ids,result) if ids else (None,[])

    def _new_attempt(self,epoch,ids,batch):
        token=secrets.token_hex(32)
        self.db.execute("""INSERT INTO dispatch_attempt VALUES(1,?,?,?,?,0)
            ON CONFLICT(singleton) DO UPDATE SET epoch=excluded.epoch,
            owner=excluded.owner,token=excluded.token,ids=excluded.ids,completed=0""",
            (epoch,self._owner_token,token,json.dumps(ids)))
        return token,batch

    def _attempt(self,epoch,token):
        if type(token) is not str or re.fullmatch(r"[0-9a-f]{64}",token) is None:
            raise ValueError("missing or invalid dispatch attempt")
        row=self.db.execute("SELECT epoch,owner,token,ids,completed FROM dispatch_attempt WHERE singleton=1").fetchone()
        if row is None or row[:3]!=(epoch,self._owner_token,token):
            raise ValueError("stale dispatch attempt")
        ids=json.loads(row[3])
        if type(ids) is not list or not 1<=len(ids)<=32 or not all(ident(mid) for mid in ids) or len(set(ids))!=len(ids):
            raise ValueError("invalid attempt boundary")
        return ids,row[4]

    def acknowledge(self,source_scope,epoch,receipts,*,attempt):
        """Only an authenticated durable server ACK may call this in a future SDK.
        This reference accepts synthetic receipt tuples (mutation_id,cursor,revision).
        """
        if not isinstance(receipts,list) or not 1<=len(receipts)<=32 or any(not isinstance(x,(tuple,list)) or len(x)!=3 or not ident(x[0]) or not receipt_position(x[1],x[2]) for x in receipts):
            raise ValueError("invalid receipts")
        if len({x[0] for x in receipts})!=len(receipts):
            raise ValueError("duplicate receipts")
        with self.tx():
            self._require_dispatch_owner()
            self._validate_existing_schema(self._scope,epoch)
            self._require_source(source_scope)
            if not integer(epoch,1) or self._meta()!=(epoch,1):
                raise ValueError("stale acknowledgment")
            issued,completed=self._attempt(epoch,attempt)
            if issued!=[x[0] for x in receipts]:
                raise ValueError("receipt attempt boundary mismatch")
            pending=self.db.execute("SELECT id,status FROM queue WHERE epoch=? AND status IN ('pending','conflict') ORDER BY seq LIMIT ?",(epoch,len(receipts))).fetchall()
            # Exact duplicate ACK after commit is harmless; mixed old/new ACKs are not accepted.
            stored=[self.db.execute("SELECT epoch,status,receipt_cursor,receipt_revision FROM queue WHERE id=?",(x[0],)).fetchone() for x in receipts]
            if completed:
                if all(row==(epoch,"acked",x[1],x[2]) for row,x in zip(stored,receipts)):
                    return
                raise ValueError("completed attempt receipt mismatch")
            if self._dispatch_ids(epoch)!=[x[0] for x in receipts]:
                raise ValueError("acknowledgment must match exact issued dispatch")
            if pending!=[(x[0],"pending") for x in receipts]:
                raise ValueError("acknowledgment must match queue prefix")
            for mid,cursor,revision in receipts:
                body=self.db.execute("SELECT body FROM queue WHERE id=?",(mid,)).fetchone()[0]
                if revision != json.loads(body)["base"]+1:
                    raise ValueError("receipt revision mismatch")
                if self.db.execute("SELECT 1 FROM queue WHERE epoch=? AND receipt_cursor=? AND id<>?",(epoch,cursor,mid)).fetchone():
                    raise ValueError("receipt cursor reuse")
            if len({x[1] for x in receipts})!=len(receipts):
                raise ValueError("duplicate receipt cursor")
            for mid,cursor,revision in receipts:
                self.db.execute("UPDATE queue SET status='acked',receipt_cursor=?,receipt_revision=? WHERE id=?",(cursor,revision,mid))
            self.db.execute("DELETE FROM dispatch")
            self.db.execute("UPDATE dispatch_attempt SET completed=1 WHERE singleton=1")

    def mark_conflict(self,source_scope,epoch,mid,record,staged,committed,*,attempt):
        """Record a known atomic rejection of the exact issued batch.
        Preserve the actual failing mutation; all other pending work needs review.
        The trusted caller must independently establish atomic rejection and source.
        """
        if (not ident(mid) or not ident(record) or not integer(staged)
                or not integer(committed) or not 0<=committed<=staged<=MAX_POSITION):
            raise ValueError("invalid conflict detail")
        with self.tx():
            self._require_dispatch_owner()
            self._validate_existing_schema(self._scope,epoch)
            self._require_source(source_scope)
            if not integer(epoch,1) or self._meta()!=(epoch,1):
                raise ValueError("stale conflict")
            issued,completed=self._attempt(epoch,attempt)
            ids=self._dispatch_ids(epoch)
            if completed or issued!=ids or not ids or mid not in ids:
                raise ValueError("conflict must refer to issued dispatch")
            rows=self._pending_prefix(epoch,len(ids))
            if [(i,status) for i,status,_ in rows]!=[(i,"pending") for i in ids]:
                raise ValueError("dispatch no longer matches pending queue")
            index=ids.index(mid)
            mutation_value=json.loads(rows[index][2])
            earlier=sum(json.loads(body)["record"]==record for _,_,body in rows[:index])
            if (mutation_value["record"]!=record or mutation_value["base"]==staged
                    or staged-committed>earlier):
                raise ValueError("conflict detail does not match issued mutation")
            self.db.execute("INSERT INTO conflict_detail VALUES(?,?,?,?,?)",
                            (mid,epoch,record,staged,committed))
            self.db.execute("UPDATE queue SET status='quarantined' WHERE epoch=? AND status='pending'",(epoch,))
            self.db.execute("UPDATE queue SET status='conflict' WHERE id=?",(mid,))
            self.db.execute("DELETE FROM dispatch")
            self.db.execute("DELETE FROM dispatch_attempt")

    def conflict_details(self,epoch):
        with self.tx():
            self._require_source(self._scope)
            if not integer(epoch,1) or epoch!=self._meta()[0]:
                raise ValueError("stale conflict query")
            return self.db.execute("SELECT id,record,staged,committed FROM conflict_detail WHERE epoch=? ORDER BY id",(epoch,)).fetchall()

    def resolve(self,epoch,old_id,replacement):
        """Explicit trusted review, never automatically relabel an old batch.
        Replacement uses fresh id and same record; caller supplies reviewed revision.
        New mutations append at tail; later pending entries can depend on prior state.
        Conflict resolution therefore quarantines remaining pending entries for review.
        """
        body=mutation(replacement)
        if replacement["id"]==old_id:
            raise ValueError("new mutation id required")
        with self.tx():
            self._require_dispatch_owner()
            self._validate_existing_schema(self._scope,epoch)
            if not integer(epoch,1) or self._meta()!=(epoch,1):
                raise ValueError("bootstrap required")
            if self._dispatch_ids(epoch) is not None:
                raise ValueError("resolve blocked by outstanding dispatch")
            if self.db.execute("SELECT 1 FROM queue WHERE status='conflict' AND id<>?",(old_id,)).fetchone():
                raise ValueError("review the actual conflict first")
            old=self.db.execute("SELECT body,status FROM queue WHERE id=?",(old_id,)).fetchone()
            if not old or old[1] not in ("quarantined","conflict") or json.loads(old[0])["record"]!=replacement["record"]:
                raise ValueError("review required for matching record")
            if self.db.execute("SELECT 1 FROM queue WHERE id=?",(replacement["id"],)).fetchone():
                raise ValueError("fresh mutation id required")
            self.db.execute("UPDATE queue SET status='quarantined' WHERE status='pending'")
            self._insert(epoch,body)
            self.db.execute("UPDATE queue SET status='superseded' WHERE id=?",(old_id,))

    def continuity_snapshot(self, source_scope, epoch):
        """Owner-side, one read transaction; no payload or identifier in output.

        An already-open queue is required. This neither opens/provisions a
        database nor admits dispatch. A settled queue is not proof of remote
        durability or application-state recovery.
        """
        if self.db.in_transaction:
            raise ValueError("continuity observation requires idle connection")
        if not integer(epoch,1):
            raise ValueError("invalid continuity epoch")
        self.db.execute("BEGIN")
        try:
            self._require_source(source_scope)
            self._validate_existing_schema(self._scope,epoch)
            if self.db.execute("SELECT version,epoch FROM meta WHERE singleton=1").fetchone() != (7,epoch):
                raise ValueError("current continuity epoch required")
            current,ready=self._meta()
            cp_epoch,pos,started,complete=self.db.execute(
                "SELECT epoch,position,started,complete FROM checkpoint WHERE singleton=1").fetchone()
            if current!=epoch or cp_epoch!=epoch:
                raise ValueError("continuity epoch mismatch")
            counts=dict.fromkeys(("pending","conflict","quarantined","acked","superseded"),0)
            total=0
            for status,row_epoch,count in self.db.execute(
                    "SELECT status,epoch,count(*) FROM queue GROUP BY status,epoch LIMIT ?",
                    (MAX_ITEMS+1,)):
                if (status not in counts or not integer(row_epoch,1) or row_epoch>epoch
                        or not integer(count,1) or total+count>MAX_ITEMS
                        or (status in ("pending","conflict") and row_epoch!=epoch)):
                    raise ValueError("invalid continuity inventory")
                counts[status]+=count
                total+=count
            # The status alone is not evidence of a consistent retained receipt.
            # Bound the inventory before reading bodies, then validate the same
            # canonical mutation and receipt invariants as the write path.
            size=self.db.execute(
                "SELECT coalesce(sum(length(CAST(body AS BLOB))),0) FROM queue"
            ).fetchone()[0]
            if not integer(size) or size>MAX_BYTES:
                raise ValueError("invalid continuity inventory size")
            receipt_positions=set()
            for mid,row_epoch,body,status,cursor,revision in self.db.execute(
                    "SELECT id,epoch,body,status,receipt_cursor,receipt_revision FROM queue"):
                try:
                    value=json.loads(body)
                    if type(body) is not str or mutation(value)!=body or value["id"]!=mid:
                        raise ValueError("invalid retained mutation")
                except (ValueError, TypeError, RecursionError):
                    raise ValueError("invalid continuity mutation") from None
                if status=="acked":
                    position=(row_epoch,cursor)
                    if (not receipt_position(cursor,revision)
                            or revision!=value["base"]+1 or position in receipt_positions):
                        raise ValueError("invalid continuity receipt")
                    receipt_positions.add(position)
                elif cursor is not None or revision is not None:
                    raise ValueError("unexpected continuity receipt")
            frozen=self._dispatch_ids(epoch)
            attempt=self.db.execute("SELECT completed FROM dispatch_attempt WHERE singleton=1").fetchone()
            outstanding=0 if frozen is None else len(frozen)
            if counts["conflict"] and outstanding:
                raise ValueError("conflicting continuity state")
            # Frozen work stays uncertain even if a previous dispatcher
            # disappeared or bootstrap is restarted.
            checkpoint_state=("acknowledged" if ready else "awaiting-acknowledgement" if complete
                              else "partial" if started else "bootstrap-required")
            if counts["conflict"] or counts["quarantined"]:
                state="review-required"
            elif outstanding:
                state="receipt-unresolved"
            elif not ready:
                state="bootstrap-required"
            elif counts["pending"]:
                state="local-changes-pending"
            else:
                state="locally-settled"
            return {
                "schema_version":1,"kind":"open-sync-family-continuity",
                "state":state,"epoch":epoch,"checkpoint_state":checkpoint_state,
                "checkpoint_position":pos,"queue_counts":counts,
                "frozen_mutations":outstanding,
                "incomplete_attempt_observed":attempt==(0,),
                "local_queue_settled":state=="locally-settled",
                "synthetic_only":True,"remote_state_verified":False,
                "application_state_verified":False,"backup_verified":False,
                "restore_tested":False,"identity_authenticated":False,
                "consent_verified":False,"dispatch_authorized":False,
                "repair_authorized":False,"production_authorized":False,
                "logical_writes_performed":False,
            }
        finally:
            self.db.execute("ROLLBACK")

    def statuses(self):
        return self.db.execute("SELECT id,epoch,status FROM queue ORDER BY seq").fetchall()
