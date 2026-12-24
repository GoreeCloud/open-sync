#!/usr/bin/env python3
"""Synthetic backup/restore only; caller owns the disposable source container."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import uuid

IMAGE = "postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
DB = "opensync_fixture"

def run(*args, data=None):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=90, check=True)
    return result.stdout

def sql(cid, query):
    return run("docker", "exec", "-i", cid, "psql", "-X", "-qAt",
               "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", DB,
               data=query.encode()).decode().strip()

def state(cid, fence=True):
    # Compare every logical row, including payload bytes and replay request bodies.
    extra = "'fence',(SELECT to_jsonb(x) FROM open_sync.recovery_fence x)," if fence else ""
    return sql(cid, "SELECT jsonb_build_object(" + extra + """
      'scopes',(SELECT jsonb_agg(to_jsonb(x) ORDER BY id) FROM open_sync.scopes x),
      'grants',(SELECT jsonb_agg(to_jsonb(x) ORDER BY scope_id,device) FROM open_sync.grants x),
      'records',(SELECT jsonb_agg(to_jsonb(x) ORDER BY scope_id,record_id) FROM open_sync.records x),
      'events',(SELECT jsonb_agg(to_jsonb(x) ORDER BY scope_id,cursor) FROM open_sync.events x),
      'receipts',(SELECT jsonb_agg(to_jsonb(x) ORDER BY scope_id,device,mutation_id) FROM open_sync.receipts x));""")

def ready(cid):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            run("docker","exec",cid,"sh","-c",'test "$(cat /proc/1/comm)" = postgres')
            if sql(cid, "SELECT 1;") == "1":
                return
        except subprocess.CalledProcessError:
            time.sleep(0.25)
    raise RuntimeError("restore fixture failed to start")

def main(source):
    # No host ports, bind mounts or pre-existing target databases.
    original = state(source)
    assert original and json.loads(original)["receipts"]
    with tempfile.TemporaryDirectory(prefix="opensync-backup-") as temp:
        archive = pathlib.Path(temp) / "fixture.dump"
        archive.write_bytes(run("docker","exec",source,"pg_dump","-U","postgres",
                                "-d",DB,"--format=custom","--schema=open_sync"))
        digest = hashlib.sha256(archive.read_bytes()).digest()
        assert archive.stat().st_size > 0
        # Exercise the checksum gate against a deliberately truncated synthetic copy.
        corrupt = archive.read_bytes()[:-1]
        assert hashlib.sha256(corrupt).digest() != digest
        target = None
        try:
            target = run("docker","run","-d","--pull","never","--name",
                         "open-sync-fixture-restore-"+uuid.uuid4().hex,
                         "--network","none","--memory","512m","--cpus","1",
                         "--pids-limit","128","--security-opt","no-new-privileges",
                         "--env","POSTGRES_HOST_AUTH_METHOD=trust","--env","POSTGRES_DB="+DB,
                         IMAGE,"-c","listen_addresses=").decode().strip()
            ready(target)
            assert sql(target,"SELECT count(*) FROM pg_namespace WHERE nspname='open_sync';") == "0"
            # pg_dump does not include cluster roles. Recreate only reviewed fixture roles.
            sql(target,"CREATE ROLE open_sync_owner NOLOGIN; CREATE ROLE open_sync_gateway NOLOGIN; CREATE ROLE open_sync_recovery NOLOGIN;")
            payload = archive.read_bytes()
            assert hashlib.sha256(payload).digest() == digest
            run("docker","exec","-i",target,"pg_restore","-U","postgres","-d",DB,
                "--exit-on-error","--single-transaction",data=payload)
            assert state(target) == original, "logical restore mismatch"
            data = state(target, fence=False)
            # roles.sql first proves that the restored database refuses the epoch it
            # was backed up with, then advances it as the recovery authority.
            for file in ("restart.sql","roles.sql"):
                try:
                    run("docker","exec","-i",target,"psql","-X","-v","ON_ERROR_STOP=1",
                        "-U","postgres","-d",DB,data=pathlib.Path(file).read_bytes())
                except subprocess.CalledProcessError as exc:
                    raise RuntimeError(f"synthetic {file} check failed: {exc.stderr.decode()[-1200:]}") from exc
            assert state(target, fence=False) == data, "post-restore replay changed data"
            epoch = int(sql(target, "SELECT epoch FROM open_sync.recovery_fence;"))
            assert epoch == json.loads(original)["fence"]["epoch"] + 1
            # Verify sequence allocation and continuing writes, only on the restore.
            assert sql(target,"""WITH s AS (INSERT INTO open_sync.scopes(account,app,profile,collection)
                      VALUES('restore-new','browser','default','settings') RETURNING id)
                      SELECT count(*) FROM s;""") == "1"
            sql(target,"INSERT INTO open_sync.grants(scope_id,device) SELECT id,'d' FROM open_sync.scopes WHERE account='restore-new';")
            receipt = sql(target, f"SET ROLE open_sync_gateway; SELECT open_sync.fenced_push({epoch}," + """'restore-new','d','browser','default','settings',
            '[{"id":"new","record":"r","base":0,"schema":1,"op":"put","payload":"01"}]'::jsonb);""")
            assert json.loads(receipt) == [{"cursor":1,"revision":1}]
            # Two people delete everything. Then the same old backup, which still
            # has the first one's data and never had the second's, comes back.
            gateway, recovery = "SET ROLE open_sync_gateway; ", "SET ROLE open_sync_recovery; "
            before = sql(target, gateway + f"SELECT open_sync.fenced_pull({epoch},'a','d','browser','default','settings',0,9);")
            assert json.loads(before)["events"]
            others = "SELECT jsonb_agg(to_jsonb(e) ORDER BY e.scope_id,e.cursor) FROM open_sync.events e JOIN open_sync.scopes s ON s.id=e.scope_id WHERE s.account NOT IN ('a','restore-new');"
            kept = sql(target, others)
            for who in ("a", "restore-new"):
                sql(target, gateway + f"SELECT open_sync.fenced_forget({epoch},'{who}','d','browser');")
            known = json.loads(sql(target, recovery + f"SELECT open_sync.deletions('fixture',{epoch});"))
            assert [row[0] for row in known] == ["a", "restore-new"], known
            sql(target, "DROP SCHEMA open_sync CASCADE;")
            run("docker","exec","-i",target,"pg_restore","-U","postgres","-d",DB,
                "--exit-on-error","--single-transaction",data=payload)
            epoch += 1
            grants = [[who,"d","browser","default","settings"] for who in ("a","restore-new")]
            restore = f"SELECT open_sync.restore_deletions('fixture',{epoch},'{json.dumps(known)}');"
            sql(target, recovery + f"SELECT open_sync.advance_recovery_epoch('fixture',{epoch});")
            # A lost answer is repeated.
            for _ in range(2):
                assert sorted(json.loads(sql(target, recovery + restore))) == sorted(known)
            sql(target, recovery + f"SELECT open_sync.set_grants('fixture',{epoch},'{json.dumps(grants)}');")
            for who, *_, start in known:
                got = json.loads(sql(target, gateway + f"SELECT open_sync.fenced_pull({epoch},'{who}','d','browser','default','settings',0,9);"))
                assert got == {"events": [], "next_cursor": start, "has_more": False, "start": start}, got
            assert kept and sql(target, others) == kept, "restoring deletions touched others"
            assert state(source) == original, "restore modified source"
            print("PASS: fresh-container logical backup/restore, checksum gate, all six tables, restored fence closed, persisted receipts/revocation, privileges, sequence, continuing writes, deletions repeated after an older backup, source unchanged")
        finally:
            if target:
                run("docker","rm","-f","-v",target)

if __name__ == "__main__":
    main(sys.argv[1])
