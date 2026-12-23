#!/usr/bin/env python3
"""Deterministic multi-connection tests; only called by disposable container harness."""
import json
import subprocess
import sys
import time

cid = sys.argv[1]
BASE = ["docker", "exec", "-i", cid, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
        "-U", "postgres", "-d", "opensync_fixture"]
TIMEOUT = 20

def sql(query):
    p = subprocess.run(BASE, input=query, text=True, capture_output=True, timeout=TIMEOUT)
    if p.returncode:
        raise AssertionError("fixture administration failed: " + p.stderr[-1000:])
    return p.stdout.strip()

def mutation(mid, record, base, payload):
    return json.dumps([{"id": mid, "record": record, "base": base, "schema": 1,
                        "op": "put", "payload": payload}], separators=(",", ":"))

EPOCH = 0

def push(device, body, epoch=None):
    # All parameters are fixed synthetic literals constructed here, not user input.
    return f"SELECT open_sync.fenced_push({epoch or EPOCH},'race','{device}','browser','default','settings','{body}'::jsonb);"

def launch(query, name, role="open_sync_gateway"):
    p = subprocess.Popen(BASE, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    p.stdin.write("\\set VERBOSITY verbose\nSET application_name='" + name + "';\n"
                  "SET statement_timeout='15s';\nSET ROLE " + role + ";\n" + query + "\n")
    p.stdin.flush()
    return p

def wait_locked(name, proc):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError("second session exited before waiting for lock")
        if sql("SELECT count(*) FROM pg_stat_activity WHERE application_name='" + name
               + "' AND wait_event_type='Lock';") == "1":
            return
        time.sleep(0.1)
    raise AssertionError("second session never observed waiting for a database lock")

def finish(p, more="", expect=None):
    if more:
        p.stdin.write(more + "\n")
        p.stdin.flush()
    out, err = p.communicate(timeout=TIMEOUT)
    if expect is None:
        assert p.returncode == 0, err[-1000:]
    else:
        assert p.returncode != 0 and expect in err, (p.returncode, err[-1000:])
    return out.strip()

def race(first, second, name, expected, first_commit="COMMIT;"):
    a = b = None
    try:
        a = launch("BEGIN;\n" + first + "\nSELECT 'held';", name + "-a")
        # Wait for marker after first mutation executes, while transaction stays open.
        # stdout line is bounded by statement timeout, and outer harness is time-limited.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            # Use server-side state rather than buffered stdout availability.
            if sql("SELECT count(*) FROM pg_stat_activity WHERE application_name='" + name
                   + "-a' AND state='idle in transaction';") == "1":
                break
            if a.poll() is not None:
                raise AssertionError("first session exited")
            time.sleep(0.1)
        else:
            raise AssertionError("first session did not hold transaction")
        b = launch(second + "\n\\q", name + "-b")
        wait_locked(name + "-b", b)
        left = finish(a, first_commit + "\n\\q")
        right = finish(b, expect=expected)
        return left, right
    finally:
        for p in (a, b):
            if p is not None and p.poll() is None:
                p.kill()
                p.communicate(timeout=5)

def fence_race():
    """An admitted write finishes first; a later one from that epoch never starts."""
    old, new = EPOCH, EPOCH + 1
    held = advance = late = None
    try:
        held = launch("BEGIN;\n" + push("d1", mutation("f1", "r", 3, "07"), old), "fence-held")
        deadline = time.monotonic() + 10
        while sql("SELECT count(*) FROM pg_stat_activity WHERE application_name='fence-held'"
                  " AND state='idle in transaction';") != "1":
            assert held.poll() is None and time.monotonic() < deadline, "writer did not hold"
            time.sleep(0.1)
        advance = launch(f"SELECT open_sync.advance_recovery_epoch('fixture',{new});\n\\q",
                         "fence-advance", "open_sync_recovery")
        wait_locked("fence-advance", advance)
        # Without a fair lock this could keep overtaking the waiting authority.
        late = launch(push("d1", mutation("f2", "r", 4, "08"), old) + "\n\\q", "fence-late")
        wait_locked("fence-late", late)
        first = finish(held, "COMMIT;\n\\q")
        assert json.loads(first.splitlines()[0]) == [{"cursor": 4, "revision": 4}]
        assert finish(advance) == str(new)
        finish(late, expect="GC003")
    finally:
        for p in (held, advance, late):
            if p is not None and p.poll() is None:
                p.kill()
                p.communicate(timeout=5)
    assert sql("SELECT cursor FROM open_sync.scopes WHERE account='race';") == "4"
    # Advanced but not yet granted: the new epoch admits nobody either.
    finish(launch(push("d1", mutation("f1", "r", 3, "07"), new) + "\n\\q", "fence-early"), expect="GC003")
    sql("UPDATE open_sync.recovery_fence SET grants_epoch=epoch;")
    # Exact replay of a committed write is refused at the old epoch, kept at the new.
    replay = mutation("f1", "r", 3, "07")
    finish(launch(push("d1", replay, old) + "\n\\q", "fence-old"), expect="GC003")
    out = finish(launch(push("d1", replay, new) + "\n\\q", "fence-new"))
    assert json.loads(out) == [{"cursor": 4, "revision": 4}]

def main():
    global EPOCH
    EPOCH = int(sql("SELECT epoch FROM open_sync.recovery_fence;"))
    assert EPOCH > 0
    sql("""INSERT INTO open_sync.scopes(account,app,profile,collection)
           VALUES('race','browser','default','settings');
           INSERT INTO open_sync.grants(scope_id,device)
           SELECT id,'d1' FROM open_sync.scopes WHERE account='race';
           INSERT INTO open_sync.grants(scope_id,device)
           SELECT id,'d2' FROM open_sync.scopes WHERE account='race';""")
    # Same record/base, different device: one accepted and one conflicts.
    race(push("d1", mutation("m1", "r", 0, "01")),
         push("d2", mutation("m2", "r", 0, "02")), "conflict", "GC001")
    assert sql("SELECT cursor FROM open_sync.scopes WHERE account='race';") == "1"
    # Same device and exact mutation: concurrent retry returns the same durable receipt.
    query = push("d1", mutation("m3", "r", 1, "03"))
    a, b = race(query, query, "retry", None)
    assert json.loads(a.splitlines()[0]) == json.loads(b) == [{"cursor": 2, "revision": 2}]
    # First transaction rolls back; waiting writer succeeds without phantom receipt.
    a, b = race(push("d1", mutation("m4", "r", 2, "04")),
                push("d2", mutation("m5", "r", 2, "05")), "rollback", None, "ROLLBACK;")
    assert json.loads(b) == [{"cursor": 3, "revision": 3}]
    assert sql("SELECT count(*) FROM open_sync.receipts WHERE mutation_id='m4';") == "0"
    assert sql("SELECT count(*) FROM open_sync.events e JOIN open_sync.scopes s ON s.id=e.scope_id WHERE s.account='race';") == "1"
    assert sql("SELECT cursor FROM open_sync.scopes WHERE account='race';") == "3"
    # Revocation committed before a waiting push: lock grant row explicitly.
    admin = contender = None
    try:
        admin = subprocess.Popen(BASE, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        admin.stdin.write("SET application_name='revoke-a'; BEGIN; UPDATE open_sync.grants SET active=false WHERE device='d2' AND scope_id=(SELECT id FROM open_sync.scopes WHERE account='race');\n")
        admin.stdin.flush()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if sql("SELECT count(*) FROM pg_stat_activity WHERE application_name='revoke-a' AND state='idle in transaction';") == "1":
                break
            if admin.poll() is not None:
                raise AssertionError("revocation session exited")
            time.sleep(0.1)
        else:
            raise AssertionError("revocation did not acquire grant lock")
        contender = launch(push("d2", mutation("m6", "r", 3, "06")) + "\n\\q", "revoke-b")
        wait_locked("revoke-b", contender)
        finish(admin, "COMMIT;\n\\q")
        finish(contender, expect="42501")
    finally:
        for p in (admin, contender):
            if p is not None and p.poll() is None:
                p.kill()
                p.communicate(timeout=5)
    assert sql("SELECT cursor FROM open_sync.scopes WHERE account='race';") == "3"
    fence_race()
    print("PASS: observed lock contention, stale writer, concurrent exact retry, rollback handoff, revocation race, recovery fence race")

if __name__ == "__main__":
    main()
