//! Disposable PostgreSQL contract tests. Run only through ../test.sh, which
//! creates and removes the isolated container these tests stop and pause.
use open_sync_core::gateway::StorageBackend;
use open_sync_core::{Collection, Error, Mutation, Operation, Principal, Receipt, MAX_PAYLOAD};
use open_sync_postgres::{
    AdmissionError, Config, FenceError, FenceStatus, PostgresBackend, RecoveryFence,
};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const DB: &str = "opensync_fixture";
const LOGIN: &str = "open_sync_native";
const RECOVERY_LOGIN: &str = "open_sync_recoverer";
const INSTANCE: &str = "fixture-instance";
// Tests share one server, and some of them stop it.
static SERVER: Mutex<()> = Mutex::new(());

struct Fixture {
    cid: String,
    socket: PathBuf,
    _lock: MutexGuard<'static, ()>,
}
impl Fixture {
    fn new() -> Self {
        let lock = SERVER.lock().unwrap_or_else(|e| e.into_inner());
        let cid = std::env::var("OPEN_SYNC_NATIVE_CID").expect("run through test.sh");
        assert!(cid.len() == 64 && cid.bytes().all(|b| b.is_ascii_hexdigit()));
        let name = docker(&["inspect", "-f", "{{.Name}}", &cid]);
        assert!(name.starts_with("/open-sync-fixture-"), "not a fixture");
        let fixture = Self {
            cid,
            socket: std::env::var_os("OPEN_SYNC_NATIVE_SOCKET")
                .expect("run through test.sh")
                .into(),
            _lock: lock,
        };
        fixture.sql(
            "UPDATE open_sync.recovery_fence SET epoch=0,grants_epoch=0,origin=NULL,instance=NULL;",
        );
        fixture.advance(1);
        fixture
    }
    fn advance_sql(epoch: u64) -> String {
        format!("SET ROLE open_sync_recovery; SELECT open_sync.advance_recovery_epoch('{INSTANCE}',{epoch});")
    }
    /// Acts as the separate recovery authority. Grants are written directly by
    /// these tests, so the epoch is marked as granted without changing them.
    fn advance(&self, epoch: u64) {
        assert_eq!(self.sql(&Self::advance_sql(epoch)), epoch.to_string());
        self.keep_grants();
    }
    fn keep_grants(&self) {
        self.sql("UPDATE open_sync.recovery_fence SET grants_epoch=epoch;");
    }
    fn config(&self, login: &str, deadline: u64) -> Config {
        Config::new(&self.socket, 5432, DB, login, Duration::from_secs(deadline)).unwrap()
    }
    fn backend(&self) -> PostgresBackend {
        self.bound(10, 1)
    }
    fn bound(&self, deadline: u64, epoch: u64) -> PostgresBackend {
        let mut b = PostgresBackend::connect(self.config(LOGIN, deadline)).unwrap();
        b.bind_epoch(INSTANCE, epoch).unwrap();
        b
    }
    fn psql(&self) -> Child {
        Command::new("docker")
            .args(["exec", "-i", &self.cid, "psql", "-X", "-qAt"])
            .args(["-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", DB])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    }
    fn sql(&self, query: &str) -> String {
        let mut child = self.psql();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(query.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "fixture SQL failed");
        String::from_utf8(out.stdout).unwrap().trim().into()
    }
    /// A fresh synthetic account whose devices d1 and d2 are both granted.
    fn account(&self, name: &str) -> (Principal, Principal, Collection) {
        self.sql(&format!(
            "INSERT INTO open_sync.scopes(account,app,profile,collection)
             VALUES ('{name}','browser','default','settings');
             INSERT INTO open_sync.grants(scope_id,device) SELECT id,d FROM open_sync.scopes
             CROSS JOIN (VALUES ('d1'),('d2')) AS v(d) WHERE account='{name}';"
        ));
        let c = Collection {
            app: "browser".into(),
            profile: "default".into(),
            name: "settings".into(),
        };
        let p = |d| Principal::synthetic(name, d, vec![c.clone()]).unwrap();
        (p("d1"), p("d2"), c.clone())
    }
    fn events(&self, name: &str) -> String {
        self.sql(&format!(
            "SELECT count(*) FROM open_sync.events e JOIN open_sync.scopes s
             ON s.id=e.scope_id WHERE s.account='{name}';"
        ))
    }
    /// Keep an account's scope row locked until the returned input is released.
    fn hold_scope(&self, name: &str) -> (Child, ChildStdin) {
        let mut holder = self.psql();
        let mut input = holder.stdin.take().unwrap();
        writeln!(
            input,
            "BEGIN; SELECT id FROM open_sync.scopes WHERE account='{name}' FOR UPDATE;"
        )
        .unwrap();
        self.wait_for("state='idle in transaction'");
        (holder, input)
    }
    fn wait_for(&self, condition: &str) {
        let limit = Instant::now() + Duration::from_secs(10);
        while self.sql(&format!(
            "SELECT count(*) FROM pg_stat_activity WHERE {condition};"
        )) != "1"
        {
            assert!(Instant::now() < limit, "never observed: {condition}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn start(&self) {
        docker(&["start", &self.cid]);
        let limit = Instant::now() + Duration::from_secs(30);
        while Instant::now() < limit {
            let ready = Command::new("docker")
                .args(["exec", &self.cid, "psql", "-X", "-U", "postgres", "-d", DB])
                .args(["-qAtc", "SELECT 1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success();
            if ready {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("fixture did not restart");
    }
}
fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().unwrap();
    assert!(out.status.success(), "docker {} failed", args[0]);
    String::from_utf8(out.stdout).unwrap().trim().into()
}
fn m(id: &str, record: &str, base: u64, op: Operation) -> Mutation {
    Mutation {
        id: id.into(),
        record: record.into(),
        base_revision: base,
        schema_version: 1,
        operation: op,
    }
}
fn put(id: &str, base: u64, byte: u8) -> Mutation {
    m(id, "r", base, Operation::Put(vec![byte]))
}
fn receipt(cursor: u64, revision: u64) -> Receipt {
    Receipt { cursor, revision }
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn commits_replays_conflicts_and_pages_match_the_contract() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-contract");
    let mut b = f.backend();
    let empty = b.pull(&p, &c, 0, 100).unwrap();
    assert!(empty.events.is_empty() && !empty.has_more && empty.next_cursor == 0);

    let first = [put("one", 0, 1)];
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 9)]),
        Err(Error::ReplayMismatch)
    );
    // The second mutation fails, so the first must not survive either.
    assert_eq!(
        b.push(&p, &c, &[put("two", 1, 2), put("three", 1, 3)]),
        Err(Error::Conflict {
            mutation_id: "three".into(),
            record: "r".into(),
            current_revision: 2,
            committed_revision: 1,
        })
    );
    assert_eq!(f.events("native-contract"), "1");
    // An expected refusal must leave the same session usable.
    let more = [
        put("two", 1, 2),
        m("four", "r", 2, Operation::Delete),
        m("five", "other", 0, Operation::Put(vec![7; 3])),
    ];
    assert_eq!(
        b.push(&q, &c, &more).unwrap(),
        vec![receipt(2, 2), receipt(3, 3), receipt(4, 1)]
    );
    // Positions 1 and 2 held versions of the record that is now deleted.
    assert_eq!(f.events("native-contract"), "2");
    let page = b.pull(&p, &c, 1, 1).unwrap();
    assert!(page.has_more && page.next_cursor == 3 && page.events.len() == 1);
    assert_eq!(page.events[0].operation, Operation::Delete);
    assert_eq!(b.pull(&p, &c, 0, 1).unwrap(), page);
    let last = b.pull(&p, &c, 3, 2).unwrap();
    assert!(!last.has_more && last.next_cursor == 4);
    assert_eq!(last.events[0].operation, Operation::Put(vec![7; 3]));
    assert_eq!(b.pull(&p, &c, 5, 1), Err(Error::InvalidCursor));
    assert_eq!(b.pull(&p, &c, 0, 101), Err(Error::Invalid));
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn largest_batch_and_page_round_trip() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-largest");
    let mut b = f.backend();
    let batch: Vec<_> = (0..32u8)
        .map(|i| {
            m(
                &format!("m{i}"),
                &format!("r{i}"),
                0,
                Operation::Put(vec![i; MAX_PAYLOAD]),
            )
        })
        .collect();
    let receipts = b.push(&p, &c, &batch).unwrap();
    assert_eq!(receipts.last(), Some(&receipt(32, 1)));
    let page = b.pull(&p, &c, 0, 100).unwrap();
    assert!(page.events.len() == 32 && !page.has_more);
    for (event, sent) in page.events.iter().zip(&batch) {
        assert_eq!(event.operation, sent.operation);
    }
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn grants_and_scopes_are_enforced_by_the_database() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-grants");
    let mut b = f.backend();
    b.push(&p, &c, &[put("one", 0, 1)]).unwrap();
    // The gateway may be stale or wrong; the database must still refuse.
    let ghost = Principal::synthetic("native-grants", "d3", vec![c.clone()]).unwrap();
    assert_eq!(b.push(&ghost, &c, &[put("x", 1, 1)]), Err(Error::Denied));
    assert_eq!(b.pull(&ghost, &c, 0, 1), Err(Error::Denied));
    let other = Collection {
        name: "bookmarks".into(),
        ..c.clone()
    };
    assert_eq!(b.pull(&p, &other, 0, 1), Err(Error::Denied));
    f.sql(
        "UPDATE open_sync.grants SET active=false WHERE device='d1' AND scope_id=
         (SELECT id FROM open_sync.scopes WHERE account='native-grants');",
    );
    assert_eq!(b.push(&p, &c, &[put("one", 0, 1)]), Err(Error::Denied));
    assert_eq!(b.pull(&p, &c, 0, 1), Err(Error::Denied));
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn over_privileged_or_unknown_logins_are_refused() {
    let f = Fixture::new();
    f.sql(
        "CREATE ROLE native_owner LOGIN NOINHERIT;
         GRANT open_sync_gateway, open_sync_owner TO native_owner;
         CREATE ROLE native_admin LOGIN NOINHERIT CREATEROLE;
         GRANT open_sync_gateway TO native_admin;
         CREATE ROLE native_recovery LOGIN NOINHERIT;
         GRANT open_sync_gateway, open_sync_recovery TO native_recovery;
         CREATE ROLE native_stranger LOGIN;",
    );
    let refused = |login| PostgresBackend::connect(f.config(login, 10)).err();
    for login in [
        "postgres",
        "native_owner",
        "native_admin",
        "native_recovery",
    ] {
        assert_eq!(refused(login), Some(AdmissionError::PrivilegedLogin));
    }
    // No gateway membership: SET ROLE itself is refused.
    assert_eq!(
        refused("native_stranger"),
        Some(AdmissionError::UnqualifiedServer)
    );
    assert_eq!(refused("native_absent"), Some(AdmissionError::Unavailable));
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn concurrent_writers_commit_exactly_one_revision() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-race");
    let barrier = Arc::new(Barrier::new(2));
    let writers: Vec<_> = [(p, "left"), (q, "right")]
        .into_iter()
        .map(|(who, id)| {
            let (mut b, c, gate) = (f.backend(), c.clone(), barrier.clone());
            std::thread::spawn(move || {
                gate.wait();
                b.push(&who, &c, &[put(id, 0, 1)])
            })
        })
        .collect();
    let results: Vec<_> = writers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(|r| matches!(
        r,
        Err(Error::Conflict {
            current_revision: 1,
            committed_revision: 1,
            ..
        })
    )));
    assert_eq!(f.events("native-race"), "1");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn terminated_idle_session_is_replaced_and_requalified() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-terminated");
    let mut b = f.backend();
    let batch = [put("one", 0, 1)];
    b.push(&p, &c, &batch).unwrap();
    assert_eq!(
        f.sql(&format!(
            "SELECT bool_and(pg_terminate_backend(pid)) FROM pg_stat_activity
             WHERE usename='{LOGIN}';"
        )),
        "t"
    );
    // Nothing was in flight, so the replacement session is not an uncertainty.
    assert_eq!(b.push(&p, &c, &batch).unwrap(), vec![receipt(1, 1)]);
    // A session that lost its qualification must not be re-admitted.
    f.sql(&format!(
        "ALTER ROLE {LOGIN} CREATEDB; SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity WHERE usename='{LOGIN}';"
    ));
    for _ in 0..2 {
        assert_eq!(b.pull(&p, &c, 0, 1), Err(Error::BackendUncertain));
    }
    f.sql(&format!("ALTER ROLE {LOGIN} NOCREATEDB;"));
    assert_eq!(b.pull(&p, &c, 0, 1).unwrap().next_cursor, 1);
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn server_crash_is_uncertain_and_exact_retry_is_idempotent() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-crash");
    let mut b = f.backend();
    let first = [put("one", 0, 1)];
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    docker(&["kill", "--signal", "KILL", &f.cid]);
    let second = [put("two", 1, 2)];
    for _ in 0..2 {
        assert_eq!(b.push(&p, &c, &second), Err(Error::BackendUncertain));
    }
    f.start();
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(b.push(&p, &c, &second).unwrap(), vec![receipt(2, 2)]);
    assert_eq!(f.events("native-crash"), "1");
    assert_eq!(b.pull(&p, &c, 0, 2).unwrap().events[0].revision, 2);
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn replacing_a_record_never_fills_up_and_an_absent_device_catches_up() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-forget");
    let mut b = f.backend();
    let batch = |n: u64| -> Vec<_> {
        (n * 32..n * 32 + 32)
            .map(|i| put(&format!("m{i}"), i, i as u8))
            .collect()
    };
    let gone = |id, base, op| m(id, "gone", base, op);
    b.push(&q, &c, &[gone("a", 0, Operation::Put(vec![1]))])
        .unwrap();
    b.push(&q, &c, &[gone("b", 1, Operation::Delete)]).unwrap();
    for n in 0..66 {
        let last = b.push(&p, &c, &batch(n)).unwrap();
        assert_eq!(last[31], receipt(n * 32 + 34, n * 32 + 32));
        // The whole last batch can be retried, whatever has been replaced since.
        assert_eq!(b.push(&p, &c, &batch(n)).unwrap(), last);
    }
    assert_eq!(f.events("native-forget"), "2");
    assert_eq!(
        b.push(&p, &c, &batch(0)),
        Err(Error::Conflict {
            mutation_id: "m0".into(),
            record: "r".into(),
            current_revision: 2112,
            committed_revision: 2112,
        })
    );
    let page = b.pull(&q, &c, 1, 100).unwrap();
    assert!(!page.has_more && page.next_cursor == 2114 && page.events.len() == 2);
    assert_eq!(page.events[0].operation, Operation::Delete);
    assert_eq!(page.events[1].revision, 2112);
    // The other device's only receipts are far older and still there.
    let kept = b.push(&q, &c, &[gone("b", 1, Operation::Delete)]);
    assert_eq!(kept.unwrap(), vec![receipt(2, 2)]);
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn a_deletion_is_whole_repeatable_and_survives_an_older_database() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-gone");
    let (other, _, _) = f.account("native-stays");
    let mut b = f.backend();
    for who in [&p, &other] {
        b.push(who, &c, &[put("one", 0, 1), put("two", 1, 2)])
            .unwrap();
    }
    let elsewhere = Collection {
        app: "keyboard".into(),
        ..c.clone()
    };
    let narrow = Principal::synthetic("native-gone", "d1", vec![elsewhere]).unwrap();
    assert_eq!(b.forget(&narrow, "browser"), Err(Error::Denied));
    // Granted here, but not in the database.
    let ghost = Principal::synthetic("native-gone", "d9", vec![c.clone()]).unwrap();
    assert_eq!(b.forget(&ghost, "browser"), Err(Error::Denied));
    assert_eq!(b.pull(&p, &c, 0, 9).unwrap().events.len(), 1);
    for _ in 0..2 {
        b.forget(&q, "browser").unwrap();
        let empty = b.pull(&p, &c, 0, 9).unwrap();
        assert!(empty.events.is_empty() && !empty.has_more);
        assert_eq!((empty.start, empty.next_cursor), (3, 3));
    }
    assert_eq!(b.pull(&p, &c, 2, 9), Err(Error::InvalidCursor));
    assert_eq!(b.pull(&other, &c, 0, 9).unwrap().events.len(), 1);

    let gone = |account: &str, start| {
        (
            account.to_owned(),
            "browser".to_owned(),
            "default".to_owned(),
            "settings".to_owned(),
            start,
        )
    };
    let mut fence = RecoveryFence::connect(f.config(RECOVERY_LOGIN, 5)).unwrap();
    let mine = |rows: Vec<open_sync_postgres::Deletion>| -> Vec<_> {
        rows.into_iter()
            .filter(|row| ["native-gone", "native-new"].contains(&row.0.as_str()))
            .collect()
    };
    let listed = mine(fence.deletions(INSTANCE, 1).unwrap());
    assert_eq!(listed, [gone("native-gone", 3)]);
    // Only a closed epoch takes deletions back, and only its own.
    let known = [gone("native-gone", 7), gone("native-new", 4)];
    let refused = Err(FenceError::Refused);
    assert_eq!(fence.restore_deletions(INSTANCE, 1, &known), refused);
    assert_eq!(fence.deletions(INSTANCE, 2), refused);
    let foreign = fence.deletions("another", 1);
    assert_eq!(foreign, Err(FenceError::WrongInstance));
    fence.advance(INSTANCE, 2).unwrap();
    let bad = [gone("not valid", 7)];
    let invalid = Err(FenceError::Invalid);
    assert_eq!(fence.restore_deletions(INSTANCE, 2, &bad), invalid);
    for _ in 0..2 {
        let all = fence.restore_deletions(INSTANCE, 2, &known).unwrap();
        assert_eq!(mine(all), known);
    }
    f.keep_grants();
    assert_eq!(b.forget(&p, "browser"), Err(Error::StaleEpoch));
    let mut b = f.bound(10, 2);
    assert_eq!(b.pull(&p, &c, 0, 9).unwrap().start, 7);
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 1)]).unwrap(),
        vec![receipt(8, 1)]
    );
    // Without any device, and only this account's application.
    f.sql(
        "UPDATE open_sync.grants g SET active=false FROM open_sync.scopes s
           WHERE s.id=g.scope_id AND s.account='native-gone';",
    );
    assert_eq!(b.holds("native-gone", "keyboard"), Ok(false));
    assert_eq!(b.holds("native-gone", "browser"), Ok(true));
    for _ in 0..2 {
        b.expire("native-gone", "browser").unwrap();
        assert_eq!(b.holds("native-gone", "browser"), Ok(false));
    }
    assert_eq!(b.expire("not valid", "browser"), Err(Error::Denied));
    assert_eq!(f.events("native-gone"), "0");
    assert_eq!(b.holds("native-stays", "browser"), Ok(true));
    assert_eq!(b.pull(&other, &c, 0, 9).unwrap().events.len(), 1);
    f.sql("DELETE FROM open_sync.scopes WHERE account='native-new';");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn a_deletion_and_writes_at_the_same_time_leave_a_whole_collection() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-rush");
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut b = f.backend();
            start.wait();
            for n in 0..60 {
                let id = format!("m{n}");
                let record = format!("r{n}");
                let change = m(&id, &record, 0, Operation::Put(vec![1]));
                b.push(&p, &c, &[change]).unwrap();
            }
        });
        let mut b = f.backend();
        start.wait();
        for _ in 0..20 {
            b.forget(&q, "browser").unwrap();
            // Whatever is there adds up from the start of the collection.
            let page = b.pull(&q, &c, 0, 100).unwrap();
            let changes: u64 = page.events.iter().map(|e| e.revision).sum();
            assert_eq!(changes, page.next_cursor - page.start);
        }
    });
    let mut b = f.backend();
    b.forget(&q, "browser").unwrap();
    assert_eq!(f.events("native-rush"), "0");
    assert!(b.pull(&q, &c, 0, 100).unwrap().start >= 61);
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn frozen_server_hits_one_overall_deadline() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-frozen");
    let mut b = f.bound(2, 1);
    let batch = [put("one", 0, 1)];
    docker(&["pause", &f.cid]);
    let started = Instant::now();
    let outcome = b.push(&p, &c, &batch);
    let elapsed = started.elapsed();
    docker(&["unpause", &f.cid]);
    assert_eq!(outcome, Err(Error::BackendUncertain));
    assert!(elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(4));
    assert_eq!(b.push(&p, &c, &batch).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(f.events("native-frozen"), "1");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn commit_after_the_deadline_is_resolved_by_exact_retry() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-blocked");
    let mut b = f.bound(2, 1);
    let (mut holder, mut input) = f.hold_scope("native-blocked");
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 1)]),
        Err(Error::BackendUncertain)
    );
    assert_eq!(f.events("native-blocked"), "0");
    // The server is still executing the abandoned request. Releasing the lock
    // before its own later timeout lets it commit although the client gave up.
    input.write_all(b"ROLLBACK;\n").unwrap();
    drop(input);
    assert!(holder.wait().unwrap().success());
    let limit = Instant::now() + Duration::from_secs(5);
    while f.events("native-blocked") != "1" {
        assert!(Instant::now() < limit, "abandoned request did not commit");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 1)]).unwrap(),
        vec![receipt(1, 1)]
    );
    assert_eq!(f.events("native-blocked"), "1");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn superseded_backend_cannot_read_write_or_rebind() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-fence");
    let one = [put("one", 0, 1)];
    // Connected is not enough: an unbound backend has no epoch to present.
    let mut unbound = PostgresBackend::connect(f.config(LOGIN, 10)).unwrap();
    assert_eq!(unbound.push(&p, &c, &one), Err(Error::StaleEpoch));
    assert_eq!(unbound.pull(&p, &c, 0, 1), Err(Error::StaleEpoch));
    for wrong in [0, 2] {
        assert_eq!(unbound.bind_epoch(INSTANCE, wrong), Err(Error::StaleEpoch));
    }
    assert_eq!(unbound.bind_epoch(INSTANCE, u64::MAX), Err(Error::Invalid));

    let mut old = f.backend();
    assert_eq!(old.push(&p, &c, &one).unwrap(), vec![receipt(1, 1)]);
    f.advance(2);
    let mut new = f.bound(10, 2);
    // Reads, new writes and harmless replays are all refused.
    assert_eq!(old.pull(&p, &c, 0, 1), Err(Error::StaleEpoch));
    assert_eq!(
        old.push(&p, &c, &[put("two", 1, 2)]),
        Err(Error::StaleEpoch)
    );
    assert_eq!(old.push(&p, &c, &one), Err(Error::StaleEpoch));
    assert_eq!(new.push(&p, &c, &one).unwrap(), vec![receipt(1, 1)]);
    // Neither reconnection nor a database crash forgets the fence.
    docker(&["kill", "--signal", "KILL", &f.cid]);
    f.start();
    assert_eq!(old.push(&p, &c, &one), Err(Error::StaleEpoch));
    assert_eq!(new.pull(&p, &c, 0, 1).unwrap().next_cursor, 1);
    // A failed rebind leaves the backend unbound rather than at its old epoch.
    assert_eq!(new.bind_epoch(INSTANCE, 1), Err(Error::StaleEpoch));
    assert_eq!(new.pull(&p, &c, 0, 1), Err(Error::StaleEpoch));
    assert_eq!(f.events("native-fence"), "1");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn advancing_the_fence_settles_abandoned_writes_first() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-settle");
    let mut old = f.bound(2, 1);
    let (mut holder, mut input) = f.hold_scope("native-settle");
    let batch = [put("one", 0, 1)];
    assert_eq!(old.push(&p, &c, &batch), Err(Error::BackendUncertain));
    // The client gave up, but the server may still be running that write.
    let mut authority = f.psql();
    authority
        .stdin
        .take()
        .unwrap()
        .write_all(Fixture::advance_sql(2).as_bytes())
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    input.write_all(b"ROLLBACK;\n").unwrap();
    drop(input);
    assert!(holder.wait().unwrap().success());
    let out = authority.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "2");
    // It either committed before the fence moved or never will.
    let settled = f.events("native-settle");
    assert_eq!(old.push(&p, &c, &batch), Err(Error::StaleEpoch));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(f.events("native-settle"), settled);
    f.keep_grants();
    // The new owner resolves the uncertainty with the exact original request.
    let mut new = f.bound(10, 2);
    assert_eq!(new.push(&p, &c, &batch).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(f.events("native-settle"), "1");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn recovery_client_only_moves_its_own_instance_forward() {
    let f = Fixture::new();
    f.sql("UPDATE open_sync.recovery_fence SET epoch=0,grants_epoch=0,origin=NULL,instance=NULL;");
    let mut fence = RecoveryFence::connect(f.config(RECOVERY_LOGIN, 10)).unwrap();
    let state = |instance: Option<&str>, epoch, open_here| FenceStatus {
        instance: instance.map(Into::into),
        epoch,
        open_here,
        granted: false,
    };
    assert_eq!(fence.status(), Ok(state(None, 0, false)));
    for (instance, epoch) in [(INSTANCE, 0), (INSTANCE, u64::MAX), ("a b", 1), ("", 1)] {
        assert_eq!(fence.advance(instance, epoch), Err(FenceError::Invalid));
    }
    let open = state(Some(INSTANCE), 5, true);
    assert_eq!(fence.advance(INSTANCE, 5), Ok(open.clone()));
    assert_eq!(fence.advance(INSTANCE, 5), Ok(open.clone()));
    assert_eq!(fence.advance(INSTANCE, 4), Err(FenceError::Refused));
    assert_eq!(fence.advance("another", 6), Err(FenceError::WrongInstance));
    assert_eq!(fence.status(), Ok(open));
    // Matching numbers do not admit another instance's gateway.
    let mut foreign = PostgresBackend::connect(f.config(LOGIN, 10)).unwrap();
    assert_eq!(foreign.bind_epoch("another", 5), Err(Error::Denied));
    assert_eq!(foreign.bind_epoch(INSTANCE, 5), Err(Error::StaleEpoch));
    // A logical restore keeps the row but not the database it was opened on.
    f.sql("UPDATE open_sync.recovery_fence SET origin='elsewhere/1';");
    assert_eq!(fence.status(), Ok(state(Some(INSTANCE), 5, false)));
    assert_eq!(fence.advance(INSTANCE, 5), Err(FenceError::Refused));
    assert!(fence.advance(INSTANCE, 6).unwrap().open_here);
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn gateway_and_recovery_logins_are_not_interchangeable() {
    let f = Fixture::new();
    let fence = |login| RecoveryFence::connect(f.config(login, 10)).err();
    assert_eq!(fence("postgres"), Some(AdmissionError::PrivilegedLogin));
    assert_eq!(fence(LOGIN), Some(AdmissionError::UnqualifiedServer));
    assert_eq!(
        PostgresBackend::connect(f.config(RECOVERY_LOGIN, 10)).err(),
        Some(AdmissionError::UnqualifiedServer)
    );
    f.sql(
        "CREATE ROLE native_both LOGIN NOINHERIT;
         GRANT open_sync_gateway, open_sync_recovery TO native_both;",
    );
    assert_eq!(fence("native_both"), Some(AdmissionError::PrivilegedLogin));
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn blocked_advance_is_uncertain_and_safe_to_repeat() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-advance");
    let mut fence = RecoveryFence::connect(f.config(RECOVERY_LOGIN, 1)).unwrap();
    // An admitted transaction that never finishes holds the fence open.
    let mut holder = f.psql();
    let mut input = holder.stdin.take().unwrap();
    writeln!(
        input,
        "BEGIN; SELECT open_sync.confirm_epoch('{INSTANCE}',1);"
    )
    .unwrap();
    f.wait_for("state='idle in transaction'");
    assert_eq!(fence.advance(INSTANCE, 2), Err(FenceError::Uncertain));
    input.write_all(b"COMMIT;\n").unwrap();
    drop(input);
    assert!(holder.wait().unwrap().success());
    assert!(fence.advance(INSTANCE, 2).unwrap().open_here);
    f.keep_grants();
    let mut b = f.bound(10, 2);
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 1)]).unwrap(),
        vec![receipt(1, 1)]
    );
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn the_recovery_client_hands_over_complete_grants_for_one_epoch() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-handover");
    let mut old = f.backend();
    old.push(&q, &c, &[put("before", 0, 1)]).unwrap();
    let grant = |account: &str, device: &str, name: &str| {
        [account, device, "browser", "default", name].map(String::from)
    };
    let mut fence = RecoveryFence::connect(f.config(RECOVERY_LOGIN, 10)).unwrap();
    let first = [grant("native-handover", "d1", "settings")];
    let refused = |r| assert_eq!(r, Err(FenceError::Refused));
    refused(fence.grant(INSTANCE, 2, &first));
    assert!(!fence.advance(INSTANCE, 2).unwrap().granted);
    // Locked out, and the new epoch is not usable yet either.
    assert_eq!(old.pull(&p, &c, 0, 1), Err(Error::StaleEpoch));
    let mut new = PostgresBackend::connect(f.config(LOGIN, 10)).unwrap();
    assert_eq!(new.bind_epoch(INSTANCE, 2), Err(Error::StaleEpoch));
    refused(fence.grant(INSTANCE, 1, &first));
    let foreign = fence.grant("another", 2, &first);
    assert_eq!(foreign, Err(FenceError::WrongInstance));
    let twice = [first[0].clone(), first[0].clone()];
    assert_eq!(fence.grant(INSTANCE, 2, &twice), Err(FenceError::Invalid));
    // The second is one the database cannot even parse: still a definite answer.
    for device in ["d 1", "d\0"] {
        let unsafe_name = [grant("native-handover", device, "settings")];
        assert_eq!(
            fence.grant(INSTANCE, 2, &unsafe_name),
            Err(FenceError::Invalid)
        );
    }
    assert!(!fence.status().unwrap().granted);

    let done = fence.grant(INSTANCE, 2, &first).unwrap();
    assert!(done.granted && done.epoch == 2);
    assert_eq!(fence.grant(INSTANCE, 2, &first), Ok(done.clone()));
    // Repeating the advance does not take the grants away again.
    assert_eq!(fence.advance(INSTANCE, 2), Ok(done));
    new.bind_epoch(INSTANCE, 2).unwrap();
    // The device that was left out has lost its access, but not its receipts.
    assert_eq!(new.pull(&q, &c, 0, 1), Err(Error::Denied));
    assert_eq!(new.pull(&p, &c, 0, 9).unwrap().events.len(), 1);

    // Within the epoch: adding works while the gateway runs, removing does not.
    let more = [
        first[0].clone(),
        grant("native-handover-2", "d9", "bookmarks"),
    ];
    fence.grant(INSTANCE, 2, &more).unwrap();
    let other = Collection {
        name: "bookmarks".into(),
        ..c.clone()
    };
    let newcomer = Principal::synthetic("native-handover-2", "d9", vec![other.clone()]).unwrap();
    assert_eq!(
        new.push(&newcomer, &other, &[put("hello", 0, 1)]).unwrap(),
        vec![receipt(1, 1)]
    );
    assert_eq!(
        fence.grant(INSTANCE, 2, &more[1..]),
        Err(FenceError::Invalid)
    );
    assert!(new.pull(&p, &c, 0, 1).is_ok());

    // Granted again later, the device finds its own receipt. The same names in
    // another order are someone else.
    fence.advance(INSTANCE, 3).unwrap();
    let back = [
        grant("native-handover", "d2", "settings"),
        grant("d1", "native-handover", "settings"),
    ];
    fence.grant(INSTANCE, 3, &back).unwrap();
    let mut last = f.bound(10, 3);
    assert_eq!(
        last.push(&q, &c, &[put("before", 0, 1)]).unwrap(),
        vec![receipt(1, 1)]
    );
    assert_eq!(last.pull(&p, &c, 0, 1), Err(Error::Denied));
    fence.advance(INSTANCE, 4).unwrap();
    fence.grant(INSTANCE, 4, &[]).unwrap();
    let mut empty = f.bound(10, 4);
    assert_eq!(empty.pull(&q, &c, 0, 1), Err(Error::Denied));
}
