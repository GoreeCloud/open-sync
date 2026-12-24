//! Native PostgreSQL adapter for the Open Sync gateway storage contract.
//!
//! Experimental. It speaks the PostgreSQL protocol directly, but only over a
//! private local Unix-domain socket: there is no TCP, TLS, password or token
//! path, so nothing here can send credentials or data across a network.
//! Account and device values are still gateway inputs, not proof of identity.
//!
//! Writes are never retried automatically. A lost connection or an expired
//! deadline is reported as [`Error::BackendUncertain`]; the caller must retry
//! the exact original batch, which the database resolves by mutation ID.
use open_sync_core::gateway::StorageBackend;
use open_sync_core::{
    Collection, Error, Event, Mutation, Operation, Page, Principal, Receipt, MAX_BATCH, MAX_PAGE,
    MAX_PAYLOAD, MAX_POSITION,
};
use std::fmt;
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{Client, NoTls, Row};

mod fence;
pub use fence::{Deletion, FenceError, FenceStatus, Grant, RecoveryFence};

/// The only role the adapter executes storage routines as.
pub const GATEWAY_ROLE: &str = "open_sync_gateway";
const OWNER_ROLE: &str = "open_sync_owner";
const RECOVERY_ROLE: &str = "open_sync_recovery";
const MIN_SERVER_VERSION: i32 = 160_000;
const MAX_DEADLINE: Duration = Duration::from_secs(60);

const BIND: &str = "SELECT open_sync.confirm_epoch($1,$2)";
const PUSH: &str = "SELECT (r.v->>'cursor')::bigint, (r.v->>'revision')::bigint \
    FROM jsonb_array_elements(open_sync.fenced_push($1,$2,$3,$4,$5,$6,$7::text::jsonb)) \
    WITH ORDINALITY AS r(v,n) ORDER BY r.n";
const PULL: &str = "WITH p AS MATERIALIZED \
    (SELECT open_sync.fenced_pull($1,$2,$3,$4,$5,$6,$7,$8) AS v) \
    SELECT (p.v->>'next_cursor')::bigint, (p.v->>'has_more')::boolean, \
        (e.v->>'cursor')::bigint, e.v->>'record', (e.v->>'revision')::bigint, \
        (e.v->>'schema')::bigint, e.v->>'op', decode(e.v->>'payload','hex'), \
        (p.v->>'start')::bigint \
    FROM p LEFT JOIN LATERAL jsonb_array_elements(p.v->'events') \
        WITH ORDINALITY AS e(v,n) ON true ORDER BY e.n";
const FORGET: &str = "SELECT open_sync.fenced_forget($1,$2,$3,$4)";
const HOLDS: &str = "SELECT open_sync.fenced_holds($1,$2,$3)";
const EXPIRE: &str = "SELECT open_sync.fenced_expire($1,$2,$3)";
const ADMIT: &str = "SELECT current_user::text, \
        (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication), \
        pg_has_role(session_user, $1, 'MEMBER') OR pg_has_role(session_user, $2, 'MEMBER'), \
        current_setting('server_version_num')::integer, \
        current_setting('fsync')::boolean AND current_setting('full_page_writes')::boolean \
    FROM pg_roles r WHERE r.rolname = session_user";

/// Why a connection or its configuration was refused. Never carries server text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    InvalidConfig,
    UnsafeSocketDirectory,
    Unavailable,
    /// The login is a superuser, holds an administrative attribute, or can
    /// take on another Open Sync role. Gateway and recovery logins must each
    /// belong to exactly one role.
    PrivilegedLogin,
    /// Wrong effective role, unsupported version or non-durable server settings.
    UnqualifiedServer,
}
impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "invalid adapter configuration",
            Self::UnsafeSocketDirectory => "unsafe database socket directory",
            Self::Unavailable => "database unavailable",
            Self::PrivilegedLogin => "database login is over-privileged",
            Self::UnqualifiedServer => "database server is not qualified",
        })
    }
}
impl std::error::Error for AdmissionError {}

/// Operator-supplied local endpoint. There is deliberately no default value.
#[derive(Clone, Debug)]
pub struct Config {
    socket_dir: PathBuf,
    port: u16,
    database: String,
    login: String,
    deadline: Duration,
}
impl Config {
    pub fn new(
        socket_dir: &Path,
        port: u16,
        database: &str,
        login: &str,
        deadline: Duration,
    ) -> Result<Self, AdmissionError> {
        if !socket_dir.is_absolute()
            || socket_dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || port == 0
            || !valid_id(database)
            || !valid_id(login)
            || deadline.is_zero()
            || deadline > MAX_DEADLINE
        {
            return Err(AdmissionError::InvalidConfig);
        }
        Ok(Self {
            socket_dir: socket_dir.into(),
            port,
            database: database.into(),
            login: login.into(),
            deadline,
        })
    }

    /// Refuse directories where another local user could plant a listener.
    fn check_socket(&self) -> Result<(), AdmissionError> {
        let dir =
            std::fs::symlink_metadata(&self.socket_dir).map_err(|_| AdmissionError::Unavailable)?;
        if !dir.is_dir() || dir.mode() & 0o002 != 0 {
            return Err(AdmissionError::UnsafeSocketDirectory);
        }
        let socket = self.socket_dir.join(format!(".s.PGSQL.{}", self.port));
        let info = std::fs::symlink_metadata(socket).map_err(|_| AdmissionError::Unavailable)?;
        if !info.file_type().is_socket() || info.uid() != dir.uid() {
            return Err(AdmissionError::UnsafeSocketDirectory);
        }
        Ok(())
    }
}

struct Live {
    client: Client,
    task: JoinHandle<()>,
}
impl Drop for Live {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What one kind of login may be, and which other powers disqualify it.
struct Profile {
    role: &'static str,
    forbidden: [&'static str; 2],
    application: &'static str,
}
const GATEWAY: Profile = Profile {
    role: GATEWAY_ROLE,
    forbidden: [OWNER_ROLE, RECOVERY_ROLE],
    application: "open-sync-gateway",
};

/// One serialized, requalified session shared by both kinds of client.
struct Session {
    config: Config,
    profile: &'static Profile,
    // Declared before the runtime so the session is dropped first.
    live: Option<Live>,
    runtime: Runtime,
}
impl Session {
    fn connect(config: Config, profile: &'static Profile) -> Result<Self, AdmissionError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(|_| AdmissionError::Unavailable)?;
        let mut session = Self {
            config,
            profile,
            live: None,
            runtime,
        };
        session.ensure(Instant::now() + session.config.deadline)?;
        Ok(session)
    }

    /// Reconnect only when no session is usable. The probe carries no request,
    /// so replacing a dead session here cannot hide or repeat a write. Every
    /// new session is requalified.
    fn ensure(&mut self, until: Instant) -> Result<(), AdmissionError> {
        if let Some(live) = &self.live {
            let probe = bounded(until, live.client.check_connection());
            if matches!(self.runtime.block_on(probe), Some(Ok(()))) {
                return Ok(());
            }
        }
        self.live = None;
        self.config.check_socket()?;
        let live = self
            .runtime
            .block_on(bounded(until, open(&self.config, self.profile)))
            .ok_or(AdmissionError::Unavailable)??;
        self.live = Some(live);
        Ok(())
    }

    /// Run one autocommitted statement. One deadline covers the probe, any
    /// reconnection and the statement itself.
    fn query<E: PartialEq + Clone>(
        &mut self,
        sql: &str,
        params: &[(&(dyn ToSql + Sync), Type)],
        uncertain: E,
        fault: impl Fn(&str, Option<&str>) -> E,
    ) -> Result<Vec<Row>, E> {
        let until = Instant::now() + self.config.deadline;
        self.ensure(until).map_err(|_| uncertain.clone())?;
        let live = self.live.as_ref().ok_or(uncertain.clone())?;
        let outcome = self
            .runtime
            .block_on(bounded(until, live.client.query_typed(sql, params)));
        let error = match outcome {
            Some(Ok(rows)) => return Ok(rows),
            Some(Err(e)) => e
                .as_db_error()
                .map_or(uncertain.clone(), |d| fault(d.code().code(), d.detail())),
            None => uncertain.clone(),
        };
        if error == uncertain {
            // Never reuse a session whose protocol state or outcome is unknown.
            self.live = None;
        }
        Err(error)
    }
}

/// Gateway storage over one session. Must not be called from inside an async
/// runtime: the gateway contract is synchronous and this type blocks.
pub struct PostgresBackend {
    session: Session,
    epoch: Option<i64>,
}
impl PostgresBackend {
    /// Connect and qualify the server before any storage call is possible.
    pub fn connect(config: Config) -> Result<Self, AdmissionError> {
        Ok(Self {
            session: Session::connect(config, &GATEWAY)?,
            epoch: None,
        })
    }
    /// A question or decision about one account and application.
    fn decide(&mut self, sql: &str, account: &str, app: &str) -> Result<Vec<Row>, Error> {
        if ![account, app].iter().all(|s| valid_id(s)) {
            return Err(Error::Denied);
        }
        let epoch = self.epoch.ok_or(Error::StaleEpoch)?;
        let given = [
            (&epoch as &(dyn ToSql + Sync), Type::INT8),
            (&account, Type::TEXT),
            (&app, Type::TEXT),
        ];
        self.query(sql, &given, |code, _| forget_fault(code))
    }
    fn query(
        &mut self,
        sql: &str,
        params: &[(&(dyn ToSql + Sync), Type)],
        fault: impl Fn(&str, Option<&str>) -> Error,
    ) -> Result<Vec<Row>, Error> {
        self.session
            .query(sql, params, Error::BackendUncertain, fault)
    }
}

/// The timer is created inside the runtime, as Tokio requires.
async fn bounded<T>(until: Instant, f: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout_at(until.into(), f).await.ok()
}

async fn open(config: &Config, profile: &Profile) -> Result<Live, AdmissionError> {
    let mut pg = tokio_postgres::Config::new();
    pg.host_path(&config.socket_dir)
        .port(config.port)
        .dbname(&config.database)
        .user(&config.login)
        .application_name(profile.application);
    let (client, connection) = pg
        .connect(NoTls)
        .await
        .map_err(|_| AdmissionError::Unavailable)?;
    let live = Live {
        client,
        // Server notices are discarded: they may contain application data.
        task: tokio::spawn(async move {
            let _ = connection.await;
        }),
    };
    // The server also stops abandoned work, just after the client gives up.
    let limit = config.deadline.as_millis() + 1_000;
    live.client
        .batch_execute(&format!(
            "SET search_path=pg_catalog; SET synchronous_commit=on; \
             SET default_transaction_isolation='read committed'; \
             SET statement_timeout={limit}; SET lock_timeout={limit}; \
             SET idle_in_transaction_session_timeout={limit}; SET ROLE {}",
            profile.role
        ))
        .await
        .map_err(|e| refused(&e))?;
    let row = live
        .client
        .query_typed(
            ADMIT,
            &[
                (&profile.forbidden[0], Type::TEXT),
                (&profile.forbidden[1], Type::TEXT),
            ],
        )
        .await
        .map_err(|e| refused(&e))?
        .pop()
        .ok_or(AdmissionError::UnqualifiedServer)?;
    let admin: bool = fact(&row, 1)?;
    let controls: bool = fact(&row, 2)?;
    if admin || controls {
        return Err(AdmissionError::PrivilegedLogin);
    }
    let role: String = fact(&row, 0)?;
    let version: i32 = fact(&row, 3)?;
    let durable: bool = fact(&row, 4)?;
    if role != profile.role || version < MIN_SERVER_VERSION || !durable {
        return Err(AdmissionError::UnqualifiedServer);
    }
    Ok(live)
}
fn refused(e: &tokio_postgres::Error) -> AdmissionError {
    if e.as_db_error().is_some() {
        AdmissionError::UnqualifiedServer
    } else {
        AdmissionError::Unavailable
    }
}
fn fact<'a, T: FromSql<'a>>(row: &'a Row, i: usize) -> Result<T, AdmissionError> {
    row.try_get(i)
        .map_err(|_| AdmissionError::UnqualifiedServer)
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn cell<'a, T: FromSql<'a>>(row: &'a Row, i: usize) -> Result<T, Error> {
    row.try_get(i).map_err(|_| Error::BackendUncertain)
}
/// Cursors and revisions are both bounded by the last possible position.
fn history(value: i64) -> Result<u64, Error> {
    u64::try_from(value)
        .ok()
        .filter(|v| *v <= MAX_POSITION)
        .ok_or(Error::BackendUncertain)
}

/// Codes for which PostgreSQL guarantees that the whole statement rolled back
/// and whose meaning is defined by the storage contract. Anything else is
/// uncertain, including codes raised by a shutdown or an administrator.
fn common_fault(code: &str) -> Error {
    match code {
        // GC004: the database belongs to another instance.
        "42501" | "GC004" => Error::Denied,
        "GC003" => Error::StaleEpoch,
        // serialization_failure, deadlock_detected, lock_not_available
        "40001" | "40P01" | "55P03" => Error::RetryTransaction,
        _ => Error::BackendUncertain,
    }
}
fn push_fault(code: &str, detail: Option<&str>, batch: &[Mutation]) -> Error {
    match code {
        "22023" => Error::Invalid,
        "54000" => Error::Capacity,
        "GC002" => Error::ReplayMismatch,
        "GC001" => detail
            .and_then(|d| conflict(d, batch))
            .unwrap_or(Error::BackendUncertain),
        other => common_fault(other),
    }
}
fn pull_fault(code: &str) -> Error {
    match code {
        "22023" => Error::InvalidCursor,
        other => common_fault(other),
    }
}
fn forget_fault(code: &str) -> Error {
    match code {
        "54000" => Error::Capacity,
        other => common_fault(other),
    }
}
/// Accept a conflict only when it describes a mutation we actually sent.
fn conflict(detail: &str, batch: &[Mutation]) -> Option<Error> {
    let value: serde_json::Value = serde_json::from_str(detail).ok()?;
    let object = value.as_object().filter(|o| o.len() == 4)?;
    let id = object.get("mutation_id")?.as_str()?;
    let record = object.get("record")?.as_str()?;
    let number = |key: &str| object.get(key)?.as_u64().filter(|v| *v <= MAX_POSITION);
    let current_revision = number("current_revision")?;
    let committed_revision = number("committed_revision")?;
    let sent = batch.iter().find(|m| m.id == id)?;
    (sent.record == record
        && sent.base_revision != current_revision
        && committed_revision <= current_revision)
        .then(|| Error::Conflict {
            mutation_id: id.into(),
            record: record.into(),
            current_revision,
            committed_revision,
        })
}

fn scope<'a>(p: &'a Principal, c: &'a Collection) -> Result<[&'a str; 5], Error> {
    let fields = [p.account_id(), p.device_id(), &c.app, &c.profile, &c.name];
    if !p.allows(c) || fields.iter().any(|s| !valid_id(s)) {
        return Err(Error::Denied);
    }
    Ok(fields)
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}
fn encode(batch: &[Mutation]) -> Result<String, Error> {
    if batch.is_empty() || batch.len() > MAX_BATCH {
        return Err(Error::Invalid);
    }
    let rows = batch
        .iter()
        .map(|m| {
            if !valid_id(&m.id)
                || !valid_id(&m.record)
                || m.schema_version != 1
                || m.base_revision > i64::MAX as u64
            {
                return Err(Error::Invalid);
            }
            let (op, payload) = match &m.operation {
                Operation::Put(b) if !b.is_empty() && b.len() <= MAX_PAYLOAD => {
                    ("put", Some(hex(b)))
                }
                Operation::Delete => ("delete", None),
                Operation::Put(_) => return Err(Error::Invalid),
            };
            Ok(
                serde_json::json!({"id": m.id, "record": m.record, "base": m.base_revision,
                "schema": 1, "op": op, "payload": payload}),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(serde_json::Value::Array(rows).to_string())
}
fn receipts(rows: &[(i64, i64)], batch: &[Mutation]) -> Result<Vec<Receipt>, Error> {
    if rows.len() != batch.len() {
        return Err(Error::BackendUncertain);
    }
    rows.iter()
        .zip(batch)
        .map(|(&(cursor, revision), m)| {
            let (cursor, revision) = (history(cursor)?, history(revision)?);
            // Each event advances one record once, so a revision cannot pass
            // the collection cursor that recorded it.
            if revision == 0
                || revision > cursor
                || m.base_revision.checked_add(1) != Some(revision)
            {
                return Err(Error::BackendUncertain);
            }
            Ok(Receipt { cursor, revision })
        })
        .collect()
}
fn page(rows: &[Row], after: u64, limit: usize) -> Result<Page, Error> {
    let first = rows.first().ok_or(Error::BackendUncertain)?;
    let next_cursor = history(cell(first, 0)?)?;
    let has_more: bool = cell(first, 1)?;
    let start = history(cell(first, 8)?)?;
    // An empty page is one header row whose event columns are all NULL.
    let empty = cell::<Option<i64>>(first, 2)?.is_none();
    let rows = if empty { &rows[1..] } else { rows };
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        let cursor = history(cell(row, 2)?)?;
        let record: String = cell(row, 3)?;
        let revision = history(cell(row, 4)?)?;
        let schema: i64 = cell(row, 5)?;
        let op: String = cell(row, 6)?;
        let payload: Option<Vec<u8>> = cell(row, 7)?;
        let operation = match (op.as_str(), payload) {
            ("put", Some(b)) if !b.is_empty() && b.len() <= MAX_PAYLOAD => Operation::Put(b),
            ("delete", None) => Operation::Delete,
            _ => return Err(Error::BackendUncertain),
        };
        if !valid_id(&record) || schema != 1 {
            return Err(Error::BackendUncertain);
        }
        events.push(Event {
            cursor,
            record,
            revision,
            schema_version: 1,
            operation,
        });
    }
    let page = Page {
        events,
        next_cursor,
        has_more,
        start,
    };
    page.follows(after, limit)
        .then_some(page)
        .ok_or(Error::BackendUncertain)
}

impl StorageBackend for PostgresBackend {
    /// Kept across reconnection: a new session still presents the same epoch,
    /// and the database checks it again inside every statement.
    fn bind_epoch(&mut self, instance: &str, epoch: u64) -> Result<(), Error> {
        self.epoch = None;
        let value = i64::try_from(epoch).map_err(|_| Error::Invalid)?;
        let rows = self.query(
            BIND,
            &[(&instance, Type::TEXT), (&value, Type::INT8)],
            |code, _| common_fault(code),
        )?;
        match rows.as_slice() {
            [row] if cell::<i64>(row, 0)? == value => {
                self.epoch = Some(value);
                Ok(())
            }
            _ => Err(Error::BackendUncertain),
        }
    }
    fn push(
        &mut self,
        p: &Principal,
        c: &Collection,
        batch: &[Mutation],
    ) -> Result<Vec<Receipt>, Error> {
        let [account, device, app, profile, name] = scope(p, c)?;
        let body = encode(batch)?;
        let epoch = self.epoch.ok_or(Error::StaleEpoch)?;
        let rows = self.query(
            PUSH,
            &[
                (&epoch, Type::INT8),
                (&account, Type::TEXT),
                (&device, Type::TEXT),
                (&app, Type::TEXT),
                (&profile, Type::TEXT),
                (&name, Type::TEXT),
                (&body, Type::TEXT),
            ],
            |code, detail| push_fault(code, detail, batch),
        )?;
        let rows = rows
            .iter()
            .map(|r| Ok((cell(r, 0)?, cell(r, 1)?)))
            .collect::<Result<Vec<_>, Error>>()?;
        receipts(&rows, batch)
    }
    fn pull(
        &mut self,
        p: &Principal,
        c: &Collection,
        after: u64,
        limit: usize,
    ) -> Result<Page, Error> {
        let [account, device, app, profile, name] = scope(p, c)?;
        if limit == 0 || limit > MAX_PAGE {
            return Err(Error::Invalid);
        }
        if after > MAX_POSITION {
            return Err(Error::InvalidCursor);
        }
        let position = i64::try_from(after).map_err(|_| Error::InvalidCursor)?;
        let count = i32::try_from(limit).map_err(|_| Error::Invalid)?;
        let epoch = self.epoch.ok_or(Error::StaleEpoch)?;
        let rows = self.query(
            PULL,
            &[
                (&epoch, Type::INT8),
                (&account, Type::TEXT),
                (&device, Type::TEXT),
                (&app, Type::TEXT),
                (&profile, Type::TEXT),
                (&name, Type::TEXT),
                (&position, Type::INT8),
                (&count, Type::INT4),
            ],
            |code, _| pull_fault(code),
        )?;
        page(&rows, after, limit)
    }
    fn holds(&mut self, account: &str, app: &str) -> Result<bool, Error> {
        match self.decide(HOLDS, account, app)?.as_slice() {
            [row] => cell(row, 0),
            _ => Err(Error::BackendUncertain),
        }
    }
    fn expire(&mut self, account: &str, app: &str) -> Result<(), Error> {
        let rows = self.decide(EXPIRE, account, app)?;
        match rows.as_slice() {
            [row] if cell::<i64>(row, 0).ok() == self.epoch => Ok(()),
            _ => Err(Error::BackendUncertain),
        }
    }
    /// An unclear answer may mean that everything is gone. Repeat it.
    fn forget(&mut self, p: &Principal, app: &str) -> Result<(), Error> {
        let (account, device) = (p.account_id(), p.device_id());
        if !p.uses(app) || ![account, device, app].iter().all(|s| valid_id(s)) {
            return Err(Error::Denied);
        }
        let epoch = self.epoch.ok_or(Error::StaleEpoch)?;
        let rows = self.query(
            FORGET,
            &[
                (&epoch, Type::INT8),
                (&account, Type::TEXT),
                (&device, Type::TEXT),
                (&app, Type::TEXT),
            ],
            |code, _| forget_fault(code),
        )?;
        match rows.as_slice() {
            [row] if cell::<i64>(row, 0)? == epoch => Ok(()),
            _ => Err(Error::BackendUncertain),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(id: &str, record: &str, base: u64, op: Operation) -> Mutation {
        Mutation {
            id: id.into(),
            record: record.into(),
            base_revision: base,
            schema_version: 1,
            operation: op,
        }
    }
    fn config(dir: &Path) -> Config {
        Config::new(dir, 5432, "db", "login", Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn unknown_faults_are_uncertain_and_contract_faults_are_exact() {
        for code in ["57P01", "57014", "08006", "XX000", "42P01", "23503", ""] {
            assert_eq!(push_fault(code, None, &[]), Error::BackendUncertain);
            assert_eq!(pull_fault(code), Error::BackendUncertain);
        }
        assert_eq!(push_fault("42501", None, &[]), Error::Denied);
        assert_eq!(push_fault("22023", None, &[]), Error::Invalid);
        assert_eq!(pull_fault("22023"), Error::InvalidCursor);
        assert_eq!(push_fault("54000", None, &[]), Error::Capacity);
        assert_eq!(push_fault("GC002", None, &[]), Error::ReplayMismatch);
        assert_eq!(pull_fault("GC001"), Error::BackendUncertain);
        assert_eq!(push_fault("GC003", None, &[]), Error::StaleEpoch);
        assert_eq!(pull_fault("GC003"), Error::StaleEpoch);
        assert_eq!(pull_fault("GC004"), Error::Denied);
        for code in ["40001", "40P01", "55P03"] {
            assert_eq!(push_fault(code, None, &[]), Error::RetryTransaction);
            assert_eq!(pull_fault(code), Error::RetryTransaction);
        }
    }

    #[test]
    fn conflict_must_describe_a_mutation_in_this_batch() {
        let batch = [m("one", "r", 1, Operation::Delete)];
        let detail = |id: &str, record: &str, current: &str, committed: &str| {
            format!(
                "{{\"mutation_id\":\"{id}\",\"record\":\"{record}\",\
                 \"current_revision\":{current},\"committed_revision\":{committed}}}"
            )
        };
        assert_eq!(
            push_fault("GC001", Some(&detail("one", "r", "3", "2")), &batch),
            Error::Conflict {
                mutation_id: "one".into(),
                record: "r".into(),
                current_revision: 3,
                committed_revision: 2,
            }
        );
        for bad in [
            detail("other", "r", "3", "2"),
            detail("one", "other", "3", "2"),
            detail("one", "r", "2", "3"),
            detail("one", "r", "1", "1"),
            detail("one", "r", "-1", "0"),
            detail("one", "r", "1.5", "0"),
            detail("one", "r", "4503599627370496", "0"),
            "{}".into(),
            "not json".into(),
        ] {
            assert_eq!(
                push_fault("GC001", Some(&bad), &batch),
                Error::BackendUncertain,
                "{bad}"
            );
        }
        assert_eq!(push_fault("GC001", None, &batch), Error::BackendUncertain);
    }

    #[test]
    fn malformed_receipts_fail_closed() {
        let batch = [m("one", "r", 0, Operation::Put(vec![1]))];
        assert_eq!(
            receipts(&[(1, 1)], &batch).unwrap(),
            vec![Receipt {
                cursor: 1,
                revision: 1
            }]
        );
        for bad in [
            vec![],
            vec![(1, 1), (2, 1)],
            vec![(0, 1)],
            vec![(1, 2)],
            vec![(-1, 1)],
            vec![(1 << 52, 1)],
        ] {
            assert_eq!(receipts(&bad, &batch), Err(Error::BackendUncertain));
        }
        let later = [m("two", "r", 4, Operation::Delete)];
        assert_eq!(receipts(&[(3, 5)], &later), Err(Error::BackendUncertain));
    }

    #[test]
    fn batches_are_bounded_and_encoded_exactly() {
        assert_eq!(
            encode(&[
                m("a", "r", 0, Operation::Put(vec![0, 255])),
                m("b", "r", 1, Operation::Delete)
            ])
            .unwrap()
            .parse::<serde_json::Value>()
            .unwrap(),
            serde_json::json!([
                {"id":"a","record":"r","base":0,"schema":1,"op":"put","payload":"00ff"},
                {"id":"b","record":"r","base":1,"schema":1,"op":"delete","payload":null}
            ])
        );
        let too_many: Vec<_> = (0..=MAX_BATCH)
            .map(|i| m(&format!("m{i}"), "r", 0, Operation::Delete))
            .collect();
        let mut schema = m("a", "r", 0, Operation::Delete);
        schema.schema_version = 2;
        for bad in [
            vec![],
            too_many,
            vec![schema],
            vec![m("a'b", "r", 0, Operation::Delete)],
            vec![m("a", "r", u64::MAX, Operation::Delete)],
            vec![m("a", "r", 0, Operation::Put(vec![]))],
            vec![m("a", "r", 0, Operation::Put(vec![0; MAX_PAYLOAD + 1]))],
        ] {
            assert_eq!(encode(&bad), Err(Error::Invalid));
        }
    }

    #[test]
    fn configuration_rejects_ambiguous_endpoints() {
        let ok = Duration::from_secs(5);
        for (dir, port, db, login, deadline) in [
            ("relative", 5432, "db", "login", ok),
            ("/run/../tmp", 5432, "db", "login", ok),
            ("/run/pg", 0, "db", "login", ok),
            ("/run/pg", 5432, "", "login", ok),
            ("/run/pg", 5432, "db", "log in", ok),
            ("/run/pg", 5432, "db", "login", Duration::ZERO),
            ("/run/pg", 5432, "db", "login", Duration::from_secs(61)),
        ] {
            assert_eq!(
                Config::new(Path::new(dir), port, db, login, deadline).err(),
                Some(AdmissionError::InvalidConfig)
            );
        }
    }

    #[test]
    fn socket_directory_must_not_allow_planted_listeners() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir().join(format!("open-sync-socket-{}", std::process::id()));
        let dir = root.join("run");
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |bits| {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        let path = dir.join(".s.PGSQL.5432");
        mode(0o700);
        assert_eq!(
            config(&dir).check_socket(),
            Err(AdmissionError::Unavailable)
        );
        std::fs::write(&path, b"").unwrap();
        let unsafe_dir = Err(AdmissionError::UnsafeSocketDirectory);
        assert_eq!(config(&dir).check_socket(), unsafe_dir);
        std::fs::remove_file(&path).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(config(&dir).check_socket(), Ok(()));
        // The sticky bit does not stop another user creating the name first.
        mode(0o1777);
        assert_eq!(config(&dir).check_socket(), unsafe_dir);
        mode(0o700);
        symlink(&dir, root.join("link")).unwrap();
        assert_eq!(config(&root.join("link")).check_socket(), unsafe_dir);
        drop(listener);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
