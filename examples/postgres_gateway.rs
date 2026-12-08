//! Disposable PostgreSQL conformance adapter only. Not a native driver or service.
use open_sync_core::gateway::{Gateway, GatewayError, QueuedBatch, StorageBackend};
use open_sync_core::{
    Collection, Error, Event, Mutation, Operation, Page, Principal, Receipt, MAX_BATCH,
    MAX_COLLECTION_EVENTS, MAX_PAGE, MAX_PAYLOAD,
};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

struct FixtureBackend {
    cid: String,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| {
            [
                b"0123456789abcdef"[(b >> 4) as usize] as char,
                b"0123456789abcdef"[(b & 15) as usize] as char,
            ]
        })
        .collect()
}
fn unhex(s: &str) -> Result<Vec<u8>, Error> {
    if s.is_empty()
        || s.len() % 2 != 0
        || s.len() > MAX_PAYLOAD * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::BackendUncertain);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error::BackendUncertain))
        .collect()
}
fn num(s: &str) -> Result<u64, Error> {
    s.parse::<u64>()
        .ok()
        .filter(|v| *v <= MAX_COLLECTION_EVENTS as u64)
        .ok_or(Error::BackendUncertain)
}
fn error(lines: &[&str]) -> Error {
    match lines {
        ["denied"] => Error::Denied,
        ["invalid"] => Error::Invalid,
        ["cursor"] => Error::InvalidCursor,
        ["replay"] => Error::ReplayMismatch,
        ["capacity"] => Error::Capacity,
        ["retry"] => Error::RetryTransaction,
        [line] => {
            let fields: Vec<_> = line.split('|').collect();
            match fields.as_slice() {
                ["conflict", mid, record, current, committed]
                    if valid_id(mid) && valid_id(record) =>
                {
                    match (num(current), num(committed)) {
                        (Ok(current_revision), Ok(committed_revision))
                            if committed_revision <= current_revision =>
                        {
                            Error::Conflict {
                                mutation_id: (*mid).into(),
                                record: (*record).into(),
                                current_revision,
                                committed_revision,
                            }
                        }
                        _ => Error::BackendUncertain,
                    }
                }
                _ => Error::BackendUncertain,
            }
        }
        _ => Error::BackendUncertain,
    }
}
fn scope(p: &Principal, c: &Collection) -> Result<String, Error> {
    let fields = [p.account_id(), p.device_id(), &c.app, &c.profile, &c.name];
    if !p.allows(c) || fields.iter().any(|s| !valid_id(s)) {
        return Err(Error::Denied);
    }
    // All values are restricted ASCII identifiers, no quotes or backslashes.
    Ok(fields
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(","))
}
fn batch_json(batch: &[Mutation]) -> Result<String, Error> {
    if batch.is_empty() || batch.len() > MAX_BATCH {
        return Err(Error::Invalid);
    }
    let mut out = String::from("[");
    for (i, m) in batch.iter().enumerate() {
        if !valid_id(&m.id)
            || !valid_id(&m.record)
            || m.schema_version != 1
            || m.base_revision > i64::MAX as u64
        {
            return Err(Error::Invalid);
        }
        if i > 0 {
            out.push(',');
        }
        let (op, payload) = match &m.operation {
            Operation::Put(bytes) if !bytes.is_empty() && bytes.len() <= MAX_PAYLOAD => {
                ("put", format!("\"{}\"", hex(bytes)))
            }
            Operation::Delete => ("delete", "null".into()),
            _ => return Err(Error::Invalid),
        };
        write!(out,"{{\"id\":\"{}\",\"record\":\"{}\",\"base\":{},\"schema\":1,\"op\":\"{}\",\"payload\":{}}}",m.id,m.record,m.base_revision,op,payload).map_err(|_|Error::Invalid)?;
    }
    out.push(']');
    Ok(out)
}
fn receipts(text: &str, batch: &[Mutation]) -> Result<Vec<Receipt>, Error> {
    let lines: Vec<_> = text.lines().collect();
    if lines.first() != Some(&"ok") {
        return Err(error(&lines));
    }
    if lines.len() != batch.len() + 1 {
        return Err(Error::BackendUncertain);
    }
    lines[1..]
        .iter()
        .zip(batch)
        .map(
            |(line, m)| match line.split('|').collect::<Vec<_>>().as_slice() {
                ["r", c, r] => {
                    let (cursor, revision) = (num(c)?, num(r)?);
                    if cursor == 0
                        || revision == 0
                        || m.base_revision.checked_add(1) != Some(revision)
                    {
                        return Err(Error::BackendUncertain);
                    }
                    Ok(Receipt { cursor, revision })
                }
                _ => Err(Error::BackendUncertain),
            },
        )
        .collect()
}
fn page(text: &str, after: u64, limit: usize) -> Result<Page, Error> {
    let lines: Vec<_> = text.lines().collect();
    let (next_cursor, has_more) = match lines
        .first()
        .map(|l| l.split('|').collect::<Vec<_>>())
        .as_deref()
    {
        Some(["page", pos, more]) => (
            num(pos)?,
            match *more {
                "true" => true,
                "false" => false,
                _ => return Err(Error::BackendUncertain),
            },
        ),
        _ => return Err(error(&lines)),
    };
    if lines.len() - 1 > limit
        || after.checked_add((lines.len() - 1) as u64) != Some(next_cursor)
        || (has_more && (lines.len() == 1 || next_cursor == MAX_COLLECTION_EVENTS as u64))
    {
        return Err(Error::BackendUncertain);
    }
    let mut events = Vec::new();
    for (i, line) in lines[1..].iter().enumerate() {
        match line.split('|').collect::<Vec<_>>().as_slice() {
            ["e", cursor, record, rev, "1", op, body] if valid_id(record) => {
                let (cursor, revision) = (num(cursor)?, num(rev)?);
                if cursor != after + i as u64 + 1 || revision == 0 {
                    return Err(Error::BackendUncertain);
                }
                let operation = match (*op, *body) {
                    ("put", b) => Operation::Put(unhex(b)?),
                    ("delete", "-") => Operation::Delete,
                    _ => return Err(Error::BackendUncertain),
                };
                events.push(Event {
                    cursor,
                    record: (*record).into(),
                    revision,
                    schema_version: 1,
                    operation,
                });
            }
            _ => return Err(Error::BackendUncertain),
        }
    }
    Ok(Page {
        events,
        next_cursor,
        has_more,
    })
}
impl FixtureBackend {
    fn query(&self, sql: &str) -> Result<String, Error> {
        // Only a harness-created container ID, no user connection string, shell or credentials.
        if self.cid.len() != 64
            || !self
                .cid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::BackendUncertain);
        }
        let mut child = Command::new("timeout")
            .args([
                "20s",
                "docker",
                "exec",
                "-i",
                &self.cid,
                "psql",
                "-X",
                "-qAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "postgres",
                "-d",
                "opensync_fixture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::BackendUncertain)?;
        let input = format!("SET ROLE open_sync_gateway; SET statement_timeout='15s';\n{sql}\n");
        let result = child
            .stdin
            .take()
            .ok_or(Error::BackendUncertain)
            .and_then(|mut stdin| {
                stdin
                    .write_all(input.as_bytes())
                    .map_err(|_| Error::BackendUncertain)
            });
        let output = child
            .wait_with_output()
            .map_err(|_| Error::BackendUncertain)?;
        result?;
        if !output.status.success() || output.stdout.len() > 14 * 1024 * 1024 {
            return Err(Error::BackendUncertain);
        }
        // psql successful exit follows autocommit; malformed/failed output is unknown outcome.
        String::from_utf8(output.stdout).map_err(|_| Error::BackendUncertain)
    }
}
impl StorageBackend for FixtureBackend {
    fn push(
        &mut self,
        p: &Principal,
        c: &Collection,
        batch: &[Mutation],
    ) -> Result<Vec<Receipt>, Error> {
        let s = scope(p, c)?;
        let json = batch_json(batch)?;
        receipts(
            &self.query(&format!(
                "SELECT * FROM fixture_bridge.push({s},'{json}'::jsonb);"
            ))?,
            batch,
        )
    }
    fn pull(
        &mut self,
        p: &Principal,
        c: &Collection,
        after: u64,
        limit: usize,
    ) -> Result<Page, Error> {
        let s = scope(p, c)?;
        if limit == 0 || limit > MAX_PAGE {
            return Err(Error::Invalid);
        }
        if after > MAX_COLLECTION_EVENTS as u64 {
            return Err(Error::InvalidCursor);
        }
        page(
            &self.query(&format!(
                "SELECT * FROM fixture_bridge.pull({s},{after},{limit});"
            ))?,
            after,
            limit,
        )
    }
}
fn m(id: &str, base: u64, op: Operation) -> Mutation {
    Mutation {
        id: id.into(),
        record: "r".into(),
        base_revision: base,
        schema_version: 1,
        operation: op,
    }
}
fn main() {
    let cid = std::env::args()
        .nth(1)
        .expect("disposable fixture container id");
    let c = Collection {
        app: "browser".into(),
        profile: "default".into(),
        name: "settings".into(),
    };
    let p = Principal::synthetic("bridge", "d1", vec![c.clone()]).unwrap();
    let q = Principal::synthetic("bridge", "d2", vec![c.clone()]).unwrap();
    let mut g = Gateway::new(FixtureBackend { cid: cid.clone() }, 0);
    g.reconcile(1, vec![p.clone(), q.clone()]).unwrap();
    let s = g.synthetic_session("bridge", "d1").unwrap();
    let old = QueuedBatch::synthetic(&s, &c, vec![m("one", 0, Operation::Put(vec![1]))]).unwrap();
    assert_eq!(g.push(&s, &c, &old), Err(GatewayError::BootstrapRequired));
    let empty = g.pull(&s, &c, None, 1).unwrap();
    assert!(empty.page.events.is_empty());
    g.acknowledge_bootstrap(&s, &c, &empty.next).unwrap();
    let first = g.push(&s, &c, &old).unwrap();
    assert_eq!(
        first,
        vec![Receipt {
            cursor: 1,
            revision: 1
        }]
    );
    assert_eq!(g.push(&s, &c, &old).unwrap(), first);
    let bad = QueuedBatch::synthetic(
        &s,
        &c,
        vec![
            m("two", 1, Operation::Put(vec![2])),
            m("three", 1, Operation::Delete),
        ],
    )
    .unwrap();
    assert_eq!(
        g.push(&s, &c, &bad),
        Err(GatewayError::Backend(Error::Conflict {
            mutation_id: "three".into(),
            record: "r".into(),
            current_revision: 2,
            committed_revision: 1
        }))
    );
    let p1 = g.pull(&s, &c, Some(&empty.next), 1).unwrap();
    assert_eq!(p1.page.events[0].operation, Operation::Put(vec![1]));
    assert!(!p1.page.has_more);
    let changed =
        QueuedBatch::synthetic(&s, &c, vec![m("one", 0, Operation::Put(vec![3]))]).unwrap();
    assert_eq!(
        g.push(&s, &c, &changed),
        Err(GatewayError::Backend(Error::ReplayMismatch))
    );
    // Recreate the gateway, preserving the actual PostgreSQL database.
    drop(g);
    let mut g = Gateway::new(FixtureBackend { cid }, 1);
    g.reconcile(2, vec![p, q]).unwrap();
    let fresh = g.synthetic_session("bridge", "d1").unwrap();
    assert_eq!(g.push(&fresh, &c, &old), Err(GatewayError::StaleBatch));
    let page = g.pull(&fresh, &c, None, 1).unwrap();
    assert_eq!(page.page.events[0].operation, Operation::Put(vec![1]));
    g.acknowledge_bootstrap(&fresh, &c, &page.next).unwrap();
    let delete = QueuedBatch::synthetic(&fresh, &c, vec![m("two", 1, Operation::Delete)]).unwrap();
    assert_eq!(
        g.push(&fresh, &c, &delete).unwrap(),
        vec![Receipt {
            cursor: 2,
            revision: 2
        }]
    );
    let next = g.pull(&fresh, &c, Some(&page.next), 1).unwrap();
    assert_eq!(next.page.events[0].operation, Operation::Delete);
    let d2 = g.synthetic_session("bridge", "d2").unwrap();
    g.revoke("bridge", "d2").unwrap();
    assert_eq!(g.pull(&d2, &c, None, 1), Err(GatewayError::Denied));
    println!("PASS: Rust gateway over PostgreSQL, durable commit/retry, exact conflicts, rollback, restart, stale epoch, tombstone and revocation");
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_responses_fail_closed() {
        assert_eq!(error(&["conflict|bad!|r|1|0"]), Error::BackendUncertain);
        assert_eq!(error(&["conflict|m|r|1|2"]), Error::BackendUncertain);
        assert_eq!(error(&["retry"]), Error::RetryTransaction);
        assert_eq!(
            page("page|2|false\ne|2|r|1|1|put|01", 0, 1),
            Err(Error::BackendUncertain)
        );
        assert_eq!(
            page("page|1|false\ne|1|r|1|1|put|ZZ", 0, 1),
            Err(Error::BackendUncertain)
        );
        assert_eq!(
            receipts("ok\nr|1|2", &[m("one", 0, Operation::Put(vec![1]))]),
            Err(Error::BackendUncertain)
        );
    }
}
