//! Disposable PostgreSQL conformance adapter only. Not a native driver or service.
use open_sync_core::gateway::StorageBackend;
use open_sync_core::{
    Collection, Error, Event, Mutation, Operation, Page, Principal, Receipt, MAX_BATCH, MAX_PAGE,
    MAX_PAYLOAD, MAX_POSITION,
};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

pub struct FixtureBackend {
    cid: String,
    epoch: Option<u64>,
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
        .filter(|v| *v <= MAX_POSITION)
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
        ["stale"] => Error::StaleEpoch,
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
    let (next_cursor, has_more, start) = match lines
        .first()
        .map(|l| l.split('|').collect::<Vec<_>>())
        .as_deref()
    {
        Some(["page", pos, more, start]) => (
            num(pos)?,
            match *more {
                "true" => true,
                "false" => false,
                _ => return Err(Error::BackendUncertain),
            },
            num(start)?,
        ),
        _ => return Err(error(&lines)),
    };
    let mut events = Vec::new();
    for line in &lines[1..] {
        match line.split('|').collect::<Vec<_>>().as_slice() {
            ["e", cursor, record, rev, "1", op, body] if valid_id(record) => {
                let (cursor, revision) = (num(cursor)?, num(rev)?);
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
impl FixtureBackend {
    pub fn new(cid: String) -> Self {
        Self { cid, epoch: None }
    }
    /// Acts as the separate recovery authority, never as the gateway.
    #[allow(dead_code)]
    pub fn advance_fixture_fence(&self, epoch: u64) {
        let out = self
            .query_as(
                "open_sync_recovery",
                &format!("SELECT open_sync.advance_recovery_epoch('fixture-instance',{epoch});"),
            )
            .expect("fixture fence");
        assert_eq!(out.trim(), epoch.to_string());
        // The fixture writes its grants directly, so they only need confirming.
        self.query_as(
            "postgres",
            "UPDATE open_sync.recovery_fence SET grants_epoch=epoch;",
        )
        .expect("fixture grants");
    }
    fn decide(&self, what: &str, account: &str, app: &str) -> Result<String, Error> {
        if ![account, app].iter().all(|s| valid_id(s)) {
            return Err(Error::Denied);
        }
        let e = self.bound()?;
        let sql = format!("SELECT open_sync.fenced_{what}({e},'{account}','{app}');");
        Ok(self.query(&sql)?.trim().into())
    }
    fn bound(&self) -> Result<u64, Error> {
        self.epoch.ok_or(Error::StaleEpoch)
    }
    fn query(&self, sql: &str) -> Result<String, Error> {
        self.query_as("open_sync_gateway", sql)
    }
    fn query_as(&self, role: &str, sql: &str) -> Result<String, Error> {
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
        let input = format!("SET ROLE {role}; SET statement_timeout='15s';\n{sql}\n");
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
    fn bind_epoch(&mut self, instance: &str, epoch: u64) -> Result<(), Error> {
        self.epoch = None;
        if !valid_id(instance) {
            return Err(Error::Invalid);
        }
        let value = i64::try_from(epoch).map_err(|_| Error::Invalid)?;
        let text = self.query(&format!(
            "SELECT * FROM fixture_bridge.bind('{instance}',{value});"
        ))?;
        match text.lines().collect::<Vec<_>>().as_slice() {
            ["ok"] => {
                self.epoch = Some(epoch);
                Ok(())
            }
            lines => Err(error(lines)),
        }
    }
    fn push(
        &mut self,
        p: &Principal,
        c: &Collection,
        batch: &[Mutation],
    ) -> Result<Vec<Receipt>, Error> {
        let s = scope(p, c)?;
        let json = batch_json(batch)?;
        let e = self.bound()?;
        receipts(
            &self.query(&format!(
                "SELECT * FROM fixture_bridge.push({e},{s},'{json}'::jsonb);"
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
        if after > MAX_POSITION {
            return Err(Error::InvalidCursor);
        }
        let e = self.bound()?;
        page(
            &self.query(&format!(
                "SELECT * FROM fixture_bridge.pull({e},{s},{after},{limit});"
            ))?,
            after,
            limit,
        )
    }
    fn holds(&mut self, account: &str, app: &str) -> Result<bool, Error> {
        match &*self.decide("holds", account, app)? {
            "t" => Ok(true),
            "f" => Ok(false),
            _ => Err(Error::BackendUncertain),
        }
    }
    fn expire(&mut self, account: &str, app: &str) -> Result<(), Error> {
        let e = self.bound()?.to_string();
        (self.decide("expire", account, app)? == e)
            .then_some(())
            .ok_or(Error::BackendUncertain)
    }
    fn forget(&mut self, p: &Principal, app: &str) -> Result<(), Error> {
        let (account, device) = (p.account_id(), p.device_id());
        if !p.uses(app) || ![account, device, app].iter().all(|s| valid_id(s)) {
            return Err(Error::Denied);
        }
        let e = self.bound()?;
        let text = self.query(&format!(
            "SELECT * FROM fixture_bridge.forget({e},'{account}','{device}','{app}');"
        ))?;
        match text.lines().collect::<Vec<_>>().as_slice() {
            ["ok"] => Ok(()),
            lines => Err(error(lines)),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn m(id: &str, base: u64, op: Operation) -> Mutation {
        Mutation {
            id: id.into(),
            record: "r".into(),
            base_revision: base,
            schema_version: 1,
            operation: op,
        }
    }
    #[test]
    fn malformed_responses_fail_closed() {
        assert_eq!(error(&["conflict|bad!|r|1|0"]), Error::BackendUncertain);
        assert_eq!(error(&["conflict|m|r|1|2"]), Error::BackendUncertain);
        assert_eq!(error(&["retry"]), Error::RetryTransaction);
        assert_eq!(error(&["stale"]), Error::StaleEpoch);
        assert_eq!(page("page|2|false|2", 0, 1).unwrap().start, 2);
        assert!(page("page|2|false|0\ne|2|r|1|1|put|01", 0, 1).is_ok());
        for bad in [
            "page|3|false|0\ne|2|r|1|1|put|01",
            "page|1|false|0\ne|1|r|2|1|put|01",
            "page|2|true|0",
            "page|2|false|0",
            "page|2|false",
            "page|2|false|3",
            "page|2|false|2\ne|2|r|1|1|put|01",
        ] {
            assert_eq!(page(bad, 0, 1), Err(Error::BackendUncertain), "{bad}");
        }
        assert_eq!(
            page("page|2|false|0\ne|2|r|1|1|put|01", 2, 1),
            Err(Error::BackendUncertain)
        );
        assert_eq!(
            page("page|1|false|0\ne|1|r|1|1|put|ZZ", 0, 1),
            Err(Error::BackendUncertain)
        );
        assert_eq!(
            receipts("ok\nr|1|2", &[m("one", 0, Operation::Put(vec![1]))]),
            Err(Error::BackendUncertain)
        );
    }
}
