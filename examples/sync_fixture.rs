//! Local synthetic integration harness, never a production transport.
use open_sync_core::gateway::{Cursor, Gateway, QueuedBatch, Session, StorageBackend};
use open_sync_core::{Collection, Engine, Mutation, Operation, Principal};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

#[path = "support/postgres.rs"]
mod postgres;
use postgres::FixtureBackend;

struct Fixture<B: StorageBackend> {
    gateway: Gateway<B>,
    account: String,
    collection: Collection,
    sessions: BTreeMap<(u64, String), Session>,
    epoch: u64,
    cursors: BTreeMap<String, Cursor>,
    delta_cursors: BTreeMap<(String, u64), Cursor>,
    ready: std::collections::BTreeSet<String>,
}
impl<B: StorageBackend> Fixture<B> {
    fn new(backend: B, account: String, floor: u64) -> Self {
        Self {
            gateway: Gateway::new(backend, "fixture-instance", floor).unwrap(),
            account,
            collection: Collection {
                app: "browser".into(),
                profile: "default".into(),
                name: "settings".into(),
            },
            sessions: BTreeMap::new(),
            epoch: 0,
            cursors: BTreeMap::new(),
            delta_cursors: BTreeMap::new(),
            ready: std::collections::BTreeSet::new(),
        }
    }
    fn reconcile(&mut self, epoch: u64, devices: &[&str]) -> Result<String, String> {
        self.gateway.begin_recovery();
        if devices.len() > 2
            || devices.iter().any(|d| !matches!(*d, "d1" | "d2"))
            || (devices.len() == 2 && devices[0] == devices[1])
        {
            return Err("invalid synthetic grant snapshot".into());
        }
        let grants = devices
            .iter()
            .map(|d| Principal::synthetic(&self.account, d, vec![self.collection.clone()]).unwrap())
            .collect();
        self.gateway
            .reconcile(epoch, grants)
            .map_err(|e| format!("{e:?}"))?;
        self.epoch = epoch;
        self.cursors.clear();
        self.delta_cursors.clear();
        self.ready.clear();
        for &d in devices {
            let session = self
                .gateway
                .synthetic_session(&self.account, d)
                .map_err(|e| format!("{e:?}"))?;
            self.sessions.insert((epoch, d.into()), session);
        }
        Ok("ok".into())
    }
    fn session(&self, epoch: u64, device: &str) -> Result<Session, String> {
        self.sessions
            .get(&(epoch, device.into()))
            .cloned()
            .ok_or_else(|| "unknown synthetic session".into())
    }
    fn render_page(page: &open_sync_core::Page) -> String {
        let mut response = format!("ok {} {}", page.next_cursor, u8::from(page.has_more));
        for event in &page.events {
            let (op, body) = match &event.operation {
                Operation::Put(bytes) => (
                    "put",
                    bytes
                        .iter()
                        .flat_map(|b| {
                            [
                                b"0123456789abcdef"[(b >> 4) as usize] as char,
                                b"0123456789abcdef"[(b & 15) as usize] as char,
                            ]
                        })
                        .collect::<String>(),
                ),
                Operation::Delete => ("delete", "-".into()),
            };
            response.push_str(&format!(
                " {} {} {} {} {} {}",
                event.cursor, event.record, event.revision, event.schema_version, op, body
            ));
        }
        response
    }
    fn command(&mut self, words: &[&str]) -> Result<String, String> {
        match words {
            ["recover", epoch] => {
                self.reconcile(epoch.parse().map_err(|_| "invalid epoch")?, &["d1", "d2"])
            }
            ["recover-grants", epoch, devices @ ..] => {
                self.reconcile(epoch.parse().map_err(|_| "invalid epoch")?, devices)
            }
            ["page", device, mode] if *mode == "start" || *mode == "next" => {
                let session = self.session(self.epoch, device)?;
                if *mode == "start" {
                    self.gateway
                        .begin_bootstrap(&session, &self.collection)
                        .map_err(|e| format!("{e:?}"))?;
                    self.cursors.remove(*device);
                    self.ready.remove(*device);
                    self.delta_cursors.retain(|(d, _), _| d != *device);
                } else if !self.cursors.contains_key(*device) {
                    return Err("missing cursor".into());
                }
                let page = self
                    .gateway
                    .pull(&session, &self.collection, self.cursors.get(*device), 1)
                    .map_err(|e| format!("{e:?}"))?;
                let response = Self::render_page(&page.page);
                self.delta_cursors
                    .insert(((*device).into(), page.page.next_cursor), page.next.clone());
                self.cursors.insert((*device).into(), page.next);
                Ok(response)
            }
            ["delta", device, position] => {
                if !self.ready.contains(*device) {
                    return Err("BootstrapRequired".into());
                }
                let after = position.parse::<u64>().map_err(|_| "invalid cursor")?;
                let session = self.session(self.epoch, device)?;
                let cursor = self
                    .delta_cursors
                    .get(&((*device).into(), after))
                    .ok_or("missing cursor")?;
                let page = self
                    .gateway
                    .pull(&session, &self.collection, Some(cursor), 1)
                    .map_err(|e| format!("{e:?}"))?;
                let response = Self::render_page(&page.page);
                self.delta_cursors
                    .insert(((*device).into(), page.page.next_cursor), page.next);
                Ok(response)
            }
            ["ack", device] => {
                let session = self.session(self.epoch, device)?;
                let cursor = self.cursors.get(*device).ok_or("missing cursor")?;
                self.gateway
                    .acknowledge_bootstrap(&session, &self.collection, cursor)
                    .map_err(|e| format!("{e:?}"))?;
                self.ready.insert((*device).into());
                Ok("ok".into())
            }
            ["bootstrap", device] => {
                let s = self.session(self.epoch, device)?;
                let mut cursor = None;
                let mut count = 0;
                loop {
                    let page = self
                        .gateway
                        .pull(&s, &self.collection, cursor.as_ref(), 1)
                        .map_err(|e| format!("{e:?}"))?;
                    count += page.page.events.len();
                    if !page.page.has_more {
                        self.gateway
                            .acknowledge_bootstrap(&s, &self.collection, &page.next)
                            .map_err(|e| format!("{e:?}"))?;
                        return Ok(format!("ok {count} {}", page.page.next_cursor));
                    }
                    cursor = Some(page.next);
                }
            }
            ["revoke", device] => {
                self.gateway
                    .revoke(&self.account, device)
                    .map_err(|e| format!("{e:?}"))?;
                self.ready.remove(*device);
                self.delta_cursors.retain(|(d, _), _| d != *device);
                Ok("ok".into())
            }
            ["push", device, epoch, rest @ ..]
                if !rest.is_empty() && rest.len() % 5 == 0 && rest.len() / 5 <= 32 =>
            {
                let epoch = epoch.parse().map_err(|_| "invalid epoch")?;
                let s = self.session(self.epoch, device)?;
                // Retain the original session epoch when reconstructing a queued batch.
                let original = self.session(epoch, device)?;
                let mut batch = Vec::new();
                for row in rest.chunks_exact(5) {
                    let op = match row[3] {
                        "put" => {
                            if row[4].len() % 2 != 0 || row[4].len() > 131072 || !row[4].is_ascii()
                            {
                                return Err("invalid hex".into());
                            }
                            let bytes = (0..row[4].len())
                                .step_by(2)
                                .map(|i| u8::from_str_radix(&row[4][i..i + 2], 16))
                                .collect::<Result<Vec<_>, _>>()
                                .map_err(|_| "invalid hex")?;
                            Operation::Put(bytes)
                        }
                        "delete" if row[4] == "-" => Operation::Delete,
                        _ => return Err("invalid operation".into()),
                    };
                    batch.push(Mutation {
                        id: row[0].into(),
                        record: row[1].into(),
                        base_revision: row[2].parse().map_err(|_| "invalid base")?,
                        schema_version: 1,
                        operation: op,
                    });
                }
                let queued = QueuedBatch::synthetic(&original, &self.collection, batch)
                    .map_err(|e| format!("{e:?}"))?;
                let receipts = self
                    .gateway
                    .push(&s, &self.collection, &queued)
                    .map_err(|e| match e {
                        open_sync_core::gateway::GatewayError::Backend(open_sync_core::Error::Conflict {
                            mutation_id, record, current_revision, committed_revision
                        }) => format!("Conflict {mutation_id} {record} {current_revision} {committed_revision}"),
                        other => format!("{other:?}"),
                    })?;
                Ok(format!(
                    "ok {}",
                    receipts
                        .iter()
                        .map(|r| format!("{}:{}", r.cursor, r.revision))
                        .collect::<Vec<_>>()
                        .join(" ")
                ))
            }
            _ => Err("invalid fixture command".into()),
        }
    }
}
fn run<B: StorageBackend>(mut f: Fixture<B>) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let words = line.split_ascii_whitespace().collect::<Vec<_>>();
        let (attempt, result) = if line.len() > 4_300_000 {
            (None, Err("fixture line too large".into()))
        } else if let ["attempt", token, command @ ..] = words.as_slice() {
            if token.len() == 64
                && token
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && command.first() == Some(&"push")
            {
                (Some(*token), f.command(command))
            } else {
                (None, Err("invalid attempt envelope".into()))
            }
        } else {
            (None, f.command(&words))
        };
        if let Some(token) = attempt {
            write!(stdout, "attempt {token} ")?;
        }
        match result {
            Ok(s) => writeln!(stdout, "{s}")?,
            Err(e) => writeln!(stdout, "err {e}")?,
        }
        stdout.flush()?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (floor, backend_args) = match args.as_slice() {
        [mode, value, rest @ ..] if mode == "--authority-floor" => (
            value.parse::<u64>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid synthetic authority floor",
                )
            })?,
            rest,
        ),
        rest => (0, rest),
    };
    match backend_args {
        [] => run(Fixture::new(Engine::default(), "account".into(), floor)),
        [mode, cid, account]
            if mode == "--postgres-fixture"
                && account.starts_with("pgref-")
                && account.len() == 38
                && account[6..]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            run(Fixture::new(
                FixtureBackend { cid: cid.clone() },
                account.clone(),
                floor,
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid synthetic fixture arguments",
        )),
    }
}
