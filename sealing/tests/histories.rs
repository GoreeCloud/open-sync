//! Random histories of a person with three devices who changes the sync code,
//! against Open Sync's own storage model. Devices are away, stop half-way and
//! change the code at the same time. In the second half the server lies, and a
//! thief who has the first code helps it. The devices follow the rules in the
//! README, so this is also an example of how an app uses the library.
//!
//! A device that is still on the first code cannot tell the thief from the
//! person. So it may believe the thief until it gets the next code, but nothing
//! of that may reach what is locked with a later code.
use open_sync_core::{Collection, Engine, Error, Mutation, Operation, Principal};
use open_sync_sealing::{ChangeError, Found, Held, KeyName, Keys, OpenError, Place, SyncCode};
use std::collections::{BTreeMap, BTreeSet};

const RECORDS: u64 = 6;

/// Repeatable on purpose, so that a failing history can be looked at.
struct Chance(u64);
impl Chance {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
    fn one_in(&mut self, limit: u64) -> bool {
        self.below(limit) == 0
    }
}

fn here() -> Collection {
    Collection {
        app: "browser".into(),
        profile: "default".into(),
        name: "settings".into(),
    }
}
fn place(record: &str, revision: u64) -> Place<'_> {
    Place {
        profile: "default",
        collection: "settings",
        record,
        revision,
        schema: 1,
    }
}

/// The name of the key that a value is locked with.
fn name(value: &[u8]) -> KeyName {
    KeyName(value[8..24].try_into().unwrap())
}
fn key_of(code: &SyncCode) -> KeyName {
    let keys = Keys::new(code, "browser").unwrap();
    let sender = keys.ready([]).unwrap();
    name(&sender.seal(&place("r0", 1), b"").unwrap())
}

type Version = (u64, Vec<u8>);
type All = BTreeMap<String, Version>;

#[derive(Default)]
struct Server {
    engine: Engine,
    count: u64,
    /// Every value it ever saw. A dishonest server forgets nothing.
    seen: Vec<Vec<u8>>,
}
impl Server {
    /// False after a conflict.
    fn put(&mut self, who: &str, record: &str, base: u64, value: Vec<u8>) -> bool {
        let who = Principal::synthetic("a", who, vec![here()]).unwrap();
        self.count += 1;
        let change = Mutation {
            id: format!("m{}", self.count),
            record: record.into(),
            base_revision: base,
            schema_version: 1,
            operation: Operation::Put(value.clone()),
        };
        match self.engine.push(&who, &here(), &[change]) {
            Ok(_) => {
                self.seen.push(value);
                true
            }
            Err(Error::Conflict { .. }) => false,
            Err(e) => panic!("{e:?}"),
        }
    }
    fn all(&self) -> All {
        let who = Principal::synthetic("a", "any", vec![here()]).unwrap();
        let page = self.engine.pull(&who, &here(), 0, 100).unwrap();
        let version = |operation| match operation {
            Operation::Put(value) => value,
            Operation::Delete => unreachable!("nobody deletes here"),
        };
        page.events
            .into_iter()
            .map(|e| (e.record, (e.revision, version(e.operation))))
            .collect()
    }
}

struct Device {
    id: &'static str,
    keys: Keys,
    /// What this device goes by.
    accepted: All,
    /// What the server said last and the person has to look at, or what this
    /// device cannot open. It replaces nothing.
    waiting: All,
    /// Made while it was away, and locked at once, as a queue keeps it.
    unsent: Option<(String, Version)>,
    /// Every key that the person has typed here or given up.
    known: BTreeSet<KeyName>,
}
impl Device {
    fn new(id: &'static str, code: &SyncCode) -> Self {
        Self {
            id,
            keys: Keys::new(code, "browser").unwrap(),
            accepted: All::new(),
            waiting: All::new(),
            unsent: None,
            known: [key_of(code)].into(),
        }
    }
    /// Whatever this device sends, it knows the key of all that it has seen.
    fn put(&self, server: &mut Server, record: &str, base: u64, value: Vec<u8>) -> bool {
        assert!(self.values().all(|value| self.known.contains(&name(value))));
        server.put(self.id, record, base, value)
    }
    fn latest(&self, record: &str) -> u64 {
        let newest = self.waiting.get(record).or(self.accepted.get(record));
        newest.map_or(0, |version| version.0)
    }
    fn values(&self) -> impl Iterator<Item = &[u8]> {
        let all = self.accepted.values().chain(self.waiting.values());
        all.map(|version| &version.1[..])
    }
    fn read(&self, record: &str) -> Option<Vec<u8>> {
        let (revision, value) = self.accepted.get(record)?;
        let held = Held {
            revision: *revision,
            value,
        };
        match self.keys.open(&place(record, *revision), value, Some(held)) {
            Ok(Found::Current(it) | Found::Before(it) | Found::Waiting(it)) => Some(it.to_vec()),
            other => panic!("{} lost {record}: {other:?}", self.id),
        }
    }

    /// Takes in what the server says. False if it was caught lying.
    fn pull(&mut self, all: &All) -> bool {
        self.waiting.clear();
        let mut honest = true;
        for (record, (revision, value)) in all {
            let old = self.accepted.get(record);
            if old.is_some_and(|old| *revision <= old.0) {
                continue; // Nothing new.
            }
            let held = old.map(|(revision, value)| Held {
                revision: *revision,
                value,
            });
            let version = (*revision, value.clone());
            match self.keys.open(&place(record, *revision), value, held) {
                Ok(Found::Current(_)) => {
                    self.accepted.insert(record.clone(), version);
                }
                Ok(Found::Late(_)) | Err(OpenError::OtherKey(_)) => {
                    self.waiting.insert(record.clone(), version);
                }
                Err(OpenError::Unreadable) => honest = false,
                other => panic!("{other:?}"),
            }
        }
        honest
    }

    /// After another code, everything that waited is looked at once more.
    fn start(&mut self, code: &SyncCode) -> Result<(), ChangeError> {
        let all: Vec<_> = self.values().map(<[u8]>::to_vec).collect();
        self.keys.start(code, all.iter().map(|value| &value[..]))?;
        self.known.insert(key_of(code));
        let waiting = std::mem::take(&mut self.waiting);
        self.pull(&waiting);
        Ok(())
    }
    fn join(&mut self, code: &SyncCode) -> Result<(), ChangeError> {
        self.keys.join(code)?;
        self.known.insert(key_of(code));
        let waiting = std::mem::take(&mut self.waiting);
        self.pull(&waiting);
        Ok(())
    }

    /// Locks one more value again. True if there was one.
    fn move_one(&mut self, server: &mut Server) -> bool {
        let Ok(sender) = self.keys.ready(self.values()) else {
            return false;
        };
        for (record, (revision, value)) in &self.accepted {
            let held = Held {
                revision: *revision,
                value,
            };
            let place = place(record, *revision);
            let found = self.keys.open(&place, value, Some(held));
            if self.waiting.contains_key(record) || !matches!(found, Ok(Found::Before(_))) {
                continue;
            }
            let again = sender.again(&place, value, revision + 1).unwrap().unwrap();
            if self.put(server, record, *revision, again.clone()) {
                let moved = (record.clone(), (revision + 1, again));
                self.accepted.extend([moved]);
                return true;
            }
            // Another device was quicker. The next pull shows it.
        }
        false
    }

    /// The person looks at one value that is late or that waits for a device
    /// that is gone, and takes it unless a thief made it.
    fn decide_one(&mut self, server: &mut Server, gone: bool) -> Option<Vec<u8>> {
        let sender = self.keys.ready(self.values()).ok()?;
        let mine = self
            .accepted
            .iter()
            .filter(|(record, _)| gone && !self.waiting.contains_key(*record));
        for (record, (revision, value)) in self.waiting.iter().chain(mine) {
            let place = place(record, *revision);
            let held = Held {
                revision: *revision,
                value,
            };
            let held = (!self.waiting.contains_key(record)).then_some(held);
            let content = match self.keys.open(&place, value, held) {
                Ok(Found::Late(content) | Found::Waiting(content)) => content,
                _ => continue, // Settled and closed for good, or not in question.
            };
            let theirs = |content: &[u8]| content.starts_with(b"thief");
            let again = if theirs(&content) {
                // What this device had before goes on top of it.
                let mine = self.read(record).filter(|mine| !theirs(mine));
                let mine = mine.unwrap_or(b"nothing".into());
                sender.seal(&self::place(record, revision + 1), &mine)
            } else {
                sender.again(&place, value, revision + 1).unwrap()
            };
            let again = again.unwrap();
            if self.put(server, record, *revision, again.clone()) {
                let (record, content) = (record.clone(), content.to_vec());
                self.accepted.insert(record.clone(), (revision + 1, again));
                self.waiting.remove(&record);
                return Some(content);
            }
        }
        None
    }

    fn edit(&mut self, record: &str, content: &[u8]) {
        if self.unsent.is_some() || self.waiting.contains_key(record) {
            return;
        }
        let revision = self.latest(record) + 1;
        if let Ok(sender) = self.keys.ready(self.values()) {
            let value = sender.seal(&place(record, revision), content).unwrap();
            self.unsent = Some((record.into(), (revision, value)));
        }
    }

    /// Sends what was made earlier. After a change of the code it is locked
    /// again first, and after somebody else's change it is given up.
    fn send(&mut self, server: &mut Server) -> Option<(String, Vec<u8>)> {
        let sender = self.keys.ready(self.values()).ok()?;
        let (record, (revision, value)) = self.unsent.clone()?;
        let place = place(&record, revision);
        let content = match self.keys.open(&place, &value, None).unwrap() {
            Found::Current(content) | Found::Late(content) => content,
            other => panic!("nothing was held: {other:?}"),
        };
        let value = sender.again(&place, &value, revision).unwrap().unwrap();
        self.unsent = None;
        let sent = self.put(server, &record, revision - 1, value.clone());
        sent.then(|| {
            self.accepted.insert(record.clone(), (revision, value));
            (record, content.to_vec())
        })
    }
}

#[derive(Debug, Default)]
struct Told {
    moved: u64,
    late: u64,
    /// The code changed again before the last change was finished.
    further: u64,
    third: u64,
    lies: u64,
}

fn history(seed: u64, honest: bool, told: &mut Told) {
    let mut chance = Chance(seed);
    let mut server = Server::default();
    let first = SyncCode::generate().unwrap();
    let thief = Keys::new(&first, "browser").unwrap();
    let first_key = key_of(&first);
    let mut devices = ["phone", "laptop", "tablet"].map(|id| Device::new(id, &first));
    let mut codes = vec![first];
    // What the person wrote last, by record, and everything they ever wrote.
    let mut truth: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut written: BTreeSet<Vec<u8>> = [b"nothing".to_vec()].into();

    for step in 0..70 {
        let device = &mut devices[chance.below(3) as usize];
        let record = format!("r{}", chance.below(RECORDS));
        let changed = codes.len() > 1;
        match chance.below(12) {
            0..3 => device.edit(&record, format!("{} {step}", device.id).as_bytes()),
            3 | 4 => {
                if let Some((record, content)) = device.send(&mut server) {
                    written.insert(content.clone());
                    truth.insert(record, content);
                }
            }
            5 | 6 => {
                let mut all = server.all();
                if !honest && chance.one_in(3) && !all.is_empty() {
                    // Another value in the place of the right one, or an old one,
                    // perhaps as a version that does not exist.
                    let at = chance.below(server.seen.len() as u64) as usize;
                    let target = chance.below(all.len() as u64) as usize;
                    let version = all.values_mut().nth(target).unwrap();
                    version.0 += chance.below(3);
                    version.1 = server.seen[at].clone();
                }
                told.lies += u64::from(!device.pull(&all));
            }
            7 | 8 if changed => told.moved += u64::from(device.move_one(&mut server)),
            9 if changed => {
                if let Some(content) = device.decide_one(&mut server, chance.one_in(8)) {
                    told.late += 1;
                    assert!(content.starts_with(b"thief") || written.contains(&content));
                }
            }
            10 if changed => {
                let code = &codes[chance.below(codes.len() as u64) as usize];
                let _ = device.join(code);
            }
            11 if codes.len() < 4 && step > 15 && chance.one_in(2) => {
                let code = SyncCode::generate().unwrap();
                // If the server hides the last change from a device, only the
                // person can know about it, and makes the next one elsewhere.
                let last = codes.last().unwrap();
                let last = device.keys.clone().join(last) == Err(ChangeError::Same);
                if (honest || last) && device.start(&code).is_ok() {
                    told.further += u64::from(changed);
                    codes.push(code);
                }
            }
            _ if !honest && changed => {
                // The thief's device was removed, but the server helps.
                let base = server.all().get(&record).map_or(0, |version| version.0);
                let sender = thief.ready([]).unwrap();
                let content = format!("thief {step}");
                let value = sender.seal(&place(&record, base + 1), content.as_bytes());
                assert!(server.put("tablet", &record, base, value.unwrap()));
            }
            _ => {}
        }
        for device in &devices {
            for (record, (_, value)) in &device.accepted {
                let content = device.read(record).unwrap();
                let fooled = !honest && name(value) == first_key;
                assert!(fooled || written.contains(&content), "{seed}: {content:?}");
            }
        }
    }

    // In the end the person brings all devices to one code. If the last one has
    // ended somewhere, only a new one helps.
    let mut last = codes.last().unwrap().clone();
    let try_all = |devices: &mut [Device; 3], code: &SyncCode| {
        let done: Vec<_> = devices.iter_mut().map(|d| d.join(code)).collect();
        let fine = |done: &_| matches!(done, Ok(()) | Err(ChangeError::Same));
        done.iter().all(fine)
    };
    if codes.len() > 1 && !try_all(&mut devices, &last) {
        told.third += 1;
        last = SyncCode::generate().unwrap();
        assert!(try_all(&mut devices, &last), "a new code always works");
    }
    let end = Keys::new(&last, "browser").unwrap();
    for round in 0.. {
        assert!(round < 200, "{seed}: no end");
        let mut busy = false;
        for device in &mut devices {
            device.pull(&server.all());
            // By now an unknown key belongs to an earlier code that this device
            // never had. The person says so, and another device moves the value.
            while let Err(names) = device.keys.ready(device.values()) {
                for name in names {
                    assert!(device.keys.settle(name));
                    device.known.insert(name);
                }
            }
            if let Some((record, content)) = device.send(&mut server) {
                written.insert(content.clone());
                truth.insert(record, content);
                busy = true;
            }
            // The device that made the last code may be gone, so in the end the
            // person looks at what waits for it.
            let gone = round > 20;
            busy |= device.move_one(&mut server);
            busy |= device.decide_one(&mut server, gone).is_some();
            busy |= !gone;
        }
        if !busy {
            break;
        }
    }
    let all = server.all();
    for (record, (revision, value)) in &all {
        let opened = end.open(&place(record, *revision), value, None);
        let Ok(Found::Current(content)) = opened else {
            panic!("{seed}: {record} was left behind: {opened:?}");
        };
        for device in &devices {
            let read = device.read(record);
            assert_eq!(read.as_deref(), Some(&content[..]), "{seed} {record}");
        }
        assert!(written.contains(&*content), "{seed}: {content:?}");
        if honest {
            assert_eq!(Some(&*content), truth.get(record), "{seed}: {record}");
        }
        if codes.len() > 1 {
            // Whoever kept only the first code reads nothing.
            let read = thief.open(&place(record, *revision), value, None);
            assert_eq!(read, Err(OpenError::OtherKey(name(value))));
        }
    }
    assert!(truth.keys().all(|record| all.contains_key(record)));
}

fn run(honest: bool) -> Told {
    let mut told = Told::default();
    for seed in 1..=2000 {
        history(seed * 7919, honest, &mut told);
    }
    println!("honest {honest}: {told:?}");
    // Otherwise the histories would not test what they should.
    assert!(told.moved > 1000 && told.late > 200 && told.further > 200 && told.third > 10);
    told
}

#[test]
fn nothing_is_lost_when_the_code_changes() {
    assert_eq!(run(true).lies, 0);
}

#[test]
fn a_dishonest_server_and_a_thief_get_nothing_in() {
    assert!(run(false).lies > 200);
}
