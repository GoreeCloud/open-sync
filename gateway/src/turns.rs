//! One request at a time, with the launcher first in line and the people behind
//! it taking turns.
//!
//! A plain lock is not fair. A device that never stops asking could keep
//! everyone else waiting, and the launcher for so long that it gives up on the
//! gateway.
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// Requests that one device or one person may have waiting or being served.
/// Two for a device, so that it can repeat a request whose answer it lost.
const DEVICE_PLACES: usize = 2;
const PERSON_PLACES: usize = 4;

#[derive(Debug, Eq, PartialEq)]
pub enum NoTurn {
    /// This device or person has enough requests waiting already.
    Busy,
    /// A request failed half-way, so the state behind it is unknown.
    Broken,
}

#[derive(Default)]
struct Line {
    launcher: bool,
    serving: bool,
    here: Vec<Ticket>,
    tickets: u64,
    /// When each person, and each of their devices, last had a turn.
    people: BTreeMap<String, u64>,
    devices: BTreeMap<(String, String), u64>,
}
struct Ticket {
    number: u64,
    who: (String, String),
    waiting: bool,
}
impl Line {
    /// The person served longest ago is next, with their device served longest
    /// ago. Among equals, whoever came first.
    fn next(&self) -> Option<u64> {
        self.here
            .iter()
            .filter(|t| t.waiting)
            .min_by_key(|t| {
                let person = self.people.get(&t.who.0).copied().unwrap_or(0);
                let device = self.devices.get(&t.who).copied().unwrap_or(0);
                (person, device, t.number)
            })
            .map(|t| t.number)
    }
    fn number(&mut self) -> u64 {
        self.tickets += 1;
        self.tickets
    }
}

pub struct Turns<T> {
    value: Mutex<T>,
    line: Mutex<Line>,
    moved: Condvar,
}
impl<T> Turns<T> {
    pub fn new(value: T) -> Self {
        Self {
            value: Mutex::new(value),
            line: Mutex::default(),
            moved: Condvar::new(),
        }
    }
    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.line().here.iter().filter(|t| t.waiting).count()
    }
    /// Waits for at most the request being served now.
    pub fn launcher(&self) -> Result<Turn<'_, T>, NoTurn> {
        let mut line = self.line();
        line.launcher = true;
        while line.serving {
            line = self.wait(line);
        }
        line.serving = true;
        drop(line);
        self.begin(None)
    }
    /// Waits for the launcher, the request being served now, and at most one
    /// request of each other person who is waiting.
    pub fn client(&self, account: &str, device: &str) -> Result<Turn<'_, T>, NoTurn> {
        let who = (account.to_owned(), device.to_owned());
        let mut line = self.line();
        let person = line.here.iter().filter(|t| t.who.0 == who.0).count();
        let own = line.here.iter().filter(|t| t.who == who).count();
        if own >= DEVICE_PLACES || person >= PERSON_PLACES {
            return Err(NoTurn::Busy);
        }
        let number = line.number();
        line.here.push(Ticket {
            number,
            who: who.clone(),
            waiting: true,
        });
        while line.serving || line.launcher || line.next() != Some(number) {
            line = self.wait(line);
        }
        line.serving = true;
        let now = line.number();
        line.people.insert(who.0.clone(), now);
        line.devices.insert(who, now);
        for ticket in &mut line.here {
            ticket.waiting &= ticket.number != number;
        }
        drop(line);
        self.begin(Some(number))
    }
    fn wait<'a>(&self, line: MutexGuard<'a, Line>) -> MutexGuard<'a, Line> {
        self.moved
            .wait(line)
            .unwrap_or_else(PoisonError::into_inner)
    }
    fn begin(&self, ticket: Option<u64>) -> Result<Turn<'_, T>, NoTurn> {
        let leave = Leave {
            turns: self,
            ticket,
        };
        let held = self.value.lock().map_err(|_| NoTurn::Broken)?;
        Ok(Turn {
            held,
            _leave: leave,
        })
    }
}

/// Dropped in this order: the value is free before the next turn begins.
pub struct Turn<'a, T> {
    held: MutexGuard<'a, T>,
    _leave: Leave<'a, T>,
}
struct Leave<'a, T> {
    turns: &'a Turns<T>,
    /// None for the launcher.
    ticket: Option<u64>,
}
impl<T> Drop for Leave<'_, T> {
    fn drop(&mut self) {
        let mut line = self.turns.line();
        line.serving = false;
        match self.ticket {
            Some(number) => line.here.retain(|t| t.number != number),
            None => line.launcher = false,
        }
        drop(line);
        self.turns.moved.notify_all();
    }
}
impl<T> Deref for Turn<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.held
    }
}
impl<T> DerefMut for Turn<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.held
    }
}

#[cfg(test)]
impl<T> std::fmt::Debug for Turn<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Turn")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    type Log = Arc<Turns<Vec<String>>>;

    /// Starts a request and returns once it stands in line.
    fn queue(turns: &Log, account: &'static str, device: &'static str) -> JoinHandle<()> {
        let before = turns.line().here.len();
        let shared = turns.clone();
        let thread = std::thread::spawn(move || {
            let mut turn = shared.client(account, device).unwrap();
            turn.push(format!("{account}/{device}"));
        });
        until(|| turns.line().here.len() > before);
        thread
    }
    fn until(check: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !check() {
            assert!(Instant::now() < end, "did not happen in time");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn the_launcher_is_next_even_behind_clients_that_already_wait() {
        let turns = Log::new(Turns::new(Vec::new()));
        let held = turns.client("a", "phone").unwrap();
        let mut waiting: Vec<_> = ["b", "c", "d", "e"]
            .map(|account| queue(&turns, account, "phone"))
            .into();
        let first = turns.clone();
        waiting.push(std::thread::spawn(move || {
            first.launcher().unwrap().push("launcher".into());
        }));
        until(|| turns.line().launcher);
        drop(held);
        for thread in waiting {
            thread.join().unwrap();
        }
        let order = turns.launcher().unwrap();
        assert_eq!((order.len(), order[0].as_str()), (5, "launcher"));
    }

    #[test]
    fn people_and_then_their_devices_take_turns() {
        let turns = Log::new(Turns::new(Vec::new()));
        let held = turns.client("a", "phone").unwrap();
        // Alex was here first, with more than one device and request.
        let waiting = [
            ("a", "phone"),
            ("a", "laptop"),
            ("a", "tablet"),
            ("b", "phone"),
            ("b", "phone"),
            ("c", "phone"),
        ]
        .map(|(account, device)| queue(&turns, account, device));
        drop(held);
        for thread in waiting {
            thread.join().unwrap();
        }
        assert_eq!(
            *turns.launcher().unwrap(),
            ["b/phone", "c/phone", "a/laptop", "b/phone", "a/tablet", "a/phone"]
        );
    }

    #[test]
    fn a_device_and_a_person_can_only_have_so_much_waiting() {
        let turns = Log::new(Turns::new(Vec::new()));
        // On a thread of its own, so that a missing limit fails instead of waiting.
        let busy = |account: &'static str, device: &'static str| {
            let (shared, (tell, told)) = (turns.clone(), mpsc::channel());
            std::thread::spawn(move || tell.send(shared.client(account, device).err()));
            let refused = told.recv_timeout(Duration::from_secs(10));
            assert_eq!(refused, Ok(Some(NoTurn::Busy)), "{account}/{device}");
        };
        let held = turns.client("a", "phone").unwrap();
        let mut waiting = vec![queue(&turns, "a", "phone")];
        busy("a", "phone");
        waiting.push(queue(&turns, "a", "laptop"));
        waiting.push(queue(&turns, "a", "tablet"));
        busy("a", "laptop");
        busy("a", "desktop");
        // The same device name of another person has places of its own.
        waiting.push(queue(&turns, "b", "phone"));
        waiting.push(queue(&turns, "b", "phone"));
        busy("b", "phone");
        drop(held);
        for thread in waiting {
            thread.join().unwrap();
        }
        // A finished request gives its place back, and so did the refusals.
        assert!(turns.line().here.is_empty());
        for _ in 0..PERSON_PLACES * 2 {
            drop(turns.client("a", "phone").unwrap());
        }
    }

    #[test]
    fn a_failed_request_stops_everyone() {
        let turns = Arc::new(Turns::new(()));
        let failing = turns.clone();
        let _ = std::thread::spawn(move || {
            let _held = failing.client("a", "phone").unwrap();
            panic!("expected in this test");
        })
        .join();
        assert_eq!(turns.client("b", "phone").err(), Some(NoTurn::Broken));
        assert_eq!(turns.launcher().err(), Some(NoTurn::Broken));
    }
}
