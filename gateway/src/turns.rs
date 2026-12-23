//! One request at a time, with the launcher first in line.
//!
//! A plain lock is not fair. With a slow Identity and many waiting devices the
//! launcher could be kept waiting for so long that it gives up on the gateway.
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// A request failed half-way, so the state behind it is unknown.
#[derive(Debug)]
pub struct Broken;

pub struct Turns<T> {
    value: Mutex<T>,
    launcher: AtomicBool,
}
impl<T> Turns<T> {
    pub fn new(value: T) -> Self {
        Self {
            value: Mutex::new(value),
            launcher: AtomicBool::new(false),
        }
    }
    /// Waits for at most the request being served now.
    pub fn launcher(&self) -> Result<LauncherTurn<'_, T>, Broken> {
        self.launcher.store(true, Ordering::SeqCst);
        match self.value.lock() {
            Ok(held) => Ok(LauncherTurn { turns: self, held }),
            Err(_) => Err(Broken),
        }
    }
    pub fn client(&self) -> Result<MutexGuard<'_, T>, Broken> {
        loop {
            while self.launcher.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            let held = self.value.lock().map_err(|_| Broken)?;
            if !self.launcher.load(Ordering::SeqCst) {
                return Ok(held);
            }
        }
    }
}
pub struct LauncherTurn<'a, T> {
    turns: &'a Turns<T>,
    held: MutexGuard<'a, T>,
}
impl<T> Drop for LauncherTurn<'_, T> {
    fn drop(&mut self) {
        self.turns.launcher.store(false, Ordering::SeqCst);
    }
}
impl<T> Deref for LauncherTurn<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.held
    }
}
impl<T> DerefMut for LauncherTurn<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.held
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn the_launcher_is_next_even_behind_clients_that_already_wait() {
        for _ in 0..5 {
            let turns = Arc::new(Turns::new(Vec::new()));
            let held = turns.client().unwrap();
            let mut waiting: Vec<_> = (0..8)
                .map(|_| {
                    let turns = turns.clone();
                    std::thread::spawn(move || turns.client().unwrap().push("client"))
                })
                .collect();
            std::thread::sleep(Duration::from_millis(50));
            let first = turns.clone();
            waiting.push(std::thread::spawn(move || {
                first.launcher().unwrap().push("launcher");
            }));
            let until = Instant::now() + Duration::from_secs(5);
            while !turns.launcher.load(Ordering::SeqCst) {
                assert!(Instant::now() < until, "the launcher never asked");
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(held);
            for thread in waiting {
                thread.join().unwrap();
            }
            let order = turns.client().unwrap();
            assert_eq!((order.len(), order[0]), (9, "launcher"));
        }
    }

    #[test]
    fn a_failed_request_stops_everyone() {
        let turns = Arc::new(Turns::new(()));
        let failing = turns.clone();
        let _ = std::thread::spawn(move || {
            let _held = failing.client().unwrap();
            panic!("expected in this test");
        })
        .join();
        assert!(turns.client().is_err());
        assert!(turns.launcher().is_err());
    }
}
