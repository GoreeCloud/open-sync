//! How much one address may ask for, decided before its request is read.
//!
//! An address proves nothing, so it never lets anyone in. It only decides who
//! has to wait when too many ask at once. Addresses where somebody has signed in
//! keep places that strangers cannot take. Addresses stay in memory and are
//! never written down.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Requests that are read or answered at the same time. Each can hold one
/// largest request in memory, so together about 140 MB at most.
const PLACES: Share = Share {
    together: 40,
    each: 24,
};
const STRANGERS: Share = Share {
    together: 8,
    each: 4,
};
struct Share {
    together: usize,
    each: usize,
}

/// Requests that a new address may waste, and how fast they come back.
const TRIES: f64 = 30.0;
const NEW_TRY: Duration = Duration::from_secs(2);

/// How long an address is known after somebody there was signed in.
const KNOWN_FOR: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_KNOWN: usize = 1024;
/// Bounds the memory. Beyond it, new addresses share one allowance.
const MAX_ADDRESSES: usize = 4096;

/// Who turned out to have sent a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Caller {
    /// Not an approved device, or not a request at all.
    Stranger,
    /// An approved device without a valid sign-in.
    Device,
    Person,
}

/// Why a request is not even read. Asking again later may work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Crowded {
    /// This address asks for too much.
    Address,
    /// Others have taken all places of this kind.
    Everyone,
}

/// The addresses that one connection usually has.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Home {
    /// A program of the socket's owner, without a proxy.
    Local,
    /// An IPv6 home has a whole /64, so single addresses would limit nobody.
    Net(IpAddr),
    /// Everyone new when there are too many addresses.
    Rest,
}
impl Home {
    fn of(address: Option<IpAddr>) -> Self {
        match address.map(|a| a.to_canonical()) {
            None => Self::Local,
            Some(IpAddr::V6(a)) => {
                let network = a.to_bits() >> 64 << 64;
                Self::Net(Ipv6Addr::from_bits(network).into())
            }
            Some(v4) => Self::Net(v4),
        }
    }
}

struct Seen {
    places: usize,
    known_until: Option<Instant>,
    tries: f64,
    counted: Instant,
}
impl Seen {
    fn new(now: Instant) -> Self {
        Self {
            places: 0,
            known_until: None,
            tries: TRIES,
            counted: now,
        }
    }
    fn refresh(&mut self, now: Instant) {
        let passed = now.saturating_duration_since(self.counted);
        self.tries = TRIES.min(self.tries + passed.as_secs_f64() / NEW_TRY.as_secs_f64());
        self.counted = now;
        self.known_until = self.known_until.filter(|until| *until > now);
    }
    /// Forgetting it changes nothing.
    fn is_as_new(&self) -> bool {
        self.places == 0 && self.known_until.is_none() && self.tries >= TRIES
    }
}

#[derive(Default)]
struct State {
    homes: HashMap<Home, Seen>,
    known: usize,
    strangers: usize,
}
#[derive(Clone, Default)]
pub struct Visitors(Arc<Mutex<State>>);

/// One place, given back when it is dropped.
pub struct Place {
    visitors: Visitors,
    home: Home,
    /// Differs from `home` only when new addresses share one allowance.
    address: Home,
    known: bool,
}

impl Visitors {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `from` is the address that the proxy saw, or nothing without a proxy.
    pub fn enter(&self, from: Option<IpAddr>, now: Instant) -> Result<Place, Crowded> {
        let address = Home::of(from);
        let mut state = self.state();
        let home = state.find(address, now);
        let State {
            homes,
            known,
            strangers,
        } = &mut *state;
        let seen = homes.entry(home).or_insert_with(|| Seen::new(now));
        seen.refresh(now);
        let welcome = home == Home::Local || seen.known_until.is_some();
        let (taken, share) = if welcome {
            (known, PLACES)
        } else {
            (strangers, STRANGERS)
        };
        if seen.places >= share.each || !welcome && seen.tries < 1.0 {
            return Err(Crowded::Address);
        }
        if *taken >= share.together {
            return Err(Crowded::Everyone);
        }
        *taken += 1;
        seen.places += 1;
        Ok(Place {
            visitors: self.clone(),
            home,
            address,
            known: welcome,
        })
    }
}
impl State {
    /// Where to count this address.
    fn find(&mut self, address: Home, now: Instant) -> Home {
        if self.homes.contains_key(&address) || self.homes.len() < MAX_ADDRESSES {
            return address;
        }
        self.homes.retain(|_, seen| {
            seen.refresh(now);
            !seen.is_as_new()
        });
        if self.homes.len() < MAX_ADDRESSES {
            address
        } else {
            Home::Rest
        }
    }
    fn welcome(&mut self, address: Home, now: Instant) {
        if address == Home::Local {
            return;
        }
        let known = |seen: &Seen| seen.known_until.is_some();
        let new = !self.homes.get(&address).is_some_and(known);
        if new && self.homes.values().filter(|s| known(s)).count() >= MAX_KNOWN {
            // The one that signed in longest ago makes room.
            let oldest = self.homes.values_mut().filter(|s| s.known_until.is_some());
            if let Some(oldest) = oldest.min_by_key(|s| s.known_until) {
                oldest.known_until = None;
            }
        }
        let seen = self.homes.entry(address).or_insert_with(|| Seen::new(now));
        seen.known_until = Some(now + KNOWN_FOR);
    }
}
impl Place {
    /// Whether somebody has signed in from this address lately.
    pub fn is_known(&self) -> bool {
        self.known
    }
    /// Learns from what the request turned out to be.
    pub fn finish(self, caller: Caller, now: Instant) {
        let mut state = self.visitors.state();
        match caller {
            Caller::Person => state.welcome(self.address, now),
            Caller::Device => {}
            Caller::Stranger => {
                if let Some(seen) = state.homes.get_mut(&self.home) {
                    seen.refresh(now);
                    seen.tries = (seen.tries - 1.0).max(0.0);
                }
            }
        }
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        let mut state = self.visitors.state();
        if self.known {
            state.known -= 1;
        } else {
            state.strangers -= 1;
        }
        // It is still there: an address with a place in use is never forgotten.
        if let Some(seen) = state.homes.get_mut(&self.home) {
            seen.places -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(n: u32) -> Option<IpAddr> {
        Some(IpAddr::V4((0x0a00_0000 + n).into()))
    }
    fn take(visitors: &Visitors, from: Option<IpAddr>, count: usize, now: Instant) -> Vec<Place> {
        (0..count)
            .map(|_| visitors.enter(from, now).expect("a place"))
            .collect()
    }
    fn refused(visitors: &Visitors, from: Option<IpAddr>, now: Instant) -> Option<Crowded> {
        visitors.enter(from, now).err()
    }
    fn sign_in(visitors: &Visitors, from: Option<IpAddr>, now: Instant) {
        let place = visitors.enter(from, now).expect("a place");
        place.finish(Caller::Person, now);
    }

    #[test]
    fn strangers_never_take_the_places_of_people_who_signed_in() {
        let (visitors, now) = (Visitors::default(), Instant::now());
        sign_in(&visitors, at(1), now);
        sign_in(&visitors, at(2), now);
        let one = take(&visitors, at(9), STRANGERS.each, now);
        assert_eq!(refused(&visitors, at(9), now), Some(Crowded::Address));
        let two = take(&visitors, at(8), STRANGERS.each, now);
        assert_eq!(refused(&visitors, at(7), now), Some(Crowded::Everyone));
        // One home cannot take everything either.
        let family = take(&visitors, at(1), PLACES.each, now);
        assert!(family.iter().all(Place::is_known) && !one[0].is_known());
        assert_eq!(refused(&visitors, at(1), now), Some(Crowded::Address));
        let others = take(&visitors, at(2), PLACES.together - PLACES.each, now);
        assert_eq!(refused(&visitors, at(2), now), Some(Crowded::Everyone));
        assert_eq!(refused(&visitors, None, now), Some(Crowded::Everyone));
        drop(one);
        assert_eq!(refused(&visitors, at(7), now), None);
        drop((two, others, family));
        assert!(visitors.state().homes.values().all(|s| s.places == 0));
        // Nobody is refused once the crowd has left.
        take(&visitors, at(1), PLACES.each, now);
        take(&visitors, at(9), STRANGERS.each, now);
        take(&visitors, None, PLACES.each, now);
    }

    #[test]
    fn wasted_requests_use_up_the_tries_of_a_new_address_only() {
        let (visitors, start) = (Visitors::default(), Instant::now());
        let waste = |from, count, now| {
            for _ in 0..count {
                let place = visitors.enter(from, now).expect("a place");
                place.finish(Caller::Stranger, now);
            }
        };
        let tries = TRIES as usize;
        waste(at(9), tries, start);
        assert_eq!(refused(&visitors, at(9), start), Some(Crowded::Address));
        assert_eq!(refused(&visitors, at(8), start), None);
        // They come back one by one, and never more than at the beginning.
        let later = start + NEW_TRY - Duration::from_millis(1);
        assert_eq!(refused(&visitors, at(9), later), Some(Crowded::Address));
        waste(at(9), 1, start + NEW_TRY);
        assert!(refused(&visitors, at(9), start + NEW_TRY).is_some());
        let much_later = start + NEW_TRY * 1000;
        waste(at(9), tries, much_later);
        assert!(refused(&visitors, at(9), much_later).is_some());
        // An approved device that has to sign in again uses up nothing.
        for _ in 0..tries * 2 {
            let place = visitors.enter(at(7), start).expect("a place");
            place.finish(Caller::Device, start);
        }
        // A removed device cannot lock out the rest of its home, nor can a
        // local program lock out another one.
        sign_in(&visitors, at(1), start);
        waste(at(1), tries * 2, start);
        waste(None, tries * 2, start);
        assert_eq!(refused(&visitors, at(1), start), None);
        assert_eq!(refused(&visitors, None, start), None);
    }

    #[test]
    fn an_address_is_known_for_a_week_after_the_last_sign_in() {
        let (visitors, start) = (Visitors::default(), Instant::now());
        let known = |n, now| visitors.enter(at(n), now).unwrap().is_known();
        assert!(!known(1, start) && !known(2, start));
        sign_in(&visitors, at(1), start);
        sign_in(&visitors, at(2), start);
        let almost = start + KNOWN_FOR - Duration::from_secs(1);
        assert!(known(1, almost) && known(2, almost));
        // Only the second one signs in again.
        sign_in(&visitors, at(2), almost);
        assert!(!known(1, start + KNOWN_FOR));
        assert!(known(2, start + KNOWN_FOR));
    }

    #[test]
    fn one_connection_counts_as_one_address() {
        let ip = |text: &str| Some(text.parse().unwrap());
        for (a, b, same) in [
            ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", true),
            ("2001:db8:1:2::1", "2001:db8:1:3::1", false),
            ("192.0.2.1", "::ffff:192.0.2.1", true),
            ("192.0.2.1", "192.0.2.2", false),
        ] {
            assert_eq!(Home::of(ip(a)) == Home::of(ip(b)), same, "{a} {b}");
        }
        assert_ne!(Home::of(None), Home::of(ip("0.0.0.0")));
    }

    #[test]
    fn many_addresses_use_little_memory_and_lock_nobody_out_who_signed_in() {
        let (visitors, now) = (Visitors::default(), Instant::now());
        sign_in(&visitors, at(0), now);
        for n in 1..MAX_ADDRESSES as u32 {
            let place = visitors.enter(at(n), now).expect("a place");
            place.finish(Caller::Stranger, now);
        }
        // From here on, new addresses share one allowance.
        for n in 0..TRIES as u32 {
            let place = visitors.enter(at(1 << 20 | n), now).expect("a place");
            place.finish(Caller::Stranger, now);
        }
        assert_eq!(refused(&visitors, at(1 << 21), now), Some(Crowded::Address));
        assert!(visitors.state().homes.len() <= MAX_ADDRESSES + 1);
        assert!(visitors.enter(at(0), now).unwrap().is_known());
        // Somebody who gets in from a new address is known there.
        let later = now + NEW_TRY;
        visitors.0.lock().unwrap().homes.values_mut().for_each(|s| {
            s.refresh(later);
            s.tries = 1.0;
        });
        sign_in(&visitors, at(1 << 21), later);
        assert!(visitors.enter(at(1 << 21), later).unwrap().is_known());
        assert!(!visitors.enter(at(1 << 23), later).unwrap().is_known());
        // Addresses that wasted nothing lately are forgotten.
        let much_later = now + NEW_TRY * 100;
        take(&visitors, at(1 << 22), 1, much_later);
        assert_eq!(visitors.state().homes.len(), 3);

        // Those who signed in are bounded as well. The oldest makes room.
        for n in 0..=MAX_KNOWN as u32 {
            sign_in(&visitors, at(n), much_later + Duration::from_secs(n.into()));
        }
        let end = much_later + Duration::from_secs(MAX_KNOWN as u64);
        let known = |n| visitors.enter(at(n), end).unwrap().is_known();
        assert!(!known(0) && !known(1 << 21) && known(MAX_KNOWN as u32));
        let state = visitors.state();
        let count = state.homes.values().filter(|s| s.known_until.is_some());
        assert_eq!(count.count(), MAX_KNOWN);
    }
}
