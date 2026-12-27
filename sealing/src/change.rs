//! What a device does when the sync code changes, for example after a loss.
//!
//! The person makes a new code on one device and types it on the others. Until
//! then, values under the old and the new code lie side by side. These rules
//! make sure that nothing is lost meanwhile, that nobody who has only the old
//! code can read or slip in anything new, and that an app cannot forget them.
use crate::code::AppKey;
use crate::form::{parts, KeyName, NAME};
use crate::value::{OpenError, Place, SealError};
use crate::SyncCode;
use std::collections::BTreeSet;
use std::fmt;
use zeroize::Zeroizing;

const VERSION: u8 = 1;
/// More code changes than a person makes in a lifetime.
const MOST: usize = 255;

/// The keys of one app on one device: the one in use, those that have ended, and
/// what the person said about others.
#[derive(Clone, Eq, PartialEq)]
pub struct Keys {
    current: AppKey,
    /// They still open what this device already had. They never lock again.
    ended: Vec<Ended>,
    /// Not the newer code, said the person.
    settled: BTreeSet<KeyName>,
}
#[derive(Clone, Eq, PartialEq)]
struct Ended {
    key: AppKey,
    /// Whether it ended with a new code made here, and not somewhere else some
    /// time before.
    here: bool,
}
impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keys({}, secret)", self.current.app())
    }
}

/// A value as this device already had it before it met it again.
#[derive(Clone, Copy, Debug)]
pub struct Held<'a> {
    pub revision: u64,
    pub value: &'a [u8],
}

/// What a value turned out to be.
#[derive(Debug, Eq, PartialEq)]
pub enum Found {
    /// Under the code in use.
    Current(Zeroizing<Vec<u8>>),
    /// Under an earlier code, and exactly what this device had when the person
    /// made the next code on it. Lock it again with [`Sender::again`].
    Before(Zeroizing<Vec<u8>>),
    /// Under an earlier code, and exactly what this device already had, but the
    /// next code was made on another device. Go on using it and leave it to that
    /// device to lock it again. It may have come from somebody who has only the
    /// old code, after that code had ended. If the other device is gone, show
    /// it, and lock it again only if the person says so.
    Waiting(Zeroizing<Vec<u8>>),
    /// Under an earlier code, and new to this device. Another device may have
    /// been away, or somebody who has only the old code wrote it. Keep what is
    /// there, show this, and take it only if the person says so.
    Late(Zeroizing<Vec<u8>>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeError {
    /// This code is in use already.
    Same,
    /// This code has ended here, and somebody else may have it. If two devices
    /// have changed the code at the same time, only a third one helps.
    Ended,
    /// There is no room for another change.
    TooMany,
    /// A newer code may exist already; see [`Keys::ready`].
    Unknown,
}

impl Keys {
    /// For a new device or a new app. Nothing if Open Sync allows no such name.
    pub fn new(code: &SyncCode, app: &str) -> Option<Self> {
        Some(Self {
            current: code.app_key(app)?,
            ended: Vec::new(),
            settled: BTreeSet::new(),
        })
    }

    /// The person made this code just now, on this device. Get what is new from
    /// the server first. What this device has then is locked again by it, and so
    /// is everything that it has not sent yet; see [`Sender::again`].
    ///
    /// `all` is the same as for [`ready`](Self::ready). A device that has missed
    /// a change must not make the next one.
    pub fn start<'a>(
        &mut self,
        code: &SyncCode,
        all: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), ChangeError> {
        self.ready(all).map_err(|_| ChangeError::Unknown)?;
        self.change(code, true)
    }

    /// The person made this code on another device and typed it here. Everything
    /// that is not sent yet has to be locked again; see [`Sender::again`].
    pub fn join(&mut self, code: &SyncCode) -> Result<(), ChangeError> {
        self.change(code, false)
    }

    fn change(&mut self, code: &SyncCode, here: bool) -> Result<(), ChangeError> {
        // The app name was valid before.
        let new = code.app_key(self.current.app()).ok_or(ChangeError::Same)?;
        if new.name() == self.current.name() {
            return Err(ChangeError::Same);
        }
        if self.ended(new.name()).is_some() {
            return Err(ChangeError::Ended);
        }
        if self.ended.len() >= MOST {
            return Err(ChangeError::TooMany);
        }
        self.settled.remove(&new.name());
        let key = std::mem::replace(&mut self.current, new);
        self.ended.push(Ended { key, here });
        Ok(())
    }

    /// The person says that this unknown key does not belong to a newer code,
    /// so that the app may send again. What is locked with it stays closed.
    /// False if there is nothing to settle or no room for it.
    pub fn settle(&mut self, name: KeyName) -> bool {
        self.is_unknown(name) && self.settled.len() < MOST && self.settled.insert(name)
    }

    fn ended(&self, name: KeyName) -> Option<&Ended> {
        self.ended.iter().find(|ended| ended.key.name() == name)
    }
    fn is_unknown(&self, name: KeyName) -> bool {
        name != self.current.name() && self.ended(name).is_none() && !self.settled.contains(&name)
    }

    /// `held` is what this device has for this record, if anything.
    pub fn open(
        &self,
        place: &Place<'_>,
        value: &[u8],
        held: Option<Held<'_>>,
    ) -> Result<Found, OpenError> {
        let name = parts(value).ok_or(OpenError::UnknownForm)?.key;
        let Some(ended) = self.ended(name) else {
            return self.current.open(place, value).map(Found::Current);
        };
        let content = ended.key.open(place, value)?;
        let same = held.is_some_and(|h| h.revision == place.revision && h.value == value);
        Ok(match (same, ended.here) {
            (true, true) => Found::Before(content),
            (true, false) => Found::Waiting(content),
            (false, _) => Found::Late(content),
        })
    }

    /// Nothing can be locked without this. It takes every value that the server
    /// has for this app, as far as this device knows. If one is locked with an
    /// unknown key, the code may have been changed elsewhere: ask the person to
    /// type the new one, or to [settle](Self::settle) it.
    pub fn ready<'a>(
        &self,
        all: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Sender<'_>, BTreeSet<KeyName>> {
        let names = all.into_iter().filter_map(|value| Some(parts(value)?.key));
        let unknown: BTreeSet<_> = names.filter(|name| self.is_unknown(*name)).collect();
        if unknown.is_empty() {
            Ok(Sender(self))
        } else {
            Err(unknown)
        }
    }

    /// Belongs in the protected storage of the device and nowhere else.
    pub fn to_stored(&self) -> Zeroizing<Vec<u8>> {
        let keys = AppKey::STORED + self.ended.len() * (AppKey::STORED + 1);
        let size = 3 + keys + self.settled.len() * NAME;
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        // Both counts are at most 255.
        out.extend([VERSION, self.ended.len() as u8, self.settled.len() as u8]);
        out.extend(&*self.current.to_stored());
        for ended in &self.ended {
            out.extend(&*ended.key.to_stored());
            out.push(ended.here.into());
        }
        for name in &self.settled {
            out.extend(name.0);
        }
        out
    }
    pub fn from_stored(app: &str, stored: &[u8]) -> Option<Self> {
        let ([VERSION, ended, settled], rest) = stored.split_first_chunk()? else {
            return None;
        };
        let (current, rest) = rest.split_first_chunk()?;
        const ONE: usize = AppKey::STORED + 1;
        let (keys, names) = rest.split_at_checked(usize::from(*ended) * ONE)?;
        let ended = keys.as_chunks::<ONE>().0.iter().map(|one| {
            let (key, here) = one.split_first_chunk()?;
            Some(Ended {
                key: AppKey::from_stored(app, key)?,
                here: match here {
                    [0] => false,
                    [1] => true,
                    _ => return None,
                },
            })
        });
        let (names, over) = names.as_chunks::<NAME>();
        let whole = over.is_empty() && names.len() == usize::from(*settled);
        if !whole {
            return None;
        }
        Some(Self {
            current: AppKey::from_stored(app, current)?,
            ended: ended.collect::<Option<_>>()?,
            settled: names.iter().copied().map(KeyName).collect(),
        })
    }
}

/// Locks values with the code in use. See [`Keys::ready`].
#[derive(Clone, Copy, Debug)]
pub struct Sender<'a>(&'a Keys);
impl Sender<'_> {
    pub fn seal(&self, place: &Place<'_>, content: &[u8]) -> Result<Vec<u8>, SealError> {
        self.0.current.seal(place, content)
    }

    /// Locks the content of `value` again, as the given revision of the same
    /// record. For [`Found::Before`], for a [`Found::Late`] or [`Found::Waiting`]
    /// that the person took, and for a change of this device that was not sent
    /// yet.
    pub fn again(
        &self,
        place: &Place<'_>,
        value: &[u8],
        revision: u64,
    ) -> Result<Result<Vec<u8>, SealError>, OpenError> {
        let content = match self.0.open(place, value, None)? {
            Found::Current(content)
            | Found::Before(content)
            | Found::Waiting(content)
            | Found::Late(content) => content,
        };
        Ok(self.seal(&Place { revision, ..*place }, &content))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: Place<'static> = Place {
        profile: "default",
        collection: "settings",
        record: "r1",
        revision: 1,
        schema: 1,
    };
    const NEXT: Place<'static> = Place {
        revision: 2,
        ..HERE
    };
    fn code() -> SyncCode {
        SyncCode::generate().unwrap()
    }
    fn keys(code: &SyncCode) -> Keys {
        Keys::new(code, "browser").unwrap()
    }
    fn seal(keys: &Keys, place: &Place<'_>, content: &[u8]) -> Vec<u8> {
        keys.ready([]).unwrap().seal(place, content).unwrap()
    }
    fn is(content: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(content.to_vec())
    }
    fn name(value: &[u8]) -> KeyName {
        parts(value).unwrap().key
    }

    #[test]
    fn a_value_from_before_is_told_from_a_late_one() {
        let (old, new) = (code(), code());
        let mut mine = keys(&old);
        let away = keys(&old);
        let known = seal(&mine, &HERE, b"known");
        let same = Some(Held {
            revision: 1,
            value: &known,
        });
        assert_eq!(
            mine.open(&HERE, &known, None),
            Ok(Found::Current(is(b"known")))
        );
        // Only the device on which the new code was made vouches for it.
        let mut typed = mine.clone();
        typed.join(&new).unwrap();
        assert_eq!(
            typed.open(&HERE, &known, same),
            Ok(Found::Waiting(is(b"known")))
        );
        // A code that it makes later does not change that.
        typed.start(&code(), []).unwrap();
        assert_eq!(
            typed.open(&HERE, &known, same),
            Ok(Found::Waiting(is(b"known")))
        );
        mine.start(&new, [&known[..]]).unwrap();
        assert_eq!(
            mine.open(&HERE, &known, same),
            Ok(Found::Before(is(b"known")))
        );
        // The same content, but locked by somebody else, or as something new.
        let other = seal(&away, &HERE, b"known");
        let late = seal(&away, &NEXT, b"late");
        for (place, value, held) in [
            (&HERE, &known, None),
            (&HERE, &other, same),
            (&NEXT, &late, None),
            (&NEXT, &late, same),
            (
                &NEXT,
                &late,
                Some(Held {
                    revision: 1,
                    value: &late,
                }),
            ),
        ] {
            let found = mine.open(place, value, held);
            assert!(matches!(found, Ok(Found::Late(_))), "{found:?}");
        }
        // The new code opens nothing old, and the old one nothing new.
        assert_eq!(
            keys(&new).open(&HERE, &known, same),
            Err(OpenError::OtherKey(name(&known)))
        );
        let again = mine.ready([&known[..]]).unwrap().again(&HERE, &known, 2);
        let again = again.unwrap().unwrap();
        assert_eq!(
            keys(&new).open(&NEXT, &again, None),
            Ok(Found::Current(is(b"known")))
        );
        assert_eq!(
            mine.open(&NEXT, &again, None),
            Ok(Found::Current(is(b"known")))
        );
        assert_eq!(
            away.open(&NEXT, &again, None),
            Err(OpenError::OtherKey(name(&again)))
        );
        // A changed or moved value is no more welcome than before.
        let mut broken = known.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert_eq!(mine.open(&HERE, &broken, same), Err(OpenError::Unreadable));
        assert_eq!(mine.open(&NEXT, &known, same), Err(OpenError::Unreadable));
        let sender = mine.ready([]).unwrap();
        assert_eq!(sender.again(&HERE, &broken, 2), Err(OpenError::Unreadable));
        assert_eq!(
            sender.again(&HERE, &known, 0),
            Ok(Err(SealError::InvalidPlace))
        );
    }

    #[test]
    fn nothing_is_sent_while_a_newer_code_may_exist() {
        let (old, new) = (code(), code());
        let mut mine = keys(&old);
        let (a, b) = (seal(&mine, &HERE, b"a"), seal(&keys(&new), &NEXT, b"b"));
        assert!(mine.ready([&a[..]]).is_ok());
        let wait = Err(BTreeSet::from([name(&b)]));
        assert_eq!(mine.ready([&a[..], &b]).map(drop), wait);
        let third = mine.start(&code(), [&a[..], &b]);
        assert_eq!(third, Err(ChangeError::Unknown));
        // What has no form at all says nothing about a code.
        assert!(mine.ready([&a[..], b"synthetic", b""]).is_ok());
        // Saying no lets the device go on, without opening anything.
        let mut no = mine.clone();
        assert!(no.settle(name(&b)) && !no.settle(name(&b)) && !no.settle(name(&a)));
        assert!(no.ready([&a[..], &b]).is_ok());
        assert_eq!(no.clone().start(&code(), [&a[..], &b]), Ok(()));
        assert_eq!(no.open(&NEXT, &b, None), Err(OpenError::OtherKey(name(&b))));
        // Another unknown key is another question.
        let c = seal(&keys(&code()), &HERE, b"c");
        assert_eq!(no.ready([&b[..], &c]).map(drop), Err([name(&c)].into()));
        // Typing the code later still works.
        for keys in [&mut mine, &mut no] {
            keys.join(&new).unwrap();
            assert!(keys.ready([&a[..], &b]).is_ok());
            assert_eq!(keys.open(&NEXT, &b, None), Ok(Found::Current(is(b"b"))));
        }
        assert_eq!(mine, no);
    }

    #[test]
    fn an_ended_code_never_comes_back() {
        let codes = [code(), code(), code()];
        let mut mine = keys(&codes[0]);
        assert_eq!(mine.start(&codes[0], []), Err(ChangeError::Same));
        mine.start(&codes[1], []).unwrap();
        assert_eq!(mine.join(&codes[0]), Err(ChangeError::Ended));
        mine.join(&codes[2]).unwrap();
        for old in &codes[..2] {
            assert_eq!(mine.join(old), Err(ChangeError::Ended));
        }
        // Everything is locked with the last one, and each earlier one opens.
        assert_eq!(
            name(&seal(&mine, &HERE, b"x")),
            keys(&codes[2]).current.name()
        );
        for old in &codes[..2] {
            let value = seal(&keys(old), &HERE, b"x");
            assert_eq!(mine.open(&HERE, &value, None), Ok(Found::Late(is(b"x"))));
        }
    }

    #[test]
    fn stored_keys_come_back_exactly() {
        let mut mine = keys(&code());
        for round in 0..4 {
            let stored = mine.to_stored();
            assert_eq!(Keys::from_stored("browser", &stored).as_ref(), Some(&mine));
            assert_eq!(Keys::from_stored("two words", &stored), None);
            for length in 0..stored.len() {
                assert_eq!(Keys::from_stored("browser", &stored[..length]), None);
            }
            for wrong in [
                [&stored[..], &[0]].concat(),
                [&stored[..], &[0; 48]].concat(),
            ] {
                assert_eq!(Keys::from_stored("browser", &wrong), None);
            }
            if round > 0 {
                // Neither made here nor elsewhere.
                let mut odd = stored.to_vec();
                odd[3 + 2 * AppKey::STORED] = 2;
                assert_eq!(Keys::from_stored("browser", &odd), None);
            }
            let mut later = stored.to_vec();
            later[0] += 1;
            assert_eq!(Keys::from_stored("browser", &later), None);
            mine.change(&code(), round % 2 == 0).unwrap();
            assert!(mine.settle(KeyName([round; NAME])));
        }
        assert_eq!(format!("{mine:?}"), "Keys(browser, secret)");
    }

    #[test]
    fn the_list_has_an_end() {
        let mut mine = keys(&code());
        for n in 0..MOST {
            mine.start(&code(), []).unwrap();
            let mut unknown = [0xff; NAME];
            unknown[0] = n as u8;
            assert!(mine.settle(KeyName(unknown)));
        }
        let before = mine.clone();
        assert_eq!(mine.start(&code(), []), Err(ChangeError::TooMany));
        assert!(!mine.settle(KeyName([1; NAME])));
        assert_eq!(mine, before);
        assert_eq!(Keys::from_stored("browser", &mine.to_stored()), Some(mine));
    }
}
