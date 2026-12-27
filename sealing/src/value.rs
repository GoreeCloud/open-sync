//! Locking and opening one value.
use crate::code::{is_name, AppKey, NoRandomness};
use crate::form::{parts, KeyName, HEAD, MAX_CONTENT, NONCE, START, STEP, TAG};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

/// Marks the end of the content. Zeros follow (ISO/IEC 7816-4).
const END: u8 = 0x80;

/// Where a value belongs. It opens in no other place, and as no other version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Place<'a> {
    pub profile: &'a str,
    pub collection: &'a str,
    pub record: &'a str,
    /// The revision that this change makes: one more than it is based on.
    pub revision: u64,
    pub schema: u32,
}
impl Place<'_> {
    /// Everything that is not secret but must be exactly right. Each name comes
    /// with its length, so that no two places look the same.
    fn bound(&self, head: &[u8; HEAD], app: &str) -> Option<Vec<u8>> {
        let names = [app, self.profile, self.collection, self.record];
        if self.revision == 0 || !names.iter().all(|name| is_name(name)) {
            return None;
        }
        let mut all = head.to_vec();
        for name in names {
            all.extend(u16::try_from(name.len()).ok()?.to_be_bytes());
            all.extend(name.as_bytes());
        }
        all.extend(self.revision.to_be_bytes());
        all.extend(self.schema.to_be_bytes());
        Some(all)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SealError {
    TooLarge,
    /// A name that Open Sync does not allow, or revision 0.
    InvalidPlace,
    NoRandomness,
}
impl From<NoRandomness> for SealError {
    fn from(_: NoRandomness) -> Self {
        Self::NoRandomness
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenError {
    /// Not a locked value, or one of a later version of this format.
    UnknownForm,
    /// It names a key that this device does not know, so the code may have been
    /// changed. [`Keys::ready`](crate::Keys::ready) keeps the app from sending
    /// until the person has settled that. The name is not proven.
    OtherKey(KeyName),
    /// Changed, cut, from another place or version, or not really locked with
    /// the key that it names. Which one is not known.
    Unreadable,
}

impl AppKey {
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*self.secret))
    }

    /// Locks a value with a new random number. The same content never looks the
    /// same twice.
    pub(crate) fn seal(&self, place: &Place<'_>, content: &[u8]) -> Result<Vec<u8>, SealError> {
        let mut nonce = [0; NONCE];
        getrandom::fill(&mut nonce).map_err(|_| NoRandomness)?;
        self.seal_with(nonce, place, content)
    }

    fn seal_with(
        &self,
        nonce: [u8; NONCE],
        place: &Place<'_>,
        content: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        if content.len() > MAX_CONTENT {
            return Err(SealError::TooLarge);
        }
        let mut head = [0; HEAD];
        let (start, rest) = head.split_at_mut(START.len());
        start.copy_from_slice(&START);
        rest[..self.name().0.len()].copy_from_slice(&self.name().0);
        rest[self.name().0.len()..].copy_from_slice(&nonce);
        let bound = place.bound(&head, self.app());
        let bound = bound.ok_or(SealError::InvalidPlace)?;

        let mut filled = Zeroizing::new(vec![0; (content.len() + 1).next_multiple_of(STEP)]);
        filled[..content.len()].copy_from_slice(content);
        filled[content.len()] = END;
        let payload = Payload {
            msg: &filled,
            aad: &bound,
        };
        let locked = self.cipher().encrypt(&XNonce::from(nonce), payload);
        let locked = locked.map_err(|_| SealError::TooLarge)?;
        debug_assert_eq!(locked.len(), filled.len() + TAG);
        Ok([&head[..], &locked].concat())
    }

    pub(crate) fn open(
        &self,
        place: &Place<'_>,
        value: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let parts = parts(value).ok_or(OpenError::UnknownForm)?;
        if parts.key != self.name() {
            return Err(OpenError::OtherKey(parts.key));
        }
        let bound = place.bound(parts.head, self.app());
        let payload = Payload {
            msg: parts.locked,
            aad: &bound.ok_or(OpenError::Unreadable)?,
        };
        let opened = self.cipher().decrypt(&XNonce::from(parts.nonce), payload);
        let mut content = Zeroizing::new(opened.map_err(|_| OpenError::Unreadable)?);
        // Whoever locked it had the key, but may have filled it wrongly.
        let end = content.iter().rposition(|byte| *byte != 0);
        let end = end.filter(|end| content[*end] == END && content.len() - end <= STEP);
        content.truncate(end.ok_or(OpenError::Unreadable)?);
        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{is_sealed, SyncCode, MAX_SEALED};

    const HERE: Place<'static> = Place {
        profile: "default",
        collection: "settings",
        record: "r1",
        revision: 3,
        schema: 1,
    };
    fn key(byte: u8, app: &str) -> AppKey {
        AppKey::from_stored(app, &[byte; AppKey::STORED]).unwrap()
    }
    fn open(key: &AppKey, place: &Place<'_>, value: &[u8]) -> Result<Vec<u8>, OpenError> {
        key.open(place, value).map(|content| content.to_vec())
    }

    #[test]
    fn what_was_locked_comes_back() {
        let key = key(1, "browser");
        let large = vec![7; MAX_CONTENT];
        let contents: [&[u8]; 9] = [
            b"",
            b"x",
            b"\0",
            b"\x80",
            b"\x80\0\0",
            &[0; 700],
            &large[..STEP - 1],
            &large[..STEP],
            &large,
        ];
        for content in contents {
            let value = key.seal(&HERE, content).unwrap();
            assert_eq!(open(&key, &HERE, &value).unwrap(), content);
            assert!(is_sealed(&value) && value.len() <= MAX_SEALED);
            let filled = value.len() - HEAD - TAG;
            assert!(filled.is_multiple_of(STEP) && filled - content.len() <= STEP);
        }
        assert_eq!(
            key.seal(&HERE, &vec![7; MAX_CONTENT + 1]),
            Err(SealError::TooLarge)
        );
    }

    #[test]
    fn nothing_shows_and_nothing_repeats() {
        let key = SyncCode::generate().unwrap().app_key("browser").unwrap();
        let text = b"https://example.invalid/private";
        let values: Vec<_> = (0..64).map(|_| key.seal(&HERE, text).unwrap()).collect();
        for (n, value) in values.iter().enumerate() {
            assert!(!value.windows(8).any(|w| text.windows(8).any(|t| t == w)));
            assert!(!value
                .windows(8)
                .any(|w| key.secret.windows(8).any(|s| s == w)));
            for other in &values[..n] {
                assert_ne!(value[START.len() + 16..HEAD], other[START.len() + 16..HEAD]);
                assert_ne!(value[HEAD..], other[HEAD..]);
            }
        }
        // Everything up to one step has the same size.
        let size = |n: usize| key.seal(&HERE, &vec![1; n]).unwrap().len();
        assert!((0..STEP).all(|n| size(n) == size(0)) && size(STEP) > size(0));
    }

    #[test]
    fn a_value_opens_only_where_it_belongs() {
        let key = key(1, "browser");
        let value = key.seal(&HERE, b"dark").unwrap();
        for place in [
            Place {
                profile: "work",
                ..HERE
            },
            Place {
                collection: "bookmarks",
                ..HERE
            },
            Place {
                record: "r2",
                ..HERE
            },
            Place {
                revision: 2,
                ..HERE
            },
            Place {
                revision: 4,
                ..HERE
            },
            Place { schema: 2, ..HERE },
            // The same letters, split elsewhere.
            Place {
                profile: "defaults",
                collection: "ettings",
                ..HERE
            },
            Place {
                collection: "settingsr",
                record: "1",
                ..HERE
            },
        ] {
            assert_eq!(
                open(&key, &place, &value),
                Err(OpenError::Unreadable),
                "{place:?}"
            );
        }
        // The same key and name, but another app.
        let other = self::key(1, "browse");
        assert_eq!(open(&other, &HERE, &value), Err(OpenError::Unreadable));
        let app = self::key(1, "launcher");
        assert_eq!(open(&app, &HERE, &value), Err(OpenError::Unreadable));
    }

    #[test]
    fn a_change_anywhere_is_noticed() {
        let key = key(1, "browser");
        let value = key.seal(&HERE, b"dark").unwrap();
        for bit in 0..value.len() * 8 {
            let mut changed = value.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            let expected = match bit / 8 {
                0..8 => OpenError::UnknownForm,
                8..24 => OpenError::OtherKey(parts(&changed).unwrap().key),
                _ => OpenError::Unreadable,
            };
            assert_eq!(open(&key, &HERE, &changed), Err(expected), "{bit}");
        }
        for length in 0..value.len() {
            assert_eq!(
                open(&key, &HERE, &value[..length]),
                Err(OpenError::UnknownForm)
            );
        }
        let longer = [&value[..], &[0; STEP]].concat();
        assert_eq!(open(&key, &HERE, &longer), Err(OpenError::Unreadable));
        // Parts of two real values do not make a third.
        let second = key.seal(&HERE, b"lite").unwrap();
        for cut in [START.len() + 16, HEAD, HEAD + 100, value.len() - TAG] {
            let mixed = [&value[..cut], &second[cut..]].concat();
            let same = cut == START.len() + 16;
            assert_eq!(open(&key, &HERE, &mixed).is_ok(), same, "{cut}");
        }
    }

    #[test]
    fn another_key_is_named_and_never_opens() {
        let codes = [SyncCode::generate().unwrap(), SyncCode::generate().unwrap()];
        let [old, new] = codes.map(|code| code.app_key("browser").unwrap());
        let value = old.seal(&HERE, b"dark").unwrap();
        assert_eq!(
            open(&new, &HERE, &value),
            Err(OpenError::OtherKey(old.name()))
        );
        // A liar can write any name into the open part. The value stays shut.
        let mut lie = value.clone();
        lie[START.len()..START.len() + 16].copy_from_slice(&new.name().0);
        assert_eq!(open(&new, &HERE, &lie), Err(OpenError::Unreadable));
        assert_eq!(
            open(&old, &HERE, &lie),
            Err(OpenError::OtherKey(new.name()))
        );
    }

    #[test]
    fn a_wrong_filling_is_refused() {
        let key = key(1, "browser");
        let nonce = [5; NONCE];
        let mut head = [0; HEAD];
        head[..8].copy_from_slice(&START);
        head[8..24].copy_from_slice(&key.name().0);
        head[24..].copy_from_slice(&nonce);
        let aad = HERE.bound(&head, "browser").unwrap();
        let with = |filled: Vec<u8>| {
            let payload = Payload {
                msg: &filled,
                aad: &aad,
            };
            let locked = key.cipher().encrypt(&XNonce::from(nonce), payload).unwrap();
            open(&key, &HERE, &[&head[..], &locked].concat())
        };
        let mut good = vec![0; STEP * 2];
        good[STEP] = END;
        assert_eq!(with(good.clone()), Ok(vec![0; STEP]));
        good[STEP] = 0;
        assert_eq!(with(good.clone()), Err(OpenError::Unreadable));
        // A whole step too much, and another last byte.
        good[STEP - 1] = END;
        assert_eq!(with(good.clone()), Err(OpenError::Unreadable));
        good[STEP * 2 - 1] = 1;
        assert_eq!(with(good), Err(OpenError::Unreadable));
    }

    #[test]
    fn impossible_places_are_refused() {
        let key = key(1, "browser");
        let value = key.seal(&HERE, b"dark").unwrap();
        for place in [
            Place { record: "", ..HERE },
            Place {
                record: "https://example.invalid/",
                ..HERE
            },
            Place {
                profile: "two words",
                ..HERE
            },
            Place {
                revision: 0,
                ..HERE
            },
        ] {
            assert_eq!(
                key.seal(&place, b"x"),
                Err(SealError::InvalidPlace),
                "{place:?}"
            );
            assert_eq!(open(&key, &place, &value), Err(OpenError::Unreadable));
        }
    }

    /// Made by `second.py` with libsodium, not by this library.
    #[test]
    fn the_fixed_examples_come_out_exactly() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../examples.json")).unwrap();
        let hex = |v: &serde_json::Value| -> Vec<u8> {
            let text = v.as_str().unwrap();
            let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
            (0..text.len()).step_by(2).map(byte).collect()
        };
        let mut count = 0;
        for person in all["people"].as_array().unwrap() {
            let code = SyncCode::parse(person["code"].as_str().unwrap()).unwrap();
            assert_eq!(*code.to_text(), person["code"]);
            for app in person["apps"].as_array().unwrap() {
                let key = code.app_key(app["app"].as_str().unwrap()).unwrap();
                assert_eq!(key.to_stored()[..], hex(&app["stored"]));
                for value in app["values"].as_array().unwrap() {
                    let text = |name: &str| value[name].as_str().unwrap();
                    let place = Place {
                        profile: text("profile"),
                        collection: text("collection"),
                        record: text("record"),
                        revision: value["revision"].as_u64().unwrap(),
                        schema: value["schema"].as_u64().unwrap().try_into().unwrap(),
                    };
                    let nonce = hex(&value["nonce"]).try_into().unwrap();
                    let (content, sealed) = (hex(&value["content"]), hex(&value["sealed"]));
                    assert_eq!(key.seal_with(nonce, &place, &content).unwrap(), sealed);
                    assert_eq!(open(&key, &place, &sealed).unwrap(), content);
                    count += 1;
                }
            }
        }
        assert_eq!(count, 16);
    }
}
