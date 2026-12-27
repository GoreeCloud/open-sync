//! The code that a person keeps, and the key that an app makes from it.
use crate::form::{KeyName, NAME};
use blake2::digest::{consts::U48, FixedOutput, Mac};
use blake2::{Blake2b512, Blake2bMac, Digest};
use std::fmt;
use zeroize::Zeroizing;

/// Letters and digits that are hard to confuse (Crockford's Base32).
const SYMBOLS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const COUNT: usize = 32;
/// The check against typing mistakes covers this too. GoreeCloud Vault writes
/// its recovery keys the same way with another word here, so that neither is
/// ever taken for the other.
const KIND: &[u8; 8] = b"GCSYNCOD";
/// Keeps app keys apart from everything else that BLAKE2b is used for.
const PURPOSE: &[u8; 16] = b"GCSYNC-app-key-1";
pub(crate) const SECRET: usize = 32;

/// The system gave no random numbers. Nothing was made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoRandomness;

/// One for each person. Whoever has it, and gets hold of the data, can read the
/// data of all apps. An app forgets it as soon as it has its own key.
#[derive(Clone, Eq, PartialEq)]
pub struct SyncCode(Zeroizing<[u8; 16]>);
impl fmt::Debug for SyncCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyncCode(secret)")
    }
}
impl SyncCode {
    pub fn generate() -> Result<Self, NoRandomness> {
        let mut bytes = Zeroizing::new([0; 16]);
        getrandom::fill(&mut *bytes).map_err(|_| NoRandomness)?;
        Ok(Self(bytes))
    }

    /// Eight groups of four symbols, to be written down.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut all = Zeroizing::new([0; 20]);
        all[..16].copy_from_slice(&*self.0);
        all[16..].copy_from_slice(&check(&self.0));
        let mut text = Zeroizing::new(String::with_capacity(COUNT + 7));
        // Five bytes make eight symbols.
        for five in all.as_chunks::<5>().0 {
            let number = five.iter().fold(0, |n, byte| n << 8 | u64::from(*byte));
            for at in (0..8).rev() {
                if text.len() % 5 == 4 {
                    text.push('-');
                }
                let symbol = SYMBOLS[(number >> (5 * at) & 31) as usize];
                text.push(symbol.into());
            }
        }
        text
    }

    /// `None` means a typing mistake. A code without one can still be another
    /// person's. Small letters, spaces and other groups are fine, and so are O,
    /// I and L in place of 0 and 1.
    pub fn parse(text: &str) -> Option<Self> {
        let mut all = Zeroizing::new([0; 20]);
        let mut symbols = text.chars().filter(|c| !matches!(c, ' ' | '-'));
        for five in all.as_chunks_mut::<5>().0 {
            let mut number = 0;
            for _ in 0..8 {
                let symbol = match symbols.next()?.to_ascii_uppercase() {
                    'O' => '0',
                    'I' | 'L' => '1',
                    other => other,
                };
                let value = SYMBOLS.iter().position(|s| char::from(*s) == symbol)?;
                number = number << 5 | value as u64;
            }
            five.copy_from_slice(&number.to_be_bytes()[3..]);
        }
        let mut bytes = Zeroizing::new([0; 16]);
        bytes.copy_from_slice(&all[..16]);
        (symbols.next().is_none() && check(&bytes) == all[16..]).then_some(Self(bytes))
    }

    /// The key of one app, or nothing if Open Sync allows no such name.
    pub(crate) fn app_key(&self, app: &str) -> Option<AppKey> {
        let mut hash =
            Blake2bMac::<U48>::new_with_salt_and_personal(Some(&*self.0), &[], PURPOSE).ok()?;
        Mac::update(&mut hash, app.as_bytes());
        let made = Zeroizing::new(<[u8; AppKey::STORED]>::from(hash.finalize_fixed()));
        AppKey::from_stored(app, &made)
    }
}
fn check(bytes: &[u8; 16]) -> [u8; 4] {
    let hash = Blake2b512::new().chain_update(KIND).chain_update(bytes);
    let hash = hash.finalize();
    [hash[0], hash[1], hash[2], hash[3]]
}

/// The same rule as in Open Sync's core.
pub(crate) fn is_name(name: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"_.-".contains(&b);
    (1..=96).contains(&name.len()) && name.bytes().all(allowed)
}

/// Opens and locks the values of one app of one person. Apps use [`crate::Keys`],
/// which also knows what to do when the code changes.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct AppKey {
    pub(crate) app: String,
    pub(crate) secret: Zeroizing<[u8; SECRET]>,
    name: KeyName,
}
impl fmt::Debug for AppKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AppKey({}, secret)", self.app)
    }
}
impl AppKey {
    pub(crate) const STORED: usize = SECRET + NAME;

    pub(crate) fn to_stored(&self) -> Zeroizing<[u8; Self::STORED]> {
        let mut out = Zeroizing::new([0; Self::STORED]);
        out[..SECRET].copy_from_slice(&*self.secret);
        out[SECRET..].copy_from_slice(&self.name.0);
        out
    }
    pub(crate) fn from_stored(app: &str, stored: &[u8; Self::STORED]) -> Option<Self> {
        let (secret, name) = stored.split_first_chunk()?;
        is_name(app).then_some(Self {
            app: app.into(),
            secret: Zeroizing::new(*secret),
            name: KeyName(name.try_into().ok()?),
        })
    }
    pub(crate) fn name(&self) -> KeyName {
        self.name
    }
    pub(crate) fn app(&self) -> &str {
        &self.app
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(byte: u8) -> SyncCode {
        SyncCode(Zeroizing::new([byte; 16]))
    }

    #[test]
    fn a_written_code_comes_back_however_it_is_typed() {
        for n in 0..=255 {
            let text = code(n).to_text();
            assert_eq!(SyncCode::parse(&text), Some(code(n)));
            assert_eq!(text.len(), 39);
            assert!(text.split('-').all(|group| group.len() == 4));
        }
        let text = code(0x08).to_text();
        assert!(text.contains('0') && text.contains('1'), "{}", *text);
        for typed in [
            text.to_lowercase(),
            text.replace('-', " "),
            text.replace('-', ""),
            text.replace('0', "O").replace('1', "l"),
            format!(" {} ", text.replace('1', "I")),
        ] {
            assert_eq!(SyncCode::parse(&typed), Some(code(0x08)), "{typed}");
        }
    }

    #[test]
    fn every_single_typing_mistake_is_noticed() {
        let text = code(0x5a).to_text().replace('-', "");
        for at in 0..COUNT {
            for symbol in SYMBOLS {
                let mut typed = text.clone().into_bytes();
                typed[at] = *symbol;
                let typed = String::from_utf8(typed).unwrap();
                assert_eq!(SyncCode::parse(&typed).is_some(), typed == text);
            }
            assert_eq!(SyncCode::parse(&text[..at]), None);
            let swapped = |a: usize, b: usize| {
                let mut typed = text.clone().into_bytes();
                typed.swap(a, b);
                String::from_utf8(typed).unwrap()
            };
            let next = swapped(at, (at + 1) % COUNT);
            assert_eq!(SyncCode::parse(&next).is_some(), next == text);
        }
        for wrong in [
            format!("{text}0"),
            format!("{text}{text}"),
            text.replace('5', "U"),
            text.replace('5', "é"),
        ] {
            assert_eq!(SyncCode::parse(&wrong), None, "{wrong}");
        }
        assert_eq!(SyncCode::parse(""), None);
    }

    #[test]
    fn a_recovery_key_of_vault_is_not_a_sync_code() {
        // Made by Vault's rule: the same form, but another word in the check.
        let bytes = [0x5a; 16];
        let hash = Blake2b512::new()
            .chain_update(b"GCVRECOV")
            .chain_update(bytes);
        assert_ne!(hash.finalize()[..4], check(&bytes));
    }

    #[test]
    fn new_codes_differ() {
        let codes: Vec<_> = (0..64).map(|_| SyncCode::generate().unwrap()).collect();
        for (n, one) in codes.iter().enumerate() {
            assert!(!codes[..n].contains(one));
            // No byte is stuck.
            assert!(one.0.iter().any(|byte| *byte != one.0[0]));
        }
    }

    #[test]
    fn each_app_and_each_person_has_another_key() {
        let keys = [
            code(1).app_key("browser").unwrap(),
            code(1).app_key("launcher").unwrap(),
            code(1).app_key("browser.").unwrap(),
            code(2).app_key("browser").unwrap(),
        ];
        for (n, one) in keys.iter().enumerate() {
            for other in &keys[..n] {
                assert_ne!(one.secret, other.secret);
                assert_ne!(one.name(), other.name());
            }
            // The name gives nothing of the key away.
            assert_ne!(one.secret[..NAME], one.name().0);
            assert_ne!(one.secret[NAME..], one.name().0);
        }
        assert_eq!(keys[0], code(1).app_key("browser").unwrap());
        let long = "a".repeat(97);
        for app in ["", "two words", "a/b", "é", &long] {
            assert_eq!(code(1).app_key(app), None, "{app}");
            assert_eq!(AppKey::from_stored(app, &[1; AppKey::STORED]), None);
        }
        assert!(code(1).app_key(&long[..96]).is_some());
    }

    #[test]
    fn a_stored_key_comes_back_and_nothing_secret_is_shown() {
        let key = code(3).app_key("browser").unwrap();
        assert_eq!(
            AppKey::from_stored("browser", &key.to_stored()),
            Some(key.clone())
        );
        assert_eq!(key.app(), "browser");
        assert_eq!(format!("{key:?}"), "AppKey(browser, secret)");
        assert_eq!(format!("{:?}", code(3)), "SyncCode(secret)");
    }
}
