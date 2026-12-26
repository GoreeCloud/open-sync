//! What a locked value looks like from outside. Nothing here needs a key, and
//! nothing here proves anything: only opening a value does.

/// The largest record that Open Sync takes.
pub const MAX_SEALED: usize = 64 * 1024;
/// The most that fits into one record. At least one byte goes to the filling.
pub const MAX_CONTENT: usize = (MAX_SEALED - HEAD - TAG) / STEP * STEP - 1;

/// Values are filled up to a multiple of this, so that small changes of the
/// size do not show.
pub(crate) const STEP: usize = 256;
pub(crate) const TAG: usize = 16;
pub(crate) const NAME: usize = 16;
pub(crate) const NONCE: usize = 24;
/// The mark, the version and the method.
pub(crate) const START: [u8; 8] = *b"GCSYNC\x01\x01";
pub(crate) const HEAD: usize = START.len() + NAME + NONCE;

/// Says which key a value is locked with, without giving the key away.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct KeyName(pub [u8; NAME]);

/// The parts of a value that has the right form.
#[cfg_attr(not(feature = "keys"), expect(dead_code))]
pub(crate) struct Parts<'a> {
    pub head: &'a [u8; HEAD],
    pub key: KeyName,
    pub nonce: [u8; NONCE],
    pub locked: &'a [u8],
}
pub(crate) fn parts(value: &[u8]) -> Option<Parts<'_>> {
    let (head, locked) = value.split_first_chunk::<HEAD>()?;
    let (start, rest) = head.split_first_chunk::<{ START.len() }>()?;
    let (key, nonce) = rest.split_first_chunk::<NAME>()?;
    let filled = locked.len().checked_sub(TAG)?;
    let whole = filled > 0 && filled.is_multiple_of(STEP) && value.len() <= MAX_SEALED;
    (whole && *start == START).then_some(Parts {
        head,
        key: KeyName(*key),
        nonce: nonce.try_into().ok()?,
        locked,
    })
}

/// Whether this could be a locked value. A server uses it to refuse what an app
/// forgot to lock. Someone who wants to can imitate the form.
pub fn is_sealed(value: &[u8]) -> bool {
    parts(value).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_form_counts() {
        let value = |filled: usize| {
            let mut value = START.to_vec();
            value.resize(HEAD + filled + TAG, 7);
            value
        };
        let largest = (MAX_SEALED - HEAD - TAG) / STEP * STEP;
        assert_eq!(largest, MAX_CONTENT + 1);
        for filled in [STEP, STEP * 2, largest] {
            assert!(is_sealed(&value(filled)), "{filled}");
        }
        for filled in [0, 1, STEP - 1, STEP + 1, largest + STEP] {
            assert!(!is_sealed(&value(filled)), "{filled}");
        }
        let good = value(STEP);
        for at in 0..START.len() {
            let mut other = good.clone();
            other[at] ^= 1;
            assert!(!is_sealed(&other), "{at}");
        }
        for length in 0..good.len() {
            assert!(!is_sealed(&good[..length]), "{length}");
        }
        for text in ["", "{}", "GCSYNC", "synthetic"] {
            assert!(!is_sealed(text.as_bytes()));
        }
    }
}
