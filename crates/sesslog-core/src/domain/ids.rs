//! Fixed-length identifiers, each a type of its own.
//!
//! A byte string of the wrong length, or a session key where a slot key is
//! wanted, must not compile or must be refused at the one place a byte string
//! becomes an identifier. The length of each type is written once, in the macro
//! call that makes it.

use std::fmt::{self, Write as _};
use std::str::FromStr;

use super::error::{DomainError, ValueKind};

/// Writes `bytes` as lower case hex, so that the `Debug` form of every
/// identifier reads the same way and can be compared with a logged value.
fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// Makes a fixed-length identifier type, so the length rule and the API that
/// carries it are written once. The `@api` arm is the API without `Debug`,
/// which [`VaultId`] shares and gives a form of its own.
macro_rules! fixed_id {
    (@api $(#[$meta:meta])* $name:ident, $len:literal, $kind:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; $len]);

        impl $name {
            /// The length in bytes, so a caller sizes a buffer without
            /// writing the number again.
            pub const LEN: usize = $len;

            /// Wraps an array of the right length. It cannot fail: the length
            /// is in the type of the argument.
            pub const fn from_array(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The bytes, for a caller that hashes, stores or sends the
            /// identifier. The identifier stays unchanged: this is a borrow.
            pub const fn as_array(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = DomainError;

            /// The one place a byte slice becomes this identifier: any length
            /// but the right one is refused with [`DomainError::Length`].
            fn try_from(bytes: &[u8]) -> Result<Self, DomainError> {
                <[u8; $len]>::try_from(bytes)
                    .map(Self)
                    .map_err(|_| DomainError::Length {
                        what: ValueKind::$kind,
                        expected: $len,
                        actual: bytes.len(),
                    })
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
    };
    ($(#[$meta:meta])* $name:ident, $len:literal, $kind:ident) => {
        fixed_id!(@api $(#[$meta])* $name, $len, $kind);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                write_hex(f, &self.0)?;
                f.write_char(')')
            }
        }
    };
}

fixed_id! {
    /// The keyed hash of an entry, which makes sending idempotent and is the
    /// stable reference to the entry.
    ///
    /// It is not secret: the store sees it, and without the key it says
    /// nothing of the content.
    EntryId, 32, EntryId
}

fixed_id! {
    /// The blind key of a session, so the store can group the entries of one
    /// session without learning which session it is.
    SessionKey, 16, SessionKey
}

fixed_id! {
    /// The blind key of a stream, so the store can group the entries of one
    /// stream of a session without learning what the stream is.
    StreamKey, 16, StreamKey
}

fixed_id! {
    /// The blind key of a slot, the position in a stream that a revision
    /// replaces, so the store can tell that two entries sit in one slot.
    SlotKey, 16, SlotKey
}

fixed_id! {
    /// The nonce of the AEAD that sealed an entry. It travels with the
    /// envelope and is public, and a type of its own keeps it from being taken
    /// for a key.
    Nonce, 24, Nonce
}

fixed_id!(@api
    /// The identifier of a vault, a 16-byte UUID that is made outside this
    /// crate and kept as it came, whatever its version.
    ///
    /// Its text form is the hyphenated UUID in lower case (8-4-4-4-12), and
    /// [`FromStr`] reads it in either case, as RFC 9562 reads a UUID. Any other
    /// spelling is refused, so a vault has one written form.
    VaultId, 16, VaultId
);

impl fmt::Display for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_char('-')?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultId({self})")
    }
}

/// The value of one hex digit, in either case.
const fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl FromStr for VaultId {
    type Err = DomainError;

    /// The one place a text becomes a vault identifier: 8-4-4-4-12 hex digits
    /// joined by hyphens, in either case. Braces, a `urn:uuid:` prefix, no
    /// hyphens, a hyphen elsewhere, a wrong length or a character that is not
    /// hex are refused with [`DomainError::Malformed`].
    fn from_str(s: &str) -> Result<Self, DomainError> {
        let malformed = || DomainError::Malformed {
            what: ValueKind::VaultId,
            input: s.to_owned(),
        };
        let text = s.as_bytes();
        if text.len() != 36 {
            return Err(malformed());
        }
        let mut bytes = [0_u8; 16];
        let mut next = 0;
        let mut high: Option<u8> = None;
        for (i, &c) in text.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return Err(malformed());
                }
                continue;
            }
            let digit = hex_value(c).ok_or_else(malformed)?;
            match high.take() {
                None => high = Some(digit),
                Some(h) => {
                    if let Some(slot) = bytes.get_mut(next) {
                        *slot = (h << 4) | digit;
                    }
                    next += 1;
                }
            }
        }
        Ok(Self(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! length_test {
        ($test:ident, $ty:ident, $len:literal, $kind:ident) => {
            #[test]
            fn $test() {
                assert_eq!($ty::LEN, $len);
                let bytes = [7_u8; $len + 1];
                let ok = $ty::try_from(&bytes[..$len]).unwrap();
                assert_eq!(ok.as_array(), &[7_u8; $len]);
                assert_eq!(AsRef::<[u8]>::as_ref(&ok), &bytes[..$len]);
                for actual in [0, $len - 1, $len + 1] {
                    assert_eq!(
                        $ty::try_from(&bytes[..actual]),
                        Err(DomainError::Length {
                            what: ValueKind::$kind,
                            expected: $len,
                            actual,
                        })
                    );
                }
            }
        };
    }

    length_test!(entry_id_length, EntryId, 32, EntryId);
    length_test!(session_key_length, SessionKey, 16, SessionKey);
    length_test!(stream_key_length, StreamKey, 16, StreamKey);
    length_test!(slot_key_length, SlotKey, 16, SlotKey);
    length_test!(nonce_length, Nonce, 24, Nonce);
    length_test!(vault_id_length, VaultId, 16, VaultId);

    #[test]
    fn debug_is_lower_case_hex() {
        let id = SlotKey::from_array([0xAB; 16]);
        assert_eq!(format!("{id:?}"), format!("SlotKey({})", "ab".repeat(16)));
    }

    const CANONICAL: &str = "01a26935-57d0-702b-a241-60e77ce4fbff";

    #[test]
    fn vault_id_round_trips_in_lower_case() {
        let id: VaultId = CANONICAL.parse().unwrap();
        assert_eq!(id.to_string(), CANONICAL);
        assert_eq!(format!("{id:?}"), format!("VaultId({CANONICAL})"));
        assert_eq!(id.to_string().parse::<VaultId>().unwrap(), id);
    }

    #[test]
    fn vault_id_reads_upper_case_and_writes_lower_case() {
        let id: VaultId = CANONICAL.to_uppercase().parse().unwrap();
        assert_eq!(id.to_string(), CANONICAL);
    }

    #[test]
    fn vault_id_refuses_other_spellings() {
        let upper = CANONICAL.to_uppercase();
        let bad = [
            CANONICAL.replace('-', ""),
            format!("{{{CANONICAL}}}"),
            format!("urn:uuid:{CANONICAL}"),
            "01a269355-7d0-702b-a241-60e77ce4fbff".to_owned(),
            CANONICAL[..35].to_owned(),
            format!("{CANONICAL}f"),
            "01a26935-57d0-702b-a241-60e77ce4fbfg".to_owned(),
            upper.replace('A', "x"),
            String::new(),
        ];
        for input in bad {
            assert_eq!(
                input.parse::<VaultId>(),
                Err(DomainError::Malformed {
                    what: ValueKind::VaultId,
                    input: input.clone(),
                }),
                "{input}"
            );
        }
    }
}
