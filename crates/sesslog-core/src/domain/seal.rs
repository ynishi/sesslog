//! The form of a seal: the schema, the codec, the cipher and the key
//! generation an entry was sealed with.

use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use super::error::{DomainError, ValueKind};

/// The schema version of an envelope.
///
/// A closed set with a stored number, so an envelope written in a form this
/// code does not know is refused where it is read and does not travel on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchemaVersion {
    /// The first schema.
    V1,
}

impl SchemaVersion {
    /// Every schema version, the list that [`SchemaVersion::from_code`] looks
    /// the number up in, so a number is written once.
    pub const ALL: [SchemaVersion; 1] = [Self::V1];

    /// The stored number. It is part of the stored form and never changes for
    /// a version.
    pub const fn code(self) -> u16 {
        match self {
            Self::V1 => 1,
        }
    }

    /// The one place a stored or sent number becomes a schema version. It takes
    /// an `i64` so that a signed column or a JSON integer is passed as it is
    /// (`i64::from`). Any number that is not a code is refused with
    /// [`DomainError::UnknownCode`], which says what counts as one.
    pub fn from_code(code: i64) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|version| i64::from(version.code()) == code)
            .ok_or(DomainError::UnknownCode {
                what: ValueKind::SchemaVersion,
                code,
            })
    }
}

/// How an entry's raw bytes were compressed before they were sealed.
///
/// A closed set with a stored number, so that a codec no reader knows is
/// refused instead of stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Codec {
    /// Not compressed.
    None,
    /// Compressed with Zstandard.
    Zstd,
}

impl Codec {
    /// Every codec, the list that [`Codec::from_code`] looks the number up in,
    /// so a number is written once.
    pub const ALL: [Codec; 2] = [Self::None, Self::Zstd];

    /// The stored number. It is part of the stored form and never changes for
    /// a codec.
    pub const fn code(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Zstd => 1,
        }
    }

    /// The one place a stored or sent number becomes a codec. It takes an `i64`
    /// for the reason [`SchemaVersion::from_code`] does, and refuses with
    /// [`DomainError::UnknownCode`] as it does.
    pub fn from_code(code: i64) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|codec| i64::from(codec.code()) == code)
            .ok_or(DomainError::UnknownCode {
                what: ValueKind::Codec,
                code,
            })
    }
}

/// The cipher an entry was sealed with.
///
/// A closed set with a stored number, so that a cipher no reader knows is
/// refused instead of stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cipher {
    /// XChaCha20-Poly1305.
    XChaCha20Poly1305,
}

impl Cipher {
    /// Every cipher, the list that [`Cipher::from_code`] looks the number up
    /// in, so a number is written once.
    pub const ALL: [Cipher; 1] = [Self::XChaCha20Poly1305];

    /// The stored number. It is part of the stored form and never changes for
    /// a cipher.
    pub const fn code(self) -> u16 {
        match self {
            Self::XChaCha20Poly1305 => 1,
        }
    }

    /// The one place a stored or sent number becomes a cipher. It takes an
    /// `i64` for the reason [`SchemaVersion::from_code`] does, and refuses with
    /// [`DomainError::UnknownCode`] as it does.
    pub fn from_code(code: i64) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|cipher| i64::from(cipher.code()) == code)
            .ok_or(DomainError::UnknownCode {
                what: ValueKind::Cipher,
                code,
            })
    }
}

/// The generation of the encryption key an entry was sealed under.
///
/// A generation is an ordered, non-zero number, and its one written form is
/// the label `k<n>` (`k1`, `k2`, ...; `n` in decimal with no leading zero),
/// which is how it is stored and bound into the associated data and the key
/// derivation. Free text would let one generation be written two ways (`k1` and
/// `k01`) and so be two different inputs to a derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyGeneration(NonZeroU32);

impl KeyGeneration {
    /// Wraps a generation number. It cannot fail: zero is not in the type.
    pub const fn new(number: NonZeroU32) -> Self {
        Self(number)
    }

    /// The generation number.
    pub const fn number(self) -> NonZeroU32 {
        self.0
    }

    /// The label, `k<n>`, the one written form of the generation.
    pub fn label(self) -> String {
        self.to_string()
    }
}

impl fmt::Display for KeyGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "k{}", self.0)
    }
}

impl FromStr for KeyGeneration {
    type Err = DomainError;

    /// The one place a label becomes a key generation: `k`, then a decimal
    /// number of at least 1 that fits `u32`, with no sign, no leading zero and
    /// nothing around it. Any other text is refused with
    /// [`DomainError::Malformed`].
    fn from_str(label: &str) -> Result<Self, DomainError> {
        let malformed = || DomainError::Malformed {
            what: ValueKind::KeyGeneration,
            input: label.to_owned(),
        };
        let digits = label.strip_prefix('k').ok_or_else(malformed)?;
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(malformed());
        }
        let number: NonZeroU32 = digits.parse().map_err(|_| malformed())?;
        Ok(Self(number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unknown(what: ValueKind, code: i64) -> DomainError {
        DomainError::UnknownCode { what, code }
    }

    #[test]
    fn schema_version_codes() {
        assert_eq!(SchemaVersion::V1.code(), 1);
        assert_eq!(SchemaVersion::from_code(1), Ok(SchemaVersion::V1));
        for code in [0, 2, -1, 65536, i64::MIN] {
            assert_eq!(
                SchemaVersion::from_code(code),
                Err(unknown(ValueKind::SchemaVersion, code))
            );
        }
        for version in SchemaVersion::ALL {
            assert_eq!(
                SchemaVersion::from_code(i64::from(version.code())),
                Ok(version)
            );
        }
    }

    #[test]
    fn codec_codes() {
        assert_eq!(Codec::None.code(), 0);
        assert_eq!(Codec::Zstd.code(), 1);
        assert_eq!(Codec::from_code(0), Ok(Codec::None));
        assert_eq!(Codec::from_code(1), Ok(Codec::Zstd));
        for code in [2, -1, 65536, i64::MIN] {
            assert_eq!(Codec::from_code(code), Err(unknown(ValueKind::Codec, code)));
        }
        for codec in Codec::ALL {
            assert_eq!(Codec::from_code(i64::from(codec.code())), Ok(codec));
        }
    }

    #[test]
    fn cipher_codes() {
        assert_eq!(Cipher::XChaCha20Poly1305.code(), 1);
        assert_eq!(Cipher::from_code(1), Ok(Cipher::XChaCha20Poly1305));
        for code in [0, 2, -1, 65536, i64::MIN] {
            assert_eq!(
                Cipher::from_code(code),
                Err(unknown(ValueKind::Cipher, code))
            );
        }
        for cipher in Cipher::ALL {
            assert_eq!(Cipher::from_code(i64::from(cipher.code())), Ok(cipher));
        }
    }

    #[test]
    fn key_generation_labels() {
        for (label, number) in [("k1", 1), ("k4294967295", u32::MAX)] {
            let generation: KeyGeneration = label.parse().unwrap();
            assert_eq!(generation.number().get(), number);
            assert_eq!(generation.label(), label);
            assert_eq!(generation.to_string(), label);
        }
    }

    #[test]
    fn key_generation_refuses_other_labels() {
        for label in ["", "k", "k0", "k01", "K1", "k1x", "k4294967296", " k1"] {
            assert_eq!(
                label.parse::<KeyGeneration>(),
                Err(DomainError::Malformed {
                    what: ValueKind::KeyGeneration,
                    input: label.to_owned(),
                }),
                "{label:?}"
            );
        }
    }

    #[test]
    fn key_generation_orders_by_number() {
        let k2: KeyGeneration = "k2".parse().unwrap();
        let k10: KeyGeneration = "k10".parse().unwrap();
        assert!(k2 < k10);
    }
}
