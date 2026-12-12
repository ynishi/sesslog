//! Positions and sizes: numbers that each get a type of their own.

use super::error::{DomainError, ValueKind};

/// The position of an entry within its stream, as the harness gave it.
///
/// It has no rule, and a negative value is allowed: the harness owns the
/// number. It is a different type from [`IngestSeq`] so that the two orders, the
/// harness's and the store's, cannot be taken for each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sequence(i64);

impl Sequence {
    /// Wraps the number the harness gave. It cannot fail: any `i64` is a
    /// sequence.
    pub const fn new(seq: i64) -> Self {
        Self(seq)
    }

    /// The number.
    pub const fn get(self) -> i64 {
        self.0
    }
}

/// The number the store gives an entry when it arrives.
///
/// The store counts from 1, so a value is at least 1 and a cursor can mean "after
/// this one" without a value for "before the first". It is a different type
/// from [`Sequence`] so that the two orders cannot be taken for each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IngestSeq(i64);

impl IngestSeq {
    /// The one place a number becomes an ingest sequence. A number below 1 is
    /// refused with [`DomainError::OutOfRange`].
    pub const fn new(seq: i64) -> Result<Self, DomainError> {
        match seq {
            1..=i64::MAX => Ok(Self(seq)),
            _ => Err(DomainError::OutOfRange {
                what: ValueKind::IngestSeq,
                value: seq,
            }),
        }
    }

    /// The number, at least 1.
    pub const fn get(self) -> i64 {
        self.0
    }
}

/// The size in bytes of an entry before it is sealed.
///
/// The stored form keeps it in a signed 32-bit integer, so a value is between 0
/// and `i32::MAX`, and that range is decided here and nowhere else. There are
/// two entries, because the callers hold different numbers: a sealer holds a
/// length (`usize`) and a reader holds a stored or sent integer (`i64`, which
/// a 32-bit column widens with `i64::from`). Reading back never fails, so no
/// caller needs a cast or an `expect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RawSize(i32);

impl RawSize {
    /// The largest value, which is the range of the stored form.
    const MAX: i32 = i32::MAX;

    /// The one range check, shared by both entries.
    fn from_i64(value: i64) -> Option<Self> {
        i32::try_from(value)
            .ok()
            .filter(|size| (0..=Self::MAX).contains(size))
            .map(Self)
    }

    /// The size as an unsigned number. The inside is never negative, so the
    /// value is unchanged.
    pub const fn get(self) -> u32 {
        self.0.unsigned_abs()
    }

    /// The size as the signed 32-bit integer the stored form holds.
    pub const fn to_i32(self) -> i32 {
        self.0
    }
}

impl TryFrom<usize> for RawSize {
    type Error = DomainError;

    /// The entry of a sealer, which holds the length of the raw bytes. A length
    /// above the range is refused with [`DomainError::TooLarge`], which keeps
    /// the length as it was.
    fn try_from(len: usize) -> Result<Self, DomainError> {
        i64::try_from(len)
            .ok()
            .and_then(Self::from_i64)
            .ok_or_else(|| DomainError::TooLarge {
                what: ValueKind::RawSize,
                value: u64::try_from(len).unwrap_or(u64::MAX),
            })
    }
}

impl TryFrom<i64> for RawSize {
    type Error = DomainError;

    /// The entry of a reader, which holds a stored or sent integer. A negative
    /// number or one above the range is refused with
    /// [`DomainError::OutOfRange`].
    fn try_from(value: i64) -> Result<Self, DomainError> {
        Self::from_i64(value).ok_or(DomainError::OutOfRange {
            what: ValueKind::RawSize,
            value,
        })
    }
}

impl From<RawSize> for i64 {
    fn from(size: RawSize) -> i64 {
        i64::from(size.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_is_any_number_and_ordered() {
        assert_eq!(Sequence::new(-1).get(), -1);
        assert!(Sequence::new(-1) < Sequence::new(0));
    }

    #[test]
    fn ingest_seq_accepts_one_and_up() {
        assert_eq!(IngestSeq::new(1).unwrap().get(), 1);
        assert_eq!(IngestSeq::new(i64::MAX).unwrap().get(), i64::MAX);
        assert!(IngestSeq::new(1).unwrap() < IngestSeq::new(2).unwrap());
    }

    #[test]
    fn ingest_seq_refuses_below_one() {
        for value in [0, -1, i64::MIN] {
            assert_eq!(
                IngestSeq::new(value),
                Err(DomainError::OutOfRange {
                    what: ValueKind::IngestSeq,
                    value,
                })
            );
        }
    }

    #[test]
    fn raw_size_from_a_length() {
        assert_eq!(RawSize::try_from(0_usize).unwrap().get(), 0);
        assert_eq!(
            RawSize::try_from(2_147_483_647_usize).unwrap().get(),
            2_147_483_647
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn raw_size_from_a_length_above_the_range() {
        assert_eq!(
            RawSize::try_from(2_147_483_648_usize),
            Err(DomainError::TooLarge {
                what: ValueKind::RawSize,
                value: 2_147_483_648,
            })
        );
    }

    #[test]
    fn raw_size_from_a_stored_integer() {
        for value in [-1, i64::from(i32::MAX) + 1] {
            assert_eq!(
                RawSize::try_from(value),
                Err(DomainError::OutOfRange {
                    what: ValueKind::RawSize,
                    value,
                })
            );
        }
    }

    #[test]
    fn raw_size_reads_back_the_same_value() {
        let size = RawSize::try_from(1234_i64).unwrap();
        assert_eq!(size.get(), 1234);
        assert_eq!(size.to_i32(), 1234);
        assert_eq!(i64::from(size), 1234);
        assert_eq!(
            RawSize::try_from(i64::from(i32::MAX)).unwrap().get(),
            2_147_483_647
        );
    }
}
