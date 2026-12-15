//! A point in time, as a value the caller supplies.

use super::error::{DomainError, ValueKind};

/// `0001-01-01T00:00:00Z` in microseconds since the Unix epoch.
const MIN_MICROS: i64 = -62_135_596_800_000_000;

/// `9999-12-31T23:59:59.999999Z` in microseconds since the Unix epoch.
const MAX_MICROS: i64 = 253_402_300_799_999_999;

/// A point in time in UTC: microseconds since the Unix epoch.
///
/// The precision is that of a PostgreSQL `timestamptz`, so a value survives a
/// round trip through a store. The range is the years that RFC 3339 writes
/// with four digits, so a value can always be written in the stream format;
/// writing it is the work of the stream format, and this type holds the value
/// and its range only. The domain reads no clock: the caller passes the time in, which keeps
/// the domain pure and its results repeatable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timestamp(i64);

impl Timestamp {
    /// The earliest time: `0001-01-01T00:00:00Z`.
    pub const MIN: Timestamp = Timestamp(MIN_MICROS);

    /// The latest time: `9999-12-31T23:59:59.999999Z`.
    pub const MAX: Timestamp = Timestamp(MAX_MICROS);

    /// The one place a number becomes a time. A number outside
    /// [`Timestamp::MIN`]..=[`Timestamp::MAX`] is refused with
    /// [`DomainError::OutOfRange`].
    pub const fn from_unix_micros(micros: i64) -> Result<Self, DomainError> {
        match micros {
            MIN_MICROS..=MAX_MICROS => Ok(Self(micros)),
            _ => Err(DomainError::OutOfRange {
                what: ValueKind::Timestamp,
                value: micros,
            }),
        }
    }

    /// The microseconds since the Unix epoch, for a writer or a store that
    /// writes the time in its own form.
    pub const fn unix_micros(self) -> i64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_range_and_zero() {
        assert_eq!(Timestamp::from_unix_micros(MIN_MICROS), Ok(Timestamp::MIN));
        assert_eq!(Timestamp::from_unix_micros(MAX_MICROS), Ok(Timestamp::MAX));
        assert_eq!(Timestamp::from_unix_micros(0).unwrap().unix_micros(), 0);
        assert_eq!(Timestamp::MIN.unix_micros(), -62_135_596_800_000_000);
        assert_eq!(Timestamp::MAX.unix_micros(), 253_402_300_799_999_999);
    }

    #[test]
    fn refuses_outside_the_range() {
        for value in [MIN_MICROS - 1, MAX_MICROS + 1, i64::MIN, i64::MAX] {
            assert_eq!(
                Timestamp::from_unix_micros(value),
                Err(DomainError::OutOfRange {
                    what: ValueKind::Timestamp,
                    value,
                })
            );
        }
    }
}
