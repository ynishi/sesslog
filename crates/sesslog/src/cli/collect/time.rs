//! A harness's time read into a domain time: [`rfc3339`].
//!
//! The stream format has one form of a time, which the core states
//! (`YYYY-MM-DDTHH:MM:SS.ffffffZ`). A harness writes its own, and the form is the
//! collector's to read, so this module reads RFC 3339 with `time` and builds the
//! domain's [`Timestamp`] through its checked constructor.
//!
//! # Flow
//!
//! ```text
//! text ──> OffsetDateTime::parse(Rfc3339) ──> the instant in UTC, in nanoseconds
//!            │                                   │
//!            └ not RFC 3339: None                └ floor to the microsecond
//!                                                  │
//!                                                  └ Timestamp::from_unix_micros
//!                                                       └ a year outside the domain: None
//! ```
//!
//! # Invariants
//!
//! - Any fraction of a second is read and any offset: the instant is the one the
//!   text names, taken in UTC.
//! - The separator between the date and the time, and the case of `T` and `Z`,
//!   are whatever `time`'s RFC 3339 reader accepts, a space included.
//! - Below the microsecond the time is cut, not rounded: the text `.1234569`
//!   is `.123456`. An instant before 1970 is floored, which is the same cut of
//!   its written form.
//! - A text that is not RFC 3339, and an instant outside the domain's years, is
//!   `None`: the caller decides what a time that was not read means.
//!
//! # Errors
//!
//! None: a time that is not read is `None`, and nothing else is told, so that a
//! collector that wants to count them does so itself.

use sesslog::domain::Timestamp;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The nanoseconds in a microsecond.
const NANOS_PER_MICRO: i128 = 1_000;

/// The time `text` names, in UTC to the microsecond, or `None` when it is not
/// RFC 3339 or is outside the domain's years. See the module doc.
pub(super) fn rfc3339(text: &str) -> Option<Timestamp> {
    // arch-lint: allow(no-silent-result-drop) reason="text that is not a time is none by design: the caller counts what it did not read"
    let parsed = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    let micros = parsed.unix_timestamp_nanos().div_euclid(NANOS_PER_MICRO);
    // arch-lint: allow(no-silent-result-drop) reason="an instant that does not fit the domain's microseconds is none, as one outside its years is"
    let micros = i64::try_from(micros).ok()?;
    // arch-lint: allow(no-silent-result-drop) reason="an instant outside the domain's years is none by design"
    Timestamp::from_unix_micros(micros).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn micros(text: &str) -> Option<i64> {
        rfc3339(text).map(|time| time.unix_micros())
    }

    /// 2026-01-02T03:04:05Z, in seconds since the epoch.
    const SECONDS: i64 = 1_767_323_045;

    #[test]
    fn milliseconds_and_z() {
        assert_eq!(
            micros("2026-01-02T03:04:05.678Z"),
            Some(SECONDS * 1_000_000 + 678_000)
        );
    }

    #[test]
    fn no_fraction() {
        assert_eq!(micros("2026-01-02T03:04:05Z"), Some(SECONDS * 1_000_000));
    }

    #[test]
    fn an_offset_names_the_same_instant_in_utc() {
        let utc = micros("2026-01-02T03:04:05.678Z");
        assert_eq!(micros("2026-01-02T12:04:05.678+09:00"), utc);
        assert_eq!(micros("2026-01-01T22:04:05.678-05:00"), utc);
        assert_eq!(micros("2026-01-02T03:04:05.678+00:00"), utc);
    }

    #[test]
    fn nanoseconds_are_cut_and_not_rounded() {
        assert_eq!(
            micros("2026-01-02T03:04:05.123456789Z"),
            Some(SECONDS * 1_000_000 + 123_456)
        );
        assert_eq!(
            micros("2026-01-02T03:04:05.9999999Z"),
            Some(SECONDS * 1_000_000 + 999_999)
        );
    }

    #[test]
    fn an_instant_before_the_epoch_is_cut_the_same_way() {
        assert_eq!(micros("1969-12-31T23:59:59.9999999Z"), Some(-1));
        assert_eq!(micros("1970-01-01T00:00:00Z"), Some(0));
    }

    #[test]
    fn a_space_between_the_date_and_the_time_is_read() {
        assert_eq!(micros("2026-01-02 03:04:05Z"), Some(SECONDS * 1_000_000));
    }

    #[test]
    fn text_that_is_not_a_time_is_none() {
        for text in [
            "",
            "yesterday",
            "2026-01-02",
            "2026-01-02T03:04:05",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "1767323045",
            " 2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05Z ",
        ] {
            assert_eq!(rfc3339(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_year_outside_the_domain_is_none() {
        assert_eq!(rfc3339("0000-12-31T23:59:59Z"), None);
        // The instant, not the written date, is what the domain bounds: this
        // one is in the year 10000 in UTC.
        assert_eq!(rfc3339("9999-12-31T23:59:59-01:00"), None);
        assert_eq!(
            rfc3339("9999-12-31T23:59:59.9999999Z"),
            Some(Timestamp::MAX)
        );
        assert_eq!(rfc3339("0001-01-01T00:00:00Z"), Some(Timestamp::MIN));
    }
}
