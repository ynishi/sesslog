//! The one place times are written and read as text. The form, and what the
//! reader refuses, is stated in the Format section of the module doc of
//! `stream`; this module is the code of it.
//!
//! The calendar is the proleptic Gregorian one, computed with integers from
//! the days since the epoch (the algorithms `days_from_civil` and
//! `civil_from_days` of Howard Hinnant), so no dependency is needed and the
//! whole range of [`Timestamp`], the years 0001 to 9999, is covered.

use std::ops::Range;

use crate::domain::Timestamp;

use super::FieldError;

/// The width of the form in bytes.
const LEN: usize = 27;

/// Microseconds in a second.
const MICROS_PER_SECOND: i64 = 1_000_000;

/// Microseconds in a day.
const MICROS_PER_DAY: i64 = 86_400 * MICROS_PER_SECOND;

/// The days from 0000-03-01 to 1970-01-01, which moves the origin of the
/// calendar arithmetic to the epoch.
const EPOCH_SHIFT: i64 = 719_468;

/// The days in one 400-year cycle of the Gregorian calendar.
const DAYS_PER_CYCLE: i64 = 146_097;

/// Whether `year` has a 29th of February.
const fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// The days in `month` of `year`, or 0 for a month that does not exist.
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// The days from 1970-01-01 to the given date, negative before it.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_from_march = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * DAYS_PER_CYCLE + day_of_era - EPOCH_SHIFT
}

/// The date of the given day count since 1970-01-01, as year, month and day.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + EPOCH_SHIFT;
    let era = shifted.div_euclid(DAYS_PER_CYCLE);
    let day_of_era = shifted.rem_euclid(DAYS_PER_CYCLE);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The text of `time`: 27 bytes, `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
pub(super) fn format(time: Timestamp) -> String {
    let micros = time.unix_micros();
    let (year, month, day) = civil_from_days(micros.div_euclid(MICROS_PER_DAY));
    let of_day = micros.rem_euclid(MICROS_PER_DAY);
    let seconds = of_day / MICROS_PER_SECOND;
    let fraction = of_day % MICROS_PER_SECOND;
    let (hour, minute, second) = (seconds / 3_600, seconds % 3_600 / 60, seconds % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{fraction:06}Z")
}

/// The value of the ASCII digits at `range` of `bytes`, or `None` when the
/// range is not inside `bytes` or holds anything but ASCII digits.
fn digits(bytes: &[u8], range: Range<usize>) -> Option<i64> {
    bytes.get(range)?.iter().try_fold(0_i64, |value, &byte| {
        let digit = byte.checked_sub(b'0').filter(|digit| *digit < 10)?;
        Some(value * 10 + i64::from(digit))
    })
}

/// The microseconds since the epoch of a text in the one form, or `None` when
/// the text is not in it or names a date or time that does not exist.
fn micros_of(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != LEN {
        return None;
    }
    let separators = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'.'),
        (26, b'Z'),
    ];
    for (at, separator) in separators {
        if *bytes.get(at)? != separator {
            return None;
        }
    }
    let year = digits(bytes, 0..4)?;
    let month = digits(bytes, 5..7)?;
    let day = digits(bytes, 8..10)?;
    let hour = digits(bytes, 11..13)?;
    let minute = digits(bytes, 14..16)?;
    let second = digits(bytes, 17..19)?;
    let fraction = digits(bytes, 20..26)?;
    let exists = year >= 1
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !exists {
        return None;
    }
    let seconds = (hour * 60 + minute) * 60 + second;
    let days = days_from_civil(year, month, day);
    Some(days * MICROS_PER_DAY + seconds * MICROS_PER_SECOND + fraction)
}

/// The time of `text`, or [`FieldError::Time`] when `text` is not in the one
/// form or is a date or time that does not exist.
pub(super) fn parse(text: &str) -> Result<Timestamp, FieldError> {
    let micros = micros_of(text).ok_or(FieldError::Time)?;
    Timestamp::from_unix_micros(micros).map_err(|_| FieldError::Time)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    #[test]
    fn known_answers_both_ways() {
        let known = [
            (0, "1970-01-01T00:00:00.000000Z"),
            (-1, "1969-12-31T23:59:59.999999Z"),
            (1, "1970-01-01T00:00:00.000001Z"),
            (Timestamp::MIN.unix_micros(), "0001-01-01T00:00:00.000000Z"),
            (Timestamp::MAX.unix_micros(), "9999-12-31T23:59:59.999999Z"),
            (951_827_696_789_012, "2000-02-29T12:34:56.789012Z"),
            (-2_203_891_200_000_000, "1900-03-01T00:00:00.000000Z"),
            (4_107_456_000_000_000, "2100-02-28T00:00:00.000000Z"),
        ];
        for (micros, text) in known {
            assert_eq!(format(time(micros)), text);
            assert_eq!(parse(text), Ok(time(micros)), "{text}");
        }
    }

    #[test]
    fn the_form_is_27_bytes_over_the_whole_range() {
        for micros in [
            Timestamp::MIN.unix_micros(),
            -1,
            0,
            Timestamp::MAX.unix_micros(),
        ] {
            assert_eq!(format(time(micros)).len(), LEN);
        }
    }

    #[test]
    fn leap_days_and_century_years() {
        for text in [
            "2000-02-29T00:00:00.000000Z",
            "2024-02-29T00:00:00.000000Z",
            "2023-02-28T00:00:00.000000Z",
            "2100-02-28T00:00:00.000000Z",
        ] {
            assert_eq!(parse(text).map(format), Ok(text.to_owned()));
        }
        for text in [
            "1900-02-29T00:00:00.000000Z",
            "2100-02-29T00:00:00.000000Z",
            "2023-02-29T00:00:00.000000Z",
        ] {
            assert_eq!(parse(text), Err(FieldError::Time), "{text}");
        }
    }

    #[test]
    fn every_other_spelling_is_refused() {
        let refused = [
            "",
            "1970-01-01T00:00:00Z",
            "1970-01-01T00:00:00.000Z",
            "1970-01-01T00:00:00.0000000Z",
            "1970-01-01T00:00:00.000000+00:00",
            "1970-01-01T00:00:00.000000-00:00",
            "1970-01-01T00:00:00.000000+01:00",
            "1970-01-01t00:00:00.000000Z",
            "1970-01-01T00:00:00.000000z",
            "1970-01-01 00:00:00.000000Z",
            "1970-01-01T00:00:00.000000",
            "0000-01-01T00:00:00.000000Z",
            "1970-00-01T00:00:00.000000Z",
            "1970-13-01T00:00:00.000000Z",
            "1970-01-00T00:00:00.000000Z",
            "1970-02-30T00:00:00.000000Z",
            "1970-04-31T00:00:00.000000Z",
            "1970-01-32T00:00:00.000000Z",
            "1970-01-01T24:00:00.000000Z",
            "1970-01-01T00:60:00.000000Z",
            "1970-01-01T00:00:60.000000Z",
            "+970-01-01T00:00:00.000000Z",
            "-970-01-01T00:00:00.000000Z",
            " 970-01-01T00:00:00.000000Z",
            "1970-01-01T00:00:00.000000Z ",
            " 1970-01-01T00:00:00.000000Z",
            "1970-01-01T00:00:00.000000Zx",
            "1970-01-01T00:00:00,000000Z",
            "1970/01/01T00:00:00.000000Z",
            "1970-01-01T00:00:00.0000\u{661}Z",
            "\u{661}70-01-01T00:00:00.000000Z",
        ];
        for text in refused {
            assert_eq!(parse(text), Err(FieldError::Time), "{text:?}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn any_timestamp_formats_and_parses_back(
            micros in Timestamp::MIN.unix_micros()..=Timestamp::MAX.unix_micros(),
        ) {
            let t = time(micros);
            let text = format(t);
            prop_assert_eq!(text.len(), LEN);
            prop_assert_eq!(parse(&text), Ok(t));
        }

        #[test]
        fn text_order_is_time_order(
            a in Timestamp::MIN.unix_micros()..=Timestamp::MAX.unix_micros(),
            b in Timestamp::MIN.unix_micros()..=Timestamp::MAX.unix_micros(),
        ) {
            prop_assert_eq!(a.cmp(&b), format(time(a)).cmp(&format(time(b))));
        }
    }
}
