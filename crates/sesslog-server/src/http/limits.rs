//! The limits of a request: how long it may take, how much memory the bodies
//! held at once may use, and how often one key may call. [`Limits`] is the one
//! value that carries them, and [`Limits::new`] the one place that checks them.
//!
//! # Flow
//!
//! ```text
//! binary: six settings ──> Limits::new ──> Result<Limits, LimitsError>      (when `serve` starts)
//!                              │
//!                              ▼
//!            ServiceOptions::with_limits ──> router ──┬─ head timeout   http::serve(&limits)
//!                                                     ├─ body deadline  collect_batch, from the start of the handler
//!                                                     ├─ answer time    a layer of the router
//!                                                     ├─ body budget    BodyBudget over the memory of bodies
//!                                                     └─ key rate       RateGate, after authentication
//! ```
//!
//! # Defaults
//!
//! Each default is one constant of this module, a whole number in the unit of
//! its setting, and [`Limits::DEFAULT`] is built from them. The binary's flags
//! take the same constants and the crate doc links them, so a default is written
//! once.
//!
//! | Setting | Default | Range |
//! |---|---|---|
//! | the head of a request | [`DEFAULT_HEADER_READ_SECS`] | 1 to 3600 seconds |
//! | the body of a batch | [`DEFAULT_BODY_READ_SECS`] | 1 to 3600 seconds |
//! | the answer to a request | [`DEFAULT_REQUEST_SECS`] | 1 to 3600 seconds, longer than the body's |
//! | the memory of bodies held at once | [`DEFAULT_BODY_MEMORY_MIB`] | one body of the worst case (some 705 MiB) to [`MAX_BODY_MEMORY_MIB`] |
//! | the rate of a key | [`DEFAULT_KEY_RATE_PER_SECOND`] a second | [`KeyRate::Off`] or both numbers above zero |
//! | the burst of a key | [`DEFAULT_KEY_BURST`] | above zero |
//!
//! # Invariants
//!
//! - A [`Limits`] is made only by [`Limits::new`] or is [`Limits::DEFAULT`]:
//!   its fields are private, so no other code holds a value that was not checked.
//! - A limit is turned off only by [`KeyRate::Off`], never by a default or a
//!   zero: a zero is refused wherever a number is taken.
//! - The time of a request is longer than the time of a body, so a slow body is
//!   answered `408` before the answer's own deadline can answer `503`.
//! - The memory of bodies holds at least one body of the worst case and at most
//!   [`MAX_BODY_MEMORY_MIB`], so the budget never passes what its semaphore
//!   counts.
//!
//! # Errors
//!
//! [`LimitsError`] names the setting a value breaks.

use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use super::budget::BodyBudget;

/// The default time a connection has to send its request head, in seconds.
pub const DEFAULT_HEADER_READ_SECS: u64 = 30;

/// The default time a batch body has to arrive, in seconds, from the start of
/// the handler.
pub const DEFAULT_BODY_READ_SECS: u64 = 60;

/// The default time a request has to be answered, in seconds.
pub const DEFAULT_REQUEST_SECS: u64 = 120;

/// The default memory the bodies held at once may use, in MiB.
pub const DEFAULT_BODY_MEMORY_MIB: u64 = 768;

/// The default rate of one key, in requests a second.
pub const DEFAULT_KEY_RATE_PER_SECOND: u32 = 10;

/// The default burst of one key, in requests.
pub const DEFAULT_KEY_BURST: u32 = 100;

/// The most memory of bodies a [`Limits`] takes, in MiB: 64 GiB. In KiB, the
/// unit of the budget, it fits a `u32` for each reservation and is far under
/// what a tokio semaphore counts.
pub const MAX_BODY_MEMORY_MIB: u64 = 64 * 1024;

const MIB: u64 = 1 << 20;
const MIN_SECS: u64 = 1;
const MAX_SECS: u64 = 3600;

/// A non-zero number for a constant. A zero cannot come here from the constants
/// of this module, and a test fixes that [`Limits::DEFAULT`] holds them.
const fn nonzero32(number: u32) -> NonZeroU32 {
    match NonZeroU32::new(number) {
        Some(number) => number,
        None => NonZeroU32::MIN,
    }
}

const fn nonzero64(number: u64) -> NonZeroU64 {
    match NonZeroU64::new(number) {
        Some(number) => number,
        None => NonZeroU64::MIN,
    }
}

/// A number of bytes above zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(NonZeroU64);

impl ByteSize {
    /// This many MiB, or `None` for zero or a number that overflows a `u64` of
    /// bytes.
    pub fn from_mib(mib: u64) -> Option<Self> {
        let bytes = mib.checked_mul(MIB)?;
        NonZeroU64::new(bytes).map(Self)
    }

    /// The bytes.
    pub const fn bytes(self) -> u64 {
        self.0.get()
    }
}

/// The rate of one key: off, or a steady rate with a burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRate {
    /// No rate: the one way to turn the limit off.
    Off,
    /// Each key may call `per_second` times a second on average, and `burst`
    /// times back to back after a pause (the generic cell rate algorithm).
    PerKey {
        /// The steady rate, in requests a second.
        per_second: NonZeroU32,
        /// How many requests a key may make at once from rest.
        burst: NonZeroU32,
    },
}

/// Which of the three times a [`LimitsError`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutSetting {
    /// The time a connection has to send the head of a request.
    HeaderRead,
    /// The time the body of a batch has to arrive.
    BodyRead,
    /// The time a request has to be answered.
    Request,
}

impl fmt::Display for TimeoutSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HeaderRead => "header read timeout",
            Self::BodyRead => "body read timeout",
            Self::Request => "request timeout",
        })
    }
}

/// A value that breaks a limit's rule. It names the setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitsError {
    /// A time is not from 1 to 3600 seconds.
    #[error("the {setting} must be from 1 to 3600 seconds")]
    TimeoutOutOfRange {
        /// Which time.
        setting: TimeoutSetting,
    },
    /// The time of a request is not longer than the time of a body.
    #[error("the request timeout must be longer than the body read timeout")]
    RequestNotLongerThanBodyRead,
    /// The memory of bodies cannot hold one body of the worst case.
    #[error(
        "the memory of bodies must be at least {min_mib} MiB, which holds one body of the worst case"
    )]
    BodyMemoryBelowOneBody {
        /// The least that holds it, in whole MiB.
        min_mib: u64,
    },
    /// The memory of bodies is over what the budget counts.
    #[error("the memory of bodies must be at most {max_mib} MiB")]
    BodyMemoryTooLarge {
        /// The most, in MiB.
        max_mib: u64,
    },
}

/// The limits of a request. See the module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    header_read: Duration,
    body_read: Duration,
    request: Duration,
    body_memory: ByteSize,
    key_rate: KeyRate,
}

impl Limits {
    /// The limits of the default constants of this module.
    pub const DEFAULT: Limits = Limits {
        header_read: Duration::from_secs(DEFAULT_HEADER_READ_SECS),
        body_read: Duration::from_secs(DEFAULT_BODY_READ_SECS),
        request: Duration::from_secs(DEFAULT_REQUEST_SECS),
        body_memory: ByteSize(nonzero64(DEFAULT_BODY_MEMORY_MIB * MIB)),
        key_rate: KeyRate::PerKey {
            per_second: nonzero32(DEFAULT_KEY_RATE_PER_SECOND),
            burst: nonzero32(DEFAULT_KEY_BURST),
        },
    };

    /// Checks the limits together and makes them.
    ///
    /// Each time is 1 to 3600 seconds, `request` is longer than `body_read`,
    /// and `body_memory` is from one body of the worst case to
    /// [`MAX_BODY_MEMORY_MIB`].
    pub fn new(
        header_read: Duration,
        body_read: Duration,
        request: Duration,
        body_memory: ByteSize,
        key_rate: KeyRate,
    ) -> Result<Self, LimitsError> {
        let range = Duration::from_secs(MIN_SECS)..=Duration::from_secs(MAX_SECS);
        for (setting, time) in [
            (TimeoutSetting::HeaderRead, header_read),
            (TimeoutSetting::BodyRead, body_read),
            (TimeoutSetting::Request, request),
        ] {
            if !range.contains(&time) {
                return Err(LimitsError::TimeoutOutOfRange { setting });
            }
        }
        if request <= body_read {
            return Err(LimitsError::RequestNotLongerThanBodyRead);
        }
        if body_memory.bytes() < BodyBudget::MIN {
            return Err(LimitsError::BodyMemoryBelowOneBody {
                min_mib: BodyBudget::MIN.div_ceil(MIB),
            });
        }
        if body_memory.bytes() > MAX_BODY_MEMORY_MIB * MIB {
            return Err(LimitsError::BodyMemoryTooLarge {
                max_mib: MAX_BODY_MEMORY_MIB,
            });
        }
        Ok(Self {
            header_read,
            body_read,
            request,
            body_memory,
            key_rate,
        })
    }

    /// The time a connection has to send its request head.
    pub const fn header_read(&self) -> Duration {
        self.header_read
    }

    /// The time a batch body has to arrive.
    pub const fn body_read(&self) -> Duration {
        self.body_read
    }

    /// The time a request has to be answered.
    pub const fn request(&self) -> Duration {
        self.request
    }

    /// The memory the bodies held at once may use.
    pub const fn body_memory(&self) -> ByteSize {
        self.body_memory
    }

    /// The rate of one key.
    pub const fn key_rate(&self) -> KeyRate {
        self.key_rate
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn memory(mib: u64) -> ByteSize {
        ByteSize::from_mib(mib).unwrap()
    }

    fn rate() -> KeyRate {
        KeyRate::PerKey {
            per_second: NonZeroU32::new(1).unwrap(),
            burst: NonZeroU32::new(1).unwrap(),
        }
    }

    fn build(header: u64, body: u64, request: u64, mib: u64) -> Result<Limits, LimitsError> {
        Limits::new(secs(header), secs(body), secs(request), memory(mib), rate())
    }

    #[test]
    fn the_default_is_the_value_of_the_default_constants() {
        let limits = Limits::DEFAULT;
        assert_eq!(limits.header_read(), secs(DEFAULT_HEADER_READ_SECS));
        assert_eq!(limits.body_read(), secs(DEFAULT_BODY_READ_SECS));
        assert_eq!(limits.request(), secs(DEFAULT_REQUEST_SECS));
        assert_eq!(limits.body_memory(), memory(DEFAULT_BODY_MEMORY_MIB));
        assert_eq!(
            limits.key_rate(),
            KeyRate::PerKey {
                per_second: NonZeroU32::new(DEFAULT_KEY_RATE_PER_SECOND).unwrap(),
                burst: NonZeroU32::new(DEFAULT_KEY_BURST).unwrap(),
            }
        );
        assert_eq!(Limits::default(), limits);
        // The defaults pass the checks they set.
        assert_eq!(
            Limits::new(
                limits.header_read(),
                limits.body_read(),
                limits.request(),
                limits.body_memory(),
                limits.key_rate()
            ),
            Ok(limits)
        );
    }

    #[test]
    fn a_time_of_zero_or_over_3600_seconds_is_refused_naming_its_setting() {
        let memory = DEFAULT_BODY_MEMORY_MIB;
        assert_eq!(
            build(0, 60, 120, memory),
            Err(LimitsError::TimeoutOutOfRange {
                setting: TimeoutSetting::HeaderRead
            })
        );
        assert_eq!(
            build(30, 0, 120, memory),
            Err(LimitsError::TimeoutOutOfRange {
                setting: TimeoutSetting::BodyRead
            })
        );
        assert_eq!(
            build(30, 60, 3601, memory),
            Err(LimitsError::TimeoutOutOfRange {
                setting: TimeoutSetting::Request
            })
        );
        assert_eq!(
            build(3601, 60, 120, memory),
            Err(LimitsError::TimeoutOutOfRange {
                setting: TimeoutSetting::HeaderRead
            })
        );
        assert!(build(1, 1, 2, memory).is_ok());
        assert!(build(3600, 3599, 3600, memory).is_ok());
    }

    #[test]
    fn a_request_time_not_longer_than_the_body_time_is_refused() {
        let memory = DEFAULT_BODY_MEMORY_MIB;
        assert_eq!(
            build(30, 60, 60, memory),
            Err(LimitsError::RequestNotLongerThanBodyRead)
        );
        assert_eq!(
            build(30, 60, 59, memory),
            Err(LimitsError::RequestNotLongerThanBodyRead)
        );
    }

    #[test]
    fn a_memory_below_one_body_or_over_64_gib_is_refused() {
        let Err(LimitsError::BodyMemoryBelowOneBody { min_mib }) = build(30, 60, 120, 1) else {
            panic!("one MiB holds no body of the worst case");
        };
        assert!(min_mib >= 11 * 64, "about eleven times the single bound");
        assert!(
            min_mib <= DEFAULT_BODY_MEMORY_MIB,
            "the default memory holds one body of the worst case"
        );
        assert_eq!(min_mib, BodyBudget::MIN.div_ceil(MIB));
        assert!(build(30, 60, 120, min_mib).is_ok());
        assert_eq!(
            build(30, 60, 120, min_mib - 1),
            Err(LimitsError::BodyMemoryBelowOneBody { min_mib })
        );
        assert!(build(30, 60, 120, MAX_BODY_MEMORY_MIB).is_ok());
        assert_eq!(
            build(30, 60, 120, MAX_BODY_MEMORY_MIB + 1),
            Err(LimitsError::BodyMemoryTooLarge {
                max_mib: MAX_BODY_MEMORY_MIB
            })
        );
    }

    #[test]
    fn a_byte_size_takes_no_zero_and_no_overflow() {
        assert_eq!(ByteSize::from_mib(0), None);
        assert_eq!(ByteSize::from_mib(u64::MAX), None);
        assert_eq!(ByteSize::from_mib(2).unwrap().bytes(), 2 * MIB);
    }

    #[test]
    fn a_rate_per_key_holds_no_zero() {
        assert!(NonZeroU32::new(0).is_none());
        let off = Limits::new(
            secs(30),
            secs(60),
            secs(120),
            memory(DEFAULT_BODY_MEMORY_MIB),
            KeyRate::Off,
        )
        .unwrap();
        assert_eq!(off.key_rate(), KeyRate::Off);
    }
}
