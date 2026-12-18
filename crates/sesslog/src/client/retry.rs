//! The rule of whether a failed attempt is tried again, and after how long.
//!
//! [`RetryPolicy::decide`] is one pure function: it takes the number of the
//! attempt that failed, how it failed, the `Retry-After` the service gave and a
//! jitter, and returns [`Retry`]. It sleeps and reads no clock and no random
//! source; the transport does both, so every row of the rule is a test of
//! values.
//!
//! # Flow
//!
//! ```text
//! attempt failed ──> Failure ──> decide(attempt, failure, retry_after, jitter)
//!                                  │ attempt is the last, or the failure is not retried ──> Stop
//!                                  │ Retry-After over 60 seconds ────────────────────────> Stop
//!                                  │ Retry-After of n seconds ───────────────────────────> After(n)
//!                                  └ none: 0.5, 1 or 2 seconds, times the jitter ────────> After(wait)
//! ```
//!
//! # Invariants
//!
//! - Retried: a connection that could not be made, a connection that closed
//!   before the answer's head, and the statuses `408`, `429` and `503`. Every
//!   request of the client that goes through this rule is safe to send again:
//!   the reads, `put_batch`, which is idempotent, `held`, which changes nothing,
//!   and a revoke. Issuing a key is not, and does not go through it.
//! - Not retried: any other status, a TLS or certificate failure, a body that
//!   does not read, the deadline of an attempt and any other failure. They do
//!   not change by waiting, or may have used up the time already.
//! - At most [`RetryPolicy::MAX_ATTEMPTS`] attempts, so a call waits at most
//!   3 minutes for retries.
//! - A `Retry-After` the service gave in whole seconds is the wait, when it is
//!   at most [`RetryPolicy::MAX_RETRY_AFTER_SECS`]. A longer one ends the
//!   retries at once and the error says when to try again: a service that says
//!   an hour does not hold a command for an hour with no word. A `Retry-After`
//!   that is a date is read as absent by the transport.
//! - Without one the wait is an exponential 0.5, 1 and 2 seconds with full
//!   jitter, so collectors on many machines do not retry in step.
//!
//! # Errors
//!
//! None: the function is total. A `jitter` outside 0 to 1 is clamped into it.

use std::time::Duration;

/// How an attempt failed, as far as the rule of retrying cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No connection could be made.
    Connect,
    /// The connection closed before the answer's head.
    ClosedBeforeHead,
    /// The service answered with this status.
    Status(u16),
    /// The TLS handshake or the certificate failed.
    Tls,
    /// The body of the answer did not read.
    Body,
    /// The attempt did not finish in time.
    Deadline,
    /// Anything else.
    Other,
}

/// What to do after a failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Give the error to the caller.
    Stop,
    /// Wait this long and try again.
    After(Duration),
}

/// The rule of retrying. It has no state: see the module doc.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy;

impl RetryPolicy {
    /// The most attempts of one call.
    pub const MAX_ATTEMPTS: u32 = 4;

    /// The longest `Retry-After` the client waits for, in seconds.
    pub const MAX_RETRY_AFTER_SECS: u64 = 60;

    /// The wait before the second attempt, without a `Retry-After`, before the
    /// jitter; each later wait doubles it.
    const BASE: Duration = Duration::from_millis(500);

    /// Whether this failure is one that may pass by itself.
    pub const fn is_retried(failure: Failure) -> bool {
        match failure {
            Failure::Connect | Failure::ClosedBeforeHead => true,
            Failure::Status(status) => matches!(status, 408 | 429 | 503),
            Failure::Tls | Failure::Body | Failure::Deadline | Failure::Other => false,
        }
    }

    /// Decides after attempt number `attempt` (counting from 1) failed with
    /// `failure`. `retry_after` is the seconds the service asked for, and
    /// `jitter` a fraction from 0 to 1 drawn from a random source.
    pub fn decide(attempt: u32, failure: Failure, retry_after: Option<u64>, jitter: f64) -> Retry {
        if attempt >= Self::MAX_ATTEMPTS || !Self::is_retried(failure) {
            return Retry::Stop;
        }
        if let Some(seconds) = retry_after {
            return if seconds <= Self::MAX_RETRY_AFTER_SECS {
                Retry::After(Duration::from_secs(seconds))
            } else {
                Retry::Stop
            };
        }
        let doublings = attempt.saturating_sub(1).min(16);
        let ceiling = Self::BASE * 2_u32.pow(doublings);
        let fraction = if jitter.is_nan() {
            1.0
        } else {
            jitter.clamp(0.0, 1.0)
        };
        Retry::After(ceiling.mul_f64(fraction))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(attempt: u32, failure: Failure, retry_after: Option<u64>, jitter: f64) -> Duration {
        match RetryPolicy::decide(attempt, failure, retry_after, jitter) {
            Retry::After(wait) => wait,
            Retry::Stop => panic!("expected a retry"),
        }
    }

    fn stops(attempt: u32, failure: Failure, retry_after: Option<u64>) -> bool {
        RetryPolicy::decide(attempt, failure, retry_after, 0.5) == Retry::Stop
    }

    #[test]
    fn only_408_429_and_503_are_retried_of_every_status() {
        for status in 100..=599_u16 {
            let retried = RetryPolicy::is_retried(Failure::Status(status));
            assert_eq!(retried, matches!(status, 408 | 429 | 503), "{status}");
            assert_eq!(
                !stops(1, Failure::Status(status), None),
                retried,
                "{status}"
            );
        }
    }

    #[test]
    fn a_connection_that_could_not_be_made_or_closed_early_is_retried() {
        assert!(!stops(1, Failure::Connect, None));
        assert!(!stops(1, Failure::ClosedBeforeHead, None));
    }

    #[test]
    fn a_tls_failure_a_body_the_deadline_and_the_rest_are_not_retried() {
        for failure in [
            Failure::Tls,
            Failure::Body,
            Failure::Deadline,
            Failure::Other,
        ] {
            assert!(stops(1, failure, None), "{failure:?}");
            assert!(stops(1, failure, Some(1)), "{failure:?}");
        }
    }

    #[test]
    fn there_are_four_attempts_and_the_fourth_is_the_last() {
        for attempt in 1..=3 {
            assert!(!stops(attempt, Failure::Status(503), None), "{attempt}");
        }
        assert!(stops(4, Failure::Status(503), None));
        assert!(stops(5, Failure::Status(503), None));
        assert!(stops(4, Failure::Connect, Some(1)));
    }

    #[test]
    fn the_wait_without_retry_after_is_half_one_and_two_seconds_at_most() {
        let full = [(1, 500), (2, 1_000), (3, 2_000)];
        for (attempt, millis) in full {
            assert_eq!(
                wait(attempt, Failure::Status(503), None, 1.0),
                Duration::from_millis(millis),
                "{attempt}"
            );
            assert_eq!(
                wait(attempt, Failure::Status(503), None, 0.5),
                Duration::from_millis(millis / 2),
                "{attempt}"
            );
            assert_eq!(
                wait(attempt, Failure::Status(503), None, 0.0),
                Duration::ZERO
            );
        }
    }

    #[test]
    fn the_jitter_is_clamped_to_zero_to_one() {
        assert_eq!(wait(1, Failure::Connect, None, -3.0), Duration::ZERO);
        assert_eq!(
            wait(1, Failure::Connect, None, 7.0),
            Duration::from_millis(500)
        );
        assert_eq!(
            wait(2, Failure::Connect, None, f64::NAN),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn a_retry_after_of_up_to_sixty_seconds_is_the_wait_and_a_longer_one_stops() {
        assert_eq!(wait(1, Failure::Status(429), Some(0), 0.9), Duration::ZERO);
        assert_eq!(
            wait(1, Failure::Status(429), Some(1), 0.0),
            Duration::from_secs(1)
        );
        assert_eq!(
            wait(2, Failure::Status(503), Some(60), 0.0),
            Duration::from_secs(60)
        );
        assert!(stops(1, Failure::Status(503), Some(61)));
        assert!(stops(1, Failure::Status(429), Some(3_600)));
        assert!(stops(1, Failure::Status(429), Some(u64::MAX)));
    }

    #[test]
    fn a_retry_after_that_is_a_date_is_absent_so_the_backoff_applies() {
        // The transport reads only whole seconds, so a date arrives as `None`.
        assert_eq!(
            wait(1, Failure::Status(503), None, 1.0),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn a_call_waits_at_most_three_minutes_for_retries() {
        let longest = u64::from(RetryPolicy::MAX_ATTEMPTS - 1) * RetryPolicy::MAX_RETRY_AFTER_SECS;
        assert_eq!(longest, 180);
    }
}
