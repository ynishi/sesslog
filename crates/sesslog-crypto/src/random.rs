//! The port through which every random byte of the crate comes in.
//!
//! The crate that holds keys makes no call to the operating system for
//! randomness: `arch-lint.toml` forbids it every random source, and a key, a
//! vault identifier, a salt and a nonce are all drawn through a
//! [`RandomSource`] that the caller passes in. A program supplies one over the
//! generator of its machine; a test supplies a deterministic one, so the same
//! keyring comes out twice.
//!
//! # Flow
//!
//! ```text
//! caller's source ──> &mut dyn RandomSource ──> create, add_generation, to_protected
//!   (OS generator,         │                         │
//!    or a test's)          └─ fill(dest) ────────────┘ one call per value:
//!                                                      vault id, key, salt, nonce
//! ```
//!
//! # Invariants
//!
//! - A source fills the whole of `dest` or fails: there is no partial fill.
//! - The crate asks for nothing but the bytes: no seeding, no reseeding, no
//!   size limit besides the length of `dest`.
//! - A source that fails yields no key. Every caller of
//!   [`RandomSource::fill`] reports [`KeyringError::Random`] and keeps no
//!   half-made value.
//!
//! # Errors
//!
//! - [`RandomError`]: the source could not produce bytes. It carries no
//!   detail, so a source never has to put anything about itself into an error
//!   that reaches a log. The crate reports it as [`KeyringError::Random`].
//!   Retry; a source that keeps failing means no key may be made on that
//!   machine.

use crate::error::KeyringError;

/// The random source could not fill the bytes asked of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the random source failed")]
pub struct RandomError;

impl From<RandomError> for KeyringError {
    fn from(_: RandomError) -> Self {
        Self::Random
    }
}

/// A source of random bytes, supplied by the caller.
///
/// The bytes of a key come from it, so an implementation over an operating
/// system generator must be cryptographically secure. A deterministic
/// implementation is for tests only.
pub trait RandomSource {
    /// Fills the whole of `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the source cannot produce them. `dest` is then
    /// unspecified and must not be used.
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError>;
}

#[cfg(test)]
pub(crate) mod testing {
    use super::{RandomError, RandomSource};

    /// A deterministic source: its bytes count up from `start`, and continue
    /// across calls, wrapping at 256.
    pub(crate) struct CountingRandom {
        next: u8,
    }

    impl CountingRandom {
        pub(crate) fn new(start: u8) -> Self {
            Self { next: start }
        }
    }

    impl RandomSource for CountingRandom {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            for byte in dest {
                *byte = self.next;
                self.next = self.next.wrapping_add(1);
            }
            Ok(())
        }
    }

    /// A source that always fails.
    pub(crate) struct FailingRandom;

    impl RandomSource for FailingRandom {
        fn fill(&mut self, _dest: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }

    /// A source that fills with one byte value, the same on every call.
    pub(crate) struct ConstantRandom(pub(crate) u8);

    impl RandomSource for ConstantRandom {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            dest.fill(self.0);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{CountingRandom, FailingRandom};
    use super::*;

    #[test]
    fn counting_source_continues_across_calls_and_wraps() {
        let mut rng = CountingRandom::new(254);
        let mut first = [0_u8; 3];
        let mut second = [0_u8; 2];
        rng.fill(&mut first).unwrap();
        rng.fill(&mut second).unwrap();
        assert_eq!(first, [254, 255, 0]);
        assert_eq!(second, [1, 2]);
    }

    #[test]
    fn a_failing_source_maps_to_the_random_error() {
        let mut buf = [0_u8; 4];
        let error = FailingRandom.fill(&mut buf).unwrap_err();
        assert_eq!(error, RandomError);
        assert_eq!(KeyringError::from(error), KeyringError::Random);
        assert_eq!(error.to_string(), "the random source failed");
    }
}
