//! The adapter of the crypto crate's random port over the operating system.
//!
//! The crate that holds keys draws every random byte through a
//! [`RandomSource`] its caller passes in, and reaches no generator itself.
//! [`OsRandom`] is the one over the operating system: the command passes it
//! when it makes a keyring or seals an entry, and a library user passes it the
//! same way. Its bytes come from the operating system's cryptographically
//! secure generator through `ring`, and neither of them calls `ring::rand`
//! itself.
//!
//! # Flow
//!
//! ```text
//! operating system CSPRNG ──> ring::rand::SystemRandom ──> OsRandom::fill(dest)
//!                                                               │
//!   command or library user ── &mut OsRandom as &mut dyn RandomSource
//!                                                               │
//!                               Keyring::create, add_generation, to_protected, seal
//! ```
//!
//! # Invariants
//!
//! - The bytes come from the operating system's CSPRNG, through `ring`, and
//!   from nothing else.
//! - A failure is reported and nothing weaker is tried: there is no fallback
//!   to another source and no retry.
//! - An empty `dest` succeeds and asks the operating system for nothing.
//! - [`OsRandom`] holds no state: every fill asks the operating system anew,
//!   and a copy is as good as the original.
//!
//! # Errors
//!
//! - [`RandomError`]: the operating system could not give the bytes. It
//!   carries no detail of the cause. The crypto crate reports it as
//!   [`KeyringError::Random`](sesslog_crypto::KeyringError::Random) when a
//!   keyring is made or protected, and as
//!   [`EnvelopeError::Random`](sesslog_crypto::EnvelopeError::Random) when an
//!   entry is sealed. Retry; a machine whose generator keeps failing cannot
//!   make a key or seal an entry.

use ring::rand::SecureRandom;
use sesslog_crypto::{RandomError, RandomSource};

/// The operating system's cryptographically secure generator, as a
/// [`RandomSource`].
///
/// It holds no state: each [`fill`](RandomSource::fill) asks the operating
/// system, through `ring`, for the bytes. A failure is [`RandomError`], with no
/// retry and no weaker source tried; an empty buffer succeeds.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl OsRandom {
    /// The source over the operating system's generator.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl RandomSource for OsRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        ring::rand::SystemRandom::new()
            .fill(dest)
            .map_err(|_| RandomError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesslog_crypto::Keyring;

    #[test]
    fn two_fills_differ_and_neither_is_all_zero() {
        let mut rng = OsRandom::new();
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        rng.fill(&mut first).expect("the first fill succeeds");
        rng.fill(&mut second).expect("the second fill succeeds");
        assert_ne!(first, second);
        assert_ne!(first, [0_u8; 32]);
        assert_ne!(second, [0_u8; 32]);
    }

    #[test]
    fn an_empty_buffer_fills_without_error() {
        let mut empty: [u8; 0] = [];
        assert_eq!(OsRandom::new().fill(&mut empty), Ok(()));
    }

    #[test]
    fn a_keyring_is_created_through_the_port() {
        let mut rng = OsRandom::new();
        let source: &mut dyn RandomSource = &mut rng;
        Keyring::create(source).expect("a keyring is created");
    }
}
