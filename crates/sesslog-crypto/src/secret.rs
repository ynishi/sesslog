//! The containers of secret bytes and text: the 32-byte secret, the passphrase
//! and the recovery string.
//!
//! Each one wipes its memory when it is dropped, and none of them prints what
//! it holds. A value that is a secret has one of these types and never a plain
//! array, `String` or `Vec`, so that wiping and silence are properties of the
//! type and are not left to each caller.
//!
//! # Flow
//!
//! ```text
//! random source ─┐
//! decoded body ──┼─> Secret32 (crate only) ──> expose() ──> HKDF, body encoding
//! HKDF output ───┘
//!
//! prompt, stdin ──> String ──> Passphrase::new ──> Argon2id of the protected file
//!                      (moved in, not copied)
//!
//! prompt, stdin ──> String ──> RecoveryString::new ──> Keyring::from_recovery
//! Keyring::to_recovery ──────────────────────────────> RecoveryString ──> expose()
//! ```
//!
//! # Invariants
//!
//! - A secret is held in a [`zeroize::Zeroizing`] container, and wiped on drop.
//!   A container that grows is sized before the first byte goes in, so growing
//!   leaves no unwiped copy.
//! - `Debug` of every type here prints the type name and `(..)`, never a byte.
//! - A [`Passphrase`] has at least one character; [`Passphrase::new`] takes the
//!   `String` it is given and does not copy it.
//! - The 32-byte secret has three sources and no other: drawn from a
//!   [`RandomSource`], decoded from a body, or derived by
//!   HKDF (see [`kdf`](crate::kdf)).
//!
//! # Errors
//!
//! - [`KeyringError::EmptyPassphrase`]: [`Passphrase::new`] was given an empty
//!   string. Ask again; an empty passphrase protects nothing.

use zeroize::Zeroizing;

use crate::error::KeyringError;
use crate::random::RandomSource;

/// A 32-byte secret: the identity key, the encryption key of a generation, or
/// a key derived from one of them. It is drawn from a random source, decoded
/// from a body, or derived by HKDF.
pub(crate) struct Secret32(Zeroizing<[u8; 32]>);

impl Secret32 {
    /// Draws a secret from the source.
    pub(crate) fn generate(rng: &mut dyn RandomSource) -> Result<Self, KeyringError> {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        rng.fill(&mut *bytes)?;
        Ok(Self(bytes))
    }

    /// Takes the secret from a buffer that is already wiped on drop, such as
    /// the output of a derivation.
    pub(crate) fn from_zeroizing(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// Copies the secret out of a slice of exactly 32 bytes, or gives `None`.
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        match <&[u8; 32]>::try_from(bytes) {
            Ok(array) => Some(Self(Zeroizing::new(*array))),
            Err(_) => None,
        }
    }

    /// The bytes, for the code in this crate that derives, encodes or
    /// compares.
    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret32(..)")
    }
}

/// The passphrase that protects a keyring file.
///
/// It is held in a container that wipes it on drop, and its `Debug` form shows
/// nothing of it.
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Takes ownership of `text`, so that a prompt or stdin can be read straight
    /// into a `String` and moved here without a copy being left behind.
    ///
    /// # Errors
    ///
    /// [`KeyringError::EmptyPassphrase`] when `text` is empty.
    pub fn new(text: String) -> Result<Self, KeyringError> {
        let text = Zeroizing::new(text);
        if text.is_empty() {
            Err(KeyringError::EmptyPassphrase)
        } else {
            Ok(Self(text))
        }
    }

    /// The bytes that Argon2id reads.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase(..)")
    }
}

/// The recovery string of a keyring: the text it can be rebuilt from.
///
/// It holds the vault identifier, the identity key and every encryption key,
/// so it is as secret as the keyring. It is held in a container that wipes it
/// on drop, and its `Debug` form shows nothing of it. The module doc of
/// [`recovery`](crate::recovery) says how it is made and read.
pub struct RecoveryString(Zeroizing<String>);

impl RecoveryString {
    /// Takes ownership of `text`, so that a prompt or stdin can be read
    /// straight into a `String` and moved here without a copy being left
    /// behind. The text is checked when it is read by
    /// [`Keyring::from_recovery`](crate::Keyring::from_recovery).
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// Takes a string that is already held in a wiping container.
    pub(crate) fn from_zeroizing(text: Zeroizing<String>) -> Self {
        Self(text)
    }

    /// The text, to show the person who keeps it or to write where they keep
    /// it. The text is the secret: do not log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RecoveryString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryString(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::testing::{CountingRandom, FailingRandom};

    #[test]
    fn a_secret_is_drawn_from_the_source_and_read_back() {
        let mut rng = CountingRandom::new(5);
        let secret = Secret32::generate(&mut rng).unwrap();
        let expected: Vec<u8> = (5..37).collect();
        assert_eq!(secret.expose().as_slice(), expected.as_slice());
    }

    #[test]
    fn a_failing_source_makes_no_secret() {
        assert_eq!(
            Secret32::generate(&mut FailingRandom).unwrap_err(),
            KeyringError::Random
        );
    }

    #[test]
    fn a_secret_from_a_slice_needs_exactly_32_bytes() {
        let bytes = [9_u8; 33];
        assert_eq!(
            Secret32::from_slice(&bytes[..32]).unwrap().expose(),
            &[9_u8; 32]
        );
        for len in [0, 31, 33] {
            assert!(Secret32::from_slice(&bytes[..len]).is_none(), "{len}");
        }
    }

    #[test]
    fn a_wiping_buffer_becomes_a_secret() {
        let secret = Secret32::from_zeroizing(Zeroizing::new([3_u8; 32]));
        assert_eq!(secret.expose(), &[3_u8; 32]);
    }

    #[test]
    fn the_passphrase_refuses_empty_text_and_keeps_the_rest() {
        assert_eq!(
            Passphrase::new(String::new()).unwrap_err(),
            KeyringError::EmptyPassphrase
        );
        let passphrase = Passphrase::new("a".to_owned()).unwrap();
        assert_eq!(passphrase.as_bytes(), b"a");
    }

    #[test]
    fn the_recovery_string_gives_its_text_back() {
        let text = RecoveryString::new("slkey1abc".to_owned());
        assert_eq!(text.expose(), "slkey1abc");
    }

    #[test]
    fn debug_shows_no_content() {
        let secret = Secret32::from_slice(&[0xAB; 32]).unwrap();
        let passphrase = Passphrase::new("hunter2-distinct".to_owned()).unwrap();
        let recovery = RecoveryString::new("slkey1distinctrecovery".to_owned());
        assert_eq!(format!("{secret:?}"), "Secret32(..)");
        assert_eq!(format!("{passphrase:?}"), "Passphrase(..)");
        assert_eq!(format!("{recovery:?}"), "RecoveryString(..)");
        assert_eq!(format!("{secret:#?}"), "Secret32(..)");
    }
}
