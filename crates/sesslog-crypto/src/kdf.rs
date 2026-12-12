//! The keys derived from a keyring's two kinds of secret, each a type of its
//! own.
//!
//! Every derivation is HKDF with SHA-256 from `ring`: extract with the salt,
//! then expand to 32 bytes under an info string. The inputs are the ones the
//! crate doc's "Keys" section draws:
//!
//! | key | input key | salt | info |
//! |---|---|---|---|
//! | dedup key | identity key | vault identifier (16 bytes) | `sesslog:kdf:dedup:v1` |
//! | meta key | identity key | vault identifier | `sesslog:kdf:meta:v1` |
//! | generation key of `kN` | encryption key of `kN` | vault identifier | `sesslog:kdf:enc:v1:` then the label `kN` |
//! | session data key | generation key | session key (16 bytes) | `sesslog:dek:v1` |
//!
//! The info string names the purpose and its version, so two purposes never
//! derive the same key from the same input, and a changed derivation gets a new
//! version.
//!
//! # Flow
//!
//! ```text
//! a keyring is built or gains a generation:
//!   identity key ──HKDF──> DedupKey, MetaKey          (held by the keyring)
//!   encryption key of kN ──HKDF──> GenerationKey      (held beside it)
//!
//! Keyring::dedup_key, meta_key, sealing_key, generation_key ──> borrow those keys
//!
//! GenerationKey::session_data_key(session) ──HKDF──> SessionDataKey
//! ```
//!
//! # Invariants
//!
//! - A derived key is a function of the keyring and the arguments, and of
//!   nothing else: the same inputs give the same key on every machine, and
//!   adding a generation to a keyring changes none of them.
//! - Every derived key holds its bytes in a wiping container and prints
//!   `Name(..)` in `Debug`. None has an accessor for its bytes outside this
//!   crate: a key leaves the crate only inside the result of an operation that
//!   uses it, and those operations are in this crate, reaching a key through a
//!   crate-private accessor.
//! - A [`SealingKey`] borrows the generation and its key together, so what is
//!   written into an envelope as the generation and what sealed it come from one
//!   value.
//! - The HKDF helper is the one place the derivation function is called. It
//!   expands to a constant 32 bytes and reproduces case 1 of RFC 5869 over that
//!   prefix of the output.
//!
//! # Errors
//!
//! - [`KeyringError::Primitive`]: `ring` refused the expansion. It fails only
//!   when the output is longer than 255 hashes or the buffer does not match the
//!   length asked for, and neither is possible at the constant length used
//!   here. It is returned, not hidden, so that a key is never made from a
//!   failed derivation. Report it.

use std::fmt;

use ring::hkdf;
use sesslog_core::domain::{KeyGeneration, SessionKey, VaultId};
use zeroize::Zeroizing;

use crate::error::KeyringError;
use crate::secret::Secret32;

const DEDUP_INFO: &[u8] = b"sesslog:kdf:dedup:v1";
const META_INFO: &[u8] = b"sesslog:kdf:meta:v1";
const GENERATION_INFO: &[u8] = b"sesslog:kdf:enc:v1:";
const SESSION_DATA_INFO: &[u8] = b"sesslog:dek:v1";

/// The output length of every derivation: 32 bytes.
struct Length32;

impl hkdf::KeyType for Length32 {
    fn len(&self) -> usize {
        32
    }
}

/// HKDF-SHA256 to 32 bytes: extract with `salt`, expand under the
/// concatenation of `info`, into a wiping buffer.
///
/// # Errors
///
/// [`KeyringError::Primitive`] when `ring` refuses; no key is made then.
pub(crate) fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[&[u8]],
) -> Result<Secret32, KeyringError> {
    let mut out = Zeroizing::new([0_u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(info, Length32)
        .map_err(|_| KeyringError::Primitive)?
        .fill(&mut *out)
        .map_err(|_| KeyringError::Primitive)?;
    Ok(Secret32::from_zeroizing(out))
}

/// Makes a derived key type: 32 bytes in a wiping container, silent in `Debug`,
/// with no accessor outside the crate.
macro_rules! derived_key {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        pub struct $name(Secret32);

        impl $name {
            /// The secret, for the operations inside this crate that use the
            /// key. It never leaves the crate.
            pub(crate) fn secret(&self) -> &Secret32 {
                &self.0
            }

            /// The bytes, for the tests of this crate only.
            #[cfg(test)]
            pub(crate) fn expose(&self) -> &[u8; 32] {
                self.0.expose()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

derived_key! {
    /// The key the entry identifier is computed under.
    ///
    /// It comes from the identity key, so it is the same in every generation.
    DedupKey
}

derived_key! {
    /// The key the session, stream and slot keys are computed under.
    ///
    /// It comes from the identity key, so it is the same in every generation.
    MetaKey
}

derived_key! {
    /// The key of one generation, from which a key per session is derived.
    GenerationKey
}

derived_key! {
    /// The key one session's entries are sealed under.
    SessionDataKey
}

impl GenerationKey {
    /// The key of one session, derived from this generation key with the
    /// session key as salt.
    ///
    /// The same generation key and session give the same key every time.
    ///
    /// # Errors
    ///
    /// [`KeyringError::Primitive`], see the [module](crate::kdf).
    pub fn session_data_key(&self, session: &SessionKey) -> Result<SessionDataKey, KeyringError> {
        Ok(SessionDataKey(hkdf_sha256(
            self.secret().expose(),
            session.as_array(),
            &[SESSION_DATA_INFO],
        )?))
    }
}

/// The key that new entries are sealed with, and the generation it belongs to,
/// both borrowed from the keyring.
///
/// The two come from one value so that the generation written into an envelope
/// is the one that sealed it.
pub struct SealingKey<'a> {
    generation: KeyGeneration,
    key: &'a GenerationKey,
}

impl<'a> SealingKey<'a> {
    pub(crate) fn new(generation: KeyGeneration, key: &'a GenerationKey) -> Self {
        Self { generation, key }
    }

    /// The generation of the key.
    pub fn generation(&self) -> KeyGeneration {
        self.generation
    }

    /// The generation key, from which a key per session is derived.
    pub fn key(&self) -> &'a GenerationKey {
        self.key
    }
}

impl fmt::Debug for SealingKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKey")
            .field("generation", &format_args!("{}", self.generation))
            .finish_non_exhaustive()
    }
}

/// The dedup key of the vault, from its identity key.
pub(crate) fn dedup_key(identity: &Secret32, vault: &VaultId) -> Result<DedupKey, KeyringError> {
    Ok(DedupKey(hkdf_sha256(
        identity.expose(),
        vault.as_array(),
        &[DEDUP_INFO],
    )?))
}

/// The meta key of the vault, from its identity key.
pub(crate) fn meta_key(identity: &Secret32, vault: &VaultId) -> Result<MetaKey, KeyringError> {
    Ok(MetaKey(hkdf_sha256(
        identity.expose(),
        vault.as_array(),
        &[META_INFO],
    )?))
}

/// The generation key of `generation`, from its encryption key.
pub(crate) fn generation_key(
    encryption: &Secret32,
    vault: &VaultId,
    generation: KeyGeneration,
) -> Result<GenerationKey, KeyringError> {
    let label = generation.label();
    Ok(GenerationKey(hkdf_sha256(
        encryption.expose(),
        vault.as_array(),
        &[GENERATION_INFO, label.as_bytes()],
    )?))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::num::NonZeroU32;

    use super::*;
    use crate::keyring::Keyring;

    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().unwrap()
    }

    const IK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const EK1: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    const EK2: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    const VAULT: &str = "0123456789ab4def8123456789abcdef";
    const SESSION: &str = "606162636465666768696a6b6c6d6e6f";
    const DEDUP: &str = "4017c370ca8f0ed59a32927415d8b96f5f17bb08f6bc76a3388f8bd5aa762a96";
    const META: &str = "8e3a178fd6ff54e4287f8e61f717a39285017c6b84ff8680b19c2a8eeeac6eaf";
    const GEN_K1: &str = "6b6e3353370f78b0d6800f19668f7d272df86acd9879541248d9d645eecc29f5";
    const GEN_K2: &str = "3f39e9ff515f5305eae3d35b4476a140ab7920a1efac2215b118115fff8d083a";
    const SESSION_DATA: &str = "07ede9a973fc45d6afcf02c2ef5c2db89670bd1ce787ce1af245bae295579f52";

    fn keyring() -> Keyring {
        Keyring::from_bytes_for_test(array(VAULT), array(IK), &[array(EK1), array(EK2)])
    }

    fn generation(number: u32) -> KeyGeneration {
        KeyGeneration::new(NonZeroU32::new(number).unwrap())
    }

    #[test]
    fn hkdf_reproduces_rfc_5869_case_1_over_its_first_32_bytes() {
        let ikm = [0x0b_u8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_sha256(&ikm, &salt, &[info.as_slice()]).unwrap();
        assert_eq!(
            hex(okm.expose()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn hkdf_info_pieces_are_one_concatenated_info() {
        let ikm = [1_u8; 32];
        let whole = hkdf_sha256(&ikm, b"salt", &[b"abcdef".as_slice()]).unwrap();
        let pieces = hkdf_sha256(&ikm, b"salt", &[b"abc".as_slice(), b"def".as_slice()]).unwrap();
        assert_eq!(whole.expose(), pieces.expose());
    }

    #[test]
    fn dedup_and_meta_keys_match_the_known_answers() {
        let keyring = keyring();
        assert_eq!(hex(keyring.dedup_key().expose()), DEDUP);
        assert_eq!(hex(keyring.meta_key().expose()), META);
    }

    #[test]
    fn generation_keys_match_the_known_answers() {
        let keyring = keyring();
        assert_eq!(
            hex(keyring.generation_key(generation(1)).unwrap().expose()),
            GEN_K1
        );
        assert_eq!(
            hex(keyring.generation_key(generation(2)).unwrap().expose()),
            GEN_K2
        );
    }

    #[test]
    fn the_session_data_key_matches_the_known_answer() {
        let keyring = keyring();
        let session = SessionKey::from_array(array(SESSION));
        let key = keyring.generation_key(generation(1)).unwrap();
        assert_eq!(
            hex(key.session_data_key(&session).unwrap().expose()),
            SESSION_DATA
        );
    }

    #[test]
    fn the_session_data_key_follows_the_session_and_the_generation() {
        let keyring = keyring();
        let one = SessionKey::from_array([1; 16]);
        let two = SessionKey::from_array([2; 16]);
        let k1 = keyring.generation_key(generation(1)).unwrap();
        let k2 = keyring.generation_key(generation(2)).unwrap();
        let of = |key: &GenerationKey, session: &SessionKey| {
            *key.session_data_key(session).unwrap().expose()
        };
        assert_eq!(of(k1, &one), of(k1, &one));
        assert_ne!(of(k1, &one), of(k1, &two));
        assert_ne!(of(k1, &one), of(k2, &one));
    }

    #[test]
    fn the_purposes_derive_different_keys_from_the_same_input() {
        let secret = Secret32::from_slice(&[7_u8; 32]).unwrap();
        let vault = VaultId::from_array([8; 16]);
        let dedup = *dedup_key(&secret, &vault).unwrap().expose();
        let meta = *meta_key(&secret, &vault).unwrap().expose();
        let generation = *generation_key(&secret, &vault, generation(1))
            .unwrap()
            .expose();
        assert_ne!(dedup, meta);
        assert_ne!(dedup, generation);
        assert_ne!(meta, generation);
    }

    #[test]
    fn a_sealing_key_carries_its_generation_and_prints_only_that() {
        let keyring = keyring();
        let sealing = keyring.sealing_key();
        assert_eq!(sealing.generation(), generation(2));
        assert_eq!(hex(sealing.key().expose()), GEN_K2);
        assert_eq!(format!("{sealing:?}"), "SealingKey { generation: k2, .. }");
    }

    #[test]
    fn debug_of_every_derived_key_shows_no_byte() {
        let keyring = keyring();
        let session = SessionKey::from_array(array(SESSION));
        let generation_key = keyring.generation_key(generation(1)).unwrap();
        let session_data_key = generation_key.session_data_key(&session).unwrap();
        assert_eq!(format!("{:?}", keyring.dedup_key()), "DedupKey(..)");
        assert_eq!(format!("{:?}", keyring.meta_key()), "MetaKey(..)");
        assert_eq!(format!("{generation_key:?}"), "GenerationKey(..)");
        assert_eq!(format!("{session_data_key:?}"), "SessionDataKey(..)");
        assert_eq!(
            format!("{generation_key:#?}"),
            "GenerationKey(..)",
            "the pretty form is as silent"
        );
    }
}
