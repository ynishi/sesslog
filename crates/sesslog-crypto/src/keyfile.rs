//! The protected form of a keyring: the bytes of a file that only a passphrase
//! opens.
//!
//! The crate produces and reads the bytes and nothing more. Where the file
//! lives, what mode it has and where the passphrase is read from are for the
//! program that calls it, so this crate touches no file system and reads no
//! environment.
//!
//! The format is `sesslog-keyring-v1`: a header, then the [body](crate::keyring)
//! of the keyring sealed with XChaCha20-Poly1305 under a key that Argon2id
//! derives from the passphrase.
//!
//! ```text
//! offset  size  field
//!      0     4  magic "SLKR"
//!      4     1  format version = 1
//!      5     1  key derivation = 1 (Argon2id, version 0x13)
//!      6     4  memory cost in KiB, big endian
//!     10     4  time cost (passes), big endian
//!     14     4  parallelism (lanes), big endian
//!     18    16  salt
//!     34    24  nonce
//!     58     n  ciphertext of the body, then its 16-byte tag
//! ```
//!
//! The associated data of the encryption is every byte of the header, so a
//! changed cost, salt or nonce makes the file fail to open and no part of it can
//! be altered unseen.
//!
//! # Flow
//!
//! ```text
//! write: keyring ──> body ──┐
//!        passphrase, salt, costs ──Argon2id──> file key (32 bytes, wiped)
//!        header (costs, salt, nonce) ──────────┤ associated data
//!                                              v
//!                          XChaCha20-Poly1305 seal ──> header ++ ciphertext ++ tag
//!
//! read:  bytes ──> header: magic, versions, costs checked against the bounds ──┐
//!                          (before Argon2id runs)                              │
//!        passphrase, salt, costs ──Argon2id──> file key ──> open ──> body ──> keyring
//!                                                              │
//!                                                              └─ tag does not verify: Unlock
//! ```
//!
//! # Invariants
//!
//! - The costs are checked against one floor and one ceiling by
//!   [`KdfParams::new`], when writing and, before Argon2id runs, when reading a
//!   header. A crafted file cannot ask for more memory or time than the
//!   ceiling.
//! - A wrong passphrase and a file that fails to authenticate are one error,
//!   [`KeyringError::Unlock`], because the authenticated encryption cannot tell
//!   them apart. A file fails to authenticate when it was changed after the
//!   header has been read (a cost within bounds, the salt, the nonce, the
//!   ciphertext, the tag), when bytes were added, or when it was cut short
//!   after the header. Damage the header shows is its own error: see below.
//! - The file key is held in a wiping buffer. The body is copied into a wiping
//!   buffer that has room for the tag before it is sealed, and the ciphertext is
//!   copied into one of its exact size before it is opened, so the plaintext
//!   body is never in a plain `Vec`.
//! - The salt and the nonce are drawn fresh from the [`RandomSource`] on every
//!   write, so two files of one keyring differ.
//! - The `parallel` feature of the Argon2 crate is off: the lanes of the
//!   parallelism cost are computed one after another. The work and the
//!   security are the same, and there is no gain in speed from raising the
//!   parallelism.
//!
//! # Errors
//!
//! - [`KeyringError::Random`]: the source failed while the salt or nonce was
//!   drawn. Nothing was written; retry.
//! - [`KeyringError::KdfParams`]: a cost is outside the bounds of
//!   [`KdfParams`]. When it comes from [`KdfParams::new`], choose a cost within
//!   them. When it comes from reading a header, the file is damaged or was not
//!   made by this crate. It is also the error when the machine cannot allocate
//!   the memory cost of a file; read that file on a machine with more memory.
//! - [`KeyringError::UnsupportedVersion`]: the format version
//!   ([`VersionField::Format`]), the key
//!   derivation identifier ([`VersionField::Kdf`])
//!   or the body version
//!   ([`VersionField::Body`]) is not one this
//!   reader knows. The file was written by a newer writer; read it with a newer
//!   reader.
//! - [`KeyringError::Malformed`]: the magic is not `SLKR`
//!   ([`KeyringPart::Magic`]); the file ends inside
//!   its header ([`KeyringPart::Length`]); or the
//!   opened body is not a keyring (see the [keyring](crate::keyring) module for
//!   the parts). The file is not a keyring file or is damaged; take it again
//!   from a copy.
//! - [`KeyringError::Unlock`]: the passphrase is wrong, or the file fails to
//!   authenticate in one of the ways listed under the invariants. A change to
//!   the magic, a version, a cost out of bounds, and an end inside the header
//!   are the errors above, not this one. Check the passphrase, then restore the
//!   file from a copy.
//! - [`KeyringError::Primitive`]: an audited primitive refused its input, which
//!   should not happen with the lengths used here; report it.
//! - [`KeyringError::TooManyGenerations`]: the opened body holds more
//!   generations than a keyring may; see [`MAX_GENERATIONS`].

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInOut, Key, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{KdfParam, KeyringError, KeyringPart, VersionField, check_version};
use crate::keyring::Keyring;
#[cfg(doc)]
use crate::keyring::MAX_GENERATIONS;
use crate::keyring::body::{self, Reader};
use crate::random::RandomSource;
use crate::secret::Passphrase;

const MAGIC: &[u8; 4] = b"SLKR";
const FORMAT_VERSION: u8 = 1;
const KDF_ARGON2ID_V19: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 4 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

/// The costs of the Argon2id derivation of the file key.
///
/// A value of this type is within the bounds below, so the writer cannot make a
/// file that this crate would refuse to read, and the reader applies the same
/// bounds to the costs it finds in a header. The floor is the minimum that
/// OWASP gives for Argon2id; the ceiling keeps a crafted file from using up the
/// memory or the time of the machine that reads it. [`Default`] is the second
/// option RFC 9106 recommends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    time: u32,
    parallelism: u32,
}

impl KdfParams {
    /// The least memory cost, in KiB.
    pub const MIN_MEMORY_KIB: u32 = 19_456;
    /// The most memory cost, in KiB.
    pub const MAX_MEMORY_KIB: u32 = 1_048_576;
    /// The fewest passes.
    pub const MIN_TIME: u32 = 2;
    /// The most passes.
    pub const MAX_TIME: u32 = 16;
    /// The fewest lanes.
    pub const MIN_PARALLELISM: u32 = 1;
    /// The most lanes.
    pub const MAX_PARALLELISM: u32 = 16;

    /// Checks the costs against the bounds, memory first, then passes, then
    /// lanes.
    ///
    /// # Errors
    ///
    /// [`KeyringError::KdfParams`] naming the first cost that is below its
    /// floor or above its ceiling.
    pub fn new(memory_kib: u32, time: u32, parallelism: u32) -> Result<Self, KeyringError> {
        let within = |value: u32, min: u32, max: u32, which: KdfParam| {
            if (min..=max).contains(&value) {
                Ok(())
            } else {
                Err(KeyringError::KdfParams { which })
            }
        };
        within(
            memory_kib,
            Self::MIN_MEMORY_KIB,
            Self::MAX_MEMORY_KIB,
            KdfParam::Memory,
        )?;
        within(time, Self::MIN_TIME, Self::MAX_TIME, KdfParam::Time)?;
        within(
            parallelism,
            Self::MIN_PARALLELISM,
            Self::MAX_PARALLELISM,
            KdfParam::Parallelism,
        )?;
        Ok(Self {
            memory_kib,
            time,
            parallelism,
        })
    }

    /// The memory cost, in KiB.
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// The number of passes.
    pub const fn time(&self) -> u32 {
        self.time
    }

    /// The number of lanes.
    pub const fn parallelism(&self) -> u32 {
        self.parallelism
    }
}

impl Default for KdfParams {
    /// The second option of RFC 9106: 64 MiB, three passes, four lanes.
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            time: 3,
            parallelism: 4,
        }
    }
}

/// The 32-byte key that seals the body, from the passphrase.
fn file_key(
    passphrase: &Passphrase,
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, KeyringError> {
    let cannot_run = || KeyringError::KdfParams {
        which: KdfParam::Memory,
    };
    let argon_params = Params::new(params.memory_kib, params.time, params.parallelism, Some(32))
        .map_err(|_| cannot_run())?;
    let mut key = Zeroizing::new([0_u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| cannot_run())?;
    Ok(key)
}

/// The cipher under the file key. The key is copied into the cipher, which
/// wipes it on drop.
fn cipher(key: &Zeroizing<[u8; 32]>) -> Result<XChaCha20Poly1305, KeyringError> {
    let key = <&Key>::try_from(key.as_slice()).map_err(|_| KeyringError::Primitive)?;
    Ok(XChaCha20Poly1305::new(key))
}

fn xnonce(bytes: &[u8]) -> Result<&XNonce, KeyringError> {
    <&XNonce>::try_from(bytes).map_err(|_| KeyringError::Primitive)
}

fn be_u32(reader: &mut Reader<'_>) -> Result<u32, KeyringError> {
    <[u8; 4]>::try_from(reader.take(4)?)
        .map(u32::from_be_bytes)
        .map_err(|_| KeyringError::Malformed {
            what: KeyringPart::Length,
        })
}

/// Seals `body` under the passphrase: the bytes of the file.
fn protect(
    body: &[u8],
    passphrase: &Passphrase,
    params: KdfParams,
    rng: &mut dyn RandomSource,
) -> Result<Vec<u8>, KeyringError> {
    let mut salt = [0_u8; SALT_LEN];
    rng.fill(&mut salt)?;
    let mut nonce = [0_u8; NONCE_LEN];
    rng.fill(&mut nonce)?;

    let mut file = Vec::with_capacity(HEADER_LEN + body.len() + TAG_LEN);
    file.extend_from_slice(MAGIC);
    file.push(FORMAT_VERSION);
    file.push(KDF_ARGON2ID_V19);
    file.extend_from_slice(&params.memory_kib.to_be_bytes());
    file.extend_from_slice(&params.time.to_be_bytes());
    file.extend_from_slice(&params.parallelism.to_be_bytes());
    file.extend_from_slice(&salt);
    file.extend_from_slice(&nonce);

    let mut sealed = Zeroizing::new(Vec::with_capacity(body.len() + TAG_LEN));
    sealed.extend_from_slice(body);
    let cipher = cipher(&file_key(passphrase, &salt, params)?)?;
    cipher
        .encrypt_in_place(xnonce(&nonce)?, &file, &mut *sealed)
        .map_err(|_| KeyringError::Primitive)?;
    file.extend_from_slice(&sealed);
    Ok(file)
}

impl Keyring {
    /// The bytes of the protected file: the keyring sealed under `passphrase`
    /// with the costs `params`, the salt and the nonce drawn from `rng`.
    ///
    /// The caller chooses where the bytes go and with what mode.
    ///
    /// # Errors
    ///
    /// [`KeyringError::Random`] when the source fails;
    /// [`KeyringError::KdfParams`] when Argon2id cannot allocate its memory;
    /// [`KeyringError::Primitive`] when a primitive refuses its input.
    pub fn to_protected(
        &self,
        passphrase: &Passphrase,
        params: KdfParams,
        rng: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, KeyringError> {
        protect(&body::encode(self)?, passphrase, params, rng)
    }

    /// The keyring in the protected file `bytes`, opened with `passphrase`.
    ///
    /// # Errors
    ///
    /// Every error of the [module](crate::keyfile) except
    /// [`KeyringError::Random`]; a wrong passphrase and a damaged file are
    /// both [`KeyringError::Unlock`].
    pub fn from_protected(bytes: &[u8], passphrase: &Passphrase) -> Result<Self, KeyringError> {
        let mut reader = Reader::new(bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(KeyringError::Malformed {
                what: KeyringPart::Magic,
            });
        }
        check_version(VersionField::Format, reader.take_u8()?, FORMAT_VERSION)?;
        check_version(VersionField::Kdf, reader.take_u8()?, KDF_ARGON2ID_V19)?;
        let memory_kib = be_u32(&mut reader)?;
        let time = be_u32(&mut reader)?;
        let parallelism = be_u32(&mut reader)?;
        let params = KdfParams::new(memory_kib, time, parallelism)?;
        let salt = reader.take(SALT_LEN)?;
        let nonce = reader.take(NONCE_LEN)?;
        let ciphertext = reader.rest();
        if ciphertext.len() < TAG_LEN {
            return Err(KeyringError::Unlock);
        }
        let header = bytes.get(..HEADER_LEN).ok_or(KeyringError::Malformed {
            what: KeyringPart::Length,
        })?;

        let cipher = cipher(&file_key(passphrase, salt, params)?)?;
        let mut opened = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        opened.extend_from_slice(ciphertext);
        cipher
            .decrypt_in_place(xnonce(nonce)?, header, &mut *opened)
            .map_err(|_| KeyringError::Unlock)?;
        body::decode(&opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::tests::{distinct_keyring, keyring_of};
    use crate::random::testing::{CountingRandom, FailingRandom};

    fn floor() -> KdfParams {
        KdfParams::new(19_456, 2, 1).unwrap()
    }

    fn passphrase(text: &str) -> Passphrase {
        Passphrase::new(text.to_owned()).unwrap()
    }

    fn protected(keyring: &Keyring) -> Vec<u8> {
        keyring
            .to_protected(
                &passphrase("open sesame"),
                floor(),
                &mut CountingRandom::new(100),
            )
            .unwrap()
    }

    /// Where the fields of a file start.
    const MEMORY_AT: usize = 6;
    const TIME_AT: usize = 10;
    const PARALLELISM_AT: usize = 14;
    const SALT_AT: usize = 18;
    const NONCE_AT: usize = 34;

    #[test]
    fn a_keyring_round_trips_through_the_file_with_the_same_passphrase() {
        for count in [1, 3] {
            let keyring = keyring_of(count);
            let file = protected(&keyring);
            let back = Keyring::from_protected(&file, &passphrase("open sesame")).unwrap();
            assert_eq!(back, keyring);
            assert_eq!(back.vault_id(), keyring.vault_id());
            assert_eq!(back.generations(), keyring.generations());
            assert_eq!(back.dedup_key().expose(), keyring.dedup_key().expose());
            assert_eq!(back.meta_key().expose(), keyring.meta_key().expose());
            assert_eq!(
                back.sealing_key().key().expose(),
                keyring.sealing_key().key().expose()
            );
        }
    }

    #[test]
    fn the_file_has_the_documented_layout() {
        let keyring = keyring_of(2);
        let file = protected(&keyring);
        let body_len = 1 + 16 + 32 + 1 + 2 * 32;
        assert_eq!(file.len(), HEADER_LEN + body_len + TAG_LEN);
        assert_eq!(file.capacity(), file.len());
        assert_eq!(&file[..4], b"SLKR");
        assert_eq!(file[4], 1);
        assert_eq!(file[5], 1);
        assert_eq!(file[MEMORY_AT..TIME_AT], 19_456_u32.to_be_bytes());
        assert_eq!(file[TIME_AT..PARALLELISM_AT], 2_u32.to_be_bytes());
        assert_eq!(file[PARALLELISM_AT..SALT_AT], 1_u32.to_be_bytes());
        let salt: Vec<u8> = (100..116).collect();
        let nonce: Vec<u8> = (116..140).collect();
        assert_eq!(&file[SALT_AT..NONCE_AT], salt.as_slice());
        assert_eq!(&file[NONCE_AT..HEADER_LEN], nonce.as_slice());
    }

    #[test]
    fn the_file_shows_no_key() {
        let keyring = distinct_keyring();
        let file = protected(&keyring);
        for secret in [[0x22_u8; 32], [0x33; 32], [0x44; 32], [0x55; 32]] {
            assert!(!file.windows(32).any(|window| window == secret));
        }
        assert!(!file.windows(16).any(|window| window == [0x11_u8; 16]));
    }

    #[test]
    fn the_same_source_gives_the_same_file_and_another_gives_another() {
        let keyring = keyring_of(1);
        let pass = passphrase("open sesame");
        let make = |start| {
            keyring
                .to_protected(&pass, floor(), &mut CountingRandom::new(start))
                .unwrap()
        };
        assert_eq!(make(1), make(1));
        assert_ne!(make(1), make(2));
    }

    #[test]
    fn a_failing_source_writes_no_file() {
        assert_eq!(
            keyring_of(1)
                .to_protected(&passphrase("x"), floor(), &mut FailingRandom)
                .unwrap_err(),
            KeyringError::Random
        );
    }

    #[test]
    fn a_wrong_passphrase_is_the_unlock_error() {
        let file = protected(&keyring_of(2));
        assert_eq!(
            Keyring::from_protected(&file, &passphrase("open sesamE")).unwrap_err(),
            KeyringError::Unlock
        );
    }

    #[test]
    fn a_changed_byte_that_leaves_the_header_readable_is_the_same_unlock_error() {
        let file = protected(&keyring_of(2));
        let pass = passphrase("open sesame");
        for at in [
            MEMORY_AT + 3,  // the memory cost, still within the bounds
            TIME_AT + 3,    // the number of passes, still within the bounds
            SALT_AT,        // the salt
            NONCE_AT + 5,   // the nonce
            HEADER_LEN,     // the first byte of the ciphertext
            file.len() - 1, // the last byte of the tag
        ] {
            let mut changed = file.clone();
            changed[at] ^= 1;
            assert_eq!(
                Keyring::from_protected(&changed, &pass).unwrap_err(),
                KeyringError::Unlock,
                "byte {at}"
            );
        }
    }

    #[test]
    fn a_file_that_ends_early_is_refused() {
        let file = protected(&keyring_of(1));
        let pass = passphrase("open sesame");
        for len in 0..HEADER_LEN {
            assert_eq!(
                Keyring::from_protected(&file[..len], &pass).unwrap_err(),
                KeyringError::Malformed {
                    what: KeyringPart::Length,
                },
                "{len}"
            );
        }
        for len in [HEADER_LEN, HEADER_LEN + TAG_LEN - 1] {
            assert_eq!(
                Keyring::from_protected(&file[..len], &pass).unwrap_err(),
                KeyringError::Unlock,
                "{len}"
            );
        }
        assert_eq!(
            Keyring::from_protected(&file[..file.len() - 1], &pass).unwrap_err(),
            KeyringError::Unlock
        );
    }

    #[test]
    fn a_file_with_bytes_added_is_the_unlock_error() {
        let mut file = protected(&keyring_of(1));
        file.push(0);
        assert_eq!(
            Keyring::from_protected(&file, &passphrase("open sesame")).unwrap_err(),
            KeyringError::Unlock
        );
    }

    #[test]
    fn a_wrong_magic_is_refused() {
        let mut file = protected(&keyring_of(1));
        file[0] = b'X';
        assert_eq!(
            Keyring::from_protected(&file, &passphrase("open sesame")).unwrap_err(),
            KeyringError::Malformed {
                what: KeyringPart::Magic,
            }
        );
    }

    #[test]
    fn each_version_byte_is_refused_with_its_field() {
        let file = protected(&keyring_of(1));
        let pass = passphrase("open sesame");
        for (at, which) in [(4, VersionField::Format), (5, VersionField::Kdf)] {
            let mut changed = file.clone();
            changed[at] = 9;
            assert_eq!(
                Keyring::from_protected(&changed, &pass).unwrap_err(),
                KeyringError::UnsupportedVersion { which, found: 9 }
            );
        }
        let mut body = body::encode(&keyring_of(1)).unwrap().to_vec();
        body[0] = 9;
        let sealed = protect(&body, &pass, floor(), &mut CountingRandom::new(0)).unwrap();
        assert_eq!(
            Keyring::from_protected(&sealed, &pass).unwrap_err(),
            KeyringError::UnsupportedVersion {
                which: VersionField::Body,
                found: 9,
            }
        );
    }

    #[test]
    fn a_sealed_body_that_is_not_a_keyring_is_refused_with_its_part() {
        let pass = passphrase("open sesame");
        let good = body::encode(&keyring_of(1)).unwrap().to_vec();

        let mut long = good.clone();
        long.push(0);
        let sealed = protect(&long, &pass, floor(), &mut CountingRandom::new(0)).unwrap();
        assert_eq!(
            Keyring::from_protected(&sealed, &pass).unwrap_err(),
            KeyringError::Malformed {
                what: KeyringPart::TrailingBytes,
            }
        );

        let short = &good[..good.len() - 1];
        let sealed = protect(short, &pass, floor(), &mut CountingRandom::new(0)).unwrap();
        assert_eq!(
            Keyring::from_protected(&sealed, &pass).unwrap_err(),
            KeyringError::Malformed {
                what: KeyringPart::Length,
            }
        );
    }

    #[test]
    fn costs_outside_the_bounds_are_refused_when_written() {
        let refused = |m, t, p, which| {
            assert_eq!(
                KdfParams::new(m, t, p).unwrap_err(),
                KeyringError::KdfParams { which }
            );
        };
        refused(19_455, 2, 1, KdfParam::Memory);
        refused(1_048_577, 2, 1, KdfParam::Memory);
        refused(19_456, 1, 1, KdfParam::Time);
        refused(19_456, 17, 1, KdfParam::Time);
        refused(19_456, 2, 0, KdfParam::Parallelism);
        refused(19_456, 2, 17, KdfParam::Parallelism);
        assert!(KdfParams::new(1_048_576, 16, 16).is_ok());
        assert!(KdfParams::new(19_456, 2, 1).is_ok());
    }

    #[test]
    fn costs_outside_the_bounds_are_refused_when_read_before_argon2_runs() {
        let file = protected(&keyring_of(1));
        let pass = passphrase("open sesame");
        let with_cost = |at: usize, value: u32| {
            let mut changed = file.clone();
            changed[at..at + 4].copy_from_slice(&value.to_be_bytes());
            Keyring::from_protected(&changed, &pass).unwrap_err()
        };
        let refused = |which| KeyringError::KdfParams { which };
        assert_eq!(with_cost(MEMORY_AT, 19_455), refused(KdfParam::Memory));
        assert_eq!(with_cost(MEMORY_AT, 1_048_577), refused(KdfParam::Memory));
        assert_eq!(with_cost(MEMORY_AT, u32::MAX), refused(KdfParam::Memory));
        assert_eq!(with_cost(TIME_AT, 1), refused(KdfParam::Time));
        assert_eq!(with_cost(TIME_AT, 17), refused(KdfParam::Time));
        assert_eq!(with_cost(PARALLELISM_AT, 0), refused(KdfParam::Parallelism));
        assert_eq!(
            with_cost(PARALLELISM_AT, 17),
            refused(KdfParam::Parallelism)
        );
    }

    #[test]
    fn the_default_costs_are_within_the_bounds() {
        let default = KdfParams::default();
        assert_eq!(
            (default.memory_kib(), default.time(), default.parallelism()),
            (65_536, 3, 4)
        );
        assert_eq!(
            KdfParams::new(default.memory_kib(), default.time(), default.parallelism()),
            Ok(default)
        );
    }

    #[test]
    fn errors_of_a_wrong_passphrase_hold_neither_passphrase_nor_key() {
        let keyring = distinct_keyring();
        let file = protected(&keyring);
        let wrong = "correct horse battery staple";
        let error = Keyring::from_protected(&file, &passphrase(wrong)).unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("correct horse"), "{shown}");
        assert!(!shown.contains("2222"), "{shown}");
        assert_eq!(format!("{:?}", passphrase(wrong)), "Passphrase(..)");
    }
}
