//! The keyring: one vault's identity key and the encryption keys of its
//! generations.
//!
//! A [`Keyring`] belongs to exactly one vault and is created with it. It holds
//! the vault identifier, one identity key that is never rotated, and one
//! encryption key per generation, numbered `k1`, `k2` and so on in the order
//! they were added. Each secret is 32 random bytes drawn through the
//! [`RandomSource`] that the caller passes in. The keys below them are derived
//! once, when the keyring is built or gains a generation, and held beside the
//! secrets; see [`kdf`] for the derivations.
//!
//! # Flow
//!
//! ```text
//! create(rng) ──> vault id, identity key, encryption key of k1
//!                         │
//!      add_generation(rng) ──> encryption key of k2, k3, ...   (nothing else changes)
//!                         │
//!   ┌─────────────────────┼───────────────────────────────────────────┐
//!   v                     v                                           v
//! dedup_key, meta_key   sealing_key (newest generation + its key)   generation_key(kN)
//!                                                                      │ or UnknownGeneration
//!   to_protected / from_protected   (keyfile)       to_recovery / from_recovery   (recovery)
//!                 └──────────────── the body ─────────────────────┘
//! ```
//!
//! # The body
//!
//! The body is the one encoding of a keyring. The protected file and the
//! recovery string both carry it, and one decoder reads it for both:
//!
//! ```text
//! [body version: u8 = 1][vault id: 16][identity key: 32][count: u8][count x encryption key: 32]
//! ```
//!
//! and nothing after the last key. The generations are in order, `k1` first, so
//! the body stores no generation number: a gap, a wrong order or a number that
//! overflows cannot be written, and so cannot be read.
//!
//! # Invariants
//!
//! - A keyring holds at least one generation and at most [`MAX_GENERATIONS`].
//!   One private type owns every rule about them: numbers run exactly `k1` to
//!   `kN`, the next number is `N + 1`, and the newest generation always
//!   exists, so the sealing key cannot fail.
//! - Adding a generation changes neither the identity key, nor the vault
//!   identifier, nor the key of any earlier generation. Every key derived from
//!   them is therefore unchanged.
//! - The vault identifier is 16 random bytes with the UUID version 4 and
//!   variant bits set.
//! - Secrets are wiped when the keyring is dropped. The list of generations is
//!   allocated for its largest size when it is made, so adding a generation
//!   never moves the keys already in it to a new allocation and leaves no
//!   copy.
//! - `Debug` of a keyring shows the vault identifier and the generation labels,
//!   and no secret.
//!
//! # Errors
//!
//! - [`KeyringError::Random`]: the source failed while a key or the vault
//!   identifier was drawn. Nothing was changed; retry.
//! - [`KeyringError::TooManyGenerations`]: [`Keyring::add_generation`] was
//!   called on a full keyring, or a body being read claims more generations
//!   than a keyring may hold. See [`MAX_GENERATIONS`].
//! - [`KeyringError::UnknownGeneration`]: [`Keyring::generation_key`] was asked
//!   for a generation the keyring does not hold. The entry was sealed under a
//!   keyring that has it; read it with that keyring.
//! - [`KeyringError::UnsupportedVersion`] with
//!   [`VersionField::Body`](crate::VersionField::Body): the body was written
//!   by a newer writer. Read it with a newer reader.
//! - [`KeyringError::Malformed`] with [`KeyringPart::Length`]: the body stops
//!   before its last key. With [`KeyringPart::TrailingBytes`]: bytes follow the
//!   last key. With [`KeyringPart::Generations`]: the body holds no
//!   generation. The body is damaged; take it again from its source.
//! - [`KeyringError::Primitive`]: a derivation was refused; see
//!   [`kdf`].

use std::fmt;
use std::num::NonZeroU32;

use sesslog_core::domain::{KeyGeneration, VaultId};

use crate::error::{KeyringError, KeyringPart};
use crate::kdf::{self, DedupKey, GenerationKey, MetaKey, SealingKey};
use crate::random::RandomSource;
use crate::secret::Secret32;

/// The most generations a keyring holds.
///
/// It is the largest count whose recovery string stays within the length that
/// Bech32m checks (the arithmetic is in [`recovery`](crate::recovery)). A
/// keyring at the limit refuses [`Keyring::add_generation`] with
/// [`KeyringError::TooManyGenerations`]. The way out is a new vault: a new
/// keyring, and every entry sealed again under it, since the identifiers change
/// with the identity key.
pub const MAX_GENERATIONS: usize = 18;

/// One generation: its number, its encryption key and the generation key
/// derived from it.
struct Entry {
    generation: KeyGeneration,
    encryption: Secret32,
    key: GenerationKey,
}

impl Entry {
    fn derive(
        vault: &VaultId,
        generation: KeyGeneration,
        encryption: Secret32,
    ) -> Result<Self, KeyringError> {
        let key = kdf::generation_key(&encryption, vault, generation)?;
        Ok(Self {
            generation,
            encryption,
            key,
        })
    }
}

/// The generations of a keyring, and the one owner of the rules about them.
///
/// The generations are numbered by position: `earlier` holds `k1` to `kM` in
/// order and `newest` is `k(M+1)`. The newest is a field of its own, so a
/// keyring always has one and nothing here is a lookup that can fail for the
/// current generation. Each number is the previous one plus one, checked, so no
/// number is made by a conversion that could fail.
struct Generations {
    earlier: Vec<Entry>,
    newest: Entry,
}

impl Generations {
    /// The list of a new keyring: `k1`, with room for the most generations a
    /// keyring holds, so a push never moves the entries already there.
    fn first(vault: &VaultId, encryption: Secret32) -> Result<Self, KeyringError> {
        let newest = Entry::derive(vault, KeyGeneration::new(NonZeroU32::MIN), encryption)?;
        Ok(Self {
            earlier: Vec::with_capacity(MAX_GENERATIONS),
            newest,
        })
    }

    /// Whether a list of `count` generations may exist: at least one and at
    /// most [`MAX_GENERATIONS`]. The one check of the count.
    fn admit(count: usize) -> Result<(), KeyringError> {
        if count == 0 {
            Err(KeyringError::Malformed {
                what: KeyringPart::Generations,
            })
        } else if count > MAX_GENERATIONS {
            Err(KeyringError::TooManyGenerations)
        } else {
            Ok(())
        }
    }

    fn count(&self) -> usize {
        self.earlier.len().saturating_add(1)
    }

    /// Adds the next generation with `encryption` as its key and returns its
    /// number. The list is unchanged when this fails.
    fn push(
        &mut self,
        vault: &VaultId,
        encryption: Secret32,
    ) -> Result<KeyGeneration, KeyringError> {
        Self::admit(self.count().saturating_add(1))?;
        let next = self
            .newest
            .generation
            .number()
            .checked_add(1)
            .ok_or(KeyringError::TooManyGenerations)?;
        let entry = Entry::derive(vault, KeyGeneration::new(next), encryption)?;
        let previous = std::mem::replace(&mut self.newest, entry);
        self.earlier.push(previous);
        Ok(self.newest.generation)
    }

    /// The newest generation.
    fn current(&self) -> &Entry {
        &self.newest
    }

    /// The entry of `generation`, if the list holds it.
    fn get(&self, generation: KeyGeneration) -> Option<&Entry> {
        self.iter().find(|entry| entry.generation == generation)
    }

    /// The generations in ascending order.
    fn numbers(&self) -> Vec<KeyGeneration> {
        self.iter().map(|entry| entry.generation).collect()
    }

    /// The entries in order, `k1` first.
    fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.earlier.iter().chain(std::iter::once(&self.newest))
    }
}

/// The secrets of one vault: its identity key and the encryption keys of its
/// generations.
///
/// The module doc of [`keyring`](crate::keyring) says what it holds and what it
/// promises. Its secrets are wiped on drop, and its `Debug` form shows no
/// secret.
pub struct Keyring {
    vault: VaultId,
    identity: Secret32,
    dedup: DedupKey,
    meta: MetaKey,
    generations: Generations,
}

impl Keyring {
    /// Puts a keyring together and derives the keys of the identity key.
    fn assemble(
        vault: VaultId,
        identity: Secret32,
        generations: Generations,
    ) -> Result<Self, KeyringError> {
        let dedup = kdf::dedup_key(&identity, &vault)?;
        let meta = kdf::meta_key(&identity, &vault)?;
        Ok(Self {
            vault,
            identity,
            dedup,
            meta,
            generations,
        })
    }

    /// Creates the keyring of a new vault: draws the vault identifier, the
    /// identity key and the encryption key of `k1` from `rng`.
    ///
    /// # Errors
    ///
    /// [`KeyringError::Random`] when the source fails, and
    /// [`KeyringError::Primitive`] when a derivation is refused.
    pub fn create(rng: &mut dyn RandomSource) -> Result<Self, KeyringError> {
        let mut raw = [0_u8; VaultId::LEN];
        rng.fill(&mut raw)?;
        for (index, byte) in raw.iter_mut().enumerate() {
            match index {
                6 => *byte = (*byte & 0x0f) | 0x40,
                8 => *byte = (*byte & 0x3f) | 0x80,
                _ => {}
            }
        }
        let vault = VaultId::from_array(raw);
        let identity = Secret32::generate(rng)?;
        let first = Secret32::generate(rng)?;
        let generations = Generations::first(&vault, first)?;
        Self::assemble(vault, identity, generations)
    }

    /// The identifier of the vault this keyring belongs to.
    pub fn vault_id(&self) -> VaultId {
        self.vault
    }

    /// The generations the keyring holds, in ascending order.
    pub fn generations(&self) -> Vec<KeyGeneration> {
        self.generations.numbers()
    }

    /// The newest generation, the one new entries are sealed with. For
    /// display: to seal, take [`Keyring::sealing_key`], which carries the
    /// generation with its key.
    pub fn current_generation(&self) -> KeyGeneration {
        self.generations.current().generation
    }

    /// Draws the encryption key of the next generation from `rng` and adds it.
    /// The vault identifier, the identity key and every earlier key stay as
    /// they were.
    ///
    /// # Errors
    ///
    /// [`KeyringError::Random`] when the source fails,
    /// [`KeyringError::TooManyGenerations`] when the keyring already holds
    /// [`MAX_GENERATIONS`], and [`KeyringError::Primitive`] when the
    /// derivation is refused. The keyring is unchanged in every case.
    pub fn add_generation(
        &mut self,
        rng: &mut dyn RandomSource,
    ) -> Result<KeyGeneration, KeyringError> {
        let key = Secret32::generate(rng)?;
        self.generations.push(&self.vault, key)
    }

    /// The key that entries are identified with, derived from the identity key.
    pub fn dedup_key(&self) -> &DedupKey {
        &self.dedup
    }

    /// The key that the session, stream and slot keys are computed under.
    pub fn meta_key(&self) -> &MetaKey {
        &self.meta
    }

    /// The newest generation and its generation key, from one value, so that
    /// the generation written into an envelope is the one that sealed it. It
    /// cannot fail: a keyring always has a newest generation.
    pub fn sealing_key(&self) -> SealingKey<'_> {
        let newest = self.generations.current();
        SealingKey::new(newest.generation, &newest.key)
    }

    /// The generation key of `generation`, for opening an entry sealed under
    /// any generation the keyring holds.
    ///
    /// # Errors
    ///
    /// [`KeyringError::UnknownGeneration`] when the keyring holds no such
    /// generation.
    pub fn generation_key(
        &self,
        generation: KeyGeneration,
    ) -> Result<&GenerationKey, KeyringError> {
        self.generations
            .get(generation)
            .map(|entry| &entry.key)
            .ok_or(KeyringError::UnknownGeneration(generation))
    }
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels: Vec<String> = self
            .generations
            .numbers()
            .iter()
            .map(|generation| generation.label())
            .collect();
        f.debug_struct("Keyring")
            .field("vault", &self.vault)
            .field("generations", &format_args!("[{}]", labels.join(", ")))
            .finish_non_exhaustive()
    }
}

/// Compares every secret, for the tests: not constant time.
#[cfg(test)]
impl PartialEq for Keyring {
    fn eq(&self, other: &Self) -> bool {
        self.vault == other.vault
            && self.identity.expose() == other.identity.expose()
            && self.generations.count() == other.generations.count()
            && self
                .generations
                .iter()
                .zip(other.generations.iter())
                .all(|(a, b)| a.encryption.expose() == b.encryption.expose())
    }
}

/// The body: the one encoding of a keyring that the protected file and the
/// recovery string both carry.
pub(crate) mod body {
    use zeroize::Zeroizing;

    use super::{Generations, Keyring, KeyringError, KeyringPart, Secret32, VaultId};
    use crate::error::{VersionField, check_version};

    /// The version of the body.
    const VERSION: u8 = 1;

    /// The bytes before the first encryption key: version, vault identifier,
    /// identity key and count.
    const FIXED_LEN: usize = 1 + VaultId::LEN + 32 + 1;

    /// A cursor over bytes that refuses to read past the end.
    pub(crate) struct Reader<'a>(&'a [u8]);

    impl<'a> Reader<'a> {
        pub(crate) fn new(bytes: &'a [u8]) -> Self {
            Self(bytes)
        }

        /// The next `len` bytes, or [`KeyringPart::Length`] if fewer are left.
        pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], KeyringError> {
            let (head, tail) = self
                .0
                .split_at_checked(len)
                .ok_or(KeyringError::Malformed {
                    what: KeyringPart::Length,
                })?;
            self.0 = tail;
            Ok(head)
        }

        pub(crate) fn take_u8(&mut self) -> Result<u8, KeyringError> {
            self.take(1)?
                .first()
                .copied()
                .ok_or(KeyringError::Malformed {
                    what: KeyringPart::Length,
                })
        }

        /// What has not been read yet.
        pub(crate) fn rest(&self) -> &'a [u8] {
            self.0
        }
    }

    /// The body of `keyring`, in a wiping buffer of exactly its size.
    pub(crate) fn encode(keyring: &Keyring) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
        let count = keyring.generations.count();
        let count_byte = u8::try_from(count).map_err(|_| KeyringError::TooManyGenerations)?;
        let mut out = Zeroizing::new(Vec::with_capacity(FIXED_LEN + count * 32));
        out.push(VERSION);
        out.extend_from_slice(keyring.vault.as_array());
        out.extend_from_slice(keyring.identity.expose());
        out.push(count_byte);
        for entry in keyring.generations.iter() {
            out.extend_from_slice(entry.encryption.expose());
        }
        Ok(out)
    }

    fn secret(reader: &mut Reader<'_>) -> Result<Secret32, KeyringError> {
        Secret32::from_slice(reader.take(32)?).ok_or(KeyringError::Malformed {
            what: KeyringPart::Length,
        })
    }

    /// The keyring a body encodes. The count is checked before any key is read,
    /// and the list is allocated once for its largest size.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Keyring, KeyringError> {
        let mut reader = Reader::new(bytes);
        check_version(VersionField::Body, reader.take_u8()?, VERSION)?;
        let vault =
            VaultId::try_from(reader.take(VaultId::LEN)?).map_err(|_| KeyringError::Malformed {
                what: KeyringPart::Length,
            })?;
        let identity = secret(&mut reader)?;
        let count = usize::from(reader.take_u8()?);
        Generations::admit(count)?;
        let mut generations = Generations::first(&vault, secret(&mut reader)?)?;
        for _ in 1..count {
            generations.push(&vault, secret(&mut reader)?)?;
        }
        if !reader.rest().is_empty() {
            return Err(KeyringError::Malformed {
                what: KeyringPart::TrailingBytes,
            });
        }
        Keyring::assemble(vault, identity, generations)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::keyring::tests::{distinct_keyring, keyring_of};

        const HEADER: usize = FIXED_LEN;

        #[test]
        fn the_body_has_the_documented_layout() {
            let keyring = Keyring::from_bytes_for_test([1; 16], [2; 32], &[[3; 32], [4; 32]]);
            let body = encode(&keyring).unwrap();
            assert_eq!(body.len(), HEADER + 64);
            assert_eq!(body.first(), Some(&1));
            assert_eq!(body.get(1..17), Some(&[1_u8; 16][..]));
            assert_eq!(body.get(17..49), Some(&[2_u8; 32][..]));
            assert_eq!(body.get(49), Some(&2));
            assert_eq!(body.get(50..82), Some(&[3_u8; 32][..]));
            assert_eq!(body.get(82..114), Some(&[4_u8; 32][..]));
        }

        #[test]
        fn encoding_reserves_the_exact_size_and_never_grows() {
            for count in [1, 2, 18] {
                let body = encode(&keyring_of(count)).unwrap();
                assert_eq!(body.len(), HEADER + count * 32);
                assert_eq!(body.capacity(), body.len());
            }
        }

        #[test]
        fn a_body_round_trips() {
            for count in [1, 2, 18] {
                let keyring = keyring_of(count);
                let body = encode(&keyring).unwrap();
                assert_eq!(decode(&body).unwrap(), keyring);
            }
            let keyring = distinct_keyring();
            assert_eq!(decode(&encode(&keyring).unwrap()).unwrap(), keyring);
        }

        #[test]
        fn a_decoded_keyring_derives_the_same_keys() {
            let keyring = keyring_of(3);
            let decoded = decode(&encode(&keyring).unwrap()).unwrap();
            assert_eq!(decoded.dedup_key().expose(), keyring.dedup_key().expose());
            assert_eq!(decoded.meta_key().expose(), keyring.meta_key().expose());
            for generation in keyring.generations() {
                assert_eq!(
                    decoded.generation_key(generation).unwrap().expose(),
                    keyring.generation_key(generation).unwrap().expose()
                );
            }
        }

        #[test]
        fn a_decoded_keyring_can_take_a_generation_without_moving_its_keys() {
            let keyring = keyring_of(2);
            let mut decoded = decode(&encode(&keyring).unwrap()).unwrap();
            assert!(decoded.generations.earlier.capacity() >= super::super::MAX_GENERATIONS);
            decoded
                .add_generation(&mut crate::random::testing::CountingRandom::new(0))
                .unwrap();
            assert_eq!(decoded.generations().len(), 3);
        }

        #[test]
        fn another_body_version_is_refused_with_its_field() {
            let mut body = encode(&keyring_of(1)).unwrap().to_vec();
            body[0] = 2;
            assert_eq!(
                decode(&body).unwrap_err(),
                KeyringError::UnsupportedVersion {
                    which: VersionField::Body,
                    found: 2,
                }
            );
        }

        #[test]
        fn every_short_body_is_refused_as_too_short() {
            let body = encode(&keyring_of(2)).unwrap();
            for len in 0..body.len() {
                let error = decode(&body[..len]).unwrap_err();
                assert_eq!(
                    error,
                    KeyringError::Malformed {
                        what: KeyringPart::Length,
                    },
                    "{len}"
                );
            }
        }

        #[test]
        fn bytes_after_the_last_key_are_refused() {
            let mut body = encode(&keyring_of(2)).unwrap().to_vec();
            body.push(0);
            assert_eq!(
                decode(&body).unwrap_err(),
                KeyringError::Malformed {
                    what: KeyringPart::TrailingBytes,
                }
            );
        }

        #[test]
        fn an_empty_list_of_generations_is_refused() {
            let mut body = encode(&keyring_of(1)).unwrap().to_vec();
            body.truncate(HEADER);
            body[HEADER - 1] = 0;
            assert_eq!(
                decode(&body).unwrap_err(),
                KeyringError::Malformed {
                    what: KeyringPart::Generations,
                }
            );
        }

        #[test]
        fn a_list_longer_than_the_limit_is_refused_before_its_keys_are_read() {
            let mut body = encode(&keyring_of(18)).unwrap().to_vec();
            body.extend_from_slice(&[9; 32]);
            body[HEADER - 1] = 19;
            assert_eq!(decode(&body).unwrap_err(), KeyringError::TooManyGenerations);
            body.truncate(HEADER);
            body[HEADER - 1] = 255;
            assert_eq!(decode(&body).unwrap_err(), KeyringError::TooManyGenerations);
        }

        #[test]
        fn the_reader_stops_at_the_end() {
            let mut reader = Reader::new(&[1, 2, 3]);
            assert_eq!(reader.take(2).unwrap(), &[1, 2]);
            assert_eq!(reader.rest(), &[3]);
            assert_eq!(
                reader.take(2).unwrap_err(),
                KeyringError::Malformed {
                    what: KeyringPart::Length,
                }
            );
            assert_eq!(reader.take_u8().unwrap(), 3);
            assert_eq!(
                reader.take_u8().unwrap_err(),
                KeyringError::Malformed {
                    what: KeyringPart::Length,
                }
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::random::testing::{ConstantRandom, CountingRandom, FailingRandom};

    impl Keyring {
        /// A keyring built from fixed bytes, for the known-answer tests.
        pub(crate) fn from_bytes_for_test(
            vault: [u8; 16],
            identity: [u8; 32],
            encryption: &[[u8; 32]],
        ) -> Self {
            let vault = VaultId::from_array(vault);
            let mut keys = encryption.iter();
            let first = Secret32::from_slice(keys.next().unwrap()).unwrap();
            let mut generations = Generations::first(&vault, first).unwrap();
            for key in keys {
                generations
                    .push(&vault, Secret32::from_slice(key).unwrap())
                    .unwrap();
            }
            Keyring::assemble(vault, Secret32::from_slice(&identity).unwrap(), generations).unwrap()
        }
    }

    /// A keyring of `count` generations (at most 255) whose encryption keys
    /// differ from each other and from the identity key: the key of `kN` is
    /// `N` repeated.
    pub(crate) fn keyring_of(count: usize) -> Keyring {
        let keys: Vec<[u8; 32]> = (1..=count)
            .map(|number| [u8::try_from(number).unwrap(); 32])
            .collect();
        Keyring::from_bytes_for_test([0x10; 16], [0x00; 32], &keys)
    }

    /// A keyring of three generations with a recognisable byte in each secret.
    pub(crate) fn distinct_keyring() -> Keyring {
        Keyring::from_bytes_for_test(
            [0x11; 16],
            [0x22; 32],
            &[[0x33; 32], [0x44; 32], [0x55; 32]],
        )
    }

    fn k(number: u32) -> KeyGeneration {
        KeyGeneration::new(NonZeroU32::new(number).unwrap())
    }

    #[test]
    fn keyring_of_gives_every_generation_its_own_key() {
        let keyring = keyring_of(MAX_GENERATIONS);
        let mut seen: Vec<[u8; 32]> = keyring
            .generations()
            .into_iter()
            .map(|generation| *keyring.generation_key(generation).unwrap().expose())
            .collect();
        seen.push(*keyring.dedup_key().expose());
        seen.push(*keyring.meta_key().expose());
        let total = seen.len();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), total);
        for entry in keyring.generations.iter() {
            assert_ne!(entry.encryption.expose(), keyring.identity.expose());
        }
    }

    #[test]
    fn create_draws_the_vault_the_identity_and_the_first_key_in_that_order() {
        let keyring = Keyring::create(&mut CountingRandom::new(0)).unwrap();
        let mut vault = [0_u8; 16];
        for (i, byte) in vault.iter_mut().enumerate() {
            *byte = u8::try_from(i).unwrap();
        }
        vault[6] = 0x46;
        vault[8] = 0x88;
        assert_eq!(keyring.vault_id().as_array(), &vault);
        let identity: Vec<u8> = (16..48).collect();
        assert_eq!(keyring.identity.expose().as_slice(), identity.as_slice());
        let first: Vec<u8> = (48..80).collect();
        assert_eq!(
            keyring.generations.newest.encryption.expose().as_slice(),
            first.as_slice()
        );
        assert_eq!(keyring.generations(), vec![k(1)]);
        assert_eq!(keyring.current_generation(), k(1));
    }

    #[test]
    fn the_vault_identifier_carries_the_uuid_version_4_and_variant_bits() {
        for start in [0_u8, 77, 200] {
            let keyring = Keyring::create(&mut CountingRandom::new(start)).unwrap();
            let bytes = *keyring.vault_id().as_array();
            assert_eq!(bytes[6] >> 4, 0b0100, "version");
            assert_eq!(bytes[8] >> 6, 0b10, "variant");
            let text = keyring.vault_id().to_string();
            assert_eq!(text.as_bytes()[14], b'4', "{text}");
            assert!(
                matches!(text.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
                "{text}"
            );
        }
        let all_ones = Keyring::create(&mut ConstantRandom(0xFF)).unwrap();
        assert_eq!(all_ones.vault_id().as_array()[6], 0x4f);
        assert_eq!(all_ones.vault_id().as_array()[8], 0xbf);
    }

    #[test]
    fn the_same_source_gives_the_same_keyring_twice() {
        let first = Keyring::create(&mut CountingRandom::new(3)).unwrap();
        let second = Keyring::create(&mut CountingRandom::new(3)).unwrap();
        let other = Keyring::create(&mut CountingRandom::new(4)).unwrap();
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(first.dedup_key().expose(), second.dedup_key().expose());
    }

    #[test]
    fn a_failing_source_makes_no_keyring_and_no_generation() {
        assert_eq!(
            Keyring::create(&mut FailingRandom).unwrap_err(),
            KeyringError::Random
        );
        let mut keyring = keyring_of(1);
        let before = keyring_of(1);
        assert_eq!(
            keyring.add_generation(&mut FailingRandom).unwrap_err(),
            KeyringError::Random
        );
        assert_eq!(keyring, before);
    }

    #[test]
    fn adding_a_generation_changes_neither_the_identifier_keys_nor_the_earlier_keys() {
        let mut keyring = keyring_of(1);
        let vault = keyring.vault_id();
        let dedup = *keyring.dedup_key().expose();
        let meta = *keyring.meta_key().expose();
        let key_k1 = *keyring.generation_key(k(1)).unwrap().expose();
        assert_eq!(keyring.sealing_key().generation(), k(1));

        let added = keyring
            .add_generation(&mut CountingRandom::new(200))
            .unwrap();

        assert_eq!(added, k(2));
        assert_eq!(keyring.vault_id(), vault);
        assert_eq!(keyring.dedup_key().expose(), &dedup);
        assert_eq!(keyring.meta_key().expose(), &meta);
        assert_eq!(keyring.generation_key(k(1)).unwrap().expose(), &key_k1);
        assert_ne!(keyring.generation_key(k(2)).unwrap().expose(), &key_k1);
        assert_eq!(keyring.generations(), vec![k(1), k(2)]);
        assert_eq!(keyring.current_generation(), k(2));
        let sealing = keyring.sealing_key();
        assert_eq!(sealing.generation(), k(2));
        assert_eq!(
            sealing.key().expose(),
            keyring.generation_key(k(2)).unwrap().expose()
        );
    }

    #[test]
    fn a_generation_the_keyring_does_not_hold_is_refused() {
        let keyring = keyring_of(2);
        for number in [3, 4, u32::MAX] {
            assert_eq!(
                keyring.generation_key(k(number)).unwrap_err(),
                KeyringError::UnknownGeneration(k(number))
            );
        }
        assert!(keyring.generation_key(k(1)).is_ok());
        assert!(keyring.generation_key(k(2)).is_ok());
    }

    #[test]
    fn a_keyring_takes_the_most_generations_and_refuses_one_more() {
        let mut keyring = keyring_of(MAX_GENERATIONS);
        assert_eq!(keyring.generations().len(), MAX_GENERATIONS);
        let before = keyring_of(MAX_GENERATIONS);
        assert_eq!(
            keyring
                .add_generation(&mut CountingRandom::new(9))
                .unwrap_err(),
            KeyringError::TooManyGenerations
        );
        assert_eq!(keyring.generations().len(), MAX_GENERATIONS);
        assert_eq!(keyring, before);
    }

    #[test]
    fn the_generations_run_from_k1_in_order() {
        let keyring = keyring_of(MAX_GENERATIONS);
        let expected: Vec<KeyGeneration> = (1..=18).map(k).collect();
        assert_eq!(keyring.generations(), expected);
        assert_eq!(keyring.current_generation(), k(18));
        for generation in expected {
            assert!(keyring.generation_key(generation).is_ok());
        }
    }

    #[test]
    fn the_generation_list_admits_one_to_the_limit_and_no_other_count() {
        assert_eq!(
            Generations::admit(0),
            Err(KeyringError::Malformed {
                what: KeyringPart::Generations,
            })
        );
        assert_eq!(Generations::admit(1), Ok(()));
        assert_eq!(Generations::admit(MAX_GENERATIONS), Ok(()));
        assert_eq!(
            Generations::admit(MAX_GENERATIONS + 1),
            Err(KeyringError::TooManyGenerations)
        );
    }

    #[test]
    fn the_generation_list_numbers_by_position() {
        let vault = VaultId::from_array([5; 16]);
        let secret = |byte: u8| Secret32::from_slice(&[byte; 32]).unwrap();
        let mut list = Generations::first(&vault, secret(1)).unwrap();
        assert_eq!(list.push(&vault, secret(2)).unwrap(), k(2));
        assert_eq!(list.push(&vault, secret(3)).unwrap(), k(3));
        assert_eq!(list.count(), 3);
        assert_eq!(list.numbers(), vec![k(1), k(2), k(3)]);
        assert_eq!(list.current().generation, k(3));
        assert_eq!(list.current().encryption.expose(), &[3; 32]);
        assert_eq!(list.get(k(1)).unwrap().encryption.expose(), &[1; 32]);
        assert_eq!(list.get(k(2)).unwrap().encryption.expose(), &[2; 32]);
        assert_eq!(list.get(k(3)).unwrap().encryption.expose(), &[3; 32]);
        assert!(list.get(k(4)).is_none());
    }

    #[test]
    fn the_generation_list_refuses_a_push_past_the_limit_and_stays_as_it_was() {
        let vault = VaultId::from_array([5; 16]);
        let secret = |byte: u8| Secret32::from_slice(&[byte; 32]).unwrap();
        let mut list = Generations::first(&vault, secret(1)).unwrap();
        for byte in 2..=18 {
            list.push(&vault, secret(byte)).unwrap();
        }
        assert_eq!(list.count(), MAX_GENERATIONS);
        assert_eq!(
            list.push(&vault, secret(99)).unwrap_err(),
            KeyringError::TooManyGenerations
        );
        assert_eq!(list.count(), MAX_GENERATIONS);
        assert_eq!(list.current().generation, k(18));
    }

    #[test]
    fn debug_shows_the_vault_and_the_labels_and_no_secret() {
        let keyring = distinct_keyring();
        let shown = format!("{keyring:?}");
        let vault = keyring.vault_id().to_string();
        assert_eq!(
            shown,
            format!("Keyring {{ vault: VaultId({vault}), generations: [k1, k2, k3], .. }}")
        );
        for secret in ["22", "33", "44", "55"] {
            assert!(!shown.contains(&secret.repeat(4)), "{shown}");
        }
        let pretty = format!("{keyring:#?}");
        for secret in ["22", "33", "44", "55"] {
            assert!(!pretty.contains(&secret.repeat(4)), "{pretty}");
        }
        for decimal in ["34", "51", "68", "85"] {
            assert!(!shown.contains(decimal), "no decimal byte either: {shown}");
        }
    }
}
