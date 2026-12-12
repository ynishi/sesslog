//! The recovery string: a keyring as text that a person can write down and
//! type back in.
//!
//! The string is the [body](crate::keyring) of the keyring in Bech32m with the
//! prefix `slkey`. It holds the vault identifier, the identity key and every
//! encryption key, so it is as secret as the keyring file and more portable. A
//! program shows it once, when the keyring is made or a generation is added,
//! and the person keeps it somewhere other than the machine.
//!
//! ```text
//! slkey1 <data characters: the body, 5 bits each> <checksum: 6 characters>
//! ```
//!
//! # Flow
//!
//! ```text
//! write: keyring ──> body (wiping buffer) ──> check the length ──> reserve a wiping String
//!        of exactly that length ──> push the characters one by one:
//!        prefix, "1", data, checksum ──> RecoveryString
//!
//! read:  RecoveryString ──> Bech32m check of characters and checksum ──┐
//!        prefix compared with "slkey" ──────────────────────────────────┤
//!        data characters ──> bytes into a wiping buffer of the exact size ──> body ──> keyring
//! ```
//!
//! # Invariants
//!
//! - Encoding does not go through the library's formatting routine, which
//!   buffers the whole string in a stack array that is not wiped. The length is
//!   checked first, a wiping `String` of exactly that length is reserved, and
//!   only the characters of the encoder are pushed into it, so the string never
//!   grows and leaves no copy behind. The same holds for decoding: the bytes go
//!   into a wiping buffer of the size the data characters give.
//! - The string starts with `slkey1` exactly once: the prefix, then the
//!   separator the encoding puts between prefix and data. The data characters
//!   of Bech32m do not include `1`, so a second `slkey1` cannot occur by
//!   accident.
//! - The recovery string changes with every generation that is added, because
//!   the body does. A recovery string taken earlier restores the generations
//!   that existed then and no later ones.
//! - The limit [`MAX_GENERATIONS`] comes from the 1023 characters that Bech32m
//!   checks. A body of that many generations is
//!   a body of 1 + 16 + 32 + 1 + 32 × `MAX_GENERATIONS` bytes, which is 1002
//!   data characters, and with the prefix (5), the separator (1) and the
//!   checksum (6) is 1014 characters. One more generation is 1065. A test
//!   encodes the largest keyring and refuses the next.
//! - Upper case is read as lower case, as Bech32m defines; a string that mixes
//!   the two is refused.
//!
//! # Errors
//!
//! - [`KeyringError::TooManyGenerations`]: the body is too long to be encoded
//!   within the checked length, or, when reading, it holds more generations
//!   than a keyring may. See [`MAX_GENERATIONS`] for the limit and the way out.
//! - [`KeyringError::Malformed`] with [`KeyringPart::RecoveryText`]: the text is
//!   not Bech32m: a character outside its alphabet, mixed case, no separator,
//!   a wrong length or a broken checksum. A character was mistyped or lost;
//!   take the string again from where it was kept.
//! - [`KeyringError::Malformed`] with [`KeyringPart::RecoveryPrefix`]: the text
//!   is valid Bech32m but its prefix is not `slkey`. It is the recovery string
//!   of something else.
//! - [`KeyringError::Malformed`] with [`KeyringPart::Length`],
//!   [`KeyringPart::TrailingBytes`] or [`KeyringPart::Generations`]: the
//!   string is valid and has the right prefix, but what it carries is not a
//!   body; see the [keyring](crate::keyring) module.
//! - [`KeyringError::UnsupportedVersion`] with
//!   [`VersionField::Body`](crate::VersionField::Body): the string was made by
//!   a newer writer. Read it with a newer reader.
//!
//! No error holds any part of the text: the library's decoding errors can
//! quote a character of what they refused, so they are mapped to the variants
//! above and dropped.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, ByteIterExt, Fe32IterExt, Hrp, encoded_length};
use zeroize::Zeroizing;

use crate::error::{KeyringError, KeyringPart};
use crate::keyring::Keyring;
#[cfg(doc)]
use crate::keyring::MAX_GENERATIONS;
use crate::keyring::body;
use crate::secret::RecoveryString;

/// The prefix of a recovery string.
const HRP: Hrp = Hrp::parse_unchecked("slkey");

/// The length of the string that `body` becomes under `hrp`, or an error when
/// it is beyond what Bech32m checks.
fn length_under(hrp: Hrp, body: &[u8]) -> Result<usize, KeyringError> {
    encoded_length::<Bech32m>(hrp, body).map_err(|_| KeyringError::TooManyGenerations)
}

/// Pushes the Bech32m string of `body` under `hrp` into `out`, a character at a
/// time. `out` should have the capacity [`length_under`] gave, so that it does
/// not grow.
fn write_under(hrp: Hrp, body: &[u8], out: &mut String) {
    let encoder = body
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(&hrp)
        .chars();
    for character in encoder {
        out.push(character);
    }
}

impl Keyring {
    /// The recovery string of the keyring.
    ///
    /// It changes with every generation that is added: take it again after
    /// [`Keyring::add_generation`].
    ///
    /// # Errors
    ///
    /// [`KeyringError::TooManyGenerations`] when the body is too long to
    /// encode within the checked length, which a keyring of at most
    /// [`MAX_GENERATIONS`] generations never is.
    pub fn to_recovery(&self) -> Result<RecoveryString, KeyringError> {
        let body = body::encode(self)?;
        let length = length_under(HRP, &body)?;
        let mut text = Zeroizing::new(String::with_capacity(length));
        write_under(HRP, &body, &mut text);
        Ok(RecoveryString::from_zeroizing(text))
    }

    /// The keyring a recovery string holds.
    ///
    /// # Errors
    ///
    /// The errors of the [module](crate::recovery): a text that is not
    /// Bech32m, another prefix, a body that is not a keyring.
    pub fn from_recovery(recovery: &RecoveryString) -> Result<Self, KeyringError> {
        let checked = CheckedHrpstring::new::<Bech32m>(recovery.expose()).map_err(|_| {
            KeyringError::Malformed {
                what: KeyringPart::RecoveryText,
            }
        })?;
        if checked.hrp() != HRP {
            return Err(KeyringError::Malformed {
                what: KeyringPart::RecoveryPrefix,
            });
        }
        let bytes = checked.byte_iter();
        let mut body = Zeroizing::new(Vec::with_capacity(bytes.len()));
        for byte in bytes {
            body.push(byte);
        }
        body::decode(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::MAX_GENERATIONS;
    use crate::keyring::tests::{distinct_keyring, keyring_of};
    use crate::random::testing::CountingRandom;

    fn recovery_of(keyring: &Keyring) -> String {
        keyring.to_recovery().unwrap().expose().to_owned()
    }

    #[test]
    fn a_keyring_round_trips_through_the_recovery_string() {
        for count in [1, 2, 5] {
            let keyring = keyring_of(count);
            let recovery = keyring.to_recovery().unwrap();
            let back = Keyring::from_recovery(&recovery).unwrap();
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
    fn the_string_starts_with_the_prefix_and_the_separator_once() {
        let text = recovery_of(&distinct_keyring());
        assert!(text.starts_with("slkey1"), "{text}");
        assert_eq!(text.matches("slkey1").count(), 1, "{text}");
        assert_eq!(text.matches('1').count(), 1, "the separator is the only 1");
        assert_eq!(text, text.to_lowercase());
    }

    #[test]
    fn encoding_keeps_the_capacity_it_reserved() {
        let keyring = keyring_of(3);
        let body = body::encode(&keyring).unwrap();
        let length = length_under(HRP, &body).unwrap();
        let mut text = Zeroizing::new(String::with_capacity(length));
        let reserved = text.capacity();
        write_under(HRP, &body, &mut text);
        assert_eq!(text.len(), length);
        assert_eq!(text.capacity(), reserved, "the string never grew");
        assert!(text.starts_with("slkey1"));
        assert_eq!(text.matches("slkey1").count(), 1);
    }

    #[test]
    fn the_string_of_the_whole_keyring_is_as_long_as_the_arithmetic_says() {
        let body = body::encode(&keyring_of(MAX_GENERATIONS)).unwrap();
        assert_eq!(body.len(), 1 + 16 + 32 + 1 + 32 * MAX_GENERATIONS);
        let length = length_under(HRP, &body).unwrap();
        assert_eq!(length, 5 + 1 + (body.len() * 8).div_ceil(5) + 6);
        assert!(length <= 1023);
    }

    #[test]
    fn a_keyring_of_the_most_generations_round_trips_and_one_more_is_refused() {
        let mut keyring = keyring_of(MAX_GENERATIONS);
        let recovery = keyring.to_recovery().unwrap();
        assert!(recovery.expose().len() <= 1023);
        assert_eq!(Keyring::from_recovery(&recovery).unwrap(), keyring);
        assert_eq!(
            keyring
                .add_generation(&mut CountingRandom::new(1))
                .unwrap_err(),
            KeyringError::TooManyGenerations
        );

        // The limit is the largest count that fits: the body of one more does not.
        let next = body_of_one_more(&keyring);
        assert_eq!(
            length_under(HRP, &next).unwrap_err(),
            KeyringError::TooManyGenerations
        );
    }

    /// The body of `keyring` with one more generation key appended and the count
    /// raised, as a keyring that held one more would encode it.
    fn body_of_one_more(keyring: &Keyring) -> Vec<u8> {
        let mut body = body::encode(keyring).unwrap().to_vec();
        body.extend_from_slice(&[7; 32]);
        body[49] += 1;
        body
    }

    #[test]
    fn a_string_read_in_upper_case_is_the_same_keyring() {
        let keyring = keyring_of(2);
        let upper = RecoveryString::new(recovery_of(&keyring).to_uppercase());
        assert_eq!(Keyring::from_recovery(&upper).unwrap(), keyring);
    }

    #[test]
    fn a_string_that_mixes_cases_is_refused() {
        let mut text = recovery_of(&keyring_of(1));
        let first_letter = text
            .find(|c: char| c.is_ascii_lowercase() && c != 's')
            .unwrap();
        let upper = text[first_letter..=first_letter].to_uppercase();
        text.replace_range(first_letter..=first_letter, &upper);
        assert_eq!(
            Keyring::from_recovery(&RecoveryString::new(text)).unwrap_err(),
            KeyringError::Malformed {
                what: KeyringPart::RecoveryText,
            }
        );
    }

    #[test]
    fn another_prefix_is_refused_as_such() {
        let body = body::encode(&keyring_of(2)).unwrap();
        let other = Hrp::parse("abc").unwrap();
        let mut text = String::new();
        write_under(other, &body, &mut text);
        assert!(text.starts_with("abc1"));
        assert_eq!(
            Keyring::from_recovery(&RecoveryString::new(text)).unwrap_err(),
            KeyringError::Malformed {
                what: KeyringPart::RecoveryPrefix,
            }
        );
    }

    #[test]
    fn a_broken_checksum_or_a_foreign_character_or_a_cut_is_refused_as_text() {
        let good = recovery_of(&keyring_of(2));
        let text_error = KeyringError::Malformed {
            what: KeyringPart::RecoveryText,
        };

        let last = good.chars().last().unwrap();
        let swapped = if last == 'q' { 'p' } else { 'q' };
        let broken = format!("{}{swapped}", &good[..good.len() - 1]);
        let foreign = format!("{}b{}", &good[..10], &good[11..]);
        let cut = good[..good.len() - 3].to_owned();
        let longer = format!("{good}qqq");
        for text in [
            broken,
            foreign,
            cut,
            longer,
            good[..good.len() - 1].to_owned(),
            String::new(),
            "slkey".to_owned(),
            "no separator here".to_owned(),
        ] {
            assert_eq!(
                Keyring::from_recovery(&RecoveryString::new(text.clone())).unwrap_err(),
                text_error,
                "{text}"
            );
        }
    }

    #[test]
    fn a_valid_string_that_carries_no_keyring_is_refused_with_the_part() {
        let carries = |body: &[u8]| {
            let mut text = String::new();
            write_under(HRP, body, &mut text);
            Keyring::from_recovery(&RecoveryString::new(text)).unwrap_err()
        };
        let good = body::encode(&keyring_of(2)).unwrap().to_vec();
        assert_eq!(
            carries(&good[..good.len() - 1]),
            KeyringError::Malformed {
                what: KeyringPart::Length,
            }
        );
        let mut trailing = good.clone();
        trailing.push(1);
        assert_eq!(
            carries(&trailing),
            KeyringError::Malformed {
                what: KeyringPart::TrailingBytes,
            }
        );
        let mut version = good.clone();
        version[0] = 3;
        assert_eq!(
            carries(&version),
            KeyringError::UnsupportedVersion {
                which: crate::error::VersionField::Body,
                found: 3,
            }
        );
        let mut claims_too_many = good.clone();
        claims_too_many[49] = 19;
        assert_eq!(carries(&claims_too_many), KeyringError::TooManyGenerations);
    }

    #[test]
    fn the_string_of_one_more_generation_than_the_limit_is_not_valid_bech32m() {
        let next = body_of_one_more(&keyring_of(MAX_GENERATIONS));
        let mut text = String::new();
        write_under(HRP, &next, &mut text);
        assert!(text.len() > 1023);
        assert_eq!(
            Keyring::from_recovery(&RecoveryString::new(text)).unwrap_err(),
            KeyringError::Malformed {
                what: KeyringPart::RecoveryText,
            }
        );
    }

    #[test]
    fn errors_hold_no_character_of_the_text() {
        let good = recovery_of(&distinct_keyring());
        let broken = format!("{}!{}", &good[..20], &good[21..]);
        let error = Keyring::from_recovery(&RecoveryString::new(broken.clone())).unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(&good[..12]), "{shown}");
        assert!(!shown.contains('!'), "{shown}");
        assert_eq!(
            format!("{:?}", RecoveryString::new(broken)),
            "RecoveryString(..)"
        );
    }
}
