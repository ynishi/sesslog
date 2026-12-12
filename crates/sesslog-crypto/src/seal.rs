//! Sealing a raw entry into an envelope, and opening an envelope back into the
//! entry.
//!
//! [`seal()`] computes the blind identifiers of an entry, writes its inner
//! payload, compresses it and encrypts it under the session data key of the
//! keyring's newest generation, with a fresh nonce from the caller's random
//! source. [`open()`] undoes it with the key of the generation the envelope
//! names, and then checks what came out against the envelope. The formulas, the
//! layout of the payload and the associated data are in the crate doc's
//! "Flow"; this module runs them.
//!
//! # Flow
//!
//! ```text
//! seal(keyring, entry, rng)
//!   entry ──> entry id, session / stream / slot keys   (blind, under dedup and meta keys)
//!         ──> inner payload ──> zstd level 3
//!         ──> AEAD under the session data key of the newest generation,
//!             associated data from the keys, the sequence, the codec, the cipher,
//!             the generation and the vault, nonce of 24 bytes from rng
//!         ──> Envelope
//!
//! open(keyring, envelope)
//!   key of the envelope's generation ──> session data key from the session key
//!   associated data from the envelope's fields and the keyring's vault
//!   AEAD open ──> decompress (limited by the raw size) ──> decode the payload
//!   then, in this order, against the envelope:
//!     source, raw size, source version, event time, observed time,
//!     session key, stream key, slot key, entry identifier   (the last four computed again)
//!   ──> OpenedEntry
//! ```
//!
//! `seal` is a thin call into one crate-private sealing step that takes the
//! outer fields and the content apart. It is the one path sealing runs; a test
//! calls it with a content that disagrees with its fields, to reach the checks
//! after opening with an envelope that opens.
//!
//! # Invariants
//!
//! - Every field of the outer envelope is bound, each by the means the crate
//!   doc's "Invariants" name; this module is where those means run. What a
//!   store and the stream format must carry unchanged is stated there too.
//! - Any failure of the AEAD is [`EnvelopeError::Open`]: a wrong key, a changed
//!   field and a changed ciphertext cannot be told apart. Only what happens
//!   after an authentic open names a field.
//! - The checks after opening compare identifiers in plain: they are public.
//! - The same raw entry in the same slot is sealed to the same identifiers however
//!   often, and to a different nonce and ciphertext every time.
//!
//! # Errors
//!
//! Every error is an [`EnvelopeError`]; the module doc of [`error`](crate::error)
//! says what each means and how to fix it. Sealing returns `Random`,
//! `TooLarge` and `Primitive`; an identifier that would make the entry
//! identifier ambiguous is refused earlier, by [`entry`](crate::entry), when it
//! is made. Opening returns `UnknownGeneration`, `Open`, `Malformed` and
//! `Mismatch`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use sesslog_core::domain::{
    Cipher, Ciphertext, Codec, EntryId, Envelope, EnvelopeParts, Nonce, RawSize, SchemaVersion,
    Sequence, SessionKey, SlotKey, Source, SourceVersion, StreamKey, Timestamp,
};

use crate::aad::{AadFields, associated_data};
use crate::entry::{EntryHeader, OpenedEntry, RawEntry};
use crate::error::{EnvelopeError, EnvelopeField, PayloadPart, keyring_error};
use crate::kdf::SessionDataKey;
use crate::keyring::Keyring;
use crate::payload::{Copies, compress, decode, decompress, encode, payload_limit};
use crate::random::RandomSource;

/// What an envelope shows apart from what sealing adds: the outer fields.
pub(crate) struct Outer {
    pub(crate) entry_id: EntryId,
    pub(crate) source: Source,
    pub(crate) source_version: Option<SourceVersion>,
    pub(crate) session_key: SessionKey,
    pub(crate) stream_key: StreamKey,
    pub(crate) slot_key: SlotKey,
    pub(crate) seq: Sequence,
    pub(crate) event_time: Option<Timestamp>,
    pub(crate) observed_at: Timestamp,
}

/// What is sealed: the header, the copies the header carries, and the raw bytes.
pub(crate) struct Content<'a> {
    pub(crate) header: &'a EntryHeader,
    pub(crate) copies: Copies,
    pub(crate) raw: &'a [u8],
}

/// The outer fields of an entry: the identifiers computed under the keyring's
/// keys, and the fields the collector supplied.
pub(crate) fn outer_of(keyring: &Keyring, entry: &RawEntry) -> Outer {
    let header = &entry.header;
    let meta = keyring.meta_key();
    Outer {
        entry_id: keyring.dedup_key().entry_id(header, &entry.raw),
        source: header.source,
        source_version: entry.source_version.clone(),
        session_key: meta.session_key(header.source, &header.session),
        stream_key: meta.stream_key(&header.stream),
        slot_key: meta.slot_key(&header.slot),
        seq: entry.seq,
        event_time: entry.event_time,
        observed_at: entry.observed_at,
    }
}

/// The content of an entry: its header, the copies of the outer fields and the
/// raw bytes.
pub(crate) fn content_of(entry: &RawEntry) -> Content<'_> {
    Content {
        header: &entry.header,
        copies: Copies {
            source_version: entry.source_version.clone(),
            event_time: entry.event_time,
            observed_at: entry.observed_at,
        },
        raw: &entry.raw,
    }
}

/// The cipher under a session data key. The key is copied into the cipher,
/// which wipes it on drop.
fn cipher(key: &SessionDataKey) -> Result<XChaCha20Poly1305, EnvelopeError> {
    let key =
        <&Key>::try_from(key.secret().expose().as_slice()).map_err(|_| EnvelopeError::Primitive)?;
    Ok(XChaCha20Poly1305::new(key))
}

fn xnonce(bytes: &[u8; Nonce::LEN]) -> Result<&XNonce, EnvelopeError> {
    <&XNonce>::try_from(bytes.as_slice()).map_err(|_| EnvelopeError::Primitive)
}

/// The one path sealing runs: seals `content` under the newest generation of
/// the keyring, as an envelope that shows `outer`.
///
/// It does not check that `outer` and `content` agree; [`seal()`] makes them
/// from one entry, and a test makes them disagree.
pub(crate) fn seal_with(
    keyring: &Keyring,
    outer: &Outer,
    content: &Content<'_>,
    rng: &mut dyn RandomSource,
) -> Result<Envelope, EnvelopeError> {
    let raw_size = RawSize::try_from(content.raw.len()).map_err(|_| EnvelopeError::TooLarge {
        what: PayloadPart::Raw,
    })?;
    let payload = encode(content.header, &content.copies, content.raw)?;
    let compressed = compress(&payload)?;

    let sealing = keyring.sealing_key();
    let generation = sealing.generation();
    let data_key = sealing
        .key()
        .session_data_key(&outer.session_key)
        .map_err(keyring_error)?;

    let mut nonce = [0_u8; Nonce::LEN];
    rng.fill(&mut nonce)?;

    let vault = keyring.vault_id();
    let aad = associated_data(&AadFields {
        schema: SchemaVersion::V1,
        vault: &vault,
        entry_id: &outer.entry_id,
        source: outer.source,
        session: &outer.session_key,
        stream: &outer.stream_key,
        slot: &outer.slot_key,
        seq: outer.seq,
        codec: Codec::Zstd,
        cipher: Cipher::XChaCha20Poly1305,
        generation,
    })?;
    let ciphertext = cipher(&data_key)?
        .encrypt(
            xnonce(&nonce)?,
            Payload {
                msg: &compressed,
                aad: &aad,
            },
        )
        .map_err(|_| EnvelopeError::Primitive)?;

    Ok(Envelope::new(EnvelopeParts {
        entry_id: outer.entry_id,
        schema_version: SchemaVersion::V1,
        source: outer.source,
        source_version: outer.source_version.clone(),
        session_key: outer.session_key,
        stream_key: outer.stream_key,
        slot_key: outer.slot_key,
        seq: outer.seq,
        event_time: outer.event_time,
        observed_at: outer.observed_at,
        codec: Codec::Zstd,
        cipher: Cipher::XChaCha20Poly1305,
        key_generation: generation,
        nonce: Nonce::from_array(nonce),
        raw_size,
        ciphertext: Ciphertext::new(ciphertext),
    }))
}

/// Seals a raw entry into an envelope, under the newest generation of the
/// keyring.
///
/// The random source is asked for the 24 bytes of the nonce, once, so two seals
/// of one entry differ in nonce and ciphertext and agree in every identifier.
///
/// # Errors
///
/// [`EnvelopeError::TooLarge`] when the raw bytes or the header are longer
/// than the format allows, [`EnvelopeError::Random`] when the source fails, and
/// [`EnvelopeError::Primitive`] when an audited primitive refuses its input.
/// Nothing is returned in a partial form.
pub fn seal(
    keyring: &Keyring,
    entry: &RawEntry,
    rng: &mut dyn RandomSource,
) -> Result<Envelope, EnvelopeError> {
    seal_with(keyring, &outer_of(keyring, entry), &content_of(entry), rng)
}

/// Opens an envelope with the keyring: the key of the generation it names, the
/// vault of the keyring, and a check of what came out against the envelope.
///
/// # Errors
///
/// [`EnvelopeError::UnknownGeneration`] when the keyring holds no key of the
/// envelope's generation, [`EnvelopeError::Open`] when the AEAD refuses (the
/// keyring is of another vault, or a field it binds, the nonce or the
/// ciphertext was changed), [`EnvelopeError::Malformed`] when what opened is not
/// a payload of this format, and [`EnvelopeError::Mismatch`], naming the field,
/// when the content disagrees with a field of the envelope.
pub fn open(keyring: &Keyring, envelope: &Envelope) -> Result<OpenedEntry, EnvelopeError> {
    // Both are closed sets of one value each; a new value stops this match
    // from compiling until opening says what to do with it.
    match envelope.schema_version() {
        SchemaVersion::V1 => {}
    }
    match envelope.cipher() {
        Cipher::XChaCha20Poly1305 => {}
    }

    let generation = envelope.key_generation();
    let data_key = keyring
        .generation_key(generation)
        .map_err(keyring_error)?
        .session_data_key(&envelope.session_key())
        .map_err(keyring_error)?;

    let vault = keyring.vault_id();
    let entry_id = envelope.entry_id();
    let session_key = envelope.session_key();
    let stream_key = envelope.stream_key();
    let slot_key = envelope.slot_key();
    let aad = associated_data(&AadFields {
        schema: envelope.schema_version(),
        vault: &vault,
        entry_id: &entry_id,
        source: envelope.source(),
        session: &session_key,
        stream: &stream_key,
        slot: &slot_key,
        seq: envelope.seq(),
        codec: envelope.codec(),
        cipher: envelope.cipher(),
        generation,
    })?;
    let nonce = envelope.nonce();
    let plain = cipher(&data_key)?
        .decrypt(
            xnonce(nonce.as_array())?,
            Payload {
                msg: envelope.ciphertext().as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| EnvelopeError::Open)?;

    let raw_size =
        usize::try_from(envelope.raw_size().get()).map_err(|_| EnvelopeError::Primitive)?;
    let payload = match envelope.codec() {
        Codec::Zstd => decompress(&plain, payload_limit(raw_size))?,
        Codec::None => plain,
    };
    let inner = decode(&payload)?;

    let header = &inner.header;
    let meta = keyring.meta_key();
    let checks = [
        (header.source == envelope.source(), EnvelopeField::Source),
        (inner.raw.len() == raw_size, EnvelopeField::RawSize),
        (
            inner.copies.source_version.as_ref() == envelope.source_version(),
            EnvelopeField::SourceVersion,
        ),
        (
            inner.copies.event_time == envelope.event_time(),
            EnvelopeField::EventTime,
        ),
        (
            inner.copies.observed_at == envelope.observed_at(),
            EnvelopeField::ObservedAt,
        ),
        (
            meta.session_key(header.source, &header.session) == session_key,
            EnvelopeField::SessionKey,
        ),
        (
            meta.stream_key(&header.stream) == stream_key,
            EnvelopeField::StreamKey,
        ),
        (
            meta.slot_key(&header.slot) == slot_key,
            EnvelopeField::SlotKey,
        ),
        (
            keyring.dedup_key().entry_id(header, &inner.raw) == entry_id,
            EnvelopeField::EntryId,
        ),
    ];
    for (agrees, what) in checks {
        if !agrees {
            return Err(EnvelopeError::Mismatch { what });
        }
    }

    Ok(OpenedEntry {
        header: inner.header,
        raw: inner.raw,
        source_version: inner.copies.source_version,
        seq: envelope.seq(),
        event_time: inner.copies.event_time,
        observed_at: inner.copies.observed_at,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::entry::fixtures::{
        EK1, EK2, ENTRY_ID, IK, SESSION_KEY, SLOT_KEY, STREAM_KEY, VAULT, array, entry, generation,
        hex, keyring, keyring_k1,
    };
    use crate::entry::{RawSessionId, RawStreamId, SlotId};
    use crate::random::testing::{ConstantRandom, CountingRandom, FailingRandom};

    fn rng() -> CountingRandom {
        CountingRandom::new(1)
    }

    fn sealed() -> Envelope {
        seal(&keyring(), &entry(), &mut rng()).unwrap()
    }

    /// The envelope with one part changed.
    fn altered(envelope: &Envelope, change: impl FnOnce(&mut EnvelopeParts)) -> Envelope {
        let mut parts = envelope.clone().into_parts();
        change(&mut parts);
        Envelope::new(parts)
    }

    fn refusal(envelope: &Envelope) -> EnvelopeError {
        open(&keyring(), envelope).unwrap_err()
    }

    fn mismatch(what: EnvelopeField) -> EnvelopeError {
        EnvelopeError::Mismatch { what }
    }

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// An entry of `len` bytes that compresses well, so a raw size far below
    /// it is outside what its payload may decompress to.
    fn large_entry(len: usize) -> RawEntry {
        RawEntry {
            raw: vec![b'a'; len],
            ..entry()
        }
    }

    // The round trip and the envelope it makes.

    #[test]
    fn a_sealed_entry_opens_to_the_same_header_raw_bytes_and_outer_fields() {
        let entry = entry();
        let opened = open(&keyring(), &sealed()).unwrap();
        assert_eq!(opened.header, entry.header);
        assert_eq!(opened.raw, entry.raw);
        assert_eq!(opened.source_version, entry.source_version);
        assert_eq!(opened.seq, entry.seq);
        assert_eq!(opened.event_time, entry.event_time);
        assert_eq!(opened.observed_at, entry.observed_at);
    }

    #[test]
    fn the_envelope_shows_the_outer_fields_and_the_known_identifiers() {
        let entry = entry();
        let envelope = sealed();
        assert_eq!(hex(envelope.entry_id().as_array()), ENTRY_ID);
        assert_eq!(hex(envelope.session_key().as_array()), SESSION_KEY);
        assert_eq!(hex(envelope.stream_key().as_array()), STREAM_KEY);
        assert_eq!(hex(envelope.slot_key().as_array()), SLOT_KEY);
        assert_eq!(envelope.schema_version(), SchemaVersion::V1);
        assert_eq!(envelope.source(), entry.header.source);
        assert_eq!(envelope.source_version(), entry.source_version.as_ref());
        assert_eq!(envelope.seq(), entry.seq);
        assert_eq!(envelope.event_time(), entry.event_time);
        assert_eq!(envelope.observed_at(), entry.observed_at);
        assert_eq!(envelope.codec(), Codec::Zstd);
        assert_eq!(envelope.cipher(), Cipher::XChaCha20Poly1305);
        assert_eq!(envelope.key_generation(), generation(2));
        assert_eq!(envelope.raw_size().get(), 21);
        assert_eq!(
            envelope.nonce().as_array().as_slice(),
            (1..=24).collect::<Vec<u8>>().as_slice()
        );
    }

    #[test]
    fn the_ciphertext_does_not_hold_the_raw_bytes_or_the_header_text() {
        let entry = entry();
        let envelope = sealed();
        let bytes = envelope.ciphertext().as_bytes();
        let holds = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        assert!(!holds(&entry.raw));
        assert!(!holds(b"host-1"));
        assert!(!holds(b"line:7"));
    }

    #[test]
    fn raw_bytes_that_are_not_utf_8_open_byte_for_byte() {
        let entry = RawEntry {
            raw: vec![0xff, 0xfe, 0x00, 0x80, b'{', 0xc3, 0x28],
            ..entry()
        };
        let envelope = seal(&keyring(), &entry, &mut rng()).unwrap();
        let opened = open(&keyring(), &envelope).unwrap();
        assert_eq!(opened.raw, entry.raw);
        assert_eq!(opened.header, entry.header);
    }

    #[test]
    fn an_empty_raw_entry_round_trips() {
        let entry = RawEntry {
            raw: Vec::new(),
            ..entry()
        };
        let envelope = seal(&keyring(), &entry, &mut rng()).unwrap();
        assert_eq!(envelope.raw_size().get(), 0);
        assert_eq!(open(&keyring(), &envelope).unwrap().raw, Vec::<u8>::new());
    }

    #[test]
    fn an_entry_sealed_under_one_generation_opens_after_another_is_added() {
        let old = seal(&keyring_k1(), &entry(), &mut rng()).unwrap();
        assert_eq!(old.key_generation(), generation(1));
        let rotated = keyring();
        assert_eq!(rotated.current_generation(), generation(2));
        let opened = open(&rotated, &old).unwrap();
        assert_eq!(opened.raw, entry().raw);
        assert_eq!(opened.header, entry().header);
    }

    #[test]
    fn a_larger_payload_than_the_header_limit_round_trips() {
        let entry = large_entry(300_000);
        let envelope = seal(&keyring(), &entry, &mut rng()).unwrap();
        assert!(envelope.ciphertext().len() < 10_000);
        assert_eq!(open(&keyring(), &envelope).unwrap().raw, entry.raw);
    }

    // Identifiers and nonces.

    #[test]
    fn sealing_twice_gives_the_same_identifiers_and_different_nonces() {
        let mut shared = rng();
        let first = seal(&keyring(), &entry(), &mut shared).unwrap();
        let second = seal(&keyring(), &entry(), &mut shared).unwrap();
        assert_eq!(first.entry_id(), second.entry_id());
        assert_eq!(first.session_key(), second.session_key());
        assert_eq!(first.stream_key(), second.stream_key());
        assert_eq!(first.slot_key(), second.slot_key());
        assert_ne!(first.nonce(), second.nonce());
        assert_ne!(first.ciphertext(), second.ciphertext());
    }

    #[test]
    fn the_nonce_is_what_the_random_source_gave() {
        let envelope = seal(&keyring(), &entry(), &mut ConstantRandom(9)).unwrap();
        assert_eq!(envelope.nonce().as_array(), &[9_u8; 24]);
    }

    #[test]
    fn a_changed_raw_entry_in_the_same_slot_has_a_new_identifier_and_the_same_slot_key() {
        let mut changed = entry();
        changed.raw = br#"{"type":"user","n":2}"#.to_vec();
        let before = sealed();
        let after = seal(&keyring(), &changed, &mut rng()).unwrap();
        assert_ne!(before.entry_id(), after.entry_id());
        assert_eq!(before.slot_key(), after.slot_key());
        assert_eq!(before.session_key(), after.session_key());
        assert_eq!(before.stream_key(), after.stream_key());
    }

    // One outer field changed: the associated data refuses it.

    #[test]
    fn a_changed_entry_id_does_not_open() {
        let changed = altered(&sealed(), |p| p.entry_id = EntryId::from_array([0; 32]));
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_source_does_not_open() {
        let changed = altered(&sealed(), |p| p.source = Source::OpenCode);
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_session_key_does_not_open() {
        let changed = altered(&sealed(), |p| {
            p.session_key = SessionKey::from_array([0; 16])
        });
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_stream_key_does_not_open() {
        let changed = altered(&sealed(), |p| p.stream_key = StreamKey::from_array([0; 16]));
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_slot_key_does_not_open() {
        let changed = altered(&sealed(), |p| p.slot_key = SlotKey::from_array([0; 16]));
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_sequence_does_not_open() {
        let changed = altered(&sealed(), |p| p.seq = Sequence::new(8));
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_codec_does_not_open() {
        let changed = altered(&sealed(), |p| p.codec = Codec::None);
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_key_generation_does_not_open() {
        let old = seal(&keyring_k1(), &entry(), &mut rng()).unwrap();
        assert!(open(&keyring(), &old).is_ok());
        let relabelled = altered(&old, |p| p.key_generation = generation(2));
        assert_eq!(refusal(&relabelled), EnvelopeError::Open);
    }

    #[test]
    fn a_changed_nonce_does_not_open() {
        let changed = altered(&sealed(), |p| p.nonce = Nonce::from_array([0; 24]));
        assert_eq!(refusal(&changed), EnvelopeError::Open);
    }

    #[test]
    fn a_flipped_ciphertext_byte_does_not_open() {
        for position in [0, 5, 20] {
            let changed = altered(&sealed(), |p| {
                let mut bytes = p.ciphertext.as_bytes().to_vec();
                if let Some(byte) = bytes.get_mut(position) {
                    *byte ^= 1;
                }
                p.ciphertext = Ciphertext::new(bytes);
            });
            assert_eq!(refusal(&changed), EnvelopeError::Open, "{position}");
        }
    }

    #[test]
    fn a_ciphertext_cut_short_or_extended_does_not_open() {
        let cut = altered(&sealed(), |p| {
            let mut bytes = p.ciphertext.as_bytes().to_vec();
            bytes.pop();
            p.ciphertext = Ciphertext::new(bytes);
        });
        assert_eq!(refusal(&cut), EnvelopeError::Open);
        let extended = altered(&sealed(), |p| {
            let mut bytes = p.ciphertext.as_bytes().to_vec();
            bytes.push(0);
            p.ciphertext = Ciphertext::new(bytes);
        });
        assert_eq!(refusal(&extended), EnvelopeError::Open);
    }

    #[test]
    fn a_ciphertext_and_nonce_moved_to_another_envelope_do_not_open() {
        let mut other_entry = entry();
        other_entry.header.slot = SlotId::new("line:8".to_owned()).unwrap();
        let other = seal(&keyring(), &other_entry, &mut CountingRandom::new(100)).unwrap();
        assert!(open(&keyring(), &other).is_ok());
        let moved = altered(&sealed(), |p| {
            p.nonce = other.nonce();
            p.ciphertext = other.ciphertext().clone();
        });
        assert_eq!(refusal(&moved), EnvelopeError::Open);
    }

    #[test]
    fn an_envelope_does_not_open_with_the_keyring_of_another_vault() {
        let other_vault =
            Keyring::from_bytes_for_test([0x99; 16], array(IK), &[array(EK1), array(EK2)]);
        assert_ne!(other_vault.vault_id(), keyring().vault_id());
        assert_eq!(
            open(&other_vault, &sealed()).unwrap_err(),
            EnvelopeError::Open
        );
    }

    #[test]
    fn an_envelope_does_not_open_with_other_encryption_keys_of_the_same_vault() {
        let other_keys =
            Keyring::from_bytes_for_test(array(VAULT), array(IK), &[[0x77; 32], [0x78; 32]]);
        assert_eq!(other_keys.vault_id(), keyring().vault_id());
        assert_eq!(
            open(&other_keys, &sealed()).unwrap_err(),
            EnvelopeError::Open
        );
    }

    #[test]
    fn a_generation_the_keyring_does_not_hold_is_named() {
        assert_eq!(
            open(&keyring_k1(), &sealed()).unwrap_err(),
            EnvelopeError::UnknownGeneration(generation(2))
        );
    }

    // The fields the associated data does not hold: checked after opening.

    #[test]
    fn a_raised_raw_size_is_a_mismatch() {
        let changed = altered(&sealed(), |p| {
            p.raw_size = RawSize::try_from(i64::from(p.raw_size.get()) + 1).unwrap();
        });
        assert_eq!(refusal(&changed), mismatch(EnvelopeField::RawSize));
    }

    #[test]
    fn a_lowered_raw_size_is_refused_by_the_decompression_limit() {
        let envelope = seal(&keyring(), &large_entry(200_000), &mut rng()).unwrap();
        assert!(open(&keyring(), &envelope).is_ok());
        let changed = altered(&envelope, |p| {
            p.raw_size = RawSize::try_from(10_i64).unwrap()
        });
        assert_eq!(
            refusal(&changed),
            EnvelopeError::Malformed {
                what: PayloadPart::Compressed,
            }
        );
    }

    #[test]
    fn a_lowered_raw_size_of_a_small_entry_is_a_mismatch() {
        let changed = altered(&sealed(), |p| {
            p.raw_size = RawSize::try_from(1_i64).unwrap()
        });
        assert_eq!(refusal(&changed), mismatch(EnvelopeField::RawSize));
    }

    #[test]
    fn a_changed_source_version_is_a_mismatch() {
        let other = altered(&sealed(), |p| {
            p.source_version = SourceVersion::new("9.9").ok()
        });
        assert_eq!(refusal(&other), mismatch(EnvelopeField::SourceVersion));
        let none = altered(&sealed(), |p| p.source_version = None);
        assert_eq!(refusal(&none), mismatch(EnvelopeField::SourceVersion));
    }

    #[test]
    fn a_changed_event_time_is_a_mismatch() {
        let shifted = altered(&sealed(), |p| {
            p.event_time = Some(time(1_700_000_000_123_457))
        });
        assert_eq!(refusal(&shifted), mismatch(EnvelopeField::EventTime));
        let none = altered(&sealed(), |p| p.event_time = None);
        assert_eq!(refusal(&none), mismatch(EnvelopeField::EventTime));
    }

    #[test]
    fn a_changed_observed_time_is_a_mismatch() {
        let shifted = altered(&sealed(), |p| p.observed_at = time(1_700_000_001_654_322));
        assert_eq!(refusal(&shifted), mismatch(EnvelopeField::ObservedAt));
    }

    // An envelope that opens, whose content disagrees with its fields.

    /// Seals the content of the known entry after `change`, under the outer
    /// fields of the known entry.
    fn disagreeing(change: impl FnOnce(&mut EntryHeader, &mut Copies, &mut Vec<u8>)) -> Envelope {
        let keyring = keyring();
        let entry = entry();
        let outer = outer_of(&keyring, &entry);
        let mut header = entry.header.clone();
        let mut copies = content_of(&entry).copies;
        let mut raw = entry.raw.clone();
        change(&mut header, &mut copies, &mut raw);
        let content = Content {
            header: &header,
            copies,
            raw: &raw,
        };
        seal_with(&keyring, &outer, &content, &mut rng()).unwrap()
    }

    #[test]
    fn content_that_agrees_with_its_fields_opens() {
        assert!(open(&keyring(), &disagreeing(|_, _, _| {})).is_ok());
    }

    #[test]
    fn another_source_in_the_header_is_a_mismatch() {
        let envelope = disagreeing(|header, _, _| header.source = Source::OpenCode);
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::Source));
    }

    #[test]
    fn another_session_in_the_header_is_a_mismatch() {
        let envelope = disagreeing(|header, _, _| {
            header.session = RawSessionId::new("another-session".to_owned()).unwrap();
        });
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::SessionKey));
    }

    #[test]
    fn another_stream_in_the_header_is_a_mismatch() {
        let envelope = disagreeing(|header, _, _| {
            header.stream = RawStreamId::new("sub".to_owned()).unwrap();
        });
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::StreamKey));
    }

    #[test]
    fn another_slot_in_the_header_is_a_mismatch() {
        let envelope = disagreeing(|header, _, _| {
            header.slot = SlotId::new("line:8".to_owned()).unwrap();
        });
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::SlotKey));
    }

    #[test]
    fn other_raw_bytes_than_the_identifier_was_computed_over_are_a_mismatch() {
        let envelope = disagreeing(|_, _, raw| {
            if let Some(last) = raw.last_mut() {
                *last = b'{';
            }
        });
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::EntryId));
    }

    #[test]
    fn another_source_version_in_the_header_is_a_mismatch() {
        let envelope = disagreeing(|_, copies, _| {
            copies.source_version = SourceVersion::new("1.0.0").ok();
        });
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::SourceVersion));
    }

    #[test]
    fn another_event_time_in_the_header_is_a_mismatch() {
        let envelope = disagreeing(|_, copies, _| copies.event_time = None);
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::EventTime));
    }

    #[test]
    fn another_observed_time_in_the_header_is_a_mismatch() {
        let envelope = disagreeing(|_, copies, _| copies.observed_at = time(1));
        assert_eq!(refusal(&envelope), mismatch(EnvelopeField::ObservedAt));
    }

    // Refusals before anything is sealed.

    #[test]
    fn a_failing_random_source_seals_nothing() {
        assert_eq!(
            seal(&keyring(), &entry(), &mut FailingRandom).unwrap_err(),
            EnvelopeError::Random
        );
    }

    #[test]
    fn a_header_over_the_limit_is_not_sealed() {
        let mut long = entry();
        long.header.host = "h".repeat(70_000);
        assert_eq!(
            seal(&keyring(), &long, &mut rng()).unwrap_err(),
            EnvelopeError::TooLarge {
                what: PayloadPart::Header,
            }
        );
    }

    #[test]
    fn the_generation_of_a_new_envelope_is_the_newest() {
        let mut keyring = keyring_k1();
        let first = seal(&keyring, &entry(), &mut rng()).unwrap();
        keyring
            .add_generation(&mut CountingRandom::new(50))
            .unwrap();
        let second = seal(&keyring, &entry(), &mut rng()).unwrap();
        assert_eq!(first.key_generation(), generation(1));
        assert_eq!(second.key_generation(), generation(2));
        assert!(open(&keyring, &first).is_ok());
        assert!(open(&keyring, &second).is_ok());
    }

    // For any header and raw bytes.

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 48,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn sealing_twice_gives_equal_identifiers_and_different_nonces_and_both_open(
            source in proptest::sample::select(Source::ALL.to_vec()),
            session in "[^\\x00]{1,24}",
            stream in "[^\\x00]{1,24}",
            slot in "[^\\x00]{1,24}",
            parent in proptest::option::of("[^\\x00]{1,24}"),
            host in "(?s).{0,24}",
            profile in proptest::option::of("(?s).{0,24}"),
            hint in proptest::option::of("(?s).{0,24}"),
            updated in proptest::option::of(-10_000_000_000_000_000_i64..10_000_000_000_000_000_i64),
            version in proptest::option::of("[0-9.]{1,8}"),
            seq in any::<i64>(),
            event in proptest::option::of(-10_000_000_000_000_000_i64..10_000_000_000_000_000_i64),
            observed in -10_000_000_000_000_000_i64..10_000_000_000_000_000_i64,
            raw in proptest::collection::vec(any::<u8>(), 0..4096),
        ) {
            let entry = RawEntry {
                header: EntryHeader {
                    source,
                    session: RawSessionId::new(session).unwrap(),
                    stream: RawStreamId::new(stream).unwrap(),
                    parent_session: parent.map(|id| RawSessionId::new_parent(id).unwrap()),
                    slot: SlotId::new(slot).unwrap(),
                    host,
                    profile,
                    workspace_hint: hint,
                    source_updated_at: updated.map(time),
                },
                raw,
                source_version: version.map(|text| SourceVersion::new(text).unwrap()),
                seq: Sequence::new(seq),
                event_time: event.map(time),
                observed_at: time(observed),
            };
            let keyring = keyring();
            let mut shared = rng();
            let first = seal(&keyring, &entry, &mut shared).unwrap();
            let second = seal(&keyring, &entry, &mut shared).unwrap();
            prop_assert_eq!(first.entry_id(), second.entry_id());
            prop_assert_eq!(first.session_key(), second.session_key());
            prop_assert_eq!(first.stream_key(), second.stream_key());
            prop_assert_eq!(first.slot_key(), second.slot_key());
            prop_assert_ne!(first.nonce(), second.nonce());
            for envelope in [&first, &second] {
                let opened = open(&keyring, envelope).unwrap();
                prop_assert_eq!(&opened.header, &entry.header);
                prop_assert_eq!(&opened.raw, &entry.raw);
                prop_assert_eq!(&opened.source_version, &entry.source_version);
                prop_assert_eq!(opened.seq, entry.seq);
                prop_assert_eq!(opened.event_time, entry.event_time);
                prop_assert_eq!(opened.observed_at, entry.observed_at);
            }
        }
    }
}
