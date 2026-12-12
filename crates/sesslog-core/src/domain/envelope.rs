//! The outer envelope: what a store sees of an entry, and the sealed payload.

use std::fmt;

use super::ids::{EntryId, Nonce, SessionKey, SlotKey, StreamKey};
use super::seal::{Cipher, Codec, KeyGeneration, SchemaVersion};
use super::sequence::{RawSize, Sequence};
use super::source::{Source, SourceVersion};
use super::time::Timestamp;

/// The sealed payload of an envelope, as bytes.
///
/// It is opaque on purpose: nothing in the domain opens, parses or checks it,
/// so the domain needs no key and the store cannot read it. The debug form
/// shows the length only, so a log line or a failed assertion cannot leak
/// the bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Ciphertext(Vec<u8>);

impl Ciphertext {
    /// Wraps sealed bytes. It cannot fail: there is no rule to break.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes, borrowed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, taken, for a caller that stores or sends them without a
    /// copy.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ciphertext({} bytes)", self.0.len())
    }
}

/// The parts of an envelope, one public field each.
///
/// It exists to build an [`Envelope`] with [`Envelope::new`] (a constructor of
/// this many arguments could not be read at a call) and to take one apart with
/// [`Envelope::into_parts`]. Every field is already a checked type, so a public
/// field bypasses no rule; an envelope itself keeps the parts private.
///
/// The ingest sequence and the time of ingest are given by the store, and are
/// not parts of an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeParts {
    /// The keyed hash of the entry: the stable reference to it, and what makes
    /// sending it again harmless.
    pub entry_id: EntryId,
    /// The schema this envelope is written in.
    pub schema_version: SchemaVersion,
    /// The harness the entry came from.
    pub source: Source,
    /// The version the harness wrote, or `None` when it wrote none.
    pub source_version: Option<SourceVersion>,
    /// The blind key of the session the entry belongs to.
    pub session_key: SessionKey,
    /// The blind key of the stream within the session.
    pub stream_key: StreamKey,
    /// The blind key of the slot within the stream, shared by an entry and its
    /// later revisions.
    pub slot_key: SlotKey,
    /// The position of the entry within the stream, as the harness gave it.
    pub seq: Sequence,
    /// When the event happened, if the entry says; `None` when it does not.
    pub event_time: Option<Timestamp>,
    /// When the collector observed the entry, which always exists.
    pub observed_at: Timestamp,
    /// How the raw bytes were compressed before sealing.
    pub codec: Codec,
    /// The cipher that sealed the payload.
    pub cipher: Cipher,
    /// The generation of the key the payload was sealed under.
    pub key_generation: KeyGeneration,
    /// The nonce of the seal.
    pub nonce: Nonce,
    /// The size of the raw entry before compression and sealing.
    pub raw_size: RawSize,
    /// The sealed payload.
    pub ciphertext: Ciphertext,
}

/// An entry as a store sees it: the outer envelope and the sealed payload.
///
/// An envelope is not altered after it is built. Its parts are private and
/// there is no way to borrow it mutably, so one shared with a store or returned
/// by a scan cannot be changed in place. To change a part, take the parts out
/// with [`Envelope::into_parts`] and build again with [`Envelope::new`]: that
/// is a new envelope, and each part's type still checks what it holds. A change
/// at the source is a new envelope in the same slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    parts: EnvelopeParts,
}

impl Envelope {
    /// Builds an envelope from its parts. It cannot fail: no rule spans parts,
    /// and each part's type has checked its own.
    pub fn new(parts: EnvelopeParts) -> Self {
        Self { parts }
    }

    /// Takes the parts out, to build a different envelope from them.
    pub fn into_parts(self) -> EnvelopeParts {
        self.parts
    }

    /// See [`EnvelopeParts::entry_id`].
    pub fn entry_id(&self) -> EntryId {
        self.parts.entry_id
    }

    /// See [`EnvelopeParts::schema_version`].
    pub fn schema_version(&self) -> SchemaVersion {
        self.parts.schema_version
    }

    /// See [`EnvelopeParts::source`].
    pub fn source(&self) -> Source {
        self.parts.source
    }

    /// See [`EnvelopeParts::source_version`].
    pub fn source_version(&self) -> Option<&SourceVersion> {
        self.parts.source_version.as_ref()
    }

    /// See [`EnvelopeParts::session_key`].
    pub fn session_key(&self) -> SessionKey {
        self.parts.session_key
    }

    /// See [`EnvelopeParts::stream_key`].
    pub fn stream_key(&self) -> StreamKey {
        self.parts.stream_key
    }

    /// See [`EnvelopeParts::slot_key`].
    pub fn slot_key(&self) -> SlotKey {
        self.parts.slot_key
    }

    /// See [`EnvelopeParts::seq`].
    pub fn seq(&self) -> Sequence {
        self.parts.seq
    }

    /// See [`EnvelopeParts::event_time`].
    pub fn event_time(&self) -> Option<Timestamp> {
        self.parts.event_time
    }

    /// See [`EnvelopeParts::observed_at`].
    pub fn observed_at(&self) -> Timestamp {
        self.parts.observed_at
    }

    /// The time the entry is placed at when entries are selected by time: the
    /// event time, or the observed time when the entry has no event time.
    ///
    /// It is decided here so that every store selects by the same time. A store
    /// that filters in its own query writes the same rule there.
    pub fn effective_time(&self) -> Timestamp {
        self.parts.event_time.unwrap_or(self.parts.observed_at)
    }

    /// See [`EnvelopeParts::codec`].
    pub fn codec(&self) -> Codec {
        self.parts.codec
    }

    /// See [`EnvelopeParts::cipher`].
    pub fn cipher(&self) -> Cipher {
        self.parts.cipher
    }

    /// See [`EnvelopeParts::key_generation`].
    pub fn key_generation(&self) -> KeyGeneration {
        self.parts.key_generation
    }

    /// See [`EnvelopeParts::nonce`].
    pub fn nonce(&self) -> Nonce {
        self.parts.nonce
    }

    /// See [`EnvelopeParts::raw_size`].
    pub fn raw_size(&self) -> RawSize {
        self.parts.raw_size
    }

    /// See [`EnvelopeParts::ciphertext`].
    pub fn ciphertext(&self) -> &Ciphertext {
        &self.parts.ciphertext
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn parts() -> EnvelopeParts {
        EnvelopeParts {
            entry_id: EntryId::from_array([1; 32]),
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: SourceVersion::from_harness("2.0"),
            session_key: SessionKey::from_array([2; 16]),
            stream_key: StreamKey::from_array([3; 16]),
            slot_key: SlotKey::from_array([4; 16]),
            seq: Sequence::new(-1),
            event_time: Some(Timestamp::MIN),
            observed_at: Timestamp::MAX,
            codec: Codec::Zstd,
            cipher: Cipher::XChaCha20Poly1305,
            key_generation: KeyGeneration::new(NonZeroU32::MIN),
            nonce: Nonce::from_array([5; 24]),
            raw_size: RawSize::try_from(10_i64).unwrap(),
            ciphertext: Ciphertext::new(vec![9; 26]),
        }
    }

    #[test]
    fn getters_return_the_parts() {
        let p = parts();
        let e = Envelope::new(p.clone());
        assert_eq!(e.entry_id(), p.entry_id);
        assert_eq!(e.schema_version(), p.schema_version);
        assert_eq!(e.source(), p.source);
        assert_eq!(e.source_version(), p.source_version.as_ref());
        assert_eq!(e.session_key(), p.session_key);
        assert_eq!(e.stream_key(), p.stream_key);
        assert_eq!(e.slot_key(), p.slot_key);
        assert_eq!(e.seq(), p.seq);
        assert_eq!(e.event_time(), p.event_time);
        assert_eq!(e.observed_at(), p.observed_at);
        assert_eq!(e.codec(), p.codec);
        assert_eq!(e.cipher(), p.cipher);
        assert_eq!(e.key_generation(), p.key_generation);
        assert_eq!(e.nonce(), p.nonce);
        assert_eq!(e.raw_size(), p.raw_size);
        assert_eq!(e.ciphertext(), &p.ciphertext);
    }

    #[test]
    fn effective_time_is_the_event_time_or_else_the_observed_time() {
        let with_event = Envelope::new(parts());
        assert_eq!(with_event.effective_time(), Timestamp::MIN);

        let without_event = Envelope::new(EnvelopeParts {
            event_time: None,
            ..parts()
        });
        assert_eq!(without_event.effective_time(), Timestamp::MAX);
    }

    #[test]
    fn into_parts_returns_what_was_given() {
        assert_eq!(Envelope::new(parts()).into_parts(), parts());
    }

    #[test]
    fn ciphertext_debug_shows_the_length_only() {
        let c = Ciphertext::new(vec![0xAB; 1234]);
        assert_eq!(format!("{c:?}"), "Ciphertext(1234 bytes)");
        assert_eq!(c.len(), 1234);
        assert!(!c.is_empty());
        assert_eq!(c.as_bytes().len(), 1234);
        assert_eq!(c.into_vec().len(), 1234);
    }
}
