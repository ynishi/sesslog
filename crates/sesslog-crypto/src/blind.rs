//! The blind identifiers: the entry identifier and the session, stream and slot
//! keys, as keyed hashes of what the harness wrote.
//!
//! Every one is HMAC-SHA256 from `ring`, computed by one helper over pieces
//! that it hashes in order. The formulas are the ones the crate doc's "Flow"
//! gives; the labels here name each purpose and its version, so two identifiers
//! never hash the same input under the same key, and a changed formula gets a
//! new version. A zero byte separates the identifiers in the entry identifier
//! and between the source and the session in the session key, which is why
//! [`entry`](crate::entry) refuses an identifier that holds one.
//!
//! The functions are methods of the key types of [`kdf`](crate::kdf), crate
//! private: an identifier leaves the crate inside an envelope, and a key never
//! leaves it.
//!
//! # Flow
//!
//! ```text
//! DedupKey::entry_id(header, raw)     ──HMAC──> EntryId     (32 bytes)
//! MetaKey::session_key(source, id)    ──HMAC──> SessionKey  (first 16 bytes)
//! MetaKey::stream_key(id)             ──HMAC──> StreamKey   (first 16 bytes)
//! MetaKey::slot_key(id)               ──HMAC──> SlotKey     (first 16 bytes)
//! ```
//!
//! # Invariants
//!
//! - The entry identifier depends on the source, the raw session, stream and
//!   slot identifiers and the raw bytes, and on nothing else: not the host, the
//!   profile, the workspace hint, the parent session, the source's update time
//!   or any time. The same raw entry in the same slot has the same identifier
//!   on every machine that holds the keyring, and a changed raw entry in the
//!   same slot has another identifier and the same slot key.
//! - The HMAC helper reproduces case 2 of RFC 4231.

use ring::hmac;
use sesslog_core::domain::{EntryId, SessionKey, SlotKey, Source, StreamKey};

use crate::entry::{EntryHeader, RawSessionId, RawStreamId, SlotId};
use crate::kdf::{DedupKey, MetaKey};

const ENTRY_LABEL: &[u8] = b"sesslog:entry:v1\0";
const SESSION_LABEL: &[u8] = b"sesslog:session:v1\0";
const STREAM_LABEL: &[u8] = b"sesslog:stream:v1\0";
const SLOT_LABEL: &[u8] = b"sesslog:slot:v1\0";
const ZERO: &[u8] = &[0];

/// HMAC-SHA256 under `key` over the concatenation of `pieces`.
pub(crate) fn hmac_sha256(key: &[u8], pieces: &[&[u8]]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut context = hmac::Context::with_key(&key);
    for piece in pieces {
        context.update(piece);
    }
    let tag = context.sign();
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(tag.as_ref()) {
        *slot = *byte;
    }
    out
}

/// The first 16 bytes of a tag.
fn first_16(tag: &[u8; 32]) -> [u8; 16] {
    let mut out = [0_u8; 16];
    for (slot, byte) in out.iter_mut().zip(tag) {
        *slot = *byte;
    }
    out
}

impl DedupKey {
    /// The entry identifier: HMAC over the label, the source, the raw session,
    /// stream and slot identifiers and the raw bytes, each separated by a zero
    /// byte.
    pub(crate) fn entry_id(&self, header: &EntryHeader, raw: &[u8]) -> EntryId {
        EntryId::from_array(hmac_sha256(
            self.secret().expose(),
            &[
                ENTRY_LABEL,
                header.source.as_str().as_bytes(),
                ZERO,
                header.session.as_str().as_bytes(),
                ZERO,
                header.stream.as_str().as_bytes(),
                ZERO,
                header.slot.as_str().as_bytes(),
                ZERO,
                raw,
            ],
        ))
    }
}

impl MetaKey {
    /// The blind key of a session: it covers the source too, so two harnesses
    /// that write the same session identifier do not share a key.
    pub(crate) fn session_key(&self, source: Source, session: &RawSessionId) -> SessionKey {
        let tag = hmac_sha256(
            self.secret().expose(),
            &[
                SESSION_LABEL,
                source.as_str().as_bytes(),
                ZERO,
                session.as_str().as_bytes(),
            ],
        );
        SessionKey::from_array(first_16(&tag))
    }

    /// The blind key of a stream.
    pub(crate) fn stream_key(&self, stream: &RawStreamId) -> StreamKey {
        let tag = hmac_sha256(
            self.secret().expose(),
            &[STREAM_LABEL, stream.as_str().as_bytes()],
        );
        StreamKey::from_array(first_16(&tag))
    }

    /// The blind key of a slot.
    pub(crate) fn slot_key(&self, slot: &SlotId) -> SlotKey {
        let tag = hmac_sha256(
            self.secret().expose(),
            &[SLOT_LABEL, slot.as_str().as_bytes()],
        );
        SlotKey::from_array(first_16(&tag))
    }
}

#[cfg(test)]
mod tests {
    use sesslog_core::domain::Timestamp;

    use super::*;
    use crate::entry::fixtures::{
        ENTRY_ID, RAW, SESSION_KEY, SLOT_KEY, STREAM_KEY, header, hex, keyring,
    };

    const RFC_4231_CASE_2: &str =
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

    #[test]
    fn the_helper_reproduces_rfc_4231_case_2() {
        let tag = hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"]);
        assert_eq!(hex(&tag), RFC_4231_CASE_2);
    }

    #[test]
    fn the_helper_hashes_its_pieces_as_one_input() {
        let whole = hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"]);
        let pieces = hmac_sha256(b"Jefe", &[b"what do ya ", b"want for ", b"nothing?"]);
        assert_eq!(whole, pieces);
    }

    #[test]
    fn the_entry_identifier_matches_the_known_answer() {
        let keyring = keyring();
        let id = keyring.dedup_key().entry_id(&header(), RAW);
        assert_eq!(hex(id.as_array()), ENTRY_ID);
    }

    #[test]
    fn the_session_stream_and_slot_keys_match_the_known_answers() {
        let keyring = keyring();
        let header = header();
        let meta = keyring.meta_key();
        assert_eq!(
            hex(meta.session_key(header.source, &header.session).as_array()),
            SESSION_KEY
        );
        assert_eq!(hex(meta.stream_key(&header.stream).as_array()), STREAM_KEY);
        assert_eq!(hex(meta.slot_key(&header.slot).as_array()), SLOT_KEY);
    }

    #[test]
    fn the_entry_identifier_ignores_everything_but_the_slot_and_the_raw_bytes() {
        let keyring = keyring();
        let dedup = keyring.dedup_key();
        let base = dedup.entry_id(&header(), RAW);

        let mut other = header();
        other.host = "another-host".to_owned();
        other.profile = None;
        other.workspace_hint = Some("/elsewhere".to_owned());
        other.parent_session = Some(RawSessionId::new_parent("parent".to_owned()).unwrap());
        other.source_updated_at = Some(Timestamp::MAX);
        assert_eq!(dedup.entry_id(&other, RAW), base);
    }

    #[test]
    fn the_entry_identifier_changes_with_each_of_its_inputs() {
        let keyring = keyring();
        let dedup = keyring.dedup_key();
        let base = dedup.entry_id(&header(), RAW);

        let mut source = header();
        source.source = Source::OpenCode;
        let mut session = header();
        session.session = RawSessionId::new("another".to_owned()).unwrap();
        let mut stream = header();
        stream.stream = RawStreamId::new("sub".to_owned()).unwrap();
        let mut slot = header();
        slot.slot = SlotId::new("line:8".to_owned()).unwrap();

        for changed in [source, session, stream, slot] {
            assert_ne!(dedup.entry_id(&changed, RAW), base);
        }
        assert_ne!(
            dedup.entry_id(&header(), b"{\"type\":\"user\",\"n\":2}"),
            base
        );
    }

    #[test]
    fn the_separator_keeps_neighbouring_identifiers_apart() {
        let keyring = keyring();
        let dedup = keyring.dedup_key();
        let mut one = header();
        one.session = RawSessionId::new("ab".to_owned()).unwrap();
        one.stream = RawStreamId::new("c".to_owned()).unwrap();
        let mut two = header();
        two.session = RawSessionId::new("a".to_owned()).unwrap();
        two.stream = RawStreamId::new("bc".to_owned()).unwrap();
        assert_ne!(dedup.entry_id(&one, RAW), dedup.entry_id(&two, RAW));
    }

    #[test]
    fn the_session_key_covers_the_source_and_the_three_keys_differ_for_one_text() {
        let keyring = keyring();
        let meta = keyring.meta_key();
        let same = "same".to_owned();
        let session = RawSessionId::new(same.clone()).unwrap();
        let stream = RawStreamId::new(same.clone()).unwrap();
        let slot = SlotId::new(same).unwrap();
        assert_ne!(
            meta.session_key(Source::ClaudeCode, &session),
            meta.session_key(Source::OpenCode, &session)
        );
        let session_key = meta.session_key(Source::ClaudeCode, &session);
        let stream_key = meta.stream_key(&stream);
        let slot_key = meta.slot_key(&slot);
        assert_ne!(session_key.as_array(), stream_key.as_array());
        assert_ne!(stream_key.as_array(), slot_key.as_array());
        assert_ne!(session_key.as_array(), slot_key.as_array());
    }
}
