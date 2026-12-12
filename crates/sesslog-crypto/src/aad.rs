//! The associated data of a seal, built in one place for sealing and opening.
//!
//! The associated data is what the AEAD authenticates beside the ciphertext, so
//! the fields it holds cannot be changed, swapped or moved to another row or
//! another vault without opening failing. Its layout is the one the crate
//! doc's "Flow" gives; this module is the one function that writes it.
//!
//! The fields come in one borrowed struct whose fields are named, so that the
//! three 16-byte keys, or the two codes, cannot be passed in each other's place
//! at a call.
//!
//! # Flow
//!
//! ```text
//! seal:  the keys computed from the entry + the keyring's vault ──> AadFields ──> associated_data
//! open:  the fields of the envelope        + the keyring's vault ──> AadFields ──> associated_data
//!                                                                        |
//!                                                          the same bytes if no field changed
//! ```
//!
//! # Invariants
//!
//! - One function builds the bytes for both directions, so the two cannot
//!   disagree about the layout.
//! - Integers are big endian, and a length prefix is two bytes.
//! - The schema version and the cipher are closed sets of the domain, so no
//!   value outside them can be written; the known-answer test pins where each
//!   sits.
//!
//! # Errors
//!
//! - [`EnvelopeError::Primitive`]: a text to be length-prefixed is longer than
//!   a two-byte length says. The source name and the generation label are far
//!   shorter, so this should not happen; report it.

use sesslog_core::domain::{
    Cipher, Codec, EntryId, KeyGeneration, SchemaVersion, Sequence, SessionKey, SlotKey, Source,
    StreamKey, VaultId,
};

use crate::error::EnvelopeError;

const LABEL: &[u8] = b"sesslog:aad:v1\0";

/// The fields the associated data binds, by name.
pub(crate) struct AadFields<'a> {
    /// The schema version of the envelope.
    pub(crate) schema: SchemaVersion,
    /// The vault of the keyring.
    pub(crate) vault: &'a VaultId,
    /// The entry identifier.
    pub(crate) entry_id: &'a EntryId,
    /// The source.
    pub(crate) source: Source,
    /// The session key.
    pub(crate) session: &'a SessionKey,
    /// The stream key.
    pub(crate) stream: &'a StreamKey,
    /// The slot key.
    pub(crate) slot: &'a SlotKey,
    /// The sequence the harness gave.
    pub(crate) seq: Sequence,
    /// The codec.
    pub(crate) codec: Codec,
    /// The cipher.
    pub(crate) cipher: Cipher,
    /// The generation of the key.
    pub(crate) generation: KeyGeneration,
}

/// Appends a two-byte length and then the bytes.
fn put_len16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), EnvelopeError> {
    let len = u16::try_from(bytes.len()).map_err(|_| EnvelopeError::Primitive)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// The associated data of the fields: the label, then each field in the order
/// of the crate doc, big endian.
pub(crate) fn associated_data(fields: &AadFields<'_>) -> Result<Vec<u8>, EnvelopeError> {
    let label = fields.generation.label();
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(LABEL);
    out.extend_from_slice(&fields.schema.code().to_be_bytes());
    out.extend_from_slice(fields.vault.as_array());
    out.extend_from_slice(fields.entry_id.as_array());
    put_len16(&mut out, fields.source.as_str().as_bytes())?;
    out.extend_from_slice(fields.session.as_array());
    out.extend_from_slice(fields.stream.as_array());
    out.extend_from_slice(fields.slot.as_array());
    out.extend_from_slice(&fields.seq.get().to_be_bytes());
    out.extend_from_slice(&fields.codec.code().to_be_bytes());
    out.extend_from_slice(&fields.cipher.code().to_be_bytes());
    put_len16(&mut out, label.as_bytes())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::fixtures::{
        ENTRY_ID, SESSION_KEY, SLOT_KEY, STREAM_KEY, VAULT, array, generation, hex,
    };

    const KNOWN_ANSWER: &str = "736573736c6f673a6161643a76310000010123456789ab4def8123456789abcdef\
         3277d1246f58aa62a884c341cd5b41a22415d7c4e071fb9badbe80688c85efbe\
         000b636c617564652d636f6465\
         a5e90a751faa05313557d2f98539743c\
         6d53a3468befd4b35c06853f52ffdcaf\
         bd0490b7e396b4d7f9a7e4318de69ea6\
         0000000000000007\
         0001\
         0001\
         00026b32";

    struct Owned {
        vault: VaultId,
        entry_id: EntryId,
        session: SessionKey,
        stream: StreamKey,
        slot: SlotKey,
    }

    impl Owned {
        fn known() -> Self {
            Self {
                vault: VaultId::from_array(array(VAULT)),
                entry_id: EntryId::from_array(array(ENTRY_ID)),
                session: SessionKey::from_array(array(SESSION_KEY)),
                stream: StreamKey::from_array(array(STREAM_KEY)),
                slot: SlotKey::from_array(array(SLOT_KEY)),
            }
        }

        fn fields(&self) -> AadFields<'_> {
            AadFields {
                schema: SchemaVersion::V1,
                vault: &self.vault,
                entry_id: &self.entry_id,
                source: Source::ClaudeCode,
                session: &self.session,
                stream: &self.stream,
                slot: &self.slot,
                seq: Sequence::new(7),
                codec: Codec::Zstd,
                cipher: Cipher::XChaCha20Poly1305,
                generation: generation(2),
            }
        }
    }

    #[test]
    fn the_associated_data_matches_the_known_answer() {
        let owned = Owned::known();
        let aad = associated_data(&owned.fields()).unwrap();
        assert_eq!(hex(&aad), KNOWN_ANSWER);
    }

    #[test]
    fn every_field_moves_the_associated_data() {
        let owned = Owned::known();
        let base = associated_data(&owned.fields()).unwrap();

        let other_vault = VaultId::from_array([9; 16]);
        let other_entry = EntryId::from_array([9; 32]);
        let other_key = (
            SessionKey::from_array([9; 16]),
            StreamKey::from_array([9; 16]),
            SlotKey::from_array([9; 16]),
        );

        let changed = [
            AadFields {
                vault: &other_vault,
                ..owned.fields()
            },
            AadFields {
                entry_id: &other_entry,
                ..owned.fields()
            },
            AadFields {
                source: Source::OpenCode,
                ..owned.fields()
            },
            AadFields {
                session: &other_key.0,
                ..owned.fields()
            },
            AadFields {
                stream: &other_key.1,
                ..owned.fields()
            },
            AadFields {
                slot: &other_key.2,
                ..owned.fields()
            },
            AadFields {
                seq: Sequence::new(8),
                ..owned.fields()
            },
            AadFields {
                codec: Codec::None,
                ..owned.fields()
            },
            AadFields {
                generation: generation(1),
                ..owned.fields()
            },
        ];
        for fields in &changed {
            assert_ne!(associated_data(fields).unwrap(), base);
        }
    }

    #[test]
    fn a_negative_sequence_is_written_in_twos_complement() {
        let owned = Owned::known();
        let fields = AadFields {
            seq: Sequence::new(-1),
            ..owned.fields()
        };
        let aad = associated_data(&fields).unwrap();
        let text = hex(&aad);
        assert!(text.contains("ffffffffffffffff0001000100026b32"), "{text}");
    }
}
