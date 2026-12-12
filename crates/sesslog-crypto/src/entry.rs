//! The input and the output of sealing: an entry as the collector reads it,
//! and as the reader gets it back.
//!
//! A [`RawEntry`] is the header that the store must not see, the raw bytes of
//! the entry as the harness wrote them, and the outer fields the collector
//! supplies. [`seal`](crate::seal()) turns it into an envelope. An
//! [`OpenedEntry`] is what [`open`](crate::open) returns: the same header, the
//! same raw bytes and the same outer fields, as they were sealed.
//!
//! # Flow
//!
//! ```text
//! RawEntry { header, raw, source_version, seq, event_time, observed_at }
//!      |                                                    |
//!      |  seal                                              |  open
//!      v                                                    |
//! Envelope  (the store sees the outer fields only)  ---------+
//!                                                           v
//!                      OpenedEntry { header, raw, source_version, seq, event_time, observed_at }
//! ```
//!
//! The header is [`EntryHeader`]: the source, the raw session, stream and slot
//! identifiers, the parent session, the host, the profile, a workspace hint and
//! the time the source last updated the entry. Each field is a checked type, as
//! the fields of the envelope's parts are, so a public field bypasses no rule.
//!
//! # Invariants
//!
//! - A raw session, stream or slot identifier is not empty and holds no zero
//!   byte. The entry identifier joins them with a zero byte, so a value that
//!   held one could be read as two. The constructors are the one place this is
//!   checked.
//! - The `Debug` form of every type here shows the source, lengths and which
//!   optional parts are present, and no value of the header and no raw byte:
//!   they are what the store must not see, and a `Debug` reaches logs. The
//!   sequence and the times are the outer fields the store sees anyway.
//!
//! # Errors
//!
//! - [`EnvelopeError::InvalidIdentifier`]: an identifier is empty or holds a
//!   zero byte. See [`error`](crate::error).

use std::fmt;

use sesslog_core::domain::{Sequence, Source, SourceVersion, Timestamp};

use crate::error::{EntryField, EnvelopeError};

/// Makes an identifier type: a string with no empty value and no zero byte,
/// whose `Debug` shows its length only.
macro_rules! identifier {
    ($(#[$meta:meta])* $name:ident, $field:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            /// The one place a text becomes this identifier. An empty text or
            /// one holding a zero byte is refused with
            /// [`EnvelopeError::InvalidIdentifier`].
            pub fn new(value: String) -> Result<Self, EnvelopeError> {
                Self::checked(value, EntryField::$field)
            }

            fn checked(value: String, what: EntryField) -> Result<Self, EnvelopeError> {
                if value.is_empty() || value.contains('\0') {
                    return Err(EnvelopeError::InvalidIdentifier { what });
                }
                Ok(Self(value))
            }

            /// The identifier as the harness wrote it.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), self.0.len())
            }
        }
    };
}

identifier! {
    /// The session identifier as the harness wrote it, before it is made blind.
    RawSessionId, Session
}

identifier! {
    /// The stream identifier as the harness wrote it, before it is made blind.
    RawStreamId, Stream
}

identifier! {
    /// The slot identifier as the harness wrote it, before it is made blind.
    SlotId, Slot
}

impl RawSessionId {
    /// The same check as [`RawSessionId::new`], for the identifier of a parent
    /// session: a refusal names [`EntryField::ParentSession`].
    pub fn new_parent(value: String) -> Result<Self, EnvelopeError> {
        Self::checked(value, EntryField::ParentSession)
    }
}

/// Whether an optional part is there, shown as a word and never as a value.
struct Shown(&'static str);

impl Shown {
    fn of<T>(part: &Option<T>) -> Self {
        Self(if part.is_some() { "present" } else { "absent" })
    }
}

impl fmt::Debug for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// What an entry's header holds: everything the store must not see, apart
/// from the raw bytes.
///
/// Each field is a checked type, so a public field bypasses no rule.
#[derive(Clone, PartialEq, Eq)]
pub struct EntryHeader {
    /// The harness the entry came from.
    pub source: Source,
    /// The session the entry belongs to, as the harness wrote it.
    pub session: RawSessionId,
    /// The stream within the session, as the harness wrote it.
    pub stream: RawStreamId,
    /// The session this one was started from, if the entry says.
    pub parent_session: Option<RawSessionId>,
    /// The slot within the stream, as the harness wrote it.
    pub slot: SlotId,
    /// The host the entry was read on.
    pub host: String,
    /// The profile of the harness it was read under, if any.
    pub profile: Option<String>,
    /// A hint at the workspace the session ran in, if any.
    pub workspace_hint: Option<String>,
    /// When the source last updated the entry, if it says.
    pub source_updated_at: Option<Timestamp>,
}

impl fmt::Debug for EntryHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryHeader")
            .field("source", &self.source)
            .field("session", &self.session)
            .field("stream", &self.stream)
            .field("parent_session", &Shown::of(&self.parent_session))
            .field("slot", &self.slot)
            .field("host", &format_args!("{} bytes", self.host.len()))
            .field("profile", &Shown::of(&self.profile))
            .field("workspace_hint", &Shown::of(&self.workspace_hint))
            .field("source_updated_at", &Shown::of(&self.source_updated_at))
            .finish()
    }
}

/// The `Debug` of an entry type: one macro for [`RawEntry`] and
/// [`OpenedEntry`], so the two cannot differ.
macro_rules! debug_entry {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("header", &self.header)
                    .field("raw", &format_args!("{} bytes", self.raw.len()))
                    .field("source_version", &Shown::of(&self.source_version))
                    .field("seq", &self.seq)
                    .field("event_time", &Shown::of(&self.event_time))
                    .field("observed_at", &self.observed_at)
                    .finish()
            }
        }
    };
}

/// An entry as the collector reads it, ready to seal.
///
/// The raw bytes are carried as they were read: nothing parses or re-encodes
/// them. The outer fields are the ones the store will see in the envelope, and
/// the sealed header holds a copy of the source version, the event time and the
/// observed time, so that opening can check them.
#[derive(Clone, PartialEq, Eq)]
pub struct RawEntry {
    /// What the store must not see about the entry.
    pub header: EntryHeader,
    /// The raw bytes of the entry.
    pub raw: Vec<u8>,
    /// The version the harness wrote, or `None` when it wrote none.
    pub source_version: Option<SourceVersion>,
    /// The position of the entry within its stream, as the harness gave it.
    pub seq: Sequence,
    /// When the event happened, if the entry says.
    pub event_time: Option<Timestamp>,
    /// When the collector observed the entry.
    pub observed_at: Timestamp,
}

debug_entry!(RawEntry);

/// An entry as [`open`](crate::open) returns it: what was sealed.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedEntry {
    /// What the store must not see about the entry.
    pub header: EntryHeader,
    /// The raw bytes of the entry, byte for byte as they were sealed.
    pub raw: Vec<u8>,
    /// The version the harness wrote, or `None` when it wrote none.
    pub source_version: Option<SourceVersion>,
    /// The position of the entry within its stream, as the harness gave it.
    pub seq: Sequence,
    /// When the event happened, if the entry says.
    pub event_time: Option<Timestamp>,
    /// When the collector observed the entry.
    pub observed_at: Timestamp,
}

debug_entry!(OpenedEntry);

/// What the tests of this crate build their entries from: the keyring and the
/// entry of the known answers, and the hex helpers.
#[cfg(test)]
pub(crate) mod fixtures {
    use std::fmt::Write as _;
    use std::num::NonZeroU32;

    use sesslog_core::domain::KeyGeneration;

    use super::*;
    use crate::keyring::Keyring;

    pub(crate) const IK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    pub(crate) const EK1: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    pub(crate) const EK2: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    pub(crate) const VAULT: &str = "0123456789ab4def8123456789abcdef";
    pub(crate) const SESSION: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    pub(crate) const RAW: &[u8] = br#"{"type":"user","n":1}"#;

    pub(crate) const ENTRY_ID: &str =
        "3277d1246f58aa62a884c341cd5b41a22415d7c4e071fb9badbe80688c85efbe";
    pub(crate) const SESSION_KEY: &str = "a5e90a751faa05313557d2f98539743c";
    pub(crate) const STREAM_KEY: &str = "6d53a3468befd4b35c06853f52ffdcaf";
    pub(crate) const SLOT_KEY: &str = "bd0490b7e396b4d7f9a7e4318de69ea6";

    pub(crate) fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    pub(crate) fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    }

    pub(crate) fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().unwrap()
    }

    pub(crate) fn generation(number: u32) -> KeyGeneration {
        KeyGeneration::new(NonZeroU32::new(number).unwrap())
    }

    /// The keyring of the known answers: generations `k1` and `k2`.
    pub(crate) fn keyring() -> Keyring {
        Keyring::from_bytes_for_test(array(VAULT), array(IK), &[array(EK1), array(EK2)])
    }

    /// The same vault with its first generation only.
    pub(crate) fn keyring_k1() -> Keyring {
        Keyring::from_bytes_for_test(array(VAULT), array(IK), &[array(EK1)])
    }

    pub(crate) fn header() -> EntryHeader {
        EntryHeader {
            source: Source::ClaudeCode,
            session: RawSessionId::new(SESSION.to_owned()).unwrap(),
            stream: RawStreamId::new("main".to_owned()).unwrap(),
            parent_session: None,
            slot: SlotId::new("line:7".to_owned()).unwrap(),
            host: "host-1".to_owned(),
            profile: Some("personal".to_owned()),
            workspace_hint: Some("/work/demo/project".to_owned()),
            source_updated_at: Some(Timestamp::from_unix_micros(1_700_000_000_000_001).unwrap()),
        }
    }

    pub(crate) fn entry() -> RawEntry {
        RawEntry {
            header: header(),
            raw: RAW.to_vec(),
            source_version: SourceVersion::from_harness("2.0.1"),
            seq: Sequence::new(7),
            event_time: Some(Timestamp::from_unix_micros(1_700_000_000_123_456).unwrap()),
            observed_at: Timestamp::from_unix_micros(1_700_000_001_654_321).unwrap(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{entry, header};
    use super::*;

    #[test]
    fn an_empty_identifier_is_refused_per_field() {
        assert_eq!(
            RawSessionId::new(String::new()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::Session,
            })
        );
        assert_eq!(
            RawStreamId::new(String::new()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::Stream,
            })
        );
        assert_eq!(
            SlotId::new(String::new()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::Slot,
            })
        );
        assert_eq!(
            RawSessionId::new_parent(String::new()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::ParentSession,
            })
        );
    }

    #[test]
    fn an_identifier_with_a_zero_byte_is_refused_per_field() {
        let with_nul = || "a\0b".to_owned();
        assert_eq!(
            RawSessionId::new(with_nul()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::Session,
            })
        );
        assert_eq!(
            RawStreamId::new(with_nul()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::Stream,
            })
        );
        assert_eq!(
            SlotId::new(with_nul()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::Slot,
            })
        );
        assert_eq!(
            RawSessionId::new_parent("\0".to_owned()),
            Err(EnvelopeError::InvalidIdentifier {
                what: EntryField::ParentSession,
            })
        );
    }

    #[test]
    fn an_identifier_keeps_its_text_and_other_control_bytes() {
        let id = SlotId::new("line:7\n\u{1}é".to_owned()).unwrap();
        assert_eq!(id.as_str(), "line:7\n\u{1}é");
    }

    #[test]
    fn debug_of_an_identifier_shows_its_length_only() {
        assert_eq!(
            format!(
                "{:?}",
                RawSessionId::new("secret-session".to_owned()).unwrap()
            ),
            "RawSessionId(14 bytes)"
        );
        assert_eq!(
            format!("{:?}", RawStreamId::new("main".to_owned()).unwrap()),
            "RawStreamId(4 bytes)"
        );
        assert_eq!(
            format!("{:?}", SlotId::new("line:7".to_owned()).unwrap()),
            "SlotId(6 bytes)"
        );
    }

    #[test]
    fn debug_of_a_header_shows_no_value() {
        let shown = format!("{:?}", header());
        assert_eq!(
            shown,
            "EntryHeader { source: ClaudeCode, session: RawSessionId(36 bytes), \
             stream: RawStreamId(4 bytes), parent_session: absent, slot: SlotId(6 bytes), \
             host: 6 bytes, profile: present, workspace_hint: present, \
             source_updated_at: present }"
        );
        for value in ["host-1", "personal", "/work/demo/project", "line:7", "main"] {
            assert!(!shown.contains(value), "{value}");
        }
        assert!(!shown.contains(super::fixtures::SESSION));
        assert!(!format!("{:#?}", header()).contains("host-1"));
    }

    #[test]
    fn debug_of_a_raw_and_an_opened_entry_shows_no_raw_byte_and_no_header_value() {
        let raw_entry = entry();
        let opened = OpenedEntry {
            header: raw_entry.header.clone(),
            raw: raw_entry.raw.clone(),
            source_version: raw_entry.source_version.clone(),
            seq: raw_entry.seq,
            event_time: raw_entry.event_time,
            observed_at: raw_entry.observed_at,
        };
        for (shown, name) in [
            (format!("{raw_entry:?}"), "RawEntry"),
            (format!("{opened:?}"), "OpenedEntry"),
            (format!("{raw_entry:#?}"), "RawEntry"),
            (format!("{opened:#?}"), "OpenedEntry"),
        ] {
            assert!(shown.starts_with(name), "{shown}");
            assert!(shown.contains("raw: 21 bytes"), "{shown}");
            assert!(shown.contains("source_version: present"), "{shown}");
            for value in ["type", "user", "host-1", "personal", "2.0.1", "line:7"] {
                assert!(!shown.contains(value), "{value} in {shown}");
            }
        }
    }
}
