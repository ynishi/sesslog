//! The serde types of the format and the mappers between them and the domain.
//!
//! They are private to the stream module: the domain derives no serde, and a
//! DTO is how a line is written and read, nothing more. The Rust field names
//! are the wire names, so each name is written once, here, and an error names
//! a field by the identifier of the DTO's field.

use std::fmt;

use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::app::StoredEntry;
use crate::domain::{
    DomainError, Entry, EntryId, EntryParts, Host, IngestSeq, Profile, Raw, SchemaVersion,
    Sequence, SessionId, SlotId, Source, SourceVersion, StreamId, Timestamp, ValueKind, VaultId,
    WorkspaceHint,
};

use super::{FieldError, base64url, rfc3339};

/// The header line: the format version and the vault.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeaderDto<'a> {
    pub(super) sesslog_stream: u64,
    pub(super) vault_id: &'a str,
}

/// The footer line: the format version again and the number of records.
#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub(super) struct FooterDto {
    pub(super) sesslog_stream_end: u64,
    pub(super) count: u64,
}

/// What the first pass over a header looks at: the version key only, every
/// other key skipped, so that a header of another version that added a key is
/// still told as another version.
#[derive(Deserialize)]
pub(super) struct HeaderProbe {
    pub(super) sesslog_stream: Option<u64>,
}

/// What the first pass over a line looks at: the footer's key only, every
/// other key and value skipped without being held.
#[derive(Deserialize)]
pub(super) struct LineProbe {
    pub(super) sesslog_stream_end: Option<u64>,
}

/// Binary bytes written as base64url, straight into the writer that serialises
/// them: no text of the bytes is built in memory.
struct Binary<'a>(&'a [u8]);

impl Serialize for Binary<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&base64url::display(self.0))
    }
}

/// A record line as it is written. Built only by [`RecordOut::stored`] and
/// [`RecordOut::unnumbered`], which are the two forms of a record.
///
/// The raw bytes are in `raw` when they are valid UTF-8 and in `raw_b64`
/// otherwise, and the key that is not used is not written.
#[derive(Serialize)]
pub(super) struct RecordOut<'a> {
    entry_id: String,
    schema_ver: u16,
    source: &'static str,
    source_version: Option<&'a str>,
    host: &'a str,
    profile: Option<&'a str>,
    session: &'a str,
    parent_session: Option<&'a str>,
    stream: &'a str,
    slot: &'a str,
    seq: i64,
    workspace_hint: Option<&'a str>,
    source_updated_at: Option<String>,
    event_time: Option<String>,
    observed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_b64: Option<Binary<'a>>,
    ingest_seq: Option<i64>,
    ingested_at: Option<String>,
}

impl<'a> RecordOut<'a> {
    /// The record of an entry a store has numbered: its ingest sequence and
    /// time of ingest are written.
    pub(super) fn stored(stored: &'a StoredEntry) -> Self {
        Self::of(
            stored.entry(),
            Some(stored.ingest_seq().get()),
            Some(rfc3339::format(stored.ingested_at())),
        )
    }

    /// The record of an entry no store has numbered: the two ingest keys are
    /// written as `null`.
    pub(super) fn unnumbered(entry: &'a Entry) -> Self {
        Self::of(entry, None, None)
    }

    /// The record of `entry`; the two ingest values are given by the two
    /// constructors above, which are its only callers.
    fn of(entry: &'a Entry, ingest_seq: Option<i64>, ingested_at: Option<String>) -> Self {
        let text = entry.raw().as_text();
        Self {
            entry_id: base64url::encode(entry.entry_id().as_array()),
            schema_ver: entry.schema_version().code(),
            source: entry.source().as_str(),
            source_version: entry.source_version().map(SourceVersion::as_str),
            host: entry.host().as_str(),
            profile: entry.profile().map(Profile::as_str),
            session: entry.session().as_str(),
            parent_session: entry.parent_session().map(SessionId::as_str),
            stream: entry.stream().as_str(),
            slot: entry.slot().as_str(),
            seq: entry.seq().get(),
            workspace_hint: entry.workspace_hint().map(WorkspaceHint::as_str),
            source_updated_at: entry.source_updated_at().map(rfc3339::format),
            event_time: entry.event_time().map(rfc3339::format),
            observed_at: rfc3339::format(entry.observed_at()),
            raw: text,
            raw_b64: match text {
                Some(_) => None,
                None => Some(Binary(entry.raw().as_bytes())),
            },
            ingest_seq,
            ingested_at,
        }
    }
}

/// A record line as it is read. Strings that are base64, times, a source or an
/// entry identifier are borrowed from the line, so one with a JSON escape is
/// refused; a label, a source version and the raw text may hold escapes and are
/// owned. Every key of an entry is required but the two raw forms, and a missing
/// value is `null`; of the two raw keys one is present and the other absent,
/// which the mapper decides, and a `null` in either is refused as a wrong JSON
/// type. The two ingest keys may be absent and hold anything, and are taken or
/// ignored by the reader's entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordIn<'a> {
    entry_id: &'a str,
    schema_ver: i64,
    source: &'a str,
    #[serde(deserialize_with = "required")]
    source_version: Option<String>,
    host: String,
    #[serde(deserialize_with = "required")]
    profile: Option<String>,
    session: String,
    #[serde(deserialize_with = "required")]
    parent_session: Option<String>,
    stream: String,
    slot: String,
    seq: i64,
    #[serde(deserialize_with = "required")]
    workspace_hint: Option<String>,
    #[serde(borrow, deserialize_with = "required")]
    source_updated_at: Option<&'a str>,
    #[serde(borrow, deserialize_with = "required")]
    event_time: Option<&'a str>,
    observed_at: &'a str,
    #[serde(default, deserialize_with = "present")]
    raw: Option<String>,
    #[serde(default, borrow, deserialize_with = "present")]
    raw_b64: Option<&'a str>,
    // The two ingest keys are the numbering of the store a stream was written
    // from. They are known, so they are not refused as unknown keys. Whatever
    // they hold is accepted here, so that `StreamReader::next_record` ignores
    // them and the store that takes a record numbers it itself; only
    // `StreamReader::next_stored` takes them, through `stored_in`. A `null` and
    // an absent key are both `None`.
    ingest_seq: Option<Ingest>,
    ingested_at: Option<Ingest>,
}

/// What an ingest key of a record holds, for the one reader that takes it.
///
/// Any JSON value is accepted when read, and the mapper refuses what is not a
/// number or a text: a value of another JSON type, or a number that is no
/// `i64`, is [`Ingest::Other`].
pub(super) enum Ingest {
    Int(i64),
    Text(String),
    Other,
}

impl<'de> Deserialize<'de> for Ingest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visit;

        impl<'de> Visitor<'de> for Visit {
            type Value = Ingest;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Ingest, E> {
                Ok(Ingest::Int(value))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Ingest, E> {
                Ok(i64::try_from(value).map_or(Ingest::Other, Ingest::Int))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Ingest, E> {
                Ok(Ingest::Text(value.to_owned()))
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Ingest, E> {
                Ok(Ingest::Other)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Ingest, E> {
                Ok(Ingest::Other)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Ingest, E> {
                Ok(Ingest::Other)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Ingest, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Ingest::Other)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Ingest, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Ingest::Other)
            }
        }

        deserializer.deserialize_any(Visit)
    }
}

/// A value that must be present and may be `null`: a missing key is an error,
/// where serde would otherwise read it as `None`.
fn required<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// A value that may be absent but is not `null` when it is there: the key is
/// optional (`#[serde(default)]`), and a `null` is the wrong JSON type.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Reads one DTO field through a conversion, and names the field by its
/// identifier if the conversion fails. The one place a field name is written
/// for an error.
macro_rules! field {
    ($dto:ident, $field:ident, $convert:expr) => {
        ($convert)($dto.$field).map_err(|cause| (stringify!($field), cause))
    };
}

/// The bytes of a base64url text as the fixed-length identifier `T`, whose
/// length its own type checks.
fn read_fixed<T>(text: &str) -> Result<T, FieldError>
where
    T: for<'b> TryFrom<&'b [u8], Error = DomainError>,
{
    let bytes = base64url::decode(text)?;
    <T as TryFrom<&[u8]>>::try_from(bytes.as_slice()).map_err(FieldError::from)
}

fn read_vault_id(text: &str) -> Result<VaultId, FieldError> {
    text.parse::<VaultId>().map_err(FieldError::from)
}

fn read_schema_version(code: i64) -> Result<SchemaVersion, FieldError> {
    SchemaVersion::from_code(code).map_err(FieldError::from)
}

fn read_source(name: &str) -> Result<Source, FieldError> {
    name.parse::<Source>().map_err(FieldError::from)
}

fn read_source_version(text: Option<String>) -> Result<Option<SourceVersion>, FieldError> {
    text.map(SourceVersion::new)
        .transpose()
        .map_err(FieldError::from)
}

/// A text label, by the constructor of its own type.
fn read_label<T>(text: String) -> Result<T, FieldError>
where
    T: TryFrom<String, Error = DomainError>,
{
    <T as TryFrom<String>>::try_from(text).map_err(FieldError::from)
}

/// An optional text label: `null` is none, and a text is a label or refused.
fn read_optional_label<T>(text: Option<String>) -> Result<Option<T>, FieldError>
where
    T: TryFrom<String, Error = DomainError>,
{
    text.map(read_label::<T>).transpose()
}

fn read_optional_time(text: Option<&str>) -> Result<Option<Timestamp>, FieldError> {
    text.map(rfc3339::parse).transpose()
}

/// The raw bytes of a record, from the one of the two keys that carries them.
///
/// `raw` holds bytes that are valid UTF-8, and `raw_b64` holds any other bytes
/// as base64url; a record with both, with neither, or with `raw_b64` for bytes
/// that `raw` could have held is refused, so the bytes have one text. The key
/// named in the refusal is the one that failed.
fn read_raw(raw: Option<String>, raw_b64: Option<&str>) -> Result<Raw, (&'static str, FieldError)> {
    match (raw, raw_b64) {
        (Some(text), None) => Raw::new(text.into_bytes()).map_err(|e| ("raw", FieldError::from(e))),
        (None, Some(text)) => {
            let bytes = base64url::decode(text).map_err(|e| ("raw_b64", e))?;
            if std::str::from_utf8(&bytes).is_ok() {
                return Err(("raw_b64", FieldError::RawForm));
            }
            Raw::new(bytes).map_err(|e| ("raw_b64", FieldError::from(e)))
        }
        (Some(_), Some(_)) | (None, None) => Err(("raw", FieldError::RawForm)),
    }
}

/// The vault of a header, or the key and the reason it was refused.
pub(super) fn vault(header: &HeaderDto<'_>) -> Result<VaultId, (&'static str, FieldError)> {
    field!(header, vault_id, read_vault_id)
}

/// Why a record is not a stored one.
pub(super) enum Refused {
    /// An ingest key is absent or `null`.
    Missing(&'static str),
    /// A value breaks the rule of its field.
    Field(&'static str, FieldError),
}

impl From<(&'static str, FieldError)> for Refused {
    fn from((field, cause): (&'static str, FieldError)) -> Self {
        Self::Field(field, cause)
    }
}

/// The ingest sequence of an ingest key, or the reason it is refused.
fn read_ingest_seq(value: Ingest) -> Result<IngestSeq, FieldError> {
    match value {
        Ingest::Int(number) => IngestSeq::new(number).map_err(FieldError::from),
        Ingest::Text(_) | Ingest::Other => Err(FieldError::Domain(DomainError::Malformed {
            what: ValueKind::IngestSeq,
            input: "not a JSON integer".to_owned(),
        })),
    }
}

/// The time of ingest of an ingest key, or the reason it is refused.
fn read_ingested_at(value: Ingest) -> Result<Timestamp, FieldError> {
    match value {
        Ingest::Text(text) => rfc3339::parse(&text),
        Ingest::Int(_) | Ingest::Other => Err(FieldError::Time),
    }
}

/// The stored entry of a record: its entry, then its two ingest keys, each
/// required and not `null`. The first refusal in line order is the answer.
pub(super) fn stored_in(mut dto: RecordIn<'_>) -> Result<StoredEntry, Refused> {
    let ingest_seq = dto.ingest_seq.take();
    let ingested_at = dto.ingested_at.take();
    let entry = record_in(dto)?;
    let ingest_seq = ingest_seq.ok_or(Refused::Missing("ingest_seq"))?;
    let ingest_seq = read_ingest_seq(ingest_seq).map_err(|cause| ("ingest_seq", cause))?;
    let ingested_at = ingested_at.ok_or(Refused::Missing("ingested_at"))?;
    let ingested_at = read_ingested_at(ingested_at).map_err(|cause| ("ingested_at", cause))?;
    Ok(StoredEntry::new(entry, ingest_seq, ingested_at))
}

/// The entry of a record, or the key of the first field in line order that
/// was refused and the reason.
///
/// The `entry_id` is read as a 32-byte identifier first, and compared last: the
/// entry computes its own identifier from the fields it was built from, and a
/// record whose `entry_id` is another is refused with
/// [`FieldError::EntryIdMismatch`].
pub(super) fn record_in(dto: RecordIn<'_>) -> Result<Entry, (&'static str, FieldError)> {
    let claimed = field!(dto, entry_id, read_fixed::<EntryId>)?;
    let schema_version = field!(dto, schema_ver, read_schema_version)?;
    let source = field!(dto, source, read_source)?;
    let source_version = field!(dto, source_version, read_source_version)?;
    let host = field!(dto, host, read_label::<Host>)?;
    let profile = field!(dto, profile, read_optional_label::<Profile>)?;
    let session = field!(dto, session, read_label::<SessionId>)?;
    let parent_session = field!(dto, parent_session, read_optional_label::<SessionId>)?;
    let stream = field!(dto, stream, read_label::<StreamId>)?;
    let slot = field!(dto, slot, read_label::<SlotId>)?;
    let workspace_hint = field!(dto, workspace_hint, read_optional_label::<WorkspaceHint>)?;
    let source_updated_at = field!(dto, source_updated_at, read_optional_time)?;
    let event_time = field!(dto, event_time, read_optional_time)?;
    let observed_at = field!(dto, observed_at, rfc3339::parse)?;
    let raw = read_raw(dto.raw, dto.raw_b64)?;
    let entry = Entry::new(EntryParts {
        schema_version,
        source,
        source_version,
        host,
        profile,
        session,
        parent_session,
        stream,
        slot,
        seq: Sequence::new(dto.seq),
        workspace_hint,
        source_updated_at,
        event_time,
        observed_at,
        raw,
    });
    if entry.entry_id() != claimed {
        return Err(("entry_id", FieldError::EntryIdMismatch));
    }
    Ok(entry)
}
