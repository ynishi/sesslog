//! The serde types of the format and the mappers between them and the domain.
//!
//! They are private to the stream module: the domain derives no serde, and a
//! DTO is how a line is written and read, nothing more. The Rust field names
//! are the wire names, so each name is written once, here, and an error names
//! a field by the identifier of the DTO's field.

use std::borrow::Cow;

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::app::StoredEntry;
use crate::domain::{
    Cipher, Ciphertext, Codec, DomainError, EntryId, Envelope, EnvelopeParts, KeyGeneration, Nonce,
    RawSize, SchemaVersion, Sequence, SessionKey, SlotKey, Source, SourceVersion, StreamKey,
    Timestamp, VaultId,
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
#[derive(Serialize)]
pub(super) struct RecordOut<'a> {
    entry_id: String,
    schema_ver: u16,
    source: &'static str,
    source_version: Option<&'a str>,
    session_key: String,
    stream_key: String,
    slot_key: String,
    seq: i64,
    event_time: Option<String>,
    observed_at: String,
    codec: u16,
    cipher: u16,
    key_id: String,
    nonce: String,
    raw_size: i64,
    ciphertext: Binary<'a>,
    ingest_seq: Option<i64>,
    ingested_at: Option<String>,
}

impl<'a> RecordOut<'a> {
    /// The record of an entry a store has numbered: its ingest sequence and
    /// time of ingest are written.
    pub(super) fn stored(entry: &'a StoredEntry) -> Self {
        Self::of(
            entry.envelope(),
            Some(entry.ingest_seq().get()),
            Some(rfc3339::format(entry.ingested_at())),
        )
    }

    /// The record of an envelope no store has numbered: the two ingest keys are
    /// written as `null`.
    pub(super) fn unnumbered(envelope: &'a Envelope) -> Self {
        Self::of(envelope, None, None)
    }

    /// The record of `envelope`; the two ingest values are given by the two
    /// constructors above, which are its only callers.
    fn of(envelope: &'a Envelope, ingest_seq: Option<i64>, ingested_at: Option<String>) -> Self {
        Self {
            entry_id: base64url::encode(envelope.entry_id().as_array()),
            schema_ver: envelope.schema_version().code(),
            source: envelope.source().as_str(),
            source_version: envelope.source_version().map(SourceVersion::as_str),
            session_key: base64url::encode(envelope.session_key().as_array()),
            stream_key: base64url::encode(envelope.stream_key().as_array()),
            slot_key: base64url::encode(envelope.slot_key().as_array()),
            seq: envelope.seq().get(),
            event_time: envelope.event_time().map(rfc3339::format),
            observed_at: rfc3339::format(envelope.observed_at()),
            codec: envelope.codec().code(),
            cipher: envelope.cipher().code(),
            key_id: envelope.key_generation().to_string(),
            nonce: base64url::encode(envelope.nonce().as_array()),
            raw_size: i64::from(envelope.raw_size()),
            ciphertext: Binary(envelope.ciphertext().as_bytes()),
            ingest_seq,
            ingested_at,
        }
    }
}

/// A record line as it is read. Strings that are base64, times, a source or a
/// key id are borrowed from the line, so one with a JSON escape is refused.
/// Every envelope key is required, and a missing value is `null`; the two
/// ingest keys are ignored whatever they hold and may be absent.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordIn<'a> {
    entry_id: &'a str,
    schema_ver: i64,
    source: &'a str,
    #[serde(borrow, deserialize_with = "required_text")]
    source_version: Option<Cow<'a, str>>,
    session_key: &'a str,
    stream_key: &'a str,
    slot_key: &'a str,
    seq: i64,
    #[serde(borrow, deserialize_with = "required")]
    event_time: Option<&'a str>,
    observed_at: &'a str,
    codec: i64,
    cipher: i64,
    key_id: &'a str,
    nonce: &'a str,
    raw_size: i64,
    ciphertext: &'a str,
    // The two ingest keys are the numbering of the store a stream was written
    // from. They are known, so they are not refused as unknown keys, and
    // skipped, so they are never taken: the store that takes a record numbers
    // it itself.
    #[allow(dead_code)]
    ingest_seq: Option<IgnoredAny>,
    #[allow(dead_code)]
    ingested_at: Option<IgnoredAny>,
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

/// [`required`] for a text that may hold JSON escapes: it is borrowed from the
/// line when it holds none, and owned when it does.
fn required_text<'de, D>(deserializer: D) -> Result<Option<Cow<'de, str>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

    Option::<Text<'de>>::deserialize(deserializer).map(|text| text.map(|Text(text)| text))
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

fn read_source_version(text: Option<Cow<'_, str>>) -> Result<Option<SourceVersion>, FieldError> {
    text.map(|text| SourceVersion::new(text.into_owned()))
        .transpose()
        .map_err(FieldError::from)
}

fn read_optional_time(text: Option<&str>) -> Result<Option<Timestamp>, FieldError> {
    text.map(rfc3339::parse).transpose()
}

fn read_codec(code: i64) -> Result<Codec, FieldError> {
    Codec::from_code(code).map_err(FieldError::from)
}

fn read_cipher(code: i64) -> Result<Cipher, FieldError> {
    Cipher::from_code(code).map_err(FieldError::from)
}

fn read_key_generation(label: &str) -> Result<KeyGeneration, FieldError> {
    label.parse::<KeyGeneration>().map_err(FieldError::from)
}

fn read_raw_size(size: i64) -> Result<RawSize, FieldError> {
    RawSize::try_from(size).map_err(FieldError::from)
}

/// The vault of a header, or the key and the reason it was refused.
pub(super) fn vault(header: &HeaderDto<'_>) -> Result<VaultId, (&'static str, FieldError)> {
    field!(header, vault_id, read_vault_id)
}

/// The envelope of a record, or the key of the first field in line order that
/// was refused and the reason.
pub(super) fn record_in(dto: RecordIn<'_>) -> Result<Envelope, (&'static str, FieldError)> {
    let entry_id = field!(dto, entry_id, read_fixed::<EntryId>)?;
    let schema_version = field!(dto, schema_ver, read_schema_version)?;
    let source = field!(dto, source, read_source)?;
    let source_version = field!(dto, source_version, read_source_version)?;
    let session_key = field!(dto, session_key, read_fixed::<SessionKey>)?;
    let stream_key = field!(dto, stream_key, read_fixed::<StreamKey>)?;
    let slot_key = field!(dto, slot_key, read_fixed::<SlotKey>)?;
    let event_time = field!(dto, event_time, read_optional_time)?;
    let observed_at = field!(dto, observed_at, rfc3339::parse)?;
    let codec = field!(dto, codec, read_codec)?;
    let cipher = field!(dto, cipher, read_cipher)?;
    let key_generation = field!(dto, key_id, read_key_generation)?;
    let nonce = field!(dto, nonce, read_fixed::<Nonce>)?;
    let raw_size = field!(dto, raw_size, read_raw_size)?;
    let ciphertext = field!(dto, ciphertext, base64url::decode)?;
    Ok(Envelope::new(EnvelopeParts {
        entry_id,
        schema_version,
        source,
        source_version,
        session_key,
        stream_key,
        slot_key,
        seq: Sequence::new(dto.seq),
        event_time,
        observed_at,
        codec,
        cipher,
        key_generation,
        nonce,
        raw_size,
        ciphertext: Ciphertext::new(ciphertext),
    }))
}
