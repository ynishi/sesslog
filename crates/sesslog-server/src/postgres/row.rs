//! The boundary between the domain and the database, in both directions.
//!
//! Nothing else in the store decides how a domain value becomes a column or a
//! bound parameter, or how a column becomes a domain value.
//!
//! # Flow
//!
//! ```text
//! write:  Entry ──> BatchColumns (one Vec per column, the raw bytes in the
//!                   columns `raw` and `raw_bytes`, see below) ──> bound arrays
//!
//! read:   database row ──> EntryRow (primitives, as the schema fixes them)
//!                              │  domain constructors, one per value; the raw
//!                              │  bytes from `raw_bytes`, else from `raw`; the
//!                              │  entry identifier computed again and compared
//!                              ▼
//!                        StoredEntry   or   StoreError::Corrupt
//!
//! scan:   SessionScan, RangeFilter, SearchQuery, cursors, limit ──> bound values
//!         (SessionBinds, RangeBinds, SearchBinds, ...)
//!
//! error:  sqlx::Error ──> store_error ──> StoreError
//! ```
//!
//! # The raw bytes in two columns
//!
//! The text a search reads is the column `raw`, a `text`; the exact bytes are
//! kept beside it only when `raw` is not them ([`raw_columns`]):
//!
//! | the raw bytes | `raw` | `raw_bytes` |
//! |---|---|---|
//! | valid UTF-8, no NUL | the text | `NULL` |
//! | anything else | [`Raw::search_text`] (lossy reading, NUL characters removed) | the exact bytes |
//!
//! The reads select `CASE WHEN raw_bytes IS NULL THEN raw END AS raw`, so a row
//! that has its exact bytes does not carry its search text as well. A row is read
//! back as `raw_bytes` when it is not `NULL`, else as the bytes of `raw`: byte
//! for byte what was put. A row with neither is corrupt. The identifier of the
//! entry is then computed again and compared with the stored one, so a row whose
//! columns were changed after it was written is [`StoreError::Corrupt`], not an
//! entry.
//!
//! # Invariants
//!
//! - A row is read as the primitives the schema fixes (`Vec<u8>`, `i16`, `i32`,
//!   `i64`, `String`, options of them, and times), every one `NOT NULL` where
//!   the domain needs a value. Every judgement of meaning (a length, a code, a
//!   name, a range, an identifier) is made by the domain's constructors, so a
//!   stored value that is no domain value is [`StoreError::Corrupt`] and never a
//!   panic.
//! - A time is a `timestamptz`, exchanged in sqlx's binary form as microseconds
//!   since the year 2000, so neither a zone nor a rounding comes between the
//!   database and the domain. Every time of the domain fits the range of the
//!   `time` crate's `OffsetDateTime` (years -9999 to 9999).
//! - A `CHECK` on each time column keeps it within the domain's range (see the
//!   migration), so no row this store reads holds `infinity` or a year the
//!   decoder cannot hold. A database not made by these migrations may; sqlx
//!   then fails to decode the row, which is [`StoreError::Backend`]. A time the
//!   decoder holds and the domain does not is refused by [`from_db_time`] as a
//!   corrupt value.
//! - The text of a search is escaped for `ILIKE` ([`like_escape`]): a `%`, `_` or
//!   `\` in it matches itself.
//!
//! # Errors
//!
//! The errors a caller sees, and what to do about each, are in the documentation
//! of [`PgStore`](crate::PgStore). What this module decides is which database
//! error is which:
//!
//! - SQLSTATE `2200H` (the sequence reached its limit) is
//!   [`StoreError::SequenceExhausted`].
//! - A stored value that is no domain value, and an entry whose identifier is not
//!   the one it was stored under, is [`StoreError::Corrupt`] (the identifier as
//!   [`DomainError::Mismatch`] of kind [`ValueKind::EntryId`]).
//! - Every other database error, and an answer that breaks a rule of the port,
//!   is [`StoreError::Backend`].

use std::num::NonZeroU32;

use serde_json::{Map, Value, json};
use sesslog_core::app::{RangeFilter, SearchQuery, SessionScan, StoreError, StoredEntry};
use sesslog_core::domain::{
    DomainError, Entry, EntryId, EntryParts, Host, IngestSeq, Placed, Position, Profile,
    RangeCursor, Raw, SchemaVersion, SearchCursor, Sequence, SessionClues, SessionCursor,
    SessionFacts, SessionFactsParts, SessionId, SlotId, Source, SourceVersion, StreamId, TagFilter,
    TagName, TagValue, Tags, TimeCursor, Timestamp, ValueKind, VaultId, WorkspaceHint,
};
use sesslog_core::infra::derive;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::sessions::SessionHead;

/// The SQLSTATE of a sequence that reached its limit.
const SEQUENCE_LIMIT_EXCEEDED: &str = "2200H";

/// A fault of the store itself: a value it cannot send, or an answer that
/// breaks a rule of the port.
pub(super) fn fault(message: String) -> StoreError {
    StoreError::Backend(message.into())
}

/// The SQLSTATE of a statement cancelled, which a statement timeout is.
const QUERY_CANCELED: &str = "57014";

/// The port's error for a database error.
pub(super) fn store_error(error: sqlx::Error) -> StoreError {
    let code = error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned());
    match code.as_deref() {
        Some(SEQUENCE_LIMIT_EXCEEDED) => StoreError::SequenceExhausted,
        Some(QUERY_CANCELED) => StoreError::TimedOut,
        _ => StoreError::Backend(Box::new(error)),
    }
}

/// The database's time for a time of the domain. Every time of the domain fits
/// `OffsetDateTime`; a time that did not would be a fault of the store, never a
/// panic.
pub(crate) fn to_db_time(time: Timestamp) -> Result<OffsetDateTime, StoreError> {
    let nanos = i128::from(time.unix_micros()) * 1_000;
    OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|error| {
        fault(format!(
            "cannot send the time {time:?}: OffsetDateTime does not hold it ({error})"
        ))
    })
}

/// The domain's time for a time the database holds, which has whole
/// microseconds. A time outside the domain's range is refused by
/// [`Timestamp::from_unix_micros`]; the arithmetic saturates, so a time too far
/// for an `i64` of microseconds is refused the same way.
pub(crate) fn from_db_time(time: OffsetDateTime) -> Result<Timestamp, DomainError> {
    let micros = time
        .unix_timestamp()
        .saturating_mul(1_000_000)
        .saturating_add(i64::from(time.microsecond()));
    Timestamp::from_unix_micros(micros)
}

/// The identifier of a vault as the database's `uuid`.
pub(crate) fn vault_uuid(vault: VaultId) -> Uuid {
    Uuid::from_bytes(*vault.as_array())
}

/// The parameter of an entry identifier.
pub(super) fn entry_id_bind(entry_id: EntryId) -> [u8; EntryId::LEN] {
    *entry_id.as_array()
}

/// The vault a `uuid` of the database names.
pub(crate) fn vault_of(uuid: Uuid) -> VaultId {
    VaultId::from_array(*uuid.as_bytes())
}

/// The number of rows a scan reads for a page of `limit`: one more, so that the
/// page knows whether another follows.
pub(super) fn fetch_limit(limit: NonZeroU32) -> i64 {
    i64::from(limit.get()) + 1
}

/// The stored number of a code of the domain, which is a `u16` in the domain and
/// a `smallint` in the database.
fn db_code(code: u16) -> Result<i16, StoreError> {
    i16::try_from(code).map_err(|_| {
        fault(format!(
            "cannot send the code {code}: a smallint holds less"
        ))
    })
}

/// What a session scan binds, apart from the vault and the cursor.
pub(super) struct SessionBinds {
    pub(super) source: &'static str,
    pub(super) session: String,
    pub(super) stream: Option<String>,
}

/// The parameters of a session scan.
pub(super) fn session_binds(scan: &SessionScan) -> SessionBinds {
    SessionBinds {
        source: scan.source.as_str(),
        session: scan.session.as_str().to_owned(),
        stream: scan
            .stream
            .as_ref()
            .map(|stream| stream.as_str().to_owned()),
    }
}

/// A session cursor as the three values the row comparison of a session scan
/// takes, in the order of the cursor.
pub(super) struct CursorBinds {
    pub(super) stream: String,
    pub(super) seq: i64,
    pub(super) ingest_seq: i64,
}

/// The parameters of a session cursor.
pub(super) fn cursor_binds(cursor: &SessionCursor) -> CursorBinds {
    CursorBinds {
        stream: cursor.stream().as_str().to_owned(),
        seq: cursor.seq().get(),
        ingest_seq: cursor.ingest_seq().get(),
    }
}

/// What a range scan binds, apart from the vault and the cursor.
pub(super) struct RangeBinds {
    pub(super) source: Option<&'static str>,
    pub(super) since: Option<OffsetDateTime>,
    pub(super) until: Option<OffsetDateTime>,
}

/// The parameters of a range scan's filter.
pub(super) fn range_binds(filter: &RangeFilter) -> Result<RangeBinds, StoreError> {
    Ok(RangeBinds {
        source: filter.source().map(Source::as_str),
        since: filter.since().map(to_db_time).transpose()?,
        until: filter.until().map(to_db_time).transpose()?,
    })
}

/// The parameter of a range cursor.
pub(super) fn range_after(cursor: RangeCursor) -> i64 {
    cursor.ingest_seq().get()
}

/// The parameter of a search cursor: the ingest sequence the entries read are
/// below.
pub(super) fn search_before(cursor: SearchCursor) -> i64 {
    cursor.ingest_seq().get()
}

/// The text of a search with the characters `ILIKE` reads as its own made plain:
/// `\`, `%` and `_` each get a backslash before them, so the text matches
/// itself and nothing more. The backslash is `ILIKE`'s default escape.
pub(super) fn like_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// What a search binds, apart from the vault and the cursor.
pub(super) struct SearchBinds {
    pub(super) text: String,
    pub(super) source: Option<&'static str>,
    pub(super) host: Option<String>,
    pub(super) profile: Option<String>,
    pub(super) session: Option<String>,
    pub(super) since: Option<OffsetDateTime>,
    pub(super) until: Option<OffsetDateTime>,
    pub(super) tag_names: Vec<String>,
    pub(super) tag_values: Vec<String>,
    pub(super) session_tag_names: Vec<String>,
    pub(super) session_tag_values: Vec<String>,
}

/// The names and the values of a tag filter's pairs, as the two arrays a
/// statement binds: empty for the filter that passes everything.
fn tag_filter_binds(filter: &TagFilter) -> (Vec<String>, Vec<String>) {
    filter
        .pairs()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_str().to_owned()))
        .unzip()
}

/// The parameters of a search: the escaped text (empty for a search without
/// one, which matches every row), the filter, and the two tag filters.
pub(super) fn search_binds(query: &SearchQuery) -> Result<SearchBinds, StoreError> {
    let filter = query.filter();
    let (tag_names, tag_values) = tag_filter_binds(query.tags());
    let (session_tag_names, session_tag_values) = tag_filter_binds(query.session_tags());
    Ok(SearchBinds {
        text: query
            .text()
            .map_or_else(String::new, |text| like_escape(text.as_str())),
        source: filter.source().map(Source::as_str),
        host: filter.host().map(|host| host.as_str().to_owned()),
        profile: filter.profile().map(|profile| profile.as_str().to_owned()),
        session: filter.session().map(|session| session.as_str().to_owned()),
        since: filter.since().map(to_db_time).transpose()?,
        until: filter.until().map(to_db_time).transpose()?,
        tag_names,
        tag_values,
        session_tag_names,
        session_tag_values,
    })
}

/// The parameters of a time cursor: the effective time and the ingest sequence
/// the entries read are below.
pub(super) fn time_before(cursor: TimeCursor) -> Result<(OffsetDateTime, i64), StoreError> {
    Ok((to_db_time(cursor.time())?, cursor.ingest_seq().get()))
}

/// The rules this binary derives with, as two arrays of the same length: the
/// sources and the text of their rules. The texts are the current versions that
/// `tags::stale_classes` binds; the sources name the harness of each.
pub(super) fn current_rules() -> (Vec<String>, Vec<String>) {
    Source::ALL
        .into_iter()
        .map(|source| {
            (
                source.as_str().to_owned(),
                derive::rules(source).to_string(),
            )
        })
        .unzip()
}

/// The refusal of tags or facts that are not in the form this store writes.
fn malformed(what: ValueKind, input: &str) -> DomainError {
    DomainError::Malformed {
        what,
        input: input.to_owned(),
    }
}

/// The tags as the text of the JSON object a row holds: each name a key, its
/// values an array of texts in their order.
pub(super) fn tags_json(tags: &Tags) -> String {
    let object: Map<String, Value> = tags
        .iter()
        .map(|(name, values)| {
            let values = values
                .iter()
                .map(|value| Value::String(value.as_str().to_owned()))
                .collect();
            (name.as_str().to_owned(), Value::Array(values))
        })
        .collect();
    Value::Object(object).to_string()
}

/// The tags a JSON object of a row holds, each name and value checked by its
/// type.
fn tags_of_object(object: &Map<String, Value>) -> Result<Tags, DomainError> {
    let mut tags = Tags::new();
    for (name, values) in object {
        let name = TagName::new(name.as_str())?;
        let values = values
            .as_array()
            .ok_or_else(|| malformed(ValueKind::Tag, "a tag's values that are no array"))?;
        for value in values {
            let value = value
                .as_str()
                .ok_or_else(|| malformed(ValueKind::TagValue, "a tag value that is no text"))?;
            tags.insert(name.clone(), TagValue::new(value)?);
        }
    }
    Ok(tags)
}

/// A placed value as JSON: its time in Unix microseconds, its ingest sequence
/// and its text; null for none.
fn placed_json(placed: Option<&Placed>) -> Value {
    placed.map_or(Value::Null, |placed| {
        json!({
            "time": placed.at.time().unix_micros(),
            "seq": placed.at.ingest_seq().get(),
            "value": placed.value.as_str(),
        })
    })
}

/// The facts of a session as the text of the JSON object a row holds. The
/// number of entries folded is the row's column `folded`, not part of it.
pub(super) fn facts_json(facts: &SessionFacts) -> String {
    let parts = facts.parts();
    json!({
        "harness_title": placed_json(parts.harness_title.as_ref()),
        "first_prompt": placed_json(parts.first_prompt.as_ref()),
        "directory": placed_json(parts.directory.as_ref()),
        "person": parts.person,
        "automation": parts.automation,
        "streams_known": parts.streams_known,
    })
    .to_string()
}

/// The refusal of facts that are not in the form [`facts_json`] writes.
fn bad_facts() -> DomainError {
    malformed(ValueKind::SessionFacts, "the facts of a session")
}

/// A placed value of the facts' JSON.
fn placed_of(value: Option<&Value>) -> Result<Option<Placed>, DomainError> {
    let object = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(object)) => object,
        Some(_) => return Err(bad_facts()),
    };
    let time = object
        .get("time")
        .and_then(Value::as_i64)
        .ok_or_else(bad_facts)?;
    let seq = object
        .get("seq")
        .and_then(Value::as_i64)
        .ok_or_else(bad_facts)?;
    let text = object
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(bad_facts)?;
    Ok(Some(Placed {
        at: Position::new(Timestamp::from_unix_micros(time)?, IngestSeq::new(seq)?),
        value: TagValue::new(text)?,
    }))
}

/// A flag of the facts' JSON.
fn flag_of(object: &Map<String, Value>, key: &str) -> Result<bool, DomainError> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(bad_facts)
}

/// The facts a row holds: its column `folded` and the JSON object of
/// [`facts_json`], each value checked by its type.
pub(super) fn facts_of(folded: i64, text: &str) -> Result<SessionFacts, DomainError> {
    let entries = u64::try_from(folded).map_err(|_| bad_facts())?;
    let value: Value = serde_json::from_str(text).map_err(|_| bad_facts())?;
    let object = value.as_object().ok_or_else(bad_facts)?;
    Ok(SessionFacts::from_parts(SessionFactsParts {
        entries,
        harness_title: placed_of(object.get("harness_title"))?,
        first_prompt: placed_of(object.get("first_prompt"))?,
        directory: placed_of(object.get("directory"))?,
        person: flag_of(object, "person")?,
        automation: flag_of(object, "automation")?,
        streams_known: flag_of(object, "streams_known")?,
    }))
}

/// A count as the `BIGINT` column that holds it.
pub(super) fn count_column(count: u64) -> i64 {
    i64::try_from(count).map_or(i64::MAX, |count| count)
}

/// The number of entries folded into facts, as the row's column holds it.
pub(super) fn folded_column(facts: &SessionFacts) -> i64 {
    count_column(facts.entries())
}

/// The tags of a JSON object a row holds (the form of [`tags_json`]).
pub(super) fn tags_of_json(text: &str) -> Result<Tags, DomainError> {
    let refused = || malformed(ValueKind::Tag, "tags that are no JSON object");
    let value: Value = serde_json::from_str(text).map_err(|_| refused())?;
    tags_of_object(value.as_object().ok_or_else(refused)?)
}

/// The tags of a session the list shows: its single-valued tags (the JSON
/// object of its facts row, or none) and the shown part of its value rows (the
/// JSON object `{"shown": [[name, value], …], "omitted": n}` of the list's
/// statement), merged, with the number of values left out.
pub(super) fn shown_tags_of(single: Option<&str>, shown: &str) -> Result<(Tags, u64), DomainError> {
    let refused = || malformed(ValueKind::Tag, "the shown tags of a session");
    let mut tags = match single {
        Some(text) => tags_of_json(text)?,
        None => Tags::new(),
    };
    let value: Value = serde_json::from_str(shown).map_err(|_| refused())?;
    let pairs = value
        .get("shown")
        .and_then(Value::as_array)
        .ok_or_else(refused)?;
    for pair in pairs {
        let (Some(name), Some(value)) = (
            pair.get(0).and_then(Value::as_str),
            pair.get(1).and_then(Value::as_str),
        ) else {
            return Err(refused());
        };
        tags.insert(TagName::new(name)?, TagValue::new(value)?);
    }
    let omitted = value
        .get("omitted")
        .and_then(Value::as_u64)
        .ok_or_else(refused)?;
    Ok((tags, omitted))
}

/// The two columns the raw bytes of an entry are stored in.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RawColumns {
    /// The text a search reads.
    pub(super) text: String,
    /// The exact bytes, when `text` is not them.
    pub(super) bytes: Option<Vec<u8>>,
}

/// The columns of the raw bytes of an entry, by the table of the module doc. The
/// bytes move into the column that holds them without a copy when they are
/// valid UTF-8 and hold no NUL; any other raw is searched by the core's
/// definition of its text, [`Raw::search_text`].
pub(super) fn raw_columns(raw: Raw) -> RawColumns {
    let plain = raw.as_text().is_some_and(|text| !text.contains('\0'));
    if !plain {
        let text = raw.search_text().into_owned();
        return RawColumns {
            text,
            bytes: Some(raw.into_vec()),
        };
    }
    match String::from_utf8(raw.into_vec()) {
        Ok(text) => RawColumns { text, bytes: None },
        // Cannot happen: the bytes were just read as UTF-8. They are kept
        // exactly, so that nothing would be lost if it did.
        Err(error) => RawColumns {
            text: String::new(),
            bytes: Some(error.into_bytes()),
        },
    }
}

/// What an entry of a batch says about its session, kept beside the columns
/// until the statement says whether the entry was stored and under which
/// ingest sequence.
pub(super) struct EntryClues {
    pub(super) entry_id: EntryId,
    pub(super) source: Source,
    pub(super) session: SessionId,
    pub(super) time: Timestamp,
    pub(super) clues: SessionClues,
}

/// The columns of a batch, one vector for each column of the batch statement,
/// in its order. Each is bound as one array.
///
/// It is made from the entries by value, and each raw entry moves into its
/// column without a copy when it can. Each entry is derived first
/// ([`derive::derive()`]): its rules and its tags are two more columns, and its
/// clues to its session are kept in `clues`, which no statement binds.
pub(super) struct BatchColumns {
    pub(super) derived_rules: Vec<String>,
    pub(super) derived_tags: Vec<String>,
    pub(super) clues: Vec<EntryClues>,
    pub(super) entry_id: Vec<Vec<u8>>,
    pub(super) schema_ver: Vec<i16>,
    pub(super) source: Vec<String>,
    pub(super) source_version: Vec<Option<String>>,
    pub(super) host: Vec<String>,
    pub(super) profile: Vec<Option<String>>,
    pub(super) session: Vec<String>,
    pub(super) parent_session: Vec<Option<String>>,
    pub(super) stream: Vec<String>,
    pub(super) slot: Vec<String>,
    pub(super) seq: Vec<i64>,
    pub(super) workspace_hint: Vec<Option<String>>,
    pub(super) source_updated_at: Vec<Option<OffsetDateTime>>,
    pub(super) event_time: Vec<Option<OffsetDateTime>>,
    pub(super) observed_at: Vec<OffsetDateTime>,
    pub(super) raw: Vec<String>,
    pub(super) raw_bytes: Vec<Option<Vec<u8>>>,
    pub(super) raw_size: Vec<i32>,
}

impl BatchColumns {
    /// The columns of these entries, in their order.
    pub(super) fn from_entries(entries: Vec<Entry>) -> Result<Self, StoreError> {
        let rows = entries.len();
        let mut columns = Self {
            derived_rules: Vec::with_capacity(rows),
            derived_tags: Vec::with_capacity(rows),
            clues: Vec::with_capacity(rows),
            entry_id: Vec::with_capacity(rows),
            schema_ver: Vec::with_capacity(rows),
            source: Vec::with_capacity(rows),
            source_version: Vec::with_capacity(rows),
            host: Vec::with_capacity(rows),
            profile: Vec::with_capacity(rows),
            session: Vec::with_capacity(rows),
            parent_session: Vec::with_capacity(rows),
            stream: Vec::with_capacity(rows),
            slot: Vec::with_capacity(rows),
            seq: Vec::with_capacity(rows),
            workspace_hint: Vec::with_capacity(rows),
            source_updated_at: Vec::with_capacity(rows),
            event_time: Vec::with_capacity(rows),
            observed_at: Vec::with_capacity(rows),
            raw: Vec::with_capacity(rows),
            raw_bytes: Vec::with_capacity(rows),
            raw_size: Vec::with_capacity(rows),
        };
        for entry in entries {
            columns.push(entry)?;
        }
        Ok(columns)
    }

    /// The bytes of the raw column and of the exact-bytes column of the batch.
    pub(super) fn raw_len(&self) -> usize {
        let text: usize = self.raw.iter().map(String::len).sum();
        let bytes: usize = self.raw_bytes.iter().flatten().map(Vec::len).sum();
        text + bytes
    }

    fn push(&mut self, entry: Entry) -> Result<(), StoreError> {
        let entry_id = entry.entry_id();
        let derived = derive::derive(&entry);
        self.derived_rules
            .push(derive::rules(entry.source()).to_string());
        self.derived_tags.push(tags_json(&derived.tags));
        self.clues.push(EntryClues {
            entry_id,
            source: entry.source(),
            session: entry.session().clone(),
            time: entry.effective_time(),
            clues: derived.clues,
        });
        let parts = entry.into_parts();
        self.entry_id.push(entry_id.as_ref().to_vec());
        self.schema_ver.push(db_code(parts.schema_version.code())?);
        self.source.push(parts.source.as_str().to_owned());
        self.source_version.push(
            parts
                .source_version
                .map(|version| version.as_str().to_owned()),
        );
        self.host.push(parts.host.into_string());
        self.profile.push(parts.profile.map(Profile::into_string));
        self.session.push(parts.session.into_string());
        self.parent_session
            .push(parts.parent_session.map(SessionId::into_string));
        self.stream.push(parts.stream.into_string());
        self.slot.push(parts.slot.into_string());
        self.seq.push(parts.seq.get());
        self.workspace_hint
            .push(parts.workspace_hint.map(WorkspaceHint::into_string));
        self.source_updated_at
            .push(parts.source_updated_at.map(to_db_time).transpose()?);
        self.event_time
            .push(parts.event_time.map(to_db_time).transpose()?);
        self.observed_at.push(to_db_time(parts.observed_at)?);
        self.raw_size.push(parts.raw.size().to_i32());
        let raw = raw_columns(parts.raw);
        self.raw.push(raw.text);
        self.raw_bytes.push(raw.bytes);
        Ok(())
    }
}

/// An entry as the database holds it, in the primitives the schema fixes.
///
/// It has no `Debug`: the raw text is not for a log line.
#[derive(sqlx::FromRow)]
pub(super) struct EntryRow {
    vault_id: Uuid,
    entry_id: Vec<u8>,
    schema_ver: i16,
    source: String,
    source_version: Option<String>,
    host: String,
    profile: Option<String>,
    session: String,
    parent_session: Option<String>,
    stream: String,
    slot: String,
    seq: i64,
    workspace_hint: Option<String>,
    source_updated_at: Option<OffsetDateTime>,
    event_time: Option<OffsetDateTime>,
    observed_at: OffsetDateTime,
    /// The text, present only when the row has no exact bytes: the statements
    /// select `CASE WHEN raw_bytes IS NULL THEN raw END`.
    raw: Option<String>,
    raw_bytes: Option<Vec<u8>>,
    ingest_seq: i64,
    ingested_at: OffsetDateTime,
}

impl EntryRow {
    /// The vault the row belongs to.
    pub(super) fn vault(&self) -> VaultId {
        vault_of(self.vault_id)
    }

    /// The stored entry the row holds, or [`StoreError::Corrupt`] when a value
    /// of it is no domain value or the entry is not the one its identifier names.
    pub(super) fn into_stored(self) -> Result<StoredEntry, StoreError> {
        self.into_domain().map_err(StoreError::Corrupt)
    }

    fn into_domain(self) -> Result<StoredEntry, DomainError> {
        let stored_id = EntryId::try_from(self.entry_id.as_slice())?;
        // A row has its exact bytes or its text; with neither there is no entry
        // for the identifier to name.
        let mismatch = DomainError::Mismatch {
            what: ValueKind::EntryId,
        };
        let raw_bytes = match (self.raw_bytes, self.raw) {
            (Some(bytes), _) => bytes,
            (None, Some(text)) => text.into_bytes(),
            (None, None) => return Err(mismatch),
        };
        let entry = Entry::new(EntryParts {
            schema_version: SchemaVersion::from_code(i64::from(self.schema_ver))?,
            source: self.source.parse::<Source>()?,
            source_version: self.source_version.map(SourceVersion::new).transpose()?,
            host: Host::new(self.host)?,
            profile: self.profile.map(Profile::new).transpose()?,
            session: SessionId::new(self.session)?,
            parent_session: self.parent_session.map(SessionId::new).transpose()?,
            stream: StreamId::new(self.stream)?,
            slot: SlotId::new(self.slot)?,
            seq: Sequence::new(self.seq),
            workspace_hint: self.workspace_hint.map(WorkspaceHint::new).transpose()?,
            source_updated_at: self.source_updated_at.map(from_db_time).transpose()?,
            event_time: self.event_time.map(from_db_time).transpose()?,
            observed_at: from_db_time(self.observed_at)?,
            raw: Raw::new(raw_bytes)?,
        });
        if entry.entry_id() != stored_id {
            return Err(mismatch);
        }
        Ok(StoredEntry::new(
            entry,
            IngestSeq::new(self.ingest_seq)?,
            from_db_time(self.ingested_at)?,
        ))
    }
}

/// A row the batch statement returns: an entry it stored now, and the number it
/// gave.
#[derive(sqlx::FromRow)]
pub(super) struct InsertedRow {
    entry_id: Vec<u8>,
    ingest_seq: i64,
}

impl InsertedRow {
    /// The identifier and the ingest sequence, as the plan of a batch takes
    /// them, or [`StoreError::Corrupt`].
    pub(super) fn into_stored(self) -> Result<(EntryId, IngestSeq), StoreError> {
        let entry_id = EntryId::try_from(self.entry_id.as_slice()).map_err(StoreError::Corrupt)?;
        let ingest_seq = IngestSeq::new(self.ingest_seq).map_err(StoreError::Corrupt)?;
        Ok((entry_id, ingest_seq))
    }
}

/// A session head as the database holds it, in the primitives the schema
/// fixes.
#[derive(sqlx::FromRow)]
pub(super) struct HeadRow {
    vault_id: Uuid,
    source: String,
    session: String,
    host: String,
    profile: Option<String>,
    first_event_time: Option<OffsetDateTime>,
    last_event_time: Option<OffsetDateTime>,
    first_ingested_at: OffsetDateTime,
    last_ingested_at: OffsetDateTime,
    entry_count: i64,
    raw_bytes_total: i64,
    last_ingest_seq: i64,
    /// The single-valued tags of the session's facts row, as the text of a
    /// JSON object, or null when it has none.
    single_tags: Option<String>,
    /// The shown part of its value rows and the number left out, as the text
    /// of a JSON object (see `sql::heads_select!`).
    shown_tags: String,
}

/// The derived row of a session's tags, as the merge of a batch reads it. The
/// facts are text, read by [`facts_of`] when the batch merges into them.
#[derive(sqlx::FromRow)]
pub(super) struct FactsRow {
    pub(super) source: String,
    pub(super) session: String,
    pub(super) rules: String,
    pub(super) folded: i64,
    pub(super) subagents: i64,
    pub(super) facts: String,
}

/// A session whose derived tags are to be made again.
#[derive(sqlx::FromRow)]
pub(super) struct StaleSessionRow {
    vault_id: Uuid,
    source: String,
    session: String,
}

impl StaleSessionRow {
    /// The vault, the source and the session, or [`StoreError::Corrupt`].
    pub(super) fn into_parts(self) -> Result<(VaultId, Source, SessionId), StoreError> {
        let source = self.source.parse::<Source>().map_err(StoreError::Corrupt)?;
        let session = SessionId::new(self.session).map_err(StoreError::Corrupt)?;
        Ok((vault_of(self.vault_id), source, session))
    }
}

/// A counter of `session_heads` as the unsigned number it is. The table has no
/// `CHECK` on it, but the batch statement only ever adds to it, so a negative
/// value means the table broke a rule of its own: a fault of the store.
fn counter(name: &str, value: i64) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| fault(format!("session_heads holds a negative {name}: {value}")))
}

impl HeadRow {
    /// The vault the row belongs to.
    pub(super) fn vault(&self) -> VaultId {
        vault_of(self.vault_id)
    }

    /// The head the row holds, or [`StoreError::Corrupt`] when a value of it is
    /// no domain value.
    pub(super) fn into_head(self) -> Result<SessionHead, StoreError> {
        let entry_count = counter("entry_count", self.entry_count)?;
        let raw_bytes_total = counter("raw_bytes_total", self.raw_bytes_total)?;
        self.into_domain(entry_count, raw_bytes_total)
            .map_err(StoreError::Corrupt)
    }

    fn into_domain(
        self,
        entry_count: u64,
        raw_bytes_total: u64,
    ) -> Result<SessionHead, DomainError> {
        let (tags, tags_omitted) = shown_tags_of(self.single_tags.as_deref(), &self.shown_tags)?;
        Ok(SessionHead {
            source: self.source.parse::<Source>()?,
            session: SessionId::new(self.session)?,
            host: Host::new(self.host)?,
            profile: self.profile.map(Profile::new).transpose()?,
            first_event_time: self.first_event_time.map(from_db_time).transpose()?,
            last_event_time: self.last_event_time.map(from_db_time).transpose()?,
            first_ingested_at: from_db_time(self.first_ingested_at)?,
            last_ingested_at: from_db_time(self.last_ingested_at)?,
            entry_count,
            raw_bytes_total,
            last_ingest_seq: IngestSeq::new(self.last_ingest_seq)?,
            tags,
            tags_omitted,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::error::Error as StdError;
    use std::fmt;

    use sqlx::error::{DatabaseError, ErrorKind};

    use super::*;

    impl EntryRow {
        /// The row a database holds for a stored entry of a vault.
        pub(in crate::postgres) fn of(vault: VaultId, entry: &StoredEntry) -> Self {
            let source = entry.entry();
            let raw = raw_columns(source.raw().clone());
            Self {
                vault_id: vault_uuid(vault),
                entry_id: source.entry_id().as_ref().to_vec(),
                schema_ver: db_code(source.schema_version().code()).unwrap(),
                source: source.source().as_str().to_owned(),
                source_version: source
                    .source_version()
                    .map(|version| version.as_str().to_owned()),
                host: source.host().as_str().to_owned(),
                profile: source.profile().map(|profile| profile.as_str().to_owned()),
                session: source.session().as_str().to_owned(),
                parent_session: source
                    .parent_session()
                    .map(|session| session.as_str().to_owned()),
                stream: source.stream().as_str().to_owned(),
                slot: source.slot().as_str().to_owned(),
                seq: source.seq().get(),
                workspace_hint: source.workspace_hint().map(|hint| hint.as_str().to_owned()),
                source_updated_at: source
                    .source_updated_at()
                    .map(|time| to_db_time(time).unwrap()),
                event_time: source.event_time().map(|time| to_db_time(time).unwrap()),
                observed_at: to_db_time(source.observed_at()).unwrap(),
                // As the statements select it: the text only when there are no
                // exact bytes.
                raw: raw.bytes.is_none().then_some(raw.text),
                raw_bytes: raw.bytes,
                ingest_seq: entry.ingest_seq().get(),
                ingested_at: to_db_time(entry.ingested_at()).unwrap(),
            }
        }
    }

    /// A database error that carries only a SQLSTATE.
    #[derive(Debug)]
    struct SqlState(&'static str);

    impl fmt::Display for SqlState {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "SQLSTATE {}", self.0)
        }
    }

    impl StdError for SqlState {}

    impl DatabaseError for SqlState {
        fn message(&self) -> &str {
            "a database fault"
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.0))
        }

        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }
    }

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// An entry of invented text; `n` decides its source, its slot and its
    /// sequence, and the optional parts are all set for 1 and all unset for the
    /// rest.
    fn entry(n: u8, raw: &[u8]) -> Entry {
        let full = n == 1;
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: if full {
                Source::ClaudeCode
            } else {
                Source::OpenCode
            },
            source_version: full.then(|| SourceVersion::new("2.0").unwrap()),
            host: Host::new("host-a").unwrap(),
            profile: full.then(|| Profile::new("work").unwrap()),
            session: SessionId::new(format!("session-{n}")).unwrap(),
            parent_session: full.then(|| SessionId::new("session-0").unwrap()),
            stream: StreamId::new("main").unwrap(),
            slot: SlotId::new(format!("slot-{n}")).unwrap(),
            seq: Sequence::new(-i64::from(n)),
            workspace_hint: full.then(|| WorkspaceHint::new("/work/demo").unwrap()),
            source_updated_at: full.then(|| time(-7)),
            event_time: full.then(|| time(-5)),
            observed_at: time(1_700_000_000_123_457),
            raw: Raw::new(raw.to_vec()).unwrap(),
        })
    }

    #[test]
    fn a_time_of_the_domain_goes_to_the_database_and_back_unchanged() {
        let times = [
            Timestamp::MIN,
            Timestamp::MAX,
            time(0),
            time(-1),
            time(1),
            time(-1_500_000_000_123_457),
            time(1_700_000_000_123_457),
            time(1_700_000_000_000_001),
            time(253_402_300_799_999_998),
        ];
        for original in times {
            let database = to_db_time(original).unwrap();
            assert_eq!(
                database.unix_timestamp_nanos(),
                i128::from(original.unix_micros()) * 1_000
            );
            assert_eq!(from_db_time(database).unwrap(), original);
        }
    }

    #[test]
    fn a_database_time_outside_the_domain_is_refused() {
        let just_before_min = OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(Timestamp::MIN.unix_micros() - 1) * 1_000,
        )
        .unwrap();
        let earliest = ::time::PrimitiveDateTime::MIN.assume_utc();
        for outside in [just_before_min, earliest] {
            assert!(matches!(
                from_db_time(outside),
                Err(DomainError::OutOfRange {
                    what: ValueKind::Timestamp,
                    ..
                })
            ));
        }
        // No time above the domain's range is representable: the latest
        // `OffsetDateTime` is the domain's latest time, with nanoseconds that a
        // database time never has.
        let latest = ::time::PrimitiveDateTime::MAX.assume_utc();
        assert_eq!(from_db_time(latest).unwrap(), Timestamp::MAX);
    }

    #[test]
    fn the_sequence_limit_is_the_exhausted_sequence_and_every_other_error_is_a_backend_fault() {
        let exhausted = store_error(sqlx::Error::from(SqlState(SEQUENCE_LIMIT_EXCEEDED)));
        assert!(matches!(exhausted, StoreError::SequenceExhausted));
        // A statement stopped by its timeout.
        let cancelled = store_error(sqlx::Error::from(SqlState(QUERY_CANCELED)));
        assert!(matches!(cancelled, StoreError::TimedOut));
        for other in [
            sqlx::Error::from(SqlState("23505")),
            sqlx::Error::PoolTimedOut,
            sqlx::Error::RowNotFound,
        ] {
            assert!(matches!(store_error(other), StoreError::Backend(_)));
        }
    }

    #[test]
    fn the_text_of_a_search_is_escaped_for_ilike() {
        assert_eq!(like_escape("plain text"), "plain text");
        assert_eq!(like_escape("100%"), "100\\%");
        assert_eq!(like_escape("a_b"), "a\\_b");
        assert_eq!(like_escape("c:\\dir"), "c:\\\\dir");
        assert_eq!(like_escape("%_\\"), "\\%\\_\\\\");
        assert_eq!(like_escape("日本語%"), "日本語\\%");
    }

    #[test]
    fn the_raw_bytes_go_to_the_text_column_when_it_can_hold_them_and_to_both_when_not() {
        let columns = |bytes: &[u8]| raw_columns(Raw::new(bytes.to_vec()).unwrap());

        // Text: the column is the entry, and the exact bytes are not stored.
        assert_eq!(
            columns("{\"a\":\"日本\"}".as_bytes()),
            RawColumns {
                text: "{\"a\":\"日本\"}".to_owned(),
                bytes: None
            }
        );
        assert_eq!(
            columns(b""),
            RawColumns {
                text: String::new(),
                bytes: None
            }
        );
        // Text with a NUL: the text column holds none, the bytes are kept.
        assert_eq!(
            columns(b"a\0b"),
            RawColumns {
                text: "ab".to_owned(),
                bytes: Some(b"a\0b".to_vec())
            }
        );
        // Not text: the lossy reading, and the bytes.
        assert_eq!(
            columns(b"abc \xFF def"),
            RawColumns {
                text: "abc \u{FFFD} def".to_owned(),
                bytes: Some(b"abc \xFF def".to_vec())
            }
        );
        // Not text, with a NUL.
        assert_eq!(
            columns(b"\xFF\0x"),
            RawColumns {
                text: "\u{FFFD}x".to_owned(),
                bytes: Some(b"\xFF\0x".to_vec())
            }
        );
    }

    #[test]
    fn the_columns_of_a_batch_hold_each_entry_in_order() {
        let first = entry(1, b"{\"n\":1}");
        let second = entry(2, b"\xFF binary");
        let columns = BatchColumns::from_entries(vec![first.clone(), second.clone()]).unwrap();

        assert_eq!(
            columns.entry_id,
            [
                first.entry_id().as_ref().to_vec(),
                second.entry_id().as_ref().to_vec()
            ]
        );
        assert_eq!(columns.schema_ver, [1, 1]);
        assert_eq!(columns.source, ["claude-code", "opencode"]);
        assert_eq!(columns.source_version, [Some("2.0".to_owned()), None]);
        assert_eq!(columns.host, ["host-a", "host-a"]);
        assert_eq!(columns.profile, [Some("work".to_owned()), None]);
        assert_eq!(columns.session, ["session-1", "session-2"]);
        assert_eq!(columns.parent_session, [Some("session-0".to_owned()), None]);
        assert_eq!(columns.stream, ["main", "main"]);
        assert_eq!(columns.slot, ["slot-1", "slot-2"]);
        assert_eq!(columns.seq, [-1, -2]);
        assert_eq!(
            columns.workspace_hint,
            [Some("/work/demo".to_owned()), None]
        );
        assert_eq!(
            columns.source_updated_at,
            [Some(to_db_time(time(-7)).unwrap()), None]
        );
        assert_eq!(
            columns.event_time,
            [Some(to_db_time(time(-5)).unwrap()), None]
        );
        assert_eq!(
            columns.observed_at,
            [to_db_time(time(1_700_000_000_123_457)).unwrap(); 2]
        );
        assert_eq!(columns.raw, ["{\"n\":1}", "\u{FFFD} binary"]);
        assert_eq!(columns.raw_bytes, [None, Some(b"\xFF binary".to_vec())]);
        assert_eq!(columns.raw_size, [7, 8]);
        assert_eq!(columns.raw_len(), 7 + "\u{FFFD} binary".len() + 8);
    }

    #[test]
    fn a_row_maps_back_to_the_entry_it_holds_byte_for_byte() {
        let vault = VaultId::from_array([9; VaultId::LEN]);
        for raw in [
            &b"{\"a\":1}"[..],
            b"",
            b"a\0b",
            b"\xFF\xFE\0\x80",
            "日本語\r\n".as_bytes(),
        ] {
            for original in [entry(1, raw), entry(2, raw)] {
                let stored = StoredEntry::new(original, IngestSeq::new(7).unwrap(), time(42));
                let row = EntryRow::of(vault, &stored);
                assert_eq!(row.vault(), vault);
                assert_eq!(row.into_stored().unwrap(), stored);
            }
        }
    }

    #[test]
    fn a_bad_value_or_a_changed_row_is_corrupt() {
        let vault = VaultId::from_array([9; VaultId::LEN]);
        let stored = StoredEntry::new(entry(1, b"{\"a\":1}"), IngestSeq::new(7).unwrap(), time(42));

        let mut unknown_version = EntryRow::of(vault, &stored);
        unknown_version.schema_ver = 99;
        assert!(matches!(
            unknown_version.into_stored(),
            Err(StoreError::Corrupt(DomainError::UnknownCode {
                what: ValueKind::SchemaVersion,
                code: 99
            }))
        ));

        let mut empty_host = EntryRow::of(vault, &stored);
        empty_host.host = String::new();
        assert!(matches!(
            empty_host.into_stored(),
            Err(StoreError::Corrupt(DomainError::Empty {
                what: ValueKind::Host
            }))
        ));

        // The text of the entry was changed after it was stored: the identifier
        // computed again is not the stored one.
        let mut changed = EntryRow::of(vault, &stored);
        changed.raw = Some("{\"a\":2}".to_owned());
        assert!(matches!(
            changed.into_stored(),
            Err(StoreError::Corrupt(DomainError::Mismatch {
                what: ValueKind::EntryId
            }))
        ));

        // A row with neither its text nor its exact bytes holds no entry.
        let mut nothing = EntryRow::of(vault, &stored);
        nothing.raw = None;
        nothing.raw_bytes = None;
        assert!(matches!(
            nothing.into_stored(),
            Err(StoreError::Corrupt(DomainError::Mismatch { .. }))
        ));

        // So is a change of the slot, which the identifier covers, and an
        // identifier of another length is refused by its type.
        let mut other_slot = EntryRow::of(vault, &stored);
        other_slot.slot = "slot-9".to_owned();
        assert!(matches!(
            other_slot.into_stored(),
            Err(StoreError::Corrupt(_))
        ));
        let mut short_id = EntryRow::of(vault, &stored);
        short_id.entry_id.pop();
        assert!(matches!(
            short_id.into_stored(),
            Err(StoreError::Corrupt(DomainError::Length { .. }))
        ));

        // A field the identifier leaves out is not checked by it.
        let mut other_host = EntryRow::of(vault, &stored);
        other_host.host = "host-b".to_owned();
        assert!(other_host.into_stored().is_ok());
    }

    impl HeadRow {
        /// The row a database holds for a session head of a vault.
        pub(in crate::postgres) fn of(vault: VaultId, head: &SessionHead) -> Self {
            Self {
                vault_id: vault_uuid(vault),
                source: head.source.as_str().to_owned(),
                session: head.session.as_str().to_owned(),
                host: head.host.as_str().to_owned(),
                profile: head
                    .profile
                    .as_ref()
                    .map(|profile| profile.as_str().to_owned()),
                first_event_time: head.first_event_time.map(|time| to_db_time(time).unwrap()),
                last_event_time: head.last_event_time.map(|time| to_db_time(time).unwrap()),
                first_ingested_at: to_db_time(head.first_ingested_at).unwrap(),
                last_ingested_at: to_db_time(head.last_ingested_at).unwrap(),
                entry_count: i64::try_from(head.entry_count).unwrap(),
                raw_bytes_total: i64::try_from(head.raw_bytes_total).unwrap(),
                last_ingest_seq: head.last_ingest_seq.get(),
                single_tags: None,
                shown_tags: json!({
                    "shown": head
                        .tags
                        .pairs()
                        .map(|(name, value)| json!([name.as_str(), value.as_str()]))
                        .collect::<Vec<_>>(),
                    "omitted": head.tags_omitted,
                })
                .to_string(),
            }
        }
    }

    fn head(last_ingest_seq: i64) -> SessionHead {
        SessionHead {
            source: Source::OpenCode,
            session: SessionId::new("session-5").unwrap(),
            host: Host::new("host-a").unwrap(),
            profile: Some(Profile::new("work").unwrap()),
            first_event_time: Some(time(-5)),
            last_event_time: None,
            first_ingested_at: time(10),
            last_ingested_at: time(20),
            entry_count: 3,
            raw_bytes_total: 4_096,
            last_ingest_seq: IngestSeq::new(last_ingest_seq).unwrap(),
            tags: ["title=a session", "path=/work/a.rs", "path=/work/b.rs"]
                .into_iter()
                .map(|text| text.parse::<sesslog_core::domain::Tag>().unwrap())
                .collect(),
            tags_omitted: 2,
        }
    }

    fn tag_pairs(tags: &Tags) -> Vec<String> {
        tags.pairs()
            .map(|(name, value)| format!("{name}={value}"))
            .collect()
    }

    #[test]
    fn tags_go_to_a_json_object_and_back_and_the_shown_tags_merge_the_single_ones() {
        let tags = head(1).tags;
        let json = tags_json(&tags);
        assert_eq!(
            json,
            r#"{"path":["/work/a.rs","/work/b.rs"],"title":["a session"]}"#
        );
        assert_eq!(tags_of_json(&json).unwrap(), tags);
        assert_eq!(tags_json(&Tags::new()), "{}");
        let (shown, omitted) = shown_tags_of(
            Some(r#"{"title":["a session"]}"#),
            r#"{"shown":[["path","/work/a.rs"],["topic","x"]],"omitted":7}"#,
        )
        .unwrap();
        assert_eq!(
            tag_pairs(&shown),
            ["path=/work/a.rs", "title=a session", "topic=x"]
        );
        assert_eq!(omitted, 7);
        let (none, zero) = shown_tags_of(None, r#"{"shown":[],"omitted":0}"#).unwrap();
        assert!(none.is_empty() && zero == 0);
        for bad in [
            "",
            "[]",
            r#"{"Bad Name":["x"]}"#,
            r#"{"a":"x"}"#,
            r#"{"a":[""]}"#,
        ] {
            assert!(tags_of_json(bad).is_err(), "{bad:?}");
        }
        for bad in [
            "",
            r#"{"shown":[["path"]],"omitted":0}"#,
            r#"{"shown":[],"omitted":-1}"#,
            r#"{"shown":[["Bad","x"]],"omitted":0}"#,
            r#"{"omitted":0}"#,
        ] {
            assert!(shown_tags_of(None, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn facts_go_to_json_and_back_and_a_bad_form_is_refused() {
        use sesslog_core::domain::{Driver, StreamKind, TitleClue, TitleSource};
        let mut facts = SessionFacts::new();
        let at = |time: i64, seq: i64| {
            Position::new(
                Timestamp::from_unix_micros(time).unwrap(),
                IngestSeq::new(seq).unwrap(),
            )
        };
        facts.add(
            at(10, 1),
            &SessionClues {
                title: Some(TitleClue {
                    source: TitleSource::FirstPrompt,
                    text: TagValue::new("first words").unwrap(),
                }),
                directory: Some(TagValue::new("/work").unwrap()),
                paths: std::collections::BTreeSet::from([TagValue::new("/work/a.rs").unwrap()]),
                driver: Some(Driver::Person),
                stream: Some(StreamKind::Main),
            },
        );
        facts.add(
            at(-3, 2),
            &SessionClues {
                stream: Some(StreamKind::Subagent(StreamId::new("subagent:x").unwrap())),
                ..SessionClues::default()
            },
        );
        let json = facts_json(&facts);
        assert!(
            !json.contains("/work/a.rs"),
            "the facts hold no path: {json}"
        );
        let back = facts_of(folded_column(&facts), &json).unwrap();
        assert_eq!(back, facts);
        assert_eq!(back.tags(1), facts.tags(1));
        assert_eq!(folded_column(&facts), 2);
        for bad in [
            "",
            "[]",
            r#"{"person":true,"automation":false}"#,
            r#"{"harness_title":7,"first_prompt":null,"directory":null,"person":true,"automation":false,"streams_known":true}"#,
            r#"{"harness_title":{"time":1,"seq":0,"value":"x"},"first_prompt":null,"directory":null,"person":true,"automation":false,"streams_known":true}"#,
        ] {
            assert!(
                matches!(
                    facts_of(1, bad),
                    Err(DomainError::Malformed { .. } | DomainError::OutOfRange { .. })
                ),
                "{bad:?}"
            );
        }
        assert!(facts_of(-1, &json).is_err());
    }

    #[test]
    fn a_batch_derives_each_entry_into_its_rules_tags_and_clues() {
        let prompt = Entry::new(EntryParts {
            raw: Raw::new(
                br#"{"type":"user","cwd":"/work","message":{"role":"user","content":"hello"}}"#
                    .to_vec(),
            )
            .unwrap(),
            ..entry(1, b"").into_parts()
        });
        let other = entry(2, b"plain text");
        let columns = BatchColumns::from_entries(vec![prompt.clone(), other.clone()]).unwrap();
        assert_eq!(columns.derived_rules, ["claude-code/1", "opencode/0"]);
        assert_eq!(
            columns.derived_tags,
            [r#"{"layer":["conversation"],"speaker":["user"]}"#, "{}"]
        );
        assert_eq!(columns.clues.len(), 2);
        assert_eq!(columns.clues[0].entry_id, prompt.entry_id());
        assert_eq!(columns.clues[0].session.as_str(), "session-1");
        assert_eq!(columns.clues[0].time, time(-5), "the effective time");
        assert_eq!(
            columns.clues[0].clues.directory,
            Some(TagValue::new("/work").unwrap())
        );
        assert_eq!(columns.clues[1].source, Source::OpenCode);
        assert_eq!(columns.clues[1].clues, SessionClues::default());
    }

    #[test]
    fn the_current_rules_name_every_source_once() {
        let (sources, rules) = current_rules();
        assert_eq!(sources, ["claude-code", "antigravity-cli", "opencode"]);
        assert_eq!(rules, ["claude-code/1", "antigravity-cli/0", "opencode/0"]);
    }

    #[test]
    fn a_head_row_maps_back_to_the_head_it_holds() {
        let vault = VaultId::from_array([9; VaultId::LEN]);
        let original = head(7);
        let row = HeadRow::of(vault, &original);
        assert_eq!(row.vault(), vault);
        assert_eq!(row.into_head().unwrap(), original);
        let no_profile = SessionHead {
            profile: None,
            ..head(8)
        };
        assert_eq!(
            HeadRow::of(vault, &no_profile).into_head().unwrap(),
            no_profile
        );
    }

    #[test]
    fn a_head_row_with_a_bad_value_is_refused() {
        let vault = VaultId::from_array([9; VaultId::LEN]);
        let mut unknown_source = HeadRow::of(vault, &head(7));
        unknown_source.source = "nowhere".to_owned();
        assert!(matches!(
            unknown_source.into_head(),
            Err(StoreError::Corrupt(DomainError::UnknownName { .. }))
        ));

        let mut negative = HeadRow::of(vault, &head(7));
        negative.entry_count = -1;
        assert!(matches!(negative.into_head(), Err(StoreError::Backend(_))));

        let mut no_sequence = HeadRow::of(vault, &head(7));
        no_sequence.last_ingest_seq = 0;
        assert!(matches!(
            no_sequence.into_head(),
            Err(StoreError::Corrupt(_))
        ));

        let mut no_session = HeadRow::of(vault, &head(7));
        no_session.session = String::new();
        assert!(matches!(
            no_session.into_head(),
            Err(StoreError::Corrupt(DomainError::Empty { .. }))
        ));
    }
}
