//! The boundary between the domain and the database, in both directions.
//!
//! Nothing else in the store decides how a domain value becomes a column or a
//! bound parameter, or how a column becomes a domain value.
//!
//! # Flow
//!
//! ```text
//! write:  Envelope ──> BatchColumns (one Vec per column, ciphertext moved) ──> bound arrays
//!
//! read:   database row ──> EntryRow (primitives, as the schema fixes them)
//!                              │  domain constructors, one per value
//!                              ▼
//!                        StoredEntry   or   StoreError::Corrupt
//!
//! scan:   SessionScan, RangeFilter, cursors, limit ──> bound values (SessionBinds, RangeBinds, ...)
//!
//! error:  sqlx::Error ──> store_error ──> StoreError
//! ```
//!
//! # Invariants
//!
//! - A row is read as the primitives the schema fixes (`Vec<u8>`, `i16`, `i32`,
//!   `i64`, `String`, options of them, and times), every one `NOT NULL` where
//!   the domain needs a value. Every judgement of meaning (a length, a code, a
//!   name, a range) is made by the domain's constructors, so a stored value
//!   that is no domain value is [`StoreError::Corrupt`] and never a panic.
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
//!
//! # Errors
//!
//! The errors a caller sees, and what to do about each, are in the documentation
//! of [`PgStore`](crate::PgStore). What this module decides is which database
//! error is which:
//!
//! - SQLSTATE `2200H` (the sequence reached its limit) is
//!   [`StoreError::SequenceExhausted`].
//! - A stored value that is no domain value is [`StoreError::Corrupt`].
//! - Every other database error, and an answer that breaks a rule of the port,
//!   is [`StoreError::Backend`].

use std::num::NonZeroU32;

use sesslog_core::app::{RangeFilter, SessionScan, StoreError, StoredEntry};
use sesslog_core::domain::{
    Cipher, Ciphertext, Codec, DomainError, EntryId, Envelope, EnvelopeParts, IngestSeq,
    KeyGeneration, Nonce, RangeCursor, RawSize, SchemaVersion, Sequence, SessionCursor, SessionKey,
    SlotKey, Source, SourceVersion, StreamKey, Timestamp, VaultId,
};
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

/// The port's error for a database error.
pub(super) fn store_error(error: sqlx::Error) -> StoreError {
    let exhausted = error
        .as_database_error()
        .and_then(|database| database.code())
        .is_some_and(|code| code == SEQUENCE_LIMIT_EXCEEDED);
    if exhausted {
        StoreError::SequenceExhausted
    } else {
        StoreError::Backend(Box::new(error))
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
    pub(super) session_key: [u8; SessionKey::LEN],
    pub(super) stream_key: Option<[u8; StreamKey::LEN]>,
}

/// The parameters of a session scan.
pub(super) fn session_binds(scan: &SessionScan) -> SessionBinds {
    SessionBinds {
        source: scan.source.as_str(),
        session_key: *scan.session_key.as_array(),
        stream_key: scan.stream_key.map(|stream_key| *stream_key.as_array()),
    }
}

/// A session cursor as the three values the row comparison of a session scan
/// takes, in the order of the cursor.
pub(super) struct CursorBinds {
    pub(super) stream_key: [u8; StreamKey::LEN],
    pub(super) seq: i64,
    pub(super) ingest_seq: i64,
}

/// The parameters of a session cursor.
pub(super) fn cursor_binds(cursor: SessionCursor) -> CursorBinds {
    CursorBinds {
        stream_key: *cursor.stream_key().as_array(),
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

/// The columns of a batch, one vector for each column of the batch statement,
/// in its order. Each is bound as one array.
///
/// It is made from the envelopes by value, and each ciphertext moves into its
/// column without a copy.
pub(super) struct BatchColumns {
    pub(super) entry_id: Vec<Vec<u8>>,
    pub(super) schema_ver: Vec<i16>,
    pub(super) source: Vec<String>,
    pub(super) source_version: Vec<Option<String>>,
    pub(super) session_key: Vec<Vec<u8>>,
    pub(super) stream_key: Vec<Vec<u8>>,
    pub(super) slot_key: Vec<Vec<u8>>,
    pub(super) seq: Vec<i64>,
    pub(super) event_time: Vec<Option<OffsetDateTime>>,
    pub(super) observed_at: Vec<OffsetDateTime>,
    pub(super) codec: Vec<i16>,
    pub(super) cipher: Vec<i16>,
    pub(super) key_id: Vec<String>,
    pub(super) nonce: Vec<Vec<u8>>,
    pub(super) raw_size: Vec<i32>,
    pub(super) ciphertext: Vec<Vec<u8>>,
}

impl BatchColumns {
    /// The columns of these envelopes, in their order.
    pub(super) fn from_envelopes(envelopes: Vec<Envelope>) -> Result<Self, StoreError> {
        let rows = envelopes.len();
        let mut columns = Self {
            entry_id: Vec::with_capacity(rows),
            schema_ver: Vec::with_capacity(rows),
            source: Vec::with_capacity(rows),
            source_version: Vec::with_capacity(rows),
            session_key: Vec::with_capacity(rows),
            stream_key: Vec::with_capacity(rows),
            slot_key: Vec::with_capacity(rows),
            seq: Vec::with_capacity(rows),
            event_time: Vec::with_capacity(rows),
            observed_at: Vec::with_capacity(rows),
            codec: Vec::with_capacity(rows),
            cipher: Vec::with_capacity(rows),
            key_id: Vec::with_capacity(rows),
            nonce: Vec::with_capacity(rows),
            raw_size: Vec::with_capacity(rows),
            ciphertext: Vec::with_capacity(rows),
        };
        for envelope in envelopes {
            columns.push(envelope)?;
        }
        Ok(columns)
    }

    fn push(&mut self, envelope: Envelope) -> Result<(), StoreError> {
        let parts = envelope.into_parts();
        self.entry_id.push(parts.entry_id.as_ref().to_vec());
        self.schema_ver.push(db_code(parts.schema_version.code())?);
        self.source.push(parts.source.as_str().to_owned());
        self.source_version.push(
            parts
                .source_version
                .map(|version| version.as_str().to_owned()),
        );
        self.session_key.push(parts.session_key.as_ref().to_vec());
        self.stream_key.push(parts.stream_key.as_ref().to_vec());
        self.slot_key.push(parts.slot_key.as_ref().to_vec());
        self.seq.push(parts.seq.get());
        self.event_time
            .push(parts.event_time.map(to_db_time).transpose()?);
        self.observed_at.push(to_db_time(parts.observed_at)?);
        self.codec.push(db_code(parts.codec.code())?);
        self.cipher.push(db_code(parts.cipher.code())?);
        self.key_id.push(parts.key_generation.label());
        self.nonce.push(parts.nonce.as_ref().to_vec());
        self.raw_size.push(parts.raw_size.to_i32());
        self.ciphertext.push(parts.ciphertext.into_vec());
        Ok(())
    }
}

/// An entry as the database holds it, in the primitives the schema fixes.
///
/// It has no `Debug`: the ciphertext is not for a log line.
#[derive(sqlx::FromRow)]
pub(super) struct EntryRow {
    vault_id: Uuid,
    entry_id: Vec<u8>,
    schema_ver: i16,
    source: String,
    source_version: Option<String>,
    session_key: Vec<u8>,
    stream_key: Vec<u8>,
    slot_key: Vec<u8>,
    seq: i64,
    event_time: Option<OffsetDateTime>,
    observed_at: OffsetDateTime,
    codec: i16,
    cipher: i16,
    key_id: String,
    nonce: Vec<u8>,
    raw_size: i32,
    ciphertext: Vec<u8>,
    ingest_seq: i64,
    ingested_at: OffsetDateTime,
}

impl EntryRow {
    /// The vault the row belongs to.
    pub(super) fn vault(&self) -> VaultId {
        vault_of(self.vault_id)
    }

    /// The stored entry the row holds, or [`StoreError::Corrupt`] when a value
    /// of it is no domain value.
    pub(super) fn into_stored(self) -> Result<StoredEntry, StoreError> {
        self.into_domain().map_err(StoreError::Corrupt)
    }

    fn into_domain(self) -> Result<StoredEntry, DomainError> {
        let envelope = Envelope::new(EnvelopeParts {
            entry_id: EntryId::try_from(self.entry_id.as_slice())?,
            schema_version: SchemaVersion::from_code(i64::from(self.schema_ver))?,
            source: self.source.parse::<Source>()?,
            source_version: self.source_version.map(SourceVersion::new).transpose()?,
            session_key: SessionKey::try_from(self.session_key.as_slice())?,
            stream_key: StreamKey::try_from(self.stream_key.as_slice())?,
            slot_key: SlotKey::try_from(self.slot_key.as_slice())?,
            seq: Sequence::new(self.seq),
            event_time: self.event_time.map(from_db_time).transpose()?,
            observed_at: from_db_time(self.observed_at)?,
            codec: Codec::from_code(i64::from(self.codec))?,
            cipher: Cipher::from_code(i64::from(self.cipher))?,
            key_generation: self.key_id.parse::<KeyGeneration>()?,
            nonce: Nonce::try_from(self.nonce.as_slice())?,
            raw_size: RawSize::try_from(i64::from(self.raw_size))?,
            ciphertext: Ciphertext::new(self.ciphertext),
        });
        Ok(StoredEntry::new(
            envelope,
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
    session_key: Vec<u8>,
    first_event_time: Option<OffsetDateTime>,
    last_event_time: Option<OffsetDateTime>,
    first_ingested_at: OffsetDateTime,
    last_ingested_at: OffsetDateTime,
    entry_count: i64,
    raw_bytes_total: i64,
    last_ingest_seq: i64,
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
        Ok(SessionHead {
            source: self.source.parse::<Source>()?,
            session_key: SessionKey::try_from(self.session_key.as_slice())?,
            first_event_time: self.first_event_time.map(from_db_time).transpose()?,
            last_event_time: self.last_event_time.map(from_db_time).transpose()?,
            first_ingested_at: from_db_time(self.first_ingested_at)?,
            last_ingested_at: from_db_time(self.last_ingested_at)?,
            entry_count,
            raw_bytes_total,
            last_ingest_seq: IngestSeq::new(self.last_ingest_seq)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::error::Error as StdError;
    use std::fmt;

    use sesslog_core::domain::ValueKind;
    use sqlx::error::{DatabaseError, ErrorKind};

    use super::*;

    impl EntryRow {
        /// The row a database holds for a stored entry of a vault.
        pub(in crate::postgres) fn of(vault: VaultId, entry: &StoredEntry) -> Self {
            let envelope = entry.envelope();
            Self {
                vault_id: vault_uuid(vault),
                entry_id: envelope.entry_id().as_ref().to_vec(),
                schema_ver: db_code(envelope.schema_version().code()).unwrap(),
                source: envelope.source().as_str().to_owned(),
                source_version: envelope
                    .source_version()
                    .map(|version| version.as_str().to_owned()),
                session_key: envelope.session_key().as_ref().to_vec(),
                stream_key: envelope.stream_key().as_ref().to_vec(),
                slot_key: envelope.slot_key().as_ref().to_vec(),
                seq: envelope.seq().get(),
                event_time: envelope.event_time().map(|time| to_db_time(time).unwrap()),
                observed_at: to_db_time(envelope.observed_at()).unwrap(),
                codec: db_code(envelope.codec().code()).unwrap(),
                cipher: db_code(envelope.cipher().code()).unwrap(),
                key_id: envelope.key_generation().label(),
                nonce: envelope.nonce().as_ref().to_vec(),
                raw_size: envelope.raw_size().to_i32(),
                ciphertext: envelope.ciphertext().as_bytes().to_vec(),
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

    fn envelope(n: u8, event_time: Option<Timestamp>, version: Option<&str>) -> Envelope {
        Envelope::new(EnvelopeParts {
            entry_id: EntryId::from_array([n; EntryId::LEN]),
            schema_version: SchemaVersion::V1,
            source: if n == 1 {
                Source::ClaudeCode
            } else {
                Source::OpenCode
            },
            source_version: version.map(|version| SourceVersion::new(version).unwrap()),
            session_key: SessionKey::from_array([n + 1; SessionKey::LEN]),
            stream_key: StreamKey::from_array([n + 2; StreamKey::LEN]),
            slot_key: SlotKey::from_array([n + 3; SlotKey::LEN]),
            seq: Sequence::new(-i64::from(n)),
            event_time,
            observed_at: time(1_700_000_000_123_457),
            codec: if n == 1 { Codec::None } else { Codec::Zstd },
            cipher: Cipher::XChaCha20Poly1305,
            key_generation: KeyGeneration::new(NonZeroU32::new(3).unwrap()),
            nonce: Nonce::from_array([n + 4; Nonce::LEN]),
            raw_size: RawSize::try_from(i64::from(n) * 100).unwrap(),
            ciphertext: Ciphertext::new(vec![n; 5]),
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
        for other in [
            sqlx::Error::from(SqlState("23505")),
            sqlx::Error::PoolTimedOut,
            sqlx::Error::RowNotFound,
        ] {
            assert!(matches!(store_error(other), StoreError::Backend(_)));
        }
    }

    #[test]
    fn the_columns_of_a_batch_hold_each_envelope_in_order() {
        let columns = BatchColumns::from_envelopes(vec![
            envelope(1, Some(time(-5)), Some("2.0")),
            envelope(2, None, None),
        ])
        .unwrap();

        assert_eq!(columns.entry_id, [vec![1; 32], vec![2; 32]]);
        assert_eq!(columns.schema_ver, [1, 1]);
        assert_eq!(columns.source, ["claude-code", "opencode"]);
        assert_eq!(columns.source_version, [Some("2.0".to_owned()), None]);
        assert_eq!(columns.session_key, [vec![2; 16], vec![3; 16]]);
        assert_eq!(columns.stream_key, [vec![3; 16], vec![4; 16]]);
        assert_eq!(columns.slot_key, [vec![4; 16], vec![5; 16]]);
        assert_eq!(columns.seq, [-1, -2]);
        assert_eq!(
            columns.event_time,
            [Some(to_db_time(time(-5)).unwrap()), None]
        );
        assert_eq!(
            columns.observed_at,
            [to_db_time(time(1_700_000_000_123_457)).unwrap(); 2]
        );
        assert_eq!(columns.codec, [0, 1]);
        assert_eq!(columns.cipher, [1, 1]);
        assert_eq!(columns.key_id, ["k3", "k3"]);
        assert_eq!(columns.nonce, [vec![5; 24], vec![6; 24]]);
        assert_eq!(columns.raw_size, [100, 200]);
        assert_eq!(columns.ciphertext, [vec![1; 5], vec![2; 5]]);
    }

    #[test]
    fn a_row_maps_back_to_the_entry_it_holds_and_a_bad_value_is_corrupt() {
        let vault = VaultId::from_array([9; VaultId::LEN]);
        for original in [
            envelope(1, Some(time(-5)), Some("2.0")),
            envelope(2, None, None),
        ] {
            let entry = StoredEntry::new(original, IngestSeq::new(7).unwrap(), time(42));
            let row = EntryRow::of(vault, &entry);
            assert_eq!(row.vault(), vault);
            assert_eq!(row.into_stored().unwrap(), entry);
        }

        let entry = StoredEntry::new(
            envelope(1, None, None),
            IngestSeq::new(7).unwrap(),
            time(42),
        );
        let mut row = EntryRow::of(vault, &entry);
        row.codec = 99;
        assert!(matches!(
            row.into_stored(),
            Err(StoreError::Corrupt(DomainError::UnknownCode {
                what: ValueKind::Codec,
                code: 99
            }))
        ));
    }

    impl HeadRow {
        /// The row a database holds for a session head of a vault.
        pub(in crate::postgres) fn of(vault: VaultId, head: &SessionHead) -> Self {
            Self {
                vault_id: vault_uuid(vault),
                source: head.source.as_str().to_owned(),
                session_key: head.session_key.as_ref().to_vec(),
                first_event_time: head.first_event_time.map(|time| to_db_time(time).unwrap()),
                last_event_time: head.last_event_time.map(|time| to_db_time(time).unwrap()),
                first_ingested_at: to_db_time(head.first_ingested_at).unwrap(),
                last_ingested_at: to_db_time(head.last_ingested_at).unwrap(),
                entry_count: i64::try_from(head.entry_count).unwrap(),
                raw_bytes_total: i64::try_from(head.raw_bytes_total).unwrap(),
                last_ingest_seq: head.last_ingest_seq.get(),
            }
        }
    }

    fn head(last_ingest_seq: i64) -> SessionHead {
        SessionHead {
            source: Source::OpenCode,
            session_key: SessionKey::from_array([5; SessionKey::LEN]),
            first_event_time: Some(time(-5)),
            last_event_time: None,
            first_ingested_at: time(10),
            last_ingested_at: time(20),
            entry_count: 3,
            raw_bytes_total: 4_096,
            last_ingest_seq: IngestSeq::new(last_ingest_seq).unwrap(),
        }
    }

    #[test]
    fn a_head_row_maps_back_to_the_head_it_holds() {
        let vault = VaultId::from_array([9; VaultId::LEN]);
        let original = head(7);
        let row = HeadRow::of(vault, &original);
        assert_eq!(row.vault(), vault);
        assert_eq!(row.into_head().unwrap(), original);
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
    }
}
