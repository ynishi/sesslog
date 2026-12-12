//! The statements of the store, as fixed text.
//!
//! No value is ever formatted into the text: every value is a bound
//! parameter, and each statement here is a constant. The scans have one
//! variant for each shape of their arguments (a session scan with or without a
//! stream and with or without a cursor, a range scan with or without a cursor),
//! so that the stream and the cursor are conditions of the index in each
//! variant and not a filter over it. A single text with `$n IS NULL OR ...`
//! for the cursor would turn it into a filter and make paging a session read it
//! from the start every time.
//!
//! Two rules of the core are written in SQL as well, because an index read
//! needs them in the statement: the order of a session scan, and the effective
//! time of an entry. Each is written once, as a macro the statements are built
//! from, and a unit test below ties each to the place that must agree with it:
//! the field order of a session cursor, and the index expression of the
//! migration. The pages the statements return are checked against the core's
//! own rules (`page`), which is what catches a drift this file's tests cannot.
//!
//! How a vault's row comes into existence is written once as well, as
//! `ensure_vault!()`, and is re-exported to the crate: the statement of a batch
//! and the insert of an API key (`keys::pg`) both expand it, with the vault as
//! `$1`.
//!
//! The parameters of every statement are typed in the text (`$n::type`), so
//! that a statement can be planned without values.

/// The order of a session scan: the fields of a session cursor, in the order
/// its derived `Ord` compares them. Every `ORDER BY` and every row comparison
/// of a session scan is made from it.
macro_rules! session_order {
    () => {
        "stream_key, seq, ingest_seq"
    };
}

/// The time an entry is selected at: the event time, or the observed time when
/// there is no event time. The window of a range scan and the index
/// `idx_raw_entries_source_time` are made from it.
macro_rules! effective_time {
    () => {
        "COALESCE(event_time, observed_at)"
    };
}

/// The columns of the outer envelope, in the order the batch's arrays are
/// bound in.
macro_rules! envelope_columns {
    () => {
        "entry_id, schema_ver, source, source_version, session_key, stream_key, slot_key, \
         seq, event_time, observed_at, codec, cipher, key_id, nonce, raw_size, ciphertext"
    };
}

/// How a vault's row comes into existence: the statement a first child row
/// (an entry, or an API key) is written beside, as a data-modifying common
/// table expression. `$1` is the vault. The foreign key of the child is
/// checked at the end of the statement, after this row is in. It is written
/// once, and the statement of a batch and the insert of a key both expand it.
macro_rules! ensure_vault {
    () => {
        "INSERT INTO vaults (vault_id) VALUES ($1::uuid) ON CONFLICT DO NOTHING"
    };
}

// The key store of the crate expands it too, so it is named by path outside
// this module. In a test binary that includes this file by path the re-export
// has no user.
#[allow(unused_imports)]
pub(crate) use ensure_vault;

/// The columns of a session head, in the order the session list selects them.
macro_rules! heads_select {
    () => {
        "SELECT vault_id, source, session_key, first_event_time, last_event_time, \
         first_ingested_at, last_ingested_at, entry_count, raw_bytes_total, last_ingest_seq \
         FROM session_heads "
    };
}

/// What every read selects: the vault (to check it), the envelope, and the two
/// values the store gave. No expression takes the ciphertext as an argument.
macro_rules! read_select {
    () => {
        concat!(
            "SELECT vault_id, ",
            envelope_columns!(),
            ", ingest_seq, ingested_at FROM raw_entries "
        )
    };
}

/// The head of a session scan: the entries of one session of a source.
macro_rules! session_head {
    () => {
        concat!(
            read_select!(),
            "WHERE vault_id = $1::uuid AND source = $2::text AND session_key = $3::bytea "
        )
    };
}

/// The conditions of a range scan on the source and the window, for the
/// parameters at the given places.
macro_rules! range_filter {
    ($source:literal, $since:literal, $until:literal) => {
        concat!(
            "AND (",
            $source,
            "::text IS NULL OR source = ",
            $source,
            "::text) AND (",
            $since,
            "::timestamptz IS NULL OR ",
            effective_time!(),
            " >= ",
            $since,
            "::timestamptz) AND (",
            $until,
            "::timestamptz IS NULL OR ",
            effective_time!(),
            " < ",
            $until,
            "::timestamptz) "
        )
    };
}

/// [`session_order!`] as a value, for the test that ties it to the cursor.
#[cfg(test)]
const SESSION_ORDER: &str = session_order!();

/// [`effective_time!`] as a value, for the test that ties it to the migration.
#[cfg(test)]
const EFFECTIVE_TIME: &str = effective_time!();

/// Stores a batch. `$1` is the vault; `$2` to `$17` are the arrays of the
/// batch, one for each column of [`envelope_columns!`] in its order.
///
/// One statement makes the vault exist, inserts the rows in batch order (the
/// ordinality) and skips what is stored, sets the time of ingest to the start
/// of this statement, adds the rows really inserted to `session_heads`, and
/// returns them. The foreign keys are checked at the end of the statement,
/// after the row of the vault is in.
pub(super) const PUT_BATCH: &str = concat!(
    "WITH vault AS ( ",
    ensure_vault!(),
    " ), batch AS ( \
         SELECT * FROM UNNEST( \
             $2::bytea[], $3::int2[], $4::text[], $5::text[], $6::bytea[], $7::bytea[], \
             $8::bytea[], $9::int8[], $10::timestamptz[], $11::timestamptz[], $12::int2[], \
             $13::int2[], $14::text[], $15::bytea[], $16::int4[], $17::bytea[] \
         ) WITH ORDINALITY AS b(",
    envelope_columns!(),
    ", ord) \
     ), inserted AS ( \
         INSERT INTO raw_entries (vault_id, ",
    envelope_columns!(),
    ", ingested_at) \
         SELECT $1::uuid, ",
    envelope_columns!(),
    ", statement_timestamp() FROM batch ORDER BY ord \
         ON CONFLICT (vault_id, entry_id) DO NOTHING \
         RETURNING entry_id, ingest_seq, source, session_key, event_time, raw_size, ingested_at \
     ), heads AS ( \
         INSERT INTO session_heads ( \
             vault_id, source, session_key, first_event_time, last_event_time, \
             first_ingested_at, last_ingested_at, entry_count, raw_bytes_total, last_ingest_seq \
         ) \
         SELECT $1::uuid, source, session_key, min(event_time), max(event_time), \
                min(ingested_at), max(ingested_at), count(*), sum(raw_size), max(ingest_seq) \
         FROM inserted GROUP BY source, session_key \
         ON CONFLICT (vault_id, source, session_key) DO UPDATE SET \
             first_event_time  = LEAST(session_heads.first_event_time, EXCLUDED.first_event_time), \
             last_event_time   = GREATEST(session_heads.last_event_time, EXCLUDED.last_event_time), \
             first_ingested_at = LEAST(session_heads.first_ingested_at, EXCLUDED.first_ingested_at), \
             last_ingested_at  = GREATEST(session_heads.last_ingested_at, EXCLUDED.last_ingested_at), \
             entry_count       = session_heads.entry_count + EXCLUDED.entry_count, \
             raw_bytes_total   = session_heads.raw_bytes_total + EXCLUDED.raw_bytes_total, \
             last_ingest_seq   = GREATEST(session_heads.last_ingest_seq, EXCLUDED.last_ingest_seq) \
     ) \
     SELECT entry_id, ingest_seq FROM inserted"
);

/// One entry by identifier: `$1` the vault, `$2` the entry identifier.
pub(super) const GET: &str = concat!(
    read_select!(),
    "WHERE vault_id = $1::uuid AND entry_id = $2::bytea"
);

/// A session scan over every stream, from the start: `$1` the vault, `$2` the
/// source, `$3` the session key, `$4` the number of rows to read.
pub(super) const SESSION_ALL: &str = concat!(
    session_head!(),
    "ORDER BY ",
    session_order!(),
    " LIMIT $4::int8"
);

/// A session scan over every stream, after a cursor: as [`SESSION_ALL`], with
/// the cursor's stream key, sequence and ingest sequence as `$4` to `$6`, and
/// the number of rows to read as `$7`.
pub(super) const SESSION_ALL_AFTER: &str = concat!(
    session_head!(),
    "AND (",
    session_order!(),
    ") > ($4::bytea, $5::int8, $6::int8) ORDER BY ",
    session_order!(),
    " LIMIT $7::int8"
);

/// A session scan over one stream, from the start: as [`SESSION_ALL`], with
/// the stream key as `$4` and the number of rows to read as `$5`.
pub(super) const SESSION_STREAM: &str = concat!(
    session_head!(),
    "AND stream_key = $4::bytea ORDER BY ",
    session_order!(),
    " LIMIT $5::int8"
);

/// A session scan over one stream, after a cursor: as [`SESSION_STREAM`], with
/// the cursor's stream key, sequence and ingest sequence as `$5` to `$7`, and
/// the number of rows to read as `$8`.
pub(super) const SESSION_STREAM_AFTER: &str = concat!(
    session_head!(),
    "AND stream_key = $4::bytea AND (",
    session_order!(),
    ") > ($5::bytea, $6::int8, $7::int8) ORDER BY ",
    session_order!(),
    " LIMIT $8::int8"
);

/// A range scan from the start: `$1` the vault, `$2` the source or null, `$3`
/// the first time the window holds or null, `$4` the first time it does not
/// hold or null, `$5` the number of rows to read.
pub(super) const RANGE_FIRST: &str = concat!(
    read_select!(),
    "WHERE vault_id = $1::uuid ",
    range_filter!("$2", "$3", "$4"),
    "ORDER BY ingest_seq LIMIT $5::int8"
);

/// A range scan after a cursor: `$1` the vault, `$2` the last ingest sequence
/// returned, `$3` to `$5` the source and the window as in [`RANGE_FIRST`], `$6`
/// the number of rows to read.
pub(super) const RANGE_AFTER: &str = concat!(
    read_select!(),
    "WHERE vault_id = $1::uuid AND ingest_seq > $2::int8 ",
    range_filter!("$3", "$4", "$5"),
    "ORDER BY ingest_seq LIMIT $6::int8"
);

/// The session list from the newest session: `$1` the vault, `$2` the number of
/// rows to read. The order is the index
/// `idx_session_heads_vault_last_ingest_seq`, so nothing sorts.
pub(super) const SESSION_HEADS_FIRST: &str = concat!(
    heads_select!(),
    "WHERE vault_id = $1::uuid ORDER BY last_ingest_seq DESC LIMIT $2::int8"
);

/// The session list after a cursor: `$1` the vault, `$2` the last ingest
/// sequence of the last session returned, `$3` the number of rows to read.
pub(super) const SESSION_HEADS_BEFORE: &str = concat!(
    heads_select!(),
    "WHERE vault_id = $1::uuid AND last_ingest_seq < $2::int8 \
     ORDER BY last_ingest_seq DESC LIMIT $3::int8"
);

#[cfg(test)]
mod tests {
    use sesslog_core::domain::{IngestSeq, Sequence, SessionCursor, StreamKey};

    use super::*;

    /// The migration that makes the tables and the indexes.
    const MIGRATION: &str = include_str!("../../migrations/0001_create_store.sql");

    /// The migration that makes the keys and the index of the session list.
    const KEYS_MIGRATION: &str = include_str!("../../migrations/0002_create_api_keys.sql");

    #[test]
    fn a_vault_comes_into_existence_by_the_one_fragment() {
        assert!(PUT_BATCH.contains(ensure_vault!()));
        assert!(ensure_vault!().contains("$1::uuid"));
    }

    #[test]
    fn the_session_list_reads_the_order_of_its_index() {
        let from = KEYS_MIGRATION
            .find("INDEX idx_session_heads_vault_last_ingest_seq")
            .expect("the migration makes the index of the session list");
        let definition = KEYS_MIGRATION[from..]
            .split(';')
            .next()
            .expect("a split has a first part");
        assert!(definition.contains("(vault_id, last_ingest_seq DESC)"));
        for statement in [SESSION_HEADS_FIRST, SESSION_HEADS_BEFORE] {
            assert!(statement.contains("ORDER BY last_ingest_seq DESC"));
        }
    }

    #[test]
    fn the_session_order_names_the_fields_in_the_order_of_a_session_cursor() {
        let cursor = SessionCursor::new(
            StreamKey::from_array([0; 16]),
            Sequence::new(0),
            IngestSeq::new(1).unwrap(),
        );
        // In the pretty form each field of the cursor starts a line indented by
        // four spaces, in the order the fields are declared and compared in.
        let pretty = format!("{cursor:#?}");
        let fields: Vec<&str> = pretty
            .lines()
            .filter_map(|line| line.strip_prefix("    "))
            .filter(|line| !line.starts_with(' '))
            .filter_map(|line| line.split_once(": ").map(|(name, _)| name))
            .collect();
        let fragment: Vec<&str> = SESSION_ORDER.split(", ").collect();
        assert_eq!(fields, fragment);
    }

    #[test]
    fn the_migration_indexes_the_effective_time_the_statements_use() {
        let from = MIGRATION
            .find("INDEX idx_raw_entries_source_time")
            .expect("the migration makes the index of the effective time");
        let definition = MIGRATION[from..]
            .split(';')
            .next()
            .expect("a split has a first part");
        assert!(
            definition.contains(EFFECTIVE_TIME),
            "the index expression is not {EFFECTIVE_TIME:?}: {definition}"
        );
    }
}
