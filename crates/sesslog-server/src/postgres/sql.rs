//! The statements of the store, as fixed text.
//!
//! No value is ever formatted into the text: every value is a bound
//! parameter, and each statement here is a constant. The scans have one
//! variant for each shape of their arguments (a session scan with or without a
//! stream and with or without a cursor, a range scan and a search with or
//! without a cursor), so that the stream and the cursor are conditions of the
//! index in each variant and not a filter over it. A single text with
//! `$n IS NULL OR ...` for the cursor would turn it into a filter and make paging
//! a session read it from the start every time. The filters of a range scan and
//! of a search (source, host, profile, session, window) are optional
//! predicates in that form, because they narrow a read that an index already
//! orders.
//!
//! Two rules of the core are written in SQL as well, because an index read
//! needs them in the statement: the order of a session scan, and the effective
//! time of an entry. Each is written once, as a macro the statements are built
//! from, and a unit test below ties each to the place that must agree with it:
//! the field order of a session cursor, and the index expression of the
//! migration. The pages the statements return are checked against the core's
//! own rules (`page`), which is what catches a drift this file's tests cannot.
//!
//! The text a search reads is the `raw` column, and the match is `ILIKE` on the
//! search text with its `%`, `_` and `\` escaped by the caller (`row` says how).
//! That is the rule of the core, a substring compared without regard to ASCII
//! letter case, written for the database; the trigram index serves it.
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
/// of a session scan is made from it. The label column `stream` is
/// `COLLATE "C"`, so the database orders it by the bytes of its text, as the
/// core does.
macro_rules! session_order {
    () => {
        "stream, seq, ingest_seq"
    };
}

/// The time an entry is selected at: the event time, or the observed time when
/// there is no event time. The window of a range scan and of a search and the
/// index `idx_raw_entries_source_time` are made from it.
macro_rules! effective_time {
    () => {
        "COALESCE(event_time, observed_at)"
    };
}

/// The columns of an entry a batch writes, in the order the batch's arrays are
/// bound in. The ingest sequence and the time of ingest are the store's.
macro_rules! entry_columns {
    () => {
        "entry_id, schema_ver, source, source_version, host, profile, session, \
         parent_session, stream, slot, seq, workspace_hint, source_updated_at, event_time, \
         observed_at, raw, raw_bytes, raw_size"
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
        "SELECT vault_id, source, session, host, profile, first_event_time, last_event_time, \
         first_ingested_at, last_ingested_at, entry_count, raw_bytes_total, last_ingest_seq \
         FROM session_heads "
    };
}

/// What every read selects: the vault (to check it), the entry as it is stored,
/// and the two values the store gave. The size of the raw bytes is not read:
/// the entry derives it from them. The text column is read only for a row that
/// has no exact bytes (`CASE`), so a row with its exact bytes does not carry its
/// search text as well. The `WHERE` of a search still reads the column itself.
macro_rules! read_select {
    () => {
        "SELECT vault_id, entry_id, schema_ver, source, source_version, host, profile, \
         session, parent_session, stream, slot, seq, workspace_hint, source_updated_at, \
         event_time, observed_at, CASE WHEN raw_bytes IS NULL THEN raw END AS raw, \
         raw_bytes, ingest_seq, ingested_at FROM raw_entries "
    };
}

/// The head of a session scan: the entries of one session of a source.
macro_rules! session_head {
    () => {
        concat!(
            read_select!(),
            "WHERE vault_id = $1::uuid AND source = $2::text AND session = $3::text "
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

/// The conditions of a search besides its text: the source, the host, the
/// profile, the session and the window, for the parameters at the given
/// places. An entry with no profile never has the profile a search names, as
/// the core says (`profile = x` is not true of a null).
macro_rules! search_filter {
    ($source:literal, $host:literal, $profile:literal, $session:literal, $since:literal, $until:literal) => {
        concat!(
            "AND (",
            $source,
            "::text IS NULL OR source = ",
            $source,
            "::text) AND (",
            $host,
            "::text IS NULL OR host = ",
            $host,
            "::text) AND (",
            $profile,
            "::text IS NULL OR profile = ",
            $profile,
            "::text) AND (",
            $session,
            "::text IS NULL OR session = ",
            $session,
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

/// Sets, for the transaction of a batch alone, the two settings that decide
/// what the trigram index costs a write. It runs under the lock of the vault,
/// before [`PUT_BATCH`].
///
/// A row put into a table with a GIN index goes to the index's list of pending
/// entries first. The insert that takes the list past `gin_pending_list_limit`
/// moves the whole list into the index itself, collecting it in memory of at
/// most `work_mem` and writing out each time that memory fills (PostgreSQL's
/// `ginInsertCleanup`). The two are a pair: a larger list with the memory left
/// small is merged in many passes, and more memory with the list left small is
/// never used. Both are 4 MB unless a database sets them.
///
/// What the longer list buys is fewer visits to the pages of the index. A merge
/// inserts the entries of the list trigram by trigram, so the rows of the list
/// that share a trigram reach its page together. The memory is only the room
/// that takes: it does not make a write faster by itself.
///
/// The values come from the batch, not from the size of the database:
///
/// - **The list holds more than a batch makes.** A batch of 1,000 entries of a
///   coding agent's session log, 2 to 4 MiB of text with about 200 distinct
///   trigrams in a KiB, left 13 to 19 MiB of pending entries in PostgreSQL 17,
///   close to two pages for an entry. At 4 MB the insert of such a batch merges
///   three or four times while it runs; at 32 MB a merge comes about every
///   second batch. A batch that fills the 8 MiB a body may have makes about
///   37 MiB by the same ratio, and merges once.
/// - **The list stays short enough to search.** A search reads the pending
///   entries as well as the index. Right after a load, a search took 0.2 s with
///   the list at 32 MB and 2.5 s with it at 64 MB.
/// - **The memory is that of the list.** With the list at 32 MB, 128 MB of
///   memory wrote no faster than 32 MB.
///
/// With both at 32 MB, a load of 69,000 such entries into an empty database of
/// PostgreSQL 17 took 114 s; with both at 4 MB it took 185 s, and with the list
/// at 4 MB and 256 MB of memory, 220 s. Those were set on the database and the
/// index. Set in each transaction as here, 30 batches of 1,000 longer entries
/// (165 MB of text) went into an empty table in 93 s, against 322 s unset, and
/// the slowest batch took 7 s against 34 s: how much is gained varies with the
/// entries. Those databases were small enough to stay in memory; the doc of
/// `PgStore` gives a load of 800,000 entries on a server where the index is
/// larger than the memory.
///
/// `work_mem` also bounds each sort and each aggregation of [`PUT_BATCH`], so
/// the backend of a batch may hold that much for each of them while the
/// statement runs. The third argument `true` is `SET LOCAL`: both settings end
/// with the transaction, and the connection goes back to the pool as it was.
/// Any role may set them. A `gin_pending_list_limit` set on the index as a
/// storage parameter takes the place of the first.
pub(super) const BATCH_SETTINGS: &str = "SELECT set_config('gin_pending_list_limit', '32MB', true), \
     set_config('work_mem', '32MB', true)";

/// Stores a batch. `$1` is the vault; `$2` to `$19` are the arrays of the
/// batch, one for each column of [`entry_columns!`] in its order.
///
/// One statement makes the vault exist, inserts the rows in batch order (the
/// ordinality) and skips what is stored, sets the time of ingest to the start
/// of this statement, adds the rows really inserted to `session_heads`, and
/// returns them. The foreign keys are checked at the end of the statement,
/// after the row of the vault is in. The host and the profile of a session head
/// are those of the entry of the batch that arrived last, and replace the
/// stored ones when that entry is later than the head's last (which, under the
/// lock of the vault, it always is).
pub(super) const PUT_BATCH: &str = concat!(
    "WITH vault AS ( ",
    ensure_vault!(),
    " ), batch AS ( \
         SELECT * FROM UNNEST( \
             $2::bytea[], $3::int2[], $4::text[], $5::text[], $6::text[], $7::text[], \
             $8::text[], $9::text[], $10::text[], $11::text[], $12::int8[], $13::text[], \
             $14::timestamptz[], $15::timestamptz[], $16::timestamptz[], $17::text[], \
             $18::bytea[], $19::int4[] \
         ) WITH ORDINALITY AS b(",
    entry_columns!(),
    ", ord) \
     ), inserted AS ( \
         INSERT INTO raw_entries (vault_id, ",
    entry_columns!(),
    ", ingested_at) \
         SELECT $1::uuid, ",
    entry_columns!(),
    ", statement_timestamp() FROM batch ORDER BY ord \
         ON CONFLICT (vault_id, entry_id) DO NOTHING \
         RETURNING entry_id, ingest_seq, source, session, host, profile, event_time, \
                   raw_size, ingested_at \
     ), heads AS ( \
         INSERT INTO session_heads ( \
             vault_id, source, session, host, profile, first_event_time, last_event_time, \
             first_ingested_at, last_ingested_at, entry_count, raw_bytes_total, last_ingest_seq \
         ) \
         SELECT $1::uuid, source, session, \
                (array_agg(host ORDER BY ingest_seq DESC))[1], \
                (array_agg(profile ORDER BY ingest_seq DESC))[1], \
                min(event_time), max(event_time), \
                min(ingested_at), max(ingested_at), count(*), sum(raw_size), max(ingest_seq) \
         FROM inserted GROUP BY source, session \
         ON CONFLICT (vault_id, source, session) DO UPDATE SET \
             host              = CASE WHEN EXCLUDED.last_ingest_seq >= session_heads.last_ingest_seq \
                                      THEN EXCLUDED.host ELSE session_heads.host END, \
             profile           = CASE WHEN EXCLUDED.last_ingest_seq >= session_heads.last_ingest_seq \
                                      THEN EXCLUDED.profile ELSE session_heads.profile END, \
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
/// source, `$3` the session, `$4` the number of rows to read.
pub(super) const SESSION_ALL: &str = concat!(
    session_head!(),
    "ORDER BY ",
    session_order!(),
    " LIMIT $4::int8"
);

/// A session scan over every stream, after a cursor: as [`SESSION_ALL`], with
/// the cursor's stream, sequence and ingest sequence as `$4` to `$6`, and the
/// number of rows to read as `$7`.
pub(super) const SESSION_ALL_AFTER: &str = concat!(
    session_head!(),
    "AND (",
    session_order!(),
    ") > ($4::text, $5::int8, $6::int8) ORDER BY ",
    session_order!(),
    " LIMIT $7::int8"
);

/// A session scan over one stream, from the start: as [`SESSION_ALL`], with
/// the stream as `$4` and the number of rows to read as `$5`.
pub(super) const SESSION_STREAM: &str = concat!(
    session_head!(),
    "AND stream = $4::text ORDER BY ",
    session_order!(),
    " LIMIT $5::int8"
);

/// A session scan over one stream, after a cursor: as [`SESSION_STREAM`], with
/// the cursor's stream, sequence and ingest sequence as `$5` to `$7`, and the
/// number of rows to read as `$8`.
pub(super) const SESSION_STREAM_AFTER: &str = concat!(
    session_head!(),
    "AND stream = $4::text AND (",
    session_order!(),
    ") > ($5::text, $6::int8, $7::int8) ORDER BY ",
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

/// A search from the newest entry: `$1` the vault, `$2` the search text with its
/// `%`, `_` and `\` escaped, `$3` to `$6` the source, the host, the profile and
/// the session or null, `$7` and `$8` the window as in [`RANGE_FIRST`] or null,
/// `$9` the number of rows to read. The entries come newest first: by ingest
/// sequence, descending.
pub(super) const SEARCH_FIRST: &str = concat!(
    read_select!(),
    "WHERE vault_id = $1::uuid AND raw ILIKE '%' || $2::text || '%' ",
    search_filter!("$3", "$4", "$5", "$6", "$7", "$8"),
    "ORDER BY ingest_seq DESC LIMIT $9::int8"
);

/// A search before a cursor: as [`SEARCH_FIRST`], with the ingest sequence of
/// the last entry returned as `$9`, which the entries read are below, and the
/// number of rows to read as `$10`.
pub(super) const SEARCH_BEFORE: &str = concat!(
    read_select!(),
    "WHERE vault_id = $1::uuid AND raw ILIKE '%' || $2::text || '%' ",
    search_filter!("$3", "$4", "$5", "$6", "$7", "$8"),
    "AND ingest_seq < $9::int8 ORDER BY ingest_seq DESC LIMIT $10::int8"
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
    use sesslog_core::domain::{IngestSeq, Sequence, SessionCursor, StreamId};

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
    fn the_settings_of_a_batch_end_with_its_transaction_and_pair_the_list_with_its_memory() {
        // `true` is SET LOCAL: neither setting outlives the transaction.
        assert!(BATCH_SETTINGS.contains("set_config('gin_pending_list_limit', '32MB', true)"));
        assert!(BATCH_SETTINGS.contains("set_config('work_mem', '32MB', true)"));
        assert_eq!(BATCH_SETTINGS.matches("set_config(").count(), 2);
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
            StreamId::new("main").unwrap(),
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

    #[test]
    fn the_migration_makes_the_label_columns_ordered_by_bytes_and_the_trigram_index() {
        // The order of a session scan is the order of the bytes of the stream.
        let stream = MIGRATION
            .lines()
            .find(|line| line.trim_start().starts_with("stream "))
            .expect("the migration declares the stream column");
        assert!(
            stream.contains("COLLATE \"C\""),
            "the stream column is ordered by bytes: {stream}"
        );
        assert!(MIGRATION.contains("USING gin (raw gin_trgm_ops)"));
        assert!(MIGRATION.contains("CREATE EXTENSION IF NOT EXISTS pg_trgm"));
    }

    #[test]
    fn a_search_matches_with_ilike_newest_first_and_a_before_cuts_below_the_cursor() {
        for statement in [SEARCH_FIRST, SEARCH_BEFORE] {
            assert!(statement.contains("raw ILIKE '%' || $2::text || '%'"));
            assert!(statement.contains("ORDER BY ingest_seq DESC"));
        }
        assert!(!SEARCH_FIRST.contains("ingest_seq <"));
        assert!(SEARCH_BEFORE.contains("AND ingest_seq < $9::int8"));
    }
}
