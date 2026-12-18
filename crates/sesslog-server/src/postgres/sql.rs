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
//! orders. The tag filters of a search are bound as arrays of names and values,
//! and no filter is two empty arrays, so they too leave the text fixed; a
//! search without text binds the empty text.
//!
//! The rule of a tag filter (`TagFilter::matches`) is written here a third
//! time beside the core and the in-memory store, as `entry_tag_filter!` and
//! `session_tag_filter!`; the page of a search does not check it, since a row
//! of an entry carries no tag, and the contract suite guards it.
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
//! The derived rows that are behind are found by one statement for each class
//! of what is behind, and a class is a fact about the rules text of a row alone:
//! `rules IS NULL` (no rules have derived the row yet), or `rules = $n` (the
//! text of one lower version of one harness). The statements never cut the
//! rules text or turn it into a number, and the origin `'derived'` is a
//! constant in each of them, so that the two partial indexes of `entry_tags`
//! match it; they are run without a prepared statement kept for reuse
//! (`persistent(false)`). `tags` builds the classes and says what each guard
//! compares a row's rules with.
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

/// The columns of a session head, in the order the session list selects them,
/// and the tags of the session in two columns: `single_tags`, the
/// single-valued tags of its row of `session_facts` (the text of a JSON object,
/// or null), and `shown_tags`, of its rows of `session_tags` of every origin,
/// the distinct pairs, at most 10 values of each name and at most 32 names in
/// the order of their text (`shown`, an array of `[name, value]`), and the
/// number of pairs left out (`omitted`), as the text of a JSON object. The two
/// numbers are `SessionHead::SHOWN_VALUES` and `SessionHead::SHOWN_NAMES`,
/// which a test of `heads` ties to this text.
macro_rules! heads_select {
    () => {
        "SELECT vault_id, source, session, host, profile, first_event_time, last_event_time, \
         first_ingested_at, last_ingested_at, entry_count, raw_bytes_total, last_ingest_seq, \
         (SELECT f.tags::text FROM session_facts AS f \
          WHERE f.vault_id = session_heads.vault_id AND f.source = session_heads.source \
            AND f.session = session_heads.session) AS single_tags, \
         (SELECT jsonb_build_object( \
                 'shown', COALESCE(jsonb_agg(jsonb_build_array(v.name, v.value) \
                          ORDER BY v.name, v.value) FILTER (WHERE v.nth <= 10 AND v.name_rank <= 32), \
                          '[]'::jsonb), \
                 'omitted', count(*) FILTER (WHERE NOT (v.nth <= 10 AND v.name_rank <= 32)))::text \
          FROM (SELECT d.name, d.value, \
                       row_number() OVER (PARTITION BY d.name ORDER BY d.value) AS nth, \
                       dense_rank() OVER (ORDER BY d.name) AS name_rank \
                FROM (SELECT DISTINCT t.name, t.value FROM session_tags AS t \
                      WHERE t.vault_id = session_heads.vault_id \
                        AND t.source = session_heads.source \
                        AND t.session = session_heads.session) AS d) AS v) AS shown_tags \
         FROM session_heads "
    };
}

/// The condition that an entry's tags pass a tag filter
/// (`TagFilter::matches`), with the names and the values of the filter's pairs
/// as the two arrays at the given places: no name of the filter is without a
/// tag row of the entry, of either origin, that holds one of that name's
/// values. Two empty arrays are the filter that passes everything. The
/// statement stays fixed text whatever the filter holds.
macro_rules! entry_tag_filter {
    ($names:literal, $values:literal) => {
        concat!(
            "AND NOT EXISTS (SELECT 1 FROM unnest(",
            $names,
            "::text[]) AS wanted(name) WHERE NOT EXISTS (SELECT 1 FROM entry_tags AS t \
             CROSS JOIN unnest(",
            $names,
            "::text[], ",
            $values,
            "::text[]) AS pair(name, value) \
             WHERE t.ingest_seq = raw_entries.ingest_seq AND pair.name = wanted.name \
             AND (t.tags -> pair.name) ? pair.value)) "
        )
    };
}

/// The condition that the tags of an entry's session pass a tag filter, as
/// [`entry_tag_filter!`] says for the entry's own: the session is the entry's
/// vault, source and session text, and a pair is held by a row of
/// `session_tags` of either origin, or by the single-valued tags of its row of
/// `session_facts`.
macro_rules! session_tag_filter {
    ($names:literal, $values:literal) => {
        concat!(
            "AND NOT EXISTS (SELECT 1 FROM unnest(",
            $names,
            "::text[]) AS wanted(name) WHERE NOT EXISTS (SELECT 1 FROM unnest(",
            $names,
            "::text[], ",
            $values,
            "::text[]) AS pair(name, value) \
             WHERE pair.name = wanted.name AND ( \
               EXISTS (SELECT 1 FROM session_tags AS s \
                 WHERE s.vault_id = raw_entries.vault_id AND s.source = raw_entries.source \
                 AND s.session = raw_entries.session AND s.name = pair.name \
                 AND s.value = pair.value) \
               OR EXISTS (SELECT 1 FROM session_facts AS f \
                 WHERE f.vault_id = raw_entries.vault_id AND f.source = raw_entries.source \
                 AND f.session = raw_entries.session \
                 AND (f.tags -> pair.name) ? pair.value)))) "
        )
    };
}

/// The columns every read of an entry selects, each qualified by `raw_entries.`
/// so that a statement may join the table: the vault (to check it), the entry as
/// it is stored, and the two values the store gave. The size of the raw bytes is
/// not read: the entry derives it from them. The text column is read only for a
/// row that has no exact bytes (`CASE`), so a row with its exact bytes does not
/// carry its search text as well. The `WHERE` of a search still reads the column
/// itself.
macro_rules! entry_read_columns {
    () => {
        "raw_entries.vault_id, raw_entries.entry_id, raw_entries.schema_ver, \
         raw_entries.source, raw_entries.source_version, raw_entries.host, \
         raw_entries.profile, raw_entries.session, raw_entries.parent_session, \
         raw_entries.stream, raw_entries.slot, raw_entries.seq, raw_entries.workspace_hint, \
         raw_entries.source_updated_at, raw_entries.event_time, raw_entries.observed_at, \
         CASE WHEN raw_entries.raw_bytes IS NULL THEN raw_entries.raw END AS raw, \
         raw_entries.raw_bytes, raw_entries.ingest_seq, raw_entries.ingested_at"
    };
}

/// What every read of the entries of one table selects: [`entry_read_columns!`]
/// from `raw_entries`.
macro_rules! read_select {
    () => {
        concat!("SELECT ", entry_read_columns!(), " FROM raw_entries ")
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
/// batch, one for each column of [`entry_columns!`] in its order; `$20` and
/// `$21` are, for each entry, the rules it was derived with and its derived
/// tags as the text of a JSON object.
///
/// One statement makes the vault exist, inserts the rows in batch order (the
/// ordinality) and skips what is stored, sets the time of ingest to the start
/// of this statement, adds the rows really inserted to `session_heads`, writes
/// the derived row of `entry_tags` of each row really inserted, and returns
/// them. The foreign keys are checked at the end of the statement, after the
/// row of the vault and the rows of the entries are in. The host and the
/// profile of a session head are those of the entry of the batch that arrived
/// last, and replace the stored ones when that entry is later than the head's
/// last (which, under the lock of the vault, it always is).
pub(super) const PUT_BATCH: &str = concat!(
    "WITH vault AS ( ",
    ensure_vault!(),
    " ), batch AS ( \
         SELECT * FROM UNNEST( \
             $2::bytea[], $3::int2[], $4::text[], $5::text[], $6::text[], $7::text[], \
             $8::text[], $9::text[], $10::text[], $11::text[], $12::int8[], $13::text[], \
             $14::timestamptz[], $15::timestamptz[], $16::timestamptz[], $17::text[], \
             $18::bytea[], $19::int4[], $20::text[], $21::text[] \
         ) WITH ORDINALITY AS b(",
    entry_columns!(),
    ", derived_rules, derived_tags, ord) \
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
     ), tagged AS ( \
         INSERT INTO entry_tags (ingest_seq, origin, rules, tags) \
         SELECT inserted.ingest_seq, 'derived', batch.derived_rules, batch.derived_tags::jsonb \
         FROM inserted JOIN batch ON batch.entry_id = inserted.entry_id \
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

/// What every search selects and keeps to: `$1` the vault, `$2` the search text
/// with its `%`, `_` and `\` escaped (empty for a search without text), `$3` to
/// `$6` the source, the host, the profile and the session or null, `$7` and
/// `$8` the window as in [`RANGE_FIRST`] or null, `$9` and `$10` the names and
/// the values of the entry's tag filter, `$11` and `$12` those of its
/// session's. The statements are planned with their values (`persistent(false)`),
/// so `$2::text = ''` is folded: with no text the `ILIKE` is gone and no row's
/// text is read for it; with a text it is the `ILIKE` alone, which the trigram
/// index serves.
macro_rules! search_head {
    () => {
        concat!(
            read_select!(),
            "WHERE vault_id = $1::uuid \
             AND ($2::text = '' OR raw ILIKE '%' || $2::text || '%') ",
            search_filter!("$3", "$4", "$5", "$6", "$7", "$8"),
            entry_tag_filter!("$9", "$10"),
            session_tag_filter!("$11", "$12")
        )
    };
}

/// The order of a search by time: the effective time, then the ingest
/// sequence, both descending.
macro_rules! time_order {
    () => {
        concat!("ORDER BY ", effective_time!(), " DESC, ingest_seq DESC")
    };
}

/// A search from the newest entry: [`search_head!`]'s parameters, and `$13` the
/// number of rows to read. The entries come newest first: by ingest sequence,
/// descending.
pub(super) const SEARCH_FIRST: &str =
    concat!(search_head!(), "ORDER BY ingest_seq DESC LIMIT $13::int8");

/// A search before a cursor: as [`SEARCH_FIRST`], with the ingest sequence of
/// the last entry returned as `$13`, which the entries read are below, and the
/// number of rows to read as `$14`.
pub(super) const SEARCH_BEFORE: &str = concat!(
    search_head!(),
    "AND ingest_seq < $13::int8 ORDER BY ingest_seq DESC LIMIT $14::int8"
);

/// A search by time from the newest entry: [`search_head!`]'s parameters, and
/// `$13` the number of rows to read. The entries come by effective time, then
/// ingest sequence, descending.
pub(super) const SEARCH_TIME_FIRST: &str =
    concat!(search_head!(), time_order!(), " LIMIT $13::int8");

/// A search by time before a cursor: as [`SEARCH_TIME_FIRST`], with the
/// effective time and the ingest sequence of the last entry returned as `$13`
/// and `$14`, which the entries read are below in that order, and the number
/// of rows to read as `$15`.
pub(super) const SEARCH_TIME_BEFORE: &str = concat!(
    search_head!(),
    "AND (",
    effective_time!(),
    ", ingest_seq) < ($13::timestamptz, $14::int8) ",
    time_order!(),
    " LIMIT $15::int8"
);

/// The facts rows of sessions of a vault: `$1` the vault, `$2` and `$3` the
/// sources and the session texts of the sessions asked for. A session with no
/// row has no row here. One bounded row for each session.
pub(super) const SESSION_FACTS: &str = "SELECT source, session, rules, folded, subagents, \
            facts::text AS facts \
     FROM session_facts \
     WHERE vault_id = $1::uuid \
       AND (source, session) IN ( \
           SELECT wanted.source, wanted.session \
           FROM unnest($2::text[], $3::text[]) AS wanted(source, session))";

/// Writes the facts rows of sessions of a vault, in place of the rows there
/// were: `$1` the vault, then for each session the arrays of its source (`$2`),
/// its session text (`$3`), its rules (`$4`), the number of entries folded
/// (`$5`), the number of its sub-agent streams (`$6`), its facts and its
/// single-valued tags, each the text of a JSON object (`$7`, `$8`).
pub(super) const SESSION_FACTS_WRITE: &str = "INSERT INTO session_facts \
         (vault_id, source, session, rules, folded, subagents, facts, tags) \
     SELECT $1::uuid, made.source, made.session, made.rules, made.folded, made.subagents, \
            made.facts::jsonb, made.tags::jsonb \
     FROM unnest($2::text[], $3::text[], $4::text[], $5::int8[], $6::int8[], $7::text[], \
                 $8::text[]) \
          AS made(source, session, rules, folded, subagents, facts, tags) \
     ON CONFLICT (vault_id, source, session) DO UPDATE SET \
         rules = EXCLUDED.rules, folded = EXCLUDED.folded, subagents = EXCLUDED.subagents, \
         facts = EXCLUDED.facts, tags = EXCLUDED.tags";

/// Adds derived value rows of sessions of a vault that are not there yet:
/// `$1` the vault, then the arrays of the source (`$2`), the session text
/// (`$3`), the name (`$4`) and the value (`$5`) of each. It returns the rows it
/// really inserted, by which a batch counts the sub-agent streams that are new.
pub(super) const SESSION_VALUES_ADD: &str = "INSERT INTO session_tags \
         (vault_id, source, session, name, value, origin) \
     SELECT $1::uuid, made.source, made.session, made.name, made.value, 'derived' \
     FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) \
          AS made(source, session, name, value) \
     ON CONFLICT DO NOTHING \
     RETURNING source, session, name";

/// Deletes the derived value rows of one session: `$1` the vault, `$2` the
/// source, `$3` the session. The rows of the origin `added` stay.
pub(super) const SESSION_VALUES_CLEAR: &str = "DELETE FROM session_tags \
     WHERE vault_id = $1::uuid AND source = $2::text AND session = $3::text \
       AND origin = 'derived'";

/// The entries of one session that arrived after an ingest sequence, from the
/// start, in the order of the session's index: `$1` the vault, `$2` the source,
/// `$3` the session, `$4` the ingest sequence, `$5` the number of rows to read.
///
/// The order is that of [`SESSION_ALL`] and not the arrival order, so that the
/// plan can only be the session's index, `idx_raw_entries_session_scan`. In
/// arrival order with a limit, a plan made for the values read the primary key
/// from `$4` to the end of the table when the session held a large share of
/// the rows and nothing had arrived after: on PostgreSQL 17 with 500,000
/// entries, 150,000 of them of one session, that plan passed over 350,000 rows
/// (32,779 buffers) to return none, and this one read 1,566 buffers. The
/// statement runs under the lock of the vault, where that read does not fit
/// the clock of the step.
pub(super) const SESSION_ARRIVED_AFTER: &str = concat!(
    session_head!(),
    "AND ingest_seq > $4::int8 ORDER BY ",
    session_order!(),
    " LIMIT $5::int8"
);

/// [`SESSION_ARRIVED_AFTER`] after a cursor: the cursor's stream, sequence and
/// ingest sequence as `$5` to `$7`, and the number of rows to read as `$8`.
pub(super) const SESSION_ARRIVED_AFTER_NEXT: &str = concat!(
    session_head!(),
    "AND ingest_seq > $4::int8 AND (",
    session_order!(),
    ") > ($5::text, $6::int8, $7::int8) ORDER BY ",
    session_order!(),
    " LIMIT $8::int8"
);

/// Sets the statement timeout of the transaction it runs in: `$1` the timeout
/// in milliseconds, as text. It ends with the transaction.
pub(super) const READ_TIMEOUT: &str = "SELECT set_config('statement_timeout', $1::text, true)";

/// Sets, for a transaction of the task that brings the derived tags in line and
/// does not hold the lock of a vault, the database's limits of it: `$1` the
/// limit of a statement, `$2` the wait for a lock, `$3` the time sent data may
/// go unacknowledged, each in milliseconds, as text.
///
/// The third argument `true` makes each end with the transaction, so the
/// connection keeps no state and a proxy on it changes nothing. Any role may
/// set them. The limit of the time a transaction does nothing is not set here:
/// a snapshot folds between its pages.
pub(super) const TASK_LIMITS: &str = "SELECT set_config('statement_timeout', $1::text, true), \
     set_config('lock_timeout', $2::text, true), \
     set_config('tcp_user_timeout', $3::text, true)";

/// [`TASK_LIMITS`] for a transaction of the task that holds the lock of a
/// vault: `$1` the shorter limit of a statement, `$2` the wait for the lock,
/// `$3` the time sent data may go unacknowledged, and `$4` the time the
/// transaction may do nothing, after which the database ends its connection
/// and so releases the lock. It runs before the lock is taken.
pub(super) const TASK_LOCK_LIMITS: &str = "SELECT set_config('statement_timeout', $1::text, true), \
     set_config('lock_timeout', $2::text, true), \
     set_config('tcp_user_timeout', $3::text, true), \
     set_config('idle_in_transaction_session_timeout', $4::text, true)";

/// Gives each entry of one window of arrival numbers that has no derived row one
/// with no rules, so that it falls in the class [`STALE_ENTRIES_NOT_DERIVED`]
/// finds: the entries above `$1` and at most `$2`. A row another connection
/// wrote first stays (`DO NOTHING`), and the rows placed are what the statement
/// reports as affected.
///
/// An entry has no derived row when it was stored before the tags, when an
/// image from before them wrote it after the migration, or when the owner of the
/// table deleted the row, which can happen at any time; so the window goes round
/// the entries again and again. Both bounds are written on both tables,
/// `raw_entries` and `entry_tags`, because an inequality does not pass through
/// the equality of the anti join: with the bounds on one table alone the plan
/// made for the values reads `entry_tags` whole, and with them on both every
/// plan reads the range of the window in the two primary keys. The origin is a
/// constant. It is not kept as a prepared plan (`persistent(false)`).
pub(super) const FILL: &str = "INSERT INTO entry_tags (ingest_seq, origin, rules, tags) \
     SELECT e.ingest_seq, 'derived', NULL, '{}'::jsonb \
     FROM raw_entries AS e \
     WHERE e.ingest_seq > $1::int8 AND e.ingest_seq <= $2::int8 \
       AND NOT EXISTS (SELECT 1 FROM entry_tags AS t \
                       WHERE t.ingest_seq = e.ingest_seq AND t.origin = 'derived' \
                         AND t.ingest_seq > $1::int8 AND t.ingest_seq <= $2::int8) \
     ON CONFLICT (ingest_seq, origin) DO NOTHING";

/// The highest arrival number of every entry, or no row for an empty table:
/// the primary key of `raw_entries` read from its end, one row. A window of
/// [`FILL`] that reaches it is the last of a round.
pub(super) const HIGHEST_ARRIVAL: &str =
    "SELECT ingest_seq FROM raw_entries ORDER BY ingest_seq DESC LIMIT 1";

/// The entries of one class of derived rows that are behind, in arrival order,
/// from an arrival number on: `$1` the last ingest sequence read (0 at the
/// start), `$2` the number of rows to read, and the class's own condition.
///
/// The bound `$1` is written on both tables, because an inequality does not pass
/// through the equality of a join to the other table. The class's partial index
/// is read outside and the primary key of `raw_entries` inside, so the order is
/// met with no sort and each page goes on from the last one read.
macro_rules! stale_entries {
    ($class:literal) => {
        concat!(
            "SELECT ",
            entry_read_columns!(),
            " FROM entry_tags AS t \
             JOIN raw_entries ON raw_entries.ingest_seq = t.ingest_seq \
             WHERE t.origin = 'derived' AND ",
            $class,
            " AND t.ingest_seq > $1::int8 AND raw_entries.ingest_seq > $1::int8 \
             ORDER BY t.ingest_seq LIMIT $2::int8"
        )
    };
}

/// The entries behind of the class `NotDerived`, whose derived rows no rules have
/// derived yet: [`stale_entries!`] with the condition `t.rules IS NULL`, read
/// from the index `idx_entry_tags_not_derived`.
pub(super) const STALE_ENTRIES_NOT_DERIVED: &str = stale_entries!("t.rules IS NULL");

/// The entries behind of the class `Lower(r)`, whose derived rows are of the
/// rules text `r`, which is `$3`: [`stale_entries!`] with the condition
/// `t.rules = $3::text`, read from the index `idx_entry_tags_derived_rules`.
pub(super) const STALE_ENTRIES_LOWER: &str = stale_entries!("t.rules = $3::text");

/// Writes the derived rows of entries in place of the rows there were, unless a
/// row is of rules that are not behind: the arrays of their ingest sequences
/// (`$1`), rules (`$2`) and tags, each the text of a JSON object (`$3`), and the
/// rules texts of every lower version of every harness (`$4`).
///
/// The guard is evaluated on the latest version of the row, under its lock, so a
/// version that another writer raised between the read of the entry and this
/// write is not lowered. The rows written are what the statement reports as
/// affected: a row the guard left is not counted.
pub(super) const ENTRY_TAGS_WRITE: &str = "INSERT INTO entry_tags (ingest_seq, origin, rules, tags) \
     SELECT made.ingest_seq, 'derived', made.rules, made.tags::jsonb \
     FROM unnest($1::int8[], $2::text[], $3::text[]) AS made(ingest_seq, rules, tags) \
     ON CONFLICT (ingest_seq, origin) DO UPDATE SET rules = EXCLUDED.rules, tags = EXCLUDED.tags \
     WHERE entry_tags.rules IS NULL OR entry_tags.rules = ANY($4::text[])";

/// The sessions that are behind, of every vault: `$1` the rules texts of every
/// lower version of every harness, `$2` the texts of the current version of
/// every harness. A session is behind when it has no
/// facts row, when its facts row is of rules of a lower version, or when its
/// facts row is of the current rules and folded another number of entries than
/// `session_heads` counts. A facts row of a higher version or of a rules text
/// that is in neither list is not behind, however far its count lags.
/// `session_heads` has a row for each session, so no index is added for this.
pub(super) const STALE_SESSIONS: &str = "SELECT h.vault_id, h.source, h.session \
     FROM session_heads AS h \
     LEFT JOIN session_facts AS s \
            ON s.vault_id = h.vault_id AND s.source = h.source AND s.session = h.session \
     WHERE s.vault_id IS NULL \
        OR s.rules = ANY($1::text[]) \
        OR (s.rules = ANY($2::text[]) AND s.folded <> h.entry_count) \
     ORDER BY h.vault_id, h.source, h.session";

/// Whether the facts row of a session may be written by a fold, read right
/// after the fold takes the lock of the vault: `$1` the vault, `$2` the source,
/// `$3` the session, `$4` and `$5` the rules texts of every lower version and of
/// the current version, as in [`STALE_SESSIONS`]. No row is returned when the
/// session has no facts row, which a fold writes. A row of a higher version or
/// of a rules text in neither list is `false`, and a fold leaves it as it is.
pub(super) const SESSION_FACTS_WRITABLE: &str = "SELECT (rules = ANY($4::text[]) \
            OR rules = ANY($5::text[])) AS writable \
     FROM session_facts \
     WHERE vault_id = $1::uuid AND source = $2::text AND session = $3::text";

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
        assert!(SEARCH_BEFORE.contains("AND ingest_seq < $13::int8"));
    }

    /// The migration that makes the tables of the tags.
    const TAGS_MIGRATION: &str = include_str!("../../migrations/0004_create_tags.sql");

    #[test]
    fn every_search_keeps_to_both_tag_filters_and_the_order_by_time_is_the_effective_time() {
        for statement in [
            SEARCH_FIRST,
            SEARCH_BEFORE,
            SEARCH_TIME_FIRST,
            SEARCH_TIME_BEFORE,
        ] {
            assert!(statement.contains(entry_tag_filter!("$9", "$10")));
            assert!(statement.contains(session_tag_filter!("$11", "$12")));
            assert!(statement.contains("($2::text = '' OR raw ILIKE '%' || $2::text || '%')"));
        }
        for statement in [SEARCH_TIME_FIRST, SEARCH_TIME_BEFORE] {
            assert!(
                statement.contains(&format!("ORDER BY {EFFECTIVE_TIME} DESC, ingest_seq DESC"))
            );
        }
        assert!(SEARCH_TIME_BEFORE.contains(&format!(
            "AND ({EFFECTIVE_TIME}, ingest_seq) < ($13::timestamptz, $14::int8)"
        )));
        assert!(SEARCH_TIME_BEFORE.ends_with("LIMIT $15::int8"));
        assert!(SEARCH_TIME_FIRST.ends_with("LIMIT $13::int8"));
    }

    #[test]
    fn a_tag_filter_reads_the_rows_of_both_origins_and_a_batch_writes_the_derived_one() {
        let filter = entry_tag_filter!("$9", "$10");
        assert!(filter.contains("FROM entry_tags AS t"));
        assert!(!filter.contains("origin"), "a filter reads every origin");
        assert!(filter.contains("(t.tags -> pair.name) ? pair.value"));
        assert!(PUT_BATCH.contains("INSERT INTO entry_tags (ingest_seq, origin, rules, tags)"));
        assert!(PUT_BATCH.contains("'derived', batch.derived_rules, batch.derived_tags::jsonb"));
        for statement in [SESSION_VALUES_ADD, SESSION_VALUES_CLEAR, ENTRY_TAGS_WRITE] {
            assert!(
                statement.contains("'derived'"),
                "only the derived rows are written and cleared: {statement}"
            );
        }
        for statement in [
            STALE_ENTRIES_NOT_DERIVED,
            STALE_ENTRIES_LOWER,
            ENTRY_TAGS_WRITE,
            FILL,
        ] {
            assert!(statement.contains("'derived'"), "{statement}");
        }
        // A session's filter reads its value rows of either origin and its
        // single-valued tags.
        let session = session_tag_filter!("$11", "$12");
        assert!(session.contains("FROM session_tags AS s"));
        assert!(session.contains("FROM session_facts AS f"));
        assert!(!session.contains("origin"));
        assert!(READ_TIMEOUT.contains("set_config('statement_timeout', $1::text, true)"));
    }

    #[test]
    fn the_limits_of_the_task_end_with_their_transaction_and_only_a_holder_of_the_lock_has_idle() {
        // `true` is SET LOCAL: no limit outlives the transaction.
        for (statement, count) in [(TASK_LIMITS, 3), (TASK_LOCK_LIMITS, 4)] {
            assert_eq!(statement.matches("set_config(").count(), count);
            assert_eq!(statement.matches(", true)").count(), count, "{statement}");
            assert!(statement.contains("set_config('statement_timeout', $1::text, true)"));
            assert!(statement.contains("set_config('lock_timeout', $2::text, true)"));
            assert!(statement.contains("set_config('tcp_user_timeout', $3::text, true)"));
        }
        assert!(!TASK_LIMITS.contains("idle_in_transaction_session_timeout"));
        assert!(
            TASK_LOCK_LIMITS
                .contains("set_config('idle_in_transaction_session_timeout', $4::text, true)")
        );
    }

    #[test]
    fn what_a_batch_reads_and_writes_of_a_session_is_one_bounded_row_and_its_own_values() {
        // The facts row is read and written by its key; the values are added
        // without reading the session's other values.
        assert!(SESSION_FACTS.contains("FROM session_facts"));
        assert!(!SESSION_FACTS.contains("session_tags"));
        assert!(SESSION_VALUES_ADD.contains("ON CONFLICT DO NOTHING"));
        assert!(!SESSION_VALUES_ADD.contains("SELECT 1 FROM session_tags"));
    }

    #[test]
    fn the_migration_of_the_tags_keeps_the_origins_apart_beside_the_entries() {
        assert!(TAGS_MIGRATION.contains("CREATE TABLE entry_tags"));
        assert!(TAGS_MIGRATION.contains("CREATE TABLE session_tags"));
        assert!(TAGS_MIGRATION.contains("CREATE TABLE session_facts"));
        assert!(TAGS_MIGRATION.contains("PRIMARY KEY (ingest_seq, origin)"));
        assert!(
            TAGS_MIGRATION.contains("PRIMARY KEY (vault_id, source, session, name, value, origin)")
        );
        assert!(TAGS_MIGRATION.contains("CHECK (name ~ '^[a-z][a-z0-9._-]{0,63}$')"));
        assert!(TAGS_MIGRATION.contains("CHECK (octet_length(value) BETWEEN 1 AND 4096)"));
        assert!(TAGS_MIGRATION.contains("CHECK (origin IN ('derived', 'added'))"));
        assert!(
            !TAGS_MIGRATION.contains("ALTER TABLE"),
            "no table of the store is changed"
        );
        assert!(MIGRATION.contains("CREATE TABLE raw_entries"));
        assert!(!MIGRATION.contains("tags"), "the entries hold no tag");
    }

    /// The migration that relaxes the constraint on the rules of an entry's tags.
    const RELAX_MIGRATION: &str = include_str!("../../migrations/0005_relax_entry_tags_rules.sql");

    /// The migration that validates that constraint and indexes the rules.
    const INDEX_MIGRATION: &str = include_str!("../../migrations/0006_index_entry_tags_rules.sql");

    /// What a migration runs: its text without the comment lines, its white
    /// space folded to single spaces.
    fn code_of(migration: &str) -> String {
        migration
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The condition of the partial index `name` made by `INDEX_MIGRATION`, and
    /// the columns it is over.
    fn partial_index(name: &str) -> (String, String) {
        let code = code_of(INDEX_MIGRATION);
        let from = code
            .find(&format!("CREATE INDEX {name} ON entry_tags"))
            .unwrap_or_else(|| panic!("the migration makes the index {name}"));
        let definition = code[from..]
            .split(';')
            .next()
            .expect("a split has a first part");
        let (head, condition) = definition
            .split_once(" WHERE ")
            .expect("the index is partial");
        let columns = head
            .split_once('(')
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(columns, _)| columns.to_owned())
            .expect("the index has columns");
        (columns, condition.to_owned())
    }

    #[test]
    fn the_migrations_of_the_rules_wait_a_bounded_time_for_their_lock_and_place_no_row() {
        let relax = code_of(RELAX_MIGRATION);
        let index = code_of(INDEX_MIGRATION);
        for (name, code) in [("the constraint", &relax), ("the indexes", &index)] {
            let bound = code
                .find("SET LOCAL lock_timeout = '5s'")
                .unwrap_or_else(|| panic!("{name} bounds its wait for the lock"));
            let first = code
                .find("ALTER TABLE")
                .expect("a statement of the migration");
            assert!(
                bound < first,
                "{name} bounds the wait before its first lock"
            );
            assert!(!code.contains("INSERT"), "{name} places no row");
        }
        // 0005 changes the constraint and nothing else, and reads no row for it.
        assert!(relax.contains("DROP CONSTRAINT entry_tags_rules_of_derived"));
        assert!(relax.contains(
            "ADD CONSTRAINT entry_tags_rules_of_added \
             CHECK (origin = 'derived' OR rules IS NULL) NOT VALID"
        ));
        assert!(!relax.contains("CREATE INDEX"));
        // 0006 validates it, builds the indexes in its transaction, and no more.
        assert!(index.contains("VALIDATE CONSTRAINT entry_tags_rules_of_added"));
        assert!(!index.contains("CONCURRENTLY"));
        assert!(!index.contains("DROP"));
        assert_eq!(index.matches("CREATE INDEX").count(), 2);
    }

    #[test]
    fn the_conditions_of_the_two_partial_indexes_are_the_constants_the_statements_write() {
        // The class that no rules have derived: the index is over the arrival
        // number alone, and the statement writes both its conditions.
        let (columns, condition) = partial_index("idx_entry_tags_not_derived");
        assert_eq!(columns, "ingest_seq");
        assert_eq!(condition, "origin = 'derived' AND rules IS NULL");
        for part in condition.split(" AND ") {
            assert!(
                STALE_ENTRIES_NOT_DERIVED.contains(&format!("t.{part}")),
                "{part} is a condition of the statement"
            );
        }
        // A class of one rules text: the index is over the rules and the arrival
        // number, its origin is a constant of the statement, and the equality on
        // the rules text holds the index's other condition.
        let (columns, condition) = partial_index("idx_entry_tags_derived_rules");
        assert_eq!(columns, "rules, ingest_seq");
        assert_eq!(condition, "origin = 'derived' AND rules IS NOT NULL");
        assert!(STALE_ENTRIES_LOWER.contains("t.origin = 'derived'"));
        assert!(STALE_ENTRIES_LOWER.contains("t.rules = $3::text"));
        assert!(!STALE_ENTRIES_LOWER.contains("t.rules IS NULL"));
        // The origin is never a parameter, or a reused plan could not use them.
        for statement in [STALE_ENTRIES_NOT_DERIVED, STALE_ENTRIES_LOWER] {
            assert!(statement.contains("WHERE t.origin = 'derived' AND "));
            assert!(!statement.contains("t.origin = $"));
        }
    }

    #[test]
    fn a_class_is_read_in_the_order_of_its_index_with_the_bound_on_both_tables() {
        let columns = entry_read_columns!();
        assert!(read_select!().starts_with(&format!("SELECT {columns} FROM raw_entries")));
        for column in columns.split(", ") {
            assert!(column.contains("raw_entries."), "{column} is qualified");
        }
        for statement in [STALE_ENTRIES_NOT_DERIVED, STALE_ENTRIES_LOWER] {
            assert!(statement.starts_with(&format!("SELECT {columns} FROM entry_tags AS t")));
            assert!(
                statement.contains("JOIN raw_entries ON raw_entries.ingest_seq = t.ingest_seq")
            );
            assert!(
                statement.contains("t.ingest_seq > $1::int8 AND raw_entries.ingest_seq > $1::int8")
            );
            assert!(statement.ends_with("ORDER BY t.ingest_seq LIMIT $2::int8"));
        }
    }

    #[test]
    fn what_arrived_after_a_snapshot_is_read_in_the_order_of_the_sessions_index() {
        let order = concat!("ORDER BY ", session_order!(), " LIMIT");
        for statement in [SESSION_ARRIVED_AFTER, SESSION_ARRIVED_AFTER_NEXT] {
            assert!(
                statement.contains("AND ingest_seq > $4::int8"),
                "{statement}"
            );
            assert!(statement.contains(order), "{statement}");
            assert!(!statement.contains("ORDER BY ingest_seq"), "{statement}");
        }
        assert!(SESSION_ARRIVED_AFTER_NEXT.contains(concat!(
            "(",
            session_order!(),
            ") > ($5::text, $6::int8, $7::int8)"
        )));
    }

    #[test]
    fn no_statement_that_finds_what_is_behind_names_a_vault() {
        for statement in [
            STALE_ENTRIES_NOT_DERIVED,
            STALE_ENTRIES_LOWER,
            STALE_SESSIONS,
            FILL,
            HIGHEST_ARRIVAL,
        ] {
            // No bind names a vault; the join of a session's rows on their
            // vault (`s.vault_id = h.vault_id`) is not a bind.
            assert!(!statement.contains("::uuid"), "{statement}");
            assert!(!statement.contains("vault_id = $"), "{statement}");
        }
    }

    #[test]
    fn the_statements_compare_the_rules_only_by_null_equality_and_membership() {
        for statement in [
            STALE_ENTRIES_NOT_DERIVED,
            STALE_ENTRIES_LOWER,
            ENTRY_TAGS_WRITE,
            STALE_SESSIONS,
            SESSION_FACTS_WRITABLE,
            FILL,
        ] {
            let text = statement.to_ascii_lowercase();
            for cut in [
                "split_part",
                "substr",
                "regexp",
                " like ",
                "left(",
                "right(",
                "position(",
                "strpos",
                "to_number",
            ] {
                assert!(!text.contains(cut), "{cut} in {statement}");
            }
        }
        assert!(
            ENTRY_TAGS_WRITE
                .ends_with("WHERE entry_tags.rules IS NULL OR entry_tags.rules = ANY($4::text[])")
        );
        assert!(STALE_SESSIONS.contains("s.vault_id IS NULL"));
        assert!(STALE_SESSIONS.contains("s.rules = ANY($1::text[])"));
        assert!(STALE_SESSIONS.contains("s.rules = ANY($2::text[]) AND s.folded <> h.entry_count"));
        assert!(SESSION_FACTS_WRITABLE.contains("rules = ANY($4::text[])"));
        assert!(SESSION_FACTS_WRITABLE.contains("rules = ANY($5::text[])"));
    }

    #[test]
    fn the_rows_an_entry_is_missing_are_placed_with_no_rules_in_one_window_and_kept_if_there() {
        assert!(FILL.contains("ON CONFLICT (ingest_seq, origin) DO NOTHING"));
        assert!(FILL.contains("SELECT e.ingest_seq, 'derived', NULL, '{}'::jsonb"));
        assert!(FILL.starts_with("INSERT INTO entry_tags (ingest_seq, origin, rules, tags)"));
        // Both bounds of the window, on both tables: the entries and their
        // derived rows.
        assert!(FILL.contains("WHERE e.ingest_seq > $1::int8 AND e.ingest_seq <= $2::int8"));
        assert!(FILL.contains(
            "NOT EXISTS (SELECT 1 FROM entry_tags AS t \
                       WHERE t.ingest_seq = e.ingest_seq AND t.origin = 'derived' \
                         AND t.ingest_seq > $1::int8 AND t.ingest_seq <= $2::int8)"
        ));
        // The origin is a constant, never a parameter.
        assert!(!FILL.contains("origin = $"));
        assert_eq!(FILL.matches('$').count(), 4, "the two bounds, twice");
        // The highest arrival number is the primary key read from its end.
        assert_eq!(
            HIGHEST_ARRIVAL,
            "SELECT ingest_seq FROM raw_entries ORDER BY ingest_seq DESC LIMIT 1"
        );
        // The migrations hold no such statement: a migration is frozen by its
        // checksum, so it could not be narrowed to a vault or fixed.
        for migration in [RELAX_MIGRATION, INDEX_MIGRATION] {
            assert!(!code_of(migration).contains("NOT EXISTS"));
        }
    }

    /// The script that grants the runtime role what it needs. This file is
    /// compiled again by `tests/postgres_service.rs` (by `#[path]`), where the
    /// crate's own constant is not a path of it, so its text is read here as it
    /// is, as in the crate's own embedding.
    const RUNTIME_GRANTS: &str = include_str!("../../sql/runtime_grants.sql");

    #[test]
    fn what_fill_and_the_guarded_write_need_is_what_the_runtime_role_is_granted() {
        // `FILL` reads the entries and inserts the derived rows; the guarded write
        // reads the row it meets and updates it. The role may delete none of them.
        assert!(
            RUNTIME_GRANTS.contains("GRANT SELECT, INSERT ON vaults, raw_entries, audit_events")
        );
        assert!(
            RUNTIME_GRANTS.contains("GRANT SELECT, INSERT, UPDATE ON entry_tags, session_facts")
        );
        let deletes: Vec<&str> = RUNTIME_GRANTS
            .lines()
            .filter(|line| !line.trim_start().starts_with("--") && line.contains("DELETE"))
            .collect();
        assert!(
            deletes.iter().all(|line| !line.contains("entry_tags")),
            "a derived row of an entry is never deleted by the runtime role: {deletes:?}"
        );
    }
}
