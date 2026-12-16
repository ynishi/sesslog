//! The PostgreSQL store against a database: every case of the contract suite of
//! `sesslog-core`, search included, and the cases of the store itself.
//!
//! The tests need a PostgreSQL server that `SESSLOG_TEST_DATABASE_URL` names, so
//! each is ignored by a plain `cargo test`. `just rust-test-postgres` runs them,
//! and `just test-postgres-docker` starts a server for them. Every test uses
//! vaults no other run has used, so tests share one database and need no
//! cleanup.
//!
//! The database must have a character type that makes trigrams of text outside
//! ASCII (a UTF-8 locale, as the `postgres` image has): the test
//! `the_trigram_index_can_serve_a_japanese_word_of_three_characters` says so
//! when it does not, and the module doc of the store says what that costs.

use std::num::NonZeroU32;
use std::thread;
use std::time::Duration;

use sesslog_core::app::contract;
use sesslog_core::app::{
    RangeFilter, SearchFilter, SearchQuery, SearchText, SessionScan, Store, StoreError,
};
use sesslog_core::domain::{EntryId, Host, Profile, SessionId, Source, VaultId};
use sesslog_server::PgStore;
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool, Row};
use time::OffsetDateTime;

/// The time this many microseconds after the Unix epoch, as the database
/// returns it.
fn micros_after_epoch(micros: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000).unwrap()
}

/// The statements of the store, as the store sends them. The test that plans
/// them takes the text from the store's own file, so it plans what runs. The
/// unit tests of that file are compiled in here too, so they also run in this
/// binary.
#[allow(dead_code)]
#[path = "../src/postgres/sql.rs"]
mod sql;

mod support;

use support::{
    PgHarness, at, block_on, entry, entry_with, fresh_vault, lock_key, raw_of_len, raw_text,
    shared, uuid_of, wait_until,
};

/// The two settings a batch sets for its transaction, as this session of the
/// pool has them now.
async fn index_write_settings(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT current_setting('gin_pending_list_limit') || ' / ' || current_setting('work_mem')",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// One test for each case of the contract suite, run against the PostgreSQL
/// store.
macro_rules! contract_cases {
    ($($case:ident),* $(,)?) => {
        $(
            #[test]
            #[ignore = "needs a PostgreSQL database: run with `just rust-test-postgres`"]
            fn $case() {
                contract::$case(&PgHarness);
            }
        )*
    };
}

/// Tests of the store itself, each ignored without a database.
macro_rules! database_tests {
    ($($(#[$meta:meta])* fn $name:ident() $body:block)*) => {
        $(
            #[test]
            #[ignore = "needs a PostgreSQL database: run with `just rust-test-postgres`"]
            $(#[$meta])*
            fn $name() $body
        )*
    };
}

contract_cases! {
    put_batch_stores_a_new_batch,
    put_batch_skips_what_is_stored_and_stores_the_rest,
    put_batch_of_nothing_stores_nothing,
    get_by_id_returns_the_entry_as_put,
    every_field_comes_back_as_put,
    times_come_back_as_put,
    raw_comes_back_byte_for_byte,
    vaults_are_apart,
    ingest_sequences_rise_in_arrival_order,
    scan_session_orders_by_stream_seq_ingest,
    scan_session_keeps_one_stream,
    scan_session_pages,
    scan_range_returns_arrival_order_after_a_cursor,
    scan_range_filters_by_source_and_time,
    search_finds_a_text_without_regard_to_ascii_case,
    search_finds_a_japanese_term_of_three_characters,
    search_finds_a_term_of_two_characters,
    search_misses_what_is_not_there,
    search_filters_by_source_host_profile_and_session,
    search_filters_by_the_time_window,
    search_lists_newest_first_and_pages,
    search_keeps_vaults_apart,
    search_reads_a_raw_that_is_not_utf8_as_lossy_text,
    a_nul_in_the_raw_is_not_part_of_the_search_text,
    search_keeps_to_the_tags_of_an_entry,
    search_keeps_to_the_tags_of_a_session,
    search_finds_by_tags_without_a_text,
    search_by_time_lists_by_effective_time_and_pages,
    writers_at_once_and_a_reader_following_the_range_cursor,
    held_answers_what_put_stored_or_found_stored,
    held_answers_nothing_that_was_never_put,
    held_keeps_vaults_apart,
    held_answers_a_set_of_the_most_identifiers,
}

/// What `session_heads` and the entries of a session say of it, in the same
/// order: the count, the bytes, the first and last event time, the first and
/// last time of ingest, and the last ingest sequence.
type Head = (
    i64,
    i64,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
    OffsetDateTime,
    OffsetDateTime,
    i64,
);

/// What a row inserted by SQL has that the tests vary: the identifier (the
/// entry's own unless given), the schema version, the size, and the three times
/// as text the database reads.
struct Shape {
    entry_id: Option<Vec<u8>>,
    schema_ver: i16,
    raw_size: i32,
    event_time: Option<&'static str>,
    observed_at: &'static str,
    ingested_at: &'static str,
}

impl Shape {
    /// A row the tables take and the domain reads.
    fn valid() -> Self {
        Self {
            entry_id: None,
            schema_ver: 1,
            raw_size: 0,
            event_time: None,
            observed_at: "2024-01-01 00:00:00+00",
            ingested_at: "2024-01-01 00:00:00+00",
        }
    }
}

/// Inserts into `raw_entries`, by SQL, the row of `entry` in `vault` with the
/// variations of `shape`, after making the vault exist. The raw bytes of `entry`
/// are text, so `raw` holds them and `raw_bytes` is null.
async fn insert_row(
    pool: &sqlx::PgPool,
    vault: VaultId,
    entry: &sesslog_core::domain::Entry,
    shape: &Shape,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO vaults (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(uuid_of(vault))
        .execute(pool)
        .await?;
    let entry_id = shape
        .entry_id
        .clone()
        .unwrap_or_else(|| entry.entry_id().as_array().to_vec());
    sqlx::query(
        "INSERT INTO raw_entries (vault_id, entry_id, schema_ver, source, host, session, \
         stream, slot, seq, event_time, observed_at, raw, raw_size, ingested_at) \
         VALUES ($1, $2, $3, 'claude-code', $4, $5, $6, $7, 0, $8::timestamptz, \
         $9::timestamptz, $10, $11, $12::timestamptz)",
    )
    .bind(uuid_of(vault))
    .bind(entry_id)
    .bind(shape.schema_ver)
    .bind(entry.host().as_str())
    .bind(entry.session().as_str())
    .bind(entry.stream().as_str())
    .bind(entry.slot().as_str())
    .bind(shape.event_time)
    .bind(shape.observed_at)
    .bind(entry.raw().as_text().expect("text raw bytes"))
    .bind(shape.raw_size)
    .bind(shape.ingested_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// The plan of a statement the store sends, with its parameters left open.
/// Rows that give the planner the statistics of a store in use: 8 vaults of
/// 500 entries each, over the three sources, 2 hosts, 20 sessions, 3 streams,
/// and a slot, a sequence and a short text per entry. Every value keeps the
/// checks of the table.
const SEED_FOR_PLANS: &str = "\
WITH vault AS (
    INSERT INTO vaults (vault_id)
    SELECT gen_random_uuid() FROM generate_series(1, 8)
    RETURNING vault_id
)
INSERT INTO raw_entries (
    vault_id, entry_id, schema_ver, source, host, session, stream, slot, seq,
    event_time, observed_at, raw, raw_size, ingested_at
)
SELECT
    vault.vault_id,
    decode(md5('entry' || n) || md5('id' || n), 'hex'),
    1,
    (ARRAY['claude-code', 'antigravity-cli', 'opencode'])[1 + n % 3],
    'host-' || (n % 2),
    'session-' || (n % 20),
    'stream-' || (n % 3),
    'slot-' || n,
    n,
    timestamptz '2026-01-01 00:00:00+00' + n * interval '1 second',
    timestamptz '2026-01-01 00:00:00+00' + n * interval '1 second',
    'a line of invented text number ' || n,
    0,
    timestamptz '2026-01-02 00:00:00+00'
FROM vault, generate_series(1, 500) AS n";

async fn plan_of(tx: &mut sqlx::PgTransaction<'_>, statement: &str) -> String {
    let rows = sqlx::raw_sql(AssertSqlSafe(format!("EXPLAIN (GENERIC_PLAN) {statement}")))
        .fetch_all(&mut **tx)
        .await
        .expect("the plan of a statement of the store");
    rows.iter()
        .map(|row| row.try_get::<String, _>(0).expect("a line of a plan"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The identifiers a search finds, newest first, all in one page.
fn found(store: &PgStore, vault: VaultId, text: &str) -> Vec<EntryId> {
    let query = SearchQuery::new(SearchText::new(text).unwrap(), SearchFilter::default());
    let page = block_on(store.search(vault, &query, NonZeroU32::MAX, None)).unwrap();
    page.entries()
        .iter()
        .map(|stored| stored.entry().entry_id())
        .collect()
}

database_tests! {
    fn session_heads_count_only_the_rows_inserted() {
        let store = &shared().store;
        let vault = fresh_vault();
        let first = entry_with(|parts| {
            parts.raw = raw_of_len(10);
            parts.event_time = Some(at(1_000));
        });
        let second = entry_with(|parts| {
            parts.raw = raw_of_len(20);
            parts.observed_at = at(2_000);
        });
        let third = entry_with(|parts| {
            parts.raw = raw_of_len(30);
            parts.event_time = Some(at(3_000));
        });
        block_on(store.put_batch(vault, vec![first.clone(), second.clone()])).unwrap();
        // The resend repeats two entries and brings one new one.
        let outcome = block_on(store.put_batch(vault, vec![first, second, third])).unwrap();
        assert_eq!(outcome.stored().len(), 1);

        let pool = &shared().pool;
        let heads: Head = block_on(
            sqlx::query_as(
                "SELECT entry_count, raw_bytes_total, first_event_time, last_event_time, \
                 first_ingested_at, last_ingested_at, last_ingest_seq \
                 FROM session_heads WHERE vault_id = $1",
            )
            .bind(uuid_of(vault))
            .fetch_one(pool),
        )
        .unwrap();
        let entries: Head = block_on(
            sqlx::query_as(
                "SELECT count(*), sum(raw_size)::int8, min(event_time), max(event_time), \
                 min(ingested_at), max(ingested_at), max(ingest_seq) \
                 FROM raw_entries WHERE vault_id = $1",
            )
            .bind(uuid_of(vault))
            .fetch_one(pool),
        )
        .unwrap();

        assert_eq!(heads, entries, "the head says what the entries say");
        assert_eq!(heads.0, 3, "each entry is counted once");
        assert_eq!(heads.1, 60, "each entry's bytes are counted once");
        assert_eq!(heads.2, Some(micros_after_epoch(1_000)));
        assert_eq!(heads.3, Some(micros_after_epoch(3_000)));
        assert!(heads.4 < heads.5, "the two batches have two times of ingest");
    }

    fn a_session_head_holds_the_host_and_the_profile_of_the_latest_entry() {
        let store = &shared().store;
        let vault = fresh_vault();
        let write = |host: &str, profile: Option<&str>, session: &str| {
            entry_with(|parts| {
                parts.host = Host::new(host).unwrap();
                parts.profile = profile.map(|profile| Profile::new(profile).unwrap());
                parts.session = SessionId::new(session).unwrap();
            })
        };
        let head_of = |session: &str| -> (String, Option<String>) {
            block_on(
                sqlx::query_as(
                    "SELECT host, profile FROM session_heads \
                     WHERE vault_id = $1 AND session = $2",
                )
                .bind(uuid_of(vault))
                .bind(session.to_owned())
                .fetch_one(&shared().pool),
            )
            .unwrap()
        };

        block_on(store.put_batch(vault, vec![write("laptop", Some("work"), "one")])).unwrap();
        assert_eq!(head_of("one"), ("laptop".to_owned(), Some("work".to_owned())));
        // A later entry of the session, from another machine and with no profile.
        block_on(store.put_batch(vault, vec![write("desktop", None, "one")])).unwrap();
        assert_eq!(head_of("one"), ("desktop".to_owned(), None));
        // Within one batch the entry that arrives last decides.
        block_on(store.put_batch(
            vault,
            vec![
                write("laptop", Some("work"), "two"),
                write("server", Some("ci"), "two"),
            ],
        ))
        .unwrap();
        assert_eq!(head_of("two"), ("server".to_owned(), Some("ci".to_owned())));
        // A resend of an entry already stored changes nothing.
        let again = write("desktop", None, "three");
        block_on(store.put_batch(vault, vec![again.clone()])).unwrap();
        let moved = entry_with(|parts| {
            parts.host = Host::new("elsewhere").unwrap();
            parts.slot = again.slot().clone();
            parts.session = again.session().clone();
            parts.raw = again.raw().clone();
        });
        assert_eq!(moved.entry_id(), again.entry_id(), "the host is not in the identifier");
        let outcome = block_on(store.put_batch(vault, vec![moved])).unwrap();
        assert!(outcome.stored().is_empty());
        assert_eq!(head_of("three"), ("desktop".to_owned(), None));
    }

    fn opening_a_migrated_database_again_changes_nothing() {
        let pool = &shared().pool;
        let read = || {
            block_on(
                sqlx::query_as::<_, (i64, bool, String, String)>(
                    "SELECT version, success, encode(checksum, 'hex'), installed_on::text \
                     FROM _sqlx_migrations ORDER BY version",
                )
                .fetch_all(pool),
            )
            .unwrap()
        };
        let before = read();
        assert!(!before.is_empty(), "the migrations are recorded");
        block_on(PgStore::open(pool.clone())).unwrap();
        assert_eq!(read(), before);
    }

    fn a_stored_value_that_is_no_domain_value_is_corrupt() {
        let pool = &shared().pool;
        let store = &shared().store;
        let limit = NonZeroU32::MIN;

        // A row the tables take, with a schema version no version of the domain
        // knows, and a row whose identifier is not that of its content.
        for (name, shape) in [
            ("a schema version no one knows", Shape { schema_ver: 99, ..Shape::valid() }),
            (
                "an identifier that is not the content's",
                Shape { entry_id: Some(vec![7; EntryId::LEN]), ..Shape::valid() },
            ),
        ] {
            let vault = fresh_vault();
            let stored = entry();
            block_on(insert_row(pool, vault, &stored, &shape)).unwrap();

            let id = EntryId::from_array(
                <[u8; EntryId::LEN]>::try_from(
                    shape.entry_id.as_deref().unwrap_or(stored.entry_id().as_array()),
                )
                .unwrap(),
            );
            let by_id = block_on(store.get_by_id(vault, id));
            assert!(matches!(by_id, Err(StoreError::Corrupt(_))), "{name}: {by_id:?}");
            let by_range = block_on(store.scan_range(vault, RangeFilter::default(), None, limit));
            assert!(matches!(by_range, Err(StoreError::Corrupt(_))), "{name}: {by_range:?}");
            let scan = SessionScan {
                source: Source::ClaudeCode,
                session: stored.session().clone(),
                stream: None,
            };
            let by_session = block_on(store.scan_session(vault, scan, None, limit));
            assert!(matches!(by_session, Err(StoreError::Corrupt(_))), "{name}: {by_session:?}");
            let query = SearchQuery::new(
                SearchText::new("n").unwrap(),
                SearchFilter::default(),
            );
            let by_search = block_on(store.search(vault, &query, limit, None));
            assert!(matches!(by_search, Err(StoreError::Corrupt(_))), "{name}: {by_search:?}");
        }
    }

    fn the_raw_bytes_are_in_the_text_column_and_in_the_bytes_column_only_when_the_text_is_not_them() {
        let store = &shared().store;
        let vault = fresh_vault();
        let with_raw = |bytes: &[u8]| {
            entry_with(|parts| parts.raw = sesslog_core::domain::Raw::new(bytes.to_vec()).unwrap())
        };
        let batch = vec![
            with_raw(b"{\"a\":1}"),
            with_raw(b"a\0b"),
            with_raw(b"\xFFx"),
            with_raw(b"\xFF\0x"),
        ];
        block_on(store.put_batch(vault, batch)).unwrap();
        let rows: Vec<(String, Option<Vec<u8>>, i32)> = block_on(
            sqlx::query_as(
                "SELECT raw, raw_bytes, raw_size FROM raw_entries \
                 WHERE vault_id = $1 ORDER BY ingest_seq",
            )
            .bind(uuid_of(vault))
            .fetch_all(&shared().pool),
        )
        .unwrap();
        assert_eq!(
            rows,
            [
                ("{\"a\":1}".to_owned(), None, 7),
                ("ab".to_owned(), Some(b"a\0b".to_vec()), 3),
                ("\u{FFFD}x".to_owned(), Some(b"\xFFx".to_vec()), 2),
                ("\u{FFFD}x".to_owned(), Some(b"\xFF\0x".to_vec()), 3),
            ]
        );
    }

    fn the_text_of_a_search_is_not_a_pattern() {
        let store = &shared().store;
        let vault = fresh_vault();
        let entries: Vec<_> = [
            "progress 100% done",
            "progress 1000 done",
            "snake_case name",
            "snakeXcase name",
            "path C:\\dir\\file",
            "path C:dirfile",
        ]
        .iter()
        .map(|text| entry_with(|parts| parts.raw = raw_text(text)))
        .collect();
        block_on(store.put_batch(vault, entries.clone())).unwrap();

        assert_eq!(found(store, vault, "100%"), [entries[0].entry_id()], "a percent sign");
        assert_eq!(found(store, vault, "snake_case"), [entries[2].entry_id()], "an underscore");
        assert_eq!(found(store, vault, "C:\\dir"), [entries[4].entry_id()], "a backslash");
        assert_eq!(found(store, vault, "%").len(), 1, "a percent sign alone is a character");
        assert_eq!(found(store, vault, "_").len(), 1, "an underscore alone is a character");
        // Not a pattern at all: the two letters of a wildcard in the middle.
        assert!(found(store, vault, "1%0").is_empty());
    }

    fn the_trigram_index_can_serve_a_japanese_word_of_three_characters() {
        // `show_trgm` is what `pg_trgm` makes of a text for the index. A database
        // whose character type is `C` makes none of text outside ASCII (every
        // such character is a separator), and a search for a Japanese term is
        // then answered by reading every row: the module doc of the store says
        // so. The databases this crate is run against must not be one.
        let trigrams: Vec<String> = block_on(
            sqlx::query_scalar("SELECT show_trgm($1::text)")
                .bind("見直し")
                .fetch_one(&shared().pool),
        )
        .unwrap();
        // A word of three characters makes four trigrams (two with the padding
        // before it, itself, one with the padding after it). `show_trgm` prints
        // a trigram of characters outside ASCII as a hash, so they are counted,
        // not compared.
        assert_eq!(
            trigrams.len(),
            4,
            "show_trgm of a Japanese word of three characters is {trigrams:?}: the database's \
             character type makes no trigram of it, so make the database with a UTF-8 locale"
        );
        let index: Option<String> = block_on(
            sqlx::query_scalar(
                "SELECT indexdef FROM pg_indexes \
                 WHERE tablename = 'raw_entries' AND indexname = 'idx_raw_entries_raw_trgm'",
            )
            .fetch_optional(&shared().pool),
        )
        .unwrap();
        assert!(
            index.is_some_and(|definition| definition.contains("gin_trgm_ops")),
            "the trigram index of the entries exists"
        );
    }

    fn the_raw_text_is_a_text_column_stored_in_the_default_way() {
        let types: Vec<(String, String)> = block_on(
            sqlx::query_as(
                "SELECT attname::text, atttypid::regtype::text FROM pg_attribute \
                 WHERE attrelid = 'raw_entries'::regclass AND attname IN ('raw', 'raw_bytes') \
                 ORDER BY attname",
            )
            .fetch_all(&shared().pool),
        )
        .unwrap();
        assert_eq!(
            types,
            [
                ("raw".to_owned(), "text".to_owned()),
                ("raw_bytes".to_owned(), "bytea".to_owned()),
            ],
            "text, never jsonb"
        );
        let storage: String = block_on(
            sqlx::query_scalar(
                "SELECT attstorage::text FROM pg_attribute \
                 WHERE attrelid = 'raw_entries'::regclass AND attname = 'raw'",
            )
            .fetch_one(&shared().pool),
        )
        .unwrap();
        assert_eq!(storage, "x", "extended: compressed out of line when large");
    }

    fn the_label_columns_are_ordered_by_bytes() {
        let collations: Vec<(String, String)> = block_on(
            sqlx::query_as(
                "SELECT a.attname::text, coalesce(c.collname, 'default') \
                 FROM pg_attribute a LEFT JOIN pg_collation c ON c.oid = a.attcollation \
                 WHERE a.attrelid = 'raw_entries'::regclass \
                   AND a.attname IN ('host', 'profile', 'session', 'parent_session', 'stream', 'slot') \
                 ORDER BY a.attname",
            )
            .fetch_all(&shared().pool),
        )
        .unwrap();
        assert_eq!(collations.len(), 6);
        for (column, collation) in collations {
            assert_eq!(collation, "C", "{column}");
        }
    }

    fn the_ingest_sequence_is_handed_out_one_at_a_time() {
        let cache: i64 = block_on(
            sqlx::query_scalar(
                "SELECT seqcache FROM pg_sequence \
                 WHERE seqrelid = pg_get_serial_sequence('raw_entries', 'ingest_seq')::regclass",
            )
            .fetch_one(&shared().pool),
        )
        .unwrap();
        assert_eq!(cache, 1);
    }

    fn each_scan_reads_through_its_index() {
        // Which index each statement reads through, as the module doc of the
        // store says. Sequential scans, sorts and bitmap scans are switched off
        // for this transaction only, so nothing leaks into the shared pool and
        // the plan shows the index a statement can use and whether it must sort.
        // Turning off sorts and bitmap scans does not weaken the claim that a
        // scan has no `Sort`: a disabled sort is only made very costly, so a plan
        // still has a `Sort` node when no path gives the order, and the
        // assertion below fails then. Bitmap scans are off so that the plan
        // names an index scan, whose order is the index's.
        let statements = [
            ("get_by_id", sql::GET, "uq_raw_entries_entry", false),
            ("scan_session", sql::SESSION_ALL, "idx_raw_entries_session_scan", true),
            ("scan_session after", sql::SESSION_ALL_AFTER, "idx_raw_entries_session_scan", true),
            ("scan_session stream", sql::SESSION_STREAM, "idx_raw_entries_session_scan", true),
            (
                "scan_session stream after",
                sql::SESSION_STREAM_AFTER,
                "idx_raw_entries_session_scan",
                true,
            ),
            ("scan_range", sql::RANGE_FIRST, "idx_raw_entries_vault_ingest_seq", true),
            ("scan_range after", sql::RANGE_AFTER, "idx_raw_entries_vault_ingest_seq", true),
        ];
        block_on(async {
            let mut tx = shared().pool.begin().await.unwrap();
            sqlx::query("SET LOCAL enable_seqscan = off")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("SET LOCAL enable_sort = off")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("SET LOCAL enable_bitmapscan = off")
                .execute(&mut *tx)
                .await
                .unwrap();
            // The planner chooses by its statistics. On a table it has no
            // statistics of, every index that matches the vault looks as cheap
            // as any other, and it may plan `get_by_id` through an index that
            // narrows by the vault alone. So the table is given the shape a
            // store has (several vaults, sources, sessions and streams, many
            // entries each) and analysed, in this transaction: `ANALYZE`
            // counts the rows this transaction inserted, and the rollback
            // below takes the rows and the column statistics away again. The
            // row and page counts in `pg_class` are written in place and stay
            // until the next vacuum or analyze; they only change the planner's
            // estimates for later queries.
            sqlx::query(SEED_FOR_PLANS).execute(&mut *tx).await.unwrap();
            sqlx::query("ANALYZE raw_entries")
                .execute(&mut *tx)
                .await
                .unwrap();
            for (name, statement, index, ordered) in statements {
                let plan = plan_of(&mut tx, statement).await;
                // The arrival number is the primary key, so its index gives a
                // range scan the same order with the vault as a filter. Which
                // of the two the planner takes for a range scan is its choice
                // by the statistics; both read in order, with no sort.
                let through = plan.contains(index)
                    || (name.starts_with("scan_range") && plan.contains("raw_entries_pkey"));
                assert!(through, "{name} does not read through {index}:\n{plan}");
                if ordered {
                    assert!(!plan.contains("Sort"), "{name} sorts:\n{plan}");
                }
            }
            tx.rollback().await.unwrap();
        });
    }

    fn the_tables_refuse_an_identifier_of_the_wrong_length_and_a_negative_size() {
        let vault = fresh_vault();
        let pool = &shared().pool;
        // The right length is taken, so a refusal below is the length's.
        block_on(insert_row(pool, vault, &entry(), &Shape::valid())).unwrap();
        let wrong = [
            ("entry_id of 31 bytes", Shape { entry_id: Some(vec![1; 31]), ..Shape::valid() }),
            ("entry_id of 33 bytes", Shape { entry_id: Some(vec![1; 33]), ..Shape::valid() }),
            ("a negative raw_size", Shape { raw_size: -1, ..Shape::valid() }),
        ];
        for (name, shape) in wrong {
            let refused = block_on(insert_row(pool, vault, &entry(), &shape)).unwrap_err();
            let is_check = refused
                .as_database_error()
                .is_some_and(|error| error.is_check_violation());
            assert!(is_check, "{name}: {refused}");
        }
    }

    fn the_tables_refuse_a_time_outside_the_range_of_the_domain() {
        let vault = fresh_vault();
        let pool = &shared().pool;
        // The ends of the range are taken, so a refusal below is the range's.
        let ends = Shape {
            event_time: Some("0001-01-01 00:00:00+00"),
            observed_at: "9999-12-31 23:59:59.999999+00",
            ..Shape::valid()
        };
        block_on(insert_row(pool, vault, &entry(), &ends)).unwrap();
        // sqlx panics when it decodes these, so the tables must not hold them.
        let outside = ["infinity", "-infinity", "10000-01-01 00:00:00+00", "0001-01-01 00:00:00+00 BC"];
        for time in outside {
            let shapes = [
                ("event_time", Shape { event_time: Some(time), ..Shape::valid() }),
                ("observed_at", Shape { observed_at: time, ..Shape::valid() }),
                ("ingested_at", Shape { ingested_at: time, ..Shape::valid() }),
            ];
            for (column, shape) in shapes {
                let refused = block_on(insert_row(pool, vault, &entry(), &shape)).unwrap_err();
                let is_check = refused
                    .as_database_error()
                    .is_some_and(|error| error.is_check_violation());
                assert!(is_check, "{column} of {time}: {refused}");
            }
        }
    }

    fn a_cancelled_write_does_not_hold_the_vault() {
        let shared = shared();
        let store = shared.store.clone();
        let vault = fresh_vault();
        let (class, key) = lock_key(vault);

        // An SQL session holds the lock of the vault.
        let mut holder = block_on(shared.pool.begin()).unwrap();
        block_on(
            sqlx::query("SELECT pg_advisory_xact_lock($1::int4, $2::int4)")
                .bind(class)
                .bind(key)
                .execute(&mut *holder),
        )
        .unwrap();

        // A batch is put and waits for the lock; the call is then dropped.
        let dropped = entry();
        let call = {
            let (store, batch) = (store.clone(), vec![dropped.clone()]);
            shared.runtime.spawn(async move { store.put_batch(vault, batch).await })
        };
        let waiting = || -> bool {
            let waiters: i64 = block_on(
                sqlx::query_scalar(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
                     AND objsubid = 2 \
                     AND classid::int8 = ($1::int8 & 4294967295) \
                     AND objid::int8 = ($2::int8 & 4294967295)",
                )
                .bind(i64::from(class))
                .bind(i64::from(key))
                .fetch_one(&shared.pool),
            )
            .unwrap();
            waiters > 0
        };
        wait_until("the batch waits for the lock", Duration::from_secs(10), waiting);
        call.abort();
        wait_until("the call is dropped", Duration::from_secs(10), || call.is_finished());

        // The lock is released: the task of the dropped call goes on.
        block_on(holder.commit()).unwrap();
        let stored = || {
            block_on(store.get_by_id(vault, dropped.entry_id()))
                .unwrap()
                .is_some()
        };
        wait_until("the dropped batch is stored by its task", Duration::from_secs(10), stored);

        // Another writer of the vault goes on after it.
        let next = entry();
        let second = {
            let (store, batch) = (store.clone(), vec![next.clone()]);
            shared.runtime.spawn(async move { store.put_batch(vault, batch).await })
        };
        wait_until("a second writer stores its batch", Duration::from_secs(10), || {
            second.is_finished()
        });
        let outcome = block_on(second).unwrap().unwrap();
        assert_eq!(outcome.stored(), [next.entry_id()]);
    }

    fn a_batch_leaves_the_settings_of_its_connection_as_they_were() {
        // The migrations are applied before a store connects to them.
        shared();
        let url = std::env::var(support::URL_VARIABLE).unwrap();
        let vault = fresh_vault();
        let put = entry();
        let (before, outcome, after) = block_on(async {
            // One connection, so the batch and both reads share a session.
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&url)
                .await
                .unwrap();
            let store = PgStore::connect(pool.clone()).await.unwrap();
            let before = index_write_settings(&pool).await;
            let outcome = store.put_batch(vault, vec![put.clone()]).await.unwrap();
            let after = index_write_settings(&pool).await;
            (before, outcome, after)
        });
        assert_eq!(outcome.stored(), [put.entry_id()]);
        assert_eq!(after, before);
    }

    fn the_time_of_ingest_does_not_go_back_with_the_ingest_sequence() {
        const WRITERS: usize = 2;
        const BATCHES: usize = 20;
        const PER_BATCH: usize = 5;
        let store = &shared().store;
        let vault = fresh_vault();
        thread::scope(|scope| {
            for _ in 0..WRITERS {
                scope.spawn(|| {
                    for _ in 0..BATCHES {
                        let batch = (0..PER_BATCH).map(|_| entry()).collect();
                        block_on(store.put_batch(vault, batch)).unwrap();
                    }
                });
            }
        });
        let times: Vec<OffsetDateTime> = block_on(
            sqlx::query_scalar(
                "SELECT ingested_at FROM raw_entries WHERE vault_id = $1 ORDER BY ingest_seq",
            )
            .bind(uuid_of(vault))
            .fetch_all(&shared().pool),
        )
        .unwrap();
        assert_eq!(times.len(), WRITERS * BATCHES * PER_BATCH);
        assert!(
            times.windows(2).all(|pair| pair[0] <= pair[1]),
            "the time of ingest went back as the ingest sequence rose"
        );
    }
}
