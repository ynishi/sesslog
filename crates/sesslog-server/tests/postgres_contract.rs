//! The PostgreSQL store against a database: every case of the contract suite of
//! `sesslog-core`, and the cases of the store itself.
//!
//! The tests need a PostgreSQL server that `SESSLOG_TEST_DATABASE_URL` names, so
//! each is ignored by a plain `cargo test`. `just rust-test-postgres` runs them,
//! and `just test-postgres-docker` starts a server for them. Every test uses
//! vaults no other run has used, so tests share one database and need no
//! cleanup.

use std::thread;
use std::time::Duration;

use sesslog_core::app::contract;
use sesslog_core::app::{RangeFilter, SessionScan, Store, StoreError};
use sesslog_core::domain::{EntryId, SessionKey, Source, VaultId};
use sesslog_server::PgStore;
use sqlx::{AssertSqlSafe, Row};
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
    PgHarness, at, block_on, entry, entry_with, fresh_vault, lock_key, shared, size, uuid_of,
    wait_until,
};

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
    times_come_back_as_put,
    vaults_are_apart,
    ingest_sequences_rise_in_arrival_order,
    scan_session_orders_by_stream_seq_ingest,
    scan_session_keeps_one_stream,
    scan_session_pages,
    scan_range_returns_arrival_order_after_a_cursor,
    scan_range_filters_by_source_and_time,
    writers_at_once_and_a_reader_following_the_range_cursor,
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

/// The lengths of the binary columns, the codec and the three times (as text the
/// database reads) of a row inserted by SQL.
struct Shape {
    entry_id: usize,
    session_key: usize,
    stream_key: usize,
    slot_key: usize,
    nonce: usize,
    codec: i16,
    event_time: Option<&'static str>,
    observed_at: &'static str,
    ingested_at: &'static str,
}

impl Shape {
    /// A row the tables take and the domain reads.
    fn valid() -> Self {
        Self {
            entry_id: 32,
            session_key: 16,
            stream_key: 16,
            slot_key: 16,
            nonce: 24,
            codec: 0,
            event_time: None,
            observed_at: "2024-01-01 00:00:00+00",
            ingested_at: "2024-01-01 00:00:00+00",
        }
    }
}

/// Inserts into `raw_entries`, by SQL, one row of this shape in `vault`, whose
/// entry identifier is the byte 7 repeated, after making the vault exist.
async fn insert_row(pool: &sqlx::PgPool, vault: VaultId, shape: &Shape) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO vaults (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(uuid_of(vault))
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO raw_entries (vault_id, entry_id, schema_ver, source, source_version, \
         session_key, stream_key, slot_key, seq, event_time, observed_at, codec, cipher, \
         key_id, nonce, raw_size, ciphertext, ingested_at) \
         VALUES ($1, $2, 1, 'claude-code', NULL, $3, $4, $5, 0, $8::timestamptz, \
         $9::timestamptz, $6, 1, 'k1', $7, 0, ''::bytea, $10::timestamptz)",
    )
    .bind(uuid_of(vault))
    .bind(vec![7_u8; shape.entry_id])
    .bind(vec![1_u8; shape.session_key])
    .bind(vec![2_u8; shape.stream_key])
    .bind(vec![3_u8; shape.slot_key])
    .bind(shape.codec)
    .bind(vec![4_u8; shape.nonce])
    .bind(shape.event_time)
    .bind(shape.observed_at)
    .bind(shape.ingested_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// The plan of a statement the store sends, with its parameters left open.
/// Rows that give the planner the statistics of a store in use: 8 vaults of
/// 500 entries each, over the three sources, 20 sessions, 3 streams, and a slot
/// and a sequence per entry. Every value keeps the checks of the table.
const SEED_FOR_PLANS: &str = "\
WITH vault AS (
    INSERT INTO vaults (vault_id)
    SELECT gen_random_uuid() FROM generate_series(1, 8)
    RETURNING vault_id
)
INSERT INTO raw_entries (
    vault_id, entry_id, schema_ver, source, source_version, session_key, stream_key,
    slot_key, seq, event_time, observed_at, codec, cipher, key_id, nonce, raw_size,
    ciphertext, ingested_at
)
SELECT
    vault.vault_id,
    decode(md5('entry' || n) || md5('id' || n), 'hex'),
    1,
    (ARRAY['claude-code', 'antigravity-cli', 'opencode'])[1 + n % 3],
    NULL,
    decode(md5('session' || (n % 20)), 'hex'),
    decode(md5('stream' || (n % 3)), 'hex'),
    decode(md5('slot' || n), 'hex'),
    n,
    timestamptz '2026-01-01 00:00:00+00' + n * interval '1 second',
    timestamptz '2026-01-01 00:00:00+00' + n * interval '1 second',
    0,
    1,
    'k1',
    decode(md5('nonce' || n) || '0000000000000000', 'hex'),
    0,
    '\\x00'::bytea,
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

database_tests! {
    fn session_heads_count_only_the_rows_inserted() {
        let store = &shared().store;
        let vault = fresh_vault();
        let first = entry_with(|parts| {
            parts.raw_size = size(10);
            parts.event_time = Some(at(1_000));
        });
        let second = entry_with(|parts| {
            parts.raw_size = size(20);
            parts.observed_at = at(2_000);
        });
        let third = entry_with(|parts| {
            parts.raw_size = size(30);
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
        let vault = fresh_vault();
        let pool = &shared().pool;
        // A row the tables take, with a codec no version of the domain knows.
        block_on(insert_row(pool, vault, &Shape { codec: 99, ..Shape::valid() })).unwrap();

        let store = &shared().store;
        let by_id = block_on(store.get_by_id(vault, EntryId::from_array([7; EntryId::LEN])));
        assert!(matches!(by_id, Err(StoreError::Corrupt(_))), "got {by_id:?}");
        let limit = std::num::NonZeroU32::MIN;
        let by_range = block_on(store.scan_range(vault, RangeFilter::default(), None, limit));
        assert!(matches!(by_range, Err(StoreError::Corrupt(_))), "got {by_range:?}");
        let scan = SessionScan {
            source: Source::ClaudeCode,
            session_key: SessionKey::from_array([1; SessionKey::LEN]),
            stream_key: None,
        };
        let by_session = block_on(store.scan_session(vault, scan, None, limit));
        assert!(matches!(by_session, Err(StoreError::Corrupt(_))), "got {by_session:?}");
    }

    fn the_ciphertext_column_is_stored_without_compression() {
        let storage: String = block_on(
            sqlx::query_scalar(
                "SELECT attstorage::text FROM pg_attribute \
                 WHERE attrelid = 'raw_entries'::regclass AND attname = 'ciphertext'",
            )
            .fetch_one(&shared().pool),
        )
        .unwrap();
        assert_eq!(storage, "e", "external: out of line, never compressed");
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
            ("get_by_id", sql::GET, "raw_entries_pkey", false),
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
                assert!(plan.contains(index), "{name} does not read through {index}:\n{plan}");
                if ordered {
                    assert!(!plan.contains("Sort"), "{name} sorts:\n{plan}");
                }
            }
            tx.rollback().await.unwrap();
        });
    }

    fn the_tables_refuse_a_binary_value_of_the_wrong_length() {
        let vault = fresh_vault();
        let pool = &shared().pool;
        // The right lengths are taken, so a refusal below is the length's.
        block_on(insert_row(pool, vault, &Shape::valid())).unwrap();
        let wrong = [
            ("entry_id", Shape { entry_id: 31, ..Shape::valid() }),
            ("session_key", Shape { session_key: 15, ..Shape::valid() }),
            ("stream_key", Shape { stream_key: 17, ..Shape::valid() }),
            ("slot_key", Shape { slot_key: 0, ..Shape::valid() }),
            ("nonce", Shape { nonce: 23, ..Shape::valid() }),
        ];
        for (column, shape) in wrong {
            let refused = block_on(insert_row(pool, vault, &shape)).unwrap_err();
            let is_check = refused
                .as_database_error()
                .is_some_and(|error| error.is_check_violation());
            assert!(is_check, "{column} of the wrong length: {refused}");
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
        block_on(insert_row(pool, vault, &ends)).unwrap();
        // sqlx panics when it decodes these, so the tables must not hold them.
        let outside = ["infinity", "-infinity", "10000-01-01 00:00:00+00", "0001-01-01 00:00:00+00 BC"];
        for time in outside {
            let shapes = [
                ("event_time", Shape { event_time: Some(time), ..Shape::valid() }),
                ("observed_at", Shape { observed_at: time, ..Shape::valid() }),
                ("ingested_at", Shape { ingested_at: time, ..Shape::valid() }),
            ];
            for (column, shape) in shapes {
                let refused = block_on(insert_row(pool, vault, &shape)).unwrap_err();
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
