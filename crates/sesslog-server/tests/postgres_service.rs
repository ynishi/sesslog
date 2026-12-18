//! The key store, the session list and the HTTP service against PostgreSQL.
//!
//! The tests need a PostgreSQL server that `SESSLOG_TEST_DATABASE_URL` names, so
//! each is ignored by a plain `cargo test`. `just rust-test-postgres` runs them
//! beside the contract suite of the store, and `just test-postgres-docker`
//! starts a server for them. Every test uses vaults no other run has used, so
//! tests share one database. One test stores rows that are no valid key; a
//! [`CorruptRows`] guard deletes them and makes that test and the list of every
//! vault take turns.
//!
//! The statements are taken from their own files by `#[path]`, so the plans are
//! of what runs. The unit tests of those files are compiled in here too, so they
//! also run in this binary.
//!
//! The audit events share the database with every other test and with earlier
//! runs, and are never deleted but by the prune test. The tests of the failure
//! events therefore time them in a minute of their own, far from now (the unique
//! index is over the minute), and the tests of the other events use vaults no
//! run has used. The role test needs a database user that may create roles, as
//! the `postgres` user of the recipe and of CI does; it leaves the group role
//! `sesslog_service` in the server, as the deployment does, and drops the roles
//! it made, on a best-effort basis.
//!
//! The tests of the derived tags and of the task that brings them in line run
//! in a schema of their own ([`TagsDb`]), made again when the binary starts: a
//! pass of the task reads what is behind in every vault, so in the shared
//! schema it would meet the rows other tests store on purpose, and they would
//! meet its writes. They take turns ([`tag_test`]), so a pass of one does not
//! bring in line the rows another set behind to look at.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use sesslog_core::app::{SearchFilter, SearchQuery, Store, StoreError};
use sesslog_core::domain::{
    Entry, Host, Profile, SessionId, Source, StreamId, Tag, TagFilter, Timestamp, VaultId,
};
use sesslog_server::audit::{
    Actor, ActorKind, AuditError, AuditEvent, AuditKind, AuditLog, AuditOutcome, AuditPage,
};
use sesslog_server::auth::{
    Admin, ApiKey, AuthFailure, Ingest, KeyId, KeyLabel, Read, RequiredScope, Scope, Scopes, Token,
    TokenEnv, authenticate,
};
use sesslog_server::http::{ServiceOptions, router};
use sesslog_server::keys::{
    AdminError, FirstKeyOutcome, IssueRequest, IssuedKey, KeyStore, KeyStoreError, RevokeOutcome,
    VaultReach, draw_token, issue_key,
};
use sesslog_server::reconcile::{
    self, Behind, EntryCursor, FillNext, Next, Pace, PaceInput, SessionKey,
};
use sesslog_server::sessions::{SessionHeadCursor, SessionList};
use sesslog_server::{ConnectError, PgStore, grant_runtime_role};
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, Connection, PgPool, Row};
use time::OffsetDateTime;
use tokio::sync::Notify;

/// The statements of the store, of the key store and of the audit log, as they
/// send them. The test that plans them takes the text from their own files, so
/// it plans what runs.
#[allow(dead_code)]
#[path = "../src/postgres/sql.rs"]
mod sql;

#[allow(dead_code)]
#[path = "../src/keys/pg/statements.rs"]
mod key_sql;

#[allow(dead_code)]
#[path = "../src/audit/pg/statements.rs"]
mod audit_sql;

mod fake;
mod support;

use fake::{Spec, get, ids_of, post_batch, post_json, request, send, stream_of};
use support::{at, block_on, entry_with, fresh_vault, raw_of_len, raw_text, shared, uuid_of};

/// Tests against the database, each ignored without one.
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

/// The time now, by the clock of the machine the test runs on.
fn now() -> Timestamp {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after the epoch");
    at(i64::try_from(elapsed.as_micros()).expect("a time in range"))
}

/// The label of the `api_keys` rows that the corrupt-key test stores on purpose:
/// rows no domain value is, which the key store is right to refuse to read.
const CORRUPT_LABEL: &str = "zz-corrupt-row";

/// Serialises the test that stores such rows with every test that reads the keys
/// of every vault. The database is shared by the tests, and the list of the
/// deployment reads each vault's rows, so without it that list fails whenever it
/// runs while the corrupt row exists. A test that lists one vault needs no lock:
/// the corrupt rows are in a vault of their own. The lock holds within one
/// process, the way `cargo test` runs the tests of a binary as threads; a
/// runner with a process per test, or two runs at once on one database, would
/// need a lock in the database instead.
static CORRUPT_ROW: Mutex<()> = Mutex::new(());

/// The lock of [`CORRUPT_ROW`], held with the guarantee that no corrupt row is
/// left in the database when it is taken and none when it is released, even
/// when the test panics. Taking it also removes the rows an aborted earlier run
/// left in a database that is reused.
struct CorruptRows {
    _lock: MutexGuard<'static, ()>,
}

impl CorruptRows {
    fn hold() -> Self {
        let lock = CORRUPT_ROW
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        remove_corrupt_rows();
        Self { _lock: lock }
    }
}

impl Drop for CorruptRows {
    fn drop(&mut self) {
        // The lock is still held here: fields drop after this.
        remove_corrupt_rows();
    }
}

/// Deletes the rows that carry [`CORRUPT_LABEL`].
fn remove_corrupt_rows() {
    let removed = block_on(
        sqlx::query("DELETE FROM api_keys WHERE label = $1")
            .bind(CORRUPT_LABEL)
            .execute(&shared().pool),
    );
    // arch-lint: allow(no-error-swallowing) reason="this runs in a Drop that may run while a test panics, where a second panic would abort; a failed delete is reported and the next run removes the rows"
    if let Err(error) = removed {
        eprintln!("the corrupt rows of the test could not be removed: {error}");
    }
}

/// A time this many microseconds after `base`.
fn after(base: Timestamp, micros: i64) -> Timestamp {
    at(base.unix_micros() + micros)
}

fn store() -> &'static PgStore {
    &shared().store
}

/// Issues a key in `vault` as the command does: through the deployment's reach.
fn issue(vault: VaultId, scopes: &[Scope]) -> IssuedKey {
    let store = store();
    let reach = store.deployment_reach().for_vault(vault);
    let request = IssueRequest {
        label: KeyLabel::new("test key").expect("a label"),
        scopes: Scopes::new(scopes.iter().copied()).expect("a scope"),
        expires_at: None,
        env: TokenEnv::default(),
    };
    block_on(issue_key(store, &reach, now(), request)).expect("a key is issued")
}

/// The reach of an admin key of `vault`, made the way the HTTP layer makes it.
fn admin_reach(vault: VaultId) -> (VaultReach, IssuedKey) {
    let admin = issue(vault, &[Scope::Admin]);
    let hash = admin.token().hash();
    let found = block_on(store().find_key(&hash)).expect("a lookup");
    let principal = authenticate::<Admin>(found.as_ref(), &hash, now()).expect("an admin key");
    (VaultReach::of(&principal), admin)
}

/// A minute, in microseconds.
const MINUTE: i64 = 60_000_000;

/// A count of whole minutes no other test and no earlier run is likely to have
/// used: a mix of the clock, the process and a counter, below 50 million (about
/// 95 years).
fn unique_minutes() -> i64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after the epoch")
        .as_nanos();
    let seed = u64::try_from(nanos % u128::from(u64::MAX)).expect("a seed")
        ^ (u64::from(std::process::id()) << 32)
        ^ COUNTER
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mixed = seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 20;
    i64::try_from(mixed % 50_000_000).expect("a count of minutes")
}

/// The start of a minute in the far future (from the year 2100) that is the
/// test's own, so the failure rows it adds to a bucket are its own: the unique
/// index of the failure events is over the minute.
fn own_minute() -> i64 {
    4_102_444_800_000_000 + unique_minutes() * MINUTE
}

/// The start of a minute in the far past (before the year 1850) that is the
/// test's own, for the events the prune deletes: no other test keeps events
/// that old.
fn old_minute() -> i64 {
    -4_102_444_800_000_000 - unique_minutes() * MINUTE
}

/// A time as the database's, for a query that compares with a column.
fn db_time(micros: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000)
        .expect("a time the database holds")
}

/// The failure of a request for the route scope `S` made at `micros`, with the
/// row the lookup of `token` found, if any. The time is an argument, so a test
/// puts the failure in its own minute.
fn refused<S: RequiredScope>(found: Option<&ApiKey>, token: &Token, micros: i64) -> AuthFailure {
    authenticate::<S>(found, &token.hash(), at(micros))
        .err()
        .expect("a refused request")
}

/// The row of a key as a revoked one.
fn revoked_row(key: &ApiKey) -> ApiKey {
    ApiKey {
        revoked_at: Some(at(1)),
        ..key.clone()
    }
}

/// The row of a key as an expired one.
fn expired_row(key: &ApiKey) -> ApiKey {
    ApiKey {
        expires_at: Some(at(1)),
        revoked_at: None,
        ..key.clone()
    }
}

/// Records the event of a failure through the audit port.
fn record(failure: &AuthFailure) {
    block_on(store().record_failure(failure)).expect("a failure is recorded");
}

/// How many failure rows have this window and scope, and this acting key
/// (`None` for an unknown token's, whose key is null).
fn rows_in(window: i64, scope: &str, key: Option<KeyId>) -> i64 {
    block_on(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_events WHERE window_start = $1 AND scope = $2 \
             AND actor_key_id IS NOT DISTINCT FROM $3::uuid",
        )
        .bind(db_time(window))
        .bind(scope)
        .bind(key.map(|key| key.as_uuid()))
        .fetch_one(&shared().pool),
    )
    .expect("a count")
}

fn page_of(size: u32) -> NonZeroU32 {
    NonZeroU32::new(size).expect("a page size")
}

/// The events of a reach, newest first, one page at most.
fn list(
    reach: &impl sesslog_server::keys::Reach,
    before: Option<sesslog_server::audit::AuditEventId>,
    size: u32,
) -> AuditPage {
    block_on(store().list_events(reach, before, page_of(size))).expect("a page of events")
}

/// Every event of a vault, oldest first.
fn events_of(vault: VaultId) -> Vec<AuditEvent> {
    let reach = store().deployment_reach().for_vault(vault);
    let page = list(&reach, None, 1_000);
    assert_eq!(page.next_before(), None, "the vault has few events");
    page.events()
        .iter()
        .rev()
        .map(|recorded| *recorded.event())
        .collect()
}

/// The names of the table's constraint on names, as the quoted literals of its
/// definition.
fn literals_of(constraint: &str) -> BTreeSet<String> {
    let definition: String = block_on(
        sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
             WHERE conrelid = 'audit_events'::regclass AND conname = $1",
        )
        .bind(constraint)
        .fetch_one(&shared().pool),
    )
    .expect("the constraint exists");
    definition
        .split('\'')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// A SQLSTATE code of a failed statement.
fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

/// The message of a failed statement.
fn message(error: &sqlx::Error) -> String {
    error
        .as_database_error()
        .map(|database| database.message().to_owned())
        .unwrap_or_default()
}

/// What a token would leave in a column: the whole token, its secret, the
/// prefix of the secret, and its hash in hex and in base64url.
fn traces_of(token: &Token) -> Vec<String> {
    let text = token.expose();
    let secret = text
        .strip_prefix("slk_live_")
        .expect("a token of the default environment")
        .to_owned();
    let hash = token.hash();
    let hex: String = hash
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    vec![
        text,
        secret[..8].to_owned(),
        secret,
        hex,
        sesslog_core::infra::stream::binary_to_text(hash.as_bytes()),
    ]
}

/// A pool whose every connection acts as `role`, so the statements it runs are
/// checked against that role's rights and not the test user's.
async fn pool_as(url: &str, role: &str) -> PgPool {
    let statement = format!("SET ROLE {role}");
    PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(60))
        .after_connect(move |connection, _| {
            let statement = statement.clone();
            Box::pin(async move {
                sqlx::query(AssertSqlSafe(statement))
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .expect("a pool that acts as the role")
}

/// A line of Claude Code's log written for a test: a person's prompt in
/// `session`, whose derived tags are `layer=conversation` and `speaker=user`.
fn prompt_in(session: &str, text: &str) -> Entry {
    entry_with(|parts| {
        parts.session = SessionId::new(session).expect("a session");
        parts.stream = StreamId::new("main").expect("a stream");
        parts.raw = raw_text(&format!(
            r#"{{"type":"user","message":{{"role":"user","content":"{text}"}}}}"#
        ));
    })
}

/// The tags `prompt_in` derives.
fn prompt_tags() -> serde_json::Value {
    serde_json::json!({"layer": ["conversation"], "speaker": ["user"]})
}

/// The tags of a row a test sets by hand, which no derivation makes.
fn marker(name: &str) -> serde_json::Value {
    serde_json::json!({"marker": [name]})
}

/// The arrival number the store gave an entry of `vault`.
fn seq_of(vault: VaultId, entry: &Entry) -> i64 {
    block_on(tags_store().get_by_id(vault, entry.entry_id()))
        .expect("a read")
        .expect("the entry is stored")
        .ingest_seq()
        .get()
}

/// The derived row of an entry: its rules (`None` for NULL) and its tags.
fn derived_of(seq: i64) -> Option<(Option<String>, serde_json::Value)> {
    block_on(
        sqlx::query_as::<_, (Option<String>, String)>(
            "SELECT rules, tags::text FROM entry_tags WHERE ingest_seq = $1 AND origin = 'derived'",
        )
        .bind(seq)
        .fetch_optional(&tags_db().pool),
    )
    .expect("a read of the derived row")
    .map(|(rules, tags)| {
        (
            rules,
            serde_json::from_str(&tags).expect("tags that are JSON"),
        )
    })
}

/// Sets the derived row of an entry as a writer of other rules left it.
fn set_derived(seq: i64, rules: Option<&str>, tags: &str) {
    let done = block_on(
        sqlx::query(
            "UPDATE entry_tags SET rules = $2, tags = $3::jsonb \
             WHERE ingest_seq = $1 AND origin = 'derived'",
        )
        .bind(seq)
        .bind(rules)
        .bind(tags)
        .execute(&tags_db().pool),
    )
    .expect("the row is set");
    assert_eq!(done.rows_affected(), 1, "the entry has a derived row");
}

/// Deletes the derived row of an entry, as the owner of the table may.
fn delete_derived(seq: i64) {
    block_on(
        sqlx::query("DELETE FROM entry_tags WHERE ingest_seq = $1 AND origin = 'derived'")
            .bind(seq)
            .execute(&tags_db().pool),
    )
    .expect("the row is deleted");
}

/// The facts row of a session: its rules, the number of entries folded, and its
/// single-valued tags.
fn facts_of(vault: VaultId, session: &str) -> Option<(String, i64, serde_json::Value)> {
    block_on(
        sqlx::query_as::<_, (String, i64, String)>(
            "SELECT rules, folded, tags::text FROM session_facts \
             WHERE vault_id = $1 AND source = 'claude-code' AND session = $2",
        )
        .bind(uuid_of(vault))
        .bind(session)
        .fetch_optional(&tags_db().pool),
    )
    .expect("a read of the facts row")
    .map(|(rules, folded, tags)| {
        (
            rules,
            folded,
            serde_json::from_str(&tags).expect("tags that are JSON"),
        )
    })
}

/// Sets the facts row of a session as a writer of other rules left it.
fn set_facts(vault: VaultId, session: &str, rules: &str, folded: i64, tags: &str) {
    let done = block_on(
        sqlx::query(
            "UPDATE session_facts SET rules = $3, folded = $4, tags = $5::jsonb \
             WHERE vault_id = $1 AND source = 'claude-code' AND session = $2",
        )
        .bind(uuid_of(vault))
        .bind(session)
        .bind(rules)
        .bind(folded)
        .bind(tags)
        .execute(&tags_db().pool),
    )
    .expect("the facts row is set");
    assert_eq!(done.rows_affected(), 1, "the session has a facts row");
}

/// The derived value rows of a session, as name and value.
fn derived_values_of(vault: VaultId, session: &str) -> Vec<(String, String)> {
    block_on(
        sqlx::query_as::<_, (String, String)>(
            "SELECT name, value FROM session_tags \
             WHERE vault_id = $1 AND source = 'claude-code' AND session = $2 \
               AND origin = 'derived' ORDER BY name, value",
        )
        .bind(uuid_of(vault))
        .bind(session)
        .fetch_all(&tags_db().pool),
    )
    .expect("a read of the value rows")
}

/// Adds a derived value row to a session, as a fold of other rules made it.
fn add_derived_value(vault: VaultId, session: &str, name: &str, value: &str) {
    block_on(
        sqlx::query(
            "INSERT INTO session_tags (vault_id, source, session, name, value, origin) \
             VALUES ($1, 'claude-code', $2, $3, $4, 'derived')",
        )
        .bind(uuid_of(vault))
        .bind(session)
        .bind(name)
        .bind(value)
        .execute(&tags_db().pool),
    )
    .expect("the value row is added");
}

/// Stores `count` entries in `vault` and gives their arrival numbers in order.
fn put_many(vault: VaultId, count: usize) -> Vec<i64> {
    let entries: Vec<Entry> = (0..count).map(|_| entry_with(|_| {})).collect();
    block_on(tags_store().put_batch(vault, entries)).expect("the entries are stored");
    block_on(
        sqlx::query_scalar::<_, i64>(
            "SELECT ingest_seq FROM raw_entries WHERE vault_id = $1 ORDER BY ingest_seq",
        )
        .bind(uuid_of(vault))
        .fetch_all(&tags_db().pool),
    )
    .expect("the arrival numbers")
}

/// Sets the rules of the derived rows of these entries in one statement.
fn set_rules_of(seqs: &[i64], rules: Option<&str>) {
    block_on(
        sqlx::query(
            "UPDATE entry_tags SET rules = $2 \
             WHERE origin = 'derived' AND ingest_seq = ANY($1::int8[])",
        )
        .bind(seqs.to_vec())
        .bind(rules)
        .execute(&tags_db().pool),
    )
    .expect("the rules are set");
}

/// The entries of `vault` that a search by these entry tags finds.
fn found_by_tags(vault: VaultId, pairs: &[&str]) -> Vec<sesslog_core::domain::EntryId> {
    let filter: TagFilter = pairs
        .iter()
        .map(|pair| pair.parse::<Tag>().expect("a tag"))
        .collect();
    let query = SearchQuery::tagged(None, SearchFilter::default(), filter, TagFilter::new())
        .expect("a query");
    let page = block_on(tags_store().search(vault, &query, page_of(100), None)).expect("a search");
    page.entries()
        .iter()
        .map(|stored| stored.entry().entry_id())
        .collect()
}

/// Whether a writer waits for the advisory lock the store takes for `vault`.
fn waits_for_the_lock_of(vault: VaultId) -> bool {
    let (class, key) = support::lock_key(vault);
    let waiters: i64 = block_on(
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
             AND objsubid = 2 \
             AND classid::int8 = ($1::int8 & 4294967295) \
             AND objid::int8 = ($2::int8 & 4294967295)",
        )
        .bind(i64::from(class))
        .bind(i64::from(key))
        .fetch_one(&shared().pool),
    )
    .expect("a count of the waiters");
    waiters > 0
}

/// Whether `FILL` waits on a row another transaction has written and not
/// committed.
fn fill_waits_for_a_row() -> bool {
    let waiting: i64 = block_on(
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE wait_event_type = 'Lock' AND query = $1",
        )
        .bind(sql::FILL)
        .fetch_one(&shared().pool),
    )
    .expect("a count of the waiting statements");
    waiting > 0
}

/// The first index scan of a plan, which is the one the statement is read from:
/// the name of its index and the lines of its index conditions.
fn first_scan(plan: &str) -> (String, Vec<String>) {
    let mut lines = plan.lines();
    let head = lines
        .find(|line| line.contains("Scan using "))
        .unwrap_or_else(|| panic!("the plan has no index scan:\n{plan}"));
    let index = head
        .split("Scan using ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the name of the index")
        .to_owned();
    let conditions = lines
        .take_while(|line| !line.trim_start().starts_with("->"))
        .filter(|line| line.contains("Index Cond"))
        .map(str::to_owned)
        .collect();
    (index, conditions)
}

/// The plan of `statement` as `EXPLAIN EXECUTE` shows it: prepared with the
/// parameter `types`, called with `values`, under the plan cache mode `mode`
/// (`force_custom_plan`, the plan made with the values, or `force_generic_plan`,
/// the plan a reused statement keeps).
async fn plan_of_prepared(
    tx: &mut sqlx::PgTransaction<'_>,
    statement: &str,
    types: &str,
    values: &str,
    mode: &str,
) -> String {
    for step in [
        format!("SET LOCAL plan_cache_mode = {mode}"),
        format!("PREPARE behind ({types}) AS {statement}"),
    ] {
        sqlx::raw_sql(AssertSqlSafe(step))
            .execute(&mut **tx)
            .await
            .expect("a step of the plan");
    }
    let rows = sqlx::raw_sql(AssertSqlSafe(format!("EXPLAIN EXECUTE behind({values})")))
        .fetch_all(&mut **tx)
        .await
        .expect("the plan of a statement of the service");
    sqlx::raw_sql("DEALLOCATE behind")
        .execute(&mut **tx)
        .await
        .expect("the statement is dropped");
    rows.iter()
        .map(|row| row.try_get::<String, _>(0).expect("a line of a plan"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The schema of the tests of the derived tags, made again when the binary
/// starts.
const TAGS_SCHEMA: &str = "sesslog_tags_tests";

/// The pool and the store of the tests of the derived tags: every connection's
/// search path is [`TAGS_SCHEMA`] first, so the migrations make the tables there
/// and every statement reads and writes them.
struct TagsDb {
    pool: PgPool,
    store: PgStore,
}

/// The schema of the tests of the derived tags, made on first use. Call it
/// outside a future that `block_on` drives.
fn tags_db() -> &'static TagsDb {
    static DB: OnceLock<TagsDb> = OnceLock::new();
    DB.get_or_init(|| {
        let url = std::env::var(support::URL_VARIABLE).expect("the database URL is set");
        let admin = shared().pool.clone();
        block_on(async move {
            for statement in [
                format!("DROP SCHEMA IF EXISTS {TAGS_SCHEMA} CASCADE"),
                format!("CREATE SCHEMA {TAGS_SCHEMA}"),
            ] {
                sqlx::query(AssertSqlSafe(statement))
                    .execute(&admin)
                    .await
                    .expect("the schema of the tests of the tags");
            }
            let path = format!("SET search_path TO {TAGS_SCHEMA}, public");
            let pool = PgPoolOptions::new()
                .max_connections(16)
                .acquire_timeout(Duration::from_secs(120))
                .after_connect(move |connection, _| {
                    let path = path.clone();
                    Box::pin(async move {
                        sqlx::query(AssertSqlSafe(path))
                            .execute(&mut *connection)
                            .await?;
                        Ok(())
                    })
                })
                .connect(&url)
                .await
                .expect("a pool over the schema of the tests of the tags");
            let store = PgStore::open(pool.clone())
                .await
                .expect("the migrations apply in the schema of the tests of the tags");
            TagsDb { pool, store }
        })
    })
}

/// The store of the tests of the derived tags.
fn tags_store() -> &'static PgStore {
    &tags_db().store
}

/// The tests of the derived tags take turns.
static TAG_TESTS: Mutex<()> = Mutex::new(());

/// The turn of a test of the derived tags, held for the whole test.
fn tag_test() -> MutexGuard<'static, ()> {
    TAG_TESTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The values of the task with a change, against the default time of a
/// request.
fn pace_with(change: impl FnOnce(&mut PaceInput)) -> Pace {
    let mut input = PaceInput::DEFAULT;
    change(&mut input);
    Pace::new(
        input,
        Duration::from_secs(sesslog_server::http::DEFAULT_REQUEST_SECS),
    )
    .expect("values of the task that hold")
}

/// The values of the task in these tests: the defaults, with the window of fill
/// as large as it may be, so that a round is few steps.
fn test_pace() -> Pace {
    pace_with(|input| input.fill_window = reconcile::MAX_FILL_WINDOW)
}

/// What one pass found: the rows its fill placed, the entries behind it read,
/// and the sessions behind it listed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    placed: u64,
    entries: u64,
    sessions: usize,
}

/// One pass of the task over the schema of the tests of the tags, by the
/// operations of `Behind` in the order `reconcile::run` calls them: every window
/// of fill of a round (the task does a fixed number of them a pass), the entry
/// steps to their end, the list of sessions, and each session read and finished.
fn one_pass() -> Found {
    let store = tags_store();
    let settings = test_pace().store_settings();
    block_on(async move {
        let mut conn = <PgStore as Behind>::open(store, settings)
            .await
            .expect("a connection of the task");
        let mut found = Found::default();
        let mut after = 0_i64;
        loop {
            let filled = store
                .fill(&mut conn, after)
                .await
                .expect("a window of fill");
            found.placed += filled.placed;
            match filled.next {
                FillNext::At(next) => after = next,
                FillNext::Wrapped => break,
            }
        }
        let mut cursor = EntryCursor::START;
        loop {
            let entries = store
                .entries(&mut conn, cursor)
                .await
                .expect("a page of entries");
            found.entries += entries.found;
            match entries.next {
                Next::At(next) => cursor = next,
                Next::End => break,
            }
        }
        let sessions = store
            .sessions(&mut conn)
            .await
            .expect("the list of sessions");
        found.sessions = sessions.len();
        for key in &sessions {
            let folded = store
                .fold_read(&mut conn, key)
                .await
                .expect("a session read");
            store
                .fold_write(&mut conn, key, folded)
                .await
                .expect("a session finished");
        }
        store.close(conn).await.expect("the connection closes");
        found
    })
}

/// The key of a session of Claude Code in `vault`.
fn session_key(vault: VaultId, session: &str) -> SessionKey {
    SessionKey {
        vault,
        source: Source::ClaudeCode,
        session: SessionId::new(session).expect("a session"),
    }
}

/// Reads and finishes one session on a connection of the task opened with
/// `pace`.
async fn fold_session(store: &PgStore, pace: Pace, key: &SessionKey) -> Result<(), StoreError> {
    let mut conn = <PgStore as Behind>::open(store, pace.store_settings()).await?;
    let folded = store.fold_read(&mut conn, key).await?;
    store.fold_write(&mut conn, key, folded).await?;
    store.close(conn).await
}

/// The values of the settings named, in their base unit (milliseconds for the
/// limits), as the transaction `tx` reads them.
async fn settings_in(tx: &mut sqlx::PgTransaction<'_>, names: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    for name in names {
        let value: String = sqlx::query_scalar("SELECT setting FROM pg_settings WHERE name = $1")
            .bind(*name)
            .fetch_one(&mut **tx)
            .await
            .expect("a setting");
        values.push(value);
    }
    values
}

/// The database's four limits the task sets, in the order of `TASK_LOCK_LIMITS`.
const LIMIT_NAMES: [&str; 4] = [
    "statement_timeout",
    "lock_timeout",
    "tcp_user_timeout",
    "idle_in_transaction_session_timeout",
];

database_tests! {
    fn a_key_is_issued_found_by_its_hash_listed_and_revoked_once() {
        let store = store();
        let vault = fresh_vault();
        let issued = issue(vault, &[Scope::Ingest, Scope::Read]);

        let found = block_on(store.find_key(&issued.token().hash())).unwrap();
        assert_eq!(found.as_ref(), Some(issued.key()), "the row is what was issued");
        let nobody = Token::generate(&TokenEnv::default(), [0x77; 32]);
        assert_eq!(block_on(store.find_key(&nobody.hash())).unwrap(), None);

        let reach = store.deployment_reach().for_vault(vault);
        let listed = block_on(store.list_keys(&reach)).unwrap();
        assert_eq!(listed, [issued.key().clone()]);

        let key_id = issued.key().key_id;
        let first = after(now(), 10);
        assert_eq!(
            block_on(store.revoke_key(&reach, key_id, first)).unwrap(),
            RevokeOutcome::Revoked(first)
        );
        let again = after(first, 5_000_000);
        assert_eq!(
            block_on(store.revoke_key(&reach, key_id, again)).unwrap(),
            RevokeOutcome::AlreadyRevoked(first),
            "the first time is kept"
        );
        let found = block_on(store.find_key(&issued.token().hash())).unwrap().unwrap();
        assert_eq!(found.revoked_at, Some(first));
    }

    fn a_vault_reach_lists_and_revokes_its_vault_and_the_deployment_reach_every_vault() {
        let store = store();
        let (vault_a, vault_b) = (fresh_vault(), fresh_vault());
        let key_a = issue(vault_a, &[Scope::Read]);
        let key_b = issue(vault_b, &[Scope::Read]);
        let reach_a = store.deployment_reach().for_vault(vault_a);
        let reach_b = store.deployment_reach().for_vault(vault_b);

        assert_eq!(block_on(store.list_keys(&reach_a)).unwrap(), [key_a.key().clone()]);
        assert_eq!(block_on(store.list_keys(&reach_b)).unwrap(), [key_b.key().clone()]);
        // The list of every vault reads the row the corrupt-key test stores on
        // purpose, if it is there: take turns with that test.
        let everything = {
            let _no_corrupt_rows = CorruptRows::hold();
            block_on(store.list_keys(&store.deployment_reach())).unwrap()
        };
        assert!(everything.contains(key_a.key()) && everything.contains(key_b.key()));

        // Through the reach of the other vault a key is not found, and stays valid.
        let when = after(now(), 10);
        let outcome = block_on(store.revoke_key(&reach_a, key_b.key().key_id, when)).unwrap();
        assert_eq!(outcome, RevokeOutcome::NotFound);
        let still = block_on(store.find_key(&key_b.token().hash())).unwrap().unwrap();
        assert_eq!(still.revoked_at, None);
        // The deployment's reach revokes it, as the command does.
        let outcome = block_on(store.revoke_key(&store.deployment_reach(), key_b.key().key_id, when))
            .unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked(when));
        let missing = KeyId::from_uuid(uuid::Uuid::from_bytes([0xEE; 16]));
        let outcome = block_on(store.revoke_key(&store.deployment_reach(), missing, when)).unwrap();
        assert_eq!(outcome, RevokeOutcome::NotFound);
    }

    fn issued_by_is_stored_and_listed() {
        let store = store();
        let vault = fresh_vault();
        let (reach, admin) = admin_reach(vault);
        assert_eq!(admin.key().issued_by, None, "the command issued the admin key");

        let minted = block_on(issue_key(
            store,
            &reach,
            now(),
            IssueRequest {
                label: KeyLabel::new("minted").unwrap(),
                scopes: Scopes::new([Scope::Read]).unwrap(),
                expires_at: None,
                env: TokenEnv::default(),
            },
        ))
        .unwrap();
        assert_eq!(minted.key().issued_by, Some(admin.key().key_id));
        let listed = block_on(store.list_keys(&reach)).unwrap();
        assert_eq!(listed.len(), 2);
        let found = listed.iter().find(|key| key.key_id == minted.key().key_id).unwrap();
        assert_eq!(found.issued_by, Some(admin.key().key_id));
        let admin_row = listed.iter().find(|key| key.key_id == admin.key().key_id).unwrap();
        assert_eq!(admin_row.issued_by, None);
    }

    fn the_first_key_of_a_vault_that_does_not_exist_is_stored_from_a_digest_and_authenticates_for_admin() {
        let store = store();
        let vault = fresh_vault();
        let token = draw_token(&TokenEnv::default()).unwrap();
        let digest = token.digest();
        let when = now();
        let outcome = block_on(store.store_first_key(
            &store.deployment_reach(),
            vault,
            KeyLabel::new("first").unwrap(),
            &digest,
            when,
        ))
        .unwrap();
        let FirstKeyOutcome::Stored(key) = outcome else {
            panic!("the first key was not stored");
        };
        assert_eq!(key.vault, vault);
        assert_eq!(key.scopes.names(), ["admin"], "the scope admin alone");
        assert_eq!(key.prefix, *digest.prefix());
        assert_eq!(key.secret_hash, digest.hash());
        assert_eq!(key.label.as_str(), "first");
        assert_eq!((key.expires_at, key.issued_by), (None, None), "no expiry, no issuer");
        assert_eq!(key.created_at, when);

        // The row is what was returned, and the vault's row was made with it.
        let hash = token.hash();
        let found = block_on(store.find_key(&hash)).unwrap();
        assert_eq!(found.as_ref(), Some(&key));
        let reach = store.deployment_reach().for_vault(vault);
        assert_eq!(
            block_on(store.list_keys(&reach)).unwrap(),
            std::slice::from_ref(&key)
        );
        // The token the digest was made from authenticates for admin, and not for
        // anything else.
        let principal = authenticate::<Admin>(found.as_ref(), &hash, now()).expect("an admin key");
        assert_eq!(principal.vault(), vault);
        assert!(authenticate::<Read>(found.as_ref(), &hash, now()).is_err());
        // The audit event of a key issued by the deployment.
        assert_eq!(
            events_of(vault),
            vec![AuditEvent::KeyIssued {
                vault,
                actor: Actor::Command,
                key: key.key_id,
                scopes: key.scopes,
                at: when,
            }]
        );
    }

    fn a_vault_with_a_usable_admin_key_gets_no_first_key_and_nothing_is_stored() {
        let store = store();
        let vault = fresh_vault();
        let first = draw_token(&TokenEnv::default()).unwrap();
        let outcome = |token: &Token, label: &str| {
            block_on(store.store_first_key(
                &store.deployment_reach(),
                vault,
                KeyLabel::new(label).unwrap(),
                &token.digest(),
                now(),
            ))
            .unwrap()
        };
        let FirstKeyOutcome::Stored(stored) = outcome(&first, "first") else {
            panic!("the first key was not stored");
        };
        let second = draw_token(&TokenEnv::default()).unwrap();
        assert_eq!(
            outcome(&second, "second"),
            FirstKeyOutcome::HasUsableAdmin(stored.key_id),
            "the key that is usable is named"
        );
        let reach = store.deployment_reach().for_vault(vault);
        assert_eq!(block_on(store.list_keys(&reach)).unwrap(), [stored]);
        assert_eq!(block_on(store.find_key(&second.hash())).unwrap(), None);
        assert_eq!(events_of(vault).len(), 1, "a refused first key leaves no event");
    }

    fn a_vault_whose_admin_keys_are_revoked_or_expired_or_that_has_none_gets_a_first_key() {
        let store = store();
        let first_key = |vault: VaultId, token: &Token| {
            block_on(store.store_first_key(
                &store.deployment_reach(),
                vault,
                KeyLabel::new("recovery").unwrap(),
                &token.digest(),
                now(),
            ))
            .unwrap()
        };

        // Only keys without the scope admin.
        let vault = fresh_vault();
        issue(vault, &[Scope::Read, Scope::Ingest]);
        let token = draw_token(&TokenEnv::default()).unwrap();
        assert!(matches!(first_key(vault, &token), FirstKeyOutcome::Stored(_)));

        // An admin key that was revoked.
        let vault = fresh_vault();
        let revoked = issue(vault, &[Scope::Admin]);
        let reach = store.deployment_reach().for_vault(vault);
        block_on(store.revoke_key(&reach, revoked.key().key_id, now())).unwrap();
        let token = draw_token(&TokenEnv::default()).unwrap();
        assert!(matches!(first_key(vault, &token), FirstKeyOutcome::Stored(_)));
        assert_eq!(block_on(store.list_keys(&reach)).unwrap().len(), 2);

        // An admin key that has expired: made a while ago, with an expiry since
        // passed.
        let vault = fresh_vault();
        let reach = store.deployment_reach().for_vault(vault);
        let made = after(now(), -10_000_000);
        let request = IssueRequest {
            label: KeyLabel::new("short").unwrap(),
            scopes: Scopes::new([Scope::Admin]).unwrap(),
            expires_at: Some(after(made, 1_000_000)),
            env: TokenEnv::default(),
        };
        block_on(issue_key(store, &reach, made, request)).unwrap();
        let token = draw_token(&TokenEnv::default()).unwrap();
        assert!(matches!(first_key(vault, &token), FirstKeyOutcome::Stored(_)));
        assert_eq!(block_on(store.list_keys(&reach)).unwrap().len(), 2);
    }

    fn two_first_keys_for_one_vault_at_once_store_one() {
        let store = store();
        let vault = fresh_vault();
        let (one, other) = (
            draw_token(&TokenEnv::default()).unwrap(),
            draw_token(&TokenEnv::default()).unwrap(),
        );
        let run = |token: Token| {
            tokio::spawn(async move {
                store
                    .store_first_key(
                        &store.deployment_reach(),
                        vault,
                        KeyLabel::new("racing").unwrap(),
                        &token.digest(),
                        now(),
                    )
                    .await
                    .unwrap()
            })
        };
        let (a, b) = block_on(async {
            let (a, b) = (run(one), run(other));
            (a.await.unwrap(), b.await.unwrap())
        });
        let stored = [&a, &b]
            .iter()
            .filter(|outcome| matches!(outcome, FirstKeyOutcome::Stored(_)))
            .count();
        assert_eq!(stored, 1, "{a:?} {b:?}");
        let reach = store.deployment_reach().for_vault(vault);
        assert_eq!(block_on(store.list_keys(&reach)).unwrap().len(), 1);
        assert_eq!(events_of(vault).len(), 1);
    }

    fn the_use_of_a_key_is_recorded_and_never_moves_back() {
        let store = store();
        let vault = fresh_vault();
        let issued = issue(vault, &[Scope::Read]);
        let hash = issued.token().hash();
        let reach = store.deployment_reach().for_vault(vault);
        assert_eq!(block_on(store.list_keys(&reach)).unwrap()[0].last_used_at, None);

        let found = block_on(store.find_key(&hash)).unwrap();
        let principal = authenticate::<Read>(found.as_ref(), &hash, now()).unwrap();
        let base = now();
        let (early, late) = (after(base, 1_000), after(base, 9_000));
        block_on(store.record_use(&principal.used_at(early))).unwrap();
        assert_eq!(block_on(store.list_keys(&reach)).unwrap()[0].last_used_at, Some(early));
        block_on(store.record_use(&principal.used_at(late))).unwrap();
        block_on(store.record_use(&principal.used_at(early))).unwrap();
        let listed = block_on(store.list_keys(&reach)).unwrap();
        assert_eq!(listed[0].last_used_at, Some(late), "an earlier time after a later one leaves the later");
        // A use records nothing else.
        assert_eq!(listed[0].revoked_at, None);
        assert_eq!(listed[0].expires_at, None);
        assert_eq!(listed[0].scopes, issued.key().scopes);
    }

    fn a_key_issued_for_a_vault_with_no_entries_makes_the_vaults_row() {
        let vault = fresh_vault();
        let pool = &shared().pool;
        let rows = || -> i64 {
            block_on(
                sqlx::query_scalar("SELECT count(*) FROM vaults WHERE vault_id = $1")
                    .bind(uuid_of(vault))
                    .fetch_one(pool),
            )
            .unwrap()
        };
        assert_eq!(rows(), 0);
        issue(vault, &[Scope::Ingest]);
        assert_eq!(rows(), 1);
        // The first entry of the vault finds the row there.
        block_on(store().put_batch(vault, vec![entry_with(|_| {})])).unwrap();
        assert_eq!(rows(), 1);
    }

    fn a_stored_key_that_is_no_domain_value_is_corrupt() {
        let store = store();
        let vault = fresh_vault();
        let pool = &shared().pool;
        // The rows below are no domain value, and stay in the database only while
        // this guard is held.
        let _corrupt_rows = CorruptRows::hold();
        block_on(
            sqlx::query("INSERT INTO vaults (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(uuid_of(vault))
                .execute(pool),
        )
        .unwrap();
        let insert = |hash: Vec<u8>, scopes: Vec<String>| {
            block_on(
                sqlx::query(
                    "INSERT INTO api_keys (key_id, vault_id, key_prefix, secret_hash, label, \
                     scopes, created_at) VALUES (gen_random_uuid(), $1, 'slk_live_', $2, $4, \
                     $3, '2024-01-01 00:00:00+00')",
                )
                .bind(uuid_of(vault))
                .bind(hash)
                .bind(scopes)
                .bind(CORRUPT_LABEL)
                .execute(pool),
            )
        };
        // A scope no version of the service knows, and no scope at all.
        let unknown_scope = Token::generate(&TokenEnv::default(), [0x32; 32]);
        insert(unknown_scope.hash().as_bytes().to_vec(), vec!["root".to_owned()]).unwrap();
        let found = block_on(store.find_key(&unknown_scope.hash()));
        assert!(matches!(found, Err(KeyStoreError::Corrupt(_))), "got {found:?}");
        let no_scope = Token::generate(&TokenEnv::default(), [0x33; 32]);
        insert(no_scope.hash().as_bytes().to_vec(), Vec::new()).unwrap();
        let found = block_on(store.find_key(&no_scope.hash()));
        assert!(matches!(found, Err(KeyStoreError::Corrupt(_))), "got {found:?}");

        // The list of the vault is refused too: it holds a row no domain value is.
        let reach = store.deployment_reach().for_vault(vault);
        let listed = block_on(store.list_keys(&reach));
        assert!(matches!(listed, Err(KeyStoreError::Corrupt(_))), "got {listed:?}");
    }

    fn the_table_refuses_a_hash_of_the_wrong_length_and_a_time_outside_the_range() {
        let vault = fresh_vault();
        let pool = &shared().pool;
        block_on(
            sqlx::query("INSERT INTO vaults (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(uuid_of(vault))
                .execute(pool),
        )
        .unwrap();
        let insert = |hash: Vec<u8>, created_at: &str| {
            block_on(
                sqlx::query(
                    "INSERT INTO api_keys (key_id, vault_id, key_prefix, secret_hash, label, \
                     scopes, created_at) VALUES (gen_random_uuid(), $1, 'p', $2, 'raw', \
                     ARRAY['read'], $3::timestamptz)",
                )
                .bind(uuid_of(vault))
                .bind(hash)
                .bind(created_at.to_owned())
                .execute(pool),
            )
        };
        // The right length and the ends of the range are taken, so a refusal
        // below is the check's.
        // The hash is made from the vault, which no run has used, so a database
        // that is reused holds no row of it already.
        let own_hash = [vault.as_array().as_slice(), vault.as_array().as_slice()].concat();
        insert(own_hash.clone(), "0001-01-01 00:00:00+00").unwrap();
        for (hash, created_at) in [
            (vec![2; 31], "2024-01-01 00:00:00+00"),
            (vec![2; 33], "2024-01-01 00:00:00+00"),
            (vec![3; 32], "infinity"),
            (vec![4; 32], "10000-01-01 00:00:00+00"),
        ] {
            let refused = insert(hash.clone(), created_at).unwrap_err();
            let is_check = refused
                .as_database_error()
                .is_some_and(|error| error.is_check_violation());
            assert!(is_check, "{} bytes at {created_at}: {refused}", hash.len());
        }
        // The hash of a token is unique.
        let duplicate = insert(own_hash, "2024-01-01 00:00:00+00").unwrap_err();
        assert!(duplicate.as_database_error().is_some_and(|error| error.is_unique_violation()));
    }

    fn the_session_list_is_newest_first_pages_and_keeps_vaults_apart() {
        let store = store();
        let (vault, other) = (fresh_vault(), fresh_vault());
        let write = |vault: VaultId, session: &str, host: &str, bytes: usize| {
            let entry = entry_with(|parts| {
                parts.session = SessionId::new(session).unwrap();
                parts.host = Host::new(host).unwrap();
                parts.profile = (host == "desktop").then(|| Profile::new("work").unwrap());
                parts.raw = raw_of_len(bytes);
            });
            block_on(store.put_batch(vault, vec![entry])).unwrap();
        };
        // Three sessions, written one after the other; the first is written to
        // again, last, from another machine.
        write(vault, "one", "laptop", 10);
        write(vault, "two", "laptop", 20);
        write(vault, "three", "laptop", 30);
        write(other, "nine", "laptop", 90);
        write(vault, "one", "desktop", 11);

        let limit = |n: u32| NonZeroU32::new(n).unwrap();
        let page = block_on(store.list_sessions(vault, None, limit(2))).unwrap();
        let names: Vec<&str> = page.heads().iter().map(|head| head.session.as_str()).collect();
        assert_eq!(names, ["one", "three"], "newest first by the last write");
        assert_eq!(page.heads()[0].entry_count, 2);
        assert_eq!(page.heads()[0].raw_bytes_total, 21);
        assert_eq!(page.heads()[0].host.as_str(), "desktop", "the host of the latest entry");
        assert_eq!(page.heads()[0].profile.as_ref().map(Profile::as_str), Some("work"));
        assert_eq!(page.heads()[1].host.as_str(), "laptop");
        assert_eq!(page.heads()[1].profile, None);
        assert!(page.heads()[0].last_ingest_seq > page.heads()[1].last_ingest_seq);
        let cursor: SessionHeadCursor = page.next().expect("a session follows");

        let rest = block_on(store.list_sessions(vault, Some(cursor), limit(2))).unwrap();
        let names: Vec<&str> = rest.heads().iter().map(|head| head.session.as_str()).collect();
        assert_eq!(names, ["two"]);
        assert_eq!(rest.next(), None);

        let everything = block_on(store.list_sessions(vault, None, limit(100))).unwrap();
        assert_eq!(everything.heads().len(), 3);
        assert_eq!(everything.next(), None);
        let theirs = block_on(store.list_sessions(other, None, limit(100))).unwrap();
        assert_eq!(theirs.heads().len(), 1);
        assert_eq!(theirs.heads()[0].session.as_str(), "nine");
        let nobody = block_on(store.list_sessions(fresh_vault(), None, limit(10))).unwrap();
        assert!(nobody.heads().is_empty());
    }

    fn a_batch_derives_its_tags_and_a_pass_makes_what_is_stale_and_leaves_what_was_added() {
        let _turn = tag_test();
        let store = tags_store();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        // Lines written by hand in the form of Claude Code's records.
        let line = |raw: &str| {
            entry_with(|parts| {
                parts.session = SessionId::new("s-derive").unwrap();
                parts.stream = StreamId::new("main").unwrap();
                parts.raw = raw_text(raw);
            })
        };
        let prompt = line(
            r#"{"type":"user","cwd":"/work/repo","entrypoint":"cli","message":{"role":"user","content":"derive me"}}"#,
        );
        let call = line(
            r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","name":"Read","input":{"file_path":"/work/repo/a.rs"}}]}}"#,
        );
        let outcome = block_on(store.put_batch(vault, vec![prompt.clone(), call.clone()])).unwrap();
        assert_eq!(outcome.stored().len(), 2);
        let seq_of = |entry: &Entry| -> i64 {
            block_on(store.get_by_id(vault, entry.entry_id()))
                .unwrap()
                .expect("stored")
                .ingest_seq()
                .get()
        };
        let (prompt_seq, call_seq) = (seq_of(&prompt), seq_of(&call));
        let entry_row = |seq: i64, origin: &str| -> Option<(Option<String>, String)> {
            block_on(
                sqlx::query_as::<_, (Option<String>, String)>(
                    "SELECT rules, tags::text FROM entry_tags WHERE ingest_seq = $1 AND origin = $2",
                )
                .bind(seq)
                .bind(origin)
                .fetch_optional(pool),
            )
            .unwrap()
        };
        let session_row = || -> Option<(String, i64, i64, String)> {
            block_on(
                sqlx::query_as::<_, (String, i64, i64, String)>(
                    "SELECT rules, folded, subagents, tags::text FROM session_facts \
                     WHERE vault_id = $1 AND source = 'claude-code' AND session = 's-derive'",
                )
                .bind(uuid_of(vault))
                .fetch_optional(pool),
            )
            .unwrap()
        };
        let session_values = |origin: &str| -> Vec<(String, String)> {
            block_on(
                sqlx::query_as::<_, (String, String)>(
                    "SELECT name, value FROM session_tags \
                     WHERE vault_id = $1 AND source = 'claude-code' AND session = 's-derive' \
                       AND origin = $2 ORDER BY name, value",
                )
                .bind(uuid_of(vault))
                .bind(origin)
                .fetch_all(pool),
            )
            .unwrap()
        };
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let derived_prompt = entry_row(prompt_seq, "derived").expect("a derived row");
        assert_eq!(derived_prompt.0.as_deref(), Some("claude-code/1"));
        let tags: serde_json::Value = serde_json::from_str(&derived_prompt.1).unwrap();
        assert_eq!(
            tags,
            serde_json::json!({"layer": ["conversation"], "speaker": ["user"]})
        );
        let derived_session = session_row().expect("a facts row of the session");
        assert_eq!(derived_session.0, "claude-code/1");
        assert_eq!((derived_session.1, derived_session.2), (2, 0));
        let session_tags: serde_json::Value = serde_json::from_str(&derived_session.3).unwrap();
        assert_eq!(
            session_tags,
            serde_json::json!({
                "directory": ["/work/repo"],
                "driver": ["person"],
                "subagents": ["0"],
                "title": ["derive me"],
            })
        );
        assert_eq!(
            session_values("derived"),
            [pair("path", "/work/repo/a.rs")],
            "a path is a row of its own, not part of the facts"
        );

        // A resend and a repeat within a batch add nothing to the count.
        let again = line(r#"{"type":"user","message":{"role":"user","content":"once"}}"#);
        block_on(store.put_batch(vault, vec![again.clone(), again.clone()])).unwrap();
        block_on(store.put_batch(vault, vec![again.clone(), prompt.clone()])).unwrap();
        assert_eq!(session_row().unwrap().1, 3, "two entries and one more, once");
        // The session list shows them.
        let listed = block_on(store.list_sessions(vault, None, page_of(10))).unwrap();
        let title: Vec<&str> = listed.heads()[0]
            .tags
            .values(&sesslog_core::domain::TagName::TITLE)
            .map(|value| value.as_str())
            .collect();
        assert_eq!(title, ["derive me"]);

        // Older rules, a missing row, and tags a person added beside them.
        let by_entry = |statement: &'static str, seq: i64| {
            block_on(sqlx::query(statement).bind(seq).execute(pool)).unwrap();
        };
        by_entry(
            "UPDATE entry_tags SET rules = 'claude-code/0', tags = '{}' \
             WHERE ingest_seq = $1 AND origin = 'derived'",
            prompt_seq,
        );
        by_entry(
            "DELETE FROM entry_tags WHERE ingest_seq = $1 AND origin = 'derived'",
            call_seq,
        );
        by_entry(
            "INSERT INTO entry_tags (ingest_seq, origin, rules, tags) \
             VALUES ($1, 'added', NULL, '{\"topic\": [\"derivation\"]}')",
            prompt_seq,
        );
        let by_vault = |statement: &'static str| {
            block_on(sqlx::query(statement).bind(uuid_of(vault)).execute(pool)).unwrap();
        };
        by_vault(
            "UPDATE session_facts SET rules = 'claude-code/0', tags = '{}' WHERE vault_id = $1",
        );
        by_vault(
            "INSERT INTO session_tags (vault_id, source, session, name, value, origin) \
             VALUES ($1, 'claude-code', 's-derive', 'path', '/from/older/rules', 'derived')",
        );
        by_vault(
            "INSERT INTO session_tags (vault_id, source, session, name, value, origin) \
             VALUES ($1, 'claude-code', 's-derive', 'topic', 'kept', 'added')",
        );
        // The schema refuses an added row that is no tag, so none can break a
        // page of the session list.
        for bad in [
            "INSERT INTO session_tags (vault_id, source, session, name, value, origin) \
             VALUES ($1, 'claude-code', 's-derive', 'Bad Name', 'x', 'added')",
            "INSERT INTO session_tags (vault_id, source, session, name, value, origin) \
             VALUES ($1, 'claude-code', 's-derive', 'topic', '', 'added')",
        ] {
            assert!(
                block_on(sqlx::query(bad).bind(uuid_of(vault)).execute(pool)).is_err(),
                "{bad}"
            );
        }

        // A batch leaves a facts row of other rules as it is: its count falls
        // behind and it stays stale.
        let during = line(r#"{"type":"user","message":{"role":"user","content":"meanwhile"}}"#);
        block_on(store.put_batch(vault, vec![during])).unwrap();
        let stale = session_row().unwrap();
        assert_eq!(stale.0, "claude-code/0");
        assert_eq!(stale.1, 3, "nothing merged into a row of other rules");

        one_pass();
        assert_eq!(entry_row(prompt_seq, "derived").unwrap(), derived_prompt);
        assert_eq!(
            entry_row(call_seq, "derived").unwrap().0.as_deref(),
            Some("claude-code/1")
        );
        let refolded = session_row().unwrap();
        assert_eq!(refolded.0, "claude-code/1");
        assert_eq!(refolded.1, 4, "every entry of the session");
        assert_eq!(refolded.3, derived_session.3, "the same tags");
        assert_eq!(
            session_values("derived"),
            [pair("path", "/work/repo/a.rs")],
            "the rows of older rules are gone"
        );
        assert_eq!(session_values("added"), [pair("topic", "kept")]);
        assert_eq!(
            entry_row(prompt_seq, "added").unwrap().0,
            None,
            "an added row is left alone"
        );
        assert_eq!(one_pass(), Found::default(), "nothing is stale");

        // A filter reads the added tags too, and the session list merges them.
        let added: TagFilter = ["topic=derivation".parse::<Tag>().unwrap()]
            .into_iter()
            .collect();
        let query =
            SearchQuery::tagged(None, SearchFilter::default(), added, TagFilter::new()).unwrap();
        let found = block_on(store.search(vault, &query, page_of(10), None)).unwrap();
        let ids: Vec<_> = found
            .entries()
            .iter()
            .map(|stored| stored.entry().entry_id())
            .collect();
        assert_eq!(ids, [prompt.entry_id()]);
        let listed = block_on(store.list_sessions(vault, None, page_of(10))).unwrap();
        assert_eq!(
            listed.heads()[0]
                .tags
                .values(&"topic".parse().unwrap())
                .map(|value| value.as_str())
                .collect::<Vec<_>>(),
            ["kept"]
        );

        // A later batch merges into the current row and keeps it current; its
        // sub-agent stream is a new value and raises the count.
        let later = entry_with(|parts| {
            parts.session = SessionId::new("s-derive").unwrap();
            parts.stream = StreamId::new("subagent:a1").unwrap();
            parts.raw = raw_text(r#"{"type":"user","message":{"role":"user","content":"look"}}"#);
        });
        block_on(store.put_batch(vault, vec![later])).unwrap();
        let merged = session_row().unwrap();
        assert_eq!(merged.0, "claude-code/1");
        assert_eq!((merged.1, merged.2), (5, 1));
        assert!(session_values("derived").contains(&pair("subagent", "subagent:a1")));
        assert_eq!(one_pass(), Found::default());
    }

    fn a_pass_makes_the_rows_of_a_lower_version_and_of_no_rules_and_leaves_every_other() {
        let _turn = tag_test();
        let store = tags_store();
        let vault = fresh_vault();
        let entries: Vec<Entry> = ["lower", "null", "current", "higher", "unknown"]
            .iter()
            .map(|text| prompt_in("s-order", text))
            .collect();
        block_on(store.put_batch(vault, entries.clone())).unwrap();
        let seqs: Vec<i64> = entries.iter().map(|entry| seq_of(vault, entry)).collect();
        let (lower, null, current, higher, unknown) = (seqs[0], seqs[1], seqs[2], seqs[3], seqs[4]);
        let made = (Some("claude-code/1".to_owned()), prompt_tags());
        assert_eq!(derived_of(lower).unwrap(), made, "a batch derives with the rules of the binary");

        // A row of a lower version, one with no rules (the rules set to NULL), one
        // of the current version, one of a higher version, and one of a form this
        // binary does not know. The last three hold tags no derivation makes, so
        // a write over them would show.
        set_derived(lower, Some("claude-code/0"), "{}");
        set_derived(null, None, "{}");
        set_derived(current, Some("claude-code/1"), r#"{"marker":["current"]}"#);
        set_derived(higher, Some("claude-code/2"), r#"{"marker":["higher"]}"#);
        set_derived(unknown, Some("claude-code/x"), r#"{"marker":["unknown"]}"#);

        let found = one_pass();
        assert!(found.entries >= 2, "the two rows behind: {found:?}");
        assert_eq!(
            facts_of(vault, "s-order").map(|facts| facts.1),
            Some(5),
            "the session, whose facts are of the current rules and complete, is as it was"
        );
        assert_eq!(derived_of(lower).unwrap(), made);
        assert_eq!(derived_of(null).unwrap(), made, "a row set to NULL is made too");
        let left = |seq, rules: &str, name: &str| {
            assert_eq!(derived_of(seq).unwrap(), (Some(rules.to_owned()), marker(name)));
        };
        left(current, "claude-code/1", "current");
        left(higher, "claude-code/2", "higher");
        left(unknown, "claude-code/x", "unknown");

        assert_eq!(one_pass(), Found::default(), "nothing is behind");
    }

    fn a_row_another_writer_raised_between_the_read_and_the_write_is_left_and_not_counted() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        let entry = prompt_in("s-guard", "behind");
        block_on(tags_store().put_batch(vault, vec![entry.clone()])).unwrap();
        let seq = seq_of(vault, &entry);
        set_derived(seq, Some("claude-code/0"), "{}");

        // The read of the class of rules `claude-code/0`, as the task's entry
        // step makes it, from just before the entry.
        let read = block_on(
            sqlx::query(sql::STALE_ENTRIES_LOWER)
                .persistent(false)
                .bind(seq - 1)
                .bind(1_i64)
                .bind("claude-code/0")
                .fetch_all(pool),
        )
        .unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].try_get::<i64, _>("ingest_seq").unwrap(), seq);

        // Another store raises the row before this one writes.
        set_derived(seq, Some("claude-code/2"), r#"{"marker":["higher"]}"#);
        let write = || -> u64 {
            block_on(
                sqlx::query(sql::ENTRY_TAGS_WRITE)
                    .bind(vec![seq])
                    .bind(vec!["claude-code/1".to_owned()])
                    .bind(vec!["{}".to_owned()])
                    .bind(vec!["claude-code/0".to_owned()])
                    .execute(pool),
            )
            .unwrap()
            .rows_affected()
        };
        assert_eq!(write(), 0, "the write changes nothing and counts nothing");
        assert_eq!(
            derived_of(seq).unwrap(),
            (Some("claude-code/2".to_owned()), marker("higher"))
        );

        // The guard lets through the rows that are behind and no other.
        for (rules, written) in [
            (Some("claude-code/0"), 1),
            (None, 1),
            (Some("claude-code/1"), 0),
            (Some("claude-code/2"), 0),
            (Some("claude-code/x"), 0),
        ] {
            set_derived(seq, rules, r#"{"marker":["before"]}"#);
            assert_eq!(write(), written, "a row of {rules:?}");
        }
    }

    fn a_store_of_a_lower_version_changes_no_row_of_a_higher_one_and_folds_no_session_of_one() {
        let _turn = tag_test();
        let store = tags_store();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        let first = prompt_in("s-high", "one");
        let second = prompt_in("s-high", "two");
        let odd = prompt_in("s-odd", "odd");
        block_on(store.put_batch(vault, vec![first.clone(), second.clone(), odd.clone()])).unwrap();
        let (first, second, odd_seq) = (seq_of(vault, &first), seq_of(vault, &second), seq_of(vault, &odd));

        // What a store of a higher version left: an entry row of a higher version
        // beside one that is behind, a session whose facts are of a higher
        // version and lag in their count, with a value row only that version
        // makes, and a session of a form of rules this binary does not know.
        set_derived(first, Some("claude-code/2"), r#"{"marker":["higher"]}"#);
        set_derived(second, Some("claude-code/0"), "{}");
        set_derived(odd_seq, Some("claude-code/x"), r#"{"marker":["unknown"]}"#);
        set_facts(vault, "s-high", "claude-code/2", 1, r#"{"title":["higher"]}"#);
        add_derived_value(vault, "s-high", "path", "/only/the/higher/makes");
        set_facts(vault, "s-odd", "claude-code/x", 0, r#"{"title":["unknown"]}"#);
        let higher_facts = Some(("claude-code/2".to_owned(), 1, serde_json::json!({"title": ["higher"]})));
        let odd_facts = Some(("claude-code/x".to_owned(), 0, serde_json::json!({"title": ["unknown"]})));
        let higher_values = vec![("path".to_owned(), "/only/the/higher/makes".to_owned())];

        // The one row behind is made; no session is folded (the facts below are
        // as they were): their counts lag, but no version is behind.
        let found = one_pass();
        assert!(found.entries >= 1, "the one row behind: {found:?}");
        assert_eq!(
            derived_of(first).unwrap(),
            (Some("claude-code/2".to_owned()), marker("higher"))
        );
        assert_eq!(derived_of(second).unwrap().0.as_deref(), Some("claude-code/1"));
        assert_eq!(
            derived_of(odd_seq).unwrap(),
            (Some("claude-code/x".to_owned()), marker("unknown"))
        );
        assert_eq!(facts_of(vault, "s-high"), higher_facts);
        assert_eq!(facts_of(vault, "s-odd"), odd_facts);
        assert_eq!(
            derived_values_of(vault, "s-high"),
            higher_values,
            "the value rows of a session of a higher version are not deleted"
        );

        // A batch of this store leaves the facts of a higher version as they are
        // too: it merges into a row of its own rules only.
        let third = prompt_in("s-high", "three");
        block_on(store.put_batch(vault, vec![third.clone()])).unwrap();
        let third = seq_of(vault, &third);
        assert_eq!(facts_of(vault, "s-high"), higher_facts);
        assert_eq!(derived_values_of(vault, "s-high"), higher_values);
        assert_eq!(one_pass(), Found::default());

        // The store of the higher version writes again, then this one runs again:
        // the version of no row went down.
        set_derived(third, Some("claude-code/2"), r#"{"marker":["higher again"]}"#);
        assert_eq!(one_pass(), Found::default());
        assert_eq!(
            derived_of(third).unwrap(),
            (Some("claude-code/2".to_owned()), marker("higher again"))
        );
        assert_eq!(facts_of(vault, "s-high"), higher_facts);
        let rows: i64 = block_on(
            sqlx::query_scalar(
                "SELECT count(*) FROM entry_tags WHERE ingest_seq = ANY($1::int8[]) \
                 AND origin = 'derived' AND rules = 'claude-code/2'",
            )
            .bind(vec![first, third])
            .fetch_one(pool),
        )
        .unwrap();
        assert_eq!(rows, 2);
    }

    fn a_session_raised_to_a_higher_version_while_its_finish_waits_for_the_lock_is_left() {
        let _turn = tag_test();
        let vault = fresh_vault();
        let entries = vec![prompt_in("s-race", "one"), prompt_in("s-race", "two")];
        block_on(tags_store().put_batch(vault, entries)).unwrap();
        // Behind: its facts are of a lower version, and a value row only an older
        // fold made is there.
        set_facts(vault, "s-race", "claude-code/0", 2, r#"{"title":["older"]}"#);
        add_derived_value(vault, "s-race", "path", "/older");

        // A transaction holds the lock of the vault. In it the facts row is raised
        // to a higher version; the raise is not visible until it commits.
        let (class, key) = support::lock_key(vault);
        let mut holder = block_on(tags_db().pool.begin()).unwrap();
        block_on(
            sqlx::query("SELECT pg_advisory_xact_lock($1::int4, $2::int4)")
                .bind(class)
                .bind(key)
                .execute(&mut *holder),
        )
        .unwrap();
        block_on(
            sqlx::query(
                "UPDATE session_facts SET rules = 'claude-code/2', folded = 0, \
                 tags = '{\"title\": [\"newer\"]}'::jsonb \
                 WHERE vault_id = $1 AND source = 'claude-code' AND session = 's-race'",
            )
            .bind(uuid_of(vault))
            .execute(&mut *holder),
        )
        .unwrap();

        // The task reads the session behind from its snapshot, and its finish
        // waits for the lock, at most the wait for the lock of the task.
        let run = {
            let store = tags_store().clone();
            let key = session_key(vault, "s-race");
            let pace = test_pace();
            shared()
                .runtime
                .spawn(async move { fold_session(&store, pace, &key).await })
        };
        support::wait_until(
            "the finish waits for the lock of the vault",
            Duration::from_secs(4),
            || waits_for_the_lock_of(vault),
        );
        block_on(holder.commit()).unwrap();

        block_on(run)
            .expect("the task ends")
            .expect("the session is read and finished");
        assert_eq!(
            facts_of(vault, "s-race"),
            Some(("claude-code/2".to_owned(), 0, serde_json::json!({"title": ["newer"]})))
        );
        assert_eq!(
            derived_values_of(vault, "s-race"),
            [("path".to_owned(), "/older".to_owned())],
            "its value rows were not deleted"
        );
    }

    fn an_entry_of_a_lower_version_is_found_wherever_it_is_and_in_every_vault() {
        let _turn = tag_test();
        let store = tags_store();
        let (vault, other) = (fresh_vault(), fresh_vault());
        let early = prompt_in("s-where", "early");
        block_on(store.put_batch(vault, vec![early.clone()])).unwrap();
        // The other vault commits in between, and the vault asked commits last.
        let between = vec![prompt_in("s-other", "a"), prompt_in("s-other", "b")];
        block_on(store.put_batch(other, between.clone())).unwrap();
        let late = prompt_in("s-where", "late");
        block_on(store.put_batch(vault, vec![late.clone()])).unwrap();
        let (early, late) = (seq_of(vault, &early), seq_of(vault, &late));
        let theirs = seq_of(other, &between[0]);
        set_derived(early, Some("claude-code/0"), "{}");
        set_derived(late, Some("claude-code/0"), "{}");
        set_derived(theirs, Some("claude-code/0"), "{}");

        // A pass names no vault: the rows behind of both, wherever they lie.
        let found = one_pass();
        assert!(found.entries >= 3, "every row behind: {found:?}");
        for seq in [early, late, theirs] {
            assert_eq!(derived_of(seq).unwrap().0.as_deref(), Some("claude-code/1"));
        }
    }

    fn a_class_larger_than_a_page_is_read_page_by_page_and_brought_in_line() {
        let _turn = tag_test();
        let (vault, bare) = (fresh_vault(), fresh_vault());
        let seqs = put_many(vault, 1_100);
        set_rules_of(&seqs[..550], Some("claude-code/0"));
        set_rules_of(&seqs[550..], None);
        // Entries of another vault that are behind are brought in line too.
        let theirs = put_many(bare, 3);
        set_rules_of(&theirs, None);

        let found = one_pass();
        assert!(
            found.entries >= 1_103,
            "every row of the two classes, each read over more than one page: {found:?}"
        );
        let behind: i64 = block_on(
            sqlx::query_scalar(
                "SELECT count(*) FROM entry_tags WHERE ingest_seq = ANY($1::int8[]) \
                 AND (rules IS NULL OR rules <> 'claude-code/1')",
            )
            .bind(seqs.iter().chain(&theirs).copied().collect::<Vec<i64>>())
            .fetch_one(&tags_db().pool),
        )
        .unwrap();
        assert_eq!(behind, 0);
        assert_eq!(one_pass(), Found::default());
    }

    fn the_statements_that_find_what_is_behind_read_the_index_of_their_class_in_order_with_no_sort() {
        let _turn = tag_test();
        // Three distributions: most rows current and a few behind; thousands
        // behind; and a vault that is a small share of the whole with its class
        // large. A class of each: the rows of no rules, and the rows of a lower
        // version.
        //
        // The distributions are built one after another, each checked before the
        // next is added: the rows behind are counted over the whole store, so the
        // few would not be few beside the thousands.
        let (few, many, small) = (fresh_vault(), fresh_vault(), fresh_vault());
        let stages: [(&str, VaultId, usize, usize, usize); 3] = [
            ("few behind", few, 1_500, 3, 6),
            ("a small vault", small, 40, 20, 40),
            ("thousands behind", many, 3_000, 1_500, 3_000),
        ];

        let classes = [
            (
                "the class of no rules",
                sql::STALE_ENTRIES_NOT_DERIVED,
                "int8, int8",
                "",
                "idx_entry_tags_not_derived",
            ),
            (
                "a class of a lower version",
                sql::STALE_ENTRIES_LOWER,
                "int8, int8, text",
                ", 'claude-code/0'",
                "idx_entry_tags_derived_rules",
            ),
        ];
        let pool = &tags_db().pool;
        for (name, vault, count, no_rules, behind) in stages {
            let seqs = put_many(vault, count);
            set_rules_of(&seqs[..no_rules], None);
            set_rules_of(&seqs[no_rules..behind], Some("claude-code/0"));
            block_on(async {
                for table in ["entry_tags", "raw_entries"] {
                    sqlx::raw_sql(AssertSqlSafe(format!("ANALYZE {table}")))
                        .execute(pool)
                        .await
                        .unwrap();
                }
                for (class, statement, types, extra, class_index) in classes {
                    let values = format!("0, 500{extra}");
                    for mode in ["force_custom_plan", "force_generic_plan"] {
                        // As the doc of the store says of its indexes: scans
                        // that would hide the index, and sorts, are switched
                        // off for this transaction only, so a plan that needs
                        // a sort shows it.
                        let mut tx = pool.begin().await.unwrap();
                        for setting in ["enable_seqscan", "enable_sort", "enable_bitmapscan"] {
                            sqlx::query(AssertSqlSafe(format!("SET LOCAL {setting} = off")))
                                .execute(&mut *tx)
                                .await
                                .unwrap();
                        }
                        let plan = plan_of_prepared(&mut tx, statement, types, &values, mode).await;
                        tx.rollback().await.unwrap();
                        let what = format!("{class}, {name}, {mode}");
                        assert!(!plan.contains("Sort"), "{what} sorts:\n{plan}");
                        let (index, conditions) = first_scan(&plan);
                        // The plan the service runs is the one made with the
                        // values (the statements are not kept as prepared
                        // plans): it starts from the class's index. A plan made
                        // without the values knows neither the bound nor the
                        // class of a lower version, and may start from a
                        // primary key instead, of either table; it is asked
                        // only for what holds of every plan: no sort, and the
                        // bound of the page a condition of the index it starts
                        // from.
                        if mode == "force_custom_plan" {
                            assert_eq!(index, class_index, "{what} starts from {index}:\n{plan}");
                        }
                        assert!(
                            conditions.iter().any(|line| line.contains("ingest_seq >")),
                            "{what}: the bound of the page is no condition of {index}:\n{plan}"
                        );
                    }
                }
            });
        }

        // What was set is made current again, so a later pass finds none of it.
        let found = one_pass();
        assert!(found.entries >= 6 + 3_000 + 40, "{found:?}");
    }

    fn the_read_under_the_lock_of_what_arrived_after_a_snapshot_is_planned_on_the_sessions_index() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        put_many(vault, 300);
        block_on(async {
            let (source, session): (String, String) = sqlx::query_as(
                "SELECT source, session FROM raw_entries WHERE vault_id = $1 LIMIT 1",
            )
            .bind(uuid_of(vault))
            .fetch_one(pool)
            .await
            .unwrap();
            sqlx::raw_sql("ANALYZE raw_entries").execute(pool).await.unwrap();
            let head = format!("'{}', '{source}', '{session}', 0", uuid_of(vault));
            let statements = [
                (
                    sql::SESSION_ARRIVED_AFTER,
                    "uuid, text, text, int8, int8",
                    format!("{head}, 500"),
                ),
                (
                    sql::SESSION_ARRIVED_AFTER_NEXT,
                    "uuid, text, text, int8, text, int8, int8, int8",
                    format!("{head}, '', 0, 0, 500"),
                ),
            ];
            for (statement, types, values) in statements {
                for mode in ["force_custom_plan", "force_generic_plan"] {
                    // Scans that would hide the index, and sorts, are switched
                    // off for this transaction only: a read in arrival order
                    // would show a sort or start from another index.
                    let mut tx = pool.begin().await.unwrap();
                    for setting in ["enable_seqscan", "enable_sort", "enable_bitmapscan"] {
                        sqlx::query(AssertSqlSafe(format!("SET LOCAL {setting} = off")))
                            .execute(&mut *tx)
                            .await
                            .unwrap();
                    }
                    let plan = plan_of_prepared(&mut tx, statement, types, &values, mode).await;
                    tx.rollback().await.unwrap();
                    assert!(!plan.contains("Sort"), "{mode} sorts:\n{plan}");
                    let (index, conditions) = first_scan(&plan);
                    assert_eq!(
                        index, "idx_raw_entries_session_scan",
                        "{mode} starts from {index}:\n{plan}"
                    );
                    assert!(
                        conditions.iter().any(|line| line.contains("session =")),
                        "{mode}: the session is no condition of {index}:\n{plan}"
                    );
                }
            }
        });
    }

    fn the_plan_of_one_window_of_fill_reads_its_range_in_both_primary_keys_and_neither_table_whole() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let seqs = put_many(fresh_vault(), 2_000);
        let (low, high) = (seqs[100] - 1, seqs[1_100]);
        block_on(async {
            for table in ["entry_tags", "raw_entries"] {
                sqlx::raw_sql(AssertSqlSafe(format!("ANALYZE {table}")))
                    .execute(pool)
                    .await
                    .unwrap();
            }
            for mode in ["force_custom_plan", "force_generic_plan"] {
                let mut tx = pool.begin().await.unwrap();
                for setting in ["enable_seqscan", "enable_bitmapscan"] {
                    sqlx::query(AssertSqlSafe(format!("SET LOCAL {setting} = off")))
                        .execute(&mut *tx)
                        .await
                        .unwrap();
                }
                let values = format!("{low}, {high}");
                let plan = plan_of_prepared(&mut tx, sql::FILL, "int8, int8", &values, mode).await;
                tx.rollback().await.unwrap();
                assert!(!plan.contains("Seq Scan"), "{mode} reads a table whole:\n{plan}");
                for key in ["raw_entries_pkey", "entry_tags_pkey"] {
                    let scan = plan
                        .lines()
                        .position(|line| line.contains(&format!("using {key}")))
                        .unwrap_or_else(|| panic!("{mode} does not read {key}:\n{plan}"));
                    let bounded = plan
                        .lines()
                        .skip(scan)
                        .take_while(|line| !line.trim_start().starts_with("->") || line.contains(key))
                        .any(|line| line.contains("Index Cond") && line.contains("ingest_seq >"));
                    assert!(bounded, "{mode}: the window is no condition of {key}:\n{plan}");
                }
            }
        });
    }

    fn an_entry_whose_derived_row_is_deleted_after_fill_passed_is_given_one_when_the_round_comes_back() {
        let _turn = tag_test();
        let store = tags_store();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        let entry = prompt_in("s-missing", "no row");
        block_on(store.put_batch(vault, vec![entry.clone()])).unwrap();
        let seq = seq_of(vault, &entry);
        assert_eq!(found_by_tags(vault, &["speaker=user"]), [entry.entry_id()]);
        // A pass goes over the entry: its windows of fill pass it.
        one_pass();

        // The row is gone, as the owner of the table may delete it.
        delete_derived(seq);
        assert!(derived_of(seq).is_none());
        assert!(found_by_tags(vault, &["speaker=user"]).is_empty());
        let in_class = block_on(
            sqlx::query(sql::STALE_ENTRIES_NOT_DERIVED)
                .persistent(false)
                .bind(seq - 1)
                .bind(500_i64)
                .fetch_all(pool),
        )
        .unwrap();
        assert!(
            in_class
                .iter()
                .all(|row| row.try_get::<i64, _>("ingest_seq").unwrap() != seq),
            "an entry with no row is in no class"
        );

        // An added row may name no rules.
        let refused = block_on(
            sqlx::query(
                "INSERT INTO entry_tags (ingest_seq, origin, rules, tags) \
                 VALUES ($1, 'added', 'claude-code/1', '{}')",
            )
            .bind(seq)
            .execute(pool),
        )
        .unwrap_err();
        let database = refused.as_database_error().expect("a database error");
        assert!(database.is_check_violation(), "{refused}");
        assert_eq!(database.constraint(), Some("entry_tags_rules_of_added"));
        // A derived row may name none.
        block_on(
            sqlx::query(
                "INSERT INTO entry_tags (ingest_seq, origin, rules, tags) \
                 VALUES ($1, 'derived', NULL, '{}')",
            )
            .bind(seq)
            .execute(pool),
        )
        .unwrap();
        delete_derived(seq);

        // The next round of fill places a row, with no restart, and the entry
        // step of the same pass derives it.
        let found = one_pass();
        assert!(found.placed >= 1 && found.entries >= 1, "{found:?}");
        assert_eq!(
            derived_of(seq).unwrap(),
            (Some("claude-code/1".to_owned()), prompt_tags())
        );
        assert_eq!(found_by_tags(vault, &["speaker=user"]), [entry.entry_id()]);
    }

    fn an_entry_an_image_from_before_the_tags_wrote_after_the_migrations_is_given_a_row_and_derived() {
        let _turn = tag_test();
        let store = tags_store();
        let vault = fresh_vault();
        let entry = prompt_in("s-older-image", "written by an older image");
        block_on(store.put_batch(vault, vec![entry.clone()])).unwrap();
        let seq = seq_of(vault, &entry);

        // As an image that knows no tags leaves it: the entry and its session
        // head, and nothing else.
        delete_derived(seq);
        let pool = &tags_db().pool;
        for table in ["session_facts", "session_tags"] {
            block_on(
                sqlx::query(AssertSqlSafe(format!("DELETE FROM {table} WHERE vault_id = $1")))
                    .bind(uuid_of(vault))
                    .execute(pool),
            )
            .unwrap();
        }
        assert!(derived_of(seq).is_none());
        assert!(facts_of(vault, "s-older-image").is_none());

        let found = one_pass();
        assert!(
            found.placed >= 1 && found.entries >= 1 && found.sessions >= 1,
            "{found:?}"
        );
        assert_eq!(
            derived_of(seq).unwrap(),
            (Some("claude-code/1".to_owned()), prompt_tags())
        );
        let facts = facts_of(vault, "s-older-image").expect("the session is folded");
        assert_eq!((facts.0.as_str(), facts.1), ("claude-code/1", 1));
        assert_eq!(one_pass(), Found::default());
    }

    fn a_row_another_connection_writes_while_fill_runs_is_kept_and_fill_does_not_fail() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        let entry = prompt_in("s-fill", "raced");
        block_on(tags_store().put_batch(vault, vec![entry.clone()])).unwrap();
        let seq = seq_of(vault, &entry);
        delete_derived(seq);

        // Another connection has written the entry's row and not committed it:
        // `FILL` sees the entry with no row, and meets the row when it inserts.
        let mut writer = block_on(pool.begin()).unwrap();
        block_on(
            sqlx::query(
                "INSERT INTO entry_tags (ingest_seq, origin, rules, tags) \
                 VALUES ($1, 'derived', 'claude-code/1', '{\"marker\": [\"first\"]}')",
            )
            .bind(seq)
            .execute(&mut *writer),
        )
        .unwrap();
        let fill = {
            let pool = pool.clone();
            shared().runtime.spawn(async move {
                sqlx::query(sql::FILL)
                    .persistent(false)
                    .bind(seq - 1)
                    .bind(seq)
                    .execute(&pool)
                    .await
            })
        };
        support::wait_until(
            "FILL waits for the row of the other connection",
            Duration::from_secs(20),
            fill_waits_for_a_row,
        );
        block_on(writer.commit()).unwrap();

        let done = block_on(fill).expect("the task ends").expect("FILL does not fail");
        assert_eq!(done.rows_affected(), 0, "it places nothing over the row written first");
        assert_eq!(
            derived_of(seq).unwrap(),
            (Some("claude-code/1".to_owned()), marker("first"))
        );
    }

    fn fill_places_a_row_with_no_rules_only_for_the_entries_of_its_window() {
        let _turn = tag_test();
        let (vault, other) = (fresh_vault(), fresh_vault());
        let ours = prompt_in("s-ours", "ours");
        let theirs = prompt_in("s-theirs", "theirs");
        block_on(tags_store().put_batch(vault, vec![ours.clone()])).unwrap();
        block_on(tags_store().put_batch(other, vec![theirs.clone()])).unwrap();
        let (ours, theirs) = (seq_of(vault, &ours), seq_of(other, &theirs));
        assert!(ours < theirs);
        delete_derived(ours);
        delete_derived(theirs);

        // A window of one arrival number, by the store's step.
        let pace = pace_with(|input| input.fill_window = 1);
        let fill = |after: i64| {
            let store = tags_store();
            block_on(async move {
                let mut conn = <PgStore as Behind>::open(store, pace.store_settings())
                    .await
                    .unwrap();
                let filled = store.fill(&mut conn, after).await.unwrap();
                store.close(conn).await.unwrap();
                filled
            })
        };
        let first = fill(ours - 1);
        assert_eq!(first.placed, 1);
        assert_eq!(first.next, FillNext::At(ours), "more entries follow");
        assert_eq!(derived_of(ours).unwrap(), (None, serde_json::json!({})));
        assert!(derived_of(theirs).is_none(), "no row is placed outside the window");
        assert_eq!(fill(ours - 1).placed, 0, "a second run places none");
        assert_eq!(fill(theirs - 1).placed, 1);
        assert_eq!(derived_of(theirs).unwrap(), (None, serde_json::json!({})));
    }

    fn the_windows_of_fill_place_rows_across_windows_keep_rows_there_and_wrap_past_the_highest() {
        let _turn = tag_test();
        let vault = fresh_vault();
        let entries: Vec<Entry> = ["a", "b", "c"]
            .iter()
            .map(|text| prompt_in("s-windows", text))
            .collect();
        block_on(tags_store().put_batch(vault, entries.clone())).unwrap();
        let seqs: Vec<i64> = entries.iter().map(|entry| seq_of(vault, entry)).collect();
        delete_derived(seqs[0]);
        delete_derived(seqs[2]);
        set_derived(seqs[1], Some("claude-code/1"), r#"{"marker":["kept"]}"#);

        // Windows that cut the three apart, then one window past every entry.
        let store = tags_store();
        let pool = &tags_db().pool;
        let pace = pace_with(|input| input.fill_window = 1);
        let (placed, past) = block_on(async {
            let mut conn = <PgStore as Behind>::open(store, pace.store_settings())
                .await
                .unwrap();
            let mut placed = 0;
            for seq in &seqs {
                placed += store.fill(&mut conn, seq - 1).await.unwrap().placed;
            }
            let highest: i64 = sqlx::query_scalar(sql::HIGHEST_ARRIVAL)
                .fetch_one(pool)
                .await
                .unwrap();
            let past = store.fill(&mut conn, highest + 1_000_000).await.unwrap();
            store.close(conn).await.unwrap();
            (placed, past)
        });
        assert_eq!(placed, 2, "the entries of two windows, and not the one with a row");
        assert_eq!(past.next, FillNext::Wrapped, "a window past the highest number");
        assert_eq!(derived_of(seqs[0]).unwrap(), (None, serde_json::json!({})));
        assert_eq!(derived_of(seqs[2]).unwrap(), (None, serde_json::json!({})));
        assert_eq!(
            derived_of(seqs[1]).unwrap(),
            (Some("claude-code/1".to_owned()), marker("kept")),
            "an entry that has a row is unchanged"
        );

        // The same window from two connections at once leaves one row an entry.
        delete_derived(seqs[0]);
        let after = seqs[0] - 1;
        let both = block_on(async move {
            let (mut one, mut two) = (
                <PgStore as Behind>::open(store, pace.store_settings())
                    .await
                    .unwrap(),
                <PgStore as Behind>::open(store, pace.store_settings())
                    .await
                    .unwrap(),
            );
            let (first, second) = tokio::join!(store.fill(&mut one, after), store.fill(&mut two, after));
            store.close(one).await.unwrap();
            store.close(two).await.unwrap();
            first.unwrap().placed + second.unwrap().placed
        });
        assert_eq!(both, 1);
        let rows: i64 = block_on(
            sqlx::query_scalar(
                "SELECT count(*) FROM entry_tags WHERE ingest_seq = $1 AND origin = 'derived'",
            )
            .bind(seqs[0])
            .fetch_one(pool),
        )
        .unwrap();
        assert_eq!(rows, 1);
        one_pass();
    }

    fn a_derived_row_with_no_tags_gives_the_results_of_a_tag_filter_that_no_row_gives() {
        let _turn = tag_test();
        let vault = fresh_vault();
        let prompt = prompt_in("s-filter", "a person speaks");
        // Three entries that derive no tag: one keeps its row of no tags, one has
        // lost its row, one is given a row of no rules by `FILL`.
        let with_row = entry_with(|_| {});
        let without_row = entry_with(|_| {});
        let filled = entry_with(|_| {});
        block_on(tags_store().put_batch(
            vault,
            vec![prompt.clone(), with_row.clone(), without_row.clone(), filled.clone()],
        ))
        .unwrap();
        assert_eq!(derived_of(seq_of(vault, &with_row)).unwrap(), (Some("claude-code/1".to_owned()), serde_json::json!({})));
        delete_derived(seq_of(vault, &without_row));
        delete_derived(seq_of(vault, &filled));
        let found = || found_by_tags(vault, &["speaker=user"]);
        let before = found();
        assert_eq!(before, [prompt.entry_id()]);
        let filled_seq = seq_of(vault, &filled);
        block_on(
            sqlx::query(sql::FILL)
                .persistent(false)
                .bind(filled_seq - 1)
                .bind(filled_seq)
                .execute(&tags_db().pool),
        )
        .unwrap();
        assert_eq!(derived_of(seq_of(vault, &filled)).unwrap(), (None, serde_json::json!({})));
        assert_eq!(found(), before, "a row with no tags and no rules finds what no row found");
    }

    fn the_limits_of_the_task_act_within_its_transaction_alone_and_stay_on_no_session() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        block_on(async {
            let mut connection = pool.acquire().await.unwrap();
            let mut tx = connection.begin().await.unwrap();
            let defaults = settings_in(&mut tx, &LIMIT_NAMES).await;
            tx.commit().await.unwrap();

            // A transaction that holds the lock of a vault: all four, `tcp_user_timeout`
            // included.
            let mut tx = connection.begin().await.unwrap();
            sqlx::query(sql::TASK_LOCK_LIMITS)
                .bind("2000")
                .bind("1000")
                .bind("3000")
                .bind("4000")
                .execute(&mut *tx)
                .await
                .unwrap();
            assert_eq!(
                settings_in(&mut tx, &LIMIT_NAMES).await,
                ["2000", "1000", "3000", "4000"]
            );
            tx.commit().await.unwrap();

            // Read after the transaction, on the same connection, each has its
            // default; a transaction without the lock gets no limit of doing
            // nothing.
            let mut tx = connection.begin().await.unwrap();
            assert_eq!(
                settings_in(&mut tx, &LIMIT_NAMES).await,
                defaults,
                "no limit stays on the session"
            );
            sqlx::query(sql::TASK_LIMITS)
                .bind("2000")
                .bind("1000")
                .bind("3000")
                .execute(&mut *tx)
                .await
                .unwrap();
            let within = settings_in(&mut tx, &LIMIT_NAMES).await;
            assert_eq!(within[..3], ["2000", "1000", "3000"]);
            assert_eq!(within[3], defaults[3]);
            tx.rollback().await.unwrap();
            let mut tx = connection.begin().await.unwrap();
            assert_eq!(settings_in(&mut tx, &LIMIT_NAMES).await, defaults);
            tx.rollback().await.unwrap();
        });
    }

    fn the_limits_of_the_task_stop_a_long_statement_and_a_finish_that_waits_too_long_for_the_lock() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        let entry = prompt_in("s-limits", "limits");
        block_on(tags_store().put_batch(vault, vec![entry.clone()])).unwrap();
        let seq = seq_of(vault, &entry);
        let before = derived_of(seq);
        block_on(async {
            // A statement longer than its limit (a short value) is stopped, and
            // writes nothing.
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(sql::TASK_LIMITS)
                .bind("500")
                .bind("1000")
                .bind("15000")
                .execute(&mut *tx)
                .await
                .unwrap();
            let stopped = sqlx::query(
                "UPDATE entry_tags SET tags = '{\"marker\": [\"written\"]}'::jsonb \
                 WHERE ingest_seq = $1 AND origin = 'derived' \
                   AND (SELECT true FROM pg_sleep(3))",
            )
            .bind(seq)
            .execute(&mut *tx)
            .await
            .unwrap_err();
            assert_eq!(sqlstate(&stopped).as_deref(), Some("57014"), "{stopped}");
            tx.rollback().await.unwrap();
            // Within a transaction that holds the lock the limit of a statement
            // is the shorter one.
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(sql::TASK_LOCK_LIMITS)
                .bind("700")
                .bind("1000")
                .bind("15000")
                .bind("10000")
                .execute(&mut *tx)
                .await
                .unwrap();
            assert_eq!(settings_in(&mut tx, &["statement_timeout"]).await, ["700"]);
            tx.rollback().await.unwrap();
        });
        assert_eq!(derived_of(seq), before, "nothing is written");

        // The finish of a session whose vault another transaction holds the
        // lock of fails on its wait for the lock; run again from its read, it
        // passes.
        set_facts(vault, "s-limits", "claude-code/0", 1, "{}");
        let pace = pace_with(|input| {
            input.lock_wait_secs = 1;
            input.finish_clock_secs = 2;
        });
        let (class, key) = support::lock_key(vault);
        let mut holder = block_on(pool.begin()).unwrap();
        block_on(
            sqlx::query("SELECT pg_advisory_xact_lock($1::int4, $2::int4)")
                .bind(class)
                .bind(key)
                .execute(&mut *holder),
        )
        .unwrap();
        let session = session_key(vault, "s-limits");
        let refused = block_on(fold_session(tags_store(), pace, &session)).unwrap_err();
        let code = match &refused {
            StoreError::Backend(error) => error.downcast_ref::<sqlx::Error>().and_then(sqlstate),
            _ => None,
        };
        assert_eq!(code.as_deref(), Some("55P03"), "{refused:?}");
        block_on(holder.rollback()).unwrap();
        block_on(fold_session(tags_store(), pace, &session)).unwrap();
        assert_eq!(
            facts_of(vault, "s-limits").map(|facts| (facts.0, facts.1)),
            Some(("claude-code/1".to_owned(), 1))
        );
    }

    fn a_holder_of_the_lock_that_does_nothing_is_ended_by_the_database_and_a_snapshot_is_not() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        block_on(tags_store().put_batch(vault, vec![prompt_in("s-idle", "first")])).unwrap();

        // A transaction of the task that holds the lock of the vault and does
        // nothing, with a short limit of doing nothing.
        // All of it runs in the runtime: the holder's connection is dead by the
        // end, and a dead connection of the pool is closed by a task of the
        // runtime when it is dropped.
        let (class, key) = support::lock_key(vault);
        let store = tags_store();
        let second = prompt_in("s-idle", "second");
        block_on(async {
            let mut holder = pool.begin().await.unwrap();
            sqlx::query(sql::TASK_LOCK_LIMITS)
                .bind("10000")
                .bind("1000")
                .bind("15000")
                .bind("1000")
                .execute(&mut *holder)
                .await
                .unwrap();
            sqlx::query("SELECT pg_advisory_xact_lock($1::int4, $2::int4)")
                .bind(class)
                .bind(key)
                .execute(&mut *holder)
                .await
                .unwrap();
            // A batch of the vault waits for the lock, and goes on once the
            // database has ended the holder's connection.
            let started = std::time::Instant::now();
            store.put_batch(vault, vec![second]).await.unwrap();
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "{:?}",
                started.elapsed()
            );
            assert!(
                sqlx::query("SELECT 1").execute(&mut *holder).await.is_err(),
                "the holder's connection was ended"
            );
            drop(holder);
        });

        // A snapshot transaction of the task has no limit of doing nothing: it
        // outlives that short value.
        block_on(async {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query(sql::TASK_LIMITS)
                .bind("10000")
                .bind("1000")
                .bind("15000")
                .execute(&mut *tx)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            sqlx::query("SELECT 1")
                .execute(&mut *tx)
                .await
                .expect("a snapshot is not ended");
            tx.commit().await.unwrap();
        });
    }

    fn a_finish_cut_with_its_connection_is_folded_again_from_its_read_and_counts_nothing_twice() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        let main = prompt_in("s-drop", "main");
        let sub = entry_with(|parts| {
            parts.session = SessionId::new("s-drop").unwrap();
            parts.stream = StreamId::new("subagent:a").unwrap();
            parts.raw = raw_text(r#"{"type":"user","message":{"role":"user","content":"sub"}}"#);
        });
        block_on(tags_store().put_batch(vault, vec![main, sub])).unwrap();
        set_facts(vault, "s-drop", "claude-code/0", 2, "{}");
        block_on(
            sqlx::query(
                "INSERT INTO session_tags (vault_id, source, session, name, value, origin) \
                 VALUES ($1, 'claude-code', 's-drop', 'topic', 'kept', 'added')",
            )
            .bind(uuid_of(vault))
            .execute(pool),
        )
        .unwrap();

        // The finish waits for the lock another transaction holds, and is
        // dropped with its connection.
        let (class, key) = support::lock_key(vault);
        let mut holder = block_on(pool.begin()).unwrap();
        block_on(
            sqlx::query("SELECT pg_advisory_xact_lock($1::int4, $2::int4)")
                .bind(class)
                .bind(key)
                .execute(&mut *holder),
        )
        .unwrap();
        let store = tags_store();
        let session = session_key(vault, "s-drop");
        let pace = test_pace();
        let cut = block_on(async {
            let mut conn = <PgStore as Behind>::open(store, pace.store_settings())
                .await
                .unwrap();
            let folded = store.fold_read(&mut conn, &session).await.unwrap();
            let finish = tokio::time::timeout(
                Duration::from_millis(300),
                store.fold_write(&mut conn, &session, folded),
            )
            .await;
            drop(conn);
            finish.is_err()
        });
        assert!(cut, "the finish was dropped before it ended");
        block_on(holder.rollback()).unwrap();

        block_on(fold_session(store, pace, &session)).unwrap();
        let facts = facts_of(vault, "s-drop").expect("a facts row");
        assert_eq!((facts.0.as_str(), facts.1), ("claude-code/1", 2));
        assert_eq!(facts.2["subagents"], serde_json::json!(["1"]), "not counted twice");
        assert_eq!(
            derived_values_of(vault, "s-drop"),
            [("subagent".to_owned(), "subagent:a".to_owned())]
        );
        let added: Vec<(String, String)> = block_on(
            sqlx::query_as(
                "SELECT name, value FROM session_tags WHERE vault_id = $1 AND origin = 'added'",
            )
            .bind(uuid_of(vault))
            .fetch_all(pool),
        )
        .unwrap();
        assert_eq!(added, [("topic".to_owned(), "kept".to_owned())]);
    }

    fn an_entry_that_arrives_between_the_read_and_the_finish_is_folded_in_once() {
        let _turn = tag_test();
        let vault = fresh_vault();
        let store = tags_store();
        block_on(store.put_batch(
            vault,
            vec![prompt_in("s-between", "one"), prompt_in("s-between", "two")],
        ))
        .unwrap();
        set_facts(vault, "s-between", "claude-code/0", 2, "{}");
        let session = session_key(vault, "s-between");
        let pace = test_pace();
        let late = prompt_in("s-between", "three");
        block_on(async {
            let mut conn = <PgStore as Behind>::open(store, pace.store_settings())
                .await
                .unwrap();
            let folded = store.fold_read(&mut conn, &session).await.unwrap();
            store.put_batch(vault, vec![late]).await.unwrap();
            store.fold_write(&mut conn, &session, folded).await.unwrap();
            store.close(conn).await.unwrap();
        });
        let facts = facts_of(vault, "s-between").expect("a facts row");
        assert_eq!((facts.0.as_str(), facts.1), ("claude-code/1", 3));
    }

    fn a_batch_rings_the_notice_after_its_commit_only_when_it_left_a_session_behind() {
        let _turn = tag_test();
        let pool = &tags_db().pool;
        let vault = fresh_vault();
        let rang = |text: &str| -> bool {
            let notice = Arc::new(Notify::new());
            let store = tags_store().clone().with_behind_notice(Arc::clone(&notice));
            let entry = prompt_in("s-notice", text);
            block_on(async move {
                store.put_batch(vault, vec![entry]).await.unwrap();
                tokio::time::timeout(Duration::from_millis(200), notice.notified())
                    .await
                    .is_ok()
            })
        };
        assert!(!rang("one"), "no row: the batch made one");
        assert!(!rang("two"), "a row of the current rules, read");
        set_facts(vault, "s-notice", "claude-code/0", 2, "{}");
        assert!(rang("three"), "a row of a lower version");
        set_facts(vault, "s-notice", "claude-code/2", 3, "{}");
        assert!(!rang("four"), "a row of a higher version");
        block_on(
            sqlx::query(
                // An object, as the table asks, that is no facts of a
                // session: a flag that is not a boolean.
                "UPDATE session_facts SET rules = 'claude-code/1', \
                 facts = '{\"person\": \"not a flag\"}'::jsonb \
                 WHERE vault_id = $1 AND source = 'claude-code' AND session = 's-notice'",
            )
            .bind(uuid_of(vault))
            .execute(pool),
        )
        .unwrap();
        assert!(rang("five"), "a row of the current rules that cannot be read");
        // A store without the notice rings nothing, and the session is
        // brought in line.
        block_on(tags_store().put_batch(vault, vec![prompt_in("s-notice", "six")])).unwrap();
        one_pass();
        let facts = facts_of(vault, "s-notice").expect("a facts row");
        assert_eq!((facts.0.as_str(), facts.1), ("claude-code/1", 6));
    }

    fn the_migrations_of_the_rules_give_up_on_a_lock_in_use_change_nothing_and_pass_when_run_again() {
        let url = std::env::var(support::URL_VARIABLE).expect("the database URL is set");
        let schema = format!("sesslog_rules_{}_{}", std::process::id(), unique_minutes());
        let admin_pool = shared().pool.clone();
        block_on(
            sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin_pool),
        )
        .expect("a schema");
        // One connection: sqlx's advisory lock of a migration, which a run that
        // failed leaves on its connection, is then the lock of every later run.
        let path = format!("SET search_path TO {schema}, public");
        let pool = block_on(
            PgPoolOptions::new()
                .max_connections(1)
                .after_connect(move |connection, _| {
                    let path = path.clone();
                    Box::pin(async move {
                        sqlx::query(AssertSqlSafe(path)).execute(&mut *connection).await?;
                        Ok(())
                    })
                })
                .connect(&url),
        )
        .expect("a pool over a schema of its own");
        let migrator = sqlx::migrate!("./migrations");

        let count = |statement: String| -> i64 {
            block_on(sqlx::query_scalar::<_, i64>(AssertSqlSafe(statement)).fetch_one(&admin_pool))
                .expect("a count")
        };
        let constraint = |name: &str| -> i64 {
            count(format!(
                "SELECT count(*) FROM pg_constraint \
                 WHERE conrelid = '{schema}.entry_tags'::regclass AND conname = '{name}'"
            ))
        };
        let validated = || -> i64 {
            count(format!(
                "SELECT count(*) FROM pg_constraint \
                 WHERE conrelid = '{schema}.entry_tags'::regclass \
                   AND conname = 'entry_tags_rules_of_added' AND convalidated"
            ))
        };
        let recorded = |version: i64| -> i64 {
            count(format!("SELECT count(*) FROM {schema}._sqlx_migrations WHERE version = {version}"))
        };
        let indexes = || -> i64 {
            count(format!(
                "SELECT count(*) FROM pg_indexes WHERE schemaname = '{schema}' \
                 AND indexname LIKE 'idx_entry_tags_%'"
            ))
        };
        // A transaction that holds a lock that conflicts with both migrations'
        // statements: the lock of a batch that writes `entry_tags`.
        let hold = || {
            let mut holder = block_on(admin_pool.begin()).expect("a transaction");
            block_on(
                sqlx::query(AssertSqlSafe(format!(
                    "LOCK TABLE {schema}.entry_tags IN ROW EXCLUSIVE MODE"
                )))
                .execute(&mut *holder),
            )
            .expect("the lock of a writer");
            holder
        };
        let gives_up = |version: i64| {
            let started = std::time::Instant::now();
            let failure = block_on(migrator.run_to(version, &pool)).expect_err("the lock is not had");
            let waited = started.elapsed();
            let sqlx::migrate::MigrateError::ExecuteMigration(error, failed) = &failure else {
                panic!("{failure:?}");
            };
            assert_eq!(*failed, version);
            assert_eq!(sqlstate(error).as_deref(), Some("55P03"), "{failure}");
            assert!(
                waited >= Duration::from_secs(4) && waited < Duration::from_secs(60),
                "it gave up after {waited:?}"
            );
        };

        block_on(migrator.run_to(4, &pool)).expect("the migrations before these apply");
        assert_eq!(constraint("entry_tags_rules_of_derived"), 1);
        assert_eq!(constraint("entry_tags_rules_of_added"), 0);

        // 0005 gives up, and nothing of it is left: not the constraint, not its
        // record. It passes when run again.
        let holder = hold();
        gives_up(5);
        assert_eq!(constraint("entry_tags_rules_of_derived"), 1);
        assert_eq!(constraint("entry_tags_rules_of_added"), 0);
        assert_eq!(recorded(5), 0);
        block_on(holder.rollback()).unwrap();
        block_on(migrator.run_to(5, &pool)).expect("0005 passes when run again");
        assert_eq!(constraint("entry_tags_rules_of_derived"), 0);
        assert_eq!(constraint("entry_tags_rules_of_added"), 1);
        assert_eq!(validated(), 0, "it is added without a read of the table");
        assert_eq!(recorded(5), 1);
        assert_eq!(indexes(), 0);

        // 0006 gives up while a writer holds the table, and leaves the constraint
        // not validated, no index and no record; it passes when run again.
        let holder = hold();
        gives_up(6);
        assert_eq!(validated(), 0);
        assert_eq!(indexes(), 0);
        assert_eq!(recorded(6), 0);
        block_on(holder.rollback()).unwrap();
        block_on(migrator.run_to(6, &pool)).expect("0006 passes when run again");
        assert_eq!(validated(), 1);
        assert_eq!(indexes(), 2);
        assert_eq!(recorded(6), 1);
        let definition = |index: &str| -> String {
            block_on(
                sqlx::query_scalar::<_, String>(
                    "SELECT indexdef FROM pg_indexes WHERE schemaname = $1 AND indexname = $2",
                )
                .bind(schema.clone())
                .bind(index.to_owned())
                .fetch_one(&admin_pool),
            )
            .expect("the definition of an index")
        };
        let derived_rules = definition("idx_entry_tags_derived_rules");
        assert!(derived_rules.contains("(rules, ingest_seq)"), "{derived_rules}");
        assert!(derived_rules.contains("rules IS NOT NULL"), "{derived_rules}");
        let not_derived = definition("idx_entry_tags_not_derived");
        assert!(not_derived.contains("(ingest_seq)"), "{not_derived}");
        assert!(not_derived.contains("rules IS NULL"), "{not_derived}");

        block_on(pool.close());
        // arch-lint: allow(no-error-swallowing) reason="the cleanup of a test schema is best effort: a schema left behind has a name of its own and nothing reads it"
        if let Err(error) = block_on(
            sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&admin_pool),
        ) {
            eprintln!("a test schema could not be dropped: {error}");
        }
    }

    fn the_session_list_shows_a_bounded_part_of_many_values_and_counts_the_rest() {
        let store = store();
        let vault = fresh_vault();
        // One entry that touches twelve paths.
        let calls: String = (0..12)
            .map(|n| {
                format!(
                    r#"{{"type":"tool_use","name":"Read","input":{{"file_path":"/work/{n:02}.rs"}}}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let raw = format!(
            r#"{{"type":"assistant","message":{{"role":"assistant","content":[{calls}]}}}}"#
        );
        let entry = entry_with(|parts| {
            parts.session = SessionId::new("s-many").unwrap();
            parts.stream = StreamId::new("main").unwrap();
            parts.raw = raw_text(&raw);
        });
        block_on(store.put_batch(vault, vec![entry])).unwrap();
        let listed = block_on(store.list_sessions(vault, None, page_of(10))).unwrap();
        let head = &listed.heads()[0];
        assert_eq!(
            head.tags
                .values(&sesslog_core::domain::TagName::PATH)
                .count(),
            10
        );
        assert_eq!(head.tags_omitted, 2);
        // Every path is still a filter of the session.
        let last: TagFilter = ["path=/work/11.rs".parse::<Tag>().unwrap()]
            .into_iter()
            .collect();
        let query =
            SearchQuery::tagged(None, SearchFilter::default(), TagFilter::new(), last).unwrap();
        let found = block_on(store.search(vault, &query, page_of(10), None)).unwrap();
        assert_eq!(found.entries().len(), 1);
    }

    fn a_search_is_stopped_by_the_read_timeout_of_the_store() {
        let bounded = store()
            .clone()
            .with_read_timeout(std::time::Duration::from_millis(1));
        let vault = fresh_vault();
        let entries: Vec<Entry> = (0..20_000).map(|_| entry_with(|_| {})).collect();
        block_on(store().put_batch(vault, entries)).unwrap();
        // A search by tags alone over every row, sorted by time: far more than a
        // millisecond.
        let nobody: TagFilter = ["driver=nobody".parse::<Tag>().unwrap()]
            .into_iter()
            .collect();
        let query =
            SearchQuery::tagged(None, SearchFilter::default(), TagFilter::new(), nobody).unwrap();
        let outcome = block_on(bounded.search_by_time(vault, &query, page_of(10), None));
        assert!(
            matches!(outcome, Err(sesslog_core::app::StoreError::TimedOut)),
            "{outcome:?}"
        );
        // The same store without the bound answers.
        let page = block_on(store().search_by_time(vault, &query, page_of(10), None)).unwrap();
        assert!(page.entries().is_empty());
    }

    fn the_key_lookup_and_the_lists_read_through_their_indexes() {
        // As the module doc of the store says (the audit events' lists and prune
        // included). Sequential scans, sorts and bitmap
        // scans are switched off for this transaction only, so nothing leaks into
        // the shared pool and the plan shows the index a statement can use and
        // whether it must sort. The plan is of the text the stores send, with its
        // parameters left open.
        let statements = [
            ("the key lookup", key_sql::FIND, "api_keys_secret_hash_key", false),
            ("the use record", key_sql::RECORD_USE, "api_keys_pkey", false),
            ("the revoke", key_sql::REVOKE, "api_keys_pkey", false),
            ("the key list of a vault", key_sql::LIST_VAULT, "idx_api_keys_vault", true),
            ("the session list", sql::SESSION_HEADS_FIRST, "idx_session_heads_vault_last_ingest_seq", true),
            (
                "the session list after a cursor",
                sql::SESSION_HEADS_BEFORE,
                "idx_session_heads_vault_last_ingest_seq",
                true,
            ),
            (
                "the audit events of a vault",
                audit_sql::LIST_VAULT_FIRST,
                "idx_audit_events_vault",
                true,
            ),
            (
                "the audit events of a vault below an event",
                audit_sql::LIST_VAULT_BEFORE,
                "idx_audit_events_vault",
                true,
            ),
            (
                "the audit events of every vault",
                audit_sql::LIST_ALL_FIRST,
                "audit_events_pkey",
                true,
            ),
            (
                "the audit events of every vault below an event",
                audit_sql::LIST_ALL_BEFORE,
                "audit_events_pkey",
                true,
            ),
            ("the prune", audit_sql::PRUNE, "idx_audit_events_occurred_at", false),
        ];
        block_on(async {
            let mut tx = shared().pool.begin().await.unwrap();
            for setting in ["enable_seqscan", "enable_sort", "enable_bitmapscan"] {
                sqlx::query(AssertSqlSafe(format!("SET LOCAL {setting} = off")))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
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

    fn the_router_over_postgres_answers_each_route_by_scope_and_refuses_a_key_the_command_revoked() {
        let store = store().clone();
        let vault = fresh_vault();
        let ingest = issue(vault, &[Scope::Ingest]);
        let read = issue(vault, &[Scope::Read]);
        let admin = issue(vault, &[Scope::Admin]);
        let app = router(store.clone(), ServiceOptions::new(now));
        let entry = Spec::new(1);
        let entry_path = format!(
            "/v1/entries/{}",
            sesslog_core::infra::stream::binary_to_text(entry.id().as_array())
        );
        let session_path = "/v1/sessions/claude-code/session-1/entries";
        let (ingest_token, read_token, admin_token) =
            (ingest.token().expose(), read.token().expose(), admin.token().expose());

        block_on(async {
            // The batch needs `ingest`.
            let stream = stream_of(vault, &[entry.entry()]);
            let stored = post_batch(&app, Some(&ingest_token), stream.clone()).await;
            assert_eq!(stored.status, StatusCode::OK, "{}", stored.text());
            assert_eq!(stored.json()["puts"][0]["result"], "stored");
            let wrong = post_batch(&app, Some(&read_token), stream).await;
            assert_eq!(wrong.status, StatusCode::FORBIDDEN);

            // The reads need `read`.
            for uri in [
                entry_path.as_str(),
                "/v1/entries",
                "/v1/search?q=tag",
                "/v1/sessions",
                session_path,
            ] {
                let right = get(&app, uri, Some(&read_token)).await;
                assert_eq!(right.status, StatusCode::OK, "{uri}");
                let wrong = get(&app, uri, Some(&ingest_token)).await;
                assert_eq!(wrong.status, StatusCode::FORBIDDEN, "{uri}");
            }
            let sessions = get(&app, "/v1/sessions", Some(&read_token)).await.json();
            assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
            assert_eq!(sessions["sessions"][0]["entry_count"], 1);

            // The keys need `admin`, and are the vault's own.
            let listed = get(&app, "/v1/keys", Some(&admin_token)).await;
            assert_eq!(listed.status, StatusCode::OK);
            assert_eq!(listed.json()["keys"].as_array().unwrap().len(), 3);
            assert_eq!(get(&app, "/v1/keys", Some(&read_token)).await.status, StatusCode::FORBIDDEN);
            let minted = post_json(
                &app,
                "/v1/keys",
                Some(&admin_token),
                r#"{"label": "over http", "scopes": ["read"]}"#,
            )
            .await;
            assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text());
            assert_eq!(minted.json()["issued_by"], admin.key().key_id.to_string());
            let uri = format!("/v1/keys/{}/revoke", minted.json()["key_id"].as_str().unwrap());
            let over_http = send(
                &app,
                request(axum::http::Method::POST, &uri, Some(&admin_token))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(over_http.status, StatusCode::OK);

            // The command's path: the deployment's reach revokes the read key,
            // and the next request with it is refused.
            assert_eq!(get(&app, "/v1/sessions", Some(&read_token)).await.status, StatusCode::OK);
            let outcome = store
                .revoke_key(&store.deployment_reach(), read.key().key_id, now())
                .await
                .unwrap();
            assert!(matches!(outcome, RevokeOutcome::Revoked(_)));
            let refused = get(&app, "/v1/sessions", Some(&read_token)).await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
            assert_eq!(refused.code(), "unauthorized");
        });

        // The use of the keys that authenticated is recorded off the request's
        // path: wait for it.
        let listed = || block_on(store.list_keys(&store.deployment_reach().for_vault(vault))).unwrap();
        support::wait_until(
            "the use of the ingest key is recorded",
            std::time::Duration::from_secs(10),
            || {
                listed()
                    .iter()
                    .any(|key| key.key_id == ingest.key().key_id && key.last_used_at.is_some())
            },
        );
    }

    fn two_failures_of_one_bucket_in_a_minute_make_one_row_and_the_next_minute_another() {
        let minute = own_minute();
        let unknown = Token::generate(&TokenEnv::default(), [0x61; 32]);

        // An unknown token has no vault and no key, which are null: the index
        // treats nulls as equal, so its failures collide in their minute too.
        record(&refused::<Read>(None, &unknown, minute + 1_000_000));
        record(&refused::<Read>(None, &unknown, minute + 30_000_000));
        assert_eq!(rows_in(minute, "read", None), 1);
        record(&refused::<Read>(None, &unknown, minute + MINUTE + 5));
        assert_eq!(rows_in(minute + MINUTE, "read", None), 1, "the next minute has a row of its own");
        assert_eq!(rows_in(minute, "read", None), 1);
        record(&refused::<Ingest>(None, &unknown, minute + 2_000_000));
        assert_eq!(rows_in(minute, "ingest", None), 1, "another scope has a row of its own");

        // A known key, whose vault and key are not null.
        let vault = fresh_vault();
        let issued = issue(vault, &[Scope::Read]);
        let other = issue(vault, &[Scope::Read]);
        let key = issued.key().clone();
        for offset in [1_000_000, 40_000_000] {
            record(&refused::<Read>(Some(&revoked_row(&key)), issued.token(), minute + offset));
        }
        assert_eq!(rows_in(minute, "read", Some(key.key_id)), 1);
        // Another reason of the same key, and another key, have rows of their own.
        record(&refused::<Read>(Some(&expired_row(&key)), issued.token(), minute + 3_000_000));
        assert_eq!(rows_in(minute, "read", Some(key.key_id)), 2);
        record(&refused::<Read>(Some(&revoked_row(other.key())), other.token(), minute + 4_000_000));
        assert_eq!(rows_in(minute, "read", Some(other.key().key_id)), 1);
        // A key without the scope of the route, twice, is one row of the missing scope.
        record(&refused::<Admin>(Some(&key), issued.token(), minute + 5_000_000));
        record(&refused::<Admin>(Some(&key), issued.token(), minute + 6_000_000));
        assert_eq!(rows_in(minute, "admin", Some(key.key_id)), 1);
        assert_eq!(rows_in(minute, "read", None), 1, "the unknown token's row is still one");
    }

    fn issuing_and_revoking_store_their_event_with_the_vault_and_actor_of_the_reach() {
        let store = store();
        let vault = fresh_vault();
        let by_command = issue(vault, &[Scope::Ingest, Scope::Read]);
        let (admin_reach, admin) = admin_reach(vault);
        let admin_actor = Actor::Key(admin.key().key_id);
        let request = IssueRequest {
            label: KeyLabel::new("minted").unwrap(),
            scopes: Scopes::new([Scope::Read]).unwrap(),
            expires_at: None,
            env: TokenEnv::default(),
        };
        let minted = block_on(issue_key(store, &admin_reach, now(), request)).unwrap();
        let minted_id = minted.key().key_id;

        let when = after(now(), 10);
        let again = after(when, 5_000_000);
        let outcome = block_on(store.revoke_key(&admin_reach, minted_id, when)).unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked(when));
        let outcome = block_on(store.revoke_key(&admin_reach, minted_id, again)).unwrap();
        assert_eq!(outcome, RevokeOutcome::AlreadyRevoked(when));
        // The command's reach has no vault: the event takes the revoked row's.
        let by_command_id = by_command.key().key_id;
        let by_the_command = after(when, 9_000_000);
        let everywhere = store.deployment_reach();
        let outcome = block_on(store.revoke_key(&everywhere, by_command_id, by_the_command)).unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked(by_the_command));
        // A key that is not there, and a key of another vault through this
        // vault's reach, are not found and leave no event.
        let missing = KeyId::from_uuid(uuid::Uuid::from_bytes([0xEF; 16]));
        let outcome = block_on(store.revoke_key(&everywhere, missing, when)).unwrap();
        assert_eq!(outcome, RevokeOutcome::NotFound);
        let foreign = issue(fresh_vault(), &[Scope::Read]);
        let outcome = block_on(store.revoke_key(&admin_reach, foreign.key().key_id, when)).unwrap();
        assert_eq!(outcome, RevokeOutcome::NotFound);

        let issue_event = |key: &ApiKey, actor: Actor| AuditEvent::KeyIssued {
            vault,
            actor,
            key: key.key_id,
            scopes: key.scopes,
            at: key.created_at,
        };
        assert_eq!(
            events_of(vault),
            vec![
                issue_event(by_command.key(), Actor::Command),
                issue_event(admin.key(), Actor::Command),
                issue_event(minted.key(), admin_actor),
                AuditEvent::KeyRevoked { vault, actor: admin_actor, key: minted_id, first: true, at: when },
                AuditEvent::KeyRevoked { vault, actor: admin_actor, key: minted_id, first: false, at: again },
                AuditEvent::KeyRevoked {
                    vault,
                    actor: Actor::Command,
                    key: by_command_id,
                    first: true,
                    at: by_the_command,
                },
            ]
        );
    }

    fn a_vault_reach_lists_its_events_and_the_deployment_reach_every_event_newest_first_and_paged() {
        let (vault_a, vault_b) = (fresh_vault(), fresh_vault());
        for _ in 0..3 {
            issue(vault_a, &[Scope::Read]);
        }
        issue(vault_b, &[Scope::Read]);
        let minute = own_minute();
        let unknown = Token::generate(&TokenEnv::default(), [0x62; 32]);
        record(&refused::<Read>(None, &unknown, minute));
        let unknown_event = AuditEvent::UnknownKey { scope: Scope::Read, at: at(minute) };

        let reach_a = store().deployment_reach().for_vault(vault_a);
        let first = list(&reach_a, None, 2);
        assert_eq!(first.events().len(), 2);
        let next = first.next_before().expect("an event follows");
        assert_eq!(next, first.events()[1].id());
        let rest = list(&reach_a, Some(next), 2);
        assert_eq!(rest.events().len(), 1);
        assert_eq!(rest.next_before(), None);
        let ids: Vec<i64> = first
            .events()
            .iter()
            .chain(rest.events())
            .map(|recorded| recorded.id().get())
            .collect();
        assert!(ids.windows(2).all(|pair| pair[0] > pair[1]), "newest first: {ids:?}");
        for recorded in first.events().iter().chain(rest.events()) {
            assert_eq!(recorded.event().vault(), Some(vault_a));
        }
        assert_eq!(events_of(vault_b).len(), 1);
        assert!(!events_of(vault_a).contains(&unknown_event), "no vault shows an unknown token");

        // The deployment's reach reads every event, those of unknown tokens too,
        // newest first. The table is shared and holds more than this test's.
        let everything = list(&store().deployment_reach(), None, 1_000);
        let ids: Vec<i64> = everything.events().iter().map(|recorded| recorded.id().get()).collect();
        assert!(ids.windows(2).all(|pair| pair[0] > pair[1]), "newest first");
        let events: Vec<AuditEvent> = everything.events().iter().map(|recorded| *recorded.event()).collect();
        assert!(events.contains(&unknown_event));
        let in_vault = |vault: VaultId| events.iter().filter(|event| event.vault() == Some(vault)).count();
        assert_eq!(in_vault(vault_a), 3);
        assert_eq!(in_vault(vault_b), 1);

        // Below an event the deployment's list goes on with lower identifiers
        // only, and still newest first.
        let cut = everything.events()[2].id();
        let below = list(&store().deployment_reach(), Some(cut), 1_000);
        assert!(!below.events().is_empty());
        assert!(below.events().iter().all(|recorded| recorded.id() < cut));
        assert!(
            below
                .events()
                .windows(2)
                .all(|pair| pair[0].id() > pair[1].id())
        );
    }

    fn a_database_with_no_migration_table_is_not_migrated() {
        let url = std::env::var(support::URL_VARIABLE).expect("the database URL is set");
        let schema = format!("sesslog_empty_{}_{}", std::process::id(), unique_minutes());
        let admin_pool = shared().pool.clone();
        let outcome = block_on(async {
            sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
                .execute(&admin_pool)
                .await
                .expect("a schema");
            let path = format!("SET search_path TO {schema}");
            let pool = PgPoolOptions::new()
                .max_connections(2)
                .after_connect(move |connection, _| {
                    let path = path.clone();
                    Box::pin(async move {
                        sqlx::query(AssertSqlSafe(path))
                            .execute(&mut *connection)
                            .await?;
                        Ok(())
                    })
                })
                .connect(&url)
                .await
                .expect("a pool over an empty schema");
            let outcome = PgStore::connect(pool.clone()).await;
            pool.close().await;
            outcome
        });
        // arch-lint: allow(no-error-swallowing) reason="the cleanup of a test schema is best effort: a schema left behind has a name of its own and nothing reads it"
        if let Err(error) = block_on(
            sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema}"))).execute(&admin_pool),
        ) {
            eprintln!("a test schema could not be dropped: {error}");
        }
        assert!(
            matches!(outcome, Err(ConnectError::NotMigrated)),
            "{outcome:?}"
        );
    }

    fn a_database_with_a_later_migration_recorded_opens_and_one_with_a_foreign_one_does_not() {
        let url = std::env::var(support::URL_VARIABLE).expect("the database URL is set");
        let schema = format!("sesslog_ahead_{}_{}", std::process::id(), unique_minutes());
        let admin_pool = shared().pool.clone();
        block_on(
            sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin_pool),
        )
        .expect("a schema");
        let path = format!("SET search_path TO {schema}, public");
        let pool = block_on(
            PgPoolOptions::new()
                .max_connections(1)
                .after_connect(move |connection, _| {
                    let path = path.clone();
                    Box::pin(async move {
                        sqlx::query(AssertSqlSafe(path)).execute(&mut *connection).await?;
                        Ok(())
                    })
                })
                .connect(&url),
        )
        .expect("a pool over a schema of its own");
        block_on(PgStore::open(pool.clone())).expect("the schema is migrated");

        // Exactly what the binary embeds: nothing is ahead.
        let exact = block_on(PgStore::connect(pool.clone())).expect("a migrated database opens");
        assert!(exact.migrations_ahead().is_empty());

        // The owner records one more migration, of a greater version, as a newer
        // binary's migrate would have.
        let record = |version: i64| {
            block_on(
                sqlx::query(AssertSqlSafe(format!(
                    "INSERT INTO {schema}._sqlx_migrations \
                     (version, description, success, checksum, execution_time) \
                     VALUES ({version}, 'a later migration', true, decode('00', 'hex'), 0)"
                )))
                .execute(&admin_pool),
            )
            .expect("a record of a migration")
        };
        record(9_999);
        let ahead = block_on(PgStore::connect(pool.clone()))
            .expect("a database migrated by a newer binary opens");
        assert_eq!(ahead.migrations_ahead().versions(), [9_999]);
        let vault = fresh_vault();
        let entry = entry_with(|_| {});
        block_on(ahead.put_batch(vault, vec![entry.clone()])).expect("a put works");
        let read = block_on(ahead.get_by_id(vault, entry.entry_id())).expect("a read works");
        assert!(read.is_some(), "the entry that was put is read");

        // A record below the embedded versions is another line's, with the
        // later one beside it too.
        record(0);
        let refused = block_on(PgStore::connect(pool.clone()));
        assert!(
            matches!(refused, Err(ConnectError::Foreign { version: 0 })),
            "{refused:?}"
        );

        block_on(pool.close());
        // arch-lint: allow(no-error-swallowing) reason="the cleanup of a test schema is best effort: a schema left behind has a name of its own and nothing reads it"
        if let Err(error) = block_on(
            sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&admin_pool),
        ) {
            eprintln!("a test schema could not be dropped: {error}");
        }
    }

    fn the_names_the_table_checks_are_the_names_of_the_enums_and_it_refuses_what_is_no_event() {
        let set = |names: Vec<&'static str>| -> BTreeSet<String> {
            names.into_iter().map(str::to_owned).collect()
        };
        let kinds_and_outcomes = set(AuditKind::ALL
            .iter()
            .map(|kind| kind.as_str())
            .chain(AuditOutcome::ALL.iter().map(|outcome| outcome.as_str()))
            .collect());
        assert_eq!(literals_of("audit_events_kind_outcome"), kinds_and_outcomes);
        let actors = set(ActorKind::ALL.iter().map(|actor| actor.as_str()).collect());
        assert_eq!(literals_of("audit_events_actor_names"), actors);
        let scopes = set(Scope::ALL.iter().map(|scope| scope.as_str()).collect());
        assert_eq!(literals_of("audit_events_scope_names"), scopes);
        assert_eq!(literals_of("audit_events_granted_scope_names"), scopes);

        // A row of the shape of an unknown token's event is accepted, so a
        // refusal below is the check's. The time is the test's own minute.
        let pool = &shared().pool;
        let vault = fresh_vault();
        block_on(
            sqlx::query("INSERT INTO vaults (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(uuid_of(vault))
                .execute(pool),
        )
        .unwrap();
        let key = uuid::Uuid::from_u128(0xAB);
        let valid_time = sesslog_core::infra::stream::time_to_text(at(own_minute()));
        let insert = |kind: &str,
                      outcome: &str,
                      vault_id: Option<uuid::Uuid>,
                      actor: &str,
                      actor_key: Option<uuid::Uuid>,
                      scope: &str,
                      time: &str| {
            block_on(
                sqlx::query(
                    "INSERT INTO audit_events (occurred_at, kind, outcome, vault_id, actor, \
                     actor_key_id, scope, window_start) VALUES ($1::timestamptz, $2, $3, $4, $5, \
                     $6, $7, $1::timestamptz)",
                )
                .bind(time.to_owned())
                .bind(kind.to_owned())
                .bind(outcome.to_owned())
                .bind(vault_id)
                .bind(actor.to_owned())
                .bind(actor_key)
                .bind(scope.to_owned())
                .execute(pool),
            )
        };
        insert("authentication", "unknown_key", None, "unidentified", None, "read", &valid_time)
            .unwrap();
        let v = Some(uuid_of(vault));
        let refused_rows = [
            // A pair of kind and outcome the table does not have.
            insert("authentication", "issued", v, "key", Some(key), "read", &valid_time),
            // A vault on an unknown token's event.
            insert("authentication", "unknown_key", v, "unidentified", None, "read", &valid_time),
            // A key actor with no acting key, and a command that refuses a request.
            insert("authentication", "revoked_key", v, "key", None, "read", &valid_time),
            insert("authentication", "revoked_key", v, "command", None, "read", &valid_time),
            // A scope that is no scope.
            insert("authentication", "revoked_key", v, "key", Some(key), "root", &valid_time),
            // A time outside the domain's range.
            insert(
                "authentication",
                "unknown_key",
                None,
                "unidentified",
                None,
                "read",
                "10000-01-01 00:00:00+00",
            ),
        ];
        for (index, result) in refused_rows.into_iter().enumerate() {
            let refused = result.expect_err("the table refuses the row");
            let is_check = refused
                .as_database_error()
                .is_some_and(|error| error.is_check_violation());
            assert!(is_check, "row {index}: {refused}");
        }

        // An update of an event is refused to the owner too.
        let update = block_on(
            sqlx::query("UPDATE audit_events SET scope = scope WHERE false").execute(pool),
        )
        .expect_err("an event is never updated");
        assert_eq!(sqlstate(&update).as_deref(), Some("42501"));
        assert!(message(&update).contains("never updated"), "{update}");
    }

    fn one_event_of_every_outcome_the_service_makes_is_stored() {
        let vault = fresh_vault();
        let minute = own_minute();
        let unknown = Token::generate(&TokenEnv::default(), [0x63; 32]);
        let issued = issue(vault, &[Scope::Read]);
        let key = issued.key().clone();
        record(&refused::<Read>(None, &unknown, minute));
        record(&refused::<Read>(Some(&revoked_row(&key)), issued.token(), minute));
        record(&refused::<Read>(Some(&expired_row(&key)), issued.token(), minute));
        record(&refused::<Admin>(Some(&key), issued.token(), minute));
        let reach = store().deployment_reach().for_vault(vault);
        for offset in [10, 20] {
            block_on(store().revoke_key(&reach, key.key_id, after(now(), offset))).unwrap();
        }

        let outcomes: BTreeSet<String> = block_on(
            sqlx::query_scalar::<_, String>(
                "SELECT DISTINCT outcome FROM audit_events WHERE vault_id = $1 OR window_start = $2",
            )
            .bind(uuid_of(vault))
            .bind(db_time(minute))
            .fetch_all(&shared().pool),
        )
        .unwrap()
        .into_iter()
        .collect();
        let expected: BTreeSet<String> = AuditOutcome::ALL
            .iter()
            .map(|outcome| outcome.as_str().to_owned())
            .collect();
        assert_eq!(outcomes, expected);
    }

    fn the_prune_deletes_the_events_older_than_its_cutoff_and_keeps_the_newer() {
        let old = old_minute();
        let recent = own_minute();
        let token = Token::generate(&TokenEnv::default(), [0x64; 32]);
        record(&refused::<Read>(None, &token, old + 1));
        record(&refused::<Ingest>(None, &token, old + 2));
        record(&refused::<Admin>(None, &token, old + 3));
        record(&refused::<Read>(None, &token, recent));
        for scope in ["read", "ingest", "admin"] {
            assert_eq!(rows_in(old, scope, None), 1, "{scope}");
        }

        // Two hours after the old events, and long before every other test's.
        let cutoff = at(old + 120 * MINUTE);
        let removed = block_on(store().prune_audit_events(&store().deployment_reach(), cutoff))
            .expect("the owner may delete");
        assert!(removed >= 3, "the events older than the cut-off went: {removed}");
        for scope in ["read", "ingest", "admin"] {
            assert_eq!(rows_in(old, scope, None), 0, "{scope}");
        }
        assert_eq!(rows_in(recent, "read", None), 1, "a newer event stays");
        let again = block_on(store().prune_audit_events(&store().deployment_reach(), cutoff))
            .expect("the owner may delete");
        assert_eq!(again, 0, "nothing older is left");
    }

    fn no_column_of_the_runs_events_holds_a_token_a_secret_a_prefix_or_a_hash() {
        let vault = fresh_vault();
        let minute = own_minute();
        let (admin_reach, admin) = admin_reach(vault);
        let request = IssueRequest {
            label: KeyLabel::new("zz-secret-label").unwrap(),
            scopes: Scopes::new([Scope::Read]).unwrap(),
            expires_at: None,
            env: TokenEnv::default(),
        };
        let minted = block_on(issue_key(store(), &admin_reach, now(), request)).unwrap();
        let unknown = Token::generate(&TokenEnv::default(), [0x71; 32]);
        record(&refused::<Read>(None, &unknown, minute));
        record(&refused::<Read>(Some(&revoked_row(minted.key())), minted.token(), minute));
        record(&refused::<Admin>(Some(minted.key()), minted.token(), minute));
        block_on(store().revoke_key(&admin_reach, minted.key().key_id, now())).unwrap();

        let rows: Vec<String> = block_on(
            sqlx::query_scalar::<_, String>(
                "SELECT e::text FROM audit_events e WHERE vault_id = $1 OR window_start = $2",
            )
            .bind(uuid_of(vault))
            .bind(db_time(minute))
            .fetch_all(&shared().pool),
        )
        .unwrap();
        assert!(rows.len() >= 6, "the run's events are there: {rows:?}");
        let mut traces = Vec::new();
        for token in [admin.token(), minted.token(), &unknown] {
            traces.extend(traces_of(token));
        }
        traces.push("zz-secret-label".to_owned());
        for row in &rows {
            for trace in &traces {
                assert!(!row.contains(trace.as_str()), "{trace} is in a row: {row}");
            }
        }
    }

    fn grants_on_a_database_that_is_not_migrated_fail_and_grant_nothing() {
        let url = std::env::var(support::URL_VARIABLE).expect("the database URL is set");
        let admin_pool = shared().pool.clone();
        let name = format!(
            "sesslog_test_ungranted_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("a clock after the epoch")
                .as_nanos()
                % 1_000_000_000_000
        );
        let acl_of_public = |pool: PgPool| async move {
            sqlx::query_scalar::<_, String>(
                "SELECT coalesce(nspacl::text, '') FROM pg_namespace WHERE nspname = 'public'",
            )
            .fetch_one(&pool)
            .await
            .expect("the privileges of the schema")
        };
        block_on(async {
            // The group role the script grants to must exist, so that what fails
            // is the missing tables and not the missing role. Two tests may make
            // it together, so the answer that matters is whether it is there.
            // arch-lint: allow(no-error-swallowing) reason="a second test may make the role at the same moment; the lookup below is the check"
            let _ = sqlx::raw_sql(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sesslog_service') \
                 THEN CREATE ROLE sesslog_service NOLOGIN; END IF; END $$;",
            )
            .execute(&admin_pool)
            .await;
            let made = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sesslog_service')",
            )
            .fetch_one(&admin_pool)
            .await
            .expect("a role lookup");
            assert!(made, "the group role exists: the test user needs to create roles");
            sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
                .execute(&admin_pool)
                .await
                .expect("a database of its own: the test user needs to create databases");
            let options = sqlx::postgres::PgConnectOptions::from_str(&url)
                .expect("the URL parses")
                .database(&name);
            let pool = PgPoolOptions::new()
                .max_connections(2)
                .connect_with(options)
                .await
                .expect("a pool on the new database");
            let before = acl_of_public(pool.clone()).await;

            let refused = grant_runtime_role(&pool).await.expect_err("nothing to grant on");
            let said = format!("{refused:#}");
            assert!(said.contains("nothing was changed"), "{said}");
            let cause = std::error::Error::source(&refused)
                .expect("the database's error is the source")
                .to_string();
            assert!(cause.contains("does not exist"), "{cause}");
            assert_eq!(
                before,
                acl_of_public(pool.clone()).await,
                "the first statement of the script was not rolled back"
            );
            pool.close().await;
            let dropped = sqlx::query(AssertSqlSafe(format!("DROP DATABASE {name}")))
                .execute(&admin_pool)
                .await;
            // arch-lint: allow(no-error-swallowing) reason="the cleanup of a test database is best effort: one left behind has a name of its own"
            if let Err(error) = dropped {
                eprintln!("a test database could not be dropped: {error}");
            }
        });
    }

    fn the_runtime_role_serves_through_the_shipped_grants_and_cannot_change_or_delete_an_event() {
        let url = std::env::var(support::URL_VARIABLE).expect("the database URL is set");
        let admin_pool = shared().pool.clone();
        let suffix = format!(
            "{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("a clock after the epoch")
                .as_nanos()
                % 1_000_000_000_000
        );
        let role = format!("sesslog_test_{suffix}");
        let blocked = format!("sesslog_test_{suffix}_ni");

        // The group role the script grants to, the script as the crate ships it,
        // a fresh role that is a member of the group, and one that may not insert
        // events (for the refused key change).
        let (runtime, runtime_pool, blocked_store, blocked_pool) = block_on(async {
            sqlx::raw_sql(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sesslog_service') \
                 THEN CREATE ROLE sesslog_service NOLOGIN; END IF; END $$;",
            )
            .execute(&admin_pool)
            .await
            .expect("the group role exists: the test user needs to create roles");
            // The command's own function, as the owner: the script as the crate
            // ships it, in one transaction.
            grant_runtime_role(&admin_pool)
                .await
                .expect("the shipped script runs as it is");
            // Run again it passes and changes nothing.
            let acls = |pool: PgPool| async move {
                sqlx::query_scalar::<_, String>(
                    "SELECT string_agg(relname || ' ' || coalesce(relacl::text, ''), ';' ORDER BY relname) \
                     FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'",
                )
                .fetch_one(&pool)
                .await
                .expect("the grants of the tables")
            };
            let before = acls(admin_pool.clone()).await;
            grant_runtime_role(&admin_pool)
                .await
                .expect("the script is idempotent");
            assert_eq!(before, acls(admin_pool.clone()).await, "a second run changed a grant");
            for statement in [
                format!("CREATE ROLE {role} NOLOGIN IN ROLE sesslog_service"),
                format!("CREATE ROLE {blocked} NOLOGIN"),
                format!("GRANT USAGE ON SCHEMA public TO {blocked}"),
                format!("GRANT SELECT, INSERT ON vaults TO {blocked}"),
                format!("GRANT SELECT, INSERT, UPDATE ON api_keys TO {blocked}"),
                format!("GRANT SELECT ON _sqlx_migrations TO {blocked}"),
            ] {
                sqlx::query(AssertSqlSafe(statement))
                    .execute(&admin_pool)
                    .await
                    .expect("a role statement");
            }
            let runtime_pool = pool_as(&url, &role).await;
            let runtime = PgStore::connect(runtime_pool.clone())
                .await
                .expect("the runtime role opens the store without migrating");
            let blocked_pool = pool_as(&url, &blocked).await;
            let blocked_store = PgStore::connect(blocked_pool.clone())
                .await
                .expect("a role that selects the migration table opens the store");
            (runtime, runtime_pool, blocked_store, blocked_pool)
        });

        // What the role holds: select and insert on the events, and none of the
        // rights that would let it change them.
        let held = |privilege: &str| -> bool {
            block_on(
                sqlx::query_scalar::<_, bool>(
                    "SELECT has_table_privilege($1::name, 'audit_events', $2)",
                )
                .bind(role.clone())
                .bind(privilege.to_owned())
                .fetch_one(&admin_pool),
            )
            .expect("a privilege")
        };
        for privilege in ["SELECT", "INSERT"] {
            assert!(held(privilege), "the role lacks {privilege}");
        }
        for privilege in ["UPDATE", "DELETE", "TRUNCATE", "TRIGGER", "REFERENCES"] {
            assert!(!held(privilege), "the role holds {privilege}");
        }

        // The router over the runtime store serves every kind of route, and the
        // events of failures and of key changes are inserted with no grant on
        // their identity.
        let vault = fresh_vault();
        let ingest = issue(vault, &[Scope::Ingest]);
        let read = issue(vault, &[Scope::Read]);
        let admin = issue(vault, &[Scope::Admin]);
        let revoked = issue(vault, &[Scope::Read]);
        let everywhere = store().deployment_reach();
        block_on(store().revoke_key(&everywhere, revoked.key().key_id, now())).unwrap();
        let app = router(runtime.clone(), ServiceOptions::new(now));
        let entry = Spec::new(1);
        let entry_path = format!(
            "/v1/entries/{}",
            sesslog_core::infra::stream::binary_to_text(entry.id().as_array())
        );
        let session_path = "/v1/sessions/claude-code/session-1/entries";
        let (ingest_token, read_token, admin_token, revoked_token) = (
            ingest.token().expose(),
            read.token().expose(),
            admin.token().expose(),
            revoked.token().expose(),
        );
        block_on(async {
            let stored = post_batch(&app, Some(&ingest_token), stream_of(vault, &[entry.entry()])).await;
            assert_eq!(stored.status, StatusCode::OK, "{}", stored.text());
            for uri in [
                entry_path.as_str(),
                "/v1/entries",
                "/v1/search?q=tag",
                "/v1/sessions",
                session_path,
            ] {
                let answer = get(&app, uri, Some(&read_token)).await;
                assert_eq!(answer.status, StatusCode::OK, "{uri}: {}", answer.text());
            }
            // The search finds the entry that was put, over the database.
            let found = get(&app, "/v1/search?q=TAG", Some(&read_token)).await;
            assert_eq!(ids_of(&found.body), [entry.id()]);
            assert_eq!(get(&app, "/v1/keys", Some(&admin_token)).await.status, StatusCode::OK);
            let minted = post_json(
                &app,
                "/v1/keys",
                Some(&admin_token),
                r#"{"label": "over http", "scopes": ["read"]}"#,
            )
            .await;
            assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text());
            let uri = format!("/v1/keys/{}/revoke", minted.json()["key_id"].as_str().unwrap());
            let revoke = send(
                &app,
                request(axum::http::Method::POST, &uri, Some(&admin_token))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(revoke.status, StatusCode::OK, "{}", revoke.text());
            let refused = get(&app, "/v1/sessions", Some(&revoked_token)).await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
            let wrong_scope = get(&app, "/v1/keys", Some(&read_token)).await;
            assert_eq!(wrong_scope.status, StatusCode::FORBIDDEN);
        });
        // The failure events are written off the request's path: wait for them.
        let count = |outcome: &'static str| -> i64 {
            block_on(
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM audit_events WHERE vault_id = $1 AND outcome = $2",
                )
                .bind(uuid_of(vault))
                .bind(outcome)
                .fetch_one(&admin_pool),
            )
            .expect("a count")
        };
        support::wait_until(
            "the runtime role records the failure events",
            Duration::from_secs(10),
            || count("revoked_key") == 1 && count("missing_scope") == 1,
        );
        let listed = block_on(get(&app, "/v1/audit-events", Some(&admin_token)));
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
        let outcomes: BTreeSet<String> = listed.json()["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["outcome"].as_str().unwrap().to_owned())
            .collect();
        for outcome in ["issued", "revoked", "revoked_key", "missing_scope"] {
            assert!(outcomes.contains(outcome), "no {outcome} in {outcomes:?}");
        }

        // The role may not change or delete an event, and may not prune.
        block_on(async {
            for (statement, what) in [
                ("UPDATE audit_events SET scope = scope WHERE false", "update"),
                ("DELETE FROM audit_events WHERE false", "delete"),
                ("TRUNCATE audit_events", "truncate"),
            ] {
                let refused = sqlx::query(statement)
                    .execute(&runtime_pool)
                    .await
                    .expect_err(what);
                assert_eq!(sqlstate(&refused).as_deref(), Some("42501"), "{what}: {refused}");
            }
        });
        let pruned = block_on(runtime.prune_audit_events(&runtime.deployment_reach(), at(old_minute())));
        assert!(matches!(pruned, Err(AuditError::Backend(_))), "{pruned:?}");

        // Granted those rights directly, it is still refused: the triggers.
        block_on(
            sqlx::query(AssertSqlSafe(format!(
                "GRANT UPDATE, DELETE, TRUNCATE ON audit_events TO {role}"
            )))
            .execute(&admin_pool),
        )
        .unwrap();
        block_on(async {
            for (statement, reason) in [
                ("UPDATE audit_events SET scope = scope WHERE false", "never updated"),
                ("DELETE FROM audit_events WHERE false", "only the owner"),
                ("TRUNCATE audit_events", "only the owner"),
            ] {
                let refused = sqlx::query(statement)
                    .execute(&runtime_pool)
                    .await
                    .expect_err(reason);
                assert_eq!(sqlstate(&refused).as_deref(), Some("42501"), "{refused}");
                assert!(message(&refused).contains(reason), "{refused}");
            }
        });

        // A key change whose event the role may not insert stores nothing.
        let blocked_vault = fresh_vault();
        let reach = blocked_store.deployment_reach().for_vault(blocked_vault);
        let request = IssueRequest {
            label: KeyLabel::new("refused").unwrap(),
            scopes: Scopes::new([Scope::Read]).unwrap(),
            expires_at: None,
            env: TokenEnv::default(),
        };
        let refused = block_on(issue_key(&blocked_store, &reach, now(), request));
        assert!(
            matches!(refused, Err(AdminError::Store(KeyStoreError::Backend(_)))),
            "{refused:?}"
        );
        let rows_of = |table: &'static str| -> i64 {
            block_on(
                sqlx::query_scalar::<_, i64>(AssertSqlSafe(format!(
                    "SELECT count(*) FROM {table} WHERE vault_id = $1"
                )))
                .bind(uuid_of(blocked_vault))
                .fetch_one(&admin_pool),
            )
            .expect("a count")
        };
        assert_eq!(rows_of("api_keys"), 0, "the key was not stored");
        assert_eq!(rows_of("vaults"), 0, "nor the vault's row, which the same statement made");
        let victim = issue(vault, &[Scope::Read]);
        let revoke = block_on(blocked_store.revoke_key(
            &blocked_store.deployment_reach(),
            victim.key().key_id,
            now(),
        ));
        assert!(matches!(revoke, Err(KeyStoreError::Backend(_))), "{revoke:?}");
        let row = block_on(store().find_key(&victim.token().hash())).unwrap().unwrap();
        assert_eq!(row.revoked_at, None, "the revoke was not made");

        // The roles are dropped, on a best-effort basis: the group role stays, as
        // in a deployment.
        block_on(async {
            runtime_pool.close().await;
            blocked_pool.close().await;
            for name in [&role, &blocked] {
                for statement in [format!("DROP OWNED BY {name}"), format!("DROP ROLE {name}")] {
                    let dropped = sqlx::query(AssertSqlSafe(statement)).execute(&admin_pool).await;
                    // arch-lint: allow(no-error-swallowing) reason="the cleanup of a test role is best effort: a role left behind has a name of its own and no right the next run relies on"
                    if let Err(error) = dropped {
                        eprintln!("a test role could not be dropped: {error}");
                    }
                }
            }
        });
    }
}

/// The plan of a statement, with its parameters left open.
async fn plan_of(tx: &mut sqlx::PgTransaction<'_>, statement: &str) -> String {
    let rows = sqlx::raw_sql(AssertSqlSafe(format!("EXPLAIN (GENERIC_PLAN) {statement}")))
        .fetch_all(&mut **tx)
        .await
        .expect("the plan of a statement of the service");
    rows.iter()
        .map(|row| row.try_get::<String, _>(0).expect("a line of a plan"))
        .collect::<Vec<_>>()
        .join("\n")
}
