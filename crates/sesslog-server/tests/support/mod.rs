//! What the tests against PostgreSQL share: the database, the runtime and pool
//! that reach it, vault identifiers no run has used, and the entries to put.
//!
//! The tests read `SESSLOG_TEST_DATABASE_URL`; the library never reads the
//! environment. One tokio runtime and one pool serve every test of a binary:
//! both are created on first use, and the pool and `PgStore::open` (which runs
//! the migrations once) are made inside `block_on`, so the connections belong to
//! that runtime. The pool is large and waits long for a connection, because the
//! concurrent case alone holds several connections while writers wait for the
//! lock of a vault, and cargo runs the tests in parallel.
#![allow(dead_code)]

use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sesslog_core::app::contract::Harness;
use sesslog_core::domain::{
    Entry, EntryParts, Host, Raw, SchemaVersion, Sequence, SessionId, SlotId, Source, StreamId,
    Timestamp, VaultId,
};
use sesslog_server::PgStore;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::runtime::{Builder, Runtime};
use uuid::Uuid;

/// The environment variable that names the database the tests run against.
pub const URL_VARIABLE: &str = "SESSLOG_TEST_DATABASE_URL";

/// The most connections the pool opens.
const MAX_CONNECTIONS: u32 = 32;

/// How long a test waits for a connection of the pool.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(120);

/// The runtime, the pool and the store every test of a binary shares.
pub struct Shared {
    pub runtime: Runtime,
    pub pool: PgPool,
    pub store: PgStore,
}

/// The shared runtime, pool and store, made on first use.
pub fn shared() -> &'static Shared {
    static SHARED: OnceLock<Shared> = OnceLock::new();
    SHARED.get_or_init(|| {
        let Ok(url) = std::env::var(URL_VARIABLE) else {
            panic!(
                "{URL_VARIABLE} is not set: these tests need a PostgreSQL database; \
                 run them with `just rust-test-postgres`"
            );
        };
        let runtime = Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a tokio runtime");
        let (pool, store) = runtime.block_on(async {
            let pool = PgPoolOptions::new()
                .max_connections(MAX_CONNECTIONS)
                .acquire_timeout(ACQUIRE_TIMEOUT)
                .connect(&url)
                .await
                .expect("a connection to the database");
            let store = PgStore::open(pool.clone())
                .await
                .expect("the migrations apply");
            (pool, store)
        });
        Shared {
            runtime,
            pool,
            store,
        }
    })
}

/// Drives a future on the shared runtime. Several threads may call it at once.
pub fn block_on<F: Future>(future: F) -> F::Output {
    shared().runtime.block_on(future)
}

/// The contract suite's harness: the shared store, and two vaults no run has
/// used.
pub struct PgHarness;

impl Harness for PgHarness {
    type Store = PgStore;

    fn fresh(&self) -> (PgStore, [VaultId; 2]) {
        (shared().store.clone(), [fresh_vault(), fresh_vault()])
    }

    fn block_on<F: Future>(&self, future: F) -> F::Output {
        block_on(future)
    }
}

/// A vault identifier no run has used: the process identifier, the nanoseconds
/// since the epoch and a counter, so tests run in parallel against one database
/// and a database reused across runs needs no cleanup.
pub fn fresh_vault() -> VaultId {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after the epoch")
        .as_nanos();
    let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut bytes = [0_u8; VaultId::LEN];
    bytes[0..4].copy_from_slice(&std::process::id().to_be_bytes());
    bytes[4..12].copy_from_slice(&nanos.to_be_bytes()[8..16]);
    bytes[12..16].copy_from_slice(&counter.to_be_bytes()[4..8]);
    VaultId::from_array(bytes)
}

/// The vault as the database's `uuid`.
pub fn uuid_of(vault: VaultId) -> Uuid {
    Uuid::from_bytes(*vault.as_array())
}

/// The two integers of the advisory lock the store takes for a vault: the class
/// of the store and the vault's 16 bytes folded to 32 bits by exclusive or of
/// the big-endian words. It is written here again, so that a test can hold the
/// very lock the store waits for; the store's own unit test fixes the same key.
pub fn lock_key(vault: VaultId) -> (i32, i32) {
    let folded = vault
        .as_array()
        .chunks_exact(4)
        .map(|word| u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
        .fold(0_u32, |folded, word| folded ^ word);
    (0x5345_5353, i32::from_be_bytes(folded.to_be_bytes()))
}

/// The time at this many microseconds since the epoch.
pub fn at(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).expect("a time inside the range")
}

/// Raw bytes of this many letters.
pub fn raw_of_len(len: usize) -> Raw {
    Raw::new(vec![b'x'; len]).expect("a raw entry")
}

/// Raw bytes of this text.
pub fn raw_text(text: &str) -> Raw {
    Raw::new(text.as_bytes().to_vec()).expect("a raw entry")
}

/// A new entry: claude-code on `host-test`, the same session and stream,
/// sequence 0, no event time, observed at time 1, with a slot and a text that no
/// other entry of the process has, so every call is an entry of its own.
pub fn entry() -> Entry {
    entry_with(|_| {})
}

/// A new entry whose raw bytes are `len` letters.
pub fn entry_of_size(len: usize) -> Entry {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut raw = format!("{{\"n\":{n}}}").into_bytes();
    raw.resize(len.max(raw.len()), b'x');
    entry_with(|parts| parts.raw = Raw::new(raw).expect("a raw entry"))
}

/// A new entry with a change made to its parts. The slot is its own, so the
/// entry has an identifier no other has, unless the change sets the slot.
pub fn entry_with(change: impl FnOnce(&mut EntryParts)) -> Entry {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut parts = EntryParts {
        schema_version: SchemaVersion::V1,
        source: Source::ClaudeCode,
        source_version: None,
        host: Host::new("host-test").expect("a host"),
        profile: None,
        session: SessionId::new("session-test").expect("a session"),
        parent_session: None,
        stream: StreamId::new("stream-test").expect("a stream"),
        slot: SlotId::new(format!("slot-{n}")).expect("a slot"),
        seq: Sequence::new(0),
        workspace_hint: None,
        source_updated_at: None,
        event_time: None,
        observed_at: at(1),
        raw: raw_text(&format!("{{\"n\":{n}}}")),
    };
    change(&mut parts);
    Entry::new(parts)
}

/// Polls `done` every few milliseconds until it holds, and panics naming `what`
/// when it does not within `timeout`.
pub fn wait_until(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(Instant::now() < deadline, "gave up waiting: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
