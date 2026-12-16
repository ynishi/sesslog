//! The commands that reach a store: `sessions`, `get`, `scan`, `export` and
//! `import`. `search` and `schema` are modules of their own over the same
//! [`BlockingStore`].
//!
//! Each command is a synchronous function over a store. They reach the storage
//! port through [`BlockingStore`], which holds a tokio runtime of one thread and
//! runs each call of the port to its end, so a file is written and the output
//! printed from synchronous code, never inside a future: nothing blocks inside
//! async code. The bodies are generic over the port, so the unit tests below run
//! them over the in-memory store; the function over [`HttpStore`] adds what only
//! the service has (the session list).
//!
//! # Flow
//!
//! ```text
//! sessions   list_sessions pages ──> one JSON line per session, newest first
//!
//! get        key_vault == configured vault? ──(no)──> OtherVault, nothing printed
//!              └──> get_by_id ──> one JSON line
//! scan       scan_session pages ──> one JSON line per entry
//!
//! export     create_new 0600 ──> StreamWriter header
//!              ──> scan_range pages of 999 (one request each) ──> write_stored ──> finish ──> sync
//!              any failure: the file is removed
//!
//! import     open ──> StreamReader header: the file's vault
//!              ──> next_record ──> BatchPlan ──> put_batch (the file's vault) per batch
//!              ──> counts of stored and already stored
//! ```
//!
//! `get`, `scan` and `export` work in the vault of the store configuration
//! ([`super::store_config::VaultSetting`]); `import` works in the vault its file
//! names.
//!
//! # Invariants
//!
//! - **The vault is checked on every answer.** The client compares the vault of
//!   each stream it reads with the configured one, so a key of another vault
//!   fails with `OtherVault` before the first entry and never reads as "no
//!   entries". An answer of `get` that holds no entry carries no stream, so
//!   `get` asks the key's vault first ([`check_vault`]), and a `404` is then
//!   "no such entry" of the configured vault.
//! - **Nothing is changed in an entry.** `raw` is the raw bytes as a JSON string
//!   when they are UTF-8 (`"raw_encoding": "utf8"`) and their base64url text
//!   otherwise (`"base64url"`), and every key of an entry is always present,
//!   `null` where a value is absent, so each line has one shape.
//! - **An export is a file or nothing.** It is created with `create_new` and
//!   mode `0600`, so an existing file is refused and never written over, and it
//!   is removed on every way out that is not a success, a panic included. Its
//!   page of 999 entries makes the adapter's `limit + 1` 1000, the most the
//!   service gives in one answer, so a page is one request. Entries stored
//!   while it runs may or may not be in the file.
//! - **`import` takes its vault from the file** and asks the service nothing
//!   first, so a key with the scope `ingest` alone imports. A record is sent
//!   before the end of the file is seen, so a file cut short or damaged ends the
//!   command after the batches before the fault were stored; the records read
//!   since the last batch were not sent. Running it again on a good file stores
//!   the rest, since an entry already stored is skipped.
//! - `already_stored` of an import counts the entries the service already held
//!   and the repeats of an identifier within the file.
//!   After a `put_batch` that was retried it may count entries this same run
//!   stored on an attempt whose answer was lost.
//! - Output is JSON, one document or one line each, on standard output; every
//!   message is on standard error.
//!
//! # Errors
//!
//! Each command returns an [`anyhow::Error`] with its causes. `OtherVault`: the
//! API key is of another vault than the configured one; use the pair the
//! operator gave. `the vault holds no entry`: `get` of an identifier the vault
//! does not hold. `the file is of vault X, and the API key is of another vault`:
//! the file's vault is not the key's. `exists`: `export` never writes over a
//! file. The client's errors (`sesslog::client::ClientError`) carry their own
//! fix.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow};
use serde::Serialize;
use sesslog::app::{
    Page, PutOutcome, PutResult, RangeFilter, SearchQuery, SessionScan, Store, StoreError,
    StoredEntry,
};
use sesslog::client::{ApiCode, BatchPlan, ClientError, HttpStore, SessionHead, SessionListCursor};
use sesslog::domain::{
    Entry, EntryId, IngestSeq, RangeCursor, SearchCursor, SessionCursor, TimeCursor, VaultId,
};
use sesslog::infra::stream::{StreamReader, StreamWriter, binary_to_text, time_to_text};

/// A number that is not zero, in a constant: zero is made one, which no
/// constant here is.
pub(super) const fn nonzero(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    }
}

/// The entries of one page of `scan`, `search` and `export`: 999, so that the
/// adapter's `limit + 1` is 1000, the most the service gives in one answer.
pub(super) const ENTRY_PAGE: NonZeroU32 = nonzero(999);

/// The sessions of one page of `sessions`: the most the service gives.
const SESSION_PAGE: u32 = 1_000;

/// A store whose calls are run to their end on a runtime of one thread, for a
/// synchronous caller.
pub(super) struct BlockingStore<S: Store> {
    runtime: tokio::runtime::Runtime,
    store: S,
}

impl<S: Store> BlockingStore<S> {
    /// Starts the runtime. It has one thread and the I/O and the timer the
    /// client needs.
    pub(super) fn new(store: S) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self { runtime, store })
    }

    /// Runs a future to its end.
    pub(super) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    /// The store under the runtime, for the calls beyond the port.
    pub(super) fn store(&self) -> &S {
        &self.store
    }

    pub(super) fn put_batch(
        &self,
        vault: VaultId,
        batch: Vec<Entry>,
    ) -> Result<PutOutcome, StoreError> {
        self.block_on(self.store.put_batch(vault, batch))
    }

    fn get_by_id(&self, vault: VaultId, id: EntryId) -> Result<Option<StoredEntry>, StoreError> {
        self.block_on(self.store.get_by_id(vault, id))
    }

    /// One page of the session scan, run to its end.
    pub(super) fn scan_session(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<SessionCursor>, StoreError> {
        self.block_on(self.store.scan_session(vault, scan, after, limit))
    }

    /// One page of the range scan, run to its end.
    pub(super) fn scan_range(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<RangeCursor>, StoreError> {
        self.block_on(self.store.scan_range(vault, filter, after, limit))
    }

    /// One page of a search, run to its end.
    pub(super) fn search(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> Result<Page<SearchCursor>, StoreError> {
        self.block_on(self.store.search(vault, query, limit, before))
    }

    /// One page of a search by time, run to its end.
    pub(super) fn search_by_time(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> Result<Page<TimeCursor>, StoreError> {
        self.block_on(self.store.search_by_time(vault, query, limit, before))
    }
}

/// What is printed for an entry: the entry and what the store gave it. Every key
/// is always present, `null` where a value is absent.
#[derive(Debug, Serialize)]
pub(super) struct EntryView {
    entry_id: String,
    source: &'static str,
    source_version: Option<String>,
    host: String,
    profile: Option<String>,
    session: String,
    parent_session: Option<String>,
    stream: String,
    slot: String,
    seq: i64,
    workspace_hint: Option<String>,
    source_updated_at: Option<String>,
    event_time: Option<String>,
    observed_at: String,
    ingest_seq: i64,
    ingested_at: String,
    raw_encoding: &'static str,
    raw: String,
}

impl EntryView {
    pub(super) fn new(stored: &StoredEntry) -> Self {
        let entry = stored.entry();
        let (raw_encoding, raw) = match entry.raw().as_text() {
            Some(text) => ("utf8", text.to_owned()),
            None => ("base64url", binary_to_text(entry.raw().as_bytes())),
        };
        Self {
            entry_id: id_text(entry.entry_id()),
            source: entry.source().as_str(),
            source_version: entry
                .source_version()
                .map(|version| version.as_str().to_owned()),
            host: entry.host().as_str().to_owned(),
            profile: entry.profile().map(|profile| profile.as_str().to_owned()),
            session: entry.session().as_str().to_owned(),
            parent_session: entry
                .parent_session()
                .map(|session| session.as_str().to_owned()),
            stream: entry.stream().as_str().to_owned(),
            slot: entry.slot().as_str().to_owned(),
            seq: entry.seq().get(),
            workspace_hint: entry.workspace_hint().map(|hint| hint.as_str().to_owned()),
            source_updated_at: entry.source_updated_at().map(time_to_text),
            event_time: entry.event_time().map(time_to_text),
            observed_at: time_to_text(entry.observed_at()),
            ingest_seq: stored.ingest_seq().get(),
            ingested_at: time_to_text(stored.ingested_at()),
            raw_encoding,
            raw,
        }
    }
}

/// What is printed for a session of the list.
#[derive(Debug, Serialize)]
struct SessionHeadView {
    source: &'static str,
    session: String,
    host: String,
    profile: Option<String>,
    first_event_time: Option<String>,
    last_event_time: Option<String>,
    first_ingested_at: String,
    last_ingested_at: String,
    entry_count: u64,
    raw_bytes_total: u64,
    last_ingest_seq: i64,
    tags: BTreeMap<String, Vec<String>>,
    tags_omitted: u64,
}

impl SessionHeadView {
    fn new(head: &SessionHead) -> Self {
        Self {
            source: head.source.as_str(),
            session: head.session.as_str().to_owned(),
            host: head.host.as_str().to_owned(),
            profile: head
                .profile
                .as_ref()
                .map(|profile| profile.as_str().to_owned()),
            first_event_time: head.first_event_time.map(time_to_text),
            last_event_time: head.last_event_time.map(time_to_text),
            first_ingested_at: time_to_text(head.first_ingested_at),
            last_ingested_at: time_to_text(head.last_ingested_at),
            entry_count: head.entry_count,
            raw_bytes_total: head.raw_bytes_total,
            last_ingest_seq: head.last_ingest_seq.get(),
            tags: head
                .tags
                .iter()
                .map(|(name, values)| {
                    (
                        name.as_str().to_owned(),
                        values
                            .iter()
                            .map(|value| value.as_str().to_owned())
                            .collect(),
                    )
                })
                .collect(),
            tags_omitted: head.tags_omitted,
        }
    }
}

/// What `export` prints when it is done.
#[derive(Debug, Serialize)]
struct ExportSummary {
    vault: String,
    records: u64,
    last_ingest_seq: Option<i64>,
}

/// What `import` prints when it is done.
#[derive(Debug, Serialize)]
struct ImportSummary {
    vault: String,
    records: u64,
    stored: u64,
    already_stored: u64,
}

/// One JSON document on a line.
pub(super) fn write_json(out: &mut dyn Write, value: &impl Serialize) -> anyhow::Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// The identifier of an entry as it is written.
pub(super) fn id_text(id: EntryId) -> String {
    binary_to_text(id.as_array())
}

/// Checks that the API key is of the configured vault, before anything is read.
/// `get` needs it: the service answers an entry that its key's vault does not
/// hold with a `404`, which carries no vault and would read as "no such entry".
/// The reads that answer with a stream are checked by the client on every
/// answer.
pub(super) fn check_vault(store: &BlockingStore<HttpStore>, asked: VaultId) -> anyhow::Result<()> {
    let answered = store
        .block_on(store.store().key_vault())
        .context("asking the service which vault the API key is of failed")?;
    if answered != asked {
        return Err(
            anyhow::Error::new(ClientError::OtherVault { asked, answered })
                .context("the API key is not of the configured vault"),
        );
    }
    Ok(())
}

/// `sesslog sessions`: the sessions, newest first, one JSON line each, to the
/// end or to `limit`.
pub(super) fn sessions(
    store: &BlockingStore<HttpStore>,
    limit: Option<u32>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut remaining = limit;
    let mut cursor: Option<SessionListCursor> = None;
    loop {
        let ask = remaining.map_or(SESSION_PAGE, |remaining| remaining.min(SESSION_PAGE));
        let ask = nonzero(ask);
        let page = store
            .block_on(store.store().list_sessions(cursor.take(), ask))
            .context("listing the sessions failed")?;
        for head in &page.heads {
            if remaining == Some(0) {
                break;
            }
            write_json(out, &SessionHeadView::new(head))?;
            remaining = remaining.map(|remaining| remaining.saturating_sub(1));
        }
        cursor = page.next;
        if cursor.is_none() || remaining == Some(0) {
            break;
        }
    }
    out.flush()?;
    Ok(())
}

/// The body of `sesslog get`: the entry as one JSON line.
pub(super) fn get_entry<S: Store>(
    store: &BlockingStore<S>,
    vault: VaultId,
    id: EntryId,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let stored = store
        .get_by_id(vault, id)
        .context("reading the entry failed")?
        .ok_or_else(|| anyhow!("the vault holds no entry {}", id_text(id)))?;
    write_json(out, &EntryView::new(&stored))?;
    out.flush()?;
    Ok(())
}

/// The body of `sesslog scan`: the entries of the session, in the session's
/// order, one JSON line each. It returns how many were printed.
pub(super) fn scan_entries<S: Store>(
    store: &BlockingStore<S>,
    vault: VaultId,
    scan: &SessionScan,
    out: &mut dyn Write,
) -> anyhow::Result<u64> {
    let mut after = None;
    let mut printed = 0_u64;
    loop {
        let page = store
            .scan_session(vault, scan.clone(), after, ENTRY_PAGE)
            .context("reading the session failed")?;
        for stored in page.entries() {
            write_json(out, &EntryView::new(stored))?;
            printed += 1;
        }
        after = page.next();
        if after.is_none() {
            break;
        }
    }
    out.flush()?;
    Ok(printed)
}

/// The body of `sesslog export`: a stream of the vault's entries in arrival
/// order, written to `writer`. It returns the writer, for the caller to sync,
/// and what to print.
fn export_stream<S: Store, W: Write>(
    store: &BlockingStore<S>,
    vault: VaultId,
    writer: W,
) -> anyhow::Result<(W, ExportSummary)> {
    let mut stream = StreamWriter::new(writer, vault).context("writing the header failed")?;
    let mut after = None;
    let mut records = 0_u64;
    let mut last: Option<IngestSeq> = None;
    loop {
        let page = store
            .scan_range(vault, RangeFilter::default(), after, ENTRY_PAGE)
            .context("reading the vault failed")?;
        for stored in page.entries() {
            stream
                .write_stored(stored)
                .context("writing an entry failed")?;
            records += 1;
            last = Some(stored.ingest_seq());
        }
        after = page.next();
        if after.is_none() {
            break;
        }
    }
    let writer = stream.finish().context("writing the footer failed")?;
    let summary = ExportSummary {
        vault: vault.to_string(),
        records,
        last_ingest_seq: last.map(IngestSeq::get),
    };
    Ok((writer, summary))
}

/// A file made by `export`, removed when it is dropped unless it was kept: so
/// every way out that is not a success, a panic included, leaves no file.
struct PartialFile {
    path: PathBuf,
    keep: bool,
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        if !self.keep && fs::remove_file(&self.path).is_err() {
            eprintln!(
                "sesslog: warning: could not remove the incomplete file {}",
                self.path.display()
            );
        }
    }
}

/// Creates the export file: new, readable and writable by its owner only from
/// its first byte.
fn create_export_file(path: &Path) -> anyhow::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(anyhow!(
            "{} exists; export never writes over a file, so remove it or name another",
            path.display()
        )),
        Err(error) => {
            Err(anyhow::Error::new(error).context(format!("could not create {}", path.display())))
        }
    }
}

/// `sesslog export --output FILE`: the vault of the configuration, as a stream
/// in a file.
pub(super) fn export(
    store: &BlockingStore<HttpStore>,
    vault: VaultId,
    path: &Path,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let file = create_export_file(path)?;
    let mut partial = PartialFile {
        path: path.to_path_buf(),
        keep: false,
    };
    let (writer, summary) = export_stream(store, vault, BufWriter::new(file))?;
    let file = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)
        .with_context(|| format!("writing {} failed", path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {} failed", path.display()))?;
    // The file is kept only once the summary is written and flushed, so a
    // failed print removes it.
    write_json(out, &summary)?;
    out.flush()?;
    partial.keep = true;
    Ok(())
}

/// Adds what a batch's outcome says to the counts. An entry skipped for any
/// reason, already stored or a repeat of an identifier within the batch, is
/// counted as already stored.
fn count(outcome: &PutOutcome, counts: &mut ImportSummary) {
    for put in outcome.puts() {
        match put.result {
            PutResult::Stored(_) => counts.stored += 1,
            PutResult::Skipped(_) => counts.already_stored += 1,
        }
    }
}

/// Whether the service refused a batch because it is of another vault than the
/// key's.
fn is_wrong_vault(error: &StoreError) -> bool {
    match error {
        StoreError::Backend(cause) => matches!(
            cause.downcast_ref::<ClientError>(),
            Some(ClientError::Status {
                code: ApiCode::WrongVault,
                ..
            })
        ),
        _ => false,
    }
}

/// Sends one batch of the file and counts what became of it.
fn send_batch<S: Store>(
    store: &BlockingStore<S>,
    vault: VaultId,
    batch: Vec<Entry>,
    counts: &mut ImportSummary,
) -> anyhow::Result<()> {
    match store.put_batch(vault, batch) {
        Ok(outcome) => {
            count(&outcome, counts);
            Ok(())
        }
        Err(error) if is_wrong_vault(&error) => Err(anyhow!(
            "the file is of vault {vault}, and the API key is of another vault; nothing was stored"
        )),
        Err(error) => {
            let done = counts.stored + counts.already_stored;
            Err(anyhow::Error::new(error).context(format!(
                "storing a batch failed after {done} entries were stored or already stored; running import again on the same file stores the rest, since an entry already stored is skipped"
            )))
        }
    }
}

/// The body of `sesslog import`: the records of the stream in batches that fit,
/// stored in the stream's vault.
fn import_stream<S: Store, R: BufRead>(
    store: &BlockingStore<S>,
    input: R,
) -> anyhow::Result<ImportSummary> {
    let mut reader = StreamReader::new(input).context("the file is not a stream of the format")?;
    let vault = reader.vault_id();
    let mut plan = BatchPlan::new(vault).context("the batches could not be planned")?;
    let mut counts = ImportSummary {
        vault: vault.to_string(),
        records: 0,
        stored: 0,
        already_stored: 0,
    };
    loop {
        match reader.next_record() {
            Ok(Some(entry)) => {
                counts.records += 1;
                let full = plan
                    .push(entry)
                    .context("an entry of the file cannot be sent")?;
                if let Some(batch) = full {
                    send_batch(store, vault, batch, &mut counts)?;
                }
            }
            Ok(None) => break,
            Err(error) => {
                let done = counts.stored + counts.already_stored;
                return Err(anyhow::Error::new(error).context(format!(
                    "the file is cut short or damaged after {} records; {done} entries of the batches before the fault were stored or already stored, and running import again on a good file stores the rest, since an entry already stored is skipped",
                    counts.records
                )));
            }
        }
    }
    if let Some(batch) = plan.finish() {
        send_batch(store, vault, batch, &mut counts)?;
    }
    Ok(counts)
}

/// `sesslog import FILE`: the entries of an export, stored in the file's vault.
pub(super) fn import(
    store: &BlockingStore<HttpStore>,
    path: &Path,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let file = File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let summary = import_stream(store, BufReader::new(file))?;
    write_json(out, &summary)?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
pub(super) mod fixtures {
    //! Entries and stores the tests of the commands share.

    use sesslog::domain::{
        EntryParts, Host, Raw, SchemaVersion, Sequence, SessionId, SlotId, Source, StreamId,
        Timestamp,
    };
    use sesslog::infra::InMemoryStore;

    use super::*;

    /// A time of the domain.
    pub(in crate::cli) fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// The vault of the tests.
    pub(in crate::cli) fn vault() -> VaultId {
        VaultId::from_array([0x42; VaultId::LEN])
    }

    /// An in-memory store behind a blocking runtime, which gives every entry the
    /// time of ingest `2023-11-14T22:13:20Z`.
    pub(in crate::cli) fn memory() -> BlockingStore<InMemoryStore> {
        let store = InMemoryStore::new(|| time(1_700_000_000_000_000));
        BlockingStore::new(store).unwrap()
    }

    /// An entry of Claude Code on `host-a` with the given place and raw bytes.
    pub(in crate::cli) fn entry(
        session: &str,
        stream: &str,
        slot: &str,
        seq: i64,
        raw: &[u8],
    ) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: Host::new("host-a").unwrap(),
            profile: None,
            session: SessionId::new(session).unwrap(),
            parent_session: None,
            stream: StreamId::new(stream).unwrap(),
            slot: SlotId::new(slot).unwrap(),
            seq: Sequence::new(seq),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: time(1_700_000_000_000_001),
            raw: Raw::new(raw.to_vec()).unwrap(),
        })
    }

    /// Puts entries in the test vault.
    pub(in crate::cli) fn put(store: &BlockingStore<InMemoryStore>, entries: Vec<Entry>) {
        store.put_batch(vault(), entries).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sesslog::domain::{SessionId, Source, StreamId};
    use sesslog::infra::InMemoryStore;

    use super::fixtures::{entry, memory, put, time, vault};
    use super::*;

    fn lines(out: &[u8]) -> Vec<Value> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn range(store: &BlockingStore<InMemoryStore>, vault: VaultId) -> Vec<Entry> {
        let limit = NonZeroU32::new(1_000).unwrap();
        let page = store
            .scan_range(vault, RangeFilter::default(), None, limit)
            .unwrap();
        assert!(page.next().is_none());
        page.entries()
            .iter()
            .map(|stored| stored.entry().clone())
            .collect()
    }

    #[test]
    fn put_then_get_prints_the_entry_as_one_json_document() {
        let store = memory();
        let utf8 = entry("s1", "main", "line:1", 1, br#"{"n":1}"#);
        let binary_bytes = [0xFF_u8, 0xFE, 0x00, b'{'];
        let binary = entry("s1", "main", "line:2", 2, &binary_bytes);
        put(&store, vec![utf8.clone(), binary.clone()]);

        let mut out = Vec::new();
        get_entry(&store, vault(), utf8.entry_id(), &mut out).unwrap();
        let printed = lines(&out);
        assert_eq!(printed.len(), 1);
        let view = &printed[0];
        assert_eq!(view["entry_id"], id_text(utf8.entry_id()));
        assert_eq!(view["source"], "claude-code");
        assert_eq!(view["raw"], r#"{"n":1}"#);
        assert_eq!(view["raw_encoding"], "utf8");
        assert_eq!(view["session"], "s1");
        assert_eq!(view["stream"], "main");
        assert_eq!(view["slot"], "line:1");
        assert_eq!(view["host"], "host-a");
        assert_eq!(view["seq"], 1);
        assert_eq!(view["ingest_seq"], 1);
        assert_eq!(view["ingested_at"], "2023-11-14T22:13:20.000000Z");
        assert_eq!(view["observed_at"], "2023-11-14T22:13:20.000001Z");
        for key in [
            "parent_session",
            "profile",
            "workspace_hint",
            "source_updated_at",
            "source_version",
            "event_time",
        ] {
            assert!(view[key].is_null(), "{key}");
        }

        let mut out = Vec::new();
        get_entry(&store, vault(), binary.entry_id(), &mut out).unwrap();
        let view = &lines(&out)[0];
        assert_eq!(view["raw_encoding"], "base64url");
        assert_eq!(view["raw"], binary_to_text(&binary_bytes));
    }

    #[test]
    fn an_entry_the_vault_does_not_hold_is_an_error_and_prints_nothing() {
        let store = memory();
        let mut out = Vec::new();
        let error = get_entry(
            &store,
            vault(),
            EntryId::from_array([9; EntryId::LEN]),
            &mut out,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("holds no entry"), "{error:#}");
        assert!(out.is_empty());
    }

    #[test]
    fn a_session_of_two_streams_is_scanned_in_stream_and_sequence_order() {
        let store = memory();
        let entries = [
            ("main", "line:3", 3),
            ("sub", "line:1", 1),
            ("main", "line:1", 1),
            ("sub", "line:2", 2),
            ("main", "line:2", 2),
        ];
        let made: Vec<Entry> = entries
            .iter()
            .map(|&(stream, slot, seq)| entry("s1", stream, slot, seq, slot.as_bytes()))
            .collect();
        let other = entry("s2", "main", "line:1", 1, b"x");
        put(&store, made.clone());
        put(&store, vec![other]);

        let scan = SessionScan {
            source: Source::ClaudeCode,
            session: SessionId::new("s1").unwrap(),
            stream: None,
        };
        let mut out = Vec::new();
        let printed = scan_entries(&store, vault(), &scan, &mut out).unwrap();
        assert_eq!(printed, 5);
        let mut expected = made.clone();
        expected.sort_by(|a, b| (a.stream(), a.seq()).cmp(&(b.stream(), b.seq())));
        let ids: Vec<String> = lines(&out)
            .iter()
            .map(|view| view["entry_id"].as_str().unwrap().to_owned())
            .collect();
        let expected_ids: Vec<String> = expected
            .iter()
            .map(|entry| id_text(entry.entry_id()))
            .collect();
        assert_eq!(ids, expected_ids);

        let only = SessionScan {
            stream: Some(StreamId::new("main").unwrap()),
            ..scan.clone()
        };
        let mut out = Vec::new();
        assert_eq!(scan_entries(&store, vault(), &only, &mut out).unwrap(), 3);
        assert!(lines(&out).iter().all(|view| view["stream"] == "main"));

        let none = SessionScan {
            session: SessionId::new("nobody").unwrap(),
            stream: Some(StreamId::new("main").unwrap()),
            ..scan
        };
        let mut out = Vec::new();
        assert_eq!(scan_entries(&store, vault(), &none, &mut out).unwrap(), 0);
        assert!(out.is_empty());
    }

    #[test]
    fn an_export_is_imported_into_an_empty_store_and_the_two_ranges_match() {
        let from = memory();
        let made: Vec<Entry> = (1..=7)
            .map(|n| {
                let session = if n % 2 == 0 { "s1" } else { "s2" };
                let slot = format!("line:{n}");
                entry(session, "main", &slot, n, slot.as_bytes())
            })
            .collect();
        put(&from, made);

        let vault = vault();
        let (bytes, summary) = export_stream(&from, vault, Vec::new()).unwrap();
        assert_eq!(summary.records, 7);
        assert_eq!(summary.last_ingest_seq, Some(7));
        assert_eq!(summary.vault, vault.to_string());

        let to = memory();
        let imported = import_stream(&to, bytes.as_slice()).unwrap();
        assert_eq!(
            (imported.records, imported.stored, imported.already_stored),
            (7, 7, 0)
        );
        assert_eq!(imported.vault, vault.to_string());
        assert_eq!(range(&to, vault), range(&from, vault));

        let again = import_stream(&to, bytes.as_slice()).unwrap();
        assert_eq!(
            (again.records, again.stored, again.already_stored),
            (7, 0, 7)
        );
        assert_eq!(range(&to, vault), range(&from, vault));
    }

    #[test]
    fn an_export_of_an_empty_vault_is_a_stream_of_no_records() {
        let store = memory();
        let vault = VaultId::from_array([4; VaultId::LEN]);
        let (bytes, summary) = export_stream(&store, vault, Vec::new()).unwrap();
        assert_eq!(summary.records, 0);
        assert_eq!(summary.last_ingest_seq, None);
        let imported = import_stream(&memory(), bytes.as_slice()).unwrap();
        assert_eq!((imported.records, imported.stored), (0, 0));
    }

    #[test]
    fn a_file_cut_short_stores_nothing_it_did_not_finish_and_a_whole_one_finishes() {
        let from = memory();
        let made: Vec<Entry> = (1..=3)
            .map(|n| entry("s1", "main", &format!("line:{n}"), n, b"x"))
            .collect();
        put(&from, made);
        let vault = vault();
        let (bytes, _) = export_stream(&from, vault, Vec::new()).unwrap();

        let footer_start = bytes[..bytes.len() - 1]
            .iter()
            .rposition(|&byte| byte == b'\n')
            .unwrap()
            + 1;
        let cut = &bytes[..footer_start];
        let to = memory();
        let error = import_stream(&to, cut).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("cut short"), "{message}");
        assert!(message.contains("running import again"), "{message}");
        assert!(range(&to, vault).is_empty());

        let whole = import_stream(&to, bytes.as_slice()).unwrap();
        assert_eq!((whole.records, whole.stored), (3, 3));
    }

    #[test]
    fn a_stream_that_is_not_the_format_is_refused() {
        let error = import_stream(&memory(), b"not a stream\n".as_slice()).unwrap_err();
        assert!(format!("{error:#}").contains("not a stream of the format"));
    }

    #[test]
    fn the_sessions_view_has_every_key_in_order() {
        let head = SessionHead {
            source: Source::ClaudeCode,
            session: SessionId::new("ses-1").unwrap(),
            host: sesslog::domain::Host::new("host-a").unwrap(),
            profile: Some(sesslog::domain::Profile::new("work").unwrap()),
            first_event_time: None,
            last_event_time: Some(time(2_000_000)),
            first_ingested_at: time(1_000_000),
            last_ingested_at: time(3_000_000),
            entry_count: 4,
            raw_bytes_total: 99,
            last_ingest_seq: IngestSeq::new(8).unwrap(),
            tags: ["title=Fix it", "driver=person"]
                .into_iter()
                .map(|text| text.parse::<sesslog::domain::Tag>().unwrap())
                .collect(),
            tags_omitted: 4,
        };
        let mut out = Vec::new();
        write_json(&mut out, &SessionHeadView::new(&head)).unwrap();
        let text = String::from_utf8(out).unwrap();
        let keys = [
            "source",
            "session",
            "host",
            "profile",
            "first_event_time",
            "last_event_time",
            "first_ingested_at",
            "last_ingested_at",
            "entry_count",
            "raw_bytes_total",
            "last_ingest_seq",
            "tags",
            "tags_omitted",
        ];
        let mut at = 0;
        for key in keys {
            let found = text[at..].find(&format!("\"{key}\"")).expect(key);
            at += found;
        }
        let view: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(view["session"], "ses-1");
        assert_eq!(view["host"], "host-a");
        assert_eq!(view["profile"], "work");
        assert!(view["first_event_time"].is_null());
        assert_eq!(view["last_event_time"], "1970-01-01T00:00:02.000000Z");
        assert_eq!(view["entry_count"], 4);
        assert_eq!(view["last_ingest_seq"], 8);
        assert_eq!(
            view["tags"],
            serde_json::json!({"driver": ["person"], "title": ["Fix it"]})
        );
    }
}
