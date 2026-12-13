//! The commands that reach a store: `sessions`, `get`, `scan`, `export` and
//! `import`.
//!
//! Each command is a synchronous function over a store, as the key commands are
//! over the key file. They reach the storage port through [`BlockingStore`],
//! which holds a tokio runtime of one thread and runs each call of the port to
//! its end, so a file is written and the output printed from synchronous code,
//! never inside a future: nothing blocks inside async code. The bodies are
//! generic over the port, so the unit tests below run them over the in-memory
//! store; the functions over [`HttpStore`] add what only the service has (the
//! vault of the key, the session list).
//!
//! # Flow
//!
//! ```text
//! sessions   list_sessions pages ──> one JSON line per session, newest first
//!
//! get, scan  key_vault == keyring's vault? ──(no)──> OtherVault, nothing printed
//!              │
//!              ▼
//!            get_by_id / scan_session pages ──> crypto::open each ──> one JSON line each
//!                                                  │ an entry that does not open: stop,
//!                                                  ▼ exit 1 naming its identifier
//!
//! export     key_vault ──> create_new 0600 ──> StreamWriter header
//!              ──> scan_range pages of 999 (one request each) ──> write_stored ──> finish ──> sync
//!              any failure: the file is removed
//!
//! import     open ──> StreamReader header: the file's vault
//!              ──> next_record ──> BatchPlan ──> put_batch (the file's vault) per batch
//!              ──> counts of stored and already stored
//! ```
//!
//! # Invariants
//!
//! - **`get` and `scan` check the vault first.** The service answers a key of
//!   another vault with that vault's entries, so without the check a `404`
//!   would read as "no such entry" and an empty session as "no entries", when
//!   the keyring and the key do not belong together. They ask the key's vault
//!   with `key_vault` and fail with `OtherVault` before the first read.
//! - **Fail closed.** An entry that does not open ends the command with exit 1
//!   and an error naming its identifier and the cause, and nothing is printed
//!   for it; the lines printed before it stay, so exit 1 means the output is
//!   not whole. No entry is skipped.
//! - **No byte is lost in the output.** `raw` is the raw bytes as a JSON string
//!   when they are UTF-8 (`"raw_encoding": "utf8"`) and their base64url text
//!   otherwise (`"base64url"`), and every key of an entry is always present,
//!   `null` where a value is absent, so each line has one shape.
//! - **An export is a file or nothing.** It is created with `create_new` and
//!   mode `0600`, so an existing file is refused and never written over, and it
//!   is removed on every way out that is not a success, a panic included. Its
//!   page of 999 entries makes the adapter's `limit + 1` 1000, the most the
//!   service gives in one answer, so a page is one request. Entries stored
//!   while it runs may or may not be in the file.
//! - **`export` and `import` need no keyring.** They carry sealed entries as
//!   they are. `import` takes its vault from the file, and asks the service
//!   nothing first, so a key with the scope `ingest` alone imports. A record is
//!   sent before the end of the file is seen, so a file cut short or damaged
//!   ends the command after the batches before the fault were stored; the
//!   records read since the last batch were not sent. Running it again on a
//!   good file stores the rest, since an entry already stored is skipped.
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
//! keyring and the API key are of different vaults; use the pair of one vault.
//! `the entry ... does not open`: the entry was sealed under another keyring or
//! was damaged. `the file is of vault X, and the API key is of another vault`:
//! the file's vault is not the key's. `exists`: `export` never writes over a
//! file. The client's errors (`sesslog::client::ClientError`) carry their own
//! fix.

use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow};
use serde::Serialize;
use sesslog::app::{
    Page, PutOutcome, PutResult, RangeFilter, SessionScan, Store, StoreError, StoredEntry,
};
use sesslog::client::{ApiCode, BatchPlan, ClientError, HttpStore, SessionHead, SessionListCursor};
use sesslog::crypto::{Keyring, OpenedEntry, RawSessionId};
use sesslog::domain::{EntryId, Envelope, IngestSeq, RangeCursor, VaultId};
use sesslog::infra::stream::{StreamReader, StreamWriter, binary_to_text, time_to_text};

/// A number that is not zero, in a constant: zero is made one, which no
/// constant here is.
const fn nonzero(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    }
}

/// The entries of one page of `scan` and `export`: 999, so that the adapter's
/// `limit + 1` is 1000, the most the service gives in one answer.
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

    fn put_batch(&self, vault: VaultId, batch: Vec<Envelope>) -> Result<PutOutcome, StoreError> {
        self.block_on(self.store.put_batch(vault, batch))
    }

    fn get_by_id(&self, vault: VaultId, id: EntryId) -> Result<Option<StoredEntry>, StoreError> {
        self.block_on(self.store.get_by_id(vault, id))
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
}

/// What is printed for an entry: the opened entry and what the store gave it.
/// Every key is always present, `null` where a value is absent.
#[derive(Debug, Serialize)]
struct EntryView {
    entry_id: String,
    source: &'static str,
    session_key: String,
    stream_key: String,
    slot_key: String,
    raw_session_id: String,
    parent_session_id: Option<String>,
    raw_stream_id: String,
    slot_id: String,
    host: String,
    profile: Option<String>,
    workspace_hint: Option<String>,
    source_updated_at: Option<String>,
    source_version: Option<String>,
    seq: i64,
    event_time: Option<String>,
    observed_at: String,
    key_id: String,
    ingest_seq: i64,
    ingested_at: String,
    raw_encoding: &'static str,
    raw: String,
}

impl EntryView {
    fn new(stored: &StoredEntry, opened: OpenedEntry) -> Self {
        let envelope = stored.envelope();
        let (raw_encoding, raw) = match String::from_utf8(opened.raw) {
            Ok(text) => ("utf8", text),
            Err(error) => ("base64url", binary_to_text(error.as_bytes())),
        };
        let header = opened.header;
        Self {
            entry_id: binary_to_text(envelope.entry_id().as_array()),
            source: envelope.source().as_str(),
            session_key: binary_to_text(envelope.session_key().as_array()),
            stream_key: binary_to_text(envelope.stream_key().as_array()),
            slot_key: binary_to_text(envelope.slot_key().as_array()),
            raw_session_id: header.session.as_str().to_owned(),
            parent_session_id: header
                .parent_session
                .as_ref()
                .map(RawSessionId::as_str)
                .map(str::to_owned),
            raw_stream_id: header.stream.as_str().to_owned(),
            slot_id: header.slot.as_str().to_owned(),
            host: header.host,
            profile: header.profile,
            workspace_hint: header.workspace_hint,
            source_updated_at: header.source_updated_at.map(time_to_text),
            source_version: opened
                .source_version
                .as_ref()
                .map(|version| version.as_str().to_owned()),
            seq: opened.seq.get(),
            event_time: opened.event_time.map(time_to_text),
            observed_at: time_to_text(opened.observed_at),
            key_id: envelope.key_generation().to_string(),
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
    session_key: String,
    first_event_time: Option<String>,
    last_event_time: Option<String>,
    first_ingested_at: String,
    last_ingested_at: String,
    entry_count: u64,
    raw_bytes_total: u64,
    last_ingest_seq: i64,
}

impl SessionHeadView {
    fn new(head: &SessionHead) -> Self {
        Self {
            source: head.source.as_str(),
            session_key: binary_to_text(head.session_key.as_array()),
            first_event_time: head.first_event_time.map(time_to_text),
            last_event_time: head.last_event_time.map(time_to_text),
            first_ingested_at: time_to_text(head.first_ingested_at),
            last_ingested_at: time_to_text(head.last_ingested_at),
            entry_count: head.entry_count,
            raw_bytes_total: head.raw_bytes_total,
            last_ingest_seq: head.last_ingest_seq.get(),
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
fn write_json(out: &mut dyn Write, value: &impl Serialize) -> anyhow::Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// The identifier of an entry as it is written.
fn id_text(id: EntryId) -> String {
    binary_to_text(id.as_array())
}

/// Opens a stored entry and makes its view, or fails naming its identifier.
fn view_of(keyring: &Keyring, stored: &StoredEntry) -> anyhow::Result<EntryView> {
    let envelope = stored.envelope();
    let opened = sesslog::crypto::open(keyring, envelope)
        .with_context(|| format!("the entry {} does not open", id_text(envelope.entry_id())))?;
    Ok(EntryView::new(stored, opened))
}

/// Checks that the API key is of the keyring's vault, before anything is read.
pub(super) fn check_vault(
    store: &BlockingStore<HttpStore>,
    keyring: &Keyring,
) -> anyhow::Result<()> {
    let answered = store
        .block_on(store.store().key_vault())
        .context("asking the service which vault the API key is of failed")?;
    let asked = keyring.vault_id();
    if answered != asked {
        return Err(
            anyhow::Error::new(ClientError::OtherVault { asked, answered })
                .context("the keyring and the API key are not of one vault"),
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

/// The body of `sesslog get`: the entry, opened, as one JSON line.
pub(super) fn get_entry<S: Store>(
    store: &BlockingStore<S>,
    keyring: &Keyring,
    id: EntryId,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let stored = store
        .get_by_id(keyring.vault_id(), id)
        .context("reading the entry failed")?
        .ok_or_else(|| anyhow!("the vault holds no entry {}", id_text(id)))?;
    write_json(out, &view_of(keyring, &stored)?)?;
    out.flush()?;
    Ok(())
}

/// The body of `sesslog scan`: the entries of the session, in the session's
/// order, opened, one JSON line each. It returns how many were printed.
pub(super) fn scan_entries<S: Store>(
    store: &BlockingStore<S>,
    keyring: &Keyring,
    scan: SessionScan,
    out: &mut dyn Write,
) -> anyhow::Result<u64> {
    let vault = keyring.vault_id();
    let mut after = None;
    let mut printed = 0_u64;
    loop {
        let page = store
            .block_on(store.store.scan_session(vault, scan, after, ENTRY_PAGE))
            .context("reading the session failed")?;
        for stored in page.entries() {
            write_json(out, &view_of(keyring, stored)?)?;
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
            .block_on(
                store
                    .store
                    .scan_range(vault, RangeFilter::default(), after, ENTRY_PAGE),
            )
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

/// `sesslog export --output FILE`: the vault of the key, as a stream in a file.
pub(super) fn export(
    store: &BlockingStore<HttpStore>,
    path: &Path,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let vault = store
        .block_on(store.store().key_vault())
        .context("asking the service which vault the API key is of failed")?;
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
    batch: Vec<Envelope>,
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
            Ok(Some(envelope)) => {
                counts.records += 1;
                let full = plan
                    .push(envelope)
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
mod tests {
    use serde_json::Value;
    use sesslog::crypto::{EntryHeader, RawEntry, RawStreamId, SlotId};
    use sesslog::domain::{Ciphertext, Sequence, SessionKey, Source, StreamKey, Timestamp};
    use sesslog::infra::InMemoryStore;
    use sesslog::random::OsRandom;

    use super::*;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn memory() -> BlockingStore<InMemoryStore> {
        let store = InMemoryStore::new(|| time(1_700_000_000_000_000));
        BlockingStore::new(store).unwrap()
    }

    fn raw_entry(session: &str, stream: &str, slot: &str, seq: i64, raw: &[u8]) -> RawEntry {
        RawEntry {
            header: EntryHeader {
                source: Source::ClaudeCode,
                session: RawSessionId::new(session.to_owned()).unwrap(),
                stream: RawStreamId::new(stream.to_owned()).unwrap(),
                parent_session: None,
                slot: SlotId::new(slot.to_owned()).unwrap(),
                host: "host-a".to_owned(),
                profile: None,
                workspace_hint: None,
                source_updated_at: None,
            },
            raw: raw.to_vec(),
            source_version: None,
            seq: Sequence::new(seq),
            event_time: None,
            observed_at: time(1_700_000_000_000_001),
        }
    }

    fn keyring() -> Keyring {
        Keyring::create(&mut OsRandom::new()).unwrap()
    }

    fn seal(keyring: &Keyring, entry: &RawEntry) -> Envelope {
        let mut rng = OsRandom::new();
        sesslog::crypto::seal(keyring, entry, &mut rng).unwrap()
    }

    fn put(store: &BlockingStore<InMemoryStore>, keyring: &Keyring, envelopes: Vec<Envelope>) {
        store.put_batch(keyring.vault_id(), envelopes).unwrap();
    }

    fn lines(out: &[u8]) -> Vec<Value> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn range(store: &BlockingStore<InMemoryStore>, vault: VaultId) -> Vec<Envelope> {
        let limit = NonZeroU32::new(1_000).unwrap();
        let page = store
            .block_on(
                store
                    .store
                    .scan_range(vault, RangeFilter::default(), None, limit),
            )
            .unwrap();
        assert!(page.next().is_none());
        page.entries()
            .iter()
            .map(|entry| entry.envelope().clone())
            .collect()
    }

    #[test]
    fn put_then_get_prints_the_entry_as_one_json_document() {
        let keyring = keyring();
        let store = memory();
        let utf8 = seal(
            &keyring,
            &raw_entry("s1", "main", "line:1", 1, br#"{"n":1}"#),
        );
        let binary_bytes = [0xFF_u8, 0xFE, 0x00, b'{'];
        let binary = seal(
            &keyring,
            &raw_entry("s1", "main", "line:2", 2, &binary_bytes),
        );
        put(&store, &keyring, vec![utf8.clone(), binary.clone()]);

        let mut out = Vec::new();
        get_entry(&store, &keyring, utf8.entry_id(), &mut out).unwrap();
        let printed = lines(&out);
        assert_eq!(printed.len(), 1);
        let view = &printed[0];
        assert_eq!(view["entry_id"], id_text(utf8.entry_id()));
        assert_eq!(view["raw"], r#"{"n":1}"#);
        assert_eq!(view["raw_encoding"], "utf8");
        assert_eq!(view["raw_session_id"], "s1");
        assert_eq!(view["raw_stream_id"], "main");
        assert_eq!(view["slot_id"], "line:1");
        assert_eq!(view["host"], "host-a");
        assert_eq!(view["key_id"], "k1");
        assert_eq!(view["seq"], 1);
        assert_eq!(view["ingest_seq"], 1);
        assert_eq!(view["ingested_at"], "2023-11-14T22:13:20.000000Z");
        assert_eq!(view["observed_at"], "2023-11-14T22:13:20.000001Z");
        for key in [
            "parent_session_id",
            "profile",
            "workspace_hint",
            "source_updated_at",
            "source_version",
            "event_time",
        ] {
            assert!(view[key].is_null(), "{key}");
        }

        let mut out = Vec::new();
        get_entry(&store, &keyring, binary.entry_id(), &mut out).unwrap();
        let view = &lines(&out)[0];
        assert_eq!(view["raw_encoding"], "base64url");
        assert_eq!(view["raw"], binary_to_text(&binary_bytes));
    }

    #[test]
    fn an_entry_the_vault_does_not_hold_is_an_error_and_prints_nothing() {
        let keyring = keyring();
        let store = memory();
        let mut out = Vec::new();
        let error = get_entry(
            &store,
            &keyring,
            EntryId::from_array([9; EntryId::LEN]),
            &mut out,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("holds no entry"), "{error:#}");
        assert!(out.is_empty());
    }

    #[test]
    fn a_session_of_two_streams_is_scanned_in_stream_and_sequence_order() {
        let keyring = keyring();
        let store = memory();
        let entries = [
            ("main", "line:3", 3),
            ("sub", "line:1", 1),
            ("main", "line:1", 1),
            ("sub", "line:2", 2),
            ("main", "line:2", 2),
        ];
        let sealed: Vec<Envelope> = entries
            .iter()
            .map(|&(stream, slot, seq)| {
                seal(
                    &keyring,
                    &raw_entry("s1", stream, slot, seq, slot.as_bytes()),
                )
            })
            .collect();
        let other = seal(&keyring, &raw_entry("s2", "main", "line:1", 1, b"x"));
        put(&store, &keyring, sealed.clone());
        put(&store, &keyring, vec![other]);

        let first = &sealed[0];
        let scan = SessionScan {
            source: first.source(),
            session_key: first.session_key(),
            stream_key: None,
        };
        let mut out = Vec::new();
        let printed = scan_entries(&store, &keyring, scan, &mut out).unwrap();
        assert_eq!(printed, 5);
        let mut expected = sealed.clone();
        expected.sort_by_key(|envelope| (envelope.stream_key(), envelope.seq()));
        let ids: Vec<String> = lines(&out)
            .iter()
            .map(|view| view["entry_id"].as_str().unwrap().to_owned())
            .collect();
        let expected_ids: Vec<String> = expected
            .iter()
            .map(|envelope| id_text(envelope.entry_id()))
            .collect();
        assert_eq!(ids, expected_ids);

        let only = SessionScan {
            stream_key: Some(first.stream_key()),
            ..scan
        };
        let mut out = Vec::new();
        assert_eq!(scan_entries(&store, &keyring, only, &mut out).unwrap(), 3);
        assert!(
            lines(&out)
                .iter()
                .all(|view| view["raw_stream_id"] == "main")
        );

        let none = SessionScan {
            session_key: SessionKey::from_array([0; SessionKey::LEN]),
            stream_key: Some(StreamKey::from_array([0; StreamKey::LEN])),
            ..scan
        };
        let mut out = Vec::new();
        assert_eq!(scan_entries(&store, &keyring, none, &mut out).unwrap(), 0);
        assert!(out.is_empty());
    }

    #[test]
    fn a_scan_stops_at_the_first_entry_that_does_not_open_and_keeps_the_lines_before_it() {
        let keyring = keyring();
        let store = memory();
        let good = seal(&keyring, &raw_entry("s1", "main", "line:1", 1, b"one"));
        // The same keyring, so the same session; one flipped byte of the
        // ciphertext makes it fail to open.
        let mut parts = seal(&keyring, &raw_entry("s1", "main", "line:2", 2, b"two")).into_parts();
        let mut bytes = parts.ciphertext.into_vec();
        bytes[0] ^= 1;
        parts.ciphertext = Ciphertext::new(bytes);
        let bad = Envelope::new(parts);
        let after = seal(&keyring, &raw_entry("s1", "main", "line:3", 3, b"three"));
        put(&store, &keyring, vec![good.clone(), bad.clone(), after]);
        let scan = SessionScan {
            source: good.source(),
            session_key: good.session_key(),
            stream_key: None,
        };
        let mut out = Vec::new();
        let error = scan_entries(&store, &keyring, scan, &mut out).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains(&id_text(bad.entry_id())), "{message}");
        let printed = lines(&out);
        assert_eq!(printed.len(), 1);
        assert_eq!(printed[0]["entry_id"], id_text(good.entry_id()));
    }

    #[test]
    fn an_export_is_imported_into_an_empty_store_and_the_two_ranges_match() {
        let keyring = keyring();
        let from = memory();
        let sealed: Vec<Envelope> = (1..=7)
            .map(|n| {
                let session = if n % 2 == 0 { "s1" } else { "s2" };
                let slot = format!("line:{n}");
                seal(
                    &keyring,
                    &raw_entry(session, "main", &slot, n, slot.as_bytes()),
                )
            })
            .collect();
        put(&from, &keyring, sealed);

        let vault = keyring.vault_id();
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
        let keyring = keyring();
        let from = memory();
        let sealed: Vec<Envelope> = (1..=3)
            .map(|n| {
                seal(
                    &keyring,
                    &raw_entry("s1", "main", &format!("line:{n}"), n, b"x"),
                )
            })
            .collect();
        put(&from, &keyring, sealed);
        let vault = keyring.vault_id();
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
            session_key: SessionKey::from_array([5; SessionKey::LEN]),
            first_event_time: None,
            last_event_time: Some(time(2_000_000)),
            first_ingested_at: time(1_000_000),
            last_ingested_at: time(3_000_000),
            entry_count: 4,
            raw_bytes_total: 99,
            last_ingest_seq: IngestSeq::new(8).unwrap(),
        };
        let mut out = Vec::new();
        write_json(&mut out, &SessionHeadView::new(&head)).unwrap();
        let text = String::from_utf8(out).unwrap();
        let keys = [
            "source",
            "session_key",
            "first_event_time",
            "last_event_time",
            "first_ingested_at",
            "last_ingested_at",
            "entry_count",
            "raw_bytes_total",
            "last_ingest_seq",
        ];
        let mut at = 0;
        for key in keys {
            let found = text[at..].find(&format!("\"{key}\"")).expect(key);
            at += found;
        }
        let view: Value = serde_json::from_str(&text).unwrap();
        assert!(view["first_event_time"].is_null());
        assert_eq!(view["last_event_time"], "1970-01-01T00:00:02.000000Z");
        assert_eq!(view["entry_count"], 4);
        assert_eq!(view["last_ingest_seq"], 8);
    }
}
