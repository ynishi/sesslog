//! The commands that collect a harness's log: the frame every collector
//! shares, and one module per harness.
//!
//! A collector finds a harness's records and says where each one sits; the frame
//! builds the entries, batches, sends, counts and reports. The two meet at
//! [`EntrySink`]: a collector hands each record to it as a [`Collected`], and
//! [`Sender`] is the sink the command gives. So a collector holds nothing of
//! batches, the vault or the store, and the sending is written once. A harness
//! is a module beside
//! `claude_code`, `antigravity` or `opencode` and a variant of the parser's
//! `CollectCommand`; its records are read through [`lines::CompleteLines`] and
//! [`time::rfc3339`] when they are lines and RFC 3339 times, and `opencode`
//! reads the rows of SQLite databases.
//!
//! A [`Filter`] limits the sessions a collector reads, and the dry run is a
//! second sink of the same frame, the `Tally` of the module `dry_run`, in place
//! of [`Sender`]. What the filter is, the module doc of `filter` says; what the
//! dry run prints, the module doc of `dry_run` says.
//!
//! The store is the truth of what was sent: before an entry is batched, the
//! sender asks the store whether the vault holds it ([`Store::held`]), and only
//! what the vault lacks is batched and put. Nothing is kept on the machine.
//!
//! # Flow
//!
//! ```text
//! cli::run ──> open_store (URL, API key, vault) ──> host (--host, else the system's),
//!                │                                  directory, clock
//!                └──> run(Context, source, filter, collect, out)
//!
//!   collect(&mut dyn EntrySink) ──> Report { read, unread_times, matched }
//!        │                            (the collector got the &Filter and walks by it)
//!        │  begin(Origin)  ───> where the next entries come from (Sender: nothing)
//!        │  send(Collected) ───> Sender: observed time from the clock
//!        │                          ──> Raw, EntryParts, Entry::new (the run's host)
//!        │                          ──> line_may_pass_limit(raw)? ── yes: measured; past the
//!        │                          │       line limit ──> SinkError::TooLarge (the collector skips)
//!        │                          ──> the unit (QUESTION_ENTRIES entries, QUESTION_BYTES of raw)
//!        │                                  │ full ──> ask
//!        │  skip(Skip)     ───> write_report at once, counted
//!        └  notice(Notice) ───> write_report at once
//!
//!   ask: Question::from_entries ──> Store::held(vault, ids) ──> Holding::split
//!          ├ held ──> counted in already_stored, not sent
//!          └ to send, in order ──> BatchPlan::push ── a batch given back ──> put_batch
//!                                      └ 1000 entries held ──> replaced, old one put
//!
//!   Filter::unmatched(&report.matched) ──> a notice for each exclude that left nothing out
//!   Sender::finish ──> ask the last unit ──> last batch put
//!     ──> Counts { entries, stored, already_stored, skipped }
//!   one JSON document on standard output (the summary, then "filter" and "unmatched")
//!     ──> exit 0, or 1 when something was skipped or an include matched nothing
//!
//! a dry run:  cli::run ──> the directory, or the OpenCode databases, and nothing else
//!                │
//!                └──> dry_run(source, filter, collect, out, diag): the same walk into a Tally
//! ```
//!
//! # Invariants
//!
//! - **No record is judged or changed.** A collector hands over the raw bytes it
//!   read; the frame sends them as they are. The only things read out of a
//!   record are the fields of [`Collected`] that the collector says.
//! - **Where a record sits decides its identity.** The session, stream and slot
//!   labels are the collector's, and the entry identifier is the hash of the
//!   source, those three and the raw bytes, so a record sent again is the same
//!   entry, from any machine.
//! - **The store says what is sent.** A run reads every record of the harness
//!   again and builds its entry, then asks the store, a unit at a time, which
//!   identifiers the vault holds; [`Holding::split`] alone decides, and only
//!   what the vault lacks is batched. The identifier covers the source, the
//!   place and the raw bytes, so a new record, and one whose bytes changed, is
//!   never held and always sent. The set of entries stored after a run is the
//!   one a run that put everything would leave. An answer that lost a row sends
//!   that entry again, which the store skips; nothing is kept on the machine, so
//!   nothing there can go stale. A run after an interrupted one sends what is
//!   missing.
//! - **The question is decoupled from the batch.** A unit holds at most
//!   [`QUESTION_ENTRIES`] entries and [`QUESTION_BYTES`] of raw bytes, and is
//!   asked before an entry would take it past the bytes. The count is the
//!   core's [`QUESTION_MAX_IDS`], so a unit is always a question the service
//!   takes.
//! - **A batch is cut by count and by size.** A batch holds at most
//!   [`BATCH_ENTRIES`] entries, and [`BatchPlan`] cuts it before its body passes
//!   the service's limit, so an entry too large for a batch with others is a
//!   batch of its own. Both requests need the scope `ingest` alone.
//! - **An entry no store can take is found where it is handed over.** Its line
//!   is judged before it enters a unit: an entry whose raw is short enough that
//!   no line of it can pass the stream format's limit
//!   ([`line_may_pass_limit`]) is not measured, and any other is written to be
//!   measured, so [`SinkError::TooLarge`] still answers the collector's `send`
//!   for the record it is reading, and the collector writes the skip there.
//! - **What is found and not sent is never silent.** A [`Skip`] is written to
//!   standard error the moment it is found and is counted; a run with one exits
//!   `1`. A [`Notice`] is written to standard error and not counted (the
//!   summary has no field for it), and it does not change the exit. A run that
//!   then fails has already printed what it found. [`write_report`] writes the
//!   line of both, for a run and for a dry run alike.
//! - **A filter changes no entry.** It decides which sources a collector reads
//!   and which rows it hands over, and what is handed over is handed over as in
//!   a full run, so the identifier of an entry is the one a full run gives. A
//!   full run after a filtered one finds its entries held and counts them
//!   `already_stored`. Nothing
//!   of the filter, and no selection name, is in an entry; [`Origin`] is read by
//!   the sink and goes no further.
//! - **An include that matches nothing fails the run, an exclude does not.** The
//!   run sends what the filter selected, prints the summary, and exits `1`; an
//!   exclude that left out nothing is a [`Notice`] written before the batch under
//!   way is finished, and the exit is unchanged. The last line of standard error
//!   says what made the exit, [`filter::closing_line`].
//! - **A dry run sends nothing and reads no secret.** Its sink counts, and the
//!   command that gives it resolves the log directory or the databases only: no
//!   store configuration, API key, vault, host name or clock. So it asks the
//!   store nothing, and counts every entry, held or not.
//! - **A failure ends the run and keeps what was stored.** A question or a batch
//!   that fails ends the run: the batches before it stay stored, and the entries
//!   of the unit asked and of the batch under way are not sent. A question that
//!   failed is never read as "all held". Running the command again sends what is
//!   missing.
//!
//! # Errors
//!
//! [`CollectError`] says what ended a run, and each variant its fix:
//!
//! - `Dir`: the log directory is missing or cannot be listed; name the right one
//!   with `--dir`, or fix its mode.
//! - `NoDir`: no `--dir`, and neither the harness's variable (when it has one)
//!   nor `HOME` is set; pass `--dir`.
//! - `Host`: no `--host` was given and the system's host name could not be
//!   read, is empty or is not a label (a NUL character, over 512 bytes), and an
//!   entry names the host it was read on; the cause follows. Give the name with
//!   `--host`, or set a host name on the machine.
//! - `Clock`: the system clock is before 1970 or past the domain's years; fix
//!   the system clock.
//! - `Store`: the store could not be asked what it holds, or refused or lost a
//!   batch; its own causes follow, and a refused API key is named by where it was
//!   read from (the first request of a run is a question, so a key of another
//!   vault is refused there, `403 wrong_vault`). The batches before it stay
//!   stored, so fix the cause (the key, the URL, the service) and run the command
//!   again.
//! - `Question`: a unit could not be made a question (none or too many
//!   entries). The frame never gathers such a unit, so this is a fault of
//!   sesslog: report it.
//! - `Entry`: a label a collector builds is refused by the domain (an empty or
//!   over-long label, or one with a NUL character). A collector checks its own
//!   names before it gets there, so this is a fault of sesslog: report it.
//! - `Stream`: a batch could not be planned, which a header does not cause, or
//!   an entry that is not a line too long could not be measured. It is a fault
//!   of sesslog: report it.
//! - `Output`: standard error could not be written, so a skip could not be
//!   reported; the run stops, since a skip must be seen. Give the command a
//!   standard error that can be written.
//!
//! An entry that no store can take is not an error of the run: it is a [`Skip`].
//!
//! A run (and a dry run) that selected nothing it was asked for is not a
//! [`CollectError`] either: it prints its summary and then fails with the last
//! line of standard error, `the filter matched nothing for --include <pattern>`,
//! naming each include that selected no source. Check the pattern against the
//! names `--dry-run` lists: a pattern is anchored and matches whole `/`-separated
//! parts.

mod antigravity;
mod claude_code;
mod dry_run;
mod filter;
mod lines;
mod opencode;
mod time;

use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use serde::Serialize;
use sesslog::app::{
    Holding, PutResult, QUESTION_MAX_IDS, Question, SetError, Split, Store, StoreError,
};
use sesslog::client::BatchPlan;
use sesslog::domain::{
    DomainError, Entry, EntryParts, Host, Profile, Raw, SchemaVersion, Sequence, SessionId, SlotId,
    Source, SourceVersion, StreamId, Timestamp, VaultId, WorkspaceHint,
};
use sesslog::infra::stream::{StreamError, StreamWriter, line_may_pass_limit};

use super::store::BlockingStore;
use filter::{FilterView, Unmatched, closing_line};

pub(super) use antigravity::{AntigravityDir, collect as collect_antigravity};
pub(super) use claude_code::{ClaudeCodeDir, collect as collect_claude_code};
pub(super) use dry_run::dry_run;
pub(super) use filter::{Filter, Pattern};
pub(super) use opencode::{DbArg, OpencodeConfig, collect as collect_opencode, parse_db_arg};

/// The most entries a batch holds, whatever their size.
const BATCH_ENTRIES: usize = 1_000;

/// The most entries of a question to the store: the core's limit of a question
/// ([`QUESTION_MAX_IDS`], 10,000), so a unit is always one the service takes.
/// A run over some 800,000 entries asks some 80 questions, inside the burst of
/// 100 requests a key may make, with its batches of new entries beside them.
const QUESTION_ENTRIES: usize = QUESTION_MAX_IDS;

/// The most raw bytes the entries of a unit hold before it is asked: 64 MiB,
/// which is what the frame holds in memory between two questions. A unit of
/// the most entries of some 5 KiB each, the mean of a long log, reaches about
/// 50 MiB, so the count, not the bytes, cuts the usual unit. A unit is asked
/// before an entry would take it past the bound, so a large entry starts a unit
/// of its own; no entry is larger than the bound, since its line would pass the
/// stream format's limit of the same size and it is skipped.
const QUESTION_BYTES: usize = 64 * 1024 * 1024;

/// A record of a harness, with where it sits and what the collector read of it.
///
/// The `Debug` form shows lengths and no value, as the types it holds do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Collected {
    /// The session the record belongs to.
    pub(super) session: SessionId,
    /// The stream of the session.
    pub(super) stream: StreamId,
    /// The slot within the stream.
    pub(super) slot: SlotId,
    /// The position within the stream.
    pub(super) seq: Sequence,
    /// The record, as the harness wrote it.
    pub(super) raw: Vec<u8>,
    /// When the event happened, if the collector read it.
    pub(super) event_time: Option<Timestamp>,
    /// The session this one was started from, if the record says.
    pub(super) parent_session: Option<SessionId>,
    /// The version of the harness, if the collector read it.
    pub(super) source_version: Option<SourceVersion>,
    /// When the harness last updated the record, if it says.
    pub(super) source_updated_at: Option<Timestamp>,
    /// The profile of the harness the record was read under.
    pub(super) profile: Option<Profile>,
    /// A hint at the workspace the session ran in.
    pub(super) workspace_hint: Option<WorkspaceHint>,
}

/// Something found and not sent. It makes the run exit `1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Skip {
    /// Where, as a text the collector writes (a file and a line, a database and
    /// a row).
    pub(super) place: String,
    /// Why.
    pub(super) cause: String,
}

/// Something only reported: it does not change the exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Notice {
    /// Where, as for [`Skip`].
    pub(super) place: String,
    /// What.
    pub(super) cause: String,
}

/// What a collector read, in its own terms.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Report {
    /// How many of its sources it read: files, databases or rows.
    pub(super) read: u64,
    /// The entries whose time was there and was not read.
    pub(super) unread_times: u64,
    /// The patterns of the filter that selected a source it read or left out a
    /// group or a name it met.
    pub(super) matched: filter::Matches,
}

/// Where the entries that follow come from, which a collector tells its sink
/// when it opens a source.
///
/// It is a struct so that a field can be added without changing the call sites.
#[derive(Debug, Clone, Copy)]
pub(super) struct Origin<'a> {
    /// The text of the parts of the selection name before the session: Claude
    /// Code's project (written with [`filter::part_text`] when its name is not
    /// UTF-8), OpenCode's profile, and none for Antigravity CLI. A sink names an
    /// entry `<group>/<session>` from this and the entry's own session.
    pub(super) group: Option<&'a str>,
}

/// What the sink answers to an entry it cannot take.
#[derive(Debug, thiserror::Error)]
pub(super) enum SinkError {
    /// No store can take the entry: its record line would pass the stream
    /// format's limit. The collector records it as a [`Skip`] and goes on.
    #[error("the entry is larger than any store can take")]
    TooLarge,
    /// The run ends.
    #[error(transparent)]
    Fatal(CollectError),
}

/// Why a run ended. The module doc says each variant's fix.
#[derive(Debug, thiserror::Error)]
pub(super) enum CollectError {
    /// The log directory is missing or cannot be listed.
    #[error("the log directory {} could not be read; name it with --dir, or fix its mode", .path.display())]
    Dir {
        /// The directory.
        path: PathBuf,
        /// Why.
        #[source]
        cause: io::Error,
    },
    /// No log directory was named and the default cannot be found.
    #[error(
        "no log directory: pass --dir, or set the harness's variable or HOME so that its default is found"
    )]
    NoDir,
    /// No `--host` was given, and the system's host name could not be read or is
    /// not a host label: empty, with a NUL character or over 512 bytes.
    #[error(
        "the host name of this machine could not be read or used, and an entry names the host it was read on; give one with --host"
    )]
    Host(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The system clock is not a time the domain holds.
    #[error("the system clock is before 1970 or past the years of the domain")]
    Clock,
    /// The store could not be asked what it holds, or failed a batch.
    #[error(
        "asking the store what it holds, or storing a batch, failed; the batches before it stay stored, and running the command again sends the rest"
    )]
    Store(#[source] StoreError),
    /// A unit of entries could not be made a question.
    #[error("a question to the store could not be made")]
    Question(#[source] SetError),
    /// A label of an entry was refused by the domain.
    #[error("a label of an entry is not valid")]
    Entry(#[source] DomainError),
    /// A batch could not be planned or an entry measured.
    #[error("a batch could not be planned or an entry measured")]
    Stream(#[source] StreamError),
    /// A skip or a notice could not be written to standard error.
    #[error("writing to standard error failed, so a skip could not be reported")]
    Output(#[source] io::Error),
}

/// Where a collector hands what it finds. [`Sender`] is the sink of a run.
pub(super) trait EntrySink {
    /// Tells where the entries that follow come from: called once a source is
    /// opened and before its first entry. The default does nothing, so a sink
    /// that sends and the recording sinks of the tests need not name it.
    ///
    /// # Errors
    ///
    /// [`CollectError`] when the sink cannot take the origin; the run ends.
    fn begin(&mut self, _origin: &Origin<'_>) -> Result<(), CollectError> {
        Ok(())
    }

    /// Takes an entry to build and send.
    ///
    /// # Errors
    ///
    /// [`SinkError::TooLarge`] for an entry no store can take, which the
    /// collector records as a skip; [`SinkError::Fatal`] ends the run.
    fn send(&mut self, entry: Collected) -> Result<(), SinkError>;

    /// Reports something found and not sent: written at once, counted, and the
    /// run exits `1`.
    ///
    /// # Errors
    ///
    /// [`CollectError::Output`] when the report could not be written.
    fn skip(&mut self, skip: Skip) -> Result<(), CollectError>;

    /// Reports something that changes no exit: written at once.
    ///
    /// # Errors
    ///
    /// [`CollectError::Output`] when the report could not be written.
    fn notice(&mut self, notice: Notice) -> Result<(), CollectError>;
}

/// What a run needs from outside: the store, the vault, the clock, the host and
/// the stream the reports go to.
pub(super) struct Context<'a, S: Store> {
    /// The store asked and the batches are put in.
    pub(super) store: &'a BlockingStore<S>,
    /// The vault asked and the batches are put in: the store configuration's.
    pub(super) vault: VaultId,
    /// The time of now, asked once for each entry.
    pub(super) clock: &'a mut dyn FnMut() -> Result<Timestamp, CollectError>,
    /// The machine the entries are read on, which each entry names.
    pub(super) host: Host,
    /// Where each [`Skip`] and [`Notice`] is written, one line each.
    pub(super) diag: &'a mut dyn Write,
}

/// What a run built, sent and skipped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Counts {
    /// The entries built: `stored` and `already_stored` together.
    pub(super) entries: u64,
    /// Of them, those the store stored.
    pub(super) stored: u64,
    /// Of them, those the store already held: those the question found held,
    /// which were not sent, and those a batch found stored or repeated.
    pub(super) already_stored: u64,
    /// The [`Skip`]s.
    pub(super) skipped: u64,
}

/// The sink of a run: what no collector decides. See the module doc.
pub(super) struct Sender<'a, S: Store> {
    context: Context<'a, S>,
    source: Source,
    vault: VaultId,
    plan: BatchPlan,
    counts: Counts,
    /// The entries built and not yet asked about, in the order handed over.
    unit: Vec<Entry>,
    /// The raw bytes of the entries of `unit`.
    unit_bytes: usize,
}

impl<'a, S: Store> Sender<'a, S> {
    /// A sender of `source`'s entries in the context's vault.
    ///
    /// # Errors
    ///
    /// [`CollectError::Stream`] when the first batch cannot be planned.
    pub(super) fn new(context: Context<'a, S>, source: Source) -> Result<Self, CollectError> {
        let vault = context.vault;
        let plan = BatchPlan::new(vault).map_err(CollectError::Stream)?;
        Ok(Self {
            context,
            source,
            vault,
            plan,
            counts: Counts::default(),
            unit: Vec::new(),
            unit_bytes: 0,
        })
    }

    /// Puts a batch and counts what became of each entry.
    fn put(&mut self, batch: Vec<Entry>) -> Result<(), CollectError> {
        let outcome = self
            .context
            .store
            .block_on(self.context.store.store().put_batch(self.vault, batch))
            .map_err(CollectError::Store)?;
        for put in outcome.puts() {
            match put.result {
                PutResult::Stored(_) => self.counts.stored += 1,
                PutResult::Skipped(_) => self.counts.already_stored += 1,
            }
        }
        Ok(())
    }

    /// Adds an entry to the batch under way, and puts the batch that is full.
    fn push(&mut self, entry: Entry) -> Result<(), CollectError> {
        // The line of every entry was judged before it entered the unit, so the
        // plan refusing one for its length is a fault of that judgement.
        let full = self.plan.push(entry).map_err(CollectError::Stream)?;
        if let Some(batch) = full {
            self.put(batch)?;
        }
        if self.plan.len() >= BATCH_ENTRIES {
            let fresh = BatchPlan::new(self.vault).map_err(CollectError::Stream)?;
            let done = std::mem::replace(&mut self.plan, fresh);
            if let Some(batch) = done.finish() {
                self.put(batch)?;
            }
        }
        Ok(())
    }

    /// Asks the store about the unit gathered, counts what the vault holds, and
    /// batches the rest in order. An empty unit asks nothing.
    fn ask(&mut self) -> Result<(), CollectError> {
        if self.unit.is_empty() {
            return Ok(());
        }
        let entries = std::mem::take(&mut self.unit);
        self.unit_bytes = 0;
        let question = Question::from_entries(entries).map_err(CollectError::Question)?;
        let holding: Holding = self
            .context
            .store
            .block_on(self.context.store.store().held(self.vault, question.ids()))
            .map_err(CollectError::Store)?;
        let Split { to_send, held } = holding.split(question);
        self.counts.already_stored += held;
        for entry in to_send {
            self.push(entry)?;
        }
        Ok(())
    }

    /// Adds a built entry to the unit, asking first when the entry would take
    /// the unit past its bytes, and after it when the unit is full.
    fn gather(&mut self, entry: Entry, raw_len: usize) -> Result<(), CollectError> {
        if self.unit_bytes.saturating_add(raw_len) > QUESTION_BYTES {
            self.ask()?;
        }
        self.unit.push(entry);
        self.unit_bytes = self.unit_bytes.saturating_add(raw_len);
        if self.unit.len() >= QUESTION_ENTRIES || self.unit_bytes >= QUESTION_BYTES {
            self.ask()?;
        }
        Ok(())
    }

    /// Whether the record line of `entry`, whose raw is `raw_len` bytes, passes
    /// the stream format's limit: measured by writing it only when its raw could
    /// make it.
    fn too_long(&self, entry: &Entry, raw_len: usize) -> Result<bool, CollectError> {
        if !line_may_pass_limit(raw_len) {
            return Ok(false);
        }
        let mut writer = StreamWriter::new(io::sink(), self.vault).map_err(CollectError::Stream)?;
        match writer.write_entry(entry) {
            Ok(()) => Ok(false),
            Err(StreamError::LineTooLong { .. }) => Ok(true),
            Err(error) => Err(CollectError::Stream(error)),
        }
    }

    /// Asks about the last unit, sends the batch held, and returns what the run
    /// did.
    ///
    /// # Errors
    ///
    /// [`CollectError::Store`] when the last question or batch fails.
    pub(super) fn finish(mut self) -> Result<Counts, CollectError> {
        self.ask()?;
        let fresh = BatchPlan::new(self.vault).map_err(CollectError::Stream)?;
        let last = std::mem::replace(&mut self.plan, fresh).finish();
        if let Some(batch) = last {
            self.put(batch)?;
        }
        Ok(self.counts)
    }
}

impl<S: Store> EntrySink for Sender<'_, S> {
    fn send(&mut self, entry: Collected) -> Result<(), SinkError> {
        let observed_at = (self.context.clock)().map_err(SinkError::Fatal)?;
        let Collected {
            session,
            stream,
            slot,
            seq,
            raw,
            event_time,
            parent_session,
            source_version,
            source_updated_at,
            profile,
            workspace_hint,
        } = entry;
        // A raw entry over the range of a size is an entry no store can take.
        let raw_len = raw.len();
        let raw = match Raw::new(raw) {
            Ok(raw) => raw,
            Err(DomainError::TooLarge { .. }) => return Err(SinkError::TooLarge),
            Err(error) => return Err(SinkError::Fatal(CollectError::Entry(error))),
        };
        let entry = Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: self.source,
            source_version,
            host: self.context.host.clone(),
            profile,
            session,
            parent_session,
            stream,
            slot,
            seq,
            workspace_hint,
            source_updated_at,
            event_time,
            observed_at,
            raw,
        });
        // An entry no store can take is found here, where the collector that
        // handed it over writes the skip, and never enters a question.
        if self.too_long(&entry, raw_len).map_err(SinkError::Fatal)? {
            return Err(SinkError::TooLarge);
        }
        self.counts.entries += 1;
        self.gather(entry, raw_len).map_err(SinkError::Fatal)
    }

    fn skip(&mut self, skip: Skip) -> Result<(), CollectError> {
        self.counts.skipped += 1;
        write_report(&mut *self.context.diag, "skipped", &skip.place, &skip.cause)
    }

    fn notice(&mut self, notice: Notice) -> Result<(), CollectError> {
        write_report(
            &mut *self.context.diag,
            "notice",
            &notice.place,
            &notice.cause,
        )
    }
}

/// Writes one report line, with no control character in it: the one function
/// that writes a skip or a notice, for [`Sender`] and for the tally of a dry run.
///
/// # Errors
///
/// [`CollectError::Output`] when the line could not be written.
pub(super) fn write_report(
    diag: &mut dyn Write,
    label: &str,
    place: &str,
    cause: &str,
) -> Result<(), CollectError> {
    writeln!(
        diag,
        "sesslog: {label}: {}: {}",
        one_line(place),
        one_line(cause)
    )
    .map_err(CollectError::Output)
}

/// Reports each exclude that left nothing out as a [`Notice`], `--exclude
/// <pattern>: left out nothing in this run`: the one place that words it, for a
/// run and for a dry run.
///
/// # Errors
///
/// [`CollectError::Output`] when a notice could not be written.
fn notify_unmatched_excludes(
    sink: &mut dyn EntrySink,
    unmatched: &Unmatched,
) -> Result<(), CollectError> {
    for pattern in &unmatched.exclude {
        sink.notice(Notice {
            place: format!("--exclude {pattern}"),
            cause: "left out nothing in this run".to_owned(),
        })?;
    }
    Ok(())
}

/// The text with each control character (a line break too) made a `?`, so that
/// a report is one line whatever a file is named.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The host of a run: the one place that decides it. It is `--host` when given,
/// already checked as a [`Host`] by the parser, and `read` is then not called,
/// so the system's name is not read; else the name `read` gives (the system's,
/// through the reader `main.rs` hands over), which must be a [`Host`] label.
///
/// # Errors
///
/// [`CollectError::Host`] with the cause, when no flag is given and the system's
/// name could not be read or is not a label (empty, with a NUL character, over
/// 512 bytes).
pub(super) fn host_name<E>(
    flag: Option<Host>,
    read: impl FnOnce() -> Result<String, E>,
) -> Result<Host, CollectError>
where
    E: std::error::Error + Send + Sync + 'static,
{
    if let Some(host) = flag {
        return Ok(host);
    }
    let name = read().map_err(|error| CollectError::Host(Box::new(error)))?;
    Host::new(name).map_err(|error| CollectError::Host(Box::new(error)))
}

/// The system clock as a time of the domain.
///
/// # Errors
///
/// [`CollectError::Clock`] when the clock is before 1970 or past the domain's
/// years.
pub(super) fn system_clock() -> Result<Timestamp, CollectError> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CollectError::Clock)?;
    let micros = i64::try_from(since.as_micros()).map_err(|_| CollectError::Clock)?;
    Timestamp::from_unix_micros(micros).map_err(|_| CollectError::Clock)
}

/// What a run prints on standard output.
#[derive(Debug, Serialize)]
struct Summary<'a> {
    source: &'static str,
    read: u64,
    entries: u64,
    stored: u64,
    already_stored: u64,
    skipped: u64,
    unread_times: u64,
    filter: FilterView<'a>,
    unmatched: &'a Unmatched,
}

/// The body of a collect command: a collector, run into a [`Sender`] of the
/// context, then the summary on `out`. It fails when something was skipped or an
/// include matched nothing, after the summary is printed, so that the last line
/// of standard error says so. An exclude that matched nothing is a notice,
/// written before the last unit is asked about, and changes no exit.
///
/// # Errors
///
/// A [`CollectError`] that ends the run, or [`filter::closing_line`].
pub(super) fn run<S: Store>(
    context: Context<'_, S>,
    source: Source,
    filter: &Filter,
    collect: impl FnOnce(&mut dyn EntrySink) -> Result<Report, CollectError>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut sender = Sender::new(context, source)?;
    let report = collect(&mut sender)?;
    let unmatched = filter.unmatched(&report.matched);
    notify_unmatched_excludes(&mut sender, &unmatched)?;
    let counts = sender.finish()?;
    let summary = Summary {
        source: source.as_str(),
        read: report.read,
        entries: counts.entries,
        stored: counts.stored,
        already_stored: counts.already_stored,
        skipped: counts.skipped,
        unread_times: report.unread_times,
        filter: filter.view(),
        unmatched: &unmatched,
    };
    serde_json::to_writer(&mut *out, &summary)?;
    out.write_all(b"\n")?;
    out.flush()?;
    match closing_line(counts.skipped, &unmatched, false) {
        Some(line) => Err(anyhow!(line)),
        None => Ok(()),
    }
}

/// What the tests of the frame and of a collector build on: a vault, the
/// in-memory store behind a wrapper that counts the batches put, and a sender
/// over them.
#[cfg(test)]
pub(super) mod fixtures {
    use std::num::NonZeroU32;
    use std::sync::{Mutex, PoisonError};

    use sesslog::app::{
        EntryIdSet, Page, PutOutcome, RangeFilter, SearchQuery, SessionScan, StoredEntry,
    };
    use sesslog::domain::{EntryId, RangeCursor, SearchCursor, SessionCursor, TimeCursor};
    use sesslog::infra::InMemoryStore;

    pub(in crate::cli) use super::super::store::fixtures::{time, vault};
    use super::*;

    /// The clock of the tests: one time, always.
    fn fixed_clock() -> Result<Timestamp, CollectError> {
        Ok(time(1_700_000_000_000_001))
    }

    /// The in-memory store, with the number of entries of each batch put and of
    /// identifiers of each question, one call of `put_batch` that fails when a
    /// test asks, and questions that fail when a test asks.
    pub(in crate::cli) struct CountingStore {
        inner: InMemoryStore,
        sizes: Mutex<Vec<usize>>,
        questions: Mutex<Vec<usize>>,
        /// The number, from 1, of the call of `put_batch` that fails and stores
        /// nothing; the calls after it go through.
        fail_call: Mutex<Option<usize>>,
        /// Whether `held` fails.
        fail_held: Mutex<bool>,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: InMemoryStore::new(|| time(1_700_000_000_000_000)),
                sizes: Mutex::new(Vec::new()),
                questions: Mutex::new(Vec::new()),
                fail_call: Mutex::new(None),
                fail_held: Mutex::new(false),
            }
        }

        /// The number of identifiers of each `held`, in order.
        pub(in crate::cli) fn question_sizes(&self) -> Vec<usize> {
            self.questions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// Makes every `held` from now on fail.
        pub(in crate::cli) fn fail_questions(&self) {
            *self
                .fail_held
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = true;
        }

        /// The number of entries of each `put_batch`, in order.
        pub(in crate::cli) fn batch_sizes(&self) -> Vec<usize> {
            self.sizes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// Makes the call of `put_batch` of this number, from 1 and counting
        /// the calls before, fail once.
        pub(in crate::cli) fn fail_put(&self, call: usize) {
            *self
                .fail_call
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(call);
        }
    }

    impl Store for CountingStore {
        async fn put_batch(
            &self,
            vault: VaultId,
            batch: Vec<Entry>,
        ) -> Result<PutOutcome, StoreError> {
            let size = batch.len();
            let call = {
                let mut sizes = self.sizes.lock().unwrap_or_else(PoisonError::into_inner);
                sizes.push(size);
                sizes.len()
            };
            let fail = *self
                .fail_call
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                == Some(call);
            if fail {
                return Err(StoreError::Backend("the store went away".into()));
            }
            self.inner.put_batch(vault, batch).await
        }

        async fn get_by_id(
            &self,
            vault: VaultId,
            entry_id: EntryId,
        ) -> Result<Option<StoredEntry>, StoreError> {
            self.inner.get_by_id(vault, entry_id).await
        }

        async fn scan_session(
            &self,
            vault: VaultId,
            scan: SessionScan,
            after: Option<SessionCursor>,
            limit: NonZeroU32,
        ) -> Result<Page<SessionCursor>, StoreError> {
            self.inner.scan_session(vault, scan, after, limit).await
        }

        async fn scan_range(
            &self,
            vault: VaultId,
            filter: RangeFilter,
            after: Option<RangeCursor>,
            limit: NonZeroU32,
        ) -> Result<Page<RangeCursor>, StoreError> {
            self.inner.scan_range(vault, filter, after, limit).await
        }

        async fn search(
            &self,
            vault: VaultId,
            query: &SearchQuery,
            limit: NonZeroU32,
            before: Option<SearchCursor>,
        ) -> Result<Page<SearchCursor>, StoreError> {
            self.inner.search(vault, query, limit, before).await
        }

        async fn held(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, StoreError> {
            self.questions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(ids.count());
            let fail = *self
                .fail_held
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if fail {
                return Err(StoreError::Backend("the store went away".into()));
            }
            self.inner.held(vault, ids).await
        }

        async fn search_by_time(
            &self,
            vault: VaultId,
            query: &SearchQuery,
            limit: NonZeroU32,
            before: Option<TimeCursor>,
        ) -> Result<Page<TimeCursor>, StoreError> {
            self.inner.search_by_time(vault, query, limit, before).await
        }
    }

    /// A vault and a store to send to.
    pub(in crate::cli) struct Fixture {
        pub(in crate::cli) vault: VaultId,
        pub(in crate::cli) store: BlockingStore<CountingStore>,
    }

    impl Fixture {
        pub(in crate::cli) fn new() -> Self {
            Self {
                vault: vault(),
                store: BlockingStore::new(CountingStore::new()).unwrap(),
            }
        }

        /// Runs `work` against a sender of Claude Code entries over this
        /// fixture, with a fixed clock and the host `host-a`, then finishes
        /// it. It returns what `work` returned, the counts and what the sender
        /// wrote to its diagnostic stream.
        pub(in crate::cli) fn with_sender<T>(
            &self,
            work: impl FnOnce(&mut dyn EntrySink) -> Result<T, CollectError>,
        ) -> (T, Counts, String) {
            let mut clock = fixed_clock;
            let mut diag: Vec<u8> = Vec::new();
            let context = Context {
                store: &self.store,
                vault: self.vault,
                clock: &mut clock,
                host: Host::new("host-a").unwrap(),
                diag: &mut diag,
            };
            let mut sender = Sender::new(context, Source::ClaudeCode).unwrap();
            let result = work(&mut sender).unwrap();
            let counts = sender.finish().unwrap();
            (result, counts, String::from_utf8(diag).unwrap())
        }

        /// How many entries the vault holds.
        pub(in crate::cli) fn held(&self) -> usize {
            let limit = NonZeroU32::new(1_000).unwrap();
            let store = self.store.store();
            let mut total = 0;
            let mut after = None;
            loop {
                let page = self
                    .store
                    .block_on(store.scan_range(self.vault, RangeFilter::default(), after, limit))
                    .unwrap();
                total += page.entries().len();
                after = page.next();
                if after.is_none() {
                    return total;
                }
            }
        }
    }

    /// An entry of the given place and bytes.
    pub(in crate::cli) fn collected(
        session: &str,
        stream: &str,
        number: i64,
        raw: &[u8],
    ) -> Collected {
        Collected {
            session: SessionId::new(session).unwrap(),
            stream: StreamId::new(stream).unwrap(),
            slot: SlotId::new(format!("line:{number}")).unwrap(),
            seq: Sequence::new(number),
            raw: raw.to_vec(),
            event_time: None,
            parent_session: None,
            source_version: None,
            source_updated_at: None,
            profile: None,
            workspace_hint: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::filter::Matches;
    use super::fixtures::{Fixture, collected};
    use super::*;

    /// `count` distinct small entries of one stream, numbered from `first`.
    fn entries(first: i64, count: i64) -> Vec<Collected> {
        (first..first + count)
            .map(|n| collected("s1", "main", n, format!("{{\"n\":{n}}}").as_bytes()))
            .collect()
    }

    fn send_all(fixture: &Fixture, entries: Vec<Collected>) -> Counts {
        let ((), counts, _) = fixture.with_sender(|sink| {
            for entry in entries {
                sink.send(entry).unwrap();
            }
            Ok(())
        });
        counts
    }

    #[test]
    fn a_thousand_and_one_small_entries_make_two_batches() {
        let fixture = Fixture::new();
        let counts = send_all(&fixture, entries(0, 1_001));
        assert_eq!(fixture.store.store().batch_sizes(), vec![1_000, 1]);
        assert_eq!(counts.entries, 1_001);
        assert_eq!(counts.stored, 1_001);
        assert_eq!(counts.already_stored, 0);
        assert_eq!(fixture.held(), 1_001);
    }

    #[test]
    fn exactly_a_thousand_entries_are_one_batch() {
        let fixture = Fixture::new();
        send_all(&fixture, entries(0, 1_000));
        assert_eq!(fixture.store.store().batch_sizes(), vec![1_000]);
    }

    #[test]
    fn no_entry_puts_no_batch() {
        let fixture = Fixture::new();
        let counts = send_all(&fixture, Vec::new());
        assert!(fixture.store.store().batch_sizes().is_empty());
        assert_eq!(counts, Counts::default());
    }

    #[test]
    fn a_second_send_of_the_same_entries_asks_and_sends_nothing() {
        let fixture = Fixture::new();
        let first = send_all(&fixture, entries(0, 5));
        assert_eq!((first.stored, first.already_stored), (5, 0));
        assert_eq!(fixture.store.store().batch_sizes(), vec![5]);
        let second = send_all(&fixture, entries(0, 5));
        assert_eq!(second.entries, 5, "every entry is built and counted");
        assert_eq!((second.stored, second.already_stored), (0, 5));
        assert_eq!(
            fixture.store.store().batch_sizes(),
            vec![5],
            "the vault held them all, so no batch was put"
        );
        assert_eq!(fixture.held(), 5);
        // One more entry beside the five is the only one sent.
        let third = send_all(&fixture, entries(0, 6));
        assert_eq!((third.stored, third.already_stored), (1, 5));
        assert_eq!(fixture.store.store().batch_sizes(), vec![5, 1]);
        assert_eq!(fixture.store.store().question_sizes(), vec![5, 5, 6]);
        assert_eq!(fixture.held(), 6);
    }

    #[test]
    fn a_changed_record_in_the_same_slot_is_sent_and_the_old_one_stays() {
        let fixture = Fixture::new();
        send_all(&fixture, vec![collected("s1", "main", 0, b"before")]);
        let changed = send_all(&fixture, vec![collected("s1", "main", 0, b"after")]);
        assert_eq!((changed.entries, changed.stored), (1, 1));
        // The same bytes in another slot are another entry, sent too.
        let moved = send_all(&fixture, vec![collected("s1", "main", 1, b"before")]);
        assert_eq!((moved.entries, moved.stored), (1, 1));
        assert_eq!(fixture.held(), 3);
    }

    #[test]
    fn repeats_count_as_a_put_counts_them_held_or_not() {
        let fixture = Fixture::new();
        let a = || collected("s1", "main", 0, b"a");
        // Both new: both are sent, and the batch answers the second a repeat.
        let first = send_all(&fixture, vec![a(), a()]);
        assert_eq!(
            (first.entries, first.stored, first.already_stored),
            (2, 1, 1)
        );
        assert_eq!(
            fixture.store.store().question_sizes(),
            vec![1],
            "asked once"
        );
        // Both held: both are counted held, and nothing is sent.
        let second = send_all(&fixture, vec![a(), a()]);
        assert_eq!(
            (second.entries, second.stored, second.already_stored),
            (2, 0, 2)
        );
        assert_eq!(fixture.store.store().batch_sizes(), vec![2]);
    }

    #[test]
    fn a_unit_is_asked_when_it_reaches_the_most_entries_of_a_question() {
        let count = i64::try_from(QUESTION_ENTRIES).unwrap() + 1;
        let fixture = Fixture::new();
        send_all(&fixture, entries(0, count));
        assert_eq!(
            fixture.store.store().question_sizes(),
            vec![QUESTION_ENTRIES, 1]
        );
        assert_eq!(fixture.held(), QUESTION_ENTRIES + 1);
    }

    #[test]
    fn a_unit_is_asked_before_an_entry_would_take_it_past_its_bytes() {
        let fixture = Fixture::new();
        // Each under the line limit, so it can be stored; two of them pass the
        // unit's bytes.
        let big = vec![b'x'; QUESTION_BYTES / 2 + 1];
        let counts = send_all(
            &fixture,
            vec![
                collected("s1", "main", 0, b"small"),
                collected("s1", "main", 1, &big),
                collected("s1", "main", 2, &big),
                collected("s1", "main", 3, b"after"),
            ],
        );
        assert_eq!(fixture.store.store().question_sizes(), vec![2, 2]);
        assert_eq!((counts.entries, counts.stored), (4, 4));
    }

    #[test]
    fn a_question_that_fails_ends_the_run_and_sends_nothing_of_its_unit() {
        let fixture = Fixture::new();
        fixture.store.store().fail_questions();
        let filter = Filter::default();
        let ran = run_with(&fixture, &filter, |sink| {
            sink.send(collected("s1", "main", 0, b"x")).unwrap();
            Ok(Report::default())
        });
        let error = ran.result.unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("asking the store what it holds, or storing a batch, failed"),
            "{error}"
        );
        assert_eq!(ran.out, "", "no summary");
        assert!(
            fixture.store.store().batch_sizes().is_empty(),
            "nothing put"
        );
        assert_eq!(fixture.held(), 0);
    }

    #[test]
    fn an_entry_no_store_can_take_is_refused_where_it_is_handed_over() {
        let fixture = Fixture::new();
        // A raw past the stream format's line limit is measured and refused.
        let huge = vec![b'x'; sesslog::infra::stream::MAX_LINE_LEN + 1];
        let ((), counts, _) = fixture.with_sender(|sink| {
            assert!(matches!(
                sink.send(collected("s1", "main", 0, &huge)),
                Err(SinkError::TooLarge)
            ));
            sink.send(collected("s1", "main", 1, b"small")).unwrap();
            Ok(())
        });
        assert_eq!((counts.entries, counts.stored), (1, 1));
        assert_eq!(fixture.store.store().question_sizes(), vec![1]);
    }

    #[test]
    fn the_host_is_the_flag_when_given_and_else_the_systems_name() {
        let flag = Host::new("box-1").unwrap();
        let unreadable = || Err::<String, _>(io::Error::other("no name"));
        // The flag wins, and the system's name is not read at all.
        let not_read = || -> Result<String, io::Error> {
            panic!("the system's name is read though --host was given")
        };
        assert_eq!(host_name(Some(flag.clone()), not_read).unwrap(), flag);
        assert_eq!(
            host_name(None, || Ok::<_, io::Error>("machine".to_owned()))
                .unwrap()
                .as_str(),
            "machine"
        );
        let reads: [fn() -> Result<String, io::Error>; 3] = [
            || Err(io::Error::other("no name")),
            || Ok(String::new()),
            || Ok("a\0b".to_owned()),
        ];
        assert!(host_name(None, unreadable).is_err());
        for read in reads {
            let error = host_name(None, read).unwrap_err();
            assert!(matches!(error, CollectError::Host(_)), "{error:?}");
            assert!(
                error.to_string().ends_with("give one with --host"),
                "{error}"
            );
        }
    }

    #[test]
    fn two_identical_lines_at_two_numbers_are_two_entries() {
        let fixture = Fixture::new();
        let line = br#"{"type":"user","n":1}"#;
        let counts = send_all(
            &fixture,
            vec![
                collected("s1", "main", 0, line),
                collected("s1", "main", 1, line),
            ],
        );
        assert_eq!((counts.entries, counts.stored), (2, 2));
        assert_eq!(fixture.held(), 2);
    }

    #[test]
    fn a_skip_is_counted_and_written_and_a_notice_only_written() {
        let fixture = Fixture::new();
        let ((), counts, written) = fixture.with_sender(|sink| {
            sink.skip(Skip {
                place: "a place\nof two lines".to_owned(),
                cause: "a cause".to_owned(),
            })?;
            sink.notice(Notice {
                place: "another place".to_owned(),
                cause: "another cause".to_owned(),
            })?;
            Ok(())
        });
        assert_eq!(counts.skipped, 1);
        assert_eq!(counts.entries, 0);
        // Each is one line, however its place was written.
        assert_eq!(written.lines().count(), 2, "{written}");
    }

    /// What `run` gave: its result, the summary and what went to `diag`.
    struct Ran {
        result: anyhow::Result<()>,
        out: String,
        diag: String,
    }

    fn run_with(
        fixture: &Fixture,
        filter: &Filter,
        collect: impl FnOnce(&mut dyn EntrySink) -> Result<Report, CollectError>,
    ) -> Ran {
        let mut clock = || -> Result<Timestamp, CollectError> {
            Ok(super::fixtures::time(1_700_000_000_000_001))
        };
        let mut out: Vec<u8> = Vec::new();
        let mut diag: Vec<u8> = Vec::new();
        let context = Context {
            store: &fixture.store,
            vault: fixture.vault,
            clock: &mut clock,
            host: Host::new("host-a").unwrap(),
            diag: &mut diag,
        };
        let result = run(context, Source::ClaudeCode, filter, collect, &mut out);
        Ran {
            result,
            out: String::from_utf8(out).unwrap(),
            diag: String::from_utf8(diag).unwrap(),
        }
    }

    fn filter_of(include: &[&str], exclude: &[&str]) -> Filter {
        let patterns = |texts: &[&str]| -> Vec<Pattern> {
            texts.iter().map(|t| Pattern::parse(t).unwrap()).collect()
        };
        Filter::new(patterns(include), patterns(exclude))
    }

    /// A collector that reads one source, hands over one entry, and records
    /// the matches it is given.
    fn one_entry(
        matched: Matches,
    ) -> impl FnOnce(&mut dyn EntrySink) -> Result<Report, CollectError> {
        move |sink| {
            sink.begin(&Origin { group: Some("-a") })?;
            sink.send(collected("s1", "main", 0, b"{}")).unwrap();
            Ok(Report {
                read: 1,
                matched,
                ..Report::default()
            })
        }
    }

    #[test]
    fn a_skip_and_a_notice_are_the_line_of_one_function_for_both_sinks() {
        let mut direct: Vec<u8> = Vec::new();
        write_report(&mut direct, "skipped", "a place\nof two lines", "a cause").unwrap();
        assert_eq!(
            String::from_utf8(direct).unwrap(),
            "sesslog: skipped: a place?of two lines: a cause\n"
        );
        let skip = || Skip {
            place: "a place\nof two lines".to_owned(),
            cause: "a cause".to_owned(),
        };
        let notice = || Notice {
            place: "a place\nof two lines".to_owned(),
            cause: "a cause".to_owned(),
        };
        // The sender writes the same bytes for them.
        let fixture = Fixture::new();
        let ((), _, sent) = fixture.with_sender(|sink| {
            sink.skip(skip())?;
            sink.notice(notice())?;
            Ok(())
        });
        // And so does the tally of a dry run.
        let mut tallied: Vec<u8> = Vec::new();
        {
            let mut tally = dry_run::Tally::new(&mut tallied);
            tally.skip(skip()).unwrap();
            tally.notice(notice()).unwrap();
        }
        let tallied = String::from_utf8(tallied).unwrap();
        assert_eq!(sent, tallied);
        assert_eq!(
            sent,
            "sesslog: skipped: a place?of two lines: a cause\nsesslog: notice: a place?of two lines: a cause\n"
        );
    }

    #[test]
    fn the_summary_has_the_filter_and_unmatched_after_the_present_fields() {
        let fixture = Fixture::new();
        let filter = filter_of(&["-a"], &["-b/s9"]);
        let mut matched = Matches::default();
        matched.record_includes(&[0]);
        matched.record_excludes(&[0]);
        let ran = run_with(&fixture, &filter, one_entry(matched));
        ran.result.unwrap();
        assert_eq!(ran.diag, "");
        assert_eq!(
            ran.out,
            concat!(
                r#"{"source":"claude-code","read":1,"entries":1,"stored":1,"already_stored":0,"#,
                r#""skipped":0,"unread_times":0,"filter":{"include":["-a"],"exclude":["-b/s9"]},"#,
                r#""unmatched":{"include":[],"exclude":[]}}"#,
                "\n"
            )
        );
        assert_eq!(fixture.held(), 1);
    }

    #[test]
    fn an_include_that_matched_nothing_fails_after_the_summary_and_what_was_selected_is_sent() {
        let fixture = Fixture::new();
        let filter = filter_of(&["-a", "-b"], &[]);
        let mut matched = Matches::default();
        matched.record_includes(&[0]);
        let ran = run_with(&fixture, &filter, one_entry(matched));
        assert!(
            ran.out
                .contains(r#""unmatched":{"include":["-b"],"exclude":[]}}"#),
            "{}",
            ran.out
        );
        assert_eq!(
            ran.result.unwrap_err().to_string(),
            "the filter matched nothing for --include -b; everything else was sent"
        );
        assert_eq!(fixture.held(), 1);
        // A skip beside it is in the same last line, first.
        let both = run_with(&fixture, &filter, |sink| {
            sink.skip(Skip {
                place: "p".to_owned(),
                cause: "c".to_owned(),
            })?;
            Ok(Report::default())
        });
        assert_eq!(
            both.result.unwrap_err().to_string(),
            "1 skipped, each on a line above; the filter matched nothing for --include -a, --include -b; everything else was sent"
        );
    }

    /// The length of a raw just past the cheap bound: the shortest one
    /// `line_may_pass_limit` sends to be measured.
    fn just_past_the_bound() -> usize {
        let len = (sesslog::infra::stream::MAX_LINE_LEN
            - sesslog::infra::stream::RECORD_REST_BOUND)
            / sesslog::infra::stream::RAW_LINE_FACTOR
            + 1;
        assert!(line_may_pass_limit(len));
        assert!(!line_may_pass_limit(len - 1));
        len
    }

    #[test]
    fn a_raw_past_the_bound_whose_measured_line_passes_the_limit_is_too_large_at_send() {
        let fixture = Fixture::new();
        // Control characters are written six bytes each: this raw is past the
        // cheap bound, and its six-fold escape alone passes the line limit.
        let len =
            sesslog::infra::stream::MAX_LINE_LEN / sesslog::infra::stream::RAW_LINE_FACTOR + 1;
        assert!(len > just_past_the_bound());
        let control = vec![0x01_u8; len];
        let ((), counts, _) = fixture.with_sender(|sink| {
            assert!(matches!(
                sink.send(collected("s1", "main", 0, &control)),
                Err(SinkError::TooLarge)
            ));
            Ok(())
        });
        assert_eq!(counts, Counts::default(), "nothing built, asked or sent");
        assert!(fixture.store.store().question_sizes().is_empty());
    }

    #[test]
    fn a_plain_raw_just_past_the_bound_is_measured_and_sent() {
        let fixture = Fixture::new();
        // Plain text is written one byte each, so the measured line fits.
        let plain = vec![b'x'; just_past_the_bound()];
        let counts = send_all(&fixture, vec![collected("s1", "main", 0, &plain)]);
        assert_eq!((counts.entries, counts.stored), (1, 1));
        assert_eq!(fixture.held(), 1);
    }

    #[test]
    fn a_put_that_fails_in_the_middle_of_a_question_ends_the_run_and_the_next_sends_the_rest() {
        let fixture = Fixture::new();
        let filter = Filter::default();
        // One question of 2,500 entries is three batches; the second one fails.
        fixture.store.store().fail_put(2);
        let send = |sink: &mut dyn EntrySink| {
            for entry in entries(0, 2_500) {
                sink.send(entry).unwrap();
            }
            Ok(Report::default())
        };
        let failed = run_with(&fixture, &filter, send);
        assert!(failed.result.is_err());
        assert_eq!(failed.out, "", "a failed run prints no summary");
        assert_eq!(fixture.held(), 1_000, "the first batch stays stored");
        let ran = run_with(&fixture, &filter, send);
        ran.result.unwrap();
        assert!(
            ran.out
                .contains(r#""entries":2500,"stored":1500,"already_stored":1000,"#),
            "{}",
            ran.out
        );
        assert_eq!(fixture.held(), 2_500);
        assert_eq!(
            fixture.store.store().batch_sizes(),
            vec![1_000, 1_000, 1_000, 500]
        );
    }

    #[test]
    fn a_failed_batch_ends_the_run_and_the_next_run_sends_what_is_missing() {
        let fixture = Fixture::new();
        let filter = Filter::default();
        // The second batch, the last one, fails.
        fixture.store.store().fail_put(2);
        let send = |sink: &mut dyn EntrySink| {
            for entry in entries(0, 1_001) {
                sink.send(entry).unwrap();
            }
            Ok(Report::default())
        };
        let failed = run_with(&fixture, &filter, send);
        assert!(failed.result.is_err());
        assert_eq!(failed.out, "", "a failed run prints no summary");
        assert_eq!(fixture.held(), 1_000);
        // The next run finds the first batch held and sends the one entry left.
        let ran = run_with(&fixture, &filter, send);
        ran.result.unwrap();
        assert!(
            ran.out
                .contains(r#""entries":1001,"stored":1,"already_stored":1000,"#),
            "{}",
            ran.out
        );
        assert_eq!(fixture.held(), 1_001);
    }

    #[test]
    fn an_exclude_that_matched_nothing_is_a_notice_and_does_not_fail() {
        let fixture = Fixture::new();
        let filter = filter_of(&[], &["-x", "-y"]);
        let mut matched = Matches::default();
        matched.record_excludes(&[1]);
        let ran = run_with(&fixture, &filter, one_entry(matched));
        ran.result.unwrap();
        assert_eq!(
            ran.diag,
            "sesslog: notice: --exclude -x: left out nothing in this run\n"
        );
        assert!(
            ran.out
                .contains(r#""unmatched":{"include":[],"exclude":["-x"]}}"#),
            "{}",
            ran.out
        );
        assert_eq!(fixture.held(), 1);
    }
}
