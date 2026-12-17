//! The tags of the PostgreSQL store: what a batch writes of its sessions, and
//! the steps by which the task of `serve` ([`reconcile`](crate::reconcile))
//! brings what is behind the rules of this binary in line (the implementation
//! of [`Behind`]).
//!
//! The tags of an entry are derived where the entry is turned into columns
//! (`row::BatchColumns`), and written by the statement of the batch itself. The
//! tags of a session are of two kinds (`domain::SessionFacts`,
//! `SessionClues::values`): its bounded facts, one row of `session_facts`, and
//! its set values, rows of `session_tags`. A batch writes both after its
//! statement, in the same transaction and under the same lock of the vault.
//!
//! # Flow
//!
//! ```text
//! batch:  clues of the entries stored now, placed at (effective time, ingest sequence)
//!           ──> batch_sessions: facts and values for each session of the batch
//!           ──> SESSION_FACTS: the facts rows of those sessions (one bounded row each)
//!           ──> merged: no row ──> Write, the batch's facts
//!                       a row of the binary's rules ──> Write, its facts + the batch's
//!                       (facts that cannot be read ──> WriteBehind, the batch's alone)
//!                       a row of a lower version ──> LeftBehind, left as it is
//!                       a row of a higher version or of an unknown form ──> Left
//!           ──> SESSION_VALUES_ADD: the batch's values not there yet; the
//!               `subagent` rows really inserted are added to the row's count
//!           ──> SESSION_FACTS_WRITE (rules, folded, subagents, facts, single tags)
//!           ──> Sessions::Behind when one was WriteBehind or LeftBehind; the path of
//!               the batch rings the notice of the task after its commit
//!
//! the task's steps, each on its own connection (TaskConnection), every transaction
//! opened with the limits of TASK_LIMITS (Holds::NoLock) or TASK_LOCK_LIMITS
//! (Holds::VaultLock) at its head:
//!   open      a connection of the pool, detached from it
//!   fill      FILL over (after, after + window] ──> rows_affected; HIGHEST_ARRIVAL:
//!             the window reached it ──> Wrapped, else At(after + window)
//!   entries   stale_classes(): NotDerived, and Lower(r) for the text r of each lower
//!             version of each harness; the cursor's class, after its arrival number:
//!             a reading transaction: STALE_ENTRIES_NOT_DERIVED / _LOWER, a page in the
//!             order of the class's partial index (an empty class ──> the next class)
//!             ──> closed ──> derive each on a blocking thread
//!             ──> a writing transaction: ENTRY_TAGS_WRITE, guarded by `$lower`
//!             ──> Next::At(the class, the last read), or Next::End after the last class
//!   sessions  STALE_SESSIONS (no facts row, rules of a lower version, or the current
//!             rules and a count that is not session_heads')
//!   fold_read one repeatable-read snapshot, without the lock:
//!             SESSION_ALL / _AFTER page by page in index order ──> fold, values,
//!             the highest arrival number read
//!   fold_write begin (the limits of a holder of the lock) ──> lock of the vault
//!             ──> SESSION_FACTS_WRITABLE: the facts row of a higher version or of
//!                 a rules text not known ──> rollback, SessionWrite::Left
//!             ──> SESSION_ARRIVED_AFTER / _NEXT that number, page by page in
//!                 index order
//!             ──> fold them in ──> SESSION_VALUES_CLEAR ──> SESSION_VALUES_ADD
//!             ──> SESSION_FACTS_WRITE ──> commit, SessionWrite::Written
//!   close     the connection's goodbye
//! ```
//!
//! # Invariants
//!
//! - A batch reads and writes, of a session, one bounded facts row and its own
//!   share of the values: never the session's history.
//! - A facts row is current when its rules are the binary's and it folded as
//!   many entries as `session_heads` counts. A batch leaves a row of other rules
//!   as it is, so its count falls behind: a row of a lower version is then
//!   behind, and one of a higher version is left; a batch never mixes two
//!   versions in one row, and never lowers one. Whether the row it left, or the
//!   row it could not read, is behind is said by `merged` alone, from
//!   [`stale_classes`]; the path of the batch only rings the notice.
//! - What is behind is a matter of the order of the rules' versions, never of a
//!   difference: a derived row is made again only when its rules are of a lower
//!   version than this binary's or it has none (`rules IS NULL`, an absence, not
//!   a value). A row of a higher version, and one whose rules text this binary
//!   does not know, are left as they are, and no statement fails on them. The
//!   statements compare the rules only by `IS NULL`, `= r` and `= ANY(list)`,
//!   with the lists [`stale_classes`] builds from the core's own text form of
//!   [`Rules`]; none of them cuts the text or turns it into a number.
//! - No write lowers a version. The write of an entry's row carries the guard of
//!   the lists (`WHERE rules IS NULL OR rules = ANY($lower)`), which the database
//!   evaluates on the latest version of the row under its lock, so a version
//!   another writer raised between the read of the entry and the write stays. The
//!   finish of a session reads the rules of its facts row right after it takes
//!   the lock of the vault, before it changes any row, and writes only a session
//!   with no facts row or one of a lower or the current version; a session it
//!   leaves is rolled back whole, so its value rows and its facts row are always
//!   of one version. This rests on the derived rows of `session_facts` and
//!   `session_tags` being written by the batch and by the finish alone, both
//!   under the lock of the vault, so the version read under the lock does not
//!   change before the write. The snapshot read before the lock is wasted when
//!   the session is left, which does not touch correctness.
//! - An entry with no derived row is in no class. The windows of `FILL` give
//!   each such entry a derived row with no rules, which falls in `NotDerived`; a
//!   row another connection wrote first stays. The windows go round every entry,
//!   so an entry is given a row within one round after it lost it, and a batch
//!   of a binary that knows the tags writes one with each entry, in the
//!   statement that stores the entry.
//! - Only derived rows are written or deleted here; an added row of
//!   `session_tags` is never touched.
//! - A session is folded again from one snapshot without the lock, then under
//!   the lock from the entries that arrived after the highest arrival number the
//!   snapshot held. Within a vault an arrival number is given under the lock and
//!   in the order of commits, so an entry the snapshot did not see has a higher
//!   number than every one it did, and no entry is lost or folded twice. A batch
//!   of the vault waits only for the second part: the entries that arrived
//!   meanwhile, and the write of the session's value rows.
//! - The derivation of an entry depends on that entry alone, so the derived row
//!   of an entry is written without the lock: a batch that writes the same
//!   entry's row writes the same tags. An entry step never derives with a
//!   transaction open.
//! - Every statement of the task runs in a transaction whose limits are set at
//!   its head by `set_limits`, the one function that sets them, and end with it;
//!   only a transaction that holds the lock of a vault gets the limit of the
//!   time it does nothing, and the shorter limit of a statement. The store keeps
//!   no value of its own: the page, the window and the limits are the
//!   [`StoreSettings`] the connection was opened with.
//!
//! # Errors
//!
//! [`StoreError`], with the meanings the doc of [`PgStore`] gives. A stored
//! entry that is no domain value fails a step with [`StoreError::Corrupt`];
//! what was written before it stays. The wait for the lock run out (`55P03`), a
//! statement cancelled by its limit (`57014`, [`StoreError::TimedOut`]) and a
//! deadlock are a [`StoreError`] too; to the task each is a failed step, tried
//! again after its backoff.

use std::collections::HashMap;
use std::time::Duration;

use sesslog_core::app::StoreError;
use sesslog_core::domain::{
    EntryId, IngestSeq, Position, Rules, SessionCursor, SessionFacts, SessionId, Source, TagName,
    Tags, VaultId,
};
use sesslog_core::infra::derive;
use sqlx::{Connection, PgConnection};

use super::lock::lock_vault;
use super::row::{
    EntryClues, EntryRow, FactsRow, StaleSessionRow, count_column, current_rules, cursor_binds,
    facts_json, facts_of, folded_column, store_error, tags_json, vault_uuid,
};
use super::sql::{
    ENTRY_TAGS_WRITE, FILL, HIGHEST_ARRIVAL, SESSION_ALL, SESSION_ALL_AFTER, SESSION_ARRIVED_AFTER,
    SESSION_ARRIVED_AFTER_NEXT, SESSION_FACTS, SESSION_FACTS_WRITABLE, SESSION_FACTS_WRITE,
    SESSION_VALUES_ADD, SESSION_VALUES_CLEAR, STALE_ENTRIES_LOWER, STALE_ENTRIES_NOT_DERIVED,
    STALE_SESSIONS, TASK_LIMITS, TASK_LOCK_LIMITS,
};
use super::{PgStore, blocking};
use crate::reconcile::{
    Behind, DbLimits, Entries, EntryCursor, FillNext, Filled, Next, SessionKey, StoreSettings,
};

/// A session, as the maps of this module key it.
type Key = (Source, SessionId);

/// A class of derived rows that are behind, a fact about the rules text of a row
/// alone. A row of no class is not made again.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StaleClass {
    /// `rules IS NULL`: no rules have derived the row yet.
    NotDerived,
    /// `rules = r`: the row was made by the rules of one lower version of one
    /// harness, `r` being the text of those rules.
    Lower(String),
}

/// What is behind the rules of this binary, as the statements that find it and
/// the guards of the writes take it: the classes, the texts of every lower
/// version of every harness (`$lower`), and the texts of the current version of
/// every harness (`$current`).
///
/// A rules text holds the name of its harness, so the one list of the lower
/// versions of every harness never matches a row of another harness. A text in
/// no list (the current version, a higher one, a form this binary does not know)
/// is behind in no class.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StaleClasses {
    classes: Vec<StaleClass>,
    lower: Vec<String>,
    current: Vec<String>,
}

impl StaleClasses {
    /// The classes behind `rules`, the current rules of each harness, whose
    /// texts are `current`. A harness of version 0 has no lower version.
    fn of(rules: &[Rules], current: Vec<String>) -> Self {
        let lower: Vec<String> = rules
            .iter()
            .flat_map(|harness| {
                let source = harness.source();
                (0..harness.version()).map(move |version| Rules::new(source, version).to_string())
            })
            .collect();
        let classes = std::iter::once(StaleClass::NotDerived)
            .chain(lower.iter().cloned().map(StaleClass::Lower))
            .collect();
        Self {
            classes,
            lower,
            current,
        }
    }
}

/// The classes behind the rules this binary derives with, from
/// [`derive::rules`] for each harness and the text form of [`Rules`]: the one
/// place that says which derived rows are made again and which are left.
fn stale_classes() -> StaleClasses {
    let rules = Source::ALL.map(derive::rules);
    let (_, current) = current_rules();
    StaleClasses::of(&rules, current)
}

/// What the finish of one session did. It is the store's own distinction: the
/// task is not told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionWrite {
    /// The session's value rows and facts row were written.
    Written,
    /// The session was left as it was: its facts row is of a version that is not
    /// behind, so none of its rows was changed.
    Left,
}

/// Whether a transaction of the task holds the lock of a vault, which picks the
/// values of the limits set at its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// It does not: the limit of a statement, of the wait for a lock and of
    /// sending.
    NoLock,
    /// It does: the shorter limit of a statement, the wait for the lock, the
    /// limit of sending, and the limit of the time it does nothing.
    VaultLock,
}

/// A limit as the text of whole milliseconds that `set_config` takes.
fn millis(limit: Duration) -> String {
    limit.as_millis().to_string()
}

/// Sets the database's limits of the transaction `connection` runs, at its
/// head: the one function that sets them. They end with the transaction.
async fn set_limits(
    connection: &mut PgConnection,
    limits: DbLimits,
    holds: Holds,
) -> Result<(), StoreError> {
    let statement = match holds {
        Holds::NoLock => sqlx::query(TASK_LIMITS)
            .bind(millis(limits.statement()))
            .bind(millis(limits.lock_wait()))
            .bind(millis(limits.send())),
        Holds::VaultLock => sqlx::query(TASK_LOCK_LIMITS)
            .bind(millis(limits.finish_statement()))
            .bind(millis(limits.lock_wait()))
            .bind(millis(limits.send()))
            .bind(millis(limits.idle())),
    };
    statement.execute(connection).await.map_err(store_error)?;
    Ok(())
}

/// The number of rows of a page, as a statement binds it.
fn page_bind(settings: &StoreSettings) -> i64 {
    i64::try_from(settings.page()).map_or(i64::MAX, |page| page)
}

/// The facts a batch writes for a session, decided where the batch folds into a
/// session's facts row: the one place that also says whether the batch left the
/// session behind.
#[derive(Debug, Clone, PartialEq)]
enum Merged {
    /// There was no row, or the row is of the current rules and was read: its
    /// facts with the batch's merged in, and the count of its sub-agent
    /// streams before the batch.
    Write { facts: SessionFacts, subagents: u64 },
    /// The row is of the current rules and could not be read: the batch's facts
    /// alone, whose count falls behind the session's.
    WriteBehind { facts: SessionFacts, subagents: u64 },
    /// A row of a lower version, left as it is: it is behind.
    LeftBehind,
    /// A row of a higher version or of a form this binary does not know, left
    /// as it is.
    Left,
}

/// Whether a batch left a session behind, for the notice of the task after
/// its commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sessions {
    /// Every session of the batch is in line, or of a version it does not
    /// make.
    InLine,
    /// A session's row was of a lower version, or could not be read.
    Behind,
}

/// The facts and the set values of the sessions of a batch: the clues of each
/// entry the batch stored now, placed at its effective time and the ingest
/// sequence it was given. An entry the batch skipped gives nothing.
pub(super) fn batch_sessions(
    clues: Vec<EntryClues>,
    stored: &[(EntryId, IngestSeq)],
) -> HashMap<Key, (SessionFacts, Tags)> {
    let seqs: HashMap<EntryId, IngestSeq> = stored.iter().copied().collect();
    let mut sessions: HashMap<Key, (SessionFacts, Tags)> = HashMap::new();
    for clue in clues {
        let Some(&seq) = seqs.get(&clue.entry_id) else {
            continue;
        };
        let (facts, values) = sessions.entry((clue.source, clue.session)).or_default();
        facts.add(Position::new(clue.time, seq), &clue.clues);
        values.merge(&clue.clues.values());
    }
    sessions
}

/// What a batch does with the facts row of one of its sessions, whose current
/// rules are `current`, with `behind` the classes behind the binary's rules.
///
/// No row: the batch's facts. A row of the current rules: its facts with the
/// batch's merged in. Facts of the current rules that cannot be read are no
/// ground to refuse a batch of originals: the batch's facts alone, whose count
/// is less than the session's, so the row is behind and the task folds it
/// again. A row of other rules is left as it is; whether it is behind is
/// whether its rules are in `$lower` of [`stale_classes`].
fn merged(
    stored: Option<FactsRow>,
    current: &str,
    behind: &StaleClasses,
    batch: SessionFacts,
) -> Merged {
    let Some(row) = stored else {
        return Merged::Write {
            facts: batch,
            subagents: 0,
        };
    };
    if row.rules != current {
        return if behind.lower.contains(&row.rules) {
            Merged::LeftBehind
        } else {
            Merged::Left
        };
    }
    let subagents = u64::try_from(row.subagents).map_or(0, |count| count);
    match facts_of(row.folded, &row.facts) {
        Ok(mut facts) => {
            facts.merge(batch);
            Merged::Write { facts, subagents }
        }
        Err(_) => Merged::WriteBehind {
            facts: batch,
            subagents,
        },
    }
}

/// The arrays of the facts rows of sessions, as [`SESSION_FACTS_WRITE`] binds
/// them.
#[derive(Default)]
struct FactsRows {
    sources: Vec<String>,
    sessions: Vec<String>,
    rules: Vec<String>,
    folded: Vec<i64>,
    subagents: Vec<i64>,
    facts: Vec<String>,
    tags: Vec<String>,
}

impl FactsRows {
    fn push(
        &mut self,
        (source, session): &Key,
        rules: String,
        facts: &SessionFacts,
        subagents: u64,
    ) {
        self.sources.push(source.as_str().to_owned());
        self.sessions.push(session.as_str().to_owned());
        self.rules.push(rules);
        self.folded.push(folded_column(facts));
        self.subagents.push(count_column(subagents));
        self.facts.push(facts_json(facts));
        self.tags.push(tags_json(&facts.tags(subagents)));
    }

    fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

/// Writes the facts rows of sessions of `vault`.
async fn write_facts(
    connection: &mut PgConnection,
    vault: VaultId,
    rows: FactsRows,
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return Ok(());
    }
    sqlx::query(SESSION_FACTS_WRITE)
        .bind(vault_uuid(vault))
        .bind(rows.sources)
        .bind(rows.sessions)
        .bind(rows.rules)
        .bind(rows.folded)
        .bind(rows.subagents)
        .bind(rows.facts)
        .bind(rows.tags)
        .execute(connection)
        .await
        .map_err(store_error)?;
    Ok(())
}

/// A value row the batch really inserted.
#[derive(sqlx::FromRow)]
struct AddedValue {
    source: String,
    session: String,
    name: String,
}

/// Adds the derived value rows of sessions of `vault` that are not there yet,
/// and gives, for each session, how many `subagent` rows were new.
async fn add_values<'a>(
    connection: &mut PgConnection,
    vault: VaultId,
    values: impl Iterator<Item = (&'a Key, &'a Tags)>,
) -> Result<HashMap<(String, String), u64>, StoreError> {
    let (mut sources, mut sessions, mut names, mut texts) = (vec![], vec![], vec![], vec![]);
    for ((source, session), tags) in values {
        for (name, value) in tags.pairs() {
            sources.push(source.as_str().to_owned());
            sessions.push(session.as_str().to_owned());
            names.push(name.as_str().to_owned());
            texts.push(value.as_str().to_owned());
        }
    }
    let mut new_subagents: HashMap<(String, String), u64> = HashMap::new();
    if sources.is_empty() {
        return Ok(new_subagents);
    }
    let added = sqlx::query_as::<_, AddedValue>(SESSION_VALUES_ADD)
        .bind(vault_uuid(vault))
        .bind(sources)
        .bind(sessions)
        .bind(names)
        .bind(texts)
        .fetch_all(connection)
        .await
        .map_err(store_error)?;
    for row in added {
        if row.name == TagName::SUBAGENT.as_str() {
            let count = new_subagents.entry((row.source, row.session)).or_default();
            *count = count.saturating_add(1);
        }
    }
    Ok(new_subagents)
}

/// Writes what a batch says of its sessions, and says whether it left one
/// behind. It runs in the transaction of the batch, under the lock of its
/// vault, after the statement that stored the entries.
pub(super) async fn merge_sessions(
    connection: &mut PgConnection,
    vault: VaultId,
    batch: HashMap<Key, (SessionFacts, Tags)>,
) -> Result<Sessions, StoreError> {
    if batch.is_empty() {
        return Ok(Sessions::InLine);
    }
    let behind = stale_classes();
    let (sources, sessions): (Vec<String>, Vec<String>) = batch
        .keys()
        .map(|(source, session)| (source.as_str().to_owned(), session.as_str().to_owned()))
        .unzip();
    let stored = sqlx::query_as::<_, FactsRow>(SESSION_FACTS)
        .bind(vault_uuid(vault))
        .bind(sources)
        .bind(sessions)
        .fetch_all(&mut *connection)
        .await
        .map_err(store_error)?;
    let mut stored: HashMap<(String, String), FactsRow> = stored
        .into_iter()
        .map(|row| ((row.source.clone(), row.session.clone()), row))
        .collect();
    // The sessions whose row is written, with their facts, their values and
    // their count before the batch; a row of other rules is left out.
    let mut written: Vec<(Key, SessionFacts, Tags, u64)> = Vec::new();
    let mut left_behind = false;
    for (key, (facts, values)) in batch {
        let text_key = (key.0.as_str().to_owned(), key.1.as_str().to_owned());
        let current = derive::rules(key.0).to_string();
        match merged(stored.remove(&text_key), &current, &behind, facts) {
            Merged::Write { facts, subagents } => written.push((key, facts, values, subagents)),
            Merged::WriteBehind { facts, subagents } => {
                left_behind = true;
                written.push((key, facts, values, subagents));
            }
            Merged::LeftBehind => left_behind = true,
            Merged::Left => {}
        }
    }
    let new_subagents = add_values(
        &mut *connection,
        vault,
        written.iter().map(|(key, _, values, _)| (key, values)),
    )
    .await?;
    let mut rows = FactsRows::default();
    for (key, facts, _, before) in &written {
        let text_key = (key.0.as_str().to_owned(), key.1.as_str().to_owned());
        let new = new_subagents
            .get(&text_key)
            .copied()
            .map_or(0, |count| count);
        rows.push(
            key,
            derive::rules(key.0).to_string(),
            facts,
            before.saturating_add(new),
        );
    }
    write_facts(connection, vault, rows).await?;
    Ok(if left_behind {
        Sessions::Behind
    } else {
        Sessions::InLine
    })
}

/// The derived rows of a page of entries: their ingest sequences, rules and
/// tags, and the last ingest sequence read.
struct EntryTagRows {
    last: i64,
    seqs: Vec<i64>,
    rules: Vec<String>,
    tags: Vec<String>,
}

/// Derives the entries of a page of rows. A row that is no domain value is
/// [`StoreError::Corrupt`].
fn derive_rows(rows: Vec<EntryRow>) -> Result<EntryTagRows, StoreError> {
    let mut page = EntryTagRows {
        last: 0,
        seqs: Vec::with_capacity(rows.len()),
        rules: Vec::with_capacity(rows.len()),
        tags: Vec::with_capacity(rows.len()),
    };
    for row in rows {
        let stored = row.into_stored()?;
        let entry = stored.entry();
        let derived = derive::derive(entry);
        let seq = stored.ingest_seq().get();
        page.last = page.last.max(seq);
        page.seqs.push(seq);
        page.rules.push(derive::rules(entry.source()).to_string());
        page.tags.push(tags_json(&derived.tags));
    }
    Ok(page)
}

/// The task's connection: one connection of the pool, detached from it, and the
/// values it was opened with.
pub struct TaskConnection {
    connection: PgConnection,
    settings: StoreSettings,
}

/// A session folded from some of its entries: its facts, its values, and the
/// highest arrival number folded. The task hands it from the read of a session
/// to its finish without looking into it.
#[derive(Default)]
pub struct Folded {
    facts: SessionFacts,
    values: Tags,
    highest: i64,
}

impl Folded {
    /// Folds in a page of rows, on a blocking thread, and gives the cursor of
    /// the last row in the order of the session's index.
    async fn page(&mut self, rows: Vec<EntryRow>) -> Result<Option<SessionCursor>, StoreError> {
        let (facts, values, highest, last) = blocking(move || {
            let mut facts = SessionFacts::new();
            let mut values = Tags::new();
            let mut highest = 0_i64;
            let mut last = None;
            for row in rows {
                let stored = row.into_stored()?;
                let clues = derive::derive(stored.entry()).clues;
                facts.add(stored.position(), &clues);
                values.merge(&clues.values());
                highest = highest.max(stored.ingest_seq().get());
                last = Some(stored.session_cursor());
            }
            Ok((facts, values, highest, last))
        })
        .await?;
        self.facts.merge(facts);
        self.values.merge(&values);
        self.highest = self.highest.max(highest);
        Ok(last)
    }
}

/// A page of the entries of one class that are behind, after `after`, in a
/// transaction of its own that is closed before the rows are derived.
async fn entries_behind(
    connection: &mut PgConnection,
    settings: &StoreSettings,
    class: &StaleClass,
    after: i64,
) -> Result<Vec<EntryRow>, StoreError> {
    let page = page_bind(settings);
    let mut tx = connection.begin().await.map_err(store_error)?;
    set_limits(&mut tx, settings.limits(), Holds::NoLock).await?;
    let query = match class {
        StaleClass::NotDerived => sqlx::query_as::<_, EntryRow>(STALE_ENTRIES_NOT_DERIVED)
            .persistent(false)
            .bind(after)
            .bind(page),
        StaleClass::Lower(rules) => sqlx::query_as::<_, EntryRow>(STALE_ENTRIES_LOWER)
            .persistent(false)
            .bind(after)
            .bind(page)
            .bind(rules.as_str()),
    };
    let rows = query.fetch_all(&mut *tx).await.map_err(store_error)?;
    tx.commit().await.map_err(store_error)?;
    Ok(rows)
}

/// Folds a session from one repeatable-read snapshot, without the lock, page
/// by page in the order of its index.
async fn fold_snapshot(
    connection: &mut PgConnection,
    settings: &StoreSettings,
    key: &SessionKey,
) -> Result<Folded, StoreError> {
    let page = page_bind(settings);
    let vault = vault_uuid(key.vault);
    let (source, session) = (key.source.as_str(), key.session.as_str());
    let mut tx = connection.begin().await.map_err(store_error)?;
    // The level of a transaction is set before its first query.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
    set_limits(&mut tx, settings.limits(), Holds::NoLock).await?;
    let mut folded = Folded::default();
    let mut after: Option<SessionCursor> = None;
    loop {
        let rows = match &after {
            None => {
                sqlx::query_as::<_, EntryRow>(SESSION_ALL)
                    .bind(vault)
                    .bind(source)
                    .bind(session)
                    .bind(page)
                    .fetch_all(&mut *tx)
                    .await
            }
            Some(cursor) => {
                let cursor = cursor_binds(cursor);
                sqlx::query_as::<_, EntryRow>(SESSION_ALL_AFTER)
                    .bind(vault)
                    .bind(source)
                    .bind(session)
                    .bind(cursor.stream)
                    .bind(cursor.seq)
                    .bind(cursor.ingest_seq)
                    .bind(page)
                    .fetch_all(&mut *tx)
                    .await
            }
        }
        .map_err(store_error)?;
        if rows.is_empty() {
            break;
        }
        after = folded.page(rows).await?;
    }
    tx.commit().await.map_err(store_error)?;
    Ok(folded)
}

/// Whether a fold may write the session whose facts row `connection`, which
/// holds the lock of the vault, reads: there is no facts row, or it is of rules
/// of a lower version or of the current version.
///
/// This is the one place that decides whether a session is written or left. The
/// version it reads does not change before the fold writes, for the derived rows
/// of the session are written by a batch and by a fold alone, both under this
/// lock.
async fn facts_row_may_be_written(
    connection: &mut PgConnection,
    vault: VaultId,
    source: Source,
    session: &SessionId,
    behind: &StaleClasses,
) -> Result<bool, StoreError> {
    let writable = sqlx::query_scalar::<_, bool>(SESSION_FACTS_WRITABLE)
        .bind(vault_uuid(vault))
        .bind(source.as_str())
        .bind(session.as_str())
        .bind(behind.lower.clone())
        .bind(behind.current.clone())
        .fetch_optional(connection)
        .await
        .map_err(store_error)?;
    Ok(writable.is_none_or(|writable| writable))
}

/// Finishes a session folded from a snapshot: under the lock of its vault, folds
/// in the entries that arrived after the snapshot, and writes its derived value
/// rows and its facts row with this binary's rules.
///
/// The transaction gets the limits of a holder of the lock before it waits for
/// the lock. Right after it takes the lock it reads the rules of the session's
/// facts row, before any row is changed: a row of a higher version or of a rules
/// text that is in neither list of `behind` is left as it is, nothing is
/// written, and the transaction is rolled back ([`SessionWrite::Left`]). The
/// value rows and the facts row of a session it writes are of one version,
/// written in one transaction.
async fn finish_session(
    connection: &mut PgConnection,
    settings: &StoreSettings,
    key: &SessionKey,
    mut folded: Folded,
    behind: &StaleClasses,
) -> Result<SessionWrite, StoreError> {
    let page = page_bind(settings);
    let (source, session) = (key.source, &key.session);
    let mut tx = connection.begin().await.map_err(store_error)?;
    set_limits(&mut tx, settings.limits(), Holds::VaultLock).await?;
    let locked = lock_vault(&mut tx, key.vault).await?;
    let (vault, connection) = locked.into_parts();
    if !facts_row_may_be_written(connection, vault, source, session, behind).await? {
        tx.rollback().await.map_err(store_error)?;
        return Ok(SessionWrite::Left);
    }
    // The number is fixed before the loop: a page folded in raises
    // `folded.highest`, and the pages are not in arrival order.
    let snapshot_highest = folded.highest;
    let mut after: Option<SessionCursor> = None;
    loop {
        let rows = match &after {
            None => {
                sqlx::query_as::<_, EntryRow>(SESSION_ARRIVED_AFTER)
                    .bind(vault_uuid(vault))
                    .bind(source.as_str())
                    .bind(session.as_str())
                    .bind(snapshot_highest)
                    .bind(page)
                    .fetch_all(&mut *connection)
                    .await
            }
            Some(cursor) => {
                let cursor = cursor_binds(cursor);
                sqlx::query_as::<_, EntryRow>(SESSION_ARRIVED_AFTER_NEXT)
                    .bind(vault_uuid(vault))
                    .bind(source.as_str())
                    .bind(session.as_str())
                    .bind(snapshot_highest)
                    .bind(cursor.stream)
                    .bind(cursor.seq)
                    .bind(cursor.ingest_seq)
                    .bind(page)
                    .fetch_all(&mut *connection)
                    .await
            }
        }
        .map_err(store_error)?;
        if rows.is_empty() {
            break;
        }
        after = folded.page(rows).await?;
    }
    sqlx::query(SESSION_VALUES_CLEAR)
        .bind(vault_uuid(vault))
        .bind(source.as_str())
        .bind(session.as_str())
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
    let map_key = (source, session.clone());
    add_values(
        &mut *connection,
        vault,
        std::iter::once((&map_key, &folded.values)),
    )
    .await?;
    let subagents = folded.values.values(&TagName::SUBAGENT).count();
    let mut rows = FactsRows::default();
    rows.push(
        &map_key,
        derive::rules(source).to_string(),
        &folded.facts,
        u64::try_from(subagents).map_or(u64::MAX, |count| count),
    );
    write_facts(connection, vault, rows).await?;
    tx.commit().await.map_err(store_error)?;
    Ok(SessionWrite::Written)
}

impl Behind for PgStore {
    type Conn = TaskConnection;
    type Folded = Folded;

    /// One connection of the pool, detached from it: the pool gets its place
    /// back, so the process opens at most the pool's size and this one.
    async fn open(&self, settings: StoreSettings) -> Result<TaskConnection, StoreError> {
        let connection = self.pool.acquire().await.map_err(store_error)?.detach();
        Ok(TaskConnection {
            connection,
            settings,
        })
    }

    async fn close(&self, conn: TaskConnection) -> Result<(), StoreError> {
        conn.connection.close().await.map_err(store_error)
    }

    /// `FILL` over the window above `after`, then `HIGHEST_ARRIVAL` in the
    /// same transaction: a window whose upper bound reaches the highest arrival
    /// number, or a table with no entry, is the end of a round.
    async fn fill(&self, conn: &mut TaskConnection, after: i64) -> Result<Filled, StoreError> {
        let settings = conn.settings;
        let window = i64::try_from(settings.fill_window()).map_or(i64::MAX, |window| window);
        let upper = after.saturating_add(window);
        let mut tx = conn.connection.begin().await.map_err(store_error)?;
        set_limits(&mut tx, settings.limits(), Holds::NoLock).await?;
        let placed = sqlx::query(FILL)
            .persistent(false)
            .bind(after)
            .bind(upper)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?
            .rows_affected();
        let highest = sqlx::query_scalar::<_, i64>(HIGHEST_ARRIVAL)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        let next = match highest {
            Some(highest) if upper < highest => FillNext::At(upper),
            _ => FillNext::Wrapped,
        };
        Ok(Filled { placed, next })
    }

    /// The classes are those of `stale_classes`, in their order: the cursor
    /// holds the index of one and the last arrival number read in it. An empty
    /// class moves the cursor to the next within the same call.
    async fn entries(
        &self,
        conn: &mut TaskConnection,
        cursor: EntryCursor,
    ) -> Result<Entries, StoreError> {
        let settings = conn.settings;
        let behind = stale_classes();
        let mut class_at = cursor.class();
        let mut after = cursor.after();
        while let Some(class) = behind.classes.get(class_at) {
            let rows = entries_behind(&mut conn.connection, &settings, class, after).await?;
            if rows.is_empty() {
                class_at = class_at.saturating_add(1);
                after = 0;
                continue;
            }
            let found = u64::try_from(rows.len()).map_or(u64::MAX, |found| found);
            let page = blocking(move || derive_rows(rows)).await?;
            let last = page.last;
            let mut tx = conn.connection.begin().await.map_err(store_error)?;
            set_limits(&mut tx, settings.limits(), Holds::NoLock).await?;
            sqlx::query(ENTRY_TAGS_WRITE)
                .bind(page.seqs)
                .bind(page.rules)
                .bind(page.tags)
                .bind(behind.lower.clone())
                .execute(&mut *tx)
                .await
                .map_err(store_error)?;
            tx.commit().await.map_err(store_error)?;
            return Ok(Entries {
                found,
                next: Next::At(EntryCursor::new(class_at, last)),
            });
        }
        Ok(Entries {
            found: 0,
            next: Next::End,
        })
    }

    async fn sessions(&self, conn: &mut TaskConnection) -> Result<Vec<SessionKey>, StoreError> {
        let settings = conn.settings;
        let behind = stale_classes();
        let mut tx = conn.connection.begin().await.map_err(store_error)?;
        set_limits(&mut tx, settings.limits(), Holds::NoLock).await?;
        let stale = sqlx::query_as::<_, StaleSessionRow>(STALE_SESSIONS)
            .persistent(false)
            .bind(behind.lower)
            .bind(behind.current)
            .fetch_all(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        stale
            .into_iter()
            .map(|row| {
                let (vault, source, session) = row.into_parts()?;
                Ok(SessionKey {
                    vault,
                    source,
                    session,
                })
            })
            .collect()
    }

    async fn fold_read(
        &self,
        conn: &mut TaskConnection,
        key: &SessionKey,
    ) -> Result<Folded, StoreError> {
        let settings = conn.settings;
        fold_snapshot(&mut conn.connection, &settings, key).await
    }

    /// Whether the session was written or left is the store's own
    /// distinction (`SessionWrite`), written to the log at debug.
    async fn fold_write(
        &self,
        conn: &mut TaskConnection,
        key: &SessionKey,
        folded: Folded,
    ) -> Result<(), StoreError> {
        let settings = conn.settings;
        let behind = stale_classes();
        let outcome = finish_session(&mut conn.connection, &settings, key, folded, &behind).await?;
        tracing::debug!(
            vault = %key.vault,
            source = key.source.as_str(),
            session = key.session.as_str(),
            written = outcome == SessionWrite::Written,
            "a session behind was finished"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sesslog_core::domain::{SessionClues, StreamId, StreamKind, TagValue, Timestamp};

    use super::*;

    fn id(n: u8) -> EntryId {
        EntryId::from_array([n; EntryId::LEN])
    }

    fn clue(n: u8, session: &str, stream: &str) -> EntryClues {
        EntryClues {
            entry_id: id(n),
            source: Source::ClaudeCode,
            session: SessionId::new(session).unwrap(),
            time: Timestamp::from_unix_micros(i64::from(n)).unwrap(),
            clues: SessionClues {
                stream: Some(if stream == "main" {
                    StreamKind::Main
                } else {
                    StreamKind::Subagent(StreamId::new(stream).unwrap())
                }),
                ..SessionClues::default()
            },
        }
    }

    fn key(session: &str) -> Key {
        (Source::ClaudeCode, SessionId::new(session).unwrap())
    }

    #[test]
    fn the_sessions_of_a_batch_are_those_of_the_entries_it_stored() {
        let clues = vec![
            clue(1, "s1", "main"),
            clue(2, "s1", "subagent:a"),
            clue(3, "s2", "main"),
            clue(4, "s1", "subagent:b"),
        ];
        // The fourth entry was skipped: it is not among those stored.
        let stored = [
            (id(1), IngestSeq::new(10).unwrap()),
            (id(2), IngestSeq::new(11).unwrap()),
            (id(3), IngestSeq::new(12).unwrap()),
        ];
        let sessions = batch_sessions(clues, &stored);
        assert_eq!(sessions.len(), 2);
        let (facts, values) = &sessions[&key("s1")];
        assert_eq!(facts.entries(), 2);
        assert_eq!(
            values.values(&TagName::SUBAGENT).collect::<Vec<_>>(),
            [&TagValue::new("subagent:a").unwrap()]
        );
        assert_eq!(sessions[&key("s2")].0.entries(), 1);
    }

    fn facts_row(rules: &str, folded: i64, facts: &str) -> FactsRow {
        FactsRow {
            source: "claude-code".to_owned(),
            session: "s1".to_owned(),
            rules: rules.to_owned(),
            folded,
            subagents: 1,
            facts: facts.to_owned(),
        }
    }

    fn one_entry(n: u8, stream: &str) -> SessionFacts {
        batch_sessions(
            vec![clue(n, "s1", stream)],
            &[(id(n), IngestSeq::new(i64::from(n)).unwrap())],
        )
        .remove(&key("s1"))
        .unwrap()
        .0
    }

    #[test]
    fn a_batch_merges_into_a_row_of_the_current_rules_and_says_which_row_it_left_behind() {
        let one = one_entry(1, "main");
        let two = one_entry(2, "subagent:a");
        let behind = StaleClasses::of(
            &[Rules::new(Source::ClaudeCode, 1)],
            texts(&["claude-code/1"]),
        );
        let row = |rules: &str| Some(facts_row(rules, folded_column(&one), &facts_json(&one)));

        // A row of a lower version is left as it is: no facts are written, so
        // its count falls behind the session's, and it is behind.
        assert_eq!(
            merged(row("claude-code/0"), "claude-code/1", &behind, two.clone()),
            Merged::LeftBehind
        );
        // A row of a higher version, or of a rules text this binary does not
        // know, is left too, and is not behind.
        for other in ["claude-code/2", "claude-code/x"] {
            assert_eq!(
                merged(row(other), "claude-code/1", &behind, two.clone()),
                Merged::Left,
                "{other}"
            );
        }

        // A row of the current rules takes the batch's facts.
        let mut expected = one.clone();
        expected.merge(two.clone());
        assert_eq!(
            merged(row("claude-code/1"), "claude-code/1", &behind, two.clone()),
            Merged::Write {
                facts: expected.clone(),
                subagents: 1,
            }
        );
        assert_eq!(expected.entries(), 2);

        // No row: the batch's facts. A row that cannot be read: the batch's
        // facts alone, a count behind the session's.
        assert_eq!(
            merged(None, "claude-code/1", &behind, two.clone()),
            Merged::Write {
                facts: two.clone(),
                subagents: 0,
            }
        );
        assert_eq!(
            merged(
                Some(facts_row("claude-code/1", 7, "not json")),
                "claude-code/1",
                &behind,
                two.clone()
            ),
            Merged::WriteBehind {
                facts: two,
                subagents: 1,
            }
        );
    }

    #[test]
    fn the_limits_are_given_to_the_database_in_whole_milliseconds() {
        assert_eq!(millis(Duration::from_secs(30)), "30000");
        assert_eq!(millis(Duration::from_millis(1)), "1");
    }

    fn texts(of: &[&str]) -> Vec<String> {
        of.iter().map(|text| (*text).to_owned()).collect()
    }

    #[test]
    fn a_harness_of_version_zero_has_no_lower_class_and_one_of_version_two_has_two() {
        let none = StaleClasses::of(&[Rules::new(Source::OpenCode, 0)], texts(&["opencode/0"]));
        assert_eq!(none.classes, [StaleClass::NotDerived]);
        assert!(none.lower.is_empty());
        assert_eq!(none.current, ["opencode/0"]);

        let two = StaleClasses::of(
            &[Rules::new(Source::ClaudeCode, 2)],
            texts(&["claude-code/2"]),
        );
        assert_eq!(
            two.classes,
            [
                StaleClass::NotDerived,
                StaleClass::Lower("claude-code/0".to_owned()),
                StaleClass::Lower("claude-code/1".to_owned()),
            ]
        );
        assert_eq!(two.lower, ["claude-code/0", "claude-code/1"]);
        assert_eq!(two.current, ["claude-code/2"]);
    }

    #[test]
    fn the_lower_versions_of_every_harness_are_one_list_and_no_version_overflows() {
        let both = StaleClasses::of(
            &[
                Rules::new(Source::ClaudeCode, 2),
                Rules::new(Source::OpenCode, 1),
                Rules::new(Source::AntigravityCli, 0),
            ],
            texts(&["claude-code/2", "opencode/1", "antigravity-cli/0"]),
        );
        // The text holds the name of its harness: no text of the list is a row of
        // another harness's, nor one of the current versions.
        assert_eq!(both.lower, ["claude-code/0", "claude-code/1", "opencode/0"]);
        assert!(both.current.iter().all(|text| !both.lower.contains(text)));
        assert_eq!(both.classes.len(), 1 + both.lower.len());

        // The highest version there is has every lower one, and nothing is
        // subtracted from it.
        let top = StaleClasses::of(&[Rules::new(Source::ClaudeCode, u16::MAX)], Vec::new());
        assert_eq!(top.lower.len(), usize::from(u16::MAX));
        assert_eq!(top.lower.first().map(String::as_str), Some("claude-code/0"));
        assert_eq!(
            top.lower.last().map(String::as_str),
            Some("claude-code/65534")
        );
    }

    #[test]
    fn the_classes_of_this_build_are_the_versions_below_its_rules() {
        let behind = stale_classes();
        assert_eq!(behind.classes.first(), Some(&StaleClass::NotDerived));
        assert_eq!(behind.classes.len(), 1 + behind.lower.len());
        for text in &behind.lower {
            let rules: Rules = text.parse().unwrap();
            assert!(
                rules.version() < derive::rules(rules.source()).version(),
                "{text} is below the rules of its harness"
            );
        }
        assert_eq!(behind.current.len(), Source::ALL.len());
        for text in &behind.current {
            let rules: Rules = text.parse().unwrap();
            assert_eq!(rules, derive::rules(rules.source()));
            assert!(!behind.lower.contains(text));
        }
    }
}
