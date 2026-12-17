//! The tags of the PostgreSQL store: what a batch writes of its sessions, and
//! the derivation again of what is behind the rules of this binary
//! ([`PgStore::derive_again`]).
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
//!           ──> merged: a row of other rules ──> left as it is (and no version goes down)
//!                       no row ──> the batch's facts
//!                       a row of the binary's rules ──> its facts + the batch's
//!                       (facts that cannot be read: the batch's alone, a count behind)
//!           ──> SESSION_VALUES_ADD: the batch's values not there yet; the
//!               `subagent` rows really inserted are added to the row's count
//!           ──> SESSION_FACTS_WRITE (rules, folded, subagents, facts, single tags)
//!
//! derive_again(vault or every vault)
//!   stale_classes()  the classes behind: NotDerived, and Lower(r) for the text r of
//!                    each lower version of each harness; `$lower`, `$current`
//!   FILL             a derived row with no rules for each entry that has none
//!   entries:  for each class, from `after` = 0, page by page:
//!             STALE_ENTRIES_NOT_DERIVED / STALE_ENTRIES_LOWER, read in the order
//!             of the class's partial index ──> derive each on a blocking thread
//!             ──> ENTRY_TAGS_WRITE, guarded by `$lower`; `after` moves on
//!             the rows it really wrote are the count
//!   sessions: STALE_SESSIONS (no facts row, rules of a lower version, or the
//!             current rules and a count that is not session_heads')
//!             ──> for each, without the lock, in one repeatable-read snapshot:
//!                 SESSION_ALL / _AFTER page by page in index order ──> fold, values,
//!                 the highest arrival number read
//!             ──> then begin ──> lock of the vault
//!                 ──> SESSION_FACTS_WRITABLE: the facts row of a higher version or of
//!                     a rules text not known ──> rollback, SessionWrite::Left
//!                 ──> SESSION_ARRIVED_AFTER that number
//!                 ──> fold them in ──> SESSION_VALUES_CLEAR ──> SESSION_VALUES_ADD
//!                 ──> SESSION_FACTS_WRITE ──> commit, SessionWrite::Written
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
//!   versions in one row, and never lowers one.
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
//!   another writer raised between the read of the entry and the write stays. A
//!   row the guard left is not counted. The fold of a session reads the rules of
//!   its facts row right after it takes the lock of the vault, before it
//!   changes any row, and writes only a session with no facts row or one of a
//!   lower or the current version; a session it leaves is not counted, and is
//!   rolled back whole, so its value rows and its facts row are always of one
//!   version. This rests on the derived rows of `session_facts` and
//!   `session_tags` being written by the batch and by the fold alone, both under
//!   the lock of the vault, so the version read under the lock does not change
//!   before the write. The snapshot the fold reads before it takes the lock is
//!   wasted when the session is left, which does not touch correctness.
//! - An entry with no derived row is in no class. `FILL` runs first and gives
//!   each such entry (of the vault, when one is named) a derived row with no
//!   rules, which falls in `NotDerived`; a row another connection wrote first
//!   stays. Right after it every entry has a derived row, and a batch of a
//!   binary that knows the tags writes one with each entry, in the statement
//!   that stores the entry.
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
//!   entry's row writes the same tags.
//!
//! # Errors
//!
//! [`StoreError`], with the meanings the doc of [`PgStore`] gives. A stored
//! entry that is no domain value stops a derivation again with
//! [`StoreError::Corrupt`]; what was derived before it stays, and a run after
//! the repair goes on from what is still behind.

use std::collections::HashMap;

use sesslog_core::app::StoreError;
use sesslog_core::domain::{
    EntryId, IngestSeq, Position, Rules, SessionCursor, SessionFacts, SessionId, Source, TagName,
    Tags, VaultId,
};
use sesslog_core::infra::derive;
use sqlx::PgConnection;
use uuid::Uuid;

use super::lock::lock_vault;
use super::row::{
    EntryClues, EntryRow, FactsRow, StaleSessionRow, count_column, current_rules, cursor_binds,
    facts_json, facts_of, folded_column, store_error, tags_json, vault_uuid,
};
use super::sql::{
    ENTRY_TAGS_WRITE, FILL, SESSION_ALL, SESSION_ALL_AFTER, SESSION_ARRIVED_AFTER, SESSION_FACTS,
    SESSION_FACTS_WRITABLE, SESSION_FACTS_WRITE, SESSION_VALUES_ADD, SESSION_VALUES_CLEAR,
    STALE_ENTRIES_LOWER, STALE_ENTRIES_NOT_DERIVED, STALE_SESSIONS,
};
use super::{PgStore, blocking};

/// The rows a page of the derivation again reads.
const DERIVE_PAGE: i64 = 500;

/// A session, as the maps of this module key it.
type Key = (Source, SessionId);

/// What one run of [`PgStore::derive_again`] derived again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rederived {
    /// The derived rows of entries the run really wrote: a row the guard of the
    /// write left, because another writer had raised its version, is not
    /// counted.
    pub entries: u64,
    /// The sessions the run folded again from all their entries and wrote: a
    /// session it left as it was, because its facts row was of a version that is
    /// not behind, is not counted.
    pub sessions: u64,
}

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

/// What the fold of one session did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionWrite {
    /// The session's value rows and facts row were written.
    Written,
    /// The session was left as it was: its facts row is of a version that is not
    /// behind, so none of its rows was changed.
    Left,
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

/// The facts a batch writes for a session and the count of its sub-agent
/// streams before the batch, or `None` when the session's row is of other
/// rules than `current` and is left as it is.
///
/// No row: the batch's facts. A row of the current rules: its facts with the
/// batch's merged in. Facts of the current rules that cannot be read are no
/// ground to refuse a batch of originals: the batch's facts alone, whose count
/// is less than the session's, so the row is stale and `derive_again` folds it
/// again.
fn merged(
    stored: Option<FactsRow>,
    current: &str,
    batch: SessionFacts,
) -> Option<(SessionFacts, u64)> {
    let Some(row) = stored else {
        return Some((batch, 0));
    };
    if row.rules != current {
        return None;
    }
    let subagents = u64::try_from(row.subagents).map_or(0, |count| count);
    match facts_of(row.folded, &row.facts) {
        Ok(mut facts) => {
            facts.merge(batch);
            Some((facts, subagents))
        }
        Err(_) => Some((batch, subagents)),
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

/// Writes what a batch says of its sessions. It runs in the transaction of the
/// batch, under the lock of its vault, after the statement that stored the
/// entries.
pub(super) async fn merge_sessions(
    connection: &mut PgConnection,
    vault: VaultId,
    batch: HashMap<Key, (SessionFacts, Tags)>,
) -> Result<(), StoreError> {
    if batch.is_empty() {
        return Ok(());
    }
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
    for (key, (facts, values)) in batch {
        let text_key = (key.0.as_str().to_owned(), key.1.as_str().to_owned());
        let current = derive::rules(key.0).to_string();
        if let Some((merged, subagents)) = merged(stored.remove(&text_key), &current, facts) {
            written.push((key, merged, values, subagents));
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
    write_facts(connection, vault, rows).await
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

/// A session folded from some of its entries: its facts, its values, and the
/// highest arrival number folded.
#[derive(Default)]
struct Folded {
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

/// Folds a session from one repeatable-read snapshot, without the lock, page
/// by page in the order of its index.
async fn fold_snapshot(
    store: &PgStore,
    vault: VaultId,
    source: Source,
    session: &SessionId,
) -> Result<Folded, StoreError> {
    let mut tx = store.pool.begin().await.map_err(store_error)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
    let mut folded = Folded::default();
    let mut after: Option<SessionCursor> = None;
    loop {
        let rows = match &after {
            None => {
                sqlx::query_as::<_, EntryRow>(SESSION_ALL)
                    .bind(vault_uuid(vault))
                    .bind(source.as_str())
                    .bind(session.as_str())
                    .bind(DERIVE_PAGE)
                    .fetch_all(&mut *tx)
                    .await
            }
            Some(cursor) => {
                let cursor = cursor_binds(cursor);
                sqlx::query_as::<_, EntryRow>(SESSION_ALL_AFTER)
                    .bind(vault_uuid(vault))
                    .bind(source.as_str())
                    .bind(session.as_str())
                    .bind(cursor.stream)
                    .bind(cursor.seq)
                    .bind(cursor.ingest_seq)
                    .bind(DERIVE_PAGE)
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

/// Folds a session again: from a snapshot without the lock, then, under the
/// lock of its vault, from the entries that arrived after the snapshot; and
/// writes its derived value rows and its facts row with this binary's rules.
///
/// Right after it takes the lock it reads the rules of the session's facts row,
/// before any row is changed: a row of a higher version or of a rules text that
/// is in neither list of `behind` is left as it is, nothing is written, and the
/// transaction is rolled back ([`SessionWrite::Left`]). The value rows and the
/// facts row of a session it writes are of one version, written in one
/// transaction.
async fn fold_session_again(
    store: &PgStore,
    vault: VaultId,
    source: Source,
    session: SessionId,
    behind: &StaleClasses,
) -> Result<SessionWrite, StoreError> {
    let mut folded = fold_snapshot(store, vault, source, &session).await?;
    let mut tx = store.pool.begin().await.map_err(store_error)?;
    let locked = lock_vault(&mut tx, vault).await?;
    let (vault, connection) = locked.into_parts();
    if !facts_row_may_be_written(connection, vault, source, &session, behind).await? {
        tx.rollback().await.map_err(store_error)?;
        return Ok(SessionWrite::Left);
    }
    loop {
        let rows = sqlx::query_as::<_, EntryRow>(SESSION_ARRIVED_AFTER)
            .bind(vault_uuid(vault))
            .bind(source.as_str())
            .bind(session.as_str())
            .bind(folded.highest)
            .bind(DERIVE_PAGE)
            .fetch_all(&mut *connection)
            .await
            .map_err(store_error)?;
        if rows.is_empty() {
            break;
        }
        folded.page(rows).await?;
    }
    sqlx::query(SESSION_VALUES_CLEAR)
        .bind(vault_uuid(vault))
        .bind(source.as_str())
        .bind(session.as_str())
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
    let key = (source, session);
    add_values(
        &mut *connection,
        vault,
        std::iter::once((&key, &folded.values)),
    )
    .await?;
    let subagents = folded.values.values(&TagName::SUBAGENT).count();
    let mut rows = FactsRows::default();
    rows.push(
        &key,
        derive::rules(source).to_string(),
        &folded.facts,
        u64::try_from(subagents).map_or(u64::MAX, |count| count),
    );
    write_facts(connection, vault, rows).await?;
    tx.commit().await.map_err(store_error)?;
    Ok(SessionWrite::Written)
}

impl PgStore {
    /// Derives again what is behind the rules of this binary, in one vault or in
    /// every vault: the derived rows of entries that rules of a lower version
    /// made or that no rules have derived yet, and the sessions that have no
    /// facts row, whose facts row is of rules of a lower version, or whose facts
    /// row is of the current rules and folded another number of entries than the
    /// session holds. Tags of the origin `added` are not touched.
    ///
    /// What is behind is decided by the order of the versions of the rules, not
    /// by a difference: a derived row of a higher version, or of a rules text
    /// this binary does not know, is left as it is, of an entry and of a session
    /// alike, and a session is not folded again however far its count lags.
    /// First it gives each entry that has no derived row (of the vault, when one
    /// is named) one with no rules, so that it is derived like any other row no
    /// rules have derived yet. Then it reads, class by class, the rows behind
    /// through the partial index of the class, and writes each with a guard that
    /// leaves a row another writer has raised to a higher version meanwhile. It
    /// ends by folding again the sessions that are behind, with the same guard.
    ///
    /// The counts of [`Rederived`] are the derived rows of entries it really
    /// wrote and the sessions it really folded and wrote; a row or a session it
    /// left is not counted. The run has no limit and goes on until nothing is
    /// behind, and a stored entry that is no domain value stops it
    /// ([`StoreError::Corrupt`]), with what was written before it kept.
    ///
    /// It is what `sesslog-server admin derive` runs: after a deploy whose
    /// rules changed is complete, and once after the migration of the tags on a
    /// store that already held entries. Running it again when nothing is behind
    /// derives nothing. Each run pays one anti join of the entries against their
    /// derived rows, for the rows it places first. It may run while the service
    /// serves: a session is read without the lock of its vault, and a batch of
    /// the vault waits only while the entries that arrived meanwhile are folded
    /// in and the session's rows are written. It has no read timeout.
    ///
    /// # Errors
    ///
    /// [`StoreError`], as for the store's other operations.
    pub async fn derive_again(&self, vault: Option<VaultId>) -> Result<Rederived, StoreError> {
        let behind = stale_classes();
        self.place_missing_rows(vault).await?;
        let entries = self.derive_entries_again(vault, &behind).await?;
        let sessions = self.derive_sessions_again(vault, &behind).await?;
        Ok(Rederived { entries, sessions })
    }

    /// Gives each entry that has no derived row one with no rules ([`FILL`]).
    async fn place_missing_rows(&self, vault: Option<VaultId>) -> Result<(), StoreError> {
        sqlx::query(FILL)
            .persistent(false)
            .bind(vault.map(vault_uuid))
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    /// A page of the entries of one class that are behind, after `after`.
    async fn entries_behind(
        &self,
        vault: Option<Uuid>,
        class: &StaleClass,
        after: i64,
    ) -> Result<Vec<EntryRow>, StoreError> {
        let query = match class {
            StaleClass::NotDerived => sqlx::query_as::<_, EntryRow>(STALE_ENTRIES_NOT_DERIVED)
                .persistent(false)
                .bind(vault)
                .bind(after)
                .bind(DERIVE_PAGE),
            StaleClass::Lower(rules) => sqlx::query_as::<_, EntryRow>(STALE_ENTRIES_LOWER)
                .persistent(false)
                .bind(vault)
                .bind(after)
                .bind(DERIVE_PAGE)
                .bind(rules.as_str()),
        };
        query.fetch_all(&self.pool).await.map_err(store_error)
    }

    async fn derive_entries_again(
        &self,
        vault: Option<VaultId>,
        behind: &StaleClasses,
    ) -> Result<u64, StoreError> {
        let vault = vault.map(vault_uuid);
        let mut written = 0_u64;
        for class in &behind.classes {
            let mut after = 0_i64;
            loop {
                let rows = self.entries_behind(vault, class, after).await?;
                if rows.is_empty() {
                    break;
                }
                let page = blocking(move || derive_rows(rows)).await?;
                after = page.last;
                let done = sqlx::query(ENTRY_TAGS_WRITE)
                    .bind(page.seqs)
                    .bind(page.rules)
                    .bind(page.tags)
                    .bind(behind.lower.clone())
                    .execute(&self.pool)
                    .await
                    .map_err(store_error)?;
                written = written.saturating_add(done.rows_affected());
            }
        }
        Ok(written)
    }

    async fn derive_sessions_again(
        &self,
        vault: Option<VaultId>,
        behind: &StaleClasses,
    ) -> Result<u64, StoreError> {
        let stale = sqlx::query_as::<_, StaleSessionRow>(STALE_SESSIONS)
            .persistent(false)
            .bind(vault.map(vault_uuid))
            .bind(behind.lower.clone())
            .bind(behind.current.clone())
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        let mut written = 0_u64;
        for row in stale {
            let (vault, source, session) = row.into_parts()?;
            let outcome = fold_session_again(self, vault, source, session, behind).await?;
            if outcome == SessionWrite::Written {
                written = written.saturating_add(1);
            }
        }
        Ok(written)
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
    fn a_batch_merges_into_a_row_of_the_current_rules_and_leaves_one_of_other_rules() {
        let one = one_entry(1, "main");
        let two = one_entry(2, "subagent:a");

        // A row of other rules is left as it is: no facts are written, so its
        // count falls behind the session's and it stays stale.
        assert_eq!(
            merged(
                Some(facts_row(
                    "claude-code/0",
                    folded_column(&one),
                    &facts_json(&one)
                )),
                "claude-code/1",
                two.clone(),
            ),
            None
        );

        // A row of the current rules takes the batch's facts.
        let (facts, before) = merged(
            Some(facts_row(
                "claude-code/1",
                folded_column(&one),
                &facts_json(&one),
            )),
            "claude-code/1",
            two.clone(),
        )
        .unwrap();
        let mut expected = one.clone();
        expected.merge(two.clone());
        assert_eq!(facts, expected);
        assert_eq!(facts.entries(), 2);
        assert_eq!(before, 1, "the row's count of sub-agent streams");

        // No row: the batch's facts. A row that cannot be read: the batch's
        // facts alone, a count behind the session's.
        assert_eq!(
            merged(None, "claude-code/1", two.clone()),
            Some((two.clone(), 0))
        );
        assert_eq!(
            merged(
                Some(facts_row("claude-code/1", 7, "not json")),
                "claude-code/1",
                two.clone()
            ),
            Some((two, 1))
        );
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
