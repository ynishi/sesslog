//! The tags of the PostgreSQL store: what a batch writes of its sessions, and
//! the derivation again of what other rules made ([`PgStore::derive_again`]).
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
//!           ──> merged: a row of other rules ──> left as it is (it stays stale)
//!                       no row ──> the batch's facts
//!                       a row of the binary's rules ──> its facts + the batch's
//!                       (facts that cannot be read: the batch's alone, a count behind)
//!           ──> SESSION_VALUES_ADD: the batch's values not there yet; the
//!               `subagent` rows really inserted are added to the row's count
//!           ──> SESSION_FACTS_WRITE (rules, folded, subagents, facts, single tags)
//!
//! derive_again(vault or every vault)
//!   entries:  STALE_ENTRIES page by page ──> derive each on a blocking thread
//!             ──> ENTRY_TAGS_WRITE
//!   sessions: STALE_SESSIONS (no facts row, other rules, or a count that is not
//!             session_heads')
//!             ──> for each, without the lock, in one repeatable-read snapshot:
//!                 SESSION_ALL / _AFTER page by page in index order ──> fold, values,
//!                 the highest arrival number read
//!             ──> then begin ──> lock of the vault ──> SESSION_ARRIVED_AFTER that number
//!                 ──> fold them in ──> SESSION_VALUES_CLEAR ──> SESSION_VALUES_ADD
//!                 ──> SESSION_FACTS_WRITE ──> commit
//! ```
//!
//! # Invariants
//!
//! - A batch reads and writes, of a session, one bounded facts row and its own
//!   share of the values: never the session's history.
//! - A facts row is current when its rules are the binary's and it folded as
//!   many entries as `session_heads` counts. A batch leaves a row of other rules
//!   as it is, so its count falls behind and it stays stale; it never mixes two
//!   versions in one row.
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
//! the repair goes on from what is still stale.

use std::collections::HashMap;

use sesslog_core::app::StoreError;
use sesslog_core::domain::{
    EntryId, IngestSeq, Position, SessionCursor, SessionFacts, SessionId, Source, TagName, Tags,
    VaultId,
};
use sesslog_core::infra::derive;
use sqlx::PgConnection;

use super::lock::lock_vault;
use super::row::{
    EntryClues, EntryRow, FactsRow, StaleSessionRow, count_column, current_rules, cursor_binds,
    facts_json, facts_of, folded_column, store_error, tags_json, vault_uuid,
};
use super::sql::{
    ENTRY_TAGS_WRITE, SESSION_ALL, SESSION_ALL_AFTER, SESSION_ARRIVED_AFTER, SESSION_FACTS,
    SESSION_FACTS_WRITE, SESSION_VALUES_ADD, SESSION_VALUES_CLEAR, STALE_ENTRIES, STALE_SESSIONS,
};
use super::{PgStore, blocking};

/// The rows a page of the derivation again reads.
const DERIVE_PAGE: i64 = 500;

/// A session, as the maps of this module key it.
type Key = (Source, SessionId);

/// What one run of [`PgStore::derive_again`] derived again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rederived {
    /// The entries whose derived tags were written again.
    pub entries: u64,
    /// The sessions folded again from all their entries.
    pub sessions: u64,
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

/// Folds a session again: from a snapshot without the lock, then, under the
/// lock of its vault, from the entries that arrived after the snapshot; and
/// writes its derived value rows and its facts row with this binary's rules.
async fn fold_session_again(
    store: &PgStore,
    vault: VaultId,
    source: Source,
    session: SessionId,
) -> Result<(), StoreError> {
    let mut folded = fold_snapshot(store, vault, source, &session).await?;
    let mut tx = store.pool.begin().await.map_err(store_error)?;
    let locked = lock_vault(&mut tx, vault).await?;
    let (vault, connection) = locked.into_parts();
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
    tx.commit().await.map_err(store_error)
}

impl PgStore {
    /// Derives again what other rules than this binary's made, in one vault or
    /// in every vault: the tags of every entry whose derived row is missing or
    /// names other rules, and the tags of every session whose facts row is
    /// missing, names other rules, or folded another number of entries than the
    /// session holds. Tags of the origin `added` are not touched.
    ///
    /// It is what `sesslog-server admin derive` runs: after a deploy whose
    /// rules changed is complete, and once after the migration of the tags on a
    /// store that already held entries. Running it again when nothing is stale
    /// derives nothing. It may run while the service serves: a session is read
    /// without the lock of its vault, and a batch of the vault waits only while
    /// the entries that arrived meanwhile are folded in and the session's rows
    /// are written. It has no read timeout.
    ///
    /// # Errors
    ///
    /// [`StoreError`], as for the store's other operations.
    pub async fn derive_again(&self, vault: Option<VaultId>) -> Result<Rederived, StoreError> {
        let entries = self.derive_entries_again(vault).await?;
        let sessions = self.derive_sessions_again(vault).await?;
        Ok(Rederived { entries, sessions })
    }

    async fn derive_entries_again(&self, vault: Option<VaultId>) -> Result<u64, StoreError> {
        let (sources, rules) = current_rules();
        let vault = vault.map(vault_uuid);
        let mut after = 0_i64;
        let mut count = 0_u64;
        loop {
            let rows = sqlx::query_as::<_, EntryRow>(STALE_ENTRIES)
                .persistent(false)
                .bind(vault)
                .bind(after)
                .bind(sources.clone())
                .bind(rules.clone())
                .bind(DERIVE_PAGE)
                .fetch_all(&self.pool)
                .await
                .map_err(store_error)?;
            if rows.is_empty() {
                return Ok(count);
            }
            let page = blocking(move || derive_rows(rows)).await?;
            after = page.last;
            count = count.saturating_add(u64::try_from(page.seqs.len()).map_or(u64::MAX, |n| n));
            sqlx::query(ENTRY_TAGS_WRITE)
                .bind(page.seqs)
                .bind(page.rules)
                .bind(page.tags)
                .execute(&self.pool)
                .await
                .map_err(store_error)?;
        }
    }

    async fn derive_sessions_again(&self, vault: Option<VaultId>) -> Result<u64, StoreError> {
        let (sources, rules) = current_rules();
        let stale = sqlx::query_as::<_, StaleSessionRow>(STALE_SESSIONS)
            .persistent(false)
            .bind(vault.map(vault_uuid))
            .bind(sources)
            .bind(rules)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        let mut count = 0_u64;
        for row in stale {
            let (vault, source, session) = row.into_parts()?;
            fold_session_again(self, vault, source, session).await?;
            count = count.saturating_add(1);
        }
        Ok(count)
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
}
