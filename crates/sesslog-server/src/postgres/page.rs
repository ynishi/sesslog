//! The checks a page of rows passes before it is a page.
//!
//! The statements of the store push the rules of the core down to the database,
//! so that it reads through an index: the order of a session scan, the window on
//! the effective time, the filter of a search. A pushed rule is not trusted.
//! Every row a statement returns is checked against the core's own rule before a
//! page is built, so a statement that drifts from the core shows on the first
//! row it gets wrong.
//!
//! The split is this. For the rows a statement returns, the core decides, and a
//! wrong row is refused. Which rows a statement leaves out is decided by the
//! SQL alone, and only the cases of the contract suite guard it.
//!
//! The text and the tags of a search are the rules the page does not check. A
//! row of an entry carries no tag, so whether its tags and its session's pass
//! the query's tag filters is the statement's alone, guarded by the contract
//! suite. The port's rule of the text
//! is that the entry's search text (`Raw::search_text`: the lossy reading with
//! the NUL characters removed) contains the search text, ASCII letters compared
//! without regard to case. The store searches that text, so a match across a
//! removed NUL happens here as it does in the core. How the case of a letter
//! outside ASCII is treated the port leaves to the store: `ILIKE` folds it by the
//! database's character type, so it may return an entry (a search for `é` that
//! finds `É`) that an exact comparison would not. That entry is a hit of the
//! database and no fault. The filter of a search, the order and the cursor are
//! checked.
//!
//! # Flow
//!
//! ```text
//! rows of a statement ──> every row: of the vault asked for? ──> row::EntryRow::into_stored
//!                                                                    │ Corrupt on a bad value
//!                                                                    ▼
//!   session scan: SessionScan::matches, cursor above the one before (or `after`)
//!   range scan:   RangeFilter::matches, cursor above the one before (or `after`)
//!   search:       SearchFilter::matches, ingest sequence below the one before (or `before`)
//!   by time:      SearchFilter::matches, time cursor below the one before (or `before`)
//!   get_by_id:    the identifier asked for
//!                                                                    │ Backend on a broken rule
//!                                                                    ▼
//!                                   Page::from_overfetch (limit + 1 rows) / the entry
//! ```
//!
//! # Errors
//!
//! A row that breaks a rule is refused as [`StoreError::Backend`] that names the
//! rule, the way the plan of a batch refuses an answer that breaks the port. It
//! means a statement of the store disagrees with the core, or the database
//! returned what it was not asked for: report it, do not retry. A value that is
//! no domain value is [`StoreError::Corrupt`], as the mapper says.
//!
//! The checks stay in this crate. A checked constructor of `Page` in the core
//! would serve every store, and is a change of the port, not of this store.

use std::num::NonZeroU32;

use sesslog_core::app::{Page, RangeFilter, SearchQuery, SessionScan, StoreError, StoredEntry};
use sesslog_core::domain::{
    EntryId, IngestSeq, RangeCursor, SearchCursor, SessionCursor, TimeCursor, VaultId,
};

use super::row::{EntryRow, HeadRow, fault};
use crate::sessions::{SessionHeadCursor, SessionHeadPage};

/// Checks that a row is of the vault asked for: the isolation rule of the
/// port. It runs on the row before the mapper turns it into an entry, because a
/// stored entry has no vault.
pub(super) fn checked_vault(vault: VaultId, row: &EntryRow) -> Result<(), StoreError> {
    let found = row.vault();
    if found == vault {
        Ok(())
    } else {
        Err(fault(format!(
            "a statement returned a row of the vault {found}, not of the vault asked for, {vault}"
        )))
    }
}

/// The entry of a `get_by_id`: the row's entry, when the row is of the vault
/// and has the identifier asked for.
pub(super) fn checked_entry(
    vault: VaultId,
    entry_id: EntryId,
    row: Option<EntryRow>,
) -> Result<Option<StoredEntry>, StoreError> {
    let Some(row) = row else {
        return Ok(None);
    };
    checked_vault(vault, &row)?;
    let entry = row.into_stored()?;
    if entry.entry().entry_id() == entry_id {
        Ok(Some(entry))
    } else {
        Err(fault(format!(
            "a statement returned the entry {:?} for the identifier {entry_id:?}",
            entry.entry().entry_id()
        )))
    }
}

/// The page of a session scan: the rows, each of the vault, in the scan, and in
/// session order above the one before it (the first above `after`), with at
/// most `limit + 1` of them.
pub(super) fn checked_session_page(
    vault: VaultId,
    scan: &SessionScan,
    after: Option<&SessionCursor>,
    limit: NonZeroU32,
    rows: Vec<EntryRow>,
) -> Result<Page<SessionCursor>, StoreError> {
    let mut entries = Vec::with_capacity(rows.len());
    let mut previous: Option<SessionCursor> = None;
    for row in rows {
        checked_vault(vault, &row)?;
        let entry = row.into_stored()?;
        let id = entry.entry().entry_id();
        if !scan.matches(entry.entry()) {
            return Err(fault(format!(
                "a session scan returned the entry {id:?}, which SessionScan::matches refuses"
            )));
        }
        let cursor = entry.session_cursor();
        if after.is_some_and(|after| cursor <= *after) {
            return Err(fault(format!(
                "a session scan returned the entry {id:?} at or below the cursor it was given"
            )));
        }
        if previous
            .as_ref()
            .is_some_and(|previous| cursor <= *previous)
        {
            return Err(fault(format!(
                "a session scan returned the entry {id:?} out of session order"
            )));
        }
        previous = Some(cursor);
        entries.push(entry);
    }
    Ok(Page::from_overfetch(entries, limit))
}

/// The page of a range scan: the rows, each of the vault, in the filter, and in
/// arrival order above the one before it (the first above `after`), with at
/// most `limit + 1` of them.
pub(super) fn checked_range_page(
    vault: VaultId,
    filter: &RangeFilter,
    after: Option<RangeCursor>,
    limit: NonZeroU32,
    rows: Vec<EntryRow>,
) -> Result<Page<RangeCursor>, StoreError> {
    let mut entries = Vec::with_capacity(rows.len());
    let mut previous: Option<RangeCursor> = None;
    for row in rows {
        checked_vault(vault, &row)?;
        let entry = row.into_stored()?;
        let id = entry.entry().entry_id();
        if !filter.matches(entry.entry()) {
            return Err(fault(format!(
                "a range scan returned the entry {id:?}, which RangeFilter::matches refuses"
            )));
        }
        let cursor = entry.range_cursor();
        if after.is_some_and(|after| cursor <= after) {
            return Err(fault(format!(
                "a range scan returned the entry {id:?} at or below the cursor it was given"
            )));
        }
        if previous.is_some_and(|previous| cursor <= previous) {
            return Err(fault(format!(
                "a range scan returned the entry {id:?} out of arrival order"
            )));
        }
        previous = Some(cursor);
        entries.push(entry);
    }
    Ok(Page::from_overfetch(entries, limit))
}

/// The page of a search: the rows, each of the vault, passing the filter of the
/// query, and newest first, each below the one before it (the first below
/// `before`), with at most `limit + 1` of them. The text is not checked: see the
/// module doc.
pub(super) fn checked_search_page(
    vault: VaultId,
    query: &SearchQuery,
    before: Option<SearchCursor>,
    limit: NonZeroU32,
    rows: Vec<EntryRow>,
) -> Result<Page<SearchCursor>, StoreError> {
    let mut entries = Vec::with_capacity(rows.len());
    let mut previous: Option<SearchCursor> = None;
    for row in rows {
        checked_vault(vault, &row)?;
        let entry = row.into_stored()?;
        let id = entry.entry().entry_id();
        if !query.filter().matches(entry.entry()) {
            return Err(fault(format!(
                "a search returned the entry {id:?}, which SearchFilter::matches refuses"
            )));
        }
        let cursor = entry.search_cursor();
        if before.is_some_and(|before| cursor >= before) {
            return Err(fault(format!(
                "a search returned the entry {id:?} at or above the cursor it was given"
            )));
        }
        if previous.is_some_and(|previous| cursor >= previous) {
            return Err(fault(format!(
                "a search returned the entry {id:?} out of newest-first order"
            )));
        }
        previous = Some(cursor);
        entries.push(entry);
    }
    Ok(Page::from_overfetch(entries, limit))
}

/// The page of a search by time: the rows, each of the vault, passing the
/// filter of the query, and newest first by time, each placed below the one
/// before it (the first below `before`), with at most `limit + 1` of them. The
/// text and the tags are not checked: see the module doc.
pub(super) fn checked_time_page(
    vault: VaultId,
    query: &SearchQuery,
    before: Option<TimeCursor>,
    limit: NonZeroU32,
    rows: Vec<EntryRow>,
) -> Result<Page<TimeCursor>, StoreError> {
    let mut entries = Vec::with_capacity(rows.len());
    let mut previous: Option<TimeCursor> = None;
    for row in rows {
        checked_vault(vault, &row)?;
        let entry = row.into_stored()?;
        let id = entry.entry().entry_id();
        if !query.filter().matches(entry.entry()) {
            return Err(fault(format!(
                "a search by time returned the entry {id:?}, which SearchFilter::matches refuses"
            )));
        }
        let cursor = entry.time_cursor();
        if before.is_some_and(|before| cursor >= before) {
            return Err(fault(format!(
                "a search by time returned the entry {id:?} at or above the cursor it was given"
            )));
        }
        if previous.is_some_and(|previous| cursor >= previous) {
            return Err(fault(format!(
                "a search by time returned the entry {id:?} out of newest-first order"
            )));
        }
        previous = Some(cursor);
        entries.push(entry);
    }
    Ok(Page::from_overfetch(entries, limit))
}

/// The page of the session list: the rows, each of the vault, with
/// `last_ingest_seq` strictly falling and below `before` when one is given, at
/// most `limit + 1` of them.
pub(super) fn checked_heads_page(
    vault: VaultId,
    before: Option<SessionHeadCursor>,
    limit: NonZeroU32,
    rows: Vec<HeadRow>,
) -> Result<SessionHeadPage, StoreError> {
    let mut heads = Vec::with_capacity(rows.len());
    let mut previous: Option<IngestSeq> = None;
    for row in rows {
        let found = row.vault();
        if found != vault {
            return Err(fault(format!(
                "a statement returned a session head of the vault {found}, not of the vault asked for, {vault}"
            )));
        }
        let head = row.into_head()?;
        let at = head.last_ingest_seq;
        if before.is_some_and(|before| at >= before.ingest_seq()) {
            return Err(fault(format!(
                "the session list returned the session at {at:?}, at or above the cursor it was given"
            )));
        }
        if previous.is_some_and(|previous| at >= previous) {
            return Err(fault(format!(
                "the session list returned the session at {at:?} out of order"
            )));
        }
        previous = Some(at);
        heads.push(head);
    }
    Ok(SessionHeadPage::from_overfetch(heads, limit))
}

#[cfg(test)]
mod tests {
    use sesslog_core::app::{SearchFilter, SearchText};
    use sesslog_core::domain::{
        Entry, EntryParts, Host, Profile, Raw, SchemaVersion, Sequence, SessionId, SlotId, Source,
        StreamId, Timestamp,
    };

    use super::*;
    use crate::sessions::SessionHead;

    const VAULT: VaultId = VaultId::from_array([9; VaultId::LEN]);
    const OTHER_VAULT: VaultId = VaultId::from_array([8; VaultId::LEN]);

    fn limit(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Where an entry sits: its source, session and stream (a number each), its
    /// sequence, the times it has, the host, and the ingest sequence the store
    /// gave it. The slot is the ingest sequence, so every entry has an identifier
    /// of its own.
    struct At {
        source: Source,
        session: u8,
        stream: u8,
        seq: i64,
        event: Option<i64>,
        observed: i64,
        host: &'static str,
        ingest: i64,
    }

    impl At {
        /// An entry of claude-code in session 1 and stream 1, on host `h1`.
        fn new(seq: i64, ingest: i64) -> Self {
            Self {
                source: Source::ClaudeCode,
                session: 1,
                stream: 1,
                seq,
                event: None,
                observed: 0,
                host: "h1",
                ingest,
            }
        }

        fn stored(&self) -> StoredEntry {
            let entry = Entry::new(EntryParts {
                schema_version: SchemaVersion::V1,
                source: self.source,
                source_version: None,
                host: Host::new(self.host).unwrap(),
                profile: None,
                session: SessionId::new(format!("session-{}", self.session)).unwrap(),
                parent_session: None,
                stream: StreamId::new(format!("stream-{}", self.stream)).unwrap(),
                slot: SlotId::new(format!("slot-{}", self.ingest)).unwrap(),
                seq: Sequence::new(self.seq),
                workspace_hint: None,
                source_updated_at: None,
                event_time: self.event.map(time),
                observed_at: time(self.observed),
                raw: Raw::new(b"a line".to_vec()).unwrap(),
            });
            StoredEntry::new(entry, IngestSeq::new(self.ingest).unwrap(), time(0))
        }

        fn row(&self) -> EntryRow {
            EntryRow::of(VAULT, &self.stored())
        }
    }

    fn scan(stream: Option<u8>) -> SessionScan {
        SessionScan {
            source: Source::ClaudeCode,
            session: SessionId::new("session-1").unwrap(),
            stream: stream.map(|stream| StreamId::new(format!("stream-{stream}")).unwrap()),
        }
    }

    fn session_after(entry: &At) -> SessionCursor {
        entry.stored().session_cursor()
    }

    fn range_after(entry: &At) -> RangeCursor {
        entry.stored().range_cursor()
    }

    fn search_cursor(entry: &At) -> SearchCursor {
        entry.stored().search_cursor()
    }

    fn session_page(
        after: Option<&SessionCursor>,
        rows: Vec<EntryRow>,
    ) -> Result<Page<SessionCursor>, StoreError> {
        checked_session_page(VAULT, &scan(None), after, limit(2), rows)
    }

    fn range_page(
        filter: &RangeFilter,
        after: Option<RangeCursor>,
        rows: Vec<EntryRow>,
    ) -> Result<Page<RangeCursor>, StoreError> {
        checked_range_page(VAULT, filter, after, limit(2), rows)
    }

    fn search_page(
        query: &SearchQuery,
        before: Option<SearchCursor>,
        rows: Vec<EntryRow>,
    ) -> Result<Page<SearchCursor>, StoreError> {
        checked_search_page(VAULT, query, before, limit(2), rows)
    }

    fn query_on(host: Option<&str>) -> SearchQuery {
        let filter = SearchFilter::new(
            None,
            host.map(|host| Host::new(host).unwrap()),
            None::<Profile>,
            None,
            None,
            None,
        )
        .unwrap();
        SearchQuery::new(SearchText::new("line").unwrap(), filter)
    }

    fn refused(result: Result<impl std::fmt::Debug, StoreError>, words: &str) {
        match result {
            Err(StoreError::Backend(cause)) => assert!(
                cause.to_string().contains(words),
                "{cause} does not say {words:?}"
            ),
            other => panic!("expected a backend fault about {words:?}, got {other:?}"),
        }
    }

    #[test]
    fn a_session_scan_in_order_makes_a_page() {
        let rows = vec![
            At::new(1, 1).row(),
            At::new(2, 2).row(),
            At {
                stream: 2,
                ..At::new(0, 3)
            }
            .row(),
        ];
        let page = session_page(None, rows).unwrap();
        assert_eq!(page.entries().len(), 2);
        assert_eq!(page.next(), Some(session_after(&At::new(2, 2))));
    }

    #[test]
    fn a_session_scan_refuses_a_row_of_another_vault() {
        let foreign = EntryRow::of(OTHER_VAULT, &At::new(1, 1).stored());
        refused(session_page(None, vec![foreign]), "vault");
    }

    #[test]
    fn a_session_scan_refuses_rows_out_of_order() {
        let rows = vec![At::new(2, 2).row(), At::new(1, 1).row()];
        refused(session_page(None, rows), "order");
        // The same sequence in two rows is ordered by the ingest sequence.
        let rows = vec![At::new(1, 2).row(), At::new(1, 1).row()];
        refused(session_page(None, rows), "order");
    }

    #[test]
    fn a_session_scan_refuses_a_row_at_or_below_the_cursor() {
        let after = session_after(&At::new(2, 2));
        refused(
            session_page(Some(&after), vec![At::new(2, 2).row()]),
            "cursor",
        );
        refused(
            session_page(Some(&after), vec![At::new(1, 1).row()]),
            "cursor",
        );
        assert!(session_page(Some(&after), vec![At::new(3, 3).row()]).is_ok());
    }

    #[test]
    fn a_session_scan_refuses_a_row_outside_the_scan() {
        let other_session = At {
            session: 2,
            ..At::new(1, 1)
        };
        refused(session_page(None, vec![other_session.row()]), "SessionScan");
        let other_source = At {
            source: Source::OpenCode,
            ..At::new(1, 1)
        };
        refused(session_page(None, vec![other_source.row()]), "SessionScan");
        let other_stream = At {
            stream: 2,
            ..At::new(1, 1)
        };
        refused(
            checked_session_page(
                VAULT,
                &scan(Some(1)),
                None,
                limit(2),
                vec![other_stream.row()],
            ),
            "SessionScan",
        );
    }

    #[test]
    fn a_range_scan_in_order_makes_a_page() {
        let rows = vec![
            At::new(0, 1).row(),
            At::new(0, 2).row(),
            At::new(0, 3).row(),
        ];
        let page = range_page(&RangeFilter::default(), None, rows).unwrap();
        assert_eq!(page.entries().len(), 2);
        assert_eq!(page.next(), Some(range_after(&At::new(0, 2))));
    }

    #[test]
    fn a_range_scan_refuses_a_row_of_another_vault() {
        let foreign = EntryRow::of(OTHER_VAULT, &At::new(0, 1).stored());
        refused(
            range_page(&RangeFilter::default(), None, vec![foreign]),
            "vault",
        );
    }

    #[test]
    fn a_range_scan_refuses_rows_out_of_order_or_at_or_below_the_cursor() {
        let filter = RangeFilter::default();
        let rows = vec![At::new(0, 2).row(), At::new(0, 1).row()];
        refused(range_page(&filter, None, rows), "order");
        let after = Some(range_after(&At::new(0, 2)));
        refused(
            range_page(&filter, after, vec![At::new(0, 2).row()]),
            "cursor",
        );
        refused(
            range_page(&filter, after, vec![At::new(0, 1).row()]),
            "cursor",
        );
        assert!(range_page(&filter, after, vec![At::new(0, 3).row()]).is_ok());
    }

    #[test]
    fn a_range_scan_refuses_a_row_outside_the_filter() {
        let window =
            RangeFilter::new(Some(Source::ClaudeCode), Some(time(100)), Some(time(200))).unwrap();
        let inside = At {
            event: Some(150),
            ..At::new(0, 1)
        };
        assert!(range_page(&window, None, vec![inside.row()]).is_ok());
        // The effective time is the event time when there is one, else the
        // observed time.
        let before = At {
            event: Some(99),
            observed: 150,
            ..At::new(0, 1)
        };
        refused(range_page(&window, None, vec![before.row()]), "RangeFilter");
        let at_until = At {
            observed: 200,
            ..At::new(0, 1)
        };
        refused(
            range_page(&window, None, vec![at_until.row()]),
            "RangeFilter",
        );
        let other_source = At {
            source: Source::OpenCode,
            event: Some(150),
            ..At::new(0, 1)
        };
        refused(
            range_page(&window, None, vec![other_source.row()]),
            "RangeFilter",
        );
    }

    #[test]
    fn a_search_falling_below_the_cursor_makes_a_page() {
        let rows = vec![
            At::new(0, 9).row(),
            At::new(0, 7).row(),
            At::new(0, 5).row(),
        ];
        let before = Some(search_cursor(&At::new(0, 10)));
        let page = search_page(&query_on(None), before, rows).unwrap();
        assert_eq!(page.entries().len(), 2);
        assert_eq!(page.next(), Some(search_cursor(&At::new(0, 7))));
    }

    #[test]
    fn a_search_refuses_a_row_of_another_vault_out_of_order_or_not_below_the_cursor() {
        let query = query_on(None);
        let foreign = EntryRow::of(OTHER_VAULT, &At::new(0, 1).stored());
        refused(search_page(&query, None, vec![foreign]), "vault");
        let rows = vec![At::new(0, 5).row(), At::new(0, 7).row()];
        refused(search_page(&query, None, rows), "order");
        let rows = vec![At::new(0, 5).row(), At::new(0, 5).row()];
        refused(search_page(&query, None, rows), "order");
        let before = Some(search_cursor(&At::new(0, 5)));
        refused(
            search_page(&query, before, vec![At::new(0, 5).row()]),
            "cursor",
        );
        refused(
            search_page(&query, before, vec![At::new(0, 6).row()]),
            "cursor",
        );
        assert!(search_page(&query, before, vec![At::new(0, 4).row()]).is_ok());
    }

    #[test]
    fn a_search_refuses_a_row_outside_the_filter_and_reads_no_text() {
        let on_h2 = query_on(Some("h2"));
        refused(
            search_page(&on_h2, None, vec![At::new(0, 1).row()]),
            "SearchFilter",
        );
        let on_h1 = query_on(Some("h1"));
        assert!(search_page(&on_h1, None, vec![At::new(0, 1).row()]).is_ok());
        // The text is the database's to match: a row whose text does not hold
        // the search text passes, which is what `ILIKE` may return beyond the
        // core's rule.
        let other_text =
            SearchQuery::new(SearchText::new("absent").unwrap(), SearchFilter::default());
        assert!(search_page(&other_text, None, vec![At::new(0, 1).row()]).is_ok());
    }

    #[test]
    fn get_by_id_refuses_a_row_of_another_vault_or_another_identifier() {
        let entry = At::new(0, 1).stored();
        let id = entry.entry().entry_id();
        assert_eq!(checked_entry(VAULT, id, None).unwrap(), None);
        assert_eq!(
            checked_entry(VAULT, id, Some(EntryRow::of(VAULT, &entry))).unwrap(),
            Some(entry.clone())
        );
        refused(
            checked_entry(VAULT, id, Some(EntryRow::of(OTHER_VAULT, &entry))),
            "vault",
        );
        let asked_for = EntryId::from_array([2; EntryId::LEN]);
        refused(
            checked_entry(VAULT, asked_for, Some(EntryRow::of(VAULT, &entry))),
            "identifier",
        );
    }

    fn head_at(last_ingest_seq: i64) -> SessionHead {
        SessionHead {
            source: Source::ClaudeCode,
            session: SessionId::new("session-1").unwrap(),
            host: Host::new("h1").unwrap(),
            profile: None,
            first_event_time: None,
            last_event_time: None,
            first_ingested_at: time(0),
            last_ingested_at: time(0),
            entry_count: 1,
            raw_bytes_total: 0,
            last_ingest_seq: IngestSeq::new(last_ingest_seq).unwrap(),
            tags: sesslog_core::domain::Tags::new(),
            tags_omitted: 0,
        }
    }

    #[test]
    fn a_search_by_time_falls_by_time_then_arrival_and_stays_below_the_cursor() {
        let query = query_on(None);
        let at = |event: i64, ingest: i64| At {
            event: Some(event),
            ..At::new(0, ingest)
        };
        // Time 30 (arrived 1), time 20 (arrived 5), time 20 (arrived 3).
        let rows = vec![at(30, 1).row(), at(20, 5).row(), at(20, 3).row()];
        let page = checked_time_page(VAULT, &query, None, limit(2), rows).unwrap();
        assert_eq!(page.entries().len(), 2);
        assert_eq!(page.next(), Some(at(20, 5).stored().time_cursor()));

        // Rising time, or a tie broken the wrong way, is out of order.
        refused(
            checked_time_page(
                VAULT,
                &query,
                None,
                limit(2),
                vec![at(20, 1).row(), at(30, 2).row()],
            ),
            "order",
        );
        refused(
            checked_time_page(
                VAULT,
                &query,
                None,
                limit(2),
                vec![at(20, 3).row(), at(20, 5).row()],
            ),
            "order",
        );
        // At or above the cursor.
        let before = Some(at(20, 3).stored().time_cursor());
        refused(
            checked_time_page(VAULT, &query, before, limit(2), vec![at(20, 3).row()]),
            "cursor",
        );
        refused(
            checked_time_page(VAULT, &query, before, limit(2), vec![at(25, 1).row()]),
            "cursor",
        );
        assert!(checked_time_page(VAULT, &query, before, limit(2), vec![at(20, 2).row()]).is_ok());
        // Another vault, and a row outside the filter.
        let foreign = EntryRow::of(OTHER_VAULT, &at(1, 1).stored());
        refused(
            checked_time_page(VAULT, &query, None, limit(2), vec![foreign]),
            "vault",
        );
        refused(
            checked_time_page(
                VAULT,
                &query_on(Some("h2")),
                None,
                limit(2),
                vec![at(1, 1).row()],
            ),
            "SearchFilter",
        );
    }

    fn head_row(vault: VaultId, last_ingest_seq: i64) -> HeadRow {
        HeadRow::of(vault, &head_at(last_ingest_seq))
    }

    fn cursor_at(before: i64) -> SessionHeadCursor {
        SessionHeadCursor::new(IngestSeq::new(before).unwrap())
    }

    #[test]
    fn a_session_list_falling_below_the_cursor_makes_a_page() {
        let rows = vec![head_row(VAULT, 8), head_row(VAULT, 5), head_row(VAULT, 2)];
        let page = checked_heads_page(VAULT, Some(cursor_at(9)), limit(2), rows).unwrap();
        assert_eq!(page.heads().len(), 2);
        assert_eq!(page.next(), Some(cursor_at(5)));
        let empty = checked_heads_page(VAULT, None, limit(2), Vec::new()).unwrap();
        assert!(empty.heads().is_empty());
    }

    #[test]
    fn a_session_list_refuses_a_row_of_another_vault() {
        let rows = vec![head_row(VAULT, 8), head_row(OTHER_VAULT, 5)];
        refused(checked_heads_page(VAULT, None, limit(2), rows), "vault");
    }

    #[test]
    fn a_session_list_refuses_rows_out_of_order_or_not_below_the_cursor() {
        refused(
            checked_heads_page(
                VAULT,
                None,
                limit(2),
                vec![head_row(VAULT, 5), head_row(VAULT, 5)],
            ),
            "out of order",
        );
        refused(
            checked_heads_page(
                VAULT,
                None,
                limit(2),
                vec![head_row(VAULT, 5), head_row(VAULT, 8)],
            ),
            "out of order",
        );
        refused(
            checked_heads_page(
                VAULT,
                Some(cursor_at(8)),
                limit(2),
                vec![head_row(VAULT, 8)],
            ),
            "cursor",
        );
    }
}
