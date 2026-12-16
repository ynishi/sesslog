//! The session list: a read-only view of the sessions of a vault, the most
//! recently written first.
//!
//! The list is not an operation of the storage port, which keeps its seven
//! operations. It is a view the store derives (`session_heads`: the session as
//! its harness names it, the machine and the account of its latest entry,
//! counts, sizes and times), and is declared here, by its consumer, as the port
//! [`SessionList`]. [`PgStore`](crate::PgStore) implements it.
//!
//! # Flow
//!
//! ```text
//! list_sessions(vault, before, limit)
//!        │  the store reads limit + 1 heads, newest first
//!        ▼
//! SessionHeadPage::from_overfetch ──> app::split_overfetch (the one rule: keep
//!        │                                `limit`, more follow iff more were given)
//!        ▼
//! heads() and next(): the cursor to go on with, or None at the end
//! ```
//!
//! # Invariants
//!
//! - The order is the last ingest sequence, descending. Within a vault each
//!   ingest sequence belongs to one entry of one session, so it is a total
//!   order without a tie-breaker, and it is the order of the last write.
//! - A session is one source and one session text. Its host and profile are
//!   those of the entry written last, so a session read on two machines shows
//!   the one that wrote to it most recently.
//! - A page is at most `limit` heads, and [`SessionHeadPage::next`] is the
//!   cursor of the last head exactly when more follow.
//! - A session written while a client pages moves to the front of the list, so
//!   it can be missed or seen twice across pages. A listing is a view; following
//!   what arrives is the job of the range scan of the storage port.
//!
//! # Errors
//!
//! The list fails with the store's [`StoreError`], with the same meanings:
//! `Backend` when the database failed or a page broke a rule, `Corrupt` when a
//! stored value is no domain value.

use std::future::Future;
use std::num::NonZeroU32;

use sesslog_core::app::{StoreError, split_overfetch};
use sesslog_core::domain::{Host, IngestSeq, Profile, SessionId, Source, Tags, Timestamp, VaultId};

/// What the store keeps of one session: where it came from, when it was
/// written, and how much of it there is.
///
/// Every field is a checked type and no rule spans them, so the fields are
/// public. The times of the entries are those of the entry: the event time is
/// absent for a session none of whose entries has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHead {
    /// The harness the session came from.
    pub source: Source,
    /// The session, as the harness calls it.
    pub session: SessionId,
    /// The machine the latest entry of the session was read on.
    pub host: Host,
    /// The account or profile the latest entry was read under, if it has one.
    pub profile: Option<Profile>,
    /// The earliest event time of its entries, if any entry has one.
    pub first_event_time: Option<Timestamp>,
    /// The latest event time of its entries, if any entry has one.
    pub last_event_time: Option<Timestamp>,
    /// When the store took in the first entry of the session.
    pub first_ingested_at: Timestamp,
    /// When the store took in the last entry of the session.
    pub last_ingested_at: Timestamp,
    /// How many entries the session has.
    pub entry_count: u64,
    /// The sum of the raw sizes of its entries, in bytes.
    pub raw_bytes_total: u64,
    /// The ingest sequence of the last entry written to the session: the
    /// position of the session in the list.
    pub last_ingest_seq: IngestSeq,
    /// The tags of the session the list shows, of every origin merged: those
    /// derived from its entries (its title, the directory it started in, the
    /// paths it touched, who drove it, its sub-agent streams, as the rules of
    /// its harness give them) and those added to it. Of a many-valued name at
    /// most [`SessionHead::SHOWN_VALUES`] values are shown, and at most
    /// [`SessionHead::SHOWN_NAMES`] many-valued names (see [`shown`]).
    pub tags: Tags,
    /// How many values of its many-valued tags are not shown; 0 when all are.
    pub tags_omitted: u64,
}

impl SessionHead {
    /// The most values of one many-valued name the list shows.
    pub const SHOWN_VALUES: usize = 10;
    /// The most many-valued names the list shows.
    pub const SHOWN_NAMES: usize = 32;
}

/// The part of a session's many-valued tags the list shows: the first
/// [`SessionHead::SHOWN_NAMES`] names in the order of their text, each with its
/// first [`SessionHead::SHOWN_VALUES`] values in that order, and how many
/// values that leaves out. It is the rule a store that lists sessions keeps;
/// the PostgreSQL store writes it in SQL (`sql::heads_select!`), and a test
/// ties the two numbers there to these.
pub fn shown(values: &Tags) -> (Tags, u64) {
    let mut shown = Tags::new();
    let mut omitted = 0_u64;
    for (rank, (name, all)) in values.iter().enumerate() {
        for (nth, value) in all.iter().enumerate() {
            if rank < SessionHead::SHOWN_NAMES && nth < SessionHead::SHOWN_VALUES {
                shown.insert(name.clone(), value.clone());
            } else {
                omitted = omitted.saturating_add(1);
            }
        }
    }
    (shown, omitted)
}

/// The position in the session list before which the next page starts: the
/// last ingest sequence of the last session of the page before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionHeadCursor(IngestSeq);

impl SessionHeadCursor {
    /// Builds the cursor that starts the next page below this ingest sequence.
    pub const fn new(before: IngestSeq) -> Self {
        Self(before)
    }

    /// The ingest sequence the next page starts below.
    pub const fn ingest_seq(&self) -> IngestSeq {
        self.0
    }
}

/// One page of the session list: at most `limit` heads, newest first, and
/// whether more follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHeadPage {
    heads: Vec<SessionHead>,
    more: bool,
}

impl SessionHeadPage {
    /// Builds a page from up to `limit + 1` heads in list order. The rule that
    /// keeps `limit` of them and says whether more follow is
    /// [`split_overfetch`], the one the
    /// pages of the storage port use.
    pub fn from_overfetch(rows: Vec<SessionHead>, limit: NonZeroU32) -> Self {
        let (heads, more) = split_overfetch(rows, limit);
        Self { heads, more }
    }

    /// The heads of the page, newest first.
    pub fn heads(&self) -> &[SessionHead] {
        &self.heads
    }

    /// The cursor to list the next page with: the position of the last head
    /// when more follow, and `None` at the end of the list.
    pub fn next(&self) -> Option<SessionHeadCursor> {
        if self.more {
            self.heads
                .last()
                .map(|head| SessionHeadCursor(head.last_ingest_seq))
        } else {
            None
        }
    }
}

/// The session list port: the sessions of a vault, most recently written first.
pub trait SessionList: Send + Sync {
    /// At most `limit` sessions of `vault`, below `before` when given.
    fn list_sessions(
        &self,
        vault: VaultId,
        before: Option<SessionHeadCursor>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<SessionHeadPage, StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(last_ingest_seq: i64) -> SessionHead {
        let time = Timestamp::from_unix_micros(0).unwrap();
        SessionHead {
            source: Source::ClaudeCode,
            session: SessionId::new("session-1").unwrap(),
            host: Host::new("host-1").unwrap(),
            profile: None,
            first_event_time: None,
            last_event_time: None,
            first_ingested_at: time,
            last_ingested_at: time,
            entry_count: 1,
            raw_bytes_total: 8,
            last_ingest_seq: IngestSeq::new(last_ingest_seq).unwrap(),
            tags: Tags::new(),
            tags_omitted: 0,
        }
    }

    #[test]
    fn the_list_shows_ten_values_of_a_name_and_thirty_two_names_and_counts_the_rest() {
        let mut values = Tags::new();
        for n in 0..12 {
            values.insert(
                "path".parse().unwrap(),
                format!("/work/{n:02}.rs").parse_value(),
            );
        }
        for n in 0..40 {
            values.insert(format!("n{n:02}").parse().unwrap(), "x".parse_value());
        }
        let (shown_tags, omitted) = shown(&values);
        // 41 names in all: `n00`..`n39` and `path`; the first 32 by text are
        // `n00`..`n31`, so `path` is not shown.
        assert_eq!(shown_tags.iter().count(), 32);
        assert_eq!(shown_tags.values(&"path".parse().unwrap()).count(), 0);
        assert_eq!(omitted, 12 + 8);
        let mut one = Tags::new();
        for n in 0..12 {
            one.insert(
                "path".parse().unwrap(),
                format!("/work/{n:02}.rs").parse_value(),
            );
        }
        let (shown_one, omitted_one) = shown(&one);
        assert_eq!(shown_one.values(&"path".parse().unwrap()).count(), 10);
        assert_eq!(omitted_one, 2);
        assert_eq!(shown(&Tags::new()), (Tags::new(), 0));
    }

    /// A text as a tag value, for the tests.
    trait ParseValue {
        fn parse_value(&self) -> sesslog_core::domain::TagValue;
    }

    impl<T: AsRef<str>> ParseValue for T {
        fn parse_value(&self) -> sesslog_core::domain::TagValue {
            sesslog_core::domain::TagValue::new(self.as_ref()).unwrap()
        }
    }

    fn limit(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    #[test]
    fn a_page_of_exactly_the_limit_has_no_next() {
        let page = SessionHeadPage::from_overfetch(vec![head(9), head(7)], limit(2));
        assert_eq!(page.heads().len(), 2);
        assert_eq!(page.next(), None);
    }

    #[test]
    fn a_page_over_the_limit_is_cut_and_goes_on_from_its_last_head() {
        let page = SessionHeadPage::from_overfetch(vec![head(9), head(7), head(3)], limit(2));
        assert_eq!(page.heads().len(), 2);
        let next = page.next().expect("more follow");
        assert_eq!(next.ingest_seq(), IngestSeq::new(7).unwrap());
    }

    #[test]
    fn an_empty_page_has_no_next() {
        let page = SessionHeadPage::from_overfetch(Vec::new(), limit(2));
        assert!(page.heads().is_empty());
        assert_eq!(page.next(), None);
    }
}
