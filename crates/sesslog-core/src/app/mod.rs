//! The storage port and the use cases over it.
//!
//! What a use case needs from the outside world is a port: a trait declared
//! here, by its consumer, and implemented in [`crate::infra`] or in another
//! crate. Code here calls ports, never the file system, a process or the
//! environment directly.
//!
//! The storage port is [`Store`]. It has seven operations and no other way in. A
//! store that offers these seven, over any backend, is a complete store.
//!
//! Every operation names the vault it works on. A vault is the unit a
//! deployment keeps apart: one store serves many vaults, and an entry put in
//! one is not found, scanned, searched or counted in another, even under the
//! same entry identifier. Registering a vault is not an operation of the port;
//! a vault exists when the first entry is put in it.
//!
//! # Flow
//!
//! ```text
//! write:  entries ──> PutPlan::from_batch ──> first entry of each id ──> put_batch ──> store
//!                          │                                                 │
//!                          └── PutPlan::finish <── ids stored now, ingest ───┘
//!                                   │              sequence each
//!                                   ▼
//!                              PutOutcome: one result per entry, in batch order
//!
//! ask:    entries ──> Question ──> held(set of their ids) ──> Holding ──> split:
//!         the entries to send, in order, and how many the vault holds (module `held`)
//!
//! read:   get_by_id     one entry, by its identifier
//!         scan_session  the entries of one session, in stream and sequence order
//!         scan_range    everything that arrived after a cursor, in arrival order
//!         search        the entries whose raw text holds a text and that have the
//!                       tags asked for, newest first by arrival
//!         search_by_time  the same entries, newest first by effective time
//!                          │
//!                          ▼
//!                       Page: up to `limit` entries, and the cursor to go on with
//!
//! tags:   put_batch ──> the store derives each entry it stores (infra::derive)
//!                       and folds its session's facts, in the same write
//! ```
//!
//! # Invariants
//!
//! Every implementation of the storage port keeps these.
//!
//! - `put_batch` is idempotent: an entry identifier already stored is skipped,
//!   and the rest of the batch is stored. [`PutPlan`] says what a store does
//!   with the skipped entry.
//! - `held` answers from what is stored and committed, and changes nothing: an
//!   identifier is held exactly when `put_batch` of its entry answered it stored
//!   or already stored. It names only identifiers it was asked ([`Holding`]).
//! - The ingest sequence and the time of ingest are the store's values. A store
//!   gives sequences that rise with arrival, and need not give every number.
//! - An entry never appears with an ingest sequence lower than one `scan_range`
//!   has already returned. A reader that follows the cursor misses nothing.
//! - `scan_session` reads what is stored at the time of the call. Following
//!   what arrives later is the job of `scan_range`.
//! - A scan returns every revision of a slot. Choosing the latest is the
//!   reader's decision.
//! - An entry is selected by time at its effective time: the event time, or the
//!   observed time when it has none. [`RangeFilter`] and [`SearchFilter`] state
//!   the rule.
//! - A search returns the entries that match its [`SearchQuery`]: the
//!   [`search_text`](crate::domain::Raw::search_text) of the raw bytes contains
//!   the search text, ASCII letters compared without regard to case, and the
//!   entry passes the filter. The search text is the bytes read as UTF-8 with
//!   invalid sequences replaced and every NUL character removed. How a store
//!   treats the case of letters outside ASCII is not specified; the in-memory
//!   store compares them exactly. A search lists entries newest first, by
//!   ingest sequence descending, and `before` leaves out the entry it names and
//!   every one that arrived after it. A search by time lists the same entries
//!   by effective time descending and then ingest sequence descending, and its
//!   `before` leaves out the entry it names and every one placed after it.
//! - A store keeps tags beside the entries and never changes an entry for
//!   them. It derives the tags of every entry it stores, and folds the facts of
//!   the entry's session ([`SessionFacts`](crate::domain::SessionFacts)), with
//!   the rules of the entry's source (`infra::derive`) in the write that stores
//!   the entry, so a search finds a new entry by its tags as soon as the put has
//!   returned. A search reads the tags of both origins.
//! - A store returns every field of an entry exactly as it was put: both times,
//!   the labels and the raw bytes, byte for byte, whether or not they are
//!   valid UTF-8.
//!
//! # Put results
//!
//! `put_batch` answers with a [`PutOutcome`]: one [`Put`] for every entry of the
//! batch, in batch order, each either `Stored` with the ingest sequence it
//! was given, or `Skipped` with a [`Skip`]. A store builds the answer with
//! [`PutPlan`], which decides the part that does not depend on the backend.
//!
//! # Paging
//!
//! The scans and the search take a `limit` and an optional cursor, and return a
//! [`Page`], whose doc states the paging rule. The cursor of a session scan is a
//! [`SessionCursor`](crate::domain::SessionCursor), the cursor of a range scan
//! is a [`RangeCursor`](crate::domain::RangeCursor), the cursor of a search
//! is a [`SearchCursor`](crate::domain::SearchCursor) and the cursor of a
//! search by time a [`TimeCursor`](crate::domain::TimeCursor), and a page makes
//! them itself.
//!
//! - To read a scan or a search to its end, pass `page.next()` as the cursor of
//!   the next call until it is `None`.
//! - To follow a range as entries arrive, carry [`Page::resume_after`] from one
//!   call to the next.
//!
//! # Where the derived tags stand
//!
//! A service that brings its derived tags in line with new rules keeps one
//! value of where it has got, [`TagsStanding`]: not yet through everything since
//! it started, changing, or current. [`TagsTold`] is what a client has heard of
//! it, which may be nothing, ordered weakest first so that the weakest of
//! several answers is their minimum. Whether a search filters by a tag, and by
//! which kind, is asked of the query in one place, [`SearchQuery::tag_filters`]
//! ([`TagFilters`]). The storage port does not change for any of this: the text
//! of the value on the wire is in [`infra::wire`](crate::infra::wire).
//!
//! # Errors
//!
//! Store operations fail with a [`StoreError`]. The enum is `non_exhaustive`:
//! match the variants you handle and keep a catch-all.
//!
//! - [`StoreError::Backend`]: the backend failed or cannot be reached, or it
//!   gave an answer that breaks the port. Whether a retry helps depends on the
//!   cause the error carries; a connection that dropped may be retried, a fault
//!   the store reports of itself may not.
//! - [`StoreError::Corrupt`]: a stored value does not read back as a domain
//!   value, or an entry does not read back with the identifier it was stored
//!   under, so the store is damaged. Refuse the read and report it; reading
//!   again returns the same value.
//! - [`StoreError::SequenceExhausted`]: the store has no ingest sequence left to
//!   give. The call stored nothing. Do not retry; the store can take no more
//!   entries.
//! - [`StoreError::TimedOut`]: a read took longer than the store allows one (a
//!   store with a bound on reads, as the PostgreSQL store under the service).
//!   Narrow the query (a text, a source, a window) or retry later.
//!
//! A missing entry is `None` and a repeated one is a [`Skip`], not errors.
//!
//! Building a [`RangeFilter`] or a [`SearchFilter`] can fail with
//! [`EmptyWindow`], building a [`SearchText`] with a
//! [`DomainError`](crate::domain::DomainError), and building a
//! [`SearchQuery`] without a text and without a tag filter with
//! [`NothingToFind`]; their docs say what to do.
//!
//! # Testing a store
//!
//! The `contract` feature of this crate compiles `app::contract`, a suite of
//! cases that any store runs: it checks the rules above, including the search
//! and a case of several writers and a reader following the range cursor. A
//! crate that implements [`Store`] enables the feature in its dev dependencies,
//! gives the suite a harness (a fresh store and a way to drive its futures), and
//! runs the cases.

mod held;
mod put;
mod query;
mod standing;
mod store;

#[cfg(any(test, feature = "contract"))]
pub mod contract;

#[cfg(test)]
mod fixtures;

pub use held::{EntryIdSet, Holding, QUESTION_MAX_IDS, Question, SetError, Split};
pub use put::{Put, PutOutcome, PutPlan, PutResult, Skip};
pub use query::{
    EmptyWindow, NothingToFind, RangeFilter, SearchFilter, SearchQuery, SearchText, SessionScan,
    TagFilters,
};
pub use standing::{TagsStanding, TagsTold};
pub use store::{Page, Store, StoreError, StoredEntry, split_overfetch};
