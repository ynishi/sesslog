//! The storage port and the use cases over it.
//!
//! What a use case needs from the outside world is a port: a trait declared
//! here, by its consumer, and implemented in [`crate::infra`] or in another
//! crate. Code here calls ports, never the file system, a process or the
//! environment directly.
//!
//! The storage port is [`Store`]. It has four operations and no other way in. A
//! store that offers these four, over any backend, is a complete store.
//!
//! Every operation names the vault it works on. A vault is the unit a
//! deployment keeps apart: one store serves many vaults, and an entry put in
//! one is not found, scanned or counted in another, even under the same entry
//! identifier. Registering a vault is not an operation of the port; a vault
//! exists when the first entry is put in it.
//!
//! # Flow
//!
//! ```text
//! write:  envelopes ──> PutPlan::from_batch ──> first entry of each id ──> put_batch ──> store
//!                            │                                                 │
//!                            └── PutPlan::finish <── ids stored now, ingest ───┘
//!                                     │              sequence each
//!                                     ▼
//!                                PutOutcome: one result per envelope, in batch order
//!
//! read:   get_by_id     one entry, by its identifier
//!         scan_session  the entries of one session, in stream and sequence order
//!         scan_range    everything that arrived after a cursor, in arrival order
//!                          │
//!                          ▼
//!                       Page: up to `limit` entries, and the cursor to go on with
//! ```
//!
//! # Invariants
//!
//! Every implementation of the storage port keeps these.
//!
//! - `put_batch` is idempotent: an entry identifier already stored is skipped,
//!   and the rest of the batch is stored. [`PutPlan`] says what a store does
//!   with the skipped envelope.
//! - The ingest sequence and the time of ingest are the store's values. A store
//!   gives sequences that rise with arrival, and need not give every number.
//! - An entry never appears with an ingest sequence lower than one `scan_range`
//!   has already returned. A reader that follows the cursor misses nothing.
//! - `scan_session` reads what is stored at the time of the call. Following
//!   what arrives later is the job of `scan_range`.
//! - A scan returns every revision of a slot. Choosing the latest is the
//!   reader's decision.
//! - An entry is selected by time at its effective time: the event time, or the
//!   observed time when it has none. [`RangeFilter`] states the rule.
//! - A store returns both times of an entry exactly as they were put.
//!
//! # Put results
//!
//! `put_batch` answers with a [`PutOutcome`]: one [`Put`] for every envelope of
//! the batch, in batch order, each either `Stored` with the ingest sequence it
//! was given, or `Skipped` with a [`Skip`]. A store builds the answer with
//! [`PutPlan`], which decides the part that does not depend on the backend.
//!
//! # Paging
//!
//! Both scans take a `limit` and an optional cursor, and return a [`Page`],
//! whose doc states the paging rule. The cursor of a session scan is a
//! [`SessionCursor`](crate::domain::SessionCursor) and the cursor of a range
//! scan is a [`RangeCursor`](crate::domain::RangeCursor), and a
//! page makes them itself.
//!
//! - To read a scan to its end, pass `page.next()` as the cursor of the next
//!   call until it is `None`.
//! - To follow a range as entries arrive, carry [`Page::resume_after`] from one
//!   call to the next.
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
//!   value, so the store is damaged. Refuse the read and report it; reading
//!   again returns the same value.
//! - [`StoreError::SequenceExhausted`]: the store has no ingest sequence left to
//!   give. The call stored nothing. Do not retry; the store can take no more
//!   entries.
//!
//! A missing entry is `None` and a repeated one is a [`Skip`], not errors.
//!
//! Building a [`RangeFilter`] can fail with [`EmptyWindow`], whose doc says what
//! to do.
//!
//! # Testing a store
//!
//! The `contract` feature of this crate compiles `app::contract`, a suite of
//! cases that any store runs: it checks the rules above, including a case of
//! several writers and a reader following the range cursor. A crate that
//! implements [`Store`] enables the feature in its dev dependencies, gives the
//! suite a harness (a fresh store and a way to drive its futures), and runs the
//! cases.

mod store;

#[cfg(any(test, feature = "contract"))]
pub mod contract;

pub use store::{
    EmptyWindow, Page, Put, PutOutcome, PutPlan, PutResult, RangeFilter, SessionScan, Skip, Store,
    StoreError, StoredEntry, split_overfetch,
};
