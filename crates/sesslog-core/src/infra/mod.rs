//! Adapters: the storage port of [`crate::app`] implemented without a service,
//! and the stream format that carries entries across a boundary.
//!
//! The in-memory store lives here, as [`InMemoryStore`]; its doc gives the clock
//! it takes and the lock it keeps. This module adds how a call flows through it
//! and what its errors mean. The canonical stream format is [`stream`]: its
//! module doc states the format, the flow of writing and reading, and its
//! errors. The values a service and its client must agree on beside the format
//! are [`wire`]: the limits of a body, the text of the cursors, and the text of
//! where the derived tags stand with what an absent header means; the bodies of
//! the question `held` and their limit are [`held`]. The rules that derive tags
//! from the entries of each harness are [`derive`](mod@self::derive): they read
//! the harness's written form, so they are here too. The written forms (serde,
//! JSON, base64) live here and nowhere inward of it.
//!
//! An adapter that needs a dependency of its own weight (a database driver, an
//! HTTP stack) is not here: it is a crate of its own, or a module of the
//! umbrella library behind a feature, as the client of the hosted service is
//! (`sesslog::client`).
//!
//! # Flow
//!
//! ```text
//! put_batch:  PutPlan::from_batch ──> lock ──> compute every new entry, its
//!                                              derived tags and clues, and
//!                                              the outcome (PutPlan::finish)
//!                                         │      │ a refusal returns here,
//!                                         │      │ nothing is stored
//!                                         ▼      ▼
//!                                       apply: counter, entries, tags, index,
//!                                              the facts of each session ──> unlock
//!
//! scan:       lock ──> session: filter, sort by cursor, skip up to `after`
//!                      range:   bisect to `after`, filter
//!                         │
//! search:     lock ──> bisect to `before`, read backwards, filter by the query
//!                      (its text, its filter, the entry's and the session's tags)
//! by time:    lock ──> filter by the query, keep those below `before`, sort by
//!                      the time cursor, newest first
//!                         │
//!                         ▼
//!                 take limit + 1 ──> Page::from_overfetch ──> unlock
//! ```
//!
//! # Errors
//!
//! - [`StoreError::SequenceExhausted`](crate::app::StoreError::SequenceExhausted):
//!   the counter reached the largest ingest sequence. It happens in `put_batch`
//!   when a new entry needs a number the counter cannot give. The call stored
//!   nothing, because every number is taken before anything is applied. Do not
//!   retry; this store takes no more entries, so start a new one.
//! - A thread that panicked while holding the lock poisons it. The store takes
//!   the lock over and goes on, and that is safe because the code under the lock
//!   writes only after it has computed everything, with operations that do not
//!   panic short of running out of memory, so the state is never half written.
//!   No error is returned for it.

pub mod derive;
pub mod held;
mod memory;
pub mod stream;
pub mod wire;

pub use memory::InMemoryStore;
