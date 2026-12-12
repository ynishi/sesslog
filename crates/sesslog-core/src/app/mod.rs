//! The storage port and the use cases over it.
//!
//! What a use case needs from the outside world is a port: a trait declared
//! here, by its consumer, and implemented in [`crate::infra`] or in another
//! crate. Code here calls ports, never the file system, a process or the
//! environment directly.
//!
//! The storage port has four operations and no other way in. A store that
//! offers these four, over any backend, is a complete store.
//!
//! # Flow
//!
//! ```text
//! write:  envelopes ──> put_batch ──> store
//!
//! read:   get_by_id     one entry, by its identifier
//!         scan_session  the entries of one session, in stream and sequence order
//!         scan_range    everything that arrived after a cursor, in arrival order
//! ```
//!
//! # Invariants
//!
//! Every implementation of the storage port keeps these.
//!
//! - `put_batch` is idempotent: an entry identifier already stored is skipped,
//!   and the rest of the batch is stored.
//! - An entry never appears with an ingest sequence lower than one `scan_range`
//!   has already returned. A reader that follows the cursor misses nothing.
//! - `scan_session` reads what is stored at the time of the call. Following
//!   what arrives later is the job of `scan_range`.
//! - A scan returns every revision of a slot. Choosing the latest is the
//!   reader's decision.
