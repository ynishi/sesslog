//! Core (SDK) of sesslog: keeps the original session logs of AI coding harnesses
//! as they were written, in one database that can read them
//!
//! An entry leaves the machine as it was written and is stored in one
//! PostgreSQL database that can read it. An entry says which harness, machine
//! and account it came from. Search and views are derived from the stored
//! entries.
//!
//! The core states what a stored entry is and what a store must do. It reads no
//! harness and runs no server: an entry reaches it already built, with the raw
//! bytes of the harness's log line and the fields that say where they came from,
//! and leaves it unchanged. A store keeps entries, finds them by identifier,
//! scans a session or a range of arrival, and searches the raw text.
//!
//! Three layers, inner to outer. `arch-lint.toml` at the workspace root states
//! them, and `cargo test` (`tests/architecture.rs`) fails when code breaks them.
//!
//! - [`domain`]: the entry, its labels, the identifiers and the cursors. Pure: no
//!   file system, process, environment, network, clock or randomness. Those come
//!   in as values.
//! - [`app`]: the storage port and the use cases over it. Also free of direct
//!   I/O.
//! - [`infra`]: adapters that implement the storage port without a service, and
//!   the canonical stream format ([`infra::stream`]) that carries entries in a
//!   request, a response or an export file, and the values the hosted service
//!   and its client agree on beside it ([`infra::wire`]: the limits of a body
//!   and the text of the cursors).
#![warn(missing_docs)]

pub mod app;
pub mod domain;
pub mod infra;
