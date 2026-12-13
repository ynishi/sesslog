//! Core (SDK) of sesslog: Append-only, client-side encrypted store for AI agent session logs
//!
//! The core states what a stored entry is and what a store must do. It handles
//! no key and reads no harness: an envelope reaches it already sealed, and
//! leaves it still sealed.
//!
//! Three layers, inner to outer. `arch-lint.toml` at the workspace root states
//! them, and `cargo test` (`tests/architecture.rs`) fails when code breaks them.
//!
//! - [`domain`]: the envelope, the identifiers and the cursors. Pure: no file
//!   system, process, environment, network, clock or randomness. Those come in
//!   as values.
//! - [`app`]: the storage port and the use cases over it. Also free of direct
//!   I/O.
//! - [`infra`]: adapters that implement the storage port without a service, and
//!   the canonical stream format ([`infra::stream`]) that carries envelopes in a
//!   request, a response or an export file, and the values the hosted service
//!   and its client agree on beside it ([`infra::wire`]: the limits of a body
//!   and the text of a session cursor).
#![warn(missing_docs)]

pub mod app;
pub mod domain;
pub mod infra;
