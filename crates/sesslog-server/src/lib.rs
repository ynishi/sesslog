//! Hosted service of sesslog: the storage port of `sesslog-core` offered over
//! HTTP and backed by PostgreSQL.
//!
//! The service stores and returns sealed envelopes. It holds no key and does
//! not depend on `sesslog-crypto`: what it can read is the outer envelope
//! (blind identifiers, sequence numbers, times, sizes), never an entry.
//!
//! # Flow
//!
//! ```text
//! write:  client ──(API key: ingest)──> HTTP ──> put_batch ──> PostgreSQL
//! read:   client ──(API key: read)────> HTTP ──> get_by_id / scan_session / scan_range
//! ```
//!
//! Request and response bodies use the canonical stream format, the same one an
//! export file uses.
//!
//! # Invariants
//!
//! - An entry identifier is stored once per vault. Sending it again changes
//!   nothing.
//! - Within a vault, an entry never appears with an ingest sequence number
//!   lower than one a range scan has already returned.
//! - An API key carries scopes. A key with only the ingest scope cannot read.
//! - A revoked or expired API key is refused from the next request on.
#![warn(missing_docs)]
