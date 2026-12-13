//! Append-only, client-side encrypted store for AI agent session logs
//!
//! sesslog collects the session logs that coding agent harnesses write, from
//! any machine, into one store, and keeps each entry exactly as it was read.
//! Entries are compressed and encrypted on the client before they leave it, so
//! the store holds ciphertext and blind identifiers only. Everything else — a
//! schema, a search index, a conversation view — is derived from the raw
//! entries by a reader that holds the keys, and can be rebuilt from them.
//!
//! This is the umbrella crate: the one name users depend on, and the `sesslog`
//! command (`src/main.rs`, behind the default `cli` feature). A library user
//! writes `default-features = false` to leave out what only the command needs.
//!
//! # Glossary
//!
//! - **entry**: one record of a harness's log (a line of a JSONL file, a row of
//!   a database), kept as raw bytes.
//! - **envelope**: an entry as it is stored. The outer envelope is what the
//!   store can see; the inner payload is the sealed entry.
//! - **source**: the harness an entry came from.
//! - **session, stream, slot**: where an entry sits. A session has one or more
//!   streams (a main transcript, a subagent's), and a stream has slots (a line,
//!   a step). The store sees each as a blind key.
//! - **revision**: a later entry in a slot whose earlier content changed at the
//!   source. Both are kept.
//! - **entry identifier**: a keyed hash of an entry's slot and raw bytes. It
//!   makes sending idempotent and is the stable reference to the entry.
//! - **ingest sequence**: the number the store gives an entry on arrival. It is
//!   the cursor for reading everything that arrived after a point.
//! - **vault**: one keyring's worth of entries in a store.
//! - **keyring**: the secrets on the client: one identity key and the
//!   encryption keys of each generation.
//!
//! # Map
//!
//! - [`domain`]: the envelope, the identifiers and the cursors, as types.
//! - [`app`]: the storage port and the use cases over it.
//! - [`infra`]: adapters of the storage port that need no service, and the
//!   canonical stream format ([`infra::stream`]) for requests, responses and
//!   export files.
//! - [`crypto`]: sealing and opening an entry, and deriving its identifiers.
//! - [`random`]: the adapter of the crypto crate's random port over the
//!   operating system, for the command and for a library user.
//! - `sesslog-server` (a crate of its own): the storage port as a hosted
//!   service.
//!
//! # Layers
//!
//! ```text
//! sesslog (lib, and the command with `cli`) ──> sesslog-crypto ──> sesslog-core
//!        └────────────────────────────────────────────────────────────^
//!
//! sesslog-server ──> sesslog-core
//!
//! sesslog-core:   infra ──> app ──> domain
//! ```
//!
//! `sesslog-core` states what an entry is and what a store must do.
//! `sesslog-crypto` is the only crate that handles keys. `sesslog-server`
//! depends on the core alone, so the service cannot be built with the means to
//! open an entry.
//!
//! # Command line
//!
//! The `sesslog` command runs on the machine that holds the keyring. It has
//! three roles: collecting (read a harness's log, seal each entry, send it),
//! reading (fetch entries and open them), and managing the keyring. The
//! argument parser's definition in `src/main.rs` is the list of commands.
//!
//! # Security
//!
//! The trust boundary is the client. The store, its operator and anyone who
//! copies its database are not trusted with content: they see the outer
//! envelope and nothing of an entry. They are also not trusted with order or
//! identity: an envelope that was swapped, reordered or relabelled fails to
//! open.
//!
//! What the store's side does learn is the shape of the data: how many entries
//! a session has, their sizes and times, and which entries share a session.
//!
//! The API key that authorises a request and the keyring that opens an entry
//! are separate. Holding one gives nothing of the other.
//!
//! Raw entries are stored unmasked. A secret that a harness wrote into its log
//! is in the entry, and is protected by the encryption alone.
//!
//! # Compatibility
//!
//! The stored and exported formats carry a version of their own, apart from the
//! crate version. A change that an older reader cannot read gets a new format
//! version, and entries already stored stay readable.
//!
//! # Limitations
//!
//! - The store cannot search or aggregate content. A reader with the keys
//!   builds its own index from a range scan.
//! - A lost keyring means lost data. Nothing on the store's side can recover
//!   it.
//! - The identity key cannot be rotated in place. Replacing it means a new
//!   vault and sealing every entry again.
//! - A keyring holds at most a fixed number of generations,
//!   [`crypto::MAX_GENERATIONS`]. Past it a new vault is the way, with every
//!   entry sealed again under it.
//! - The recovery string changes with every new generation. Take it again after
//!   each one; an earlier string restores only the generations that existed
//!   when it was made.
//! - A record line of the stream format is at most 64 MiB of encoded text
//!   ([`infra::stream::MAX_LINE_LEN`]), a limit on the encoded body, as the
//!   hosted service's body limit is. Base64 adds a third, so a ciphertext of 47
//!   MiB always fits and one of 48 MiB never does (the exact figure is in the
//!   module doc of [`infra::stream`]). An entry sealed larger than that cannot
//!   be written to a stream.
//! - A session is read back as context for another harness, not as a session
//!   that harness can resume.
#![warn(missing_docs)]

pub use sesslog_core::*;
pub use sesslog_crypto as crypto;

pub mod random;
