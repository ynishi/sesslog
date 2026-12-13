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
//! argument parser's definition in `src/cli/mod.rs` is the list of commands,
//! and `sesslog --help` prints it.
//!
//! ## Key commands
//!
//! `sesslog key` manages the keyring and reaches no store.
//!
//! ```text
//! sesslog key init                                  # a new vault: asks a new passphrase twice
//! sesslog key import --recovery-file recovery.txt   # the key file from a recovery string
//! sesslog key export --passphrase-file pass.txt     # prints the recovery string
//! sesslog key rotate                                # adds a generation, prints the new recovery string
//! sesslog key show --passphrase-stdin               # vault and generations, no secret
//! ```
//!
//! - `init` creates the keyring of a new vault, writes the key file under the
//!   passphrase, and prints the recovery string once.
//! - `import` creates the key file from a recovery string, under a new
//!   passphrase, and prints nothing on standard output.
//! - `export` prints the recovery string of the keyring in the key file.
//! - `rotate` adds a generation, the one new entries are sealed with, writes the
//!   key file again under the same passphrase, and prints the new recovery
//!   string. An earlier recovery string restores none of the new generation.
//! - `show` prints three lines and nothing secret:
//!
//!   ```text
//!   vault: 2f0c9e1a-77b4-4c1d-9a3e-5b6d8f102c47
//!   generations: k1 k2
//!   current: k2
//!   ```
//!
//! `init` and `import` refuse a key file that exists, and nothing replaces one:
//! a replaced keyring loses every entry it sealed, so remove the file by hand if
//! that is meant.
//!
//! ### Secrets
//!
//! A passphrase or a recovery string is never an argument and never read from
//! the environment ([Security](#security)). Each command that needs one takes it from a prompt with the
//! echo off, which is used when no flag names a source and standard input is a
//! terminal; from a file (`--passphrase-file PATH`, `--recovery-file PATH`); or
//! from standard input (`--passphrase-stdin`, `--recovery-stdin`). Two sources
//! of one secret, and both secrets from standard input, are a usage error. A
//! new passphrase at a prompt is asked twice. With no flag and no terminal the
//! command fails at once and asks nothing. A file or standard input holds the
//! secret alone: a passphrase on one line (one final line break is removed), a
//! recovery string with any white space around it, at most 64 KiB, as UTF-8.
//!
//! ### The key file
//!
//! The key file is at the first of these:
//!
//! 1. `--key-file PATH`;
//! 2. the variable `SESSLOG_KEY_FILE`, when it is not empty;
//! 3. `$XDG_CONFIG_HOME/sesslog/keyring`, when `XDG_CONFIG_HOME` is an absolute
//!    path;
//! 4. `$HOME/.config/sesslog/keyring`.
//!
//! The variables are listed in [Security](#security). `init` and `import`
//! create a missing parent directory with mode `0700`; no other command creates
//! one.
//!
//! The file is created readable and writable by its owner only (`0600`), from
//! its first byte and whatever the umask. A key file that the group or others
//! can read or write, a path that is not a regular file, a symbolic link and a
//! file over 64 KiB are refused before anything is read.
//!
//! A command that changes the file writes `<file>.new` beside it, which is
//! also the lock: while it exists no other key command changes the key file, and
//! a rotation reads, changes and writes the file as one step under it. The
//! new file is put in place by a hard link that fails when a key file exists
//! (`init`, `import`) or by a rename (`rotate`), so a failure leaves the
//! previous file or none, and `<file>.new` is removed.
//!
//! ### Output and exit codes
//!
//! A recovery string is printed alone on one line of standard output, so that it
//! can be piped; every message is on standard error. The Argon2id costs are
//! fixed at the recommended default.
//!
//! - `0`: success. This includes a key file that was written when a step after
//!   it failed (removing `<file>.new`, syncing the directory): the key file holds
//!   the new keyring and the recovery string was printed, and the failed step is
//!   a warning on standard error.
//! - `1`: a failure, as one line on standard error with its causes, such as a
//!   wrong passphrase, a refused key file or a busy lock. Nothing was written,
//!   except when the message says that the key file is written but its output
//!   could not be printed (standard output closed, say); then `key export`
//!   prints the recovery string again.
//! - `2`: a usage error, printed by the argument parser.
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
//! The `sesslog` command reads three variables from the environment and no
//! others: `SESSLOG_KEY_FILE`, `XDG_CONFIG_HOME` and `HOME`, which decide where
//! the key file is ([Command line](#command-line)). A passphrase or a recovery
//! string is never read from the environment, which every child process
//! inherits, nor taken from an argument, which any user of the machine can read
//! in the process list.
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
//! - `key init` and `key import` need a file system that gives hard links, which
//!   is how they refuse an existing key file without a race. On one that does
//!   not (some FAT and network file systems), they fail and name the path; use
//!   another directory with `--key-file`.
//! - A passphrase typed at a prompt passes through `rpassword`, which may leave
//!   copies of the text in memory that it does not wipe. A passphrase read from a
//!   file or standard input is held in a buffer that is wiped, but standard
//!   input also passes through the standard library's own buffer, which is not.
//! - A key command that is killed while it holds the lock leaves `<file>.new`,
//!   and every later key command is refused as busy until it is removed by hand.
//!   The error names the file.
//! - The key commands run on Unix only, since the mode of the key file cannot be
//!   checked elsewhere; on another platform they refuse.
#![warn(missing_docs)]

pub use sesslog_core::*;
pub use sesslog_crypto as crypto;

pub mod random;
