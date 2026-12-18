//! The PostgreSQL store: [`PgStore`], the storage port of `sesslog-core` kept
//! in a database that can read the entries.
//!
//! [`PgStore`] implements [`Store`] over a connection pool the caller owns.
//! [`PgStore::open`] applies the migrations built into the crate and only then
//! gives a store, so a store never exists on a database that is not up to date;
//! [`PgStore::connect`] applies none and gives a store only over a database
//! that already holds every migration the crate embeds (and may hold later ones,
//! which an upgrade that stopped half way leaves), so a role that may not change
//! the schema can run it. The store reads no environment, file or
//! process (`arch-lint.toml` keeps them out of this module). What the store
//! promises its callers is in the doc of [`PgStore`]; this doc gives how it is
//! built.
//!
//! Each submodule decides one thing: `sql` the text of the statements, `row`
//! the conversion between domain values and columns (the JSON of tags and of a
//! session's facts included) and between a database error and a
//! [`StoreError`], `lock` the lock of a vault, `page` the checks a page of rows
//! passes, `heads` the session list, which reads `session_heads` and
//! `session_tags`, `held` the question of which identifiers a vault holds (its
//! own statement, with no lock), `tags` the merge of a batch's session facts and
//! the steps of the task that brings the derived tags in line (the
//! implementation of [`Behind`](crate::reconcile::Behind)), and `connect` the
//! comparison of the applied migrations with the embedded ones.
//! The key store of the crate (`keys::pg`) and the audit log (`audit::pg`) are
//! other adapters of the same pool; they use the time and vault-identifier
//! helpers of `row` and, for the key store, the fragment `ensure_vault!()` of
//! `sql`, and the doc of [`PgStore`] says what the tables hold.
//!
//! # Flow
//!
//! ```text
//! put_batch   PutPlan::from_batch ──> nothing left to store? ──> PutPlan::finish([]), no database call
//!                  │ the first entry of each identifier
//!                  ▼
//!             BatchColumns::from_entries    (each entry derived: its rules, its tags, its
//!                  │                         clues; the raw bytes into `raw` and `raw_bytes`;
//!                  │                         on a blocking thread, as is the check of a page)
//!                  │
//!                  ▼   a task spawned on the runtime: it runs to its end
//!                  │   even when the caller drops the future of put_batch
//!             acquire ──> begin ──> lock_vault ──> one statement ──> merge_sessions ──> PutPlan::finish ──> commit
//!                         │             │ makes the vault exist,     the batch's facts   │ a failure here rolls
//!                         │             │ inserts the batch,         into session_facts, ▼ back: nothing is stored
//!                         │             │                            its values into     after the commit, a batch that
//!                         │             │                            session_tags        left a session behind
//!                         │             │                                                (Sessions::Behind) rings the
//!                         │             │                                                notice of the task, when the
//!                         │             │                                                store has one
//!                         │             │ updates session_heads,
//!                         │             │ writes each new entry's
//!                         │             │ row of entry_tags,
//!                         │             ▼ returns the rows inserted
//!                         ▼ waits while another batch of the vault holds the lock
//!                  pg_advisory_xact_lock(class, folded vault key)
//!             between the lock and the statement: the settings of a write to the
//!                  trigram index, for this transaction alone (`sql::BATCH_SETTINGS`)
//!             after the commit or the rollback, on the same connection: raw text over 1 MiB?
//!                  ── yes: shrink_buffers (the write buffer of the batch is given back)
//!             then the connection goes back to the pool, and the put returns
//!
//! get_by_id   one statement ──> checked_entry ──> the entry, or None
//! scan_*      one statement of limit + 1 rows ──> checked_*_page ──> Page::from_overfetch
//! search      one statement of limit + 1 rows, ILIKE on `raw`, the tag filters,
//!                 newest first ──> checked_search_page ──> Page::from_overfetch
//! search_by_time  the same, newest first by effective time ──> checked_time_page
//! Behind          the steps of the task of `serve` (`reconcile`), on a connection of its
//!                 own: a window of derived rows for the entries that have none, a page of
//!                 the entries behind (rules of a lower version, or none yet), the list of
//!                 the sessions behind, a session read without the lock and finished
//!                 under it, each written with a guard that lowers no version (`tags`)
//! ```
//!
//! # Invariants
//!
//! - Within a vault the order of ingest sequences is the order of commits. A
//!   batch takes the lock of its vault before the first sequence number and
//!   holds it to the commit (`lock` says how), and the sequence gives numbers
//!   one at a time from shared state (`CACHE 1`, stated in the migration). The
//!   statement gives the numbers row by row after it has sorted the batch, so
//!   they rise in batch order; PostgreSQL does it so, and the cases of the
//!   contract suite on batch order watch it. A row that conflicts has taken a
//!   number too, and the port allows gaps.
//! - The time of ingest of every row of a batch is the start of the statement
//!   that stores it, which runs after the lock is held. Within a vault a later
//!   batch never has an earlier time of ingest than one it waited for, as long
//!   as the clock of the database server does not step back. The start of the
//!   transaction would not do: it comes before the wait for the lock.
//! - The outcome of a batch is built before the commit. If a returned row is no
//!   domain value, or the plan refuses the answer, the transaction rolls back
//!   and nothing is stored.
//! - A page is checked before it is a page. The session order, the effective
//!   time and the filter of a search are written in SQL as well as in the core,
//!   because an index read needs them in the statement; each is written once in
//!   `sql`, and a unit test ties the order to the field order of a session
//!   cursor and the effective time to the index expression of the migration. The
//!   rows a statement returns are then checked against the core's own rules
//!   (`page` says which), and a row that breaks one is refused. Which rows a
//!   statement leaves out is decided by the SQL alone, and the contract suite
//!   guards it.
//! - An entry is read back as it was put: the raw bytes from the exact-bytes
//!   column when there is one, else from the text column, and the identifier
//!   computed again from the entry and compared with the stored one. A row that
//!   disagrees with its identifier is [`StoreError::Corrupt`].
//! - No time outside the domain's range is in a row: the migration's `CHECK`s
//!   keep it out, so every row the store reads decodes (`row` says why).
//!
//! What a user of the store needs (tables, indexes, search, times, cancellation,
//! errors and their fixes, migrations, the measurement) is in the documentation
//! of [`PgStore`].

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use sesslog_core::app::{
    EntryIdSet, Holding, Page, PutOutcome, PutPlan, RangeFilter, SearchQuery, SessionScan, Store,
    StoreError, StoredEntry,
};
use sesslog_core::domain::{
    Entry, EntryId, IngestSeq, RangeCursor, SearchCursor, SessionCursor, TimeCursor, VaultId,
};
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::{Connection, PgConnection, PgPool, PgTransaction};
use tokio::runtime::Handle;
use tokio::sync::Notify;

use self::lock::{VaultLocked, lock_vault};
use self::row::{
    BatchColumns, EntryRow, InsertedRow, RangeBinds, SearchBinds, SessionBinds, cursor_binds,
    entry_id_bind, fetch_limit, range_after, range_binds, search_before, search_binds,
    session_binds, store_error, time_before, vault_uuid,
};
use self::sql::{
    BATCH_SETTINGS, GET, PUT_BATCH, RANGE_AFTER, RANGE_FIRST, READ_TIMEOUT, SEARCH_BEFORE,
    SEARCH_FIRST, SEARCH_TIME_BEFORE, SEARCH_TIME_FIRST, SESSION_ALL, SESSION_ALL_AFTER,
    SESSION_STREAM, SESSION_STREAM_AFTER,
};

mod connect;
mod grants;
mod heads;
mod held;
mod lock;
mod page;
pub(crate) mod row;
pub(crate) mod sql;
mod tags;

pub use self::connect::{Ahead, ConnectError};
pub use self::grants::{GrantError, RUNTIME_GRANTS, grant_runtime_role};

/// The migrations of the store, embedded in the crate.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// The storage port of `sesslog-core` on PostgreSQL.
///
/// A store is made by [`PgStore::open`] (which applies the migrations) or by
/// [`PgStore::connect`] (which only checks them) over a connection pool, and it
/// is cheap to clone: the clones share the pool. The pool stays the caller's:
/// the caller builds it from its configuration and closes it, and the store has
/// no `close` and does no I/O when dropped.
///
/// It implements [`Store`]: `put_batch` takes the lock of the vault and stores
/// the batch in one statement, so within a vault the ingest sequences rise in
/// the order of commits, and both times of an entry come back exactly as they
/// were put. A read goes through an index, and the rows it returns are checked
/// against the rules of the core before they become a page.
///
/// It also implements [`SessionList`](crate::sessions::SessionList), the session
/// list over `session_heads`, [`KeyStore`](crate::keys::KeyStore), the API
/// keys over `api_keys`, and [`AuditLog`](crate::audit::AuditLog), the audit
/// events over `audit_events`; the four share the pool. The method
/// [`PgStore::deployment_reach`] gives the reach that spans every vault, for the
/// command line, and [`PgStore::prune_audit_events`] takes it to delete old
/// audit events.
///
/// # Tables
///
/// - `vaults`: one row for each vault, made by the first batch put in it, or by
///   issuing its first key, both through the one fragment `ensure_vault!()`. The
///   storage port itself has no operation that registers a vault.
/// - `raw_entries`: one row for each entry, with its own arrival number
///   (`ingest_seq`, an identity column that is the primary key) and unique by
///   vault and entry identifier. It holds every field of the entry as a column
///   (host, profile, session, stream and slot as text), the text of the raw
///   entry as `raw` (`text`, never `jsonb`, which changes the order of keys and
///   the white space and refuses `\u0000`), the exact bytes as `raw_bytes` only
///   when `raw` is not them (bytes that are not UTF-8, or text with a NUL
///   character, which a `text` cannot hold), the size of the raw bytes, and the
///   time of ingest. No column but the arrival number has a default: the store
///   writes every field. The labels are `COLLATE "C"`, so a session scan orders
///   streams by the bytes of their text as the core does. The table refuses an
///   identifier of another length than 32 bytes, a negative size and a time
///   outside the domain's range. `raw` is stored in PostgreSQL's default way
///   (compressed out of line when large); the table is not partitioned.
/// - `session_heads`: one row for each session (by source and session text),
///   derived. A batch adds the rows it really inserted to it in its own
///   transaction, so a resend counts nothing twice. It holds the host and the
///   profile of the latest entry written to the session. The session list
///   ([`SessionList`](crate::sessions::SessionList)) reads it.
/// - `entry_tags`: the tags of an entry, made by the migration
///   `0004_create_tags.sql`, one row for each entry (by its arrival number) and
///   origin. The tags are one JSON object, each name a key and its values an
///   array of texts, so no name is a column. A row of the origin `derived`
///   names the rules that made it (`claude-code/1`) and is written by the
///   statement of the batch that stores the entry, from
///   `sesslog_core::infra::derive`; a row with no rules (`rules` is NULL, which
///   the migration `0005_relax_entry_tags_rules.sql` allows) has not been
///   derived by any rules yet. The task of `serve` ([`reconcile`](crate::reconcile),
///   through [`Behind`](crate::reconcile::Behind)) replaces the rows that rules
///   of a lower version made and those with no rules, and leaves a row of a
///   higher version, or of a rules text it does not know, as it is. A row of
///   the origin `added` has no rules, which the constraint asks, and nothing of
///   the store writes or replaces it. `raw_entries` is not changed by either.
/// - `session_tags`: the many-valued tags of a session, of the same migration,
///   one row for each session (vault, source, session text), name, value and
///   origin: of the origin `derived`, each `path` the session touched and each
///   `subagent` stream; of the origin `added`, what a person or an agent
///   added. The schema checks the name and the value as the core does, so no
///   row reads back as something that is no tag. A batch inserts the values of
///   the entries it stored that are not there yet, without reading the others.
/// - `session_facts`: one bounded row for each session: the facts its
///   single-valued tags are folded from (`SessionFacts`, as JSON), the rules
///   that folded them, the number of entries folded (`folded`), the number of
///   its `subagent` rows (`subagents`), and its single-valued tags (`title`,
///   `directory`, `driver`, `subagents`) as a JSON object. A batch merges the
///   facts of the entries it stored into a row of this binary's rules, in its
///   transaction, and leaves a row of other rules as it is; a row of rules of a
///   lower version than this binary's, or of this binary's rules whose `folded`
///   is not the session's `entry_count`, is behind, and the task of `serve`
///   folds it again from every entry of the session. A
///   row of a higher version, or of a rules text this binary does not know, is
///   not behind however far its count lags, and is left as it is, with the
///   session's value rows. The session list shows the single-valued tags
///   and a bounded part of the rows of `session_tags` of both origins.
/// - `api_keys`: one row for each API key, made by the migration
///   `0002_create_api_keys.sql`. It holds the key's vault, the prefix of its
///   token (to tell keys apart), the SHA-256 of the token (unique, 32 bytes:
///   the token itself is never stored), a label, the scopes, the time it was
///   made, its expiry and revocation, the key that issued it over HTTP
///   (`issued_by`, null when the command did), and `last_used_at`, the time of
///   the last request that authenticated with the key, null before the first.
///   `last_used_at` is written by the use record of every authenticated request
///   and by nothing else, takes part in no decision of authentication, and is
///   in no index; a use whose write failed is not recorded. No column has a
///   default, and the table refuses a hash of another length and a time outside
///   the domain's range. `issued_by` is a foreign key to the issuing key, but
///   nothing in the schema says the issuer is of the same vault as the key it
///   issued: the reach alone (`VaultReach::of`) keeps it so, as the key is issued
///   in the reach's vault by the reach's key. The key store (`keys::pg`) reads
///   and writes the table.
/// - `audit_events`: one row for each audit event, made by the migration
///   `0003_create_audit_events.sql` and only ever added to. It holds the
///   event's kind and outcome (checked as pairs), its time from the service's
///   clock, the vault (null exactly for an unknown token), the actor and the
///   acting key, the target key, the scope, the scopes granted, and for a
///   failure the start of its minute; each is present exactly for the kinds
///   that have it, and the table refuses the rest. Its identifier is an
///   identity the service never chooses, and no column has another default.
///   It has no foreign key to `api_keys`, so an event outlives its key's row.
///   Statement-level triggers refuse every update and refuse a delete or a
///   truncate to a role that is not a member of the table's owner. The module
///   doc of [`audit`](crate::audit) says what an event holds and how a flood is
///   bounded, and the crate doc says which roles a deployment sets up. The audit
///   log (`audit::pg`) reads and writes the table; the key store writes the
///   event of a key change in the transaction of the change. It needs
///   PostgreSQL 15 or later, for the unique index that treats nulls as equal.
///
/// The entries are readable by the database, and by whoever operates it: that is
/// what search is made of. The crate doc says what protects them.
///
/// # Indexes
///
/// Every statement of the store reads through an index.
///
/// | Statement | Index | Cost |
/// |---|---|---|
/// | conflict check of the batch insert, `get_by_id`, `held` | `uq_raw_entries_entry`, unique on `(vault_id, entry_id)` | one lookup for each entry, and for each identifier asked |
/// | `scan_session` | `idx_raw_entries_session_scan`: equality on vault, source and session (and stream), a row comparison for the cursor, the order from the index, no sort | the rows of the page, and one more |
/// | `scan_range` | `idx_raw_entries_vault_ingest_seq`: a range on the cursor, the order from the index, no sort; the source and the window are filters. The primary key gives the same order with the vault as a filter, and the planner takes it when its statistics say the vault holds most of the rows | the rows from the cursor to the last match of the page |
/// | `search` | `idx_raw_entries_raw_trgm`, a trigram index on `raw`, when the planner takes it (see Search); else `idx_raw_entries_vault_ingest_seq`, read backward, with the text as a filter; each tag filter a lookup by the primary key of `entry_tags` or `session_tags` for each row read | see Search |
/// | `search_by_time` | as `search`, then a sort of the rows that pass by effective time: no index gives that order across sources | every row that passes, sorted |
/// | the derived row of an entry, written by a batch or by the task | the primary key of `entry_tags`, `(ingest_seq, origin)` | one lookup for each entry |
/// | the facts rows of a batch's sessions | the primary key of `session_facts` | one lookup for each session |
/// | the value rows a batch adds | the primary key of `session_tags`, `(vault_id, source, session, name, value, origin)`, for the conflict | one lookup for each value of the batch |
/// | the session list's tags | the primary keys of `session_facts` and of `session_tags` (a prefix: the session) | the session's value rows, of which a bounded part is returned |
/// | the task's `fill`: the placing of the entries of one window of arrival numbers that have no derived row (`FILL`) | the range of the window in the primary key of `raw_entries`, anti joined against the same range of the primary key of `entry_tags` (both bounds are written on both tables); the insert of a row is by the primary key too; then the primary key of `raw_entries` read from its end, one row, for the highest arrival number | the entries of the window, once a step; every entry once a round of the windows, which go round again and again |
/// | the task's `entries`, of the class `NotDerived` (no rules yet) | `idx_entry_tags_not_derived`, partial on `origin = 'derived' AND rules IS NULL`, read in the order of the arrival numbers from the last read, and the primary key of `raw_entries` for each. The bound on the arrival number is written on both tables, so no sort and no read again from the start for each page | the rows of the class, in order, a page a step; a class with none behind is one read of its index |
/// | the task's `entries`, of a class `Lower(r)` (rules of a lower version, one class for each text) | `idx_entry_tags_derived_rules`, partial on `origin = 'derived' AND rules IS NOT NULL`, equality on the rules text and then the arrival numbers in order, and the primary key of `raw_entries` for each | as for `NotDerived`, for each class: no row of another rules text is read |
/// | the guarded write of the derived rows of a page | the primary key of `entry_tags`; the guard reads the row it conflicts with | one lookup for each row of the page |
/// | the task's `sessions` | `session_heads` read whole, of every vault, with the primary key of `session_facts` for each (no index is added: one row for each session) | every session, once a pass |
/// | the task's `fold_read` of a session behind | `idx_raw_entries_session_scan`, in one repeatable-read snapshot, a page at a time | every entry of the session, once |
/// | the read of a session's facts row under the lock, by the task's `fold_write` | the primary key of `session_facts` | one lookup for each session finished |
/// | the session list | `idx_session_heads_vault_last_ingest_seq`: equality on the vault, the order from the index, no sort | the rows of the page, and one more |
/// | the key lookup of each request | the unique index on `api_keys.secret_hash` | one lookup |
/// | the use record of a key | the primary key of `api_keys` | one lookup |
/// | the key list of a vault | `idx_api_keys_vault` | the keys of the vault |
/// | the audit events of a vault, newest first | `idx_audit_events_vault`: equality on the vault, the identifier descending, no sort | the rows of the page, and one more |
/// | the audit events of every vault, newest first | the primary key of `audit_events`, read backward, no sort | the rows of the page, and one more |
/// | the failure insert of an event | `uq_audit_events_failure_window`, which is what a second failure of one minute conflicts with | one lookup |
/// | the prune of audit events | `idx_audit_events_occurred_at` | the events older than the cut-off |
/// | none of the port | `idx_raw_entries_source_time`, `idx_raw_entries_slot_rev`, `idx_raw_entries_host`, `idx_raw_entries_profile` | written by every insert |
/// | none of the port | `idx_session_heads_recent` | written by every batch, read by no statement |
///
/// The first two of the unused indexes serve readers that select the entries of
/// a source by time and that read the latest revision of a slot, and the host and
/// profile ones serve a reader that narrows by machine or account. No statement
/// of the store uses them. They are kept because adding an index to a large table
/// later is the costly way round.
///
/// A range scan with a sparse filter reads more than the rows of its page: it
/// reads every row from the cursor on and applies the source and the window to
/// each, until it has the rows of the page and one more. A source that is rare
/// in a vault, or a window far from the cursor, can make one page read most of
/// the vault. An index on `(vault_id, source, ingest_seq)` would bound that for
/// a source, and the schema has none.
///
/// # Search
///
/// A search is one statement: the entries of the vault whose `raw` is `ILIKE`
/// the search text, with `%`, `_` and `\` in the text escaped so that they match
/// themselves, and the filter (source, host, profile, session, window) as plain
/// predicates, newest first by arrival number, one row more than the page, and
/// below the cursor when there is one. The match is a substring compared without
/// regard to the case of an ASCII letter, which is the port's rule. The text it
/// reads is the entry's search text (`Raw::search_text`): the bytes read as
/// UTF-8 with invalid sequences replaced and every NUL character removed, which
/// is what the column `raw` holds for an entry whose bytes are not the text. A
/// search text can therefore match across a removed NUL, as it does in the
/// core. `ILIKE` also folds the case of other letters by the database's
/// character type, so a search for `é` may also find `É`; the port leaves that
/// to the store.
///
/// Both search statements are run without a prepared statement kept for reuse
/// (`persistent(false)`), so that each text is planned with its value in view
/// (a plan made for any text would not know whether the pattern has trigrams).
/// The trigram index is over every vault of the table, so a term that is rare
/// in one vault and common in the others reads the rows of the others too.
///
/// What a search costs depends on the text and on the database:
///
/// - **A text of three characters or more** can be answered from the trigram
///   index `idx_raw_entries_raw_trgm`, which reads only the rows that hold every
///   trigram of the text. Whether the planner takes it, or reads the entries of
///   the vault backward from the newest and stops after a page, is its choice by
///   its statistics: a rare text favours the index, a common one the backward
///   read.
/// - **A text of fewer than three characters** has no trigram, so the index
///   cannot serve it: it is answered by reading every row of the vault from the
///   newest back until the page is full, which for a text that few entries hold
///   is every row.
/// - **A database whose character type is `C`** may not index text outside ASCII
///   by trigram: `pg_trgm` takes a character that is not a letter or a digit in
///   the type for a separator, and in `C` every character outside ASCII is none.
///   A Japanese term is then answered by reading every row, like a short one.
///   Make the database with a UTF-8 character type (`en_US.UTF-8`, `C.UTF-8`, or
///   an ICU locale) for search over such text; `tests/postgres_contract.rs` asks
///   the test database whether `show_trgm` of a Japanese word of three
///   characters returns trigrams.
///
/// The labels of an entry are `COLLATE "C"` whatever the database's collation is,
/// so the order of a session scan does not depend on it.
///
/// **Tags.** A search can keep to the tags of the entry and to the tags of its
/// session (`SearchQuery::tags`, `SearchQuery::session_tags`). Each filter is
/// one fixed predicate over its pairs bound as two arrays of names and values:
/// no name of the filter may lack a tag row, of either origin, that holds one
/// of its values under that name (`TagFilter::matches`). A row of the search
/// reads the tag rows of its entry and of its session by their primary keys, so
/// a tag filter narrows what is returned, not what is read: a filter by tags
/// alone reads the vault's rows from the newest back until the page is full.
/// No index serves a tag; that is speed, which an index added later gives
/// without changing an answer.
///
/// **Without a text.** A search by tags alone binds the empty text. The text's
/// condition is `$2 = '' OR raw ILIKE …`, which the planner folds with the
/// value in view: with no text the `ILIKE` is gone, so no row's text is read
/// or detoasted for it, and the same statements serve both.
///
/// **A bound in the database.** A search, by arrival or by time, and the
/// session list run in a transaction whose `statement_timeout` is the store's
/// read timeout ([`PgStore::with_read_timeout`]); `serve` sets it to the time a
/// request has to be answered. A filter by tags alone, or the sort of a search
/// by time, can read every row of a vault; when that takes longer than the
/// request may, PostgreSQL stops the statement and gives the connection back to
/// the pool, and the read is [`StoreError::TimedOut`] (`503 timeout`). The
/// statements of a batch have no such bound; those of the task of `serve` have
/// the limits of its own values (`reconcile`), set at the head of each of its
/// transactions.
///
/// **By time.** `search_by_time` lists by the effective time (the event time,
/// or the observed time of an entry that has none, the time the window is
/// placed by), then by arrival number, both descending, and goes on below the
/// time and the arrival number of its cursor. An entry of the harness's
/// bookkeeping often has no event time, so it is placed at the time it was
/// collected; a search that keeps to the conversation (`layer=conversation`)
/// leaves such entries out.
///
/// # The cost of a write
///
/// Most of the time of a batch is the trigram index, and most of that is
/// reading the pages of the index. Each batch sets, for its own transaction,
/// how long the index's list of pending entries may grow before it is merged
/// into the index, and how much memory the merge may use;
/// `sql::BATCH_SETTINGS` holds the values and why. The longer list is what
/// makes a write cheaper: a merge inserts the entries of the list trigram by
/// trigram, so the more entries it holds, the fewer times a page of the index
/// is visited for each. The store changes no setting of the database, and
/// needs none changed.
///
/// The derived rows of `entry_tags` add to the write of a batch: for each entry
/// stored, one row in the table's primary key and one in
/// `idx_entry_tags_derived_rules`, which is partial but holds nearly every
/// derived row, those of the current rules too, since a batch writes its rows
/// with rules. That index is ordered by the rules text and then the arrival
/// number, so its size grows with the rows of the table. A batch adds nothing to
/// `idx_entry_tags_not_derived`, which holds the rows with no rules.
///
/// One load, at the scale of one developer's machine, for orientation:
///
/// ```text
/// the logs    the session logs of a coding agent: about 4 GB of text in about
///             800,000 entries; half of the entries are under 2 KiB, one in ten
///             is over 11 KiB, and the largest are over 100 KiB
/// the server  a managed PostgreSQL 18 whose compute scales between 1 GB and
///             8 GB of memory and is suspended when idle, with about 300 MB of
///             shared buffers; the service beside it on one shared CPU
/// the load    every entry into empty tables in about 30 minutes: 400 entries
///             a second from the first to the last, a batch of 1,000 entries
///             in 2 to 3 seconds, a few over 10, the slowest 34
/// stored      a table of 2.7 GB (the text compressed by the database), a
///             trigram index of 3.2 GB, a database of 6.5 GB
/// a search    20 results in 0.5 to 7 seconds, right after the load
/// ```
///
/// With PostgreSQL's defaults for the two settings (4 MB each), the same load
/// took 72 minutes: 160 entries a second, slower as the index grew, and a page
/// of the index visited about 1,000 times for an entry, against about 200.
///
/// After the compute had been suspended, the first merge took 70 seconds for
/// under 2,000 new entries: the pages of the index it needed were read back
/// from storage. The merges after it took the usual time. A database that is
/// suspended when idle pays this once after each start, inside one batch
/// request.
///
/// The memory is per connection: batches of different vaults run at once, up
/// to the pool's size, and each may hold that memory for each sort and
/// aggregation of its statement and for the merge, so a database's memory is
/// sized for the pool's size times that.
///
/// To size a database: the trigram index takes about four fifths of the bytes
/// of the original text, and the table about two thirds, the text being
/// compressed by the database. A merge reads the index wherever the trigrams of
/// its entries fall, so a database whose memory is smaller than the index, as
/// the one above, reads pages from storage as it writes; the numbers above
/// include that.
///
/// # Times
///
/// A time is a `timestamptz` and travels in sqlx's binary form as microseconds,
/// so neither a zone nor a rounding comes between the database and the domain.
/// Every time of an entry comes back exactly as it was put. The tables hold no
/// time outside the domain's range (years 1 to 9999): the migration refuses such
/// a time on write. In a database not made by these migrations, a row holding
/// `infinity` or a year past 9999 fails to decode, and the read is a
/// [`StoreError::Backend`].
///
/// # Runtime and cancellation
///
/// The store runs inside a tokio runtime, which sqlx needs anyway; `put_batch`
/// called outside one is a [`StoreError::Backend`].
///
/// A batch is written in a task spawned on the runtime, and `put_batch` awaits
/// its handle. A caller that drops the future of `put_batch` (a client that hung
/// up) leaves the task to run the transaction to its commit or its rollback, so
/// no transaction is left half done by a dropped future. A write that finishes
/// after its caller left is harmless: the put is idempotent, and a resend is
/// answered `AlreadyStored`. If the runtime shuts down, the connection of the
/// task is dropped, and PostgreSQL rolls back a transaction whose connection is
/// gone, which releases the lock. The reads are single statements and are safe
/// to drop.
///
/// # Migrations
///
/// The schema is made and changed only by the files under `migrations/`, which
/// the crate embeds. [`PgStore::open`] runs them on a connection of the pool.
/// sqlx keeps the applied ones in its own table `_sqlx_migrations`, and it takes
/// an advisory lock while it migrates, so two processes that start together do
/// not both migrate. Opening a migrated database again changes nothing. A
/// failure is an [`OpenError`]. The role that runs them must be able to create
/// tables, including sqlx's own, and the extension `pg_trgm` (`CREATE` on the
/// database is enough, the extension being trusted; otherwise a superuser makes
/// it once beforehand and the migration finds it).
///
/// The migration of the tags (`0004_create_tags.sql`) makes two empty tables
/// and changes none of the earlier ones. A store that already held entries has
/// their tags made by the task of `serve` ([`reconcile`](crate::reconcile)) as
/// its windows of fill come round to them; until then a search by tags does not
/// find them, and their sessions show no tags. (A command, `sesslog-server admin
/// derive`, did that work once and was removed: the running service is its one
/// owner.)
///
/// Two migrations follow it, cut so that a running service is not stopped for
/// long, and they place no row. `0005_relax_entry_tags_rules.sql` changes the
/// constraint on the rules of `entry_tags`, from "a derived row names its rules"
/// to "an added row names none", and nothing else; neither of its statements
/// reads the table. `0006_index_entry_tags_rules.sql` validates the new
/// constraint, which stops neither reads nor writes and always passes, and
/// builds the two partial indexes; while it builds them the writes to
/// `entry_tags` (a batch) wait, and the reads do not. Each begins by bounding its
/// wait for the lock of the table: the ALTERs of 0005 take the lock that stops
/// every use of the table, and an index build takes the lock that holds back
/// writes, and before they have it they wait for what is running on the table
/// while every request that comes after queues behind them. When the lock is not
/// had in time a migration fails (the database's error code `55P03`), changes
/// nothing and leaves no record, and `sesslog-server migrate` says to run it
/// again; a running service waited that long at most. A batch or a search that
/// runs longer than the wait can make a migration fail, more than once while
/// entries arrive and searches run, so migrate when little arrives; the
/// autovacuum that prevents wraparound can hold the table too, and is a cause of
/// a wait of the same kind. With 0005 applied and 0006 not, a binary that embeds
/// both refuses to start (it names 0006 as not applied), and the previous
/// binary, which embeds neither, starts; the fix is to run `migrate` again. An
/// entry with no derived row
/// stays without one, in no class and in no tag filter, until a window of fill
/// of the task comes round to it, at most one round.
///
/// [`PgStore::connect`] applies nothing. It reads `_sqlx_migrations` through
/// sqlx's own `Migrate` (the dirty flag and the applied versions with their
/// checksums), compares them with the embedded migrations, skipping down
/// migrations as sqlx's run does, and writes nothing: no table, no row. A role
/// that may only select from the table can open the store this way. A database
/// that does not match is a [`ConnectError`]. Every embedded migration must be
/// applied as embedded; migrations later than all of them may be applied too
/// ([`PgStore::migrations_ahead`]), and one the binary does not embed that is
/// not later than all it embeds is [`ConnectError::Foreign`].
///
/// # A migration adds first
///
/// An upgrade may stop between its migration and its deploy, and the service
/// that is running (or one that starts again) is then the previous binary on the
/// schema after the migration. So the rule for every migration:
///
/// - The binary before a migration runs on the schema after it: it can still
///   read what it reads and write what it writes.
/// - A change it cannot run on comes in a later migration, in a release after
///   the one whose binary stopped needing the old shape: dropping or renaming a
///   table or a column, changing a column's type, a constraint that narrows what
///   it writes (`NOT NULL`, a check, a unique index over what it may repeat), a
///   new column that is `NOT NULL` with no default.
/// - A value the binary before cannot read is read before it is written: a new
///   name of a scope, of a kind or of any text the stored rows are checked
///   against is first understood by a release, and written only by a later one.
///   The rows a binary cannot read are `Corrupt` to it.
/// - A rollback is the previous image deployed again, and it holds for as long as
///   the newer binary has written nothing the previous one cannot read, which
///   the rule above is there to keep. No down migration is written: the schema
///   only moves forward.
///
/// The check at start cannot know what a later migration does; the rule is kept
/// by whoever writes the migration. A unit test (`a_migration_adds_first`) reads
/// the text of every embedded migration and fails on `DROP TABLE`, `DROP
/// COLUMN`, `RENAME`, `ALTER COLUMN ... TYPE` and `SET NOT NULL`; a migration
/// that needs one is entered in the test's list by its version with the sentence
/// that says from which release no binary needs the old shape. The test does not
/// see a check or a unique index that narrows, a new `NOT NULL` column with no
/// default, or a value the previous binary cannot read (which is in no
/// migration's text): those are kept by review.
///
/// # Errors
///
/// - [`OpenError`], from [`PgStore::open`]: see its documentation for the fix.
/// - [`ConnectError`], from [`PgStore::connect`]: a database never migrated, a
///   migration not applied (the first is named), applied with other text, left
///   half done, or one the binary does not embed that is not later than all it
///   embeds (a database of another line), or a migration table that could not
///   be read. Each case says what to run. Later migrations are not an error.
/// - [`AuditError`](crate::audit::AuditError), from the audit log and the prune,
///   with the meanings of the store's two variants of the same names: `Backend`
///   when the database failed, could not be reached, or refused the role (a
///   prune by the runtime role), and `Corrupt` when a stored row is no audit
///   event.
/// - [`StoreError::Backend`]: the database failed or could not be reached (a
///   retry may help); the pool timed out waiting for a connection (every writer
///   waiting for the lock of a vault holds a connection, so raise the pool's
///   size or lower the number of writers); `put_batch` was called outside a
///   tokio runtime (call it inside one); the task of a batch panicked or was
///   cancelled; or a page broke a rule of the core, which the error names (a
///   statement of this store disagrees with the core: report it, a retry
///   returns the same).
/// - [`StoreError::Corrupt`]: a stored value is no domain value, such as a code
///   no version of the domain knows, or an entry whose columns no longer give
///   the identifier it was stored under. The read is refused and reading again
///   returns the same value.
/// - [`StoreError::SequenceExhausted`]: the sequence of the table reached its
///   limit. The batch stored nothing. Do not retry.
/// - [`StoreError::TimedOut`]: a search or the session list ran longer than the
///   read timeout and PostgreSQL stopped it (SQLSTATE `57014`). Narrow the
///   search (a text, a source, a window, a session), or raise the request's
///   time of `serve`.
/// - [`KeyStoreError`](crate::keys::KeyStoreError), from the key store, with the
///   same two meanings as the first two variants above: `Backend` when the
///   database failed, could not be reached, or the pool timed out (a retry may
///   help), and `Corrupt` when a stored key is no domain value, such as a scope
///   no version of the service knows. Reading again returns the same value.
///
/// # Measurement
///
/// Two batches for one vault do not run at once. How long a batch waits for the
/// lock of its vault when writers meet is measured by `tests/lock_wait.rs` in
/// this crate, which no recipe runs. It writes batches of two sizes (a typical
/// batch, and a large one) with one writer, with three writers on one vault, and
/// with three writers on three vaults, and prints the median, the 95th
/// percentile and the longest time of one `put_batch` for each. To run it, point
/// `SESSLOG_TEST_DATABASE_URL` at a PostgreSQL server and run:
///
/// ```text
/// SESSLOG_TEST_DATABASE_URL=postgres://... \
///     cargo test -p sesslog-server --release --test lock_wait -- --ignored --nocapture
/// ```
///
/// The times depend on the machine, the database and the size of the entries, so
/// this document gives none: run it where the service runs. DEC-1 keeps the lock
/// while the 95th percentile of three writers on one vault is under one second.
#[derive(Debug, Clone)]
pub struct PgStore {
    /// The pool of the store. The key store of the crate (`keys::pg`) runs its
    /// statements on it too.
    pub(crate) pool: PgPool,
    /// The longest a search or the session list may run in the database, or
    /// `None` for no bound ([`PgStore::with_read_timeout`]).
    pub(crate) read_timeout: Option<Duration>,
    /// The notice a batch that left a session behind rings after its commit, or
    /// `None` for none ([`PgStore::with_behind_notice`]).
    pub(crate) behind_notice: Option<Arc<Notify>>,
    /// The applied migrations later than every one the crate embeds, as
    /// [`PgStore::connect`] found them; empty for a store from
    /// [`PgStore::open`].
    pub(crate) ahead: Ahead,
}

/// The migrations of the store could not be applied.
///
/// The source is the error of sqlx. Check that the database is reachable and
/// that its user may create tables and the extension `pg_trgm`. sqlx refuses a
/// migration that was applied with other text, and a database migrated by a newer
/// version of this crate: never edit a migration that was released, add a new
/// one, and run a store that is at least as new as its database.
#[derive(Debug, thiserror::Error)]
#[error("the migrations of the store could not be applied")]
pub struct OpenError(#[source] MigrateError);

impl PgStore {
    /// Applies the migrations built into the crate to the database of `pool`,
    /// and gives the store over that pool. Opening a migrated database again
    /// changes nothing. The role of `pool` must be able to create and change
    /// tables: this is what `sesslog-server migrate` runs, and what a
    /// development setup or a test with one role runs before it serves.
    pub async fn open(pool: PgPool) -> Result<Self, OpenError> {
        MIGRATOR.run(&pool).await.map_err(OpenError)?;
        Ok(Self {
            pool,
            read_timeout: None,
            behind_notice: None,
            ahead: Ahead::default(),
        })
    }

    /// The store, with a search and the session list stopped in the database
    /// after `limit`: each runs in a transaction whose `statement_timeout` is
    /// `limit`, and a statement it stops is [`StoreError::TimedOut`]. `serve`
    /// gives the time a request has to be answered, so the database does not go
    /// on with a read whose answer will not be sent and gives its connection
    /// back to the pool. A store made without it has no bound.
    pub fn with_read_timeout(self, limit: Duration) -> Self {
        Self {
            read_timeout: Some(limit),
            ..self
        }
    }

    /// The store, with a batch that left a session behind ringing `notice`
    /// ([`Notify::notify_one`]) once its commit has passed: when it met a facts
    /// row of a lower version, or one it could not read and wrote its own share
    /// alone. `serve` gives the notice of the task that brings the derived tags
    /// in line ([`reconcile::run`](crate::reconcile::run)), which a notice wakes
    /// from its long sleep. A batch that left a row of a higher version, or made
    /// a row that was not there, does not ring it, and neither does a store made
    /// without it.
    pub fn with_behind_notice(self, notice: Arc<Notify>) -> Self {
        Self {
            behind_notice: Some(notice),
            ..self
        }
    }

    /// A transaction for one read, with the store's read timeout set for it.
    async fn read_transaction(&self) -> Result<PgTransaction<'static>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        if let Some(limit) = self.read_timeout {
            let millis = limit.as_millis().max(1).to_string();
            sqlx::query(READ_TIMEOUT)
                .bind(millis)
                .execute(&mut *tx)
                .await
                .map_err(store_error)?;
        }
        Ok(tx)
    }

    /// Gives the store over `pool` without applying any migration, only when
    /// the database holds every migration the crate embeds, as embedded, and
    /// none left half done.
    ///
    /// Migrations later than every one the crate embeds may be applied too: an
    /// upgrade that stopped after its migration leaves the previous binary
    /// running on a schema one step ahead, and it starts again. They are kept
    /// ([`PgStore::migrations_ahead`]) and nothing is answered differently
    /// because of them. An applied migration the crate does not embed that is not
    /// later than all it embeds is a database of another line
    /// ([`ConnectError::Foreign`]).
    ///
    /// It reads sqlx's own table of applied migrations and writes nothing, so a
    /// role that may only select from it can serve; `serve` and the `admin`
    /// commands open the store this way. Down migrations are skipped, as sqlx's
    /// own run skips them. A database that does not match is a
    /// [`ConnectError`], whose cases say what to run: the migrations are applied
    /// by [`PgStore::open`], through `sesslog-server migrate`.
    pub async fn connect(pool: PgPool) -> Result<Self, ConnectError> {
        let applied = connect::read_applied(&pool).await?;
        let ahead = connect::verify(&connect::embedded(), applied.as_ref())?;
        Ok(Self {
            pool,
            read_timeout: None,
            behind_notice: None,
            ahead,
        })
    }

    /// The versions of the applied migrations later than every one the crate
    /// embeds, as [`PgStore::connect`] found them, in order: empty when the
    /// database holds exactly the embedded migrations (and always for a store
    /// from [`PgStore::open`]). A store that is ahead runs as the previous
    /// version of an upgrade.
    pub fn migrations_ahead(&self) -> &Ahead {
        &self.ahead
    }

    /// The rows of a session scan, which the checks of `page` have not seen yet.
    async fn session_rows(
        &self,
        vault: VaultId,
        scan: &SessionScan,
        after: Option<&SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Vec<EntryRow>, StoreError> {
        let vault = vault_uuid(vault);
        let SessionBinds {
            source,
            session,
            stream,
        } = session_binds(scan);
        let fetch = fetch_limit(limit);
        let rows = match (stream, after.map(cursor_binds)) {
            (None, None) => {
                sqlx::query_as::<_, EntryRow>(SESSION_ALL)
                    .bind(vault)
                    .bind(source)
                    .bind(session)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            (None, Some(cursor)) => {
                sqlx::query_as::<_, EntryRow>(SESSION_ALL_AFTER)
                    .bind(vault)
                    .bind(source)
                    .bind(session)
                    .bind(cursor.stream)
                    .bind(cursor.seq)
                    .bind(cursor.ingest_seq)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            (Some(stream), None) => {
                sqlx::query_as::<_, EntryRow>(SESSION_STREAM)
                    .bind(vault)
                    .bind(source)
                    .bind(session)
                    .bind(stream)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            (Some(stream), Some(cursor)) => {
                sqlx::query_as::<_, EntryRow>(SESSION_STREAM_AFTER)
                    .bind(vault)
                    .bind(source)
                    .bind(session)
                    .bind(stream)
                    .bind(cursor.stream)
                    .bind(cursor.seq)
                    .bind(cursor.ingest_seq)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
        };
        rows.map_err(store_error)
    }

    /// The rows of a range scan, which the checks of `page` have not seen yet.
    async fn range_rows(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Result<Vec<EntryRow>, StoreError> {
        let vault = vault_uuid(vault);
        let RangeBinds {
            source,
            since,
            until,
        } = range_binds(&filter)?;
        let fetch = fetch_limit(limit);
        let rows = match after.map(range_after) {
            None => {
                sqlx::query_as::<_, EntryRow>(RANGE_FIRST)
                    .bind(vault)
                    .bind(source)
                    .bind(since)
                    .bind(until)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
            Some(after) => {
                sqlx::query_as::<_, EntryRow>(RANGE_AFTER)
                    .bind(vault)
                    .bind(after)
                    .bind(source)
                    .bind(since)
                    .bind(until)
                    .bind(fetch)
                    .fetch_all(&self.pool)
                    .await
            }
        };
        rows.map_err(store_error)
    }

    /// The rows of a search, by arrival or by time, which the checks of `page`
    /// have not seen yet. Every search statement takes the same twelve
    /// parameters first (`sql::search_head!`), then its cursor, then its limit.
    async fn search_rows(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        order: SearchOrder,
    ) -> Result<Vec<EntryRow>, StoreError> {
        let SearchBinds {
            text,
            source,
            host,
            profile,
            session,
            since,
            until,
            tag_names,
            tag_values,
            session_tag_names,
            session_tag_values,
        } = search_binds(query)?;
        let statement = match order {
            SearchOrder::Arrival(None) => SEARCH_FIRST,
            SearchOrder::Arrival(Some(_)) => SEARCH_BEFORE,
            SearchOrder::Time(None) => SEARCH_TIME_FIRST,
            SearchOrder::Time(Some(_)) => SEARCH_TIME_BEFORE,
        };
        let head = sqlx::query_as::<_, EntryRow>(statement)
            .persistent(false)
            .bind(vault_uuid(vault))
            .bind(text)
            .bind(source)
            .bind(host)
            .bind(profile)
            .bind(session)
            .bind(since)
            .bind(until)
            .bind(tag_names)
            .bind(tag_values)
            .bind(session_tag_names)
            .bind(session_tag_values);
        let cursored = match order {
            SearchOrder::Arrival(None) | SearchOrder::Time(None) => head,
            SearchOrder::Arrival(Some(before)) => head.bind(search_before(before)),
            SearchOrder::Time(Some(before)) => {
                let (time, ingest_seq) = time_before(before)?;
                head.bind(time).bind(ingest_seq)
            }
        };
        let mut tx = self.read_transaction().await?;
        let rows = cursored
            .bind(fetch_limit(limit))
            .fetch_all(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(rows)
    }
}

/// The order of a search and the cursor it reads before, which decide its
/// statement and the parameters after the twelve every search takes.
#[derive(Debug, Clone, Copy)]
enum SearchOrder {
    /// Newest first by arrival.
    Arrival(Option<SearchCursor>),
    /// Newest first by effective time.
    Time(Option<TimeCursor>),
}

/// The text of a batch over which its connection gives its buffers back: 1 MiB.
const SHRINK_AFTER: usize = 1 << 20;

/// Runs work that computes over every byte of a page or a batch (the rows of a
/// page are hashed again, a batch is turned into columns) on a blocking thread,
/// so that it does not hold a worker of the runtime. A join error is
/// [`StoreError::Backend`].
async fn blocking<T, F>(work: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StoreError> + Send + 'static,
{
    let runtime = Handle::try_current().map_err(|error| StoreError::Backend(Box::new(error)))?;
    match runtime.spawn_blocking(work).await {
        Ok(result) => result,
        Err(error) => Err(StoreError::Backend(Box::new(error))),
    }
}

/// Writes a batch in one transaction: the lock of the vault, the statement, the
/// outcome, and only then the commit.
///
/// It takes its connection with `acquire` and begins the transaction on it, so
/// the connection is still in its hands after the commit or the rollback: a batch
/// whose raw text is over [`SHRINK_AFTER`] gives the connection's buffers back
/// there, before the connection goes back to the pool and before the put
/// returns, while the reservation of the service's budget that counts the write
/// buffer is still held.
///
/// It runs in a task of its own, which is why it takes everything by value.
///
/// Once the commit has passed, a batch that left a session behind rings
/// `notice`: before the commit the task's list of sessions would not see the
/// session yet.
async fn write_batch(
    pool: PgPool,
    notice: Option<Arc<Notify>>,
    vault: VaultId,
    plan: PutPlan,
    columns: BatchColumns,
) -> Result<PutOutcome, StoreError> {
    let large = columns.raw_len() > SHRINK_AFTER;
    let mut connection = pool.acquire().await.map_err(store_error)?;
    let committed = run_batch(&mut connection, vault, plan, columns).await;
    if large {
        connection.shrink_buffers();
    }
    let (outcome, sessions) = committed?;
    if let (tags::Sessions::Behind, Some(notice)) = (sessions, notice) {
        notice.notify_one();
    }
    Ok(outcome)
}

/// The transaction of a batch on this connection, ended by commit or rollback,
/// and whether the batch left a session behind.
async fn run_batch(
    connection: &mut PgConnection,
    vault: VaultId,
    plan: PutPlan,
    columns: BatchColumns,
) -> Result<(PutOutcome, tags::Sessions), StoreError> {
    let mut tx = connection.begin().await.map_err(store_error)?;
    let outcome = match store_under_lock(&mut tx, vault, plan, columns).await {
        Ok(outcome) => outcome,
        Err(error) => {
            // arch-lint: allow(no-silent-result-drop) reason="the batch already failed and its error is returned; a rollback that fails too means the connection is gone, and PostgreSQL rolls back a transaction whose connection is gone"
            let _ = tx.rollback().await;
            return Err(error);
        }
    };
    tx.commit().await.map_err(store_error)?;
    Ok(outcome)
}

/// Everything of a batch that runs in its transaction before the commit: the
/// lock, the statement, and the outcome built from the rows it returned.
async fn store_under_lock(
    tx: &mut PgTransaction<'_>,
    vault: VaultId,
    plan: PutPlan,
    columns: BatchColumns,
) -> Result<(PutOutcome, tags::Sessions), StoreError> {
    let locked = lock_vault(tx, vault).await?;
    let (stored, sessions) = insert_batch(locked, columns).await?;
    Ok((plan.finish(stored)?, sessions))
}

/// The statement of a batch, which runs only for the vault locked and in the
/// transaction that holds the lock, and returns what it stored now and whether
/// it left a session behind.
///
/// Before it, the transaction is given the settings a write to the trigram
/// index runs under ([`BATCH_SETTINGS`] says which, and why those values); they
/// end with the transaction.
///
/// Each column is bound by value, so it is encoded into the arguments and freed
/// before the next is bound.
async fn insert_batch(
    locked: VaultLocked<'_>,
    columns: BatchColumns,
) -> Result<(Vec<(EntryId, IngestSeq)>, tags::Sessions), StoreError> {
    let (vault, connection) = locked.into_parts();
    sqlx::query(BATCH_SETTINGS)
        .execute(&mut *connection)
        .await
        .map_err(store_error)?;
    let clues = columns.clues;
    let rows = sqlx::query_as::<_, InsertedRow>(PUT_BATCH)
        .bind(vault_uuid(vault))
        .bind(columns.entry_id)
        .bind(columns.schema_ver)
        .bind(columns.source)
        .bind(columns.source_version)
        .bind(columns.host)
        .bind(columns.profile)
        .bind(columns.session)
        .bind(columns.parent_session)
        .bind(columns.stream)
        .bind(columns.slot)
        .bind(columns.seq)
        .bind(columns.workspace_hint)
        .bind(columns.source_updated_at)
        .bind(columns.event_time)
        .bind(columns.observed_at)
        .bind(columns.raw)
        .bind(columns.raw_bytes)
        .bind(columns.raw_size)
        .bind(columns.derived_rules)
        .bind(columns.derived_tags)
        .fetch_all(&mut *connection)
        .await
        .map_err(store_error)?;
    let stored = rows
        .into_iter()
        .map(InsertedRow::into_stored)
        .collect::<Result<Vec<_>, _>>()?;
    let sessions =
        tags::merge_sessions(connection, vault, tags::batch_sessions(clues, &stored)).await?;
    Ok((stored, sessions))
}

impl Store for PgStore {
    async fn put_batch(&self, vault: VaultId, batch: Vec<Entry>) -> Result<PutOutcome, StoreError> {
        let (plan, entries) = PutPlan::from_batch(batch);
        if entries.is_empty() {
            return plan.finish([]);
        }
        let columns = blocking(move || BatchColumns::from_entries(entries)).await?;
        let runtime =
            Handle::try_current().map_err(|error| StoreError::Backend(Box::new(error)))?;
        let task = runtime.spawn(write_batch(
            self.pool.clone(),
            self.behind_notice.clone(),
            vault,
            plan,
            columns,
        ));
        match task.await {
            Ok(outcome) => outcome,
            Err(error) => Err(StoreError::Backend(Box::new(error))),
        }
    }

    async fn get_by_id(
        &self,
        vault: VaultId,
        entry_id: EntryId,
    ) -> Result<Option<StoredEntry>, StoreError> {
        let row = sqlx::query_as::<_, EntryRow>(GET)
            .bind(vault_uuid(vault))
            .bind(entry_id_bind(entry_id))
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        blocking(move || page::checked_entry(vault, entry_id, row)).await
    }

    async fn scan_session(
        &self,
        vault: VaultId,
        scan: SessionScan,
        after: Option<SessionCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<SessionCursor>, StoreError> {
        let rows = self
            .session_rows(vault, &scan, after.as_ref(), limit)
            .await?;
        blocking(move || page::checked_session_page(vault, &scan, after.as_ref(), limit, rows))
            .await
    }

    async fn scan_range(
        &self,
        vault: VaultId,
        filter: RangeFilter,
        after: Option<RangeCursor>,
        limit: NonZeroU32,
    ) -> Result<Page<RangeCursor>, StoreError> {
        let rows = self.range_rows(vault, filter, after, limit).await?;
        blocking(move || page::checked_range_page(vault, &filter, after, limit, rows)).await
    }

    async fn search(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<SearchCursor>,
    ) -> Result<Page<SearchCursor>, StoreError> {
        let rows = self
            .search_rows(vault, query, limit, SearchOrder::Arrival(before))
            .await?;
        let query = query.clone();
        blocking(move || page::checked_search_page(vault, &query, before, limit, rows)).await
    }

    async fn held(&self, vault: VaultId, ids: &EntryIdSet) -> Result<Holding, StoreError> {
        held::held(&self.pool, vault, ids).await
    }

    async fn search_by_time(
        &self,
        vault: VaultId,
        query: &SearchQuery,
        limit: NonZeroU32,
        before: Option<TimeCursor>,
    ) -> Result<Page<TimeCursor>, StoreError> {
        let rows = self
            .search_rows(vault, query, limit, SearchOrder::Time(before))
            .await?;
        let query = query.clone();
        blocking(move || page::checked_time_page(vault, &query, before, limit, rows)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The migrations that need a statement the binary before them may not run
    /// on, by version, each with the sentence that says from which release no
    /// binary needs the old shape. Empty: every migration so far only adds or
    /// relaxes. See "A migration adds first" in the doc of [`PgStore`].
    const EXCEPTIONS: &[(i64, &str)] = &[];

    /// The statements of the rule's forms that `text` holds, compared without
    /// regard to case, to the spaces between the words, to comments and to
    /// punctuation: `DROP TABLE`, `DROP COLUMN`, `RENAME`, `ALTER COLUMN ... TYPE`
    /// and `SET NOT NULL`.
    fn breaking_forms(text: &str) -> Vec<&'static str> {
        let without_comments: String = text
            .lines()
            .map(|line| line.split("--").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let words: Vec<String> = without_comments
            .to_lowercase()
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect();
        let at = |i: usize| words.get(i).map(String::as_str);
        let mut found = Vec::new();
        for i in 0..words.len() {
            match (at(i), at(i + 1)) {
                (Some("drop"), Some("table")) => found.push("DROP TABLE"),
                (Some("drop"), Some("column")) => found.push("DROP COLUMN"),
                (Some("rename"), _) => found.push("RENAME"),
                (Some("set"), Some("not")) if at(i + 2) == Some("null") => {
                    found.push("SET NOT NULL");
                }
                (Some("alter"), Some("column")) => {
                    // ALTER COLUMN name [SET DATA] TYPE ...
                    let after_name = i + 3;
                    let is_type = at(after_name) == Some("type")
                        || (at(after_name) == Some("set")
                            && at(after_name + 1) == Some("data")
                            && at(after_name + 2) == Some("type"));
                    if is_type {
                        found.push("ALTER COLUMN ... TYPE");
                    }
                }
                _ => {}
            }
        }
        found
    }

    #[test]
    fn the_check_for_the_breaking_forms_finds_each_of_them() {
        for (text, form) in [
            ("DROP TABLE entries;", "DROP TABLE"),
            ("alter table t\n  drop   column c;", "DROP COLUMN"),
            ("ALTER TABLE t RENAME TO u;", "RENAME"),
            ("ALTER TABLE t RENAME COLUMN a TO b;", "RENAME"),
            (
                "ALTER TABLE t ALTER COLUMN c TYPE bigint;",
                "ALTER COLUMN ... TYPE",
            ),
            (
                "ALTER TABLE t ALTER COLUMN c SET DATA TYPE bigint;",
                "ALTER COLUMN ... TYPE",
            ),
            (
                "ALTER TABLE t ALTER COLUMN c SET\nNOT NULL;",
                "SET NOT NULL",
            ),
        ] {
            assert_eq!(breaking_forms(text), [form], "{text}");
        }
    }

    #[test]
    fn the_check_for_the_breaking_forms_passes_what_adds_or_relaxes() {
        for text in [
            "CREATE TABLE t (a int NOT NULL CHECK (jsonb_typeof(a) = 'object'));",
            "ALTER TABLE t DROP CONSTRAINT c;",
            "ALTER TABLE t ADD COLUMN c int;",
            "ALTER TABLE t ALTER COLUMN c DROP NOT NULL;",
            "CREATE INDEX CONCURRENTLY i ON t (a);",
            "-- DROP TABLE and RENAME in a comment, SET NOT NULL too\nSELECT 1;",
        ] {
            assert!(breaking_forms(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_migration_adds_first() {
        let mut breaking = Vec::new();
        for migration in MIGRATOR.iter() {
            let forms = breaking_forms(migration.sql.as_str());
            let excepted = EXCEPTIONS
                .iter()
                .any(|(version, sentence)| *version == migration.version && !sentence.is_empty());
            if !forms.is_empty() && !excepted {
                breaking.push((migration.version, migration.description.to_string(), forms));
            }
        }
        assert!(
            breaking.is_empty(),
            "a migration holds a statement the binary before it may not run on; the rule is \
             in the doc of `PgStore` (\"A migration adds first\"). Move it to a later migration, \
             or enter its version in EXCEPTIONS with the release from which no binary needs the \
             old shape: {breaking:?}"
        );
    }

    #[test]
    fn the_list_of_exceptions_is_empty_and_names_only_embedded_migrations() {
        assert!(EXCEPTIONS.is_empty());
        for (version, _) in EXCEPTIONS {
            assert!(
                MIGRATOR
                    .iter()
                    .any(|migration| migration.version == *version)
            );
        }
    }
}
