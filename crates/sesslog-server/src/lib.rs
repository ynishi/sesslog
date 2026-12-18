//! Hosted service of sesslog: the storage port of `sesslog-core` offered over
//! HTTP, to API keys that are scoped and revocable, and backed by PostgreSQL.
//!
//! The service stores the entries of AI coding harnesses as they were written,
//! in a PostgreSQL database that can read them, and returns them, searches them
//! and lists their sessions. An entry is one log line of a harness, with the
//! machine, the account and the session it came from; the service keeps it
//! unchanged, and search and the session list are derived from the stored
//! entries. What protects them is the transport (TLS to the service's proxy and
//! to the database), the API key and its scopes, and the operator of the
//! database, who can read them: the Security section says it plainly.
//!
//! # The store
//!
//! [`PgStore`] is the storage port, [`Store`](sesslog_core::app::Store), on
//! PostgreSQL, and also the key port ([`keys::KeyStore`]), the session list
//! ([`sessions::SessionList`]) and the audit log ([`audit::AuditLog`]). The
//! caller builds a connection pool and gives it to [`PgStore::open`], which
//! applies the migrations built into this crate and only then gives a store, or
//! to [`PgStore::connect`], which applies none and gives a store only over a
//! database that already holds every migration this crate embeds (and may hold
//! later ones, see [An upgrade](#an-upgrade)). It
//! passes the contract suite of `sesslog-core` (`app::contract`), search
//! included. The doc of [`PgStore`] gives its tables, indexes, search, times,
//! runtime, errors and the measurement of its lock.
//!
//! # HTTP API
//!
//! [`http::router`] serves the routes below over any backend that has the four
//! ports. Every path is under `/v1` but `/healthz`. An entry identifier in a path
//! is base64url without padding, the one text the stream format uses; a session,
//! a stream, a host and a profile are plain text as the harness and the collector
//! wrote them (in a path, percent-encoded: a session with a `/` in it is sent
//! with `%2F`; in a query string `+` is a space and a literal `+` is sent as
//! `%2B`, while in a path `+` is literal); a source is its canonical name (`claude-code`, `antigravity-cli`,
//! `opencode`); a time is `YYYY-MM-DDTHH:MM:SS.ffffffZ`. The vault of every
//! request is the vault of the key, never a value of the request; the stream
//! header of a batch names a vault, and one that is not the key's is refused. A
//! key is sent as `Authorization: Bearer <token>`.
//!
//! | Route | Scope | Request | Response |
//! |---|---|---|---|
//! | `POST /v1/entries:batch` | `ingest` | body: a stream, `Content-Type: application/x-ndjson` | `200`, JSON: the outcome of each entry |
//! | `POST /v1/entries:held` | `ingest` | JSON `{"vault", "entry_ids": [...]}`: 1 to 10,000 distinct identifiers, the vault the key's (`403 wrong_vault` otherwise) | `200`, JSON `{"vault", "count", "held"}`: a bitmap in the order asked of the identifiers the vault holds (`Cache-Control: no-store`); nothing is changed |
//! | `GET /v1/entries/{entry_id}` | `read` | none | `200`, a stream of one record; `404` when the vault holds none |
//! | `GET /v1/entries?after_ingest_seq=&source=&since=&until=&limit=` | `read` | all optional | `200`, a stream of records; headers `Sesslog-Next-After-Ingest-Seq` and `Sesslog-Resume-After-Ingest-Seq` |
//! | `GET /v1/sessions?cursor=&limit=` | `read` | optional | `200`, JSON `{"sessions": [...], "next_cursor": text or null}`, newest first |
//! | `GET /v1/sessions/{source}/{session}/entries?stream=&cursor=&limit=` | `read` | optional | `200`, a stream of records; header `Sesslog-Next-Cursor` |
//! | `GET /v1/search?q=&source=&host=&profile=&session=&since=&until=&tag=&session_tag=&order=&limit=&before=` | `read` | `q` required unless a `tag` or `session_tag` is given, the rest optional; `tag` and `session_tag` repeatable | `200`, a stream of the matching records, newest first by arrival, or by time with `order=time`; header `Sesslog-Next-Before`, and `Sesslog-Tags-Standing` when it filters by a tag |
//! | `GET /v1/tags/standing` | `read` | none | `200`, JSON `{"standing": "not-through" or "changing" or "current", "rules": {harness: version}}` (`Cache-Control: no-store`): where the derived tags stand and the version of the rules this binary holds for each harness, from memory, and nothing else |
//! | `POST /v1/keys` | `admin` | JSON `{"label", "scopes": [...], "expires_at": null or time, "env": null or text}` | `201`, JSON: the key and its token, which is shown this once (the answer carries `Cache-Control: no-store`) |
//! | `GET /v1/keys` | `admin` | none | `200`, JSON `{"keys": [...]}`: no hash, no token |
//! | `POST /v1/keys/{key_id}/revoke` | `admin` | none | `200`, JSON `{"key_id", "revoked_at"}`; `404` for a key not of this vault |
//! | `GET /v1/audit-events?before=&limit=` | `admin` | both optional | `200`, JSON `{"events": [...], "next_before": id or null}`, newest first: the audit events of this vault |
//! | `GET /healthz` | none | none | `200`, empty body (`HEAD` too): the process is up |
//!
//! - **Bodies.** A request and a response that carry entries are the canonical
//!   stream format (`sesslog_core::infra::stream`): the same one an export file
//!   uses. A record is an entry in plain form: its fields, and its raw bytes as
//!   the harness wrote them (a JSON string, or base64url when they are not
//!   UTF-8), with `entry_id`, the SHA-256 of what identifies it, which the
//!   service computes again from the record and refuses a batch on a mismatch
//!   (`400 bad_stream`, field `entry_id`). What is not an entry is JSON: the
//!   outcome of a batch
//!   (`{"puts": [{"entry_id", "result": "stored" | "already_stored" |
//!   "repeated_in_batch", "ingest_seq"}]}`, in batch order, `200` whatever the
//!   mix, so an all-skipped resend is a success), the session list, the keys and
//!   the errors. A session head is `{"source", "session", "host", "profile" (or
//!   null), "first_event_time", "last_event_time", "first_ingested_at",
//!   "last_ingested_at", "entry_count", "raw_bytes_total", "last_ingest_seq",
//!   "tags", "tags_omitted"}`; its host and profile are those of the entry
//!   written to the session last, and `tags` is an object of each tag name with
//!   the array of its values, the tags derived from the session's entries and
//!   those added to it merged (see Tags below): every single-valued tag, and of
//!   the many-valued ones at most 10 values of a name and at most 32 names, in
//!   the order of their text, `tags_omitted` counting the values left out. The
//!   session list is cut at the response budget (8 MiB), before the session
//!   that would pass it, with the cursor of the last session shown. A
//!   key is `{"key_id", "vault_id",
//!   "prefix", "label", "scopes", "created_at", "expires_at", "revoked_at",
//!   "last_used_at", "issued_by"}`; issuing adds `"token"`. An audit event is
//!   `{"event_id", "occurred_at", "kind", "outcome", "vault_id", "actor",
//!   "actor_key_id", "target_key_id", "scope", "granted_scopes",
//!   "window_start"}`, with `null` for what its kind does not have (see Audit
//!   events below).
//! - **Pages.** `limit` is 1 to 1000 and defaults to 100. A page is cut at
//!   `limit` entries, or after the record that reaches 8 MiB of body, whichever
//!   comes first, so a page may hold fewer records than `limit` while more
//!   follow. The cursor to go on with is in a header, because the stream format
//!   has no place for it. `Sesslog-Next-Cursor` (a session scan) is opaque and
//!   present exactly when more follow: pass it as `cursor`.
//!   `Sesslog-Next-Before` (a search, newest first) is opaque, present exactly
//!   when more follow, and passed as `before`. `Sesslog-Next-After-Ingest-Seq` (a
//!   range scan) is present exactly when more follow: pass it as
//!   `after_ingest_seq` to read to the end. The audit events are paged the same
//!   way, newest first, by
//!   `before` (the plain event identifier, at least 1) and the `next_before` of
//!   the answer, which is `null` at the end. `Sesslog-Resume-After-Ingest-Seq`
//!   is the position a follower resumes after, the last record of the page (or
//!   the cursor it was given, for an empty page); carry it from one read to the
//!   next. The range
//!   cursor is the plain ingest sequence, as `after_ingest_seq` names it, at
//!   least 1; a session cursor, a search cursor and the cursor of the session
//!   list are opaque, of three kinds that are never taken for each other, and a
//!   session cursor is bound to the scan it came from. `source`, `since` and
//!   `until` filter a range scan as `RangeFilter` does, and a window that holds no
//!   time is `400`.
//! - **Search.** `GET /v1/search` answers with the canonical stream of the
//!   entries of the key's vault whose raw text holds `q`, newest first (the
//!   arrival order, backwards). `q` is the text to look for and not a pattern: it
//!   is trimmed, it is 1 to 1024 bytes with no NUL character, `%`, `_` and `\` in
//!   it match themselves, and the match is a substring compared without regard to
//!   the case of an ASCII letter (a letter outside ASCII is the database's to
//!   compare, and may fold). The text searched is the entry's search text: the
//!   raw bytes read as UTF-8 with invalid sequences replaced and NUL characters
//!   removed. In a query string `+` is a space; send a literal `+` as `%2B`.
//!   `source`, `host`, `profile` and `session` each keep the
//!   entries that are equal to it (an entry with no profile has none that a
//!   `profile` names), and `since` and `until` keep those whose time, the event
//!   time or else the observed time, is in the window, as a range scan keeps
//!   them. `limit` and the cut of a page are those of the range scan, and a
//!   search is read with the `read` scope, the rate, the budget, the audit and the
//!   error answers of every read. A text of fewer than three characters, and any
//!   text outside ASCII in a database whose character type is `C`, is answered by
//!   reading every row of the vault, which the doc of [`PgStore`] says.
//!   `tag=name=value` keeps the entries that have that tag, and
//!   `session_tag=name=value` those whose session has it; each may be given any
//!   number of times: several values of one name keep an entry with any of
//!   them, several names must all match, and a value is compared whole (send a
//!   `=` of the value as it is or as `%3D`). With a tag, `q` may be left out,
//!   and every entry that passes is listed. `order=time` lists newest first by
//!   the time an entry is placed at in the window (its event time, else its
//!   observed time), then by arrival; its `Sesslog-Next-Before` is a cursor of
//!   its own, which a search by arrival refuses, and the reverse
//!   (`400 bad_cursor`). Every answer of a search carries
//!   `Sesslog-Search-Honours: tag,session_tag,order`, by which a client tells
//!   this service from an older one that would ignore those parameters. A
//!   search with none of `tag`, `session_tag` and `order` answers as it did
//!   before tags. A search that filters by a tag, of the entry or of its
//!   session, also carries `Sesslog-Tags-Standing: not-through`, `changing` or
//!   `current`, where the derived tags stand (see Tags below); a search that
//!   filters by none carries no such header, and neither does a service older
//!   than it, which a client reads as saying nothing. A search, and the
//!   session list, that the database has not
//!   answered within the time of a request (`--request-timeout-secs`) is
//!   stopped there and answered `503 timeout`.
//! - **Tags.** The service derives tags from every entry it stores, in the
//!   write that stores it, with the rules of the entry's harness
//!   (`sesslog_core::infra::derive`, whose doc lists them), and folds the tags
//!   of the entry's session: for Claude Code, an entry's `layer`
//!   (`conversation`, `bookkeeping`, `api`), `speaker` (`user`, `assistant`,
//!   `tool-call`, `tool-result`, `harness`), `tool`, `path` and `failed`, and a
//!   session's `title`, `directory`, `path`, `driver` (`person`, `automation`),
//!   `subagent` (each sub-agent stream) and `subagents` (their number).
//!   Antigravity CLI and OpenCode have no rules yet and get no tag. The entries
//!   are not changed. Tags added by a person or an agent have a place of their
//!   own in the store, which a derivation never touches, and a filter reads
//!   them too. The running service brings the derived tags in line with the
//!   rules of its binary, and nothing else does: `serve` starts one task beside
//!   its HTTP server ([`reconcile`]), which derives again what rules of a lower
//!   version made or no rules have derived yet, gives an entry that has no
//!   derived row one, and folds again the sessions behind, in small steps on a
//!   connection of its own, and sleeps; a batch that leaves a session behind
//!   wakes it. A derived tag of a higher version, or of a rules text the binary
//!   does not know, is left as it is. Until the task has come round, a filter by
//!   tags answers from rows of mixed versions, and an entry without a derived
//!   row is in no tag filter; the module doc of [`reconcile`] gives the bounds.
//!   Where the derived tags stand is one value the task alone decides and keeps
//!   in memory, and the service tells it and acts on it in no way: `not-through`
//!   until the task has been through everything since the service started (a
//!   pass ended after its fill wrapped), then `changing` from the step of a pass
//!   that finds something behind, and `current` at the end of a pass that finds
//!   nothing. It is in the header of a search by a tag and in the route
//!   `GET /v1/tags/standing`, which has the rules' versions too. It is one value
//!   for the whole service, so a key of one vault learns that tags somewhere in
//!   the service are not current; after a binary whose rules were only rolled
//!   back, rows made by the newer rules stay and it does not speak of them; and
//!   `current` says what the last pass found, so what lost its derived row
//!   after the task went round is said only once a pass finds it. A client that
//!   asks again to wait for `current` (`sesslog tags --wait`) sends a request
//!   every few seconds; whether that keeps a host up that is stopped when no
//!   request is open is the platform's proxy's to decide, and is not promised.
//! - **Admin.** Over HTTP the `admin` scope manages the keys of the admin key's
//!   own vault only, and reads that vault's audit events: the request names no
//!   vault; the client's commands `sesslog keys issue|list|revoke` and `sesslog
//!   audit list` are those routes. What reaches beyond a vault or needs no key
//!   (the keys and the events of every vault, the events of no vault, revoking
//!   a key nobody holds an admin key for, a vault's first key) is the binary's
//!   `admin` commands, run as jobs on the platform and never from an operator's
//!   machine. An admin key may issue an admin key of its vault. The scopes are independent: a key with only `admin` cannot read or write entries, and one
//!   with only `ingest` reads nothing: it learns only whether the vault holds an
//!   entry, which a put's outcome says and `POST /v1/entries:held` asks.
//! - **Errors.** An answer that is not a success has the body
//!   `{"error": code, "message": text}`, with `line` and `field` for a bad
//!   stream that has them. The message is a fixed text; it never holds a token,
//!   a header or any part of the request. The statuses and codes are in the
//!   table in the doc of [`http::ApiError`]: `401 unauthorized` (with
//!   `WWW-Authenticate: Bearer`; one answer for no header, a malformed token,
//!   an unknown, a revoked and an expired key), `403 insufficient_scope` and
//!   `403 wrong_vault`, `400 bad_request` (also for a request body whose
//!   transfer failed while it was read), `bad_cursor` and `bad_stream`,
//!   `404 not_found`, `405 method_not_allowed`, `408 request_timeout` (the body of
//!   a batch did not arrive in time; `Connection: close`), `413 payload_too_large`,
//!   `415 unsupported_media_type`, `429 rate_limited` (the key is over its rate;
//!   `Retry-After`), `503 timeout` (the request was not answered in time; a batch
//!   sent again is safe), `503 server_busy` (the bodies held at once would pass
//!   their memory; `Retry-After: 1`), `503 store_unavailable`, `500 store_corrupt`
//!   and `internal`, `507 sequence_exhausted`. A `503 store_unavailable` that
//!   persists is a fault to report: the store also reports faults of itself as a
//!   backend error, which a retry does not cure. No `RateLimit` header field is
//!   sent; `Retry-After` is what a client acts on.
//! - **Limits of a body.** A batch is at most 8 MiB, or a batch of exactly one
//!   entry at most the stream format's bound for a stream of one record (a line
//!   of 64 MiB with its header and footer, `MAX_SINGLE_RECORD_STREAM_LEN`). The
//!   limit is enforced while the body arrives: a body of two entries is refused
//!   as soon as it passes 8 MiB, not after it was read whole. A response body is
//!   at most 8 MiB plus one record.
//!
//! # Flow
//!
//! ```text
//! write:  collector ──(token: ingest)──> HTTP ──> put_batch ──> PostgreSQL
//! read:   reader ─────(token: read)────> HTTP ──> get_by_id / scan_session / scan_range / session list
//! admin:  operator ───(command)────────> PgStore ──> api_keys          (any vault)
//!         admin key ──(token: admin)───> HTTP ──────> api_keys          (its own vault)
//!                                  each change and its audit event in one transaction
//! audit:  admin key ──(token: admin)───> HTTP ──────> audit_events      (its own vault, read)
//!         operator ───(command)────────> PgStore ──> audit_events      (any vault, read; prune)
//!
//! one request
//!   Authorization ──> Token::parse ──> SHA-256 ──> one indexed lookup of api_keys
//!        ──> auth::authenticate (revoked? expired? scope?) ──> the handler ──> the port
//!                          │ refused before any body is read
//!                          │    └─ the failure's audit event, once for its bucket and minute,
//!                          │       written off the request's path; the answer is the refusal's alone
//!                          └─ authenticated: the key's last use is written off the request's path
//! ```
//!
//! The module doc of [`http`] has the full flow of each route.
//!
//! # Invariants
//!
//! - An entry identifier is stored once per vault. Sending it again changes
//!   nothing.
//! - Within a vault, an entry never appears with an ingest sequence number
//!   lower than one a range scan has already returned.
//! - The vault of every request is the vault of its key, and so is the vault of
//!   every audit event an admin key reads: it never sees an event of another
//!   vault, nor one of an unknown token, which has none.
//! - An API key carries scopes, which are independent, and they are checked
//!   before a body is read. A key with only the ingest scope cannot read.
//! - A token has 256 random bits from the operating system's source. It is
//!   stored only as its SHA-256, compared in constant time, and never written
//!   to a log, an error or a span.
//! - A revoked or expired API key is refused from the next request on: there is
//!   no cache of keys, and each request makes one lookup. A request already
//!   past authentication when a key is revoked finishes.
//! - Every request that authenticates records the key's last use, off the
//!   request's path: the write is spawned and not awaited, so it never delays
//!   or fails a request, and it plays no part in authentication. Its meaning is
//!   under Security and Limits.
//! - The audit event of a refused request never changes the answer to it: it is
//!   written off the request's path, and a write that fails is logged and
//!   dropped.
//! - A key issued or revoked and its audit event are stored together or not at
//!   all, by the service and by the command alike. When the event cannot be
//!   stored the key is not issued or revoked, and the answer says the store
//!   failed (`503`).
//! - Audit events are only added, never changed or removed, by the role the
//!   service runs as. What that covers is under Security.
//! - A body is at most 8 MiB, or the single-entry limit for exactly one record.
//!   A response body is at most 8 MiB plus one record, and a page cut there says
//!   more follow, with the cursor of its last record.
//! - An entry is stored once per vault under the identifier of its content, and
//!   is returned as it was put, byte for byte, whether or not its raw bytes are
//!   text. The service refuses an entry whose identifier is not that of its
//!   content.
//! - A cursor carries only values the client has received in records.
//! - The library reads no clock, environment or file: only the binary does.
//!
//! # Configuration
//!
//! The binary reads its configuration; the library takes values.
//!
//! | Setting | Source | Default |
//! |---|---|---|
//! | database URL | `SESSLOG_SERVER_DATABASE_URL` (the environment only: a flag would show it in the process list) | required |
//! | listen address | `--listen` or `SESSLOG_SERVER_LISTEN` | `127.0.0.1:8080` |
//! | pool size | `--db-max-connections` or `SESSLOG_SERVER_DB_MAX_CONNECTIONS` | 16 |
//! | pool acquire timeout | `--db-acquire-timeout-secs` or `SESSLOG_SERVER_DB_ACQUIRE_TIMEOUT_SECS` | 30 |
//! | TLS to the database | `--database-tls` or `SESSLOG_SERVER_DATABASE_TLS`: `verify-full` or `disable` | `verify-full` |
//! | extra CA bundle for the database | `--database-ca-file` or `SESSLOG_SERVER_DATABASE_CA_FILE`: a PEM file of CA certificates | none (the system's store only) |
//! | log filter | `SESSLOG_SERVER_LOG`, a `tracing` filter | `info` |
//! | time to send the head of a request, in seconds (`serve`) | `--header-read-timeout-secs` or `SESSLOG_SERVER_HEADER_READ_TIMEOUT_SECS` | [`DEFAULT_HEADER_READ_SECS`](http::DEFAULT_HEADER_READ_SECS) |
//! | time for the body of a batch to arrive, in seconds (`serve`) | `--body-read-timeout-secs` or `SESSLOG_SERVER_BODY_READ_TIMEOUT_SECS` | [`DEFAULT_BODY_READ_SECS`](http::DEFAULT_BODY_READ_SECS) |
//! | time for a request to be answered, in seconds (`serve`) | `--request-timeout-secs` or `SESSLOG_SERVER_REQUEST_TIMEOUT_SECS` | [`DEFAULT_REQUEST_SECS`](http::DEFAULT_REQUEST_SECS) |
//! | memory the bodies held at once may use, in MiB (`serve`) | `--body-memory-mib` or `SESSLOG_SERVER_BODY_MEMORY_MIB` | [`DEFAULT_BODY_MEMORY_MIB`](http::DEFAULT_BODY_MEMORY_MIB) |
//! | requests a second of one key, or `off` (`serve`) | `--key-rate` or `SESSLOG_SERVER_KEY_RATE` | [`DEFAULT_KEY_RATE_PER_SECOND`](http::DEFAULT_KEY_RATE_PER_SECOND) |
//! | burst of one key (`serve`; refused with `--key-rate off`) | `--key-burst` or `SESSLOG_SERVER_KEY_BURST` | [`DEFAULT_KEY_BURST`](http::DEFAULT_KEY_BURST) |
//! | arrival numbers of one window of fill of the task (`serve`) | `--tags-fill-window` or `SESSLOG_SERVER_TAGS_FILL_WINDOW` | [`DEFAULT_FILL_WINDOW`](reconcile::DEFAULT_FILL_WINDOW) |
//! | windows of fill of one pass (`serve`) | `--tags-fill-windows` or `SESSLOG_SERVER_TAGS_FILL_WINDOWS` | [`DEFAULT_FILL_WINDOWS`](reconcile::DEFAULT_FILL_WINDOWS) |
//! | rows of a page of the task (`serve`) | `--tags-page` or `SESSLOG_SERVER_TAGS_PAGE` | [`DEFAULT_PAGE`](reconcile::DEFAULT_PAGE) |
//! | sleep after a pass that found something, in milliseconds (`serve`) | `--tags-found-sleep-ms` or `SESSLOG_SERVER_TAGS_FOUND_SLEEP_MS` | [`DEFAULT_FOUND_SLEEP_MS`](reconcile::DEFAULT_FOUND_SLEEP_MS) |
//! | sleep after a pass that found nothing, in seconds (`serve`) | `--tags-clean-sleep-secs` or `SESSLOG_SERVER_TAGS_CLEAN_SLEEP_SECS` | [`DEFAULT_CLEAN_SLEEP_SECS`](reconcile::DEFAULT_CLEAN_SLEEP_SECS) |
//! | first backoff of a failed step, in seconds (`serve`) | `--tags-backoff-first-secs` or `SESSLOG_SERVER_TAGS_BACKOFF_FIRST_SECS` | [`DEFAULT_BACKOFF_FIRST_SECS`](reconcile::DEFAULT_BACKOFF_FIRST_SECS) |
//! | longest backoff, in seconds (`serve`) | `--tags-backoff-longest-secs` or `SESSLOG_SERVER_TAGS_BACKOFF_LONGEST_SECS` | [`DEFAULT_BACKOFF_LONGEST_SECS`](reconcile::DEFAULT_BACKOFF_LONGEST_SECS) |
//! | clock of reading a session, in seconds (`serve`) | `--tags-read-clock-secs` or `SESSLOG_SERVER_TAGS_READ_CLOCK_SECS` | [`DEFAULT_READ_CLOCK_SECS`](reconcile::DEFAULT_READ_CLOCK_SECS) |
//! | clock of finishing a session, in seconds (`serve`) | `--tags-finish-clock-secs` or `SESSLOG_SERVER_TAGS_FINISH_CLOCK_SECS` | [`DEFAULT_FINISH_CLOCK_SECS`](reconcile::DEFAULT_FINISH_CLOCK_SECS) |
//! | clock of any other call of the task, in seconds (`serve`) | `--tags-call-clock-secs` or `SESSLOG_SERVER_TAGS_CALL_CLOCK_SECS` | [`DEFAULT_CALL_CLOCK_SECS`](reconcile::DEFAULT_CALL_CLOCK_SECS) |
//! | database's limit of a statement of the task, in seconds (`serve`) | `--tags-statement-secs` or `SESSLOG_SERVER_TAGS_STATEMENT_SECS` | [`DEFAULT_STATEMENT_SECS`](reconcile::DEFAULT_STATEMENT_SECS) |
//! | limit of a statement holding the lock of a vault, in seconds (`serve`) | `--tags-finish-statement-secs` or `SESSLOG_SERVER_TAGS_FINISH_STATEMENT_SECS` | [`DEFAULT_FINISH_STATEMENT_SECS`](reconcile::DEFAULT_FINISH_STATEMENT_SECS) |
//! | wait for the lock of a vault, in seconds (`serve`) | `--tags-lock-wait-secs` or `SESSLOG_SERVER_TAGS_LOCK_WAIT_SECS` | [`DEFAULT_LOCK_WAIT_SECS`](reconcile::DEFAULT_LOCK_WAIT_SECS) |
//! | time a transaction holding the lock may do nothing, in seconds (`serve`) | `--tags-idle-secs` or `SESSLOG_SERVER_TAGS_IDLE_SECS` | [`DEFAULT_IDLE_SECS`](reconcile::DEFAULT_IDLE_SECS) |
//! | time sent data may go unacknowledged, in seconds (`serve`) | `--tags-send-secs` or `SESSLOG_SERVER_TAGS_SEND_SECS` | [`DEFAULT_SEND_SECS`](reconcile::DEFAULT_SEND_SECS) |
//!
//! The settings named `tags` are the values of the task that brings the derived
//! tags in line, one [`reconcile::Pace`]; their ranges, the combinations they
//! must hold and why are in the module doc of [`reconcile`]. They are checked
//! with the limits of a request when `serve` starts, before it connects to the
//! database, and a value that cannot work stops it with the value named; `serve`
//! then logs at info the values in force and the longest the task can hold the
//! lock of a vault ([`reconcile::Pace::worst_lock_hold`]).
//!
//! The six limits are the settings of [`http::Limits`]. A time is 1 to 3600
//! seconds and the time of a request is longer than the time of a body; the
//! memory of bodies is from one body of the worst case (some 705 MiB) to
//! [`MAX_BODY_MEMORY_MIB`](http::MAX_BODY_MEMORY_MIB). Zero is refused by every
//! setting, and `--key-rate off` is the one way to turn a limit off. They are
//! checked together when `serve` starts, before it connects to the database, and
//! a value that cannot work stops it with the setting named. The Limits section
//! says what each does.
//!
//! The two TLS settings are the only source of how the connection to PostgreSQL
//! is protected. The Deployment section says what they do.
//!
//! The pool size bounds the requests that reach the database at once. Every
//! request uses one connection for the key lookup and one for its store call,
//! and a writer waiting for the lock of its vault holds one. Every request that
//! authenticates also spawns one short `UPDATE` for the key's last use, which
//! takes a connection from the same pool, off the request's path: size the pool
//! for it too. A refused request takes one for its audit event, at most once for
//! each bucket and minute in each process (see Audit events). The task that
//! brings the derived tags in line takes one connection of the pool and detaches
//! it, which gives the pool its place back, so the process opens at most the
//! pool size and one more connection to the database; while a deploy overlaps,
//! that is so for each machine.
//!
//! # Command line
//!
//! The binary is `sesslog-server`.
//!
//! ```text
//! sesslog-server migrate                                                          owner role
//! sesslog-server grant                                                            owner role
//! sesslog-server serve                                                            runtime role
//! sesslog-server key draw [--env <label>]                                         no database, no network
//! sesslog-server admin key first --vault <uuid> --label <text> --digest <digest>  job
//! sesslog-server admin key list [--vault <uuid>]                                  job
//! sesslog-server admin key revoke <key-id>                                        job
//! sesslog-server admin audit list [--vault <uuid>] [--before <event-id>] [--limit <n>]
//!                                                                                 job
//! sesslog-server admin audit prune [--keep-days <n>]                              job, owner role
//! ```
//!
//! The `admin` commands are run as jobs on the platform, from the image the
//! service runs, with the job's app's connection, by `just admin-job`,
//! `just first-key` and `just audit-prune` ([The job's app](#the-jobs-app)); no
//! recipe and no step of the walk-through runs one from an operator's machine
//! against the production database. The binary cannot tell where it runs, so it
//! still opens a database when asked to; that is the one thing the repository
//! does not do.
//!
//! **Migrations are applied by `migrate` and by nothing else.** `migrate` opens
//! the pool and applies the migrations built into the crate ([`PgStore::open`]);
//! the order of it and a deploy is under [An upgrade](#an-upgrade).
//! `serve` and every `admin` command only check them ([`PgStore::connect`]): a
//! database never migrated, one missing a migration of the binary or holding it
//! with other text or half done, or one holding a migration the binary does not
//! embed that is not later than all it embeds (another line) is refused with a
//! [`ConnectError`] that says what to run, and nothing is written. A database
//! that holds every migration of the binary and also later ones, which a newer
//! binary applied, is not refused: `serve` starts and writes one warning with
//! their versions. This is so that the role that serves needs no right to change
//! the schema, and so that an upgrade that stops after its migration does not
//! stop the service.
//!
//! **The grants are applied by `grant` and by nothing else.** `grant` opens the
//! pool as `migrate` does and executes the grants script of the crate
//! ([`RUNTIME_GRANTS`], the file `sql/runtime_grants.sql`) in one transaction; an
//! error rolls it back and exits `1` with the database's message, so a database
//! is never half granted. It applies no migration and checks none: the script
//! names tables the migrations make, so it is run after `migrate`, and on a
//! database not migrated it fails and grants nothing. The script is idempotent,
//! so a deploy runs it every time. It takes no argument, and the binary builds no
//! grant of its own: the text that runs is the text shown below.
//!
//! **Which role.** The binary reads one URL, `SESSLOG_SERVER_DATABASE_URL`, so
//! the role of each invocation is the one the URL names: the owner role's for
//! `migrate`, `grant` and every `admin` command, which run as jobs of the job's
//! app, and the runtime role's for `serve` alone. `admin audit prune` needs the
//! owner (it deletes what the runtime role may not), `admin key first`, `list`
//! and `revoke` and `admin audit list` are run with it too, since a job has one
//! connection. The Deployment section says what the two roles are, and that the
//! owner's URL is given only to the job's app on the platform.
//!
//! `serve` checks the limits and the values of the task, opens the pool, checks
//! the migrations, starts the task that brings the derived tags in line
//! ([`reconcile`]), and serves until it gets SIGINT or SIGTERM. It takes the
//! signal once and passes it to the HTTP server and to the task. The server stops
//! accepting and drains: each connection finishes the request it is serving, for
//! at most the time of a request, and idle ones close. The task drops the step
//! it is in and its connection, and the database rolls back what it had not
//! committed; after the drain `serve` waits for the task at most 5 seconds. A
//! batch whose request was already answered `503 timeout` while its put still
//! runs is cut when the process exits, and its transaction is rolled back, so a
//! resend stores it. When the task ends without the signal, which only a fault
//! of the task itself does, `serve` logs an error and keeps serving: taking in
//! the originals comes before bringing the tags in line, which then waits for
//! the next start. The `admin`
//! commands go to the database directly and check the migrations first. None
//! prints a token or a hash, because what a job prints is in the platform's log
//! and a command that issued a key and printed its token was removed for that
//! (`admin key issue`; every key but a vault's first is issued through the
//! service's route by an admin key, with `sesslog keys issue`). `key first`
//! stores the first key of a vault from a digest: see Bootstrap. It prints the
//! key's record, and exits `1` and stores nothing when the vault has a usable
//! admin key. `key list`
//! prints one line for each key (identifier, vault, prefix, label, scopes,
//! created, expires, revoked, last used, issued by), of one vault with `--vault`
//! and of every vault without it. `key revoke` revokes a key of any vault, and
//! revoking twice keeps the first time. `audit list` prints one line for each
//! audit event, newest first (identifier, time, kind, outcome, vault, actor,
//! target key, scope, granted scopes, with `-` for what the event does not
//! have), of one vault with `--vault` and of every event, those of unknown
//! tokens included, without it; `--limit` is 1 to 1000 (default 100), and when
//! more follow the `--before` to go on with is printed on standard error.
//! `audit prune` deletes the events older than `--keep-days` days (default 365)
//! by the system clock and prints how many; it exits `1` when its role may not
//! delete. No command derives the tags again: a command `admin derive` did, and
//! was removed, because the running service is the one owner of that work
//! (Tags, above), and an operator runs nothing for it after a deploy.
//! Exit codes: `0` done, `1` failed (the database, a database that does
//! not match the migrations, a TLS setting that is refused, an input the service
//! refuses, a key not found for revoke, a vault that has a usable admin key for
//! `key first`, a prune the role may not do), `2` usage.
//!
//! **Bootstrap.** No key exists by default, and the service has no
//! unauthenticated route but `/healthz`, which reads nothing. The first key of a
//! vault is the one thing no route can give, and it is made in two halves, so
//! that its token is on the operator's machine and in no log:
//!
//! ```text
//! operator's machine                                the platform
//! docker run --network none <image> key draw
//!    token  slk_live_...      (shown once, kept nowhere else)
//!    digest slk_live_AAAAAAAA.<64 hexadecimal digits>
//!                      │ the digest alone
//!                      ▼
//!                      a job: admin key first --vault <uuid> --label <text> --digest <digest>
//!                         one transaction: the vault's row is made and locked, its keys are read,
//!                         and a key of the scope `admin` alone is stored with the digest's
//!                         prefix and hash and an audit event, unless a key of the vault is
//!                         usable for `admin` by the judgement a request is authenticated by
//! ```
//!
//! `just first-key <app> <job-app> <vault> <label> [image]` runs both: it draws
//! the token in the image the service runs (or the one named, when the service
//! has no machine yet) with Docker and `--network none`, so with no network and
//! no database, **shows the token once before it starts anything on the
//! platform**, and runs `admin key first` as a job with the digest alone. It ends
//! by saying whether the key is stored (the job passed), or that nothing was
//! stored (the job's log says the vault has a usable admin key), or that it is
//! not known to be stored (a job can fail after its transaction committed, its
//! exit event missing or its time run out). The token is shown whatever the
//! job's outcome, because a token dropped then would leave a vault with an admin
//! key nobody holds. A key stored unseen is found with `just admin-job <app>
//! <job-app> key list --vault <uuid>` and revoked with `key revoke <key-id>`.
//!
//! The vault id is a UUID the operator chooses; the client is given it with the
//! key and writes it in its store configuration, beside the URL and the key. The
//! first key makes the vault's row. Its scope is `admin` alone, since an admin
//! key issues every other key through the route (`sesslog keys issue --scope
//! ingest --scope read ...`), and it does not expire. A vault whose admin keys
//! are all revoked or expired is open to a new first key, by design: it is how
//! the vault is recovered. The digest holds the prefix of the token (its label
//! and the first eight characters of its secret, as every key list shows) and its
//! hash; the token cannot be had from it, and it is on the job's command line and
//! in the platform's log.
//!
//! # Audit events
//!
//! The service records failed authentications, refused scopes and key changes in
//! an append-only table, so that an operator can ask afterwards what a leaked
//! key did and who made which key. The module doc of [`audit`] is where the rules
//! are: what each kind of event holds, what is not an event and what is never in
//! one, the coalescing and the arithmetic of its bound, and the direction of
//! dependency between `audit` and the key store.
//!
//! - **Who reads what.** An admin key reads the events of its own vault through
//!   `GET /v1/audit-events`: the failures of its keys (revoked, expired, missing
//!   a scope) and every key issued or revoked in the vault, by its admin keys or
//!   by the command. The client reads them with `sesslog audit list`. The
//!   operator reads every event with `admin audit list`, run as a job
//!   (`just admin-job <app> <job-app> audit list`), which also shows the events
//!   of unknown tokens, which have no vault and which no key reads.
//! - **A flood is bounded** by a unique index of the table, so it holds across
//!   processes; the size of the table is that rate times the retention below.
//!   The module doc of [`audit`] has the rule and the arithmetic.
//! - **Retention.** Events are kept until they are pruned, and nothing prunes on
//!   its own: run `admin audit prune` with the owner role from a scheduler, for
//!   example daily. `--keep-days` is 365 unless given. Without a prune the table
//!   grows by at most 365 times its daily bound in a year. The table is not
//!   partitioned: the bound keeps it small.
//! - **The log line stays.** Every request still writes its line, with the
//!   reason of a refusal and the key id, and every refusal is there, where the
//!   audit event counts one for each minute.
//!
//! # Deployment
//!
//! **The binary serves plain HTTP and is meant to sit behind a proxy or load
//! balancer that terminates TLS.** A token sent over plain HTTP is exposed, so
//! the hop from the proxy to the binary must be loopback or a private network,
//! and the service does not know whether the client's hop was TLS. The default
//! listen address is `127.0.0.1:8080`, so exposing the service without a proxy
//! takes a deliberate configuration. Certificate issue and renewal are the
//! proxy's or the platform's job.
//!
//! **The connection to PostgreSQL is TLS, and checked, by default.** Every
//! command opens its pool with `verify-full`: the server must offer TLS, its
//! certificate must chain to a CA the binary trusts, and it must name the host of
//! the database URL (an IP address in the URL is matched against the
//! certificate's IP names). The trusted CAs are those of the system's store,
//! plus the certificates of the PEM file `--database-ca-file` names when one is
//! given. Give it the bundle your database provider publishes, for example the
//! global bundle of Amazon RDS or the server CA certificate of a Cloud SQL
//! instance; a database whose certificate a public CA issued needs none. In an
//! image with no CA bundle the system's store is empty, so the file is then the
//! only root, or `SSL_CERT_FILE` points at a bundle for the system's store.
//! The file is read when a command starts and refused, with its path, when it
//! cannot be read, holds no certificate, holds an item that does not parse as a
//! certificate, or holds a certificate a root store refuses; a rotated bundle
//! needs a restart.
//!
//! ```text
//! SESSLOG_SERVER_DATABASE_URL=postgres://sesslog@db.example.com:5432/sesslog
//! SESSLOG_SERVER_DATABASE_CA_FILE=/etc/sesslog/rds-global-bundle.pem
//! ```
//!
//! `--database-tls disable` (or `SESSLOG_SERVER_DATABASE_TLS=disable`) is the one
//! way out: the connection is plain, and every command then writes a warning line
//! on standard error (standard output is untouched, so an issued token stays
//! alone there) and `serve` logs the mode when it starts. A Unix socket does not
//! carry TLS, so a database URL that reaches one, by its host, its `host`
//! parameter, `PGHOST` or the socket directory sqlx finds, needs `disable`.
//! `verify-ca`, `require`, `prefer` and `allow` are not offered: the first checks
//! no host name, `require` verifies nothing in sqlx, and the last two fall back
//! to a plain connection that an attacker on the path can force.
//!
//! The setting is the one source, so the others are refused rather than merged:
//! the database URL may not carry `sslmode`, `sslrootcert`, `sslcert` or
//! `sslkey` (or the dashed spellings sqlx reads, `ssl-mode`, `ssl-root-cert`,
//! `ssl-ca`, `ssl-cert`, `ssl-key`), and the variables `PGSSLMODE`,
//! `PGSSLROOTCERT`, `PGSSLCERT` and `PGSSLKEY` may not be set. The command stops
//! before any connection and names what to remove. A failed handshake is
//! reported with what to fix: a certificate not issued by a trusted CA, one that
//! does not name the host of the URL, an expired one, or a server that does not
//! offer TLS; the message never holds the URL, its host, user or password.
//!
//! **PostgreSQL 15 or later.** The migration of the audit events makes a unique
//! index that treats nulls as equal, which older servers do not have, and it
//! fails there.
//!
//! **Two database roles.** The role that serves must not be able to change or
//! delete an audit event, so it must not own the tables, which `serve` would
//! have if it applied the migrations. A deployment sets up:
//!
//! 1. An **owner** role, a login that owns the tables. It runs `migrate`,
//!    `grant` and the `admin` commands, and nothing else; the deployment runs
//!    them as jobs on the platform, never from an operator's machine
//!    ([The job's app](#the-jobs-app)). It must own the database or hold
//!    `CREATE` on the schema (`public`): PostgreSQL 15 and later give `PUBLIC` no
//!    `CREATE` on `public`, so a role that was merely granted login cannot make
//!    the tables. The first migration also makes the extension `pg_trgm`, which
//!    search needs: `pg_trgm` is a trusted extension, so a role that has `CREATE`
//!    on the database may make it; on a host that restricts that, a superuser runs
//!    `CREATE EXTENSION pg_trgm` once in the database first, and the migration
//!    finds it. The database should have a UTF-8 character type, or the trigram
//!    index cannot serve text outside ASCII (the doc of [`PgStore`] says what
//!    that costs).
//! 2. A **runtime** role, a login that is neither a superuser nor a member of the
//!    owner. It runs `serve`, with the task that brings the derived tags in line,
//!    which needs no grant beyond the script's and sets its limits on its own
//!    transactions, as any role may; and it runs nothing else: the `admin`
//!    commands are jobs, which hold the owner's connection. It is made a member
//!    of the group role `sesslog_service`, which the grants script below grants
//!    to.
//!
//! The order is under [A first deployment](#a-first-deployment). The script is
//! run by `sesslog-server grant` (in one transaction, with the owner's role, the
//! text below unchanged, so the image needs no `psql`) and again after every
//! migration, as [An upgrade](#an-upgrade) does, so that a table a migration adds
//! is granted. A setup with one role (development, the tests) still works: the
//! owner migrates, then serves; it only has no protection of its events. This is
//! the script, which is a file of the crate that `grant` embeds
//! ([`RUNTIME_GRANTS`]) and is what the tests run as it is:
//!
//! ```sql
#![doc = include_str!("../sql/runtime_grants.sql")]
//! ```
//!
//! The script says what the runtime role must not be granted, and why. The
//! migration also adds triggers that refuse every update, and a delete or a
//! truncate by a role that is not a member of the table's owner, so even a role
//! granted `ALL` cannot change or remove an event it has stored. The runtime role
//! needs `INSERT` on the events: without it every key change over HTTP fails,
//! because a key change is stored with its event.
//!
//! ## The image
//!
//! The `Dockerfile` at the root of the repository builds the server's binary and
//! nothing else into a distroless glibc image (`cc-debian13`), with the
//! system's CA bundle named by `SSL_CERT_FILE`, as user `nonroot`. It exposes
//! port 8080, its entry point is the binary and its default command is `serve`.
//! It names no listen address: the platform sets
//! `SESSLOG_SERVER_LISTEN`. `just image-build` builds it once for
//! `linux/amd64` (emulated on an arm host) with the Rust version of
//! `rust-toolchain.toml`; the same image migrates and serves. The `Dockerfile`
//! uses nothing that needs BuildKit, so a Docker without the `buildx` plugin
//! builds it with its legacy builder, which Docker has deprecated; no cache of
//! the registry or the target directory is kept, so a change of the sources
//! compiles the dependencies again.
//!
//! ## On Fly
//!
//! `fly.toml` at the root is the configuration of the app, with a placeholder
//! for its name and region.
//!
//! - **Listen and hop.** The binary listens on `0.0.0.0:8080` and Fly's proxy,
//!   which terminates TLS, reaches it over Fly's private network, which meets the
//!   rule of the hop above.
//! - **One machine** (`--ha=false`). The limits are per process, so N machines
//!   give a key N times its rate; a machine that has stopped forgets the rate and
//!   the failure gate, and a cold start opens the pool and checks the migrations.
//! - **Memory 2 GB**, for the default 768 MiB of bodies (the floor is some 705
//!   MiB) and the runtime.
//! - **The check** is `GET /healthz`, which says the process is up and nothing of
//!   the database. It does not ask the database: that would put an
//!   unauthenticated query on the shared pool at every call, and Fly only stops
//!   routing to a machine whose check fails, which does not cure a database.
//! - **Stopping.** `kill_timeout` is the time of a request
//!   ([`http::Limits::request`], `SESSLOG_SERVER_REQUEST_TIMEOUT_SECS`) plus a
//!   margin, so that a drain finishes; raise it with that setting, up to Fly's
//!   ceiling of 300 seconds, beyond which a drain can be cut. The 5 seconds
//!   `serve` waits for the task that brings the derived tags in line after the
//!   drain come out of the margin. A request cut then is answered by nothing; a
//!   put that is cut is rolled back and a resend stores it.
//!
//! ## The job's app
//!
//! What needs the owner's role (the migration, the grants, the pruning of audit
//! events, and the `admin` commands for what reaches beyond a vault: the first
//! key, the keys and events of every vault, revoking a key) runs as a job on the
//! platform, from the image being deployed or the one the service runs, and
//! never on an operator's machine: that machine calls `fly` and `docker` and
//! connects to no database.
//!
//! - **A second Fly app, the job's app**, beside the service's, in the same
//!   organization (the walk-through below calls it `<job-app>`, for example
//!   `<app>-job`). It has no machine that stays, no service and no address.
//!   Its secrets are the owner's connection in the form `migrate` takes: the bare
//!   `SESSLOG_SERVER_DATABASE_URL=postgres://` and the libpq variables `PGHOST`,
//!   `PGPORT` (optional), `PGUSER`, `PGPASSWORD` and `PGDATABASE`. A secret of an
//!   app reaches the machines of that app alone, which is what lets the owner's
//!   connection be on the platform without being on a machine of the service;
//!   the platform's release command would give it to every machine of the
//!   service, and so is not used.
//! - **A job is one machine of that app**, which `scripts/fly-job.sh` starts from
//!   an image with `fly machine run --restart no --detach`, waits for until it has
//!   stopped (at most `FLY_JOB_LIMIT` seconds, 1800 by default), prints its log
//!   of, and removes. Its pass or failure is the `exit_code` of the machine's exit
//!   event, the one thing the platform records of it that the log does not give
//!   (the log is read right after the machine stopped and may lack its last
//!   lines). A job that fails, does not stop in time, or leaves no exit event
//!   fails the recipe; a script that is interrupted removes the machine it
//!   started. A stopped machine of the same name, left by an earlier run, is
//!   removed first; one in any other state may still be running, and the script
//!   fails without touching it. It needs `fly` and `jq`.
//! - **`just deploy <app> <job-app>`** runs `migrate` and then `grant` as such
//!   jobs from the image it has just pushed, in the region of the service's
//!   machine (before the first deployment, the `primary_region` of `fly.toml`),
//!   and **`just audit-prune <app> <job-app> [keep-days]`** runs `admin audit
//!   prune` as a job from the image the service runs now. Nothing prunes on its
//!   own, and no schedule is asked for.
//! - **`just admin-job <app> <job-app> <arguments of admin>`** runs `sesslog-server
//!   admin <arguments>` as a job from the image the service runs now: `key list
//!   [--vault <uuid>]`, `key revoke <key-id>`, `audit list [--vault <uuid>]
//!   [--before <id>] [--limit <n>]`. The job's log has what the command printed
//!   (key ids, labels, prefixes, times, audit events; never a token or a hash).
//!   It refuses `key first` and `audit prune`, which **`just first-key`** and
//!   `just audit-prune` run with checks of their own. This is how the operator
//!   reads the audit events of every vault and those of no vault, which no key
//!   reaches, and revokes a key whose vault has lost its admin keys.
//! - **A job that the platform cannot start** (an image that is not found, no
//!   capacity) is seen as a machine that never stops, and fails by its time. The
//!   jobs of the trial ran for seconds; one of minutes is not tried.
//!
//! The recipes of an operator's machine that ran `migrate` in a local container
//! and the grants with `psql` are gone. A database on the operator's own machine
//! (development) is migrated with `sesslog-server migrate` and `grant`, as the
//! tests do.
//!
//! ## A first deployment
//!
//! `<app>` is the name of the Fly app of the service, `<job-app>` the name of the
//! job's app, and the runtime URL is the URL of the runtime login. The provider's
//! own console is the one door to the database as a role that may make roles: no
//! recipe and no command of this repository connects an operator's machine to the
//! database as the owner.
//!
//! 1. In the provider's console, make the database (PostgreSQL 15 or later) and
//!    its owner login, under Two database roles above.
//! 2. In the same place, as the owner, run `CREATE ROLE sesslog_service NOLOGIN`.
//! 3. Make the runtime login, neither a superuser nor a member of the owner, and
//!    run `GRANT sesslog_service TO` it.
//! 4. `fly apps create <app>` and `fly apps create <job-app>`.
//! 5. `fly secrets import --stage --app <app>`, with
//!    `SESSLOG_SERVER_DATABASE_URL=<runtime URL>` on standard input: the one
//!    secret of the service's app, so the owner's login is never on a machine of
//!    it.
//! 6. `fly secrets import --stage --app <job-app>`, with the owner's connection on
//!    standard input as `SESSLOG_SERVER_DATABASE_URL=postgres://` and one line
//!    each of `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD` and `PGDATABASE`. This is
//!    the one time the owner's connection is on the operator's machine: type or
//!    pipe it, and do not keep it in a file or in the shell's history. After it,
//!    no recipe reads it, and it is in no shell, no command line and no machine's
//!    configuration.
//! 7. `just deploy <app> <job-app>`: it checks the tree, the names, the login, the
//!    service's app and the secret names of the job's app (not their values),
//!    builds the image (`just image-build`), pushes it, runs `migrate` and then
//!    `grant` as jobs from it, and deploys it.
//! 8. `just first-key <app> <job-app> <vault> <label>`: it draws the token on the
//!    operator's machine in a container with no network, shows it once, and
//!    stores its digest as the vault's first admin key by a job, as under
//!    Bootstrap. No step sets a database URL in a shell. With the key, `sesslog
//!    keys issue` makes the others over the service's route.
//!
//! ## The provider's URL
//!
//! A URL a provider gives needs these changes before it is the database URL:
//!
//! - Remove `sslmode`, `channel_binding` (sqlx ignores it, with a warning) and
//!   every other key the TLS section refuses.
//! - Use the direct host and not a transaction pooler: sqlx's prepared
//!   statements need the session.
//! - Split the owner's URL into the `PG*` variables of step 6. The job's app holds
//!   the URL `postgres://` and those variables, and a URL that names no part
//!   overrides none of them.
//! - A provider whose certificate chains to a public root needs no CA file. One
//!   with a private CA needs its bundle in the jobs and on the machine
//!   (`SESSLOG_SERVER_DATABASE_CA_FILE`), which the recipes and the image do
//!   not provide.
//!
//! ## An upgrade
//!
//! `just deploy <app> <job-app>`, as in step 7 above, does in this order:
//!
//! 1. refuses a dirty tree and an app name out of form;
//! 2. `fly auth whoami` and `fly status --app <app>`: the login holds and the app
//!    is there; and the names of the secrets of the job's app (never their
//!    values): it refuses when one of the owner's connection but `PGPORT` is
//!    missing;
//! 3. builds the image (`just image-build`);
//! 4. `fly auth docker` and `docker push`: the image is in the registry and
//!    deployed nowhere;
//! 5. runs `migrate` and then `grant` as jobs of the job's app from that image
//!    (`scripts/fly-job.sh`), in the region of the service's machine;
//! 6. `fly deploy --image`.
//!
//! A failure in 1 to 4 has changed no database. The push is before the
//! migration because it is where an expired login is met, and the check of the
//! job's app is before the build so that a missing secret is found before
//! anything is built. A failure in 5 or 6 leaves the previous image running, and
//! able to start again: the recipe says so after a migration, and is run again.
//! A migration that was cut by a job's time or by a signal was one transaction
//! of the database, which rolled it back (sqlx runs each file in one), and
//! `grant` is one transaction too.
//!
//! **A service starts on a database with later migrations.** `connect` requires
//! every migration the binary embeds, applied as embedded, and none half done;
//! migrations later than all of them may be applied too, and `serve` says so in
//! one warning at its start. One the binary does not embed that is not later
//! than all it embeds is a database of another line, and is refused
//! ([`ConnectError::Foreign`]). So between the migration and the end of the
//! deploy a machine of the old image that starts is not refused, and after a
//! deploy that failed the previous image can be deployed again: a rollback is of
//! the binary, and the schema only moves forward (no down migration is
//! written). `sesslog-server migrate` of a binary older than the database still
//! fails, since there is nothing for it to apply.
//!
//! **A migration adds first**, so that the binary before it runs on the schema
//! after it. A change it cannot run on (dropping or renaming a table or a
//! column, changing a type, a constraint that narrows what it writes, a new
//! `NOT NULL` column with no default) comes in a later migration, in a release
//! after the one whose binary stopped needing the old shape; and a value the
//! binary before cannot read (a new name of a scope, of a kind, of any text the
//! stored rows are checked against) is first understood by a release and written
//! only by a later one. The rule and what a unit test of the store looks for are
//! in the doc of [`PgStore`], under "A migration adds first"; the check at start
//! cannot know what a later migration does.
//!
//! A migration that waits for a lock of a table in use gives up and fails
//! (`0005_relax_entry_tags_rules.sql` and `0006_index_entry_tags_rules.sql` each
//! begin by bounding the wait, so a running service waits that long at most):
//! it changes nothing and leaves no record, and `sesslog-server migrate` says to
//! run it again. A migration that fails half way does the same, for sqlx runs
//! each file in one transaction with its record. While entries arrive and
//! searches run, a batch or a search that takes longer than the wait can make a
//! migration fail more than once, so run it when little arrives. With 0005
//! applied and 0006 not, a binary that embeds both refuses to start (0006 is not
//! applied) and the previous one, which embeds neither, starts; the fix is to run
//! `migrate` again.
//!
//! Nothing is run after the deploy for the tags: the task of `serve` brings
//! the derived tags in line once the new image runs, those a machine of the old
//! image wrote during the overlap included, and while two machines overlap, two
//! tasks run, whose guarded writes lower no version.
//!
//! # Security
//!
//! - **What is read from the environment** is the database URL, the listen
//!   address, the pool settings, the two TLS settings of the database, the six
//!   limits of a request, the values of the task that brings the derived tags
//!   in line and the log filter, by the binary and nothing else; it
//!   also looks for the `PGSSL*` variables, only to refuse them. sqlx also reads
//!   `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD` and `PGDATABASE` as the start of
//!   the URL's options, as the Limits section says of a URL that names no host
//!   and the module doc of the binary's `database_tls` lists. The URL may hold a
//!   password: it is held in a type whose `Debug` hides it, and is never logged.
//! - **The health route** `GET /healthz` is the one answer without a key. It
//!   reads no header, key, state or store, so what it can tell a caller is that a
//!   process listens, and nothing of the database or of any vault; no rate, no
//!   audit event and no last use is reached by it. Cutting what a caller may
//!   send to it is the proxy's job, as for a failed authentication.
//! - **Who can use the owner's role.** Whoever may start a machine in the job's
//!   app can use its secrets, which are the owner's connection, and so can run
//!   anything as the owner in the database. The platform's own access control is
//!   all that guards it: keep that app's members few, and give no deploy token of
//!   it to a pipeline that does not need to migrate. A deploy token of the
//!   service's app does not reach the job's app, and the service's machines hold
//!   the runtime URL alone. The owner's connection is on the operator's machine
//!   once, when it is given to the job's app; the recipes never read it, and it
//!   is not in a machine's configuration (the platform keeps a secret apart from
//!   the configuration, and does not show it there). The log of a job is the
//!   job's own and holds no connection value.
//! - **What connects from where it is run.** The binary still holds commands
//!   that open a database (`migrate`, `grant`, `admin ...`), and nothing in it
//!   can tell where it runs. Nothing in the repository runs them from an
//!   operator's machine: the recipes run them as jobs on the platform, and the
//!   one command that runs on the operator's machine, `key draw`, opens no
//!   database and no socket. The keys and the audit events of a vault are the
//!   service's routes, which have a scope, an audit event and a time limit, and
//!   which the client's commands call.
//! - **What the job's app can do beyond the owner's role.** Whoever may start a
//!   machine in the job's app can list and revoke the keys of every vault and
//!   store a first admin key where none is usable, as well as use the owner's
//!   role (above). What `admin-job` and `first-key` print is in the platform's
//!   log as long as the platform keeps it: key ids, labels, prefixes, times and
//!   events, and the digest of a first key, which shows the first eight
//!   characters of its token's secret and holds its hash. A digest written by
//!   hand, with a prefix that is not its token's, is stored as it is and shows
//!   that prefix in the key list, since the hash cannot be turned back to check
//!   the pair; `key draw` is the one thing that makes digests. The token of a
//!   first key is in no log and on no command line: it is drawn on the
//!   operator's machine and shown there.
//! - **The entries are readable by the service and by the database.** The
//!   service stores them as they were written, and the database reads them: that
//!   is what search is made of. Whoever operates the database or its backups, and
//!   whoever holds a role that may read `raw_entries`, reads every entry of every
//!   vault. A deployment that needs otherwise hosts the database itself and
//!   guards its access: nothing in the service withholds an entry from the
//!   database it runs on.
//! - **What TLS to the database protects.** With `verify-full`, against reading
//!   and change on the path between the service and PostgreSQL: the entries, the
//!   hashes of the keys, the audit events, the password in the authentication
//!   exchange, and every statement. It does not protect anything under
//!   `disable`; the data at rest, the backups and the logs of the database
//!   server (which may hold the text of a statement, a search text included, as
//!   its settings say); against the operator of the database, who reads what the
//!   database holds; against a CA, of the system's store or of the CA file, that
//!   issues a certificate for the host of the URL; or the size and timing of the
//!   traffic.
//! - **What a leaked key gives.** The entries of its vault, and their search, for
//!   `read`; the right to write to its vault for `ingest`; the keys of its vault
//!   for `admin`. Revoke a key with `sesslog keys revoke` (an admin key of its
//!   vault) or `just admin-job <app> <job-app> key revoke <key-id>`; it is
//!   refused from the next request on.
//! - **A leaked admin key can mint keys before it is revoked**, and those keys
//!   outlive its revocation. Revoke the admin key, then list the vault's keys
//!   (`sesslog keys list` with another admin key, or `just admin-job <app>
//!   <job-app> key list --vault <id>`): it shows every key with `issued_by` set to the leaked key
//!   (and its creation time), and each is revoked in turn. Revoking does not
//!   cascade by itself, because a cascade would also revoke the keys a person
//!   issued on purpose through that admin key.
//! - **`last_used_at`** is the time of the last request that authenticated with
//!   the key, so it tells a key in use from an idle one. `null` means never
//!   used, or never recorded. A use whose write failed (including an acquire
//!   that timed out) is not recorded, and neither is a write still in flight
//!   when the service shuts down. With the later-of rule that keeps two writes
//!   from moving the value back, a service clock that steps back leaves the
//!   value ahead until real time passes it.
//! - **A cursor** is parsed and validated and bound to its scan, not signed: it
//!   holds only values the client has already received in records, so a forged
//!   cursor of the same scan gives nothing the key cannot read anyway.
//! - **A token** never appears in a log: the `Authorization` header is marked
//!   sensitive, the request's span records no header, query or body, and a
//!   stream error is logged by its variant, its line and its field key, never
//!   by its message.
//! - **What an audit event holds** is ids, names and times: the module doc of
//!   [`audit`] lists them and what is never in one.
//! - **What the roles guarantee.** Against the runtime role, audit events are
//!   append-only: with the grants of the script above it can neither change nor
//!   delete a stored event, and the triggers of the table hold that line even for
//!   a role granted `UPDATE`, `DELETE` or `TRUNCATE`. It is a guarantee about the
//!   runtime role alone. The owner of the table, every member of the owner role
//!   and every superuser can alter, delete or drop the events, and the events
//!   give no tamper evidence against them: there is no hash chain and no copy
//!   outside the database. And the runtime role holds `INSERT`, so a compromised
//!   service can add false events, though it cannot change or remove one it has
//!   stored. A role granted `ALL` on the table can also attach a trigger of its
//!   own to alter the future events, which is why the script does not grant it.
//!
//! # Limits
//!
//! - A page of at most 1000 entries is held in memory by the store before the
//!   response budget applies, so the memory of a read is bounded by `limit`
//!   times the largest entry.
//! - A response is written into memory and sent whole.
//! - Every authenticated request takes a second connection from the pool, for a
//!   moment, to write the last use; a use whose write fails is not recorded.
//! - There is no TLS in the binary for the HTTP side (the proxy's).
//! - The task that brings the derived tags in line stops at a step that fails
//!   every time (an entry that cannot be read, a session that cannot be folded
//!   within its limits, a value that does not fit the store): it keeps backing
//!   off and logging it, and what lies behind that step is not reached. On a
//!   host that stops the service when no request comes, the task stops with it.
//!   An entry that lost its derived row is in no tag filter until the task's
//!   windows of fill come round to it. When the task ends by a fault of its own,
//!   only the error in the log says so, and the tags wait for the next start.
//!   The module doc of [`reconcile`] says more.
//!
//! ## Limits of a request
//!
//! Three limits of time, one of memory and one of rate, all per process: there
//! is no state shared between processes. Each default is a constant linked in
//! the table of Configuration.
//!
//! - **The head of a request** is limited by the service's own accept loop
//!   ([`http::serve`], which the binary uses in place of `axum::serve`, which
//!   leaves hyper's head timeout off). A connection that does not send its head
//!   in time, an idle keep-alive one included, is closed with no answer (not a
//!   `408`) and logged at debug.
//! - **The body of a batch** is read under one deadline for the whole body,
//!   counted from the start of the handler. It is a deadline, not a time between
//!   frames, so a body sent a byte at a time does not pass it. Past it the answer
//!   is `408 request_timeout` with `Connection: close`, and nothing is stored.
//! - **The answer** is limited by a layer of the router: a request not answered
//!   within the time of a request is `503 timeout`. The admin routes' small JSON
//!   bodies are bounded by this time and by a 2 MB limit.
//! - **A batch whole or not at all.** The put of a batch runs in a task of its
//!   own, so the time of a request ends the wait for it and never the put: a
//!   batch answered `503 timeout` is stored whole or not at all, and sending it
//!   again is safe, since an entry stored meanwhile is answered
//!   `already_stored`. A put that panics is `500 internal`. When the process
//!   stops on a signal while a put runs on after its `503`, the runtime cuts it,
//!   its connection is dropped and PostgreSQL rolls the transaction back: the
//!   batch is not stored, and a resend stores it.
//! - **The memory of bodies held at once** is a budget of bytes, tried and never
//!   waited for: a body that does not fit is `503 server_busy` with
//!   `Retry-After: 1`, so a large body cannot hold small ones in a queue. A body
//!   is counted from before its first byte (its declared length, or 1 MiB when it
//!   declares none, and then the buffer's capacity before the buffer grows) and,
//!   before it is parsed, by a bound of its decoded batch: nine times its
//!   length and a constant for each line feed, which covers an entry and what it
//!   holds of fixed width. The nine is the worst case of the columns of the
//!   store: raw bytes that are not UTF-8 are carried in a body as base64url
//!   (four thirds of their length), and the store keeps them twice, as the bytes
//!   and as their lossy text, which writes three bytes for one invalid one, so
//!   the columns of such a body are three times its length; they are held in the
//!   buffer sqlx encodes the arguments into (up to twice), in the message that
//!   binds them (once), and while they are bound (the module doc of `http::budget`
//!   has the table). A body of text takes a third of that and is counted the
//!   same, since the body is not read before the reservation is made. A free
//!   text of a record, such as a label or a harness's version, has no bound but
//!   the line's, so it is counted as the bytes it is. A body whose bound is more
//!   than the whole memory (for example one made of line feeds) is `413`, not
//!   `503`: it would not fit by waiting.
//!   The reservation is held until the put has ended, also after the request
//!   was answered. The store gives the write buffer of a batch over 1 MiB back
//!   on the connection before the put returns, so no connection of the pool
//!   keeps it. The worst case of one body, a single-record stream without a
//!   declared length, is about eleven times the bound of a single record (some
//!   705 MiB, under the default of 768 MiB), and the memory is never set below
//!   it, so one body of the largest size always fits.
//!
//!   *Not counted:* the JSON outcome of a batch, the allocator's own overhead,
//!   the read buffers of the pool's connections after a read of large rows (up
//!   to the pool's size times the largest row), and the memory of the read
//!   routes (the page the store reads, which is held before the response budget
//!   applies, and the response written and sent whole). *Not covered:* a slow
//!   reader of a response, which holds its body until the proxy reads it.
//! - **The rate of a key** is a generic cell rate algorithm in the process,
//!   asked after authentication and before anything else is read: a request over
//!   its rate is `429 rate_limited` with `Retry-After` in whole seconds (rounded
//!   up, at least 1), reads no body, writes no last use and reaches no store
//!   call. The map holds the keys that authenticated, at most 65,536; when it is
//!   full of keys that are still limited, the one that arrived earliest is
//!   forgotten and a warning is logged, so that key gets at most one fresh burst.
//!   `--key-rate off` turns it off.
//! - **Failed authentications are not counted.** The service sees its proxy and
//!   not the client, and an unknown token names no key, so cutting them is the
//!   proxy's job.
//! - **The clock** a limit measures is the monotonic clock of the runtime; the
//!   wall clock stays the one for `created_at`, expiry and the audit events.
//! - **Logs.** A refused request keeps its log line with its status; a `429` is
//!   also logged at info with the key id, and a `503 timeout` or `503
//!   server_busy`, which shed load on purpose, at warn. No audit event is written for a limit.
//! - The TLS to the database checks no certificate revocation, and offers no
//!   client certificate (its keys in the URL and the environment are refused).
//!   The CA file is read when a command starts, so a rotated bundle needs a
//!   restart.
//! - With a database URL that names no host, sqlx takes the host from `PGHOST`,
//!   or a socket directory it finds (`/var/run/postgresql`, `/private/tmp`,
//!   `/tmp`), else `localhost`, and that is the name `verify-full` matches. The
//!   other `PG*` variables (`PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`,
//!   `PGDATABASE`, `PGOPTIONS`, `PGAPPNAME`) and the password file `.pgpass`
//!   in the home directory are still read by sqlx.
//! - The session list is a view: a session written while a client pages it moves
//!   to the front, so it can be missed or seen twice across pages. Following
//!   what arrives is the range scan's job.
//! - A range scan with a sparse filter reads more than the rows of its page: the
//!   doc of [`PgStore`] says how much.
//! - An audit event of a failure counts the first failure of its bucket in a
//!   minute and no more: how many followed within the minute is not kept, and the
//!   log line of each refused request is where to look. A failure event whose
//!   write failed, or was still in flight when the service shut down, is lost; a
//!   failed write leaves its bucket to the next failure, which tries again.
//! - The service sees its proxy, not the client, so no client address is
//!   recorded, and a request with no usable credentials is a log line and no
//!   event.
//! - An event identifier can skip a number: a key change that was rolled back, or
//!   a failure that conflicted with its minute's row, used one. A gap is not
//!   evidence that an event was removed.
//! - Pruning is by time alone, and is not itself recorded.
//!
//! # Errors
//!
//! [`OpenError`] is a migration that could not be applied, and [`ConnectError`] a
//! database that does not hold the migrations the binary embeds: the doc of each
//! type says how to fix it. [`http::ApiError`] is every failure of a request,
//! with the table of statuses in its doc. [`keys::KeyStoreError`] and
//! [`keys::AdminError`] are the key store's own, [`audit::AuditError`] is the
//! audit log's, and [`sessions::SessionList`] fails with the store's error.
#![warn(missing_docs)]

pub mod audit;
pub mod auth;
pub mod http;
pub mod keys;
mod postgres;
pub mod reconcile;
pub mod sessions;

pub use postgres::{
    Ahead, ConnectError, GrantError, OpenError, PgStore, RUNTIME_GRANTS, grant_runtime_role,
};
