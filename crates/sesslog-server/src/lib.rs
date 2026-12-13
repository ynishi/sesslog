//! Hosted service of sesslog: the storage port of `sesslog-core` offered over
//! HTTP, to API keys that are scoped and revocable, and backed by PostgreSQL.
//!
//! The service stores and returns sealed envelopes. It holds no key and does
//! not depend on `sesslog-crypto` (`cargo deny` refuses it): what it can read is
//! the outer envelope (blind identifiers, sequence numbers, times, sizes),
//! never an entry.
//!
//! # The store
//!
//! [`PgStore`] is the storage port, [`Store`](sesslog_core::app::Store), on
//! PostgreSQL, and also the key port ([`keys::KeyStore`]), the session list
//! ([`sessions::SessionList`]) and the audit log ([`audit::AuditLog`]). The
//! caller builds a connection pool and gives it to [`PgStore::open`], which
//! applies the migrations built into this crate and only then gives a store, or
//! to [`PgStore::connect`], which applies none and gives a store only over a
//! database that already holds exactly the migrations this crate embeds. It
//! passes the contract suite of `sesslog-core` (`app::contract`). The doc of
//! [`PgStore`] gives its tables, indexes, times, runtime, errors and the
//! measurement of its lock.
//!
//! # HTTP API
//!
//! [`http::router`] serves the routes below over any backend that has the four
//! ports. Every path is under `/v1`. A binary value in a path or query (an entry
//! identifier, a session key, a stream key) is base64url without padding, the
//! one text the stream format uses; a source is its canonical name
//! (`claude-code`, `antigravity-cli`, `opencode`); a time is
//! `YYYY-MM-DDTHH:MM:SS.ffffffZ`. The vault of every request is the vault of the
//! key, never a value of the request. A key is sent as
//! `Authorization: Bearer <token>`.
//!
//! | Route | Scope | Request | Response |
//! |---|---|---|---|
//! | `POST /v1/entries:batch` | `ingest` | body: a stream, `Content-Type: application/x-ndjson` | `200`, JSON: the outcome of each entry |
//! | `GET /v1/entries/{entry_id}` | `read` | none | `200`, a stream of one record; `404` when the vault holds none |
//! | `GET /v1/entries?after_ingest_seq=&source=&since=&until=&limit=` | `read` | all optional | `200`, a stream of records; headers `Sesslog-Next-After-Ingest-Seq` and `Sesslog-Resume-After-Ingest-Seq` |
//! | `GET /v1/sessions?cursor=&limit=` | `read` | optional | `200`, JSON `{"sessions": [...], "next_cursor": text or null}`, newest first |
//! | `GET /v1/sessions/{source}/{session_key}/entries?stream_key=&cursor=&limit=` | `read` | optional | `200`, a stream of records; header `Sesslog-Next-Cursor` |
//! | `POST /v1/keys` | `admin` | JSON `{"label", "scopes": [...], "expires_at": null or time, "env": null or text}` | `201`, JSON: the key and its token, which is shown this once (the answer carries `Cache-Control: no-store`) |
//! | `GET /v1/keys` | `admin` | none | `200`, JSON `{"keys": [...]}`: no hash, no token |
//! | `POST /v1/keys/{key_id}/revoke` | `admin` | none | `200`, JSON `{"key_id", "revoked_at"}`; `404` for a key not of this vault |
//! | `GET /v1/audit-events?before=&limit=` | `admin` | both optional | `200`, JSON `{"events": [...], "next_before": id or null}`, newest first: the audit events of this vault |
//!
//! - **Bodies.** A request and a response that carry entries are the canonical
//!   stream format (`sesslog_core::infra::stream`): the same one an export file
//!   uses. What is not an envelope is JSON: the outcome of a batch
//!   (`{"puts": [{"entry_id", "result": "stored" | "already_stored" |
//!   "repeated_in_batch", "ingest_seq"}]}`, in batch order, `200` whatever the
//!   mix, so an all-skipped resend is a success), the session list, the keys and
//!   the errors. A session head is `{"source", "session_key", "first_event_time",
//!   "last_event_time", "first_ingested_at", "last_ingested_at", "entry_count",
//!   "raw_bytes_total", "last_ingest_seq"}`. A key is `{"key_id", "vault_id",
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
//!   present exactly when more follow. `Sesslog-Next-After-Ingest-Seq` (a range
//!   scan) is present exactly when more follow: pass it as `after_ingest_seq` to
//!   read to the end. The audit events are paged the same way, newest first, by
//!   `before` (the plain event identifier, at least 1) and the `next_before` of
//!   the answer, which is `null` at the end. `Sesslog-Resume-After-Ingest-Seq`
//!   is the position a follower resumes after, the last record of the page (or
//!   the cursor it was given, for an empty page); carry it from one read to the
//!   next. The range
//!   cursor is the plain ingest sequence, as `after_ingest_seq` names it, at
//!   least 1; a session cursor and the cursor of the session list are opaque and
//!   bound to what they came from. `source`, `since` and `until` filter a range
//!   scan as `RangeFilter` does, and a window that holds no time is `400`.
//! - **Admin.** Over HTTP the `admin` scope manages the keys of the admin key's
//!   own vault only, and reads that vault's audit events: the request names no
//!   vault. The command line manages any vault and reads every audit event. An
//!   admin key may issue an admin key of its vault. The scopes are independent: a key with only `admin` cannot read or write entries, and one
//!   with only `ingest` reads nothing.
//! - **Errors.** An answer that is not a success has the body
//!   `{"error": code, "message": text}`, with `line` and `field` for a bad
//!   stream that has them. The message is a fixed text; it never holds a token,
//!   a header or any part of the request. The statuses and codes are in the
//!   table in the doc of [`http::ApiError`]: `401 unauthorized` (with
//!   `WWW-Authenticate: Bearer`; one answer for no header, a malformed token,
//!   an unknown, a revoked and an expired key), `403 insufficient_scope` and
//!   `403 wrong_vault`, `400 bad_request` (also for a request body whose
//!   transfer failed while it was read), `bad_cursor` and `bad_stream`,
//!   `404 not_found`, `405 method_not_allowed`, `413 payload_too_large`,
//!   `415 unsupported_media_type`, `503 store_unavailable`, `500 store_corrupt`
//!   and `internal`, `507 sequence_exhausted`. A `503` that persists is a fault
//!   to report: the store also reports faults of itself as a backend error,
//!   which a retry does not cure.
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
//! - The server holds no key of an entry, and its cursors carry none.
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
//! each bucket and minute in each process (see Audit events).
//!
//! # Command line
//!
//! The binary is `sesslog-server`.
//!
//! ```text
//! sesslog-server migrate                                                          owner role
//! sesslog-server serve                                                            runtime role
//! sesslog-server admin key issue --vault <uuid> --label <text> --scope <ingest|read|admin>...
//!                                [--expires-at <time>] [--env <label>]            runtime role
//! sesslog-server admin key list [--vault <uuid>]                                  runtime role
//! sesslog-server admin key revoke <key-id>                                        runtime role
//! sesslog-server admin audit list [--vault <uuid>] [--before <event-id>] [--limit <n>]
//!                                                                                 runtime role
//! sesslog-server admin audit prune [--keep-days <n>]                              owner role
//! ```
//!
//! **Migrations are applied by `migrate` and by nothing else.** `migrate` opens
//! the pool and applies the migrations built into the crate ([`PgStore::open`]);
//! run it at a time of your choosing, after a deploy and before the new `serve`.
//! `serve` and every `admin` command only check them ([`PgStore::connect`]): a
//! database never migrated, one missing a migration, or one migrated by a newer
//! binary is refused with a [`ConnectError`] that says what to run, and nothing
//! is written. This is so that the role that serves needs no right to change the
//! schema.
//!
//! **Which role.** The binary reads one URL, `SESSLOG_SERVER_DATABASE_URL`, so
//! the operator chooses the role of each invocation by the URL it sets: the owner
//! role's for `migrate` and `admin audit prune` alone (they change or delete
//! what the runtime role may not), the runtime role's for the rest. The
//! Deployment section says what the two roles are.
//!
//! `serve` opens the pool, checks the migrations, and serves until it gets
//! SIGINT or SIGTERM; a batch already running finishes in its task. The `admin`
//! commands go to the database directly and check the migrations first. `key
//! issue` prints the token alone on standard output, on one line, for a pipe
//! into a secret store, and the key's record on standard error. `key list`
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
//! delete. Exit codes: `0` done, `1` failed (the database, a database that does
//! not match the migrations, a TLS setting that is refused, an input the service
//! refuses, a key not found for revoke, a prune the role may not do), `2` usage.
//!
//! **Bootstrap.** No key exists by default, and the service has no
//! unauthenticated route. The first key of a vault is issued by the command on a
//! host that can reach the database, `admin key issue --vault <the keyring's
//! vault id> --scope admin`, or directly `ingest` and `read` keys. The vault id
//! is the one of the client's keyring, which the operator copies; issuing the
//! first key makes the vault's row.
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
//!   by the command. The command reads every event with `admin audit list`,
//!   which also shows the events of unknown tokens, which have no vault.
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
//! 1. An **owner** role, a login that owns the tables. It runs `migrate` and
//!    `admin audit prune`, and nothing else. It must own the database or hold
//!    `CREATE` on the schema (`public`): PostgreSQL 15 and later give `PUBLIC` no
//!    `CREATE` on `public`, so a role that was merely granted login cannot make
//!    the tables.
//! 2. A **runtime** role, a login that is neither a superuser nor a member of the
//!    owner. It runs `serve` and the `admin key` and `admin audit list`
//!    commands. It is made a member of the group role `sesslog_service`, which
//!    the grants script below grants to.
//!
//! The order is: create the owner and migrate with it (`migrate`); create the
//! group role once with `CREATE ROLE sesslog_service NOLOGIN`; run the script
//! below as the owner; create the runtime login and `GRANT sesslog_service TO`
//! it; serve with the runtime login's URL. Run the script again after an upgrade
//! whose migration adds a table. A setup with one role (development, the tests)
//! still works: the owner migrates, then serves; it only has no protection of its
//! events. This is the script, which is a file of the crate and is what the
//! tests run as it is:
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
//! # Security
//!
//! - **What is read from the environment** is the database URL, the listen
//!   address, the pool settings, the two TLS settings of the database and the log
//!   filter, by the binary and nothing else; it also looks for the `PGSSL*`
//!   variables, only to refuse them. The URL may hold a password: it is held in a
//!   type whose `Debug` hides it, and is never logged.
//! - **What TLS to the database protects.** With `verify-full`, against reading
//!   and change on the path between the service and PostgreSQL: the outer fields
//!   of the envelopes (blind identifiers, sequence numbers, times, sizes), the
//!   ciphertext, the hashes of the keys, the audit events, the password in the
//!   authentication exchange, and every statement. It does not protect anything
//!   under `disable`; the data at rest, the backups and the logs of the database
//!   server; against the operator of the database, who reads what the database
//!   holds; against a CA, of the system's store or of the CA file, that issues a
//!   certificate for the host of the URL; or the size and timing of the traffic.
//! - **What a leaked key gives.** The entries' ciphertext and shape of its vault
//!   for `read`; the right to write to its vault for `ingest`; the keys of its
//!   vault for `admin`. Never content: the service holds no key of an entry, and
//!   neither does a token. Revoke a key with `admin key revoke`; it is refused
//!   from the next request on.
//! - **A leaked admin key can mint keys before it is revoked**, and those keys
//!   outlive its revocation. Revoke the admin key, then run `admin key list
//!   --vault <id>`: it shows every key with `issued_by` set to the leaked key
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
//!   holds only blind values the client has already received, so a forged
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
//! - A request body is held in memory, up to the limit above (the buffer it is
//!   collected in grows by doubling, so up to about twice that while it
//!   arrives), and then decoded (about three quarters again); concurrent large
//!   uploads multiply it. There is no limit on concurrent large bodies.
//! - A response is written into memory and sent whole.
//! - Every authenticated request takes a second connection from the pool, for a
//!   moment, to write the last use; a use whose write fails is not recorded.
//! - There is no rate limit, no timeout of a slow client (the proxy's to cut),
//!   and no TLS in the binary for the HTTP side (the proxy's).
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
pub mod sessions;

pub use postgres::{ConnectError, OpenError, PgStore};
