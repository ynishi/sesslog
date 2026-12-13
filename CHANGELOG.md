# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `sesslog-core::domain`: the outer envelope (`Envelope`, built from
  `EnvelopeParts`), a newtype for each identifier that checks its length
  (entry identifier, session, stream and slot key, nonce, vault
  identifier), `Source` as the closed set of the three harnesses, the
  ingest sequence, and the session and range cursors as distinct types.
  A value that breaks a rule is refused with a `DomainError`. (#2)
- `sesslog-crypto`: the keyring of a vault (`Keyring`), with an identity
  key that is never rotated and an encryption key per generation; the
  dedup, meta, generation and session data keys derived from them by
  HKDF-SHA256; the protected key file (Argon2id and XChaCha20-Poly1305)
  and the Bech32m recovery string, both read back to the same keys;
  `RandomSource`, the port all randomness comes through; and
  `KeyringError`. A keyring holds at most `MAX_GENERATIONS` generations.
  (#5)
- `sesslog-crypto`: `seal` turns a `RawEntry` into an `Envelope` (inner
  payload, zstd level 3, XChaCha20-Poly1305 with a fresh nonce) and
  `open` turns it back into an `OpenedEntry`; the entry identifier and
  the session, stream and slot keys are HMAC-SHA256 under the dedup and
  meta keys. Every outer field is bound, by the associated data or by a
  check after opening. `RawSessionId`, `RawStreamId`, `SlotId`,
  `EntryHeader` and `EnvelopeError` come with them. The crate now
  depends on `zstd`, which builds the C library. (#6)
- `sesslog-core::app`: the storage port `Store`, with `put_batch`,
  `get_by_id`, `scan_session` and `scan_range`, each about one vault;
  `PutOutcome` (one result per entry, stored or skipped and why, built
  through `PutPlan`), `StoredEntry`, `Page` with its next and last
  cursors, `SessionScan`, `RangeFilter` and `StoreError`. The contract
  suite every store runs is `app::contract`, behind the cargo feature
  `contract`. `sesslog-core::infra::InMemoryStore` implements the port
  and passes the suite. `Envelope::effective_time` gives the time an
  entry is selected by. (#3)
- `sesslog-core::infra::stream`: the stream format `sesslog-stream-v1`,
  one format for a batch write, a scan's answer and an export file.
  `StreamWriter` writes a header, records of stored entries or of bare
  envelopes, and a footer with the count; `StreamReader` reads them back
  line by line and answers the end only for a stream that ended whole.
  Binary fields are unpadded base64url with one spelling each, times are
  one fixed RFC 3339 form carried to the microsecond, and a line is at
  most `MAX_LINE_LEN` (64 MiB), which holds a ciphertext of about 47.9
  MiB. Refusals are `StreamError` and `FieldError`. The core now depends
  on `serde`, `serde_json` and `base64`. (#4)
- A round-trip test of `sesslog-crypto`: an entry sealed, passed through
  the in-memory store and through the stream format, and through an
  export into another store, opens to what was sealed, its event time
  and observed time to the microsecond, over the whole range of the
  domain's timestamp. A time moved by one microsecond or cut to the
  millisecond does not open. (#21)
- `sesslog-server`: `PgStore`, the storage port on PostgreSQL, with its
  migrations built in (`PgStore::open` applies them) and `OpenError`. A
  batch is written in one statement under a transaction-level lock of
  its vault, and `session_heads` counts the entries really stored; every
  read goes through an index, and the rows it returns are checked
  against the rules of the core. It passes the contract suite. The
  crate now depends on `sqlx`, `time`, `uuid` and `tokio`.
  `SessionScan::matches` in `sesslog-core::app` states which entries a
  session scan holds. The PostgreSQL tests run when
  `SESSLOG_TEST_DATABASE_URL` names a database: `just check` says they
  were not run without it, `just ci` fails without it, and
  `just test-postgres-docker` starts one in Docker. (#7)
- `sesslog-server`: the storage port over HTTP (`http::router`, and the
  `sesslog-server serve` command) with scoped API keys. Five routes (batch
  put, entry by id, session list, session scan, range scan) take and
  return the stream format, apart from the batch outcome, the session
  list and the keys, which are JSON. A key is a row of `api_keys` with
  scopes `ingest`, `read` and `admin`, an expiry, a revocation and the
  time of its last use; its token has 256 random bits, is kept only as a
  SHA-256 hash, is compared in constant time and is never logged. A
  revoked or expired key is refused from the next request on. Keys are
  issued, listed and revoked by `sesslog-server admin key` and, within a
  vault, by the `admin` scope. A batch is at most 8 MiB, or one entry of
  at most the stream format's limit of one record; a response is cut at
  8 MiB and says where it goes on. The service is plain HTTP, for a proxy
  that terminates TLS. `sesslog-core` gains the texts of a binary value
  and of a time outside a stream, the bound of a stream of one record, and
  `app::split_overfetch`. The crate now depends on `axum`, `tower-http`,
  `http-body-util`, `tracing`, `tracing-subscriber`, `clap`, `anyhow`,
  `subtle`, `ring`, `serde` and `serde_json`; `cargo deny` refuses a
  dependency on `sesslog-crypto` other than the umbrella crate's. (#8)
- `sesslog-server`: audit events, in the append-only table `audit_events`
  (migration 0003, which needs PostgreSQL 15 or later). An event is
  recorded for a request refused because its token is unknown, revoked or
  expired, for a request refused for a missing scope, and for each key
  issued or revoked, by the service and by the command, with the time, the
  vault, who acted and the outcome, and never a token, a hash, a header or
  a body. A failure is recorded once for each kind, outcome, vault, key and
  scope in each minute, which bounds a flood by a unique index; a key change is stored
  in the same transaction as its event. An admin key reads the events of
  its own vault with `GET /v1/audit-events`, and the command reads every
  event with `sesslog-server admin audit list`; `admin audit prune`
  deletes the events older than `--keep-days` (365 by default), and
  nothing prunes on its own. The new command `sesslog-server migrate`
  applies the migrations. Two database roles are set up by a deployment:
  an owner, which migrates and prunes, and a runtime role granted by the
  script `sql/runtime_grants.sql`, which cannot change or delete a stored
  event; the crate doc says what that guarantees and what it does not.
  `PgStore::connect` opens the store without migrating and refuses a
  database that does not hold the migrations the crate embeds
  (`ConnectError`). (#33)
- `sesslog-server`: limits on a request, each a setting with a flag and an
  environment variable, checked together when `serve` starts. A connection
  that does not send its head in time is closed
  (`--header-read-timeout-secs`), a body that does not arrive in time is
  answered `408 request_timeout` (`--body-read-timeout-secs`), and a request
  not answered in time is answered `503 timeout`
  (`--request-timeout-secs`); a batch is still stored whole or not at
  all. The memory of the request bodies held at once has a ceiling
  (`--body-memory-mib`, 512 MiB by default), counted until a batch's put
  ends: a batch that does not fit what is left is answered
  `503 server_busy` with `Retry-After`, never queued. Each key has a rate
  (`--key-rate`, `--key-burst`; `off` turns it off), answered
  `429 rate_limited` with `Retry-After`. The crate doc states each limit,
  its default and what it does not cover. (#35)
- `sesslog::random`: `OsRandom`, the `RandomSource` over the operating
  system's cryptographically secure generator, through `ring`, for the
  command and for a library user. It holds no state; a failure is
  `RandomError`, with no retry and no weaker source tried, and an empty
  buffer succeeds. The umbrella crate now depends on `ring`, already in
  the workspace. (#22)
- `sesslog key init|import|export|rotate|show`: the keyring's commands.
  A passphrase or recovery string is read from a prompt with the echo off, a
  file or standard input, never from an argument or the environment. The key
  file is owner-only, at `--key-file`, `SESSLOG_KEY_FILE`,
  `$XDG_CONFIG_HOME/sesslog/keyring` or `$HOME/.config/sesslog/keyring`, and
  is written through `<file>.new`, which is also the lock, so a failure leaves
  the previous file or none. A recovery string is printed alone on standard
  output; exit codes are 0, 1 and 2. Unix only; `init` and `import` need a
  file system with hard links. (#9)
- `sesslog::client` (cargo feature `client`, which `cli` enables): `HttpStore`,
  the storage port over HTTP against a `sesslog-server`, on `hyper-util`'s
  client with `hyper-rustls` on `ring` and the system's roots. A URL is `https`,
  or `http` only to an IP loopback address, so a token never crosses a network
  in clear. It checks the vault of every answer, fills the port's pages from the
  service's pages, refuses a batch over the service's limit before it sends it
  (`BatchPlan` fills batches that fit), and tries a connection that failed, `408`,
  `429` and `503` again, at most 4 attempts, with `Retry-After` up to 60 seconds
  or a jittered backoff. `Timeouts` is a value given to the store. `key_vault`
  and `list_sessions` go beyond the port. The lock file gains `hyper-rustls`
  (pinned exactly), `tokio-rustls`, and `want` and `try-lock`, which `hyper`'s
  client brings. (#10)
- `sesslog sessions|get|scan|export|import`: the commands that reach a service,
  with `--store-url` and `--api-key-file` (or `SESSLOG_STORE_URL`,
  `SESSLOG_API_KEY_FILE`, `SESSLOG_API_KEY`). `sessions` lists the sessions of
  the vault of the API key; `get` and `scan` open entries with the keyring and
  print them as JSON, failing on the first entry that does not open, and check
  first that the keyring and the key are of one vault; `export` writes the
  vault to a new file and `import` stores such a file, neither needing a
  keyring. Unix only. (#10)
- `sesslog-core::infra::wire`: the limits of a body (`BATCH_LIMIT`,
  `RESPONSE_BUDGET`) and the text of a session cursor, written once, for the
  service and its client to read. `StreamReader::next_stored` reads a stream of
  stored entries, requiring the two ingest keys that `next_record` ignores, and
  `StreamError::NotStored` names the key a record lacks. (#10)
- `sesslog collect claude-code`: reads the transcripts of Claude Code and stores
  each line as one entry, unparsed and unchanged, placed by its file and line
  (the session is the file's name, the stream `main` or `subagent:<id>`, the
  slot `line:<n>`); the event time is the line's top-level `timestamp` when it
  is an RFC 3339 string. The directory is `--dir`, else `$CLAUDE_CONFIG_DIR/projects`,
  else `projects` in the directory `.claude` of `$HOME`. Entries are sent in batches of at most 1000 and
  within the service's size limit; a run keeps no state and sends every complete
  line again, the store skipping what it holds. It prints a summary on standard
  output, reports each skip on standard error and exits `1` when something was
  skipped. The binary now reads `CLAUDE_CONFIG_DIR` and the host name, and
  depends on `whoami` and `time` (which the lock already holds); the workspace
  requires `time` 0.3.47. Unix only. (#11)
- `sesslog schema [--kind-key KEY]`: reads and opens every entry and prints one
  JSON document with the kinds of entry, their keys and JSON types and counts,
  per source and source version, and what each version changed. The crate doc
  says what it holds and its bounds. Unix only. (#14)
- `sesslog collect antigravity-cli`: reads the full transcripts of Antigravity CLI
  (`brain/<conversation>/.system_generated/logs/transcript_full.jsonl`) and stores
  each line as one entry, unchanged, in the slot `step:<step_index>` of the stream
  `transcript_full` of the session named for the conversation, so a step written
  again is a new entry in the same slot and an identical line of a step is sent
  once; a line with no step index is skipped and reported. The event time is the
  line's `created_at` when it is an RFC 3339 string. The parent of each
  conversation is read once from `conversation_summaries.db`, opened read-only by a
  plan of what is beside it, and a database that cannot be read is a notice that
  does not stop the transcripts. The directory is `--dir`, else
  `.gemini/antigravity-cli` in `$HOME`. The binary now depends on `rusqlite` with
  its bundled SQLite. Unix only. (#12)
- `sesslog collect opencode [--db [PROFILE=]PATH]...`: reads OpenCode's SQLite
  databases, read-only, and stores each row of its session, message, part and
  instruction tables (both schema generations, found from the database's own
  table list) as one entry. The raw bytes are the row as compact JSON, its
  columns sorted by name and a JSON column kept as the JSON it holds; the
  session, the stream (`v2:message`, `v1:part` and so on), the slot (the
  primary key as a JSON array) and the sequence (a message's parts sort after
  it) place it, and the creation and update times are the entry's event time
  and source update time. Each database has a profile, `--db`'s or the file's
  name without its extension; without `--db` the database OpenCode itself uses
  is read (`OPENCODE_DB`, else `opencode.db` in `opencode` of `$XDG_DATA_HOME`
  or `.local/share`). The open is planned from the files beside the database so
  that nothing is created or truncated, apart from three departures from
  "never locked for writing" that the crate doc states (one of them may leave
  an empty `-wal` when OpenCode closes at the instant of the open). The format
  of the raw bytes (the order of keys, the form of each class, the list of JSON
  columns) is part of every entry's identifier, so a change of it is a breaking
  change of the collector. The binary now reads `OPENCODE_DB` and
  `XDG_DATA_HOME`, and depends on `base64`; it reads with the `rusqlite` of
  `collect antigravity-cli`. The older schema generation was read from its published
  definition only. Unix only. (#13)
- `sesslog-server`: a deployment on Fly. `GET /healthz` answers `200` with an
  empty body and reads no header, key or store, so it is the one route that
  needs no key. The `Dockerfile` builds the server's binary alone into a
  distroless image that runs as `nonroot` on port 8080 and sets no listen
  address; `fly.toml` (a placeholder app and region, no secret) sets the listen
  address, the drain time, the check of `/healthz` and a 1 GB machine. The
  recipes `just image-build`, `deploy-migrate`, `deploy-grants` and
  `deploy <app>` build the image once, migrate and grant as the owner from the
  owner's libpq variables, push it and deploy that image as one machine; CI
  builds the image in a job of its own. The crate doc's Deployment section gives
  the image, Fly, a first deployment, the provider's URL and the order of an
  upgrade. (#74)
- `sesslog collect <HARNESS> [--include PATTERN]... [--exclude PATTERN]...
  [--dry-run]`: one filter of the sessions a collect sends, the same on the
  three collectors, over one name per session (`<project>/<session>` for
  Claude Code, `<conversation>` for Antigravity CLI, `<profile>/<session>` for
  OpenCode). A pattern is anchored, of `/`-separated parts with `*` and `?`,
  and selects every name it is a prefix of by whole parts, so a project and a
  session are named by the same flag; an exclude wins whatever the order. What
  the filter leaves out is not opened. An include that matches nothing exits
  1, an exclude that matches nothing is a notice, and the summary gains
  `filter` and `unmatched`. `--dry-run` reads no store configuration, key or
  passphrase, sends nothing, and prints the selected names with their entries
  and bytes. A filter changes no entry. (#83)

### Changed

- `sesslog-server`: `http::BATCH_LIMIT` and `http::RESPONSE_BUDGET` are the
  core's values re-exported, and the session cursor's text is the core's; no
  answer changes. (#10)
- The API key may be the variable `SESSLOG_API_KEY`; the passphrase and the
  recovery string are still never read from the environment, and no secret is
  an argument. (#10)
- `sesslog-server`: `serve` and the `admin` commands no longer apply the
  migrations: they check them with `PgStore::connect` and refuse a
  database that is not migrated, which `sesslog-server migrate` does, with
  the owner role, at a time of the operator's choosing. Run `migrate`
  before the first `serve` and after an upgrade. `PgStore::open` still
  applies them. (#33)
- `sesslog-server`: `auth::authenticate` returns an `AuthFailure` instead of
  a `Refusal`; it names the key refused, and `AuthFailure::refusal` gives
  the `Refusal`. `keys::Reach` gains `issuer`. (#33)
- `sesslog-server`: the connection to PostgreSQL is TLS, with the certificate
  checked up to a trusted CA and against the host of the database URL
  (`verify-full`), by default; before, it was whatever the URL and sqlx's
  default (`prefer`) gave, a plain connection when the server offered no TLS.
  The roots are the system's store plus the optional PEM file of
  `--database-ca-file` (`SESSLOG_SERVER_DATABASE_CA_FILE`). A deployment whose
  PostgreSQL does not offer TLS must set `--database-tls disable`
  (`SESSLOG_SERVER_DATABASE_TLS`), which writes a warning on standard error
  for every command. The keys of TLS in the database URL (`sslmode`,
  `sslrootcert`, `sslcert`, `sslkey` and their dashed spellings) and the
  `PGSSLMODE`, `PGSSLROOTCERT`, `PGSSLCERT` and `PGSSLKEY` variables are now
  refused, as is a Unix socket under `verify-full`. A failed handshake is
  reported with what to fix. The crate doc says what this protects and what it
  does not. (#31)
