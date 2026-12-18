# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

sesslog keeps the original session logs of AI coding harnesses. An entry leaves
the machine as it was written and is stored in one PostgreSQL database that can
read it. An entry says which harness, machine and account it came from. Search
and views are derived from the stored entries.

### Added

- `sesslog-core::domain`: the entry (`Entry`, built from `EntryParts`) with the
  raw bytes of a harness's log line (`Raw`) and the labels that say where it
  came from (`Host`, `Profile`, `SessionId`, `StreamId`, `SlotId`,
  `WorkspaceHint`), each a type that checks its rule; the entry identifier, the
  SHA-256 of the source, session, stream, slot and raw bytes, computed by
  `Entry::new` so an entry cannot disagree with its identifier; `Source` as the
  closed set of the three harnesses; the ingest sequence; and the session, range
  and search cursors as distinct types. A value that breaks a rule is refused
  with a `DomainError`.
- `sesslog-core::app`: the storage port `Store`, with `put_batch`, `get_by_id`,
  `scan_session`, `scan_range` and `search`, each about one vault; `PutOutcome`
  (one result per entry, stored or skipped and why, built through `PutPlan`),
  `StoredEntry`, `Page` with its next and last cursors, `SessionScan`,
  `RangeFilter`, `SearchQuery` (a `SearchText` and a `SearchFilter` of source,
  host, profile, session and a window of time) and `StoreError`. A search finds
  the entries whose raw text holds a text, compared without regard to ASCII
  letter case, newest first. The contract suite every store runs is
  `app::contract`, behind the cargo feature `contract`.
  `sesslog-core::infra::InMemoryStore` implements the port and passes the suite.
- `sesslog-core::infra::stream`: the stream format `sesslog-stream-v1`, one
  format for a batch write, a scan's answer and an export file. `StreamWriter`
  writes a header, records of entries and a footer with the count;
  `StreamReader` reads them back line by line, recomputes each entry identifier
  and answers the end only for a stream that ended whole. The raw bytes are a
  JSON string when they are UTF-8 and unpadded base64url otherwise. Times are
  one fixed RFC 3339 form carried to the microsecond, and a line is at most
  `MAX_LINE_LEN` (64 MiB). Refusals are `StreamError` and `FieldError`.
  `sesslog-core::infra::wire` holds the limits of a body and the text of the
  session and search cursors, for the service and its client to read.
- `sesslog-server`: the storage port on PostgreSQL (`PgStore`) with its
  migrations, and over HTTP (`http::router`, and the `sesslog-server serve`
  command) with scoped API keys. Routes: batch put, entry by identifier, range
  scan, session list, session scan and search (`GET /v1/search`), and the key and
  audit routes. A search reads the raw text with a trigram index. A key has the
  scopes `ingest`, `read` and `admin`, an expiry and a revocation; its token has
  256 random bits and is kept only as a SHA-256 hash. Audit events are recorded
  for refused requests and key changes. Limits on a request (time, memory,
  rate) are settings. The connection to PostgreSQL is TLS, verified by default.
  The `Dockerfile` and `fly.toml` deploy the binary as a distroless image.
- `sesslog::client` (cargo feature `client`, which `cli` enables): `HttpStore`,
  the storage port over HTTP against a `sesslog-server`, on `hyper-util`'s
  client with `hyper-rustls` on `ring` and the system's roots. A URL is `https`,
  or `http` only to an IP loopback address, so a token never crosses a network
  in clear. It checks the vault of every answer, fills the port's pages from the
  service's pages, refuses a batch over the service's limit before it sends it
  (`BatchPlan` fills batches that fit), and tries a connection that failed,
  `408`, `429` and `503` again, at most 4 attempts, with `Retry-After` up to 60
  seconds or a jittered backoff.
- `sesslog sessions|get|scan|search|schema|export|import`: the commands that
  reach a service, with `--store-url`, `--vault` and `--api-key-file` (or
  `SESSLOG_STORE_URL`, `SESSLOG_VAULT`, `SESSLOG_API_KEY_FILE`,
  `SESSLOG_API_KEY`). `sessions` lists the sessions of the vault of the API key
  with their host and profile; `get` and `scan` print entries as JSON; `search
  TEXT [--source --host --profile --session --since --until --limit --full]`
  prints the entries whose raw text holds the text, newest first, with a cut of
  the line around the hit; `schema` prints the kinds, keys and JSON types of the
  stored entries per source and source version and what each version changed;
  `export` writes the vault to a new file and `import` stores such a file.
  Unix only.
- `sesslog collect claude-code|antigravity-cli|opencode`: reads a harness's log
  and stores each line or row as one entry, unparsed and unchanged, with the
  host name of the machine, the profile (OpenCode's database) and the session,
  stream and slot the harness's layout gives. Claude Code: the transcripts below
  `projects` in `$CLAUDE_CONFIG_DIR` (by default `.claude` in `$HOME`), slot
  `line:<n>`. Antigravity CLI: the full transcripts below
  `.gemini/antigravity-cli` in `$HOME`, slot
  `step:<step_index>`, with the parent of each conversation from its summaries
  database. OpenCode: each row of the session, message, part and instruction
  tables of its SQLite databases, opened without writing; a slot longer than a
  slot label is labelled `sha256:` and the hex SHA-256 of its text. A run reads
  every complete line again and sends only what the vault does not hold; it
  prints a summary, reports each skip on standard error and exits `1` when
  something was skipped.
- `sesslog collect <HARNESS> [--include PATTERN]... [--exclude PATTERN]...
  [--dry-run]`: one filter of the sessions a collect sends, the same on the
  three collectors, over one name per session. `--dry-run` reads no store
  configuration, sends nothing, and prints the selected names with their entries
  and bytes.
- `Store::held` and `POST /v1/entries:held` (scope `ingest`): which of up to
  10,000 entry identifiers a vault holds, answered from what is committed and
  changing nothing. `sesslog collect` asks it before it sends, so a run sends
  only the entries the vault lacks and counts the others in `already_stored`;
  nothing is kept on the machine. `sesslog collect <HARNESS> --host HOST` names
  the host of the entries a run stores, in place of the system's host name.
- Tags: `name=value` pairs on an entry and on a session, kept beside the
  entries (migration `0004_create_tags.sql`), derived or added, the two kept
  apart. The service derives them from every entry it stores by the versioned
  rules of `sesslog-core::infra::derive` (Claude Code: an entry's `layer`,
  `speaker`, `tool`, `path` and `failed`; a session's `title`, `directory`,
  `path`, `driver` and `subagents`; the other harnesses none yet).
  `sesslog-server admin derive` derives again what is behind the rules of the
  binary, by the order of their versions (the next entry). A search
  takes `tag` and `session_tag` filters (`sesslog search --tag --session-tag`),
  needs no text with a tag, and lists by time with `order=time`
  (`Store::search_by_time`, `--order time`); the session list shows each
  session's tags, a bounded part of the many-valued ones, and is cut at the
  response budget. A search and the session list are stopped in the database
  at the request's time (`StoreError::TimedOut`, `503 timeout`), and a search
  answers `Sesslog-Search-Honours`, which the client requires when it asked
  for tags or the order.
- Derived tags are behind by the order of the versions of the rules, not by a
  difference: a derived row of an entry made by rules of a lower version, or
  that no rules have derived yet (its `rules` is NULL), and a session whose
  facts were folded by rules of a lower version or that lags in its count under
  the current rules, are derived again; a row of a higher version, or of a rules
  text the binary does not know, is left as it is, a session however far its
  count lags, and no write lowers a version. `sesslog-server admin derive`
  first gives each entry that has no derived row one with no rules, and
  derives it with the rest; it finds the rows behind through two partial indexes
  of `entry_tags`, wherever they are, class by class, and it counts the rows and
  sessions it really wrote (it counted the rows of the pages it read and the
  sessions it aimed at, and made again every row of other rules, those of a
  higher version too). Two migrations, `0005_relax_entry_tags_rules.sql` (a
  derived row may have no rules) and `0006_index_entry_tags_rules.sql` (the two
  indexes), each wait at most a bounded time for the lock of `entry_tags` and
  otherwise fail, change nothing and leave no record: `sesslog-server migrate`
  says to run it again, when little arrives.
- The running service brings the derived tags in line, and nothing else does:
  `sesslog-server serve` starts one task beside its HTTP server
  (`sesslog_server::reconcile::run`), which goes through what is behind in small
  steps on one connection of its own, detached from the pool (so the process
  opens at most the pool size and one more): a window of arrival numbers whose
  entries without a derived row are given one, going round every entry again
  and again; a page of the entries behind; the list of the sessions behind; and
  each session, read without the lock of its vault and finished under it. Every
  call is bounded by the task's clock and every transaction by the database's
  limits set at its head; a failed or expired step drops its connection, backs
  off and is tried again, and nothing is skipped. The task sleeps briefly while
  it finds work and for minutes when it finds none, and a batch that leaves a
  session behind wakes it after its commit (`PgStore::with_behind_notice`). Its
  values are settings of `serve` (`SESSLOG_SERVER_TAGS_*`), checked when
  it starts (`reconcile::Pace::new`), which also keeps the longest the task can
  hold the lock of a vault (35 seconds with the defaults) shorter than the time
  of a request. `serve` passes its signal to stop to the task and waits for it
  at most 5 seconds after the drain. `sesslog-server admin derive`,
  `PgStore::derive_again` and `Rederived` are removed, with the step that told
  an operator to run the command after a deploy.
- The service says where its derived tags stand: `not-through` (the task has
  not been through everything since the service started), `changing` (a pass
  found something behind) or `current` (the last pass found nothing). The task
  alone decides it and keeps it in memory (`sesslog_core::app::TagsStanding`);
  no handler asks the database for it and no search reads tags differently
  because of it. A search that filters by a tag answers it in the header
  `Sesslog-Tags-Standing`, and `GET /v1/tags/standing` (scope `read`) answers
  it with the version of the rules the binary holds for each harness.
  `sesslog search` prints one line on standard error when it filtered by a tag
  and was not told the tags are current, with the same hits and exit code;
  `sesslog tags` prints the route's answer, and with `--wait` asks again every
  5 seconds until the tags are current or `--timeout` seconds (600 by default)
  have passed. Until the task has been through everything after a start, a pass
  that found nothing takes the short sleep and not the long one, so the first
  round takes as long as its work does.
- An upgrade that stops half way is not an outage. `sesslog-server serve` and
  the `admin` commands start on a database that holds every migration the
  binary embeds, as it embeds them, also when migrations later than all of them
  are applied (`PgStore::connect`, which answers them by
  `PgStore::migrations_ahead`; `serve` logs them once at its start). A
  migration the binary does not embed that is not later than all its own is
  refused as `ConnectError::Foreign`; `ConnectError::Newer` is removed. So the
  previous image starts on a migrated database and can be deployed again: a
  rollback is of the binary, and the schema only moves forward. A migration
  adds first, and a test reads the text of every migration for the statements
  the binary before it may not run on. `just deploy` checks what its later
  steps need, builds and pushes the image, and only then migrates, runs the
  grants and deploys.
- What needs the owner's role runs as a job on the platform, not on the
  operator's machine. A second Fly app holds the owner's connection as its
  secrets and no machine of its own; `scripts/fly-job.sh` starts one machine
  of it from an image, waits until it has stopped, prints its log, removes it
  and exits with the job's exit code. `just deploy <app> <job-app>` runs
  `migrate` and then the new command `sesslog-server grant` that way, from the
  image being deployed; `grant` applies the grants script the crate embeds, in
  one transaction, so psql is no longer needed. `just audit-prune <app>
  <job-app>` runs the pruning of audit events the same way. The recipes
  `deploy-migrate` and `deploy-grants`, which ran on the operator's machine
  with the owner's variables in the shell, are removed. Whoever may start a
  machine in the job's app can use the owner's role.
- The client has commands for keys and audit events: `sesslog keys issue`,
  `sesslog keys list`, `sesslog keys revoke` and `sesslog audit list`, over the
  service's routes, with a key of the scope `admin`, for that key's vault. The
  request that issues a key is not sent again on a failure, so a token is
  never lost to a second key.
- The first key of a vault is made in two parts. `sesslog-server key draw`
  draws a token with no database and no network and prints it with its digest
  (its prefix and SHA-256); `sesslog-server admin key first --vault --label
  --digest` stores a key of the scope `admin` from that digest, in one
  transaction, only while no key of the vault is usable for `admin`.
  `just first-key` runs the first in a container with no network and the
  second as a job on the platform, and shows the token before the job starts.
  `sesslog-server admin key issue` is removed. `admin key list`, `admin key
  revoke` and `admin audit list` stay, and `just admin-job` runs them as jobs
  on the platform; no recipe runs a command that opens the database from the
  operator's machine.
