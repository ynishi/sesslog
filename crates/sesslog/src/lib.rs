//! Keeps the original session logs of AI coding harnesses, readable by the
//! database
//!
//! sesslog keeps the original session logs of AI coding harnesses. An entry
//! leaves the machine as it was written and is stored in one PostgreSQL database
//! that can read it. An entry says which harness, machine and account it came
//! from. Search and views are derived from the stored entries.
//!
//! This is the umbrella crate: the one name users depend on, and the `sesslog`
//! command (`src/main.rs`, behind the default `cli` feature). A library user
//! writes `default-features = false` to leave out what only the command needs.
//!
//! # Glossary
//!
//! - **entry**: one record of a harness's log (a line of a JSONL file, a row of
//!   a database), kept as raw bytes, with the labels that say where it came
//!   from.
//! - **source**: the harness an entry came from.
//! - **host, profile**: the machine an entry was read on, and the account or
//!   profile of the harness it was read under, if the harness has one.
//! - **session, stream, slot**: where an entry sits. A session is what the
//!   harness calls a session; it has one or more streams (a main transcript, a
//!   subagent's), and a stream has slots (a line, a step). Each is a text label
//!   the harness's layout gives.
//! - **revision**: a later entry in a slot whose earlier content changed at the
//!   source. Both are kept.
//! - **entry identifier**: the SHA-256 of an entry's source, session, stream,
//!   slot and raw bytes. It makes sending idempotent and is the stable reference
//!   to the entry. The same line collected from two machines is one entry.
//! - **ingest sequence**: the number the store gives an entry on arrival. It is
//!   the cursor for reading everything that arrived after a point, and for
//!   listing search results newest first.
//! - **vault**: the unit a deployment keeps apart. An API key belongs to one
//!   vault, and an entry put in one is never found, scanned or searched in
//!   another.
//! - **tag**: a `name=value` pair on an entry or a session, kept beside the
//!   entries. A **derived** tag is made from the entries by the versioned
//!   **rules** of their harness and is made again when the rules change; an
//!   **added** tag is a person's or an agent's, and no derivation touches it.
//! - **effective time**: the time an entry is placed at: its event time, or the
//!   time it was read when it has none. A window of time and a search by time
//!   use it.
//!
//! # Map
//!
//! - [`domain`]: the entry, its labels, the identifiers and the cursors, as
//!   types.
//! - [`app`]: the storage port and the use cases over it, search included.
//! - [`infra`]: the in-memory store, the canonical stream format
//!   ([`infra::stream`]) for requests, responses and export files, the values
//!   the service and its client agree on beside it ([`infra::wire`]), and the
//!   rules that derive tags from each harness's entries ([`infra::derive`](mod@infra::derive)).
//! - [`client`] (feature `client`, which `cli` enables): the storage port over
//!   HTTP, `HttpStore`, against a `sesslog-server`.
//! - `sesslog-server` (a crate of its own): the storage port as a hosted
//!   service on PostgreSQL.
//!
//! # Layers
//!
//! ```text
//! sesslog (lib, and the command with `cli`) ──> sesslog-core
//!
//! sesslog-server ──> sesslog-core
//!
//! sesslog-core:   infra ──> app ──> domain
//! ```
//!
//! `sesslog-core` states what an entry is and what a store must do.
//! `sesslog-server` depends on the core alone. The `client` module of this
//! package is the other side of the service's wire: it reads the limits of a
//! body and the text of the cursors from the core's `infra::wire`, as the
//! service does, and `arch-lint.toml` keeps it from reading a file or a variable.
//!
//! # Command line
//!
//! The `sesslog` command has three roles: collecting (read a harness's log and
//! send each entry), reading (list, fetch, search and report on the stored
//! entries) and moving a vault (export and import). The argument parser's
//! definition in `src/cli/mod.rs` is the list of commands, and `sesslog --help`
//! prints it. The commands run on Unix only.
//!
//! Exit codes: `0` is success; `1` is a failure, as one line on standard error
//! with its causes (a refused API key, a store error, a skip a collector
//! found); `2` is a usage error, printed by the argument parser. Every message is
//! on standard error and the results are on standard output.
//!
//! ## The service, the vault and the API key
//!
//! The URL of the service is the first of:
//!
//! 1. `--store-url URL`;
//! 2. the variable `SESSLOG_STORE_URL`, when it is not empty.
//!
//! The URL is `https`, or `http` only to an IP loopback address (`127.0.0.1`,
//! `[::1]`): a name such as `localhost` may resolve to another machine, so it
//! gets no plain HTTP. It has no user information, query or fragment, and a
//! path is the base the routes are joined to.
//!
//! The vault is the identifier the operator gives with the API key, a UUID, and
//! is the first of:
//!
//! 1. `--vault UUID`;
//! 2. the variable `SESSLOG_VAULT`, when it is not empty.
//!
//! The service decides the vault of a request from the key. The client checks
//! the vault of every answer against the configured one, so a key of another
//! vault is an error that names both, and never an empty result. The commands
//! that take a vault from the configuration are `get`, `scan`, `search`,
//! `schema`, `export` and `collect`; `sessions` lists the vault of the key and
//! `import` takes the vault from its file, so neither needs one. `keys` and
//! `audit` act in the vault of the key, which the service takes from it, so
//! they need none either.
//!
//! The API key is the first of:
//!
//! 1. the file named by `--api-key-file PATH`;
//! 2. the file named by the variable `SESSLOG_API_KEY_FILE`, when it is not
//!    empty;
//! 3. the variable `SESSLOG_API_KEY`, when it is not empty.
//!
//! A key file is a regular file that only its owner can read or write (no
//! symbolic link) and is at most 4 KiB; its one final line break is removed. A
//! key has 1 to 256 characters, each visible ASCII. There is no flag that takes
//! the key itself. A refused key file or key, a `401` and a `403` say which flag,
//! variable or file the key came from, and never the key.
//!
//! ## Store commands
//!
//! These commands reach a hosted service (`sesslog-server`) through the
//! [`client`] module.
//!
//! ```text
//! sesslog sessions --limit 20                           # the newest sessions of the vault
//! sesslog get <ENTRY>                                   # one entry
//! sesslog scan --source claude-code <SESSION>           # a session, in order
//! sesslog search "cargo test" --source claude-code      # the entries that hold a text
//! sesslog tags                                          # where the derived tags stand
//! sesslog keys list                                     # the keys of the vault (see Key commands)
//! sesslog audit list                                    # the audit events of the vault
//! sesslog schema                                        # the shape of the stored entries
//! sesslog export --output backup.jsonl                  # every entry of the vault
//! sesslog import backup.jsonl                           # the entries of an export
//! ```
//!
//! - `sessions [--limit N]` prints one JSON object per line for each session of
//!   the vault of the API key, newest first, following the pages to the end or
//!   to `N` sessions: `source`, `session`, `host`, `profile` (or `null`; both are
//!   those of the session's latest entry), `first_event_time`, `last_event_time`,
//!   `first_ingested_at`, `last_ingested_at`, `entry_count`, `raw_bytes_total`,
//!   `last_ingest_seq`, `tags`: an object of each tag name of the session
//!   with the array of its values, such as `{"title": ["Fix the parser"],
//!   "directory": ["/work/repo"], "driver": ["person"]}` (see [Tags](#tags)),
//!   of which a many-valued name such as `path` shows at most 10 values and at
//!   most 32 such names are shown, and `tags_omitted`, how many values are not
//!   shown (filter by them with `search --session-tag`). A
//!   time is in the stream format's one form (`YYYY-MM-DDTHH:MM:SS.ffffffZ`). It
//!   needs a key with the scope `read`.
//! - `get <ENTRY>` prints one entry as one JSON object. `<ENTRY>` is the entry
//!   identifier in the stream format's text (unpadded base64url). An identifier
//!   the vault does not hold exits `1` with nothing on standard output.
//! - `scan --source <SOURCE> [--stream <STREAM>] <SESSION>` prints the entries of
//!   one session, one JSON object per line, in the session's order (stream, in
//!   the byte order of its text, then the harness's sequence, then arrival),
//!   following the pages to the end. `<SOURCE>` is a harness's canonical name,
//!   such as `claude-code`; `<SESSION>` and `<STREAM>` are the labels as the
//!   harness wrote them.
//! - `export --output <FILE>` writes every entry of the vault to a new file, in
//!   the stream format and in arrival order, and prints `{"vault", "records",
//!   "last_ingest_seq"}`.
//! - `import <FILE>` stores the entries of such a file in the vault the file
//!   names, and prints `{"vault", "records", "stored", "already_stored"}`.
//!
//! An entry is printed as an object with these keys, all always present, `null`
//! where a value is absent: `entry_id`, `source`, `source_version`, `host`,
//! `profile`, `session`, `parent_session`, `stream`, `slot`, `seq`,
//! `workspace_hint`, `source_updated_at`, `event_time`, `observed_at`,
//! `ingest_seq`, `ingested_at`, `raw_encoding` and `raw`. `raw` is the raw bytes
//! as a JSON string when they are UTF-8 (`"raw_encoding": "utf8"`) and their
//! base64url text otherwise (`"base64url"`), so no byte is lost and every line has
//! one shape.
//!
//! `export` refuses a file that exists and never writes over one, creates the
//! file readable by its owner only, and removes it if it fails. `import` takes
//! the vault from the file and sends each batch in it; a key with the scope
//! `ingest` alone can import. An entry the vault already holds is skipped, so
//! importing the same file again stores nothing, and an export of any store can
//! be imported into another, which numbers the entries anew.
//!
//! ## Search command
//!
//! `sesslog search [TEXT]` finds the entries whose raw text holds a text and
//! that have the tags asked for, and prints them newest first, by arrival or
//! with `--order time` by time, one JSON object per line:
//!
//! ```text
//! sesslog search "cargo test"                                  # the 50 newest hits
//! sesslog search 検索語 --host host-a --profile work --limit 200
//! sesslog search error --source opencode --since 2026-01-02T00:00:00.000000Z
//! sesslog search needle --session ses-1 --full                 # each hit as `scan` prints it
//! sesslog search -- -x                                         # a text that starts with `-`
//! sesslog search parser --tag speaker=user --order time        # what the user said, by time
//! sesslog search --tag failed=true --tag tool=Bash             # the shell calls that failed
//! sesslog search --session-tag path=/work/repo/src/lib.rs      # the sessions that touched a file
//! ```
//!
//! - **What matches.** The search text of an entry is its raw bytes read as UTF-8
//!   with each invalid sequence replaced by U+FFFD, and then every NUL character
//!   removed (`Raw::search_text`). The text matches when it is a substring of
//!   that, ASCII letters compared without regard to case. How a store treats the
//!   case of a letter outside ASCII is not specified: the in-memory store
//!   compares it exactly, and the service's database may fold it. A match can
//!   lie across a removed NUL character. The text is trimmed, and is 1 to 1024
//!   bytes with no NUL character.
//! - **The filter.** `--source` (a canonical name), `--host`, `--profile` and
//!   `--session` keep the entries whose field is equal (an entry with no profile
//!   has none to match); `--since` (held) and `--until` (not held) bound the time
//!   the entry is placed at, its event time or else its observed time, in the
//!   stream format's one time form. A window with `--since` not before `--until`
//!   is refused. `--session` names a session, which two harnesses may share, so
//!   it is usually given with `--source`.
//! - **The tags.** `--tag NAME=VALUE` keeps the entries that have the tag, and
//!   `--session-tag NAME=VALUE` those whose session has it, of whichever origin
//!   (see [Tags](#tags)); each may be given any number of times. Two values of
//!   one name keep an entry that has either; two names keep one that has both.
//!   A value is compared whole. With a tag, `TEXT` may be left out, and every
//!   entry that passes is printed; with neither, the command is a usage error.
//!   A tag that is not `NAME=VALUE` (a name of `a-z`, `0-9`, `-`, `_` and `.`,
//!   starting with a letter) is a usage error.
//! - **The order.** `--order arrival` (the default) lists by the arrival number,
//!   newest first. `--order time` lists by the time an entry is placed at (its
//!   event time, else its observed time), newest first, so the entries of a
//!   reload or of several machines come in the order they happened. A record of
//!   the harness's bookkeeping often has no event time and is placed at the
//!   time it was read; `--tag layer=conversation` leaves such records out.
//! - **The output.** One object for each entry, with the keys `ingest_seq` (the
//!   arrival number), `time` (the time above), `source`, `host`, `profile` (or
//!   `null`), `session`, `entry_id` (the text `get` takes) and `excerpt`: the
//!   search text around the first hit (`SearchText::find`), at most 80
//!   characters before it and after it, with `...` where it was cut; when the
//!   store returned an entry in which that comparison finds no hit, or the
//!   search has no text, the first 160 characters. With `--full` each entry is
//!   printed as `scan` prints it instead.
//! - **The pages.** The command follows the service's pages, as `scan` does, and
//!   stops after `--limit N` entries (50 by default). A search that finds nothing
//!   prints nothing and exits `0`.
//! - **The derived tags.** A search by a tag answers from tags the service may
//!   still be bringing in line with new rules (see [Tags](#tags)). When it
//!   filtered by a tag and the service did not say that its derived tags are
//!   current, or said nothing (a service older than that), the command prints one
//!   line on standard error after the hits, with what the service said. The hits
//!   and the exit code are the same with and without it.
//! - It needs a key with the scope `read`.
//!
//! The store reads the raw text of every entry of the vault that passes the
//! filter unless an index serves the text: the service has a trigram index on
//! it, which serves a text of three characters or more and a Japanese term of
//! three characters or more; a text of fewer characters is answered by reading
//! every row of the vault, which is slow on a large one. A tag narrows what is
//! printed, not what is read: no index serves a tag, and a search by tags alone
//! reads the vault from the newest entry back until it has its page.
//!
//! ## Tags
//!
//! The service keeps tags beside the entries: `name=value` pairs on an entry
//! and on a session, any number, a name with one value or several. It never
//! changes an entry for them. A tag is derived from the entries, or added by a
//! person or an agent; the two are kept apart, a derivation replaces only what
//! it derived, and a search reads both. No command adds a tag yet.
//!
//! The service derives tags from every entry it stores, by the rules of the
//! entry's harness ([`infra::derive`](mod@infra::derive), whose doc says what each rule reads). For
//! Claude Code:
//!
//! | Tag | Of | Values |
//! |---|---|---|
//! | `layer` | an entry | `conversation`, `bookkeeping` (the harness's own records: a title, a mode, a snapshot), `api` (records of the traffic of its API) |
//! | `speaker` | an entry | `user`, `assistant`, `tool-call`, `tool-result`, `harness` (one or several) |
//! | `tool` | an entry | the name of each tool it calls |
//! | `path` | an entry | each absolute path a file tool's input names, as written |
//! | `failed` | an entry | `true` or `false`, for a tool result or an error of the API |
//! | `title` | a session | the title the harness wrote, else the first thing the user said, cut at 200 characters |
//! | `directory` | a session | the working directory of its earliest record that has one |
//! | `path` | a session | every path its entries touched |
//! | `driver` | a session | `person` (the harness's own interface) or `automation` (its programming interface) |
//! | `subagents` | a session | how many sub-agent streams it has |
//! | `subagent` | a session | each sub-agent stream it has, by its label |
//!
//! Antigravity CLI and OpenCode have no rules yet: their entries and sessions
//! get no tags. The rules have a version, and the service records which version
//! derived each tag; after an upgrade that changes them, the running service
//! derives again what the older version made, with nothing for an operator to
//! run.
//!
//! Where the derived tags stand is told by the service, and acted on by nothing:
//! `not-through` until its task has been through everything since the service
//! started, `changing` while a pass finds something behind, and `current` once
//! the last pass found nothing. A search by a tag carries it (see the search
//! command above), and `sesslog tags` asks for it:
//!
//! ```text
//! sesslog tags                                # {"standing": "changing", "rules": {"claude-code": 1, ...}}
//! sesslog tags --wait                         # asks again every 5 seconds until current
//! sesslog tags --wait --timeout 3600          # and gives up after an hour (1 to 86400 seconds)
//! ```
//!
//! - `tags` prints one JSON line: `standing` (`not-through`, `changing`,
//!   `current`, or `null` when the service said something this client does not
//!   know) and `rules`, the version of the rules the service's binary holds for
//!   each harness, and nothing else. It exits `0` whatever the value, and needs
//!   a key with the scope `read`. A service older than the route is an error
//!   (exit `1`).
//! - `--wait` asks again every 5 seconds until the tags are current, then prints
//!   the answer and exits `0`; when `--timeout` seconds (600 by default) pass
//!   first it prints the last answer and exits `1` with a line on standard error,
//!   so a script tells a time that ran out from a request that failed by the
//!   answer on standard output, which only the first has. It is a way to wait:
//!   it brings nothing in line, the service does. A request that fails ends the
//!   command at once.
//!
//! Known limits: the value is one for the whole service, so a key of one vault
//! learns that tags somewhere in the service are not current; after a binary
//! whose rules were only rolled back, rows made by the newer rules stay and the
//! value does not speak of them; and whether asking again keeps a host up that
//! is stopped when no request is open depends on the platform's proxy and is not
//! promised.
//!
//! ## Key commands
//!
//! A person with a key of the scope `admin` manages the keys of the key's own
//! vault, and reads its audit events, through the service's routes, so with
//! their scope, their audit events and their time limit. The service takes the
//! vault from the key, so no command names one.
//!
//! ```text
//! sesslog keys issue --label ci --scope ingest --scope read   # a new key; its token on standard output, once
//! sesslog keys issue --label old --scope read --expires-at 2027-01-01T00:00:00.000000Z --env test
//! sesslog keys list                                            # the keys of the vault
//! sesslog keys revoke <KEY-ID>                                 # revoke one
//! sesslog audit list [--before <EVENT-ID>] [--limit N]         # the events of the vault, newest first
//! ```
//!
//! - `keys issue --label <TEXT> --scope <NAME>... [--expires-at <TIME>] [--env
//!   <NAME>]` prints the token of the new key, alone on its line, on standard
//!   output, and the key's record as one JSON line on standard error. The token
//!   is shown this once, and the service keeps only its hash; the command is
//!   sent once and never again by the retry rule, so an answer lost on the way
//!   does not make two keys. The scope is `ingest`, `read` or `admin`, given
//!   once for each; the expiry must be in the future; `--env` is the token's
//!   label (`live` by default).
//! - `keys list` prints one JSON line for each key of the vault, in the order
//!   they were made: `key_id`, `vault_id`, `prefix`, `label`, `scopes`,
//!   `created_at`, `expires_at`, `revoked_at`, `last_used_at` and `issued_by`,
//!   with `null` for what a key has not. No line holds a token or a hash.
//! - `keys revoke <KEY-ID>` revokes a key of the vault and prints the time of
//!   the revocation; revoking twice prints the first time. A key of another
//!   vault is not found.
//! - `audit list` prints one JSON line for each audit event of the vault,
//!   newest first: `event_id`, `occurred_at`, `kind`, `outcome`, `vault_id`,
//!   `actor`, `actor_key_id`, `target_key_id`, `scope`, `granted_scopes` and
//!   `window_start`. When more follow, a line on standard error names the
//!   `--before` to go on with. The events of unknown tokens, which have no
//!   vault, and those of other vaults are not here: no key reads them, and the
//!   operator reads them as a job on the platform (the doc of `sesslog-server`).
//!
//! A label, a scope, an environment label, a key id, an event id and a number
//! are text the command passes on: the service checks them and its refusal is the
//! command's error (exit `1`, with the service's status and code on standard
//! error), so this client holds no second copy of those rules. A key without the
//! scope `admin` is refused with `403`, and the message says that the command
//! needs the scope `admin`. The first key of a vault is made by the operator, not
//! by a command here: `just first-key` of the repository, as the doc of
//! `sesslog-server` says.
//!
//! ## Schema command
//!
//! `sesslog schema` reports what the stored entries look like: the kinds of
//! entry, the keys of each kind with their JSON types, how often each occurs,
//! and what each version of a source changed. It reaches the service ([The
//! service, the vault and the API key](#the-service-the-vault-and-the-api-key)),
//! and needs a key with the scope `read`.
//!
//! ```text
//! sesslog schema                       # kinds named by the key "type"
//! sesslog schema --kind-key role       # kinds named by the key "role"
//! ```
//!
//! It follows the range scan of the vault from the start to the end, gives each
//! entry's raw bytes to the report, and prints one JSON document on one line,
//! once, after the last entry (wrapped here):
//!
//! ```text
//! {"kind_key":"type","entries":3,"groups_cut":0,
//!  "groups":[
//!   {"source":"claude-code","source_version":"1.0","entries":2,"not_json":0,
//!    "kinds":{"user":{"entries":2,"cut":0,"keys":{
//!      ".id":{"entries":2,"types":{"integer":1,"string":1}},
//!      ".type":{"entries":2,"types":{"string":2}}}}}},
//!   {"source":"claude-code","source_version":"1.1","entries":1,"not_json":0,
//!    "kinds":{"user":{"entries":1,"cut":0,"keys":{
//!      ".id":{"entries":1,"types":{"integer":1}},
//!      ".new":{"entries":1,"types":{"boolean":1}},
//!      ".type":{"entries":1,"types":{"string":1}}}}}}],
//!  "changes":[
//!   {"source":"claude-code","from":"1.0","to":"1.1","kinds_added":[],"kinds_dropped":[],
//!    "keys_added":[{"kind":"user","path":".new","types":["boolean"]}],"keys_dropped":[],
//!    "types_changed":[{"kind":"user","path":".id","from":["integer","string"],"to":["integer"]}]}]}
//! ```
//!
//! - `kind_key` is the key that named the kinds, `--kind-key` (`type` by
//!   default, at most 128 bytes), and `entries` is every entry read.
//! - A **group** is one source and one source version, as the entries carry
//!   them; an entry with no version is in the group whose `source_version` is
//!   `null`. Groups are ordered by the source's canonical name, then by the
//!   arrival of the group's first entry. At most 1024 groups are kept, and a
//!   version over 256 bytes is not grouped; an entry that finds no group is
//!   counted in `groups_cut`.
//! - A **kind** is named by the value of the top-level key `kind_key`, at its
//!   first occurrence when an object repeats it, and only when that value is a
//!   string of 1 to 32 bytes of ASCII letters, digits, `_`, `.` and `-`. Any
//!   other entry is under a marker, in parentheses: `(none)` when a top-level
//!   object lacks the key, `(not a token)` when its value is anything else,
//!   `(not an object)` when the top-level value is not an object, and
//!   `(other kinds)` once a group holds 256 kinds or the report's budget is
//!   spent. A kind's `entries` is the entries of that kind, and its `cut` is
//!   the entries of which a bound left something out.
//! - A **key** is a path written as jq writes one: `.name` for a key of ASCII
//!   letters, digits and `_` that does not start with a digit, `.` and the key as
//!   a JSON string otherwise, and `[]` for the elements of an array, which share
//!   one path. The root is not a path, except in the kind `(not an object)`,
//!   where `.` is the one path recorded and nothing under it is. A control
//!   character in a quoted key is written as jq writes it (`\b`, `\f`, `\n`,
//!   `\r`, `\t`, else `\u00XX`, `\u007f` for DEL). Paths are recorded to a
//!   depth of 32; a key over 128 bytes and a path over 1024 bytes are not
//!   recorded, nor anything under them. Each entry with such a cut adds one to
//!   the `cut` of its kind.
//! - A key's `entries` is the entries of the kind in which the path occurs at
//!   least once, so the elements of an array count once however many there are,
//!   and `types` is, per JSON type, the entries in which it occurs with that
//!   type. The types are `null`, `boolean`, `integer` (a number read as a 64-bit
//!   integer, signed or not), `float` (every other number), `string`, `array`
//!   and `object`, in that order, only those that occur, and never widened.
//! - `not_json` is the entries of the group that are not JSON, a part of its
//!   `entries`. Nothing else of such an entry is counted, and the run goes on.
//! - A **change** compares a group that has a version and at least one JSON entry
//!   with the group of the same source that has a version and at least one JSON
//!   entry and whose first entry came just before its own. It lists the kinds
//!   added and dropped and, for each kind both groups hold, the paths added and
//!   dropped with their types and the paths in both whose types differ. The
//!   group of no version is not compared, a version whose entries are all not
//!   JSON is in no change, and a change of a count is not a change.
//!
//! The kinds and paths are in byte order, so two runs over the same entries
//! print the same bytes. The report holds no value of an entry but the name of a
//! kind. A run holds one page of entries, the entry being read and the report,
//! which stays within a counted budget ([Limitations](#limitations)).
//!
//! `0` means the document was printed, even when entries were not JSON or a bound
//! cut something, which the document counts; `2` is a usage error, such as an
//! empty `--kind-key`.
//!
//! ## Collect commands
//!
//! `sesslog collect <HARNESS>` reads a harness's log and stores each entry
//! through the service. Each harness is a command of its own.
//!
//! ```text
//! sesslog collect claude-code                       # the harness's default directory
//! sesslog collect claude-code --dir /path/to/projects
//! sesslog collect antigravity-cli                   # the harness's default directory
//! sesslog collect opencode                          # OpenCode's own database
//! sesslog collect opencode --db work=/path/to/opencode.db --db dev=/path/to/opencode-dev.db
//! sesslog collect claude-code --host box-1          # a host name of your choosing
//! ```
//!
//! A run needs the service, the vault and the API key ([The service, the vault
//! and the API key](#the-service-the-vault-and-the-api-key)); it opens the store
//! before it reads a log. Its requests are questions of which entries the vault
//! holds and batches, both of the scope `ingest`, so a key with that scope alone
//! collects. A key of another vault is answered `403 wrong_vault` at the first
//! question, and the error says where the key was read from.
//!
//! Each entry carries, besides the raw bytes, the **host** (`--host HOST` when it
//! is given, else the system's host name; either must be a label: not empty, no
//! NUL character, at most 512 bytes), the **profile** where the harness has one,
//! the session, the stream, the slot
//! and the sequence its layout gives, and the times. The session, the stream and
//! the slot are made by the domain's rule for what a harness wrote
//! (`SessionId::from_harness` and its two siblings): a text of at most 512 bytes
//! is its own label, and a longer one is labelled `sha256:` and the lower-case
//! hex SHA-256 of its bytes (71 bytes), so no entry is dropped for the length of
//! a name. A name that is empty or holds a NUL character cannot be an entry: it
//! is a skip, as is a name that is not UTF-8.
//!
//! `collect claude-code [--dir DIR]` collects the transcripts of Claude Code, one
//! entry for each line. The directory is the first of:
//!
//! 1. `--dir DIR`;
//! 2. `projects` in the directory named by the variable `CLAUDE_CONFIG_DIR`, when
//!    it is not empty;
//! 3. `projects` in the directory `.claude` of `$HOME`.
//!
//! With none of them the command fails and asks for `--dir`.
//!
//! In the directory, each directory `<project>` may hold the files
//! `<session>.jsonl`, the main transcript of the session `<session>`, and, for
//! its subagents, the files `<session>/subagents/agent-<id>.jsonl`. Nothing else
//! is read. The files are taken in the order of their paths, compared a
//! component at a time, so the files below a session's directory come before the
//! file `<session>.jsonl`. A symbolic link is not followed: one where a
//! transcript or a directory of them would be is reported on standard error and
//! does not change the exit.
//!
//! Each complete line of a file is one entry:
//!
//! - the raw bytes are the line without its `\n`, as they are: a line is never
//!   parsed to decide whether to send it, and never changed;
//! - the session is the file's name without `.jsonl` (for a subagent, the name of
//!   the directory of the session it belongs to), so a line that holds no
//!   session identifier is placed all the same; the stream is `main`, or
//!   `subagent:<id>`;
//! - the slot is `line:<n>` and the sequence `n`, the 0-based number of the line.
//!   The number is part of the entry's identity, so two identical lines in one
//!   file are two entries;
//! - the event time is the line's top-level `timestamp` when the line is a JSON
//!   object and the value is a string in RFC 3339 (any fraction of a second and
//!   any offset), taken in UTC to the microsecond and cut, not rounded, below
//!   it; otherwise none. No other field of a line is read;
//! - the host is the run's (`--host`, else the system's host name); the observed
//!   time is the system clock when the entry is built. The source version, the
//!   parent session, the profile, the workspace hint and the time the source
//!   updated the entry are absent.
//!
//! Entries go in batches of at most 1000, cut earlier when the next entry would
//! take the body of a request past the service's limit; an entry too large to
//! share a batch is sent alone. A run reads every complete line of every file
//! again and builds its entry, and asks the service which of them the vault
//! holds ([Sending only what is new](#sending-only-what-is-new)): only the
//! others are sent. A run after an interrupted one sends what is missing, and a
//! file being written is read to its last complete line.
//!
//! It prints one JSON document on standard output:
//!
//! ```text
//! {"source":"claude-code","read":2,"entries":4,"stored":3,"already_stored":1,"skipped":0,"unread_times":0}
//! ```
//!
//! - `read` is the files read;
//! - `entries` is the lines built, of which `stored` were stored now and
//!   `already_stored` were already in the store: those the service said the
//!   vault held, which were not sent, and those a batch found stored (or a
//!   repeat of an entry within a batch);
//! - `skipped` is what was found and not sent: a line over 256 MiB or too large
//!   for the stream format, a file or directory that could not be read, a name
//!   that is not UTF-8 or makes an empty label;
//! - `unread_times` is the lines whose top-level `timestamp` was there and not
//!   read (not a string, or not a time), so that a change in the form of the
//!   harness's times shows here and not only as entries with no event time.
//!
//! Each skip and each reported link is one line on standard error, written when
//! it is found, with its place and its cause. The exit codes are those above,
//! and:
//!
//! - `0`: nothing was skipped;
//! - `1`: something was skipped, with the summary printed and a last line that
//!   says how many, or the run failed (a refused key, a store error, a log
//!   directory that is missing or cannot be listed, a host name that cannot be
//!   read when no `--host` is given). On a failure the batches before it stay
//!   stored, and running the command again stores the rest. A skip that lasts,
//!   such as a line no store can take, makes every run exit `1` while its file
//!   holds the line.
//!
//! ### Sending only what is new
//!
//! The service is the one record of what was sent: nothing is kept on the
//! machine. A run builds each entry as above, gathers up to 10,000 of them (and
//! at most 64 MiB of raw bytes) and asks the service, in one request, which of
//! their identifiers the vault holds (`POST /v1/entries:held`, scope `ingest`).
//! The entries the vault holds are counted in `already_stored` and are not
//! sent; the others are batched and sent as before.
//!
//! - **Nothing new is left out.** An identifier is the SHA-256 of the entry's
//!   source, session, stream, slot and raw bytes, so a new line or row, and one
//!   whose bytes changed, is not held and is sent. Nothing of the files (their
//!   length, their times, how the harness writes them) is trusted. The entries
//!   stored after a run are those a run that sent everything would store.
//! - **What a run costs.** Every line and row is still read and its identifier
//!   computed; what is sent is 32 bytes for each entry the vault holds, and the
//!   whole entry only for the others. A run over a long log asks some 80
//!   questions, well inside a key's burst of requests.
//! - **A failed question fails the run.** A question the service could not
//!   answer is never read as "all held": the run exits `1`, as for a failed
//!   batch, and running it again sends what is missing.
//! - **The host.** `--host` names the host of the entries a run stores. The host
//!   is not part of an identifier, so an entry the vault already holds, stored
//!   from another machine or under another host name, keeps the host it was
//!   stored with.
//!
//! ### Antigravity CLI
//!
//! `collect antigravity-cli [--dir DIR]` collects the full transcripts of
//! Antigravity CLI, one entry for each line, with the parent of each
//! conversation. The directory is the first of:
//!
//! 1. `--dir DIR`;
//! 2. `.gemini/antigravity-cli` in `$HOME`.
//!
//! The harness reads no variable to move its directory, so the command reads
//! none; with neither the command fails and asks for `--dir`. The service, the
//! vault, the API key and the batches are those of `collect claude-code` above,
//! and so are the summary and the exit codes, with `source` being
//! `antigravity-cli` and `read` the full transcripts read.
//!
//! ```text
//! <dir>/brain/<conversation>/.system_generated/logs/transcript_full.jsonl
//! <dir>/conversation_summaries.db
//! ```
//!
//! The conversations are the directories of `<dir>/brain`, taken in the order of
//! their paths; a `brain` that is missing or cannot be listed fails the run. The
//! file `transcript_full.jsonl` is read, and nothing else: not `transcript.jsonl`
//! beside it, the truncated copy, and not the chunk copies the harness may keep.
//! A conversation with no full transcript is reported on standard error, naming
//! what it has instead, and does not change the exit. A symbolic link, a name that
//! is not UTF-8 and a directory or file that cannot be read are handled as for
//! `collect claude-code`.
//!
//! Each complete line of a full transcript is one entry:
//!
//! - the raw bytes, never changed, are the line without its `\n`;
//! - the session is the conversation's directory name, and the stream is
//!   `transcript_full`;
//! - the slot is `step:<n>` and the sequence `n`, where `n` is the line's top-level
//!   `step_index`, which the line must hold as a JSON integer that an `i64` holds.
//!   Only that field and `created_at` are read, and the status is not;
//! - the event time is the line's top-level `created_at` when it is a string in
//!   RFC 3339, read as the `timestamp` of `collect claude-code` is; a `created_at`
//!   that is there and not read is counted in `unread_times`;
//! - the parent session is the `parent_conversation_id` that the row of the
//!   conversation in the summaries database names, when it names one; the other
//!   optional parts are absent.
//!
//! Several lines can have one `step_index`. The harness is described as writing a
//! step again when it ends; on the installation the collector was checked against
//! (version 1.6.4) no such line was found, and the harness had given the index of
//! an earlier step to a later message and to what answered it. The collector does
//! not tell the two apart, since nothing in a line says which it is. Every line is
//! sent, in the order of the file, so two lines of one step index are two entries
//! in one slot, and the later one is the slot's latest revision, whether both
//! lines are sent in one run or the second in a later one. A line with the same
//! step and the same bytes as an earlier line of
//! the same transcript is the same entry and is sent once. A line that is not a
//! JSON object with such a `step_index` cannot be placed: it is skipped, reported
//! with its session, stream and line number, the lines after it are sent, and the
//! run exits `1`.
//!
//! The summaries database is read once, before the transcripts, with a read-only
//! connection: the way it is opened depends on its journal mode and on which of
//! `-wal`, `-shm` and `-journal` are beside it, and a state that no way covers is
//! not read ([Limitations](#limitations) has what is refused and what the open can
//! still do beside it). A database that is missing, refused or not readable, and a
//! row that cannot be taken, are each reported on standard error and change
//! neither the exit nor the transcripts, which are sent without the parents the
//! database would have given.
//!
//! ### OpenCode
//!
//! `collect opencode [--db [PROFILE=]PATH]...` collects the sessions of OpenCode,
//! which keeps them in SQLite databases: one entry for each row of the tables
//! below. The service, the vault and the API key are as for `collect claude-code`,
//! and so are the batches, the summary, the skips on standard error and the exit
//! codes, apart from what follows.
//!
//! The databases are the `--db` values, in the order given; each is read under
//! its profile, which is the profile of its entries. `PROFILE` is 1 to 64 ASCII
//! letters, digits, `.`, `_` and `-`, and what precedes the first `=` of the
//! value (a path that holds `=` is given with a profile); without one the profile
//! is the file's name without its extension (`opencode` for `opencode.db`), and a
//! name that is no profile asks for one. Two databases of one profile are
//! refused. A `--db` that is malformed (an empty path, a profile that is not one)
//! is a usage error, exit `2`; the other refusals, which depend on the
//! environment, fail the command with exit `1` before anything is read. Without
//! `--db` the one database OpenCode itself uses is read: the file named by
//! `OPENCODE_DB` when it is set and not empty (a relative name is taken in the
//! data directory, and `:memory:` is refused, since it keeps no file), else
//! `opencode.db`, in `opencode` of `$XDG_DATA_HOME` when that is set and not
//! empty, else of `.local/share` in `$HOME`; with none of them the command asks
//! for `--db`. A database of another release channel (`opencode-<channel>.db`) or
//! in a moved data directory is given with `--db`; no directory is searched.
//!
//! Each database is read in one transaction, so a run sees one state of it. Of
//! its tables, those of the newer generation are `session_v2`, `session_message`,
//! `session_part` and `instruction_entry`, and those of the older generation are
//! `session`, `message` and `part`. The generation is found from the database's
//! own list of tables, not from a version setting, so a database that holds both
//! (as one the harness has moved to the newer schema does) is read for both, and a
//! generation with only some of its tables is read for those. A database that
//! holds none of them is skipped. A table that lacks a column it needs is
//! skipped alone. No other table is read: `instruction_state`,
//! `instruction_blob`, `session_inbox`, `project`, `permission`, `todo` and
//! `session_share` (which holds a secret) are not. The newer generation was
//! checked against a real database, written by version 2.4.6 of the harness, in
//! which `instruction_entry` had no row. The older generation was read from its
//! published definition only and is not checked against a real database of it, so
//! it is not claimed to be supported.
//!
//! The databases are read in the order given, in each the older generation and
//! then the newer, and in each the session table, then messages, parts and
//! instructions, the rows by their primary key. Each row is one entry:
//!
//! - the raw bytes are one compact JSON object, `{"table":"<table>","row":{...}}`,
//!   with every column of the table sorted by the bytes of its name, as the row
//!   is stored: null, an integer (exact), a real (the shortest digits that read
//!   back as the same number, laid out as ECMAScript does, `1e+21`, with `.0`
//!   on a value below `1e21` with no fraction; an infinite one as
//!   `{"$real":"Infinity"}` or `{"$real":"-Infinity"}`), text, text that is not
//!   UTF-8 as `{"$base64":true,"encoded":"...","type":"text"}` and a blob as
//!   `{"$base64":true,"encoded":"..."}`. A column the harness keeps JSON in (the
//!   data of messages and parts, the value of instructions, and the JSON
//!   columns of sessions) is written as the JSON it holds, byte for byte but for
//!   the whitespace around it, when the text is JSON. The form does not tell
//!   apart, in such a column, the text `"x"` and the text `x`, nor the text
//!   `123` and the integer 123; the harness writes the column only as JSON text;
//! - the session is the `id` of a session row and the `session_id` of any other
//!   row, which must be text of 1 byte to 4 KiB with no zero byte (a longer
//!   session than a label holds is labelled by its hash, as above);
//! - the stream is one for each table: `v2:session`, `v2:message`, `v2:part`,
//!   `v2:instruction`, `v1:session`, `v1:message` and `v1:part`;
//! - the slot is the stream, `:` and the primary key's values as a compact JSON
//!   array, so that two keys never give one slot: `v2:session:["ses_1"]`,
//!   `v2:part:["msg_1",3]`, `v2:instruction:["ses_1","key:a"]`; it is at most
//!   16 KiB. A slot longer than 512 bytes is labelled `sha256:` and the
//!   lower-case hex SHA-256 of that text, by the domain's rule, so two keys
//!   still give two labels; the raw bytes hold the key itself;
//! - the sequence of a newer message is `seq` times 2^32 and of a newer part its
//!   message's `seq` times 2^32 plus its ordinal plus 1, so that a message's parts
//!   sort after it and before the next message; of an older message twice its
//!   creation time in milliseconds and of an older part that of its message plus
//!   1; of a session or an instruction row, 0. Entries of equal sequence (older
//!   messages created in one millisecond, the parts of one older message, every
//!   session and instruction row) are ordered by stream and then by slot;
//! - the event time is `time_created` and the time the source updated the entry
//!   is `time_updated`, milliseconds as microseconds; a null is none, and a
//!   value that is not an integer or is out of range is none and counts in
//!   `unread_times`;
//! - the profile is the database's. The parent session, the source version and
//!   the workspace hint are absent; the session row's columns that hold them are
//!   in the raw bytes.
//!
//! A row that cannot be placed (a session or a key that is not text, a sequence
//! out of range, a part whose message is not in the
//! database, an entry no store can take) is a skip of that row, and the run goes
//! on. A run reads every row again; an unchanged row is the same entry, which
//! the vault holds and which is not sent, and a row the harness updated has
//! other bytes, so it is a new entry in the same slot with its new update time,
//! and is sent.
//! The same row under two profiles is one entry, kept with the profile of the
//! first one sent.
//!
//! The summary has `"source":"opencode"`, with `read` the databases read: those
//! whose read ended without an error and, for one opened as immutable, whose file
//! did not change, whether or not a table or a row of them was skipped. A
//! database that was refused, could not be opened, held no known table, failed
//! during its read or changed during it is skipped and not counted, and the
//! others are read.
//!
//! ### Selecting sessions
//!
//! Every collect command takes the same flags after its own, and they limit a
//! run to some sessions and leave others out:
//!
//! ```text
//! sesslog collect claude-code --include=-home-a-proj                      # every session of a project
//! sesslog collect claude-code --include=-home-a-proj/0b1c                 # one session
//! sesslog collect claude-code --include='*/0b1c'                          # that session, in whichever project holds it
//! sesslog collect claude-code --include='-home-a-*' --exclude=-home-a-proj/0b1c
//! sesslog collect claude-code --include=-home-a-proj --dry-run            # count, send nothing
//! ```
//!
//! `--include PATTERN` and `--exclude PATTERN` are given as often as needed, and
//! `--dry-run` takes none. Each session a collector reads has one selection name,
//! made of parts joined by `/`, the last of which is the session:
//!
//! - Claude Code: `<project>/<session>`. The project is the name of the
//!   project's directory below the log directory, as the harness made it (it
//!   starts with `-`, the path's leading `/`). The session is the one the
//!   entries get, so a subagent's transcript is selected with its session.
//! - Antigravity CLI: `<conversation>`, the conversation's directory name.
//! - OpenCode: `<profile>/<session>`, the profile of the database that holds the
//!   row and the row's session. OpenCode's projects are not a level of its names.
//!
//! A pattern is one or more parts separated by `/`, matched against the name as
//! follows:
//!
//! - In a part, `*` matches any run of characters, none included, and `?` exactly
//!   one; every other character is itself. A part never matches across `/`. There
//!   is no `**`, no bracket or brace, and no escape. Matching is by character, case
//!   sensitive and exact.
//! - A pattern is anchored: its first part is matched against the name's first
//!   part, never further in.
//! - A pattern matches the names whose leading parts it matches whole, so
//!   `-home-a-proj` selects every session of that project and never cuts a part
//!   (`-home-a` does not match the project `-home-a-proj`; `-home-a*` does). A
//!   name with fewer parts than the pattern is not matched.
//! - A session is selected when no `--include` is given or at least one matches
//!   its name, and no `--exclude` matches it. An exclude wins, and the order of
//!   the flags means nothing.
//! - A value that starts with `-`, as Claude Code's projects do, is written in the
//!   attached form `--include=-home-a-proj`, which cannot be read as a flag. A
//!   value that starts with `--` is refused, so that `--include --dry-run` is not
//!   a run filtered by a pattern named `--dry-run`; a name that starts with `--`
//!   is written with `?` for its first character, `?-x`.
//! - An empty pattern, an empty part (a leading, trailing or doubled `/`), a zero
//!   byte and a value that starts with `--` are usage errors, exit `2`.
//!
//! A filter decides which sources are read: what is not selected is judged by
//! name before it is looked at and is passed over, with no notice and no skip.
//! What is selected is read and sent exactly as in a run without a filter, so a
//! filter changes no entry: the session, stream, slot, sequence, raw bytes and
//! labels of each, and so its identifier, are those a full run gives, a full run
//! after a filtered one counts the filtered run's entries `already_stored`, and
//! nothing of the filter or of a selection name is stored.
//!
//! An include matches when it selects at least one source the run reads: a
//! transcript that opened (Claude Code, Antigravity CLI) or a row handed to the
//! sink (OpenCode). A run in which an include matched nothing sends what the
//! others selected, prints the summary and exits `1`; one in which none matched
//! sends nothing and exits `1`, never `0`. An include whose sessions are all
//! excluded matches nothing. An exclude matches when it leaves out at least one
//! group or name the run met; one that matches nothing is a notice on standard
//! error, `--exclude <pattern>: left out nothing in this run`, listed in the
//! summary, and does not change the exit, so that an exclusion meant for other
//! machines does not fail the run of this one. A misspelled exclude lets through
//! what it meant: `--dry-run` is where a filter is checked before it is used.
//!
//! The summary has more fields after those above, patterns in the order given:
//!
//! ```text
//! ..."unread_times":0,"filter":{"include":["-home-a-proj"],"exclude":[]},"unmatched":{"include":[],"exclude":[]}
//! ```
//!
//! - `filter` is the patterns of the run, empty lists for a flag not given;
//! - `unmatched` is the patterns that matched nothing.
//!
//! When the run exits `1`, its last line on standard error says what made it,
//! joined by `; `: how many were skipped (each on a line above), then the
//! includes that matched nothing, and that everything else was sent.
//!
//! `--dry-run` runs the collector with a tally in place of the sender and sends
//! nothing. It resolves the collector's directory or databases and nothing else:
//! it reads no store configuration, API key or vault and uses neither the host
//! name nor the clock, so `--dry-run` can be added to an existing command line.
//! Since it asks the service nothing, it counts every entry a run would build,
//! those the vault holds included. It prints one JSON document, with the fields
//! of the summary above (`entries` and `bytes` being what would be built, the
//! raw bytes of the entries) and the selected names:
//!
//! ```text
//! {"source":"claude-code","dry_run":true,"read":2,"entries":4,"bytes":1234,"skipped":0,"unread_times":0,
//!  "filter":{"include":["-home-a-proj"],"exclude":[]},"unmatched":{"include":[],"exclude":[]},
//!  "names":[{"name":"-home-a-proj","sessions":1,"entries":4,"bytes":1234,
//!            "names":[{"name":"-home-a-proj/0b1c","entries":4,"bytes":1234}]}]}
//! ```
//!
//! `names` is a tree in byte order: for a collector whose names have two parts, one
//! object for each group with the objects of its sessions below it; for
//! Antigravity CLI, one object for each session. A skip is found, counted and
//! written on standard error as in a run, and a notice for an exclude is written
//! likewise. The exits are a run's: `0`, `1` when something would be skipped or
//! an include matched nothing, or when the walk fails, and `2` for a usage error.
//!
//! # Security
//!
//! What protects the data, and what does not, is in `SECURITY.md`. In short: an
//! entry is stored as it was written, in a database that can read it, so the
//! operator of the database can read every entry, and whoever needs otherwise
//! hosts the database themselves. In transit, the API key and the entries cross
//! TLS. An API key and its scopes decide what a request may do, and its vault.
//!
//! The command's own code reads these variables from the environment and no
//! others: `SESSLOG_STORE_URL`, `SESSLOG_VAULT`, `SESSLOG_API_KEY_FILE` and
//! `SESSLOG_API_KEY`, which say which service, vault and key
//! ([Command line](#command-line)), `HOME`, which a default directory is below,
//! `CLAUDE_CONFIG_DIR`, which says where Claude Code's logs are, and
//! `OPENCODE_DB` and `XDG_DATA_HOME`, which say where OpenCode's database is. It
//! also asks the system for its host name, which a `collect` command puts in
//! each entry when no `--host` is given. A `collect` command writes nothing on
//! the machine; it sends the service the identifiers of the entries it built, to
//! ask which the vault holds. An identifier is a hash from which no entry can be
//! read back, and a key of the scope `ingest` learns from the answer nothing a
//! put would not tell it, since the outcome of a put says for each entry whether
//! the vault held it. `collect antigravity-cli` reads the files below
//! `.gemini/antigravity-cli` in the home directory, or in the directory `--dir`
//! names, and opens the database there read-only; what the open can still create
//! or touch beside it is in [Limitations](#limitations). No secret is an
//! argument, which any user of the machine can read in the process list. The API
//! key may be `SESSLOG_API_KEY`, but a variable is inherited by every child
//! process, so the file (`--api-key-file` or `SESSLOG_API_KEY_FILE`, mode `0600`)
//! is the form to prefer.
//!
//! An API key is a bearer secret, so it never crosses a network in clear: the
//! client sends it to an `https` URL, or to an IP loopback address, and refuses
//! every other `http` URL before it connects. An `https` connection is checked
//! against the root certificates of the system, with TLS from `rustls` on
//! `ring`. The loader of those roots, a dependency, also reads the variables
//! `SSL_CERT_FILE` and `SSL_CERT_DIR`, as other programs on the system do.
//! There is no flag that skips the check of the certificate: a service with a
//! private authority is reached by adding the authority to the system's roots.
//!
//! Raw entries are stored unmasked. A secret that a harness wrote into its log
//! is in the entry, and is as readable as the database is.
//!
//! `collect opencode` opens each database read-only and never writes it or takes a
//! lock for writing, with three departures that its own module doc explains.
//! SQLite's plain read-only open can create the `-shm` and the `-wal` beside a WAL
//! database, truncate the `-shm`, and recover it under a write lock, so the
//! command plans each open from what is beside the file: with no `-wal` (the
//! harness is not running) it opens the file as immutable, which opens nothing
//! else and takes no lock, and checks after the read that the file did not change;
//! with a `-wal` and a `-shm` it opens the `-shm` read-only, so that it is never
//! created, truncated or recovered, and takes shared locks only, on the database
//! file and on bytes of the `-shm`; a rollback-journal database is opened
//! read-only. The departures, all of the case with a `-wal` and a `-shm`:
//! (a) when OpenCode closes and removes its `-wal` in the instant between the
//! command's look at the files and its open, SQLite creates an empty `-wal` (in a
//! directory the user cannot write, nothing is created); (b) SQLite opens the
//! existing `-wal` with a read-write descriptor, through which this command
//! writes nothing; (c) when the `-shm`'s header is not valid, SQLite takes a
//! shared lock on the WAL write-lock byte for an instant, and the read fails
//! with `SQLITE_READONLY_RECOVERY`, which is a skip. The database is read in one
//! read transaction, and its connection checkpoints nothing and removes no file
//! when it closes. The database's own files are the only ones the command opens
//! there; `session_share`, which holds a secret of a shared session, is not read.
//!
//! # Compatibility
//!
//! The stored and exported formats carry a version of their own, apart from the
//! crate version. A change that an older reader cannot read gets a new format
//! version.
//!
//! # Limitations
//!
//! - A search reads the raw text of the entries: it finds a text, not a meaning,
//!   and a text of fewer than three characters is answered by reading every row
//!   of the vault. A database whose character type is `C` may not serve a
//!   Japanese term from its index either. Views over the entries (a conversation,
//!   a count) are not part of the store.
//! - A tag filter compares whole values: a directory does not match the paths
//!   under it. No command adds a tag, and a hit does not show the entry's tags
//!   (the session list shows a session's). Only Claude Code has rules that
//!   derive tags.
//! - A record line of the stream format is at most 64 MiB of encoded text
//!   ([`infra::stream::MAX_LINE_LEN`]), a limit on the encoded body, as the
//!   hosted service's body limit is. Raw bytes that are not UTF-8 take four
//!   thirds of their length, so 47 MiB of them always fit and 48 MiB never do; raw
//!   text takes its own length plus the escapes JSON needs, up to six times for
//!   control characters (the exact figures are in the module doc of
//!   [`infra::stream`]). An entry larger than that cannot be written to a
//!   stream.
//! - A session is read back as context for another harness, not as a session
//!   that harness can resume.
//! - The store commands and the collect commands run on Unix only, since the mode
//!   of an API key file cannot be checked elsewhere; on another platform they
//!   refuse.
//! - The client tries a request again only for a connection that could not be
//!   made or closed before the answer, and for the statuses `408`, `429` and
//!   `503`: at most 4 attempts, so a call waits at most 3 minutes for retries.
//!   The wait is the `Retry-After` the service gave in whole seconds when it is
//!   at most 60; a longer one ends the retries at once, and the error says when
//!   to try again. Without one the wait is 0.5, 1 and then 2 seconds, with full
//!   jitter. A `Retry-After` that is a date is read as absent. A TLS or
//!   certificate failure, any other status and a body that does not read are
//!   not retried.
//! - The time limits are 10 seconds to connect and 300 seconds for one attempt,
//!   from sending to the last byte of the answer: longer than the service's
//!   default limit of a request (120 seconds), so its own `503 timeout`
//!   normally comes first. The command cannot change them; a library user gives
//!   [`client::Timeouts`].
//! - A page of the client holds up to `limit + 1` entries in memory: 1000 for
//!   `export`, `scan` and `search`, so an export of entries near the largest size
//!   (tens of megabytes each) needs memory in proportion. `export` does not
//!   freeze the vault: entries stored while it runs may or may not be in the
//!   file.
//! - A collect run holds in memory one question's worth of built entries (up to
//!   10,000 of them and 64 MiB of raw bytes) beside the batch it is building,
//!   where it held about one batch (8 MiB) before it asked the service.
//! - `put_batch` sends a batch in one request or refuses it, so a batch is at
//!   most 8 MiB of stream (one entry may be up to the format's line limit);
//!   `client::BatchPlan` fills batches that fit. An `import` that is cut short
//!   or whose file is damaged leaves the batches before the fault stored, and
//!   the records read since the last batch are not sent; running it again on a
//!   good file stores the rest, since an entry already stored is skipped.
//! - `already_stored` of an `import` counts the entries the service already
//!   held, and the repeats of an identifier within the file. After a batch that
//!   was sent again (a retry), it may count entries this same run stored on an
//!   attempt whose answer was lost.
//! - A collect command reads every complete line of every file, and every row,
//!   on every run, and computes each entry's identifier, and sends 32 bytes of
//!   question for each: that part of its cost grows with the log. What asking
//!   saves is the sending of every entry the vault holds, and the service's work
//!   on it.
//! - A line that changed and then changed back (A, then B, then A again) is the
//!   entry A, which the vault holds, so the slot's latest revision stays B; a
//!   run that sent everything would leave the same.
//! - A dry run asks the service nothing, so it counts what a run would build,
//!   not what it would send.
//! - A final line with no line break is not sent until one follows it: a line
//!   that is still being written is not an entry.
//! - A line over 256 MiB, and a line whose record passes the stream format's
//!   limit (the limit above), is not sent: the collector skips it and reports it
//!   with its place. Such a line is never stored, so the skip lasts, and every
//!   run exits `1` while the file holds the line. So does a name that is not
//!   UTF-8.
//! - A collector does not follow a symbolic link, and reads only the places the
//!   harness's documentation gives, or, for a harness that documents none, the
//!   places its section of [Command line](#command-line) names. A file of another
//!   layout in a Claude Code project directory, such as
//!   `<project>/agent-<id>.jsonl` (which an earlier version of the harness may
//!   have written), is read by the same names: as the stream `main` of a session
//!   named `agent-<id>`.
//! - A line the harness deleted before a run is not collected.
//! - A dry run does not foresee an entry that only the stream format's line
//!   limit refuses; a run skips it and exits `1`.
//! - A misspelled exclude matches nothing and lets through what it meant, and
//!   only a notice says so; a filter is checked with `--dry-run`. An include of a
//!   group that holds no source matches nothing and fails the run.
//! - OpenCode's projects are not a level of its selection names. A session
//!   identifier that holds `/` is one part, so no pattern names it at the
//!   session level: it is selected by its group's pattern or by a run with no
//!   include.
//! - A Claude Code project directory whose name is not UTF-8 is matched by no
//!   pattern, `--exclude='*'` included: with no include it is walked, with an
//!   include it is passed over. It is written in the dry run with each byte that
//!   is not UTF-8 as `\xNN` and a backslash as `\\`.
//! - A filter on `collect opencode` does not save the reading of the rows of
//!   other sessions, which are still stepped in SQLite; they are not built or
//!   sent.
//! - A session with no entry (an empty transcript) is not in the dry run's list.
//! - A filter is not kept between runs: each run is given its patterns.
//! - Antigravity CLI publishes no description of its files. The paths, the fields
//!   `step_index` and `created_at`, and the table and columns of its summaries
//!   database are what other tools that read them describe. They were found so on
//!   an installation of version 1.6.4, and another version of the harness may
//!   change any of them. A renamed `step_index` makes every line a
//!   skip and the run exit `1`, a renamed table or column is a notice and the
//!   transcripts go without parents, and a moved directory fails the run asking
//!   for `--dir`.
//! - A parent that the summaries database names only after a conversation's
//!   entries were stored is not added to them: the parent is not a part of the
//!   entry identifier, so the vault holds those entries and they are not sent
//!   again. Entries sent after the row appears carry it.
//! - When Antigravity CLI gives the step index of an earlier step to a new one, both
//!   lines are stored, in one slot. A reader that takes only a slot's latest
//!   revision does not see the earlier step, and `scan`, which orders by the
//!   sequence, prints the lines of one step index together and not where they stand
//!   in the file.
//! - A step written again with the bytes of an older state, after a newer one
//!   (running, done, running again), is that older entry, already sent, so the
//!   slot's latest revision stays the newer one. Identical lines of one step count
//!   once in `entries`.
//! - The same raw entry in the same slot is one entry whatever machine or profile
//!   sent it: the store keeps the host and the profile of the first one sent.
//! - Antigravity CLI's summaries database is opened read-only, and the open can
//!   still touch files beside it in the mode for a WAL database that has a `-wal`
//!   and a `-shm`: when the harness removes its `-wal` between the check and the
//!   open, SQLite creates an empty `-wal`, and every later run finds a `-wal` and
//!   no `-shm` and reads no parent until the harness opens the database again
//!   (in the same window, a `-wal` that appears beside a rollback-journal database
//!   is opened on the plain read-only path, which creates or writes a `-shm` and
//!   can rebuild the WAL index under a lock); SQLite opens
//!   the existing `-wal` with a read-write descriptor, through which the command
//!   writes nothing; and when the `-shm` is not valid SQLite takes a shared lock on
//!   the write-lock byte of the WAL for an instant and the read fails. A database
//!   with a `-journal`, or with a `-wal` and no `-shm` whatever its header says, is
//!   not read: start the harness once and run the command again, or, when no
//!   process has the database open and the `-wal` is 0 bytes (an empty one an
//!   earlier run left), remove the `-wal`. A path that is a
//!   link or not a regular file, and a file that is not a SQLite database, are not
//!   read either, and each is reported.
//! - `collect opencode` reads every row of every known table on every run, and
//!   sends those the vault does not hold, so the reading grows with the
//!   database. A row the harness deleted stays stored. The same row under two
//!   profiles is stored once, with the first profile sent. A table or a column of a later schema of the
//!   harness is not read until the collector knows it, and a column the harness
//!   adds is written into the raw bytes under its name, as is any change of the
//!   list of JSON columns or of the form of the bytes: each sends every row of the
//!   tables it touches again, once, as new entries in their slots. A database path
//!   given with `--db` must be UTF-8 text.
//! - The open of an OpenCode database leaves three departures from "never written
//!   or locked for writing", stated in [Security](#security): (a) an empty `-wal`
//!   may be created when OpenCode closes at the instant between the command's look
//!   and its open (in the same window, a `-wal` that appears beside a
//!   rollback-journal database is opened on the plain read-only path, which
//!   creates a `-shm`), (b) an existing `-wal` is opened with a read-write
//!   descriptor, through which nothing is written, and (c) an instant of a shared
//!   lock on the WAL write-lock byte when the `-shm`'s header is not valid.
//! - A database with a `-wal` and no `-shm` is skipped until OpenCode has run: the
//!   `-wal` may be an empty one that race (a) left, which nothing removes, and
//!   every later run meets this case. Start OpenCode once, or, when no process
//!   (OpenCode or another program) has the database open and the `-wal` is 0
//!   bytes, that `-wal` may be removed. A database with a `-journal` is skipped the
//!   same way. A `-wal` beside a database whose header says rollback journal is
//!   planned the same as beside a WAL one, since SQLite opens it either way.
//! - An index (`-shm`) that holds no read mark this command may use, a state
//!   SQLite's own writer does not leave while its log holds frames, makes a run
//!   skip the database.
//! - An immutable read that OpenCode starts to change during the read is skipped,
//!   with the rows sent before it staying sent; a change that leaves the file's
//!   device, inode, size and modification time all as they were is not seen. A
//!   run holds a read snapshot, so OpenCode's `-wal` may grow while it lasts.
//! - The name of a kind is the one value of an entry that `schema` puts in its
//!   report, and its writer chooses it ([Schema command](#schema-command)
//!   says which values are kept).
//! - `schema` writes keys as the entry has them, so an object used as a map (a
//!   key per identifier, say) puts its keys in the report, one path each, until
//!   a bound cuts them; it does not detect maps.
//! - `schema` tells `-0`, `1.0` and an integer beyond 64 bits as floats, since
//!   `serde_json` reads them so. Nesting past 128 levels, and a number beyond the
//!   range of a 64-bit float such as `1e400`, are not JSON to it.
//! - A kind key repeated in one object is read at its first occurrence, where
//!   common JSON readers keep the last; RFC 8259 leaves the meaning of a repeated
//!   name undefined.
//! - `schema` orders the versions of a source by arrival, the order of each
//!   version's first entry, not by their text or by any version scheme, so a
//!   version stored late is compared with the one stored just before it.
//! - A `schema` run holds one page of entries (up to 999, as `scan` and `export`
//!   do), the raw bytes of the entry being read (up to 2 GiB) with `serde_json`'s
//!   buffer for one of its strings, and a report within a counted budget of
//!   64 MiB. The count charges the text and the record of each group, kind and
//!   path and not the nodes of the maps they sit in, so the report may use up to
//!   about twice the budget.
//! - The lists of changes of `schema` are made when the report is printed,
//!   outside the budget, and are bounded by the number of paths.
//! - The client's TLS runs on the `ring` provider of `rustls`, which has no
//!   post-quantum key exchange: the key exchange with the service is a
//!   classical one. The providers that have one are on `aws-lc-rs`, whose
//!   licence the project does not allow.
#![warn(missing_docs)]

pub use sesslog_core::*;

#[cfg(feature = "client")]
pub mod client;
