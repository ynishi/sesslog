---
id: "01a28252-fde5-74ed-a941-9cd5fbb4f145"
key: "DEC-28"
rejected: ["Stale when the rules text differs", "Parsing the rules text in SQL", "A rules value that means not derived yet", "One index over the rules with the rows without rules in it", "The origin of a derived row bound as a parameter", "The lower bound on the tag table alone", "Finding what has no derived row by an anti join on every read", "The rows of the entries without one placed by the migration", "One migration for the constraint and the indexes", "Building the indexes concurrently", "No limit on the wait for a migration's lock", "A truth value for whether a session was written", "Counting the rows of the page as written", "A table of progress"]
serves: ["REQ-28"]
title: "A derived row is behind when its rules are of a lower version or it has none, by a finite list of classes the store builds from the binary's rules and that the SQL compares whole; rows without rules are placed first by one statement of the store, and each class is read in the order of a partial index of its own; the write of an entry's tags and the fold of a session are guarded by the same list so that no version goes down; two migrations relax the constraint and add the indexes, each waiting at most five seconds for its lock; `derive_again` stays the operator's command, making again only what is behind and counting what it wrote"
---
**What is decided.** A binary makes again only the derived rows that rules of a lower version made and those no rules have derived yet; a row of a higher version, or with a rules text the binary does not know, is left alone. "Not derived yet" is a derived row whose `rules` is NULL, and an entry with no derived row is given one by `derive_again` before anything else, so right after that every entry has one. The rows behind are found through an index, wherever they are. No write lowers a row's version, so from this decision on a row's version only goes up under the writes of any binary that holds it. The migrations are cut so that a running service is not stopped for long. DEC-29 amends this: the running service's task places the missing rows a window of arrival numbers at a time, so every entry has a derived row once the position of that placing has gone round once, not right after one statement.

**The classes of what is behind.** A derived row is made again only when it is of one of these classes:

- `NotDerived`: `rules IS NULL`.
- `Lower(r)`: `rules = r`, where `r` is `Rules::new(source, v).to_string()` for each harness and each `v` in `0..` its current version (none for a harness of version 0).

One function of the store, `stale_classes()`, builds the list from `derive::rules(source)` and the text form of `Rules`, together with `$lower` (the texts of every lower version of every harness) and `$current` (the texts of the current version of every harness). The SQL compares the rules only by `rules IS NULL`, `rules = $1` and `rules = ANY($lower)` (or `$current`), and never cuts the text or turns it into a number. A text that is in no list (the current version, a higher one, an unknown form) is not made again, and a row of unknown form makes no statement fail. A rules text holds the name of its harness, so one list of the lower versions of every harness never matches a row of another harness.

**Finding the entries behind.** One statement per class, of this form, where `<class>` is `t.rules IS NULL` or `t.rules = $r`:

```sql
SELECT <every column of an entry, qualified by raw_entries.>
FROM entry_tags AS t
JOIN raw_entries ON raw_entries.ingest_seq = t.ingest_seq
WHERE t.origin = 'derived' AND <class>
  AND t.ingest_seq > $after::int8 AND raw_entries.ingest_seq > $after::int8
  AND ($vault::uuid IS NULL OR raw_entries.vault_id = $vault::uuid)
ORDER BY t.ingest_seq
LIMIT $n
```

- The columns of `read_select!` are cut out into a macro of their own, qualified by `raw_entries.`, which `read_select!` uses too, since the present one ends in `FROM raw_entries` and its columns are unqualified, so it cannot be joined.
- `t.origin = 'derived'` is a constant in the text, so that the partial indexes match it, and the statement is not kept as a prepared plan (`persistent(false)`), as now.
- The lower bound is written on both tables because an inequality does not pass through the equality of a join to the other table. The planner chooses by its statistics either (a) the class's partial index outside and the primary key of `raw_entries` inside, or (b), when a vault is named, the (vault, ingest sequence) index of `raw_entries` outside and `entry_tags` inside. Either way `ORDER BY t.ingest_seq` is met with no sort, and with the bound on both tables (b) does not read the vault again from its start. DEC-29 amends this: the statements that find what is behind no longer take a vault, so the plan from the vault's index is not used by them.
- The cost, written in the cost table of `postgres/mod.rs`: (a) reads only the rows of the class, in order, and with a vault named passes over the rows of the class of other vaults once per run; (b) reads the vault's entries from `after` in order and passes over the rows of no class once per run. Neither reads again from the start for each page.

**Finding the sessions behind.** A session is behind when it has no facts row, when its facts row has `rules = ANY($lower)`, or when it has `rules = ANY($current)` and `folded <> entry_count`. A facts row of a higher version or of unknown form is not behind, however far its count lags. `session_heads` has one row per session, so no index is added for it.

**Placing the rows that are missing.** An entry with no derived row is in no class. Before it reads anything behind, `derive_again` runs `FILL`, one constant of the store's SQL, which gives each such entry a derived row with no rules, so that it falls in `NotDerived`:

```sql
INSERT INTO entry_tags (ingest_seq, origin, rules, tags)
SELECT e.ingest_seq, 'derived', NULL, '{}'::jsonb
FROM raw_entries AS e
WHERE ($1::uuid IS NULL OR e.vault_id = $1::uuid)
  AND NOT EXISTS (SELECT 1 FROM entry_tags AS t
                  WHERE t.ingest_seq = e.ingest_seq AND t.origin = 'derived')
ON CONFLICT (ingest_seq, origin) DO NOTHING
```

- An entry has no derived row (1) when it was stored before the tags (before migration 0004), (2) when an image from before 0004 still ran after the migration until the deploy finished and wrote it (the window the server's crate doc describes under "An upgrade"), or (3) when the owner deleted its derived row. The runtime role cannot delete a row of `entry_tags` (`runtime_grants.sql` gives it SELECT, INSERT and UPDATE), and it has what `FILL` needs: SELECT on `raw_entries` and INSERT on `entry_tags`.
- `FILL` is narrowed to the vault of `derive_again(vault)`, as the statement that finds stale entries is narrowed now, and places no row in another vault. It is not kept as a prepared plan.
- So what REQ-24 and REQ-27 ask, that what is derived can be thrown away and made again, holds by running `derive_again`; an entry with no derived row is derived again as it is now, by placing a row and deriving it as `NotDerived` instead of by an anti join. DEC-29 amends this: `FILL` places the rows of one window of arrival numbers in each step of the service's task, not those of every entry at the start of `derive_again`, so right after it only the entries of that window are sure to have a derived row, and what REQ-24 and REQ-27 ask holds while the service runs, not by running `derive_again`.
- Between a migration and the first `derive_again` after it, an entry with no derived row is in no class and in no tag filter, as now; the two indexes and the relaxed constraint are unused then and do no harm. Right after `FILL` every entry has a derived row; after that the batch of a binary that knows the tags writes one for each entry.
- A store with many entries from before the tags has `FILL` place all their rows in one statement, then `NotDerived` rewrites them all: for that one time twice the writes of deriving page by page, with the rows before the rewrite left until vacuum. It happens once and does not touch correctness.
- The cost of `FILL` is one anti join of the entries (of the vault, when one is named) against their derived rows: on a store of about 850,000 entries of the order of 27 seconds, the same order the statement that finds stale entries pays now. `derive_again` pays it once per run. It is written in the cost table of `postgres/mod.rs`. DEC-29 amends this: the time written is that of one window.
- Beside other writers: a batch of a binary that knows the tags commits an entry and its derived row in one statement, so `FILL` never sees an entry without the row that batch wrote. A `derive_again` on another connection may write the same row first, so `FILL` has `ON CONFLICT … DO NOTHING` and keeps that row. Two of them writing the same group in different orders may in principle deadlock and have one cancelled; it passes when run again.

**Guarded writes.**

- `ENTRY_TAGS_WRITE` is `ON CONFLICT (ingest_seq, origin) DO UPDATE … WHERE entry_tags.rules IS NULL OR entry_tags.rules = ANY($lower)`. The guard is evaluated on the latest version of the row, under its lock, so a version another writer raised between the read and the write is not lowered. What is written is counted by `rows_affected`; a row the guard left is not counted.
- Folding a session again reads the `rules` of its facts row right after it takes the vault lock, before the statement that deletes its value rows. Only when there is no facts row, or it has `rules = ANY($lower)` or `rules = ANY($current)`, does it read the entries that came after its snapshot, replace the value rows and write the facts row. Otherwise (a higher version, an unknown form) it reads and writes nothing and rolls the transaction back. The value rows and the facts row are always written in one transaction, of one version. The fold answers `SessionWrite::{Written, Left}`, a sum type of its own, named apart from the struct `Folded`.
- The premise, written in the Invariants of the module doc of `tags.rs`: the derived rows of `session_facts` and `session_tags` are written by the batch and by the fold alone, both under the vault lock, so the version read under the lock does not change before the write. The snapshot read before the lock is wasted when the session is left, which does not touch correctness.
- The batch is unchanged: it inserts the derived rows of new entries and merges into facts of its own version only, and lowers no version.

**The migrations.**

```sql
-- 0005: the constraint changed, and nothing else; neither ALTER reads the table.
SET LOCAL lock_timeout = '5s';
ALTER TABLE entry_tags DROP CONSTRAINT entry_tags_rules_of_derived;
ALTER TABLE entry_tags ADD CONSTRAINT entry_tags_rules_of_added
    CHECK (origin = 'derived' OR rules IS NULL) NOT VALID;

-- 0006: the constraint validated, and the indexes; no statement takes a lock that stops the table.
SET LOCAL lock_timeout = '5s';
ALTER TABLE entry_tags VALIDATE CONSTRAINT entry_tags_rules_of_added;
CREATE INDEX idx_entry_tags_derived_rules ON entry_tags (rules, ingest_seq)
    WHERE origin = 'derived' AND rules IS NOT NULL;
CREATE INDEX idx_entry_tags_not_derived ON entry_tags (ingest_seq)
    WHERE origin = 'derived' AND rules IS NULL;
```

- The migrations place no row; they change the constraint and add the indexes.
- The constraint is relaxed from "a derived row names its rules" to "an added row names none". A derived row with NULL rules has not been derived by any rules yet: an absence, not a value, so no text is written both in Rust and in SQL.
- 0005 takes the lock that stops the whole table (ACCESS EXCLUSIVE) for its two ALTERs. Before it has the lock it waits for what is running on `entry_tags`, and every search and batch that comes after queues behind it; so its first statement bounds the wait at 5 seconds. When the lock is not had, the migration fails, changes nothing (no record of it either) and is run again. A running service waits at most 5 seconds. Once it has the lock it reads no table and commits at once.
- 0006's `VALIDATE` stops neither reads nor writes, and always passes, since the new constraint follows from the old. Its two `CREATE INDEX` hold back writes to `entry_tags` (a batch) while they build, not reads; before taking their lock they wait for the writing transactions to end, and batches that come after queue behind, so it bounds the wait at 5 seconds as 0005 does. No statement of it can fail on real data. The time a batch waits while the indexes are built is measured and stated in the doc of `PgStore`.
- sqlx runs each migration file in one transaction with its record, so a migration that fails leaves nothing of that file. With 0005 alone applied, a new binary and the previous one both refuse to start (the applied migrations do not match what they hold), while a previous binary already running goes on. DEC-31 amends this: with 0005 alone applied the previous binary starts, and only the new one refuses. The fix is to run `migrate` again, which the server's crate doc says under "An upgrade", together with: while entries arrive and searches run, a batch or a search longer than 5 seconds may make a migration fail more than once, so it is run when little arrives. The autovacuum that prevents wraparound can hold the table too, and is a cause of a wait of the same kind.
- When 0005 or 0006 fails on the wait for its lock (the database error code 55P03, taken from the source of the migration's error), `migrate` says to run it again, instead of the context it gives now, that a role able to create tables and extensions is needed.
- `idx_entry_tags_derived_rules` is partial but holds nearly every derived row, those of the current version too: its size grows with the rows of the table, and each batch adds a row to it. Its size and the cost it adds to a write are written in the index table of `postgres/mod.rs` and in "The cost of a write".
- A derived row with no tags matches no tag filter, the same as no row.
- The comments of 0004 go partly out of date, and 0004 is not edited, since a migration has a checksum; 0005's comment says so.
- A binary that does not know 0005 and 0006 does not start on a database they were applied to (as every binary refuses a newer migration; issue #100 deals with that). DEC-31 amends this: a binary that does not know 0005 and 0006 starts on a database they were applied to, and with 0005 applied and 0006 not the previous binary starts and the new one does not. A previous binary already running does not break on a row whose rules are NULL. No table is added.

**`derive_again`.** What does not change for whoever runs it: the command and its arguments (`sesslog-server admin derive [--vault]`), that it runs until done, that it stops on a row it cannot read (`StoreError::Corrupt`), that it has no limit, the form of its output (`derived again: N entries, M sessions`), and that an entry with no derived row is derived again (the `FILL` at its start places the row, and it is derived as `NotDerived`). What changes, which the documentation states as a change:

- It makes again only the rows that rules of a lower version made and those with no rules; it made again every row of other rules than the binary's.
- It leaves rows of a higher version and of unknown form as they are, of entries and of sessions alike (a session is not folded again however far its count lags); it overwrote them.
- Its counts are the entry rows it really wrote and the sessions it really folded and wrote; they were the rows of the pages it fetched and the sessions it aimed at.
- Each run pays `FILL` at its start (one anti join of the entries against their derived rows, of the vault when one is named). The statement that finds stale entries pays the same join with the same narrowing now, so the order of its weight does not change.

It runs `FILL`, then reads the entries behind class by class, moving `after` on, and writes them with the guard, then lists the sessions behind by the new condition and folds them with the guard.

**Who runs it, where, and on what connection.** At this decision `derive_again` is run as before by `sesslog-server admin derive`: an operator starts it, it connects to the database directly with the runtime role, on the connection the URL of `SESSLOG_SERVER_DATABASE_URL` opens, after `migrate` and once the deploy is complete. Who brings the tags in line, when and on what connection, is decided under issue #102. DEC-29 amends this: `derive_again` and `admin derive` are removed; the running service's task does the same work in steps, on a connection it detaches from the pool of `serve`, with the runtime role.

**Who decides what.**

| Judgement | Its one entry | The value carried | Used by |
|---|---|---|---|
| A harness's current rules version | `derive::rules(source)` | `Rules` | the store |
| The text form of the rules | `Display` and `FromStr` of `Rules` (the SQL does not read the form) | text | the store's binds |
| The classes behind and the current versions | `stale_classes()` of the store, replacing the bind of `current_rules` | the classes (`NotDerived`, `Lower(r)`), `$lower`, `$current` | the statements that find entries and sessions behind, and the two guards |
| Not derived yet | a derived row whose `rules` is NULL (allowed by 0005's constraint) | NULL | `NotDerived` of `stale_classes()` |
| A row for an entry that has none | `FILL`, one constant of the store's SQL | — | the start of `derive_again` |
| Whether a session is written or left | the fold, right after it takes the lock | `SessionWrite::{Written, Left}` | the counts of `derive_again` |
| The tags of an entry | `sesslog_core::infra::derive::derive` | `Derived` | the batch and `derive_again` |

Kept as they are: `derive`, `rules`, the text form of `Rules`, the inside of the fold (the split into a snapshot and a part under the lock), and the batch. Replaced and removed: the equality of `current_rules!`, the anti join of `STALE_ENTRIES`, and counting by the rows of a page. DEC-29 amends this: the rows of the start and of the counts of `derive_again` are replaced by `fill` of the store and by the task.

**The layers.** What changes is the server's `postgres` module (the SQL, `tags.rs`, the two migrations) and the message of a failed `migrate` in the server binary. The core does not change beyond one sentence of the doc of `Rules`; the storage port (`Store`), the HTTP service and the client do not change.

**What it changes of approved decisions.** DEC-27: a derived row is stale when its rules are of a lower version or it has none, not when they differ from the binary's; a derived row may have no rules, and only an added row must have none; the storage adds two partial indexes on `entry_tags` beyond the primary keys; `derive_again` makes again every entry whose derived row is missing (by placing a row without rules first and deriving it as `NotDerived`) or names rules of a lower version or none, and every session whose facts row is missing, names rules of a lower version, or names the current rules and has folded another number of entries than `session_heads` counts; a fold under the lock reads the version of the facts row first and writes nothing to a session of a higher version or of unknown form. DEC-10: the migrations include 0005 and 0006; each keeps a running service waiting at most the 5 seconds of its lock's wait and fails, to be run again, when it does not get the lock, so it may fail while a batch or a search longer than that runs and is run when little arrives; the time a batch waits while 0006 builds its indexes is measured and stated in the doc of `PgStore`.

**Not in this change.** Who brings the tags in line, and when: the failure, the limits and the connection of that work (issue #102). Showing how far the tags are (issue #103). Passing over what cannot be derived (issue #99). The commands of operation and how migrations are run (issue #100), and a deploy to a real store.

Stale when the rules text differs was rejected: two binaries of different rules rewrite each other's rows during a deploy (F-28). Parsing the rules text in SQL was rejected: the form of the text is the core's, and the SQL would repeat it. A rules value that means "not derived yet" was rejected: the same text would be written in Rust and in SQL; NULL is the absence itself. One index over `(rules, ingest_seq)` holding the rows without rules was rejected: on PostgreSQL 17 `rules IS NULL AND ingest_seq > $1 ORDER BY ingest_seq` cannot be read from it in order and needs a sort, where `(ingest_seq) WHERE origin = 'derived' AND rules IS NULL` is read in order without the table. The origin bound as a parameter was rejected: a reused plan could not use a partial index whose condition is a constant. The lower bound on `entry_tags` alone was rejected: a plan from the vault's index would read the vault from its start for each page. An anti join on every read was rejected: it reads every entry to find none (F-28). Placing the missing rows in a migration was rejected: a migration file is frozen by its checksum, so the statement could not be fixed later or narrowed to a vault, and the entries an older image writes after the migration would stay without a row. One migration for the constraint and the indexes was rejected: the lock of the ALTER would be held while the indexes are built. Building the indexes concurrently (`CONCURRENTLY`, sqlx's `no_tx`) was rejected: a migration that fails half way leaves an invalid index for a person to clean up, and the table's rows are small. No limit on the wait for a lock was rejected: every request would queue behind a migration that waits. A truth value for whether a session was written was rejected: a sum type names its cases. Counting the rows of a page as written was rejected: a guarded write may write fewer. A table of progress was rejected: what a row says about the rules that made it is the only state, and REQ-28 adds no table the rows can do without.
