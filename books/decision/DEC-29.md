---
id: "01a28a10-3de5-74a2-b1f6-08d4c7e95a3b"
key: "DEC-29"
rejected: ["The command kept beside the task", "Placing the missing rows in one statement on each pass", "A number in memory below which the rows are not looked at again", "The database's limits set on the session", "A keepalive for the task's connection", "Folding a session in one step under one clock", "A fold that returns whether it wrote", "Skipping a step that fails every time", "The task's values kept as constants", "Waking the task before the batch commits", "A pass of its own for a notice", "A vault named to the task", "A connection opened to measure the task", "Stopping the service when the task ends without a signal"]
serves: ["REQ-29"]
title: "`serve` starts one task, `reconcile::run`, beside the HTTP server; it goes through what is behind in steps (a window of placing missing rows, a page of entries, the list of sessions, a session read without the lock and finished under it), each one call of a trait `Behind` that the task declares and `PgStore` implements, on one connection detached from the pool; every call is bounded by the task's clock and every transaction by limits set at its head, the finishing of a session by shorter ones; a failed or expired step drops its connection, backs off, doubling, and is tried again; every value of the task is one `Pace`, made only by `Pace::new` from settings of `serve`, which does not start on a value out of range or a combination that does not hold, and which computes the longest the task can hold the vault lock; the position of placing rows goes round the entries; a batch that leaves a session behind wakes the task after its commit; `serve` passes one signal to both and waits five seconds for the task; `admin derive` and `derive_again` go"
---
**What is decided.** The running service brings the derived tags in line, and nothing else does. `serve` starts one task beside its HTTP server. The task goes through what is behind in small steps, finishes each before the next, and sleeps. `sesslog-server admin derive`, `PgStore::derive_again` and the procedure that told an operator to run it are removed. A tag of origin `added` is not touched. Which rows are behind, how they are found, and the guarded writes are DEC-28's and do not change. Every value of the task is kept in one place, `Pace`, and is a setting of `serve`; every number of the task in this decision is a default of `Pace` (The values of the task).

**Who runs it, where, on what connection, with what role.**

| Part | What runs it | Where | Connection | Role |
|---|---|---|---|---|
| The task that brings the tags in line | the process of `sesslog-server serve`, which starts it with the HTTP server | on the service's machine | one connection the task takes from the pool of `serve` and detaches, its own alone; held for one pass and closed before a long sleep | the runtime role (the URL of `serve`); it needs no grant beyond `runtime_grants.sql` |
| The notice of a batch | the path of a put, after the batch's transaction | the same process | the batch's connection, as now | the runtime role |
| The time of each step | the task itself, which logs each step's time | the same process | the task's connection; none is opened to measure | the runtime role |

- The process opens at most `db_max_connections` connections of the pool and one more, since a detached connection does not count in the pool. While a deploy overlaps, that is so for each machine. The doc of the settings says so.
- No operator starts anything. Nothing connects to the database from outside the service to bring the tags in line, or to measure the task.
- When two machines run, two tasks run, during the overlap of a deploy too. The guarded writes of DEC-28 keep two of them writing the same row from lowering its version.

**The parts and the flow.**

```text
serve
  +- takes the signal to stop once and passes it by a watch to the HTTP server and the task
  +- makes one Notify and gives it to the store (the path of a batch) and to the task
  +- HTTP -- put_batch -- after its commit, a batch that left a session behind notifies
  +- the task (reconcile::run, one connection)
       a pass:
         open -> fill steps (a fixed number of windows) -> entry steps ... -> the list of sessions
              -> for each session: read (no lock) -> finish (the lock, a short clock) ... -> close
       a step fails (an error or its clock runs out):
         drop the connection -> back off (1 s doubling, at most 5 min) -> open -> the same step
       after a pass:
         something was found behind -> a short sleep -> the next pass
         nothing was found          -> a long sleep (a notice wakes it) -> the next pass
       the signal to stop: drop the running step and the connection, and end
```

**The steps and the position.** A pass holds a position (`Position`, in the task's memory), which moves on each time a step ends. Each step is one call of the store.

| Step | The store's call | What one call does | What it returns |
|---|---|---|---|
| fill | `fill(conn, after)` | for the entries whose arrival number is above `after` and at most `after + fill_window`, places a derived row without rules for each that has none (one statement, `ON CONFLICT DO NOTHING`) | `Filled { placed, next }`: `placed` is the number of rows placed, `next` is `FillNext::At(after')` (more to come) or `FillNext::Wrapped` (the window passed the highest arrival number; the next starts from the beginning) |
| entries | `entries(conn, cursor)` | reads at most `page` rows behind of the cursor's class after `cursor.after` (a reading transaction), derives them once that transaction is closed, and writes them with the guard (a writing transaction); it never derives with a transaction open | `Entries { found, next }`, with `next` either `Next::At(cursor')` or `Next::End` |
| the list | `sessions(conn)` | takes the list of sessions behind once (`STALE_SESSIONS`) | `Vec<SessionKey>` |
| read a session | `fold_read(conn, key)` | folds the session from a repeatable read snapshot, page by page, without the lock (what `fold_snapshot` does now) | `Self::Folded`, which the task does not look into and hands to the next step |
| finish a session | `fold_write(conn, key, folded)` | takes the vault lock, checks that the version may be written, folds in what came after the snapshot, writes the value rows and the facts row, and commits (the second half of `fold_session_again` now); whether it wrote or left a session of a higher version is the store's own distinction (`SessionWrite`), not returned to the task | `()` |

- The two steps of a session: once the read passes, the folded value is kept in the position and the finishing step follows. When the finishing step fails, the folded value is thrown away and the same session is read again. They are split so that only the finishing step holds the lock, and a short clock on that step alone bounds how long the lock can be held, whatever the size of the session.
- The position of fill: the task keeps `after` (0 at start) in the process's memory, across passes. One pass moves it by at most `fill_windows` windows; when `Wrapped` comes back, the pass ends its fill and sets the position to 0. The position goes round, so every entry is looked at again within a fixed number of passes.
  - Whether a window passed the highest arrival number is the store's to say: the statement of `fill` compares the window's upper bound with the highest number. The task does not hold the highest number.
  - Placing the missing rows of every entry in one statement on every pass would keep the database busy and pass the task's statement limit of 30 seconds (F-29); in windows each step is small. The position goes round because an entry can lose its derived row at any time (F-29); a row the owner deleted is placed again without a restart (REQ-24).
  - One round is the number of entries over `fill_window` times `fill_windows` passes. A pass that placed rows is followed by the short sleep, so while there are rows to place the round is fast, and when there are none it moves at the pace of the long sleep. An entry without a derived row is in no tag filter for at most one round (Known limits).
  - Losing the position (a restart) only starts the round again from the beginning; correctness does not change.
- The order of the classes of entries and what `cursor` holds are the store's: the task starts from `EntryCursor::START` and passes back the `next` the store returned. The task does not know the classes.
- What it is to find something behind: in this pass, fill placed at least one row, an entry step read at least one row (`found`), or the list of sessions had at least one. It is decided by what was found, not by what was written: a row the guard left is in no class behind on the next pass, so it does not keep the task going round.
- The argument naming a vault goes, since nothing names one any more. `FILL`, `STALE_ENTRIES_*` and `STALE_SESSIONS` lose the bind of the vault.

**The store's operations (trait `Behind`).** The task's module declares it, and `PgStore` implements it. Each operation returns `impl Future<Output = Result<_, StoreError>> + Send`.

- `type Conn: Send` and `type Folded: Send`. The task knows the inside of neither.
- `open(settings: StoreSettings) -> Conn`: takes one connection from the pool and detaches it (`PoolConnection::detach`, which gives the pool its place back). `StoreSettings` is the database's limits (`DbLimits`), `page` and `fill_window`, which the task makes from `Pace`. `Conn` holds the connection and `settings`, and each operation of the store reads its values from there.
- How the limits are set: every statement of the task runs in a transaction, and at its head the store sets each limit with `set_config(name, value, true)`, as `READ_TIMEOUT` is set now. It is gone when the transaction ends, so the session keeps no state and a proxy on the connection changes nothing. Every transaction gets the limit of a statement, of the wait for a lock and of sending; a transaction that holds the vault lock gets the shorter limit of a statement and the limit of the time it does nothing besides. One function of the store sets them, and its argument says whether the transaction holds the lock (`Holds::{NoLock, VaultLock}`).
- `close(conn)`: says goodbye and closes; the usual way. On a failure, on an expired clock and on the signal to stop, `Conn` is dropped, which closes its socket.
- `fill`, `entries`, `sessions`, `fold_read`, `fold_write`: the table above. What the three parts of `derive_again` do now runs on the connection given, not on `self.pool`.
  - `entries` closes its reading transaction before it derives, and writes in another transaction.
  - The snapshot transaction of `fold_read` (no lock) and the transaction of `fold_write` that holds the lock are opened one after the other on the same connection.
  - Only the transaction that holds the lock gets the limit of the time it does nothing: between its statements it only folds in what came after the snapshot, which is little. The snapshot transaction folds between its pages, so it does not get it.
- `derive_again`, `Rederived`, `place_missing_rows`, `derive_entries_again` and `derive_sessions_again` are removed.
- `StoreError` keeps its meaning. The wait for a lock run out (55P03), a statement cancelled by its limit (57014), a deadlock and an entry that cannot be read (`Corrupt`) are all one thing to the task: the step failed.

**The values of the task (`Pace`).** Every value of the task is kept in one place, `Pace` of `reconcile`: the sizes, the sleeps, the backoff, the task's clocks and the database's limits. Each default is one constant of the module of `Pace`, a whole number in the unit of its setting, as DEC-14 keeps the defaults of the limits of a request; no other place writes the number.

- **The settings.** `serve` takes each value of `Pace` as a setting, in the form of its other settings: a flag and an environment variable whose name starts with `SESSLOG_SERVER_TAGS_`, whose `default_value_t` names the constant of `Pace`. `main.rs` takes the numbers as they are; what they mean, their defaults and their checks are `Pace`'s.
  - Counts: `SESSLOG_SERVER_TAGS_FILL_WINDOW` (`fill_window`, the arrival numbers of one fill window; 20,000 by default), `SESSLOG_SERVER_TAGS_FILL_WINDOWS` (`fill_windows`, the windows of one pass; 4), `SESSLOG_SERVER_TAGS_PAGE` (`page`, the rows of a page of entries and of a session; 500, the value of `DERIVE_PAGE`).
  - Milliseconds: `SESSLOG_SERVER_TAGS_FOUND_SLEEP_MS` (`found_sleep`, the sleep after a pass that found something; 200).
  - Seconds: `SESSLOG_SERVER_TAGS_CLEAN_SLEEP_SECS` (`clean_sleep`, the sleep after a pass that found nothing; 300), `SESSLOG_SERVER_TAGS_BACKOFF_FIRST_SECS` (`backoff_first`; 1), `SESSLOG_SERVER_TAGS_BACKOFF_LONGEST_SECS` (`backoff_longest`; 300), `SESSLOG_SERVER_TAGS_READ_CLOCK_SECS` (`read_clock`, the clock of reading a session; 120), `SESSLOG_SERVER_TAGS_FINISH_CLOCK_SECS` (`finish_clock`, the clock of finishing a session; 10), `SESSLOG_SERVER_TAGS_CALL_CLOCK_SECS` (`call_clock`, the clock of any other call; 60), `SESSLOG_SERVER_TAGS_STATEMENT_SECS` (`statement`; 30), `SESSLOG_SERVER_TAGS_FINISH_STATEMENT_SECS` (`finish_statement`, a statement in a transaction that holds the vault lock; 10), `SESSLOG_SERVER_TAGS_LOCK_WAIT_SECS` (`lock_wait`; 5), `SESSLOG_SERVER_TAGS_IDLE_SECS` (`idle`; 10), `SESSLOG_SERVER_TAGS_SEND_SECS` (`send`; 15).
- **One entry.** `Pace::new(input: PaceInput, request: Duration) -> Result<Pace, PaceError>`, where `PaceInput` is a struct of named fields, so that values of one type are not passed by their position, and `request` is the time of a request. `serve` calls it where it checks the limits of a request, before it connects to anything. It checks:
  - The ranges. Every time is 1 to 3600 seconds, as in `Limits`, and `found_sleep` 1 ms to 3600 seconds. The database's limits are passed to it in whole milliseconds, and in this range the database takes them. `fill_windows` is 1 to 1,000. `page` is 1 to 5,000: it bounds the rows of a page; the memory the task holds is the rows times the size of an entry, which the rows alone do not bound. `fill_window` is 1 to 1,000,000: it stops a mistake of a digit, and does not promise that the statement of one window ends within its limit. The doc of `Pace` gives these reasons as they are written here.
  - The combinations. `backoff_first` is at most `backoff_longest`; `finish_statement` at most `statement`; `lock_wait` less than `finish_clock`; `statement` at most `call_clock` and at most `read_clock`, so that the database's limit of a statement acts before the task's clock.
  - The longest the task can hold the vault lock (`worst_lock_hold`) is shorter than the time of a request, so that a batch waiting for it is not made a `503` by that alone.
  - When a check fails, `PaceError` says which value and why, and `serve` does not start.
  - What is refused at start is only what the values decide alone: a value the database cannot take, a relation turned round. A window or a page too large for the store, or a limit of a statement too short for it, cannot be told from the values; it shows as a step that fails every time (Known limits).
- **The longest hold of the lock.** `Pace::worst_lock_hold()` is the one place it is computed: `finish_clock` + `finish_statement` + max(`send`, `idle`). After the clock drops the finishing step, its statement may run to its limit, and then a blocked send lasts up to `send`, or, when the send does not block, the transaction stays doing nothing up to `idle`; the larger is added. With the defaults it is 10 + 10 + max(15, 10) = 35 seconds. At start `serve` logs at info one line of the values in force and this time.
- **What the store is given.** The database's limits, `page` and `fill_window`, as a `StoreSettings` the task makes from `Pace` and passes by `open`. The store keeps no value of its own: `DERIVE_PAGE` goes.

**The limits and the rule of failure (the task's module, `reconcile`).** The task is the one owner of the limits. The numbers below are the defaults of `Pace`.

- The task's clock (`tokio::time::timeout`): 120 seconds for a call of `fold_read`, 10 seconds for a call of `fold_write`, and 60 seconds for any other call (`open`, `close`, `fill`, `entries`, `sessions`). When it runs out, the future and `Conn` are dropped.
- The database's limits (`DbLimits`, given to the store by `open`):
  - `statement_timeout`: 30 seconds for one statement; 10 seconds in a transaction that holds the vault lock.
  - `lock_timeout`: 5 seconds, the wait for the vault lock.
  - `idle_in_transaction_session_timeout`: 10 seconds, in a transaction that holds the vault lock alone. The database ends a connection that died without notice while it held the lock.
  - `tcp_user_timeout`: 15 seconds. When the peer goes silently while the database is sending it results, the send blocks, and while it does the two limits above do not act, since the database does not handle their interrupt in the middle of a send. This ends the time sent data goes unacknowledged. When nothing runs, the limit of doing nothing ends the connection, and when a statement runs, the limit of a statement does, so no keepalive is added.
  - Each is a setting a connection may set for itself, whatever its role.
- The rule of failure, the one rule: when a call ends with `Err` or its clock runs out, the task drops the connection, backs off, opens again, and tries the same step at the same position again. A failed `open` is the same: back off, and `open` again.
  - What is tried again: a window of fill, a page of entries, the list of sessions, or one session, whose read and finish are one unit. A failure of any step of a unit tries the unit again from its start: a session from its read, with the folded value not reused.
  - The backoff: from 1 second, doubling, to at most 5 minutes; it goes back to 1 second when a unit passes. A read of a session passing alone does not set it back, so a session whose finish fails every time does not read the whole session again and again without the backoff growing.
  - Nothing is skipped. Nothing is written as done that was not done. The position of the pass, the position of fill, and the list of sessions with the place in it are kept while a step is tried again.
  - The log: a warning for each failure (the kind of step and the position, and the error; never the text of an entry); an error for a failure after the backoff has reached its longest, saying that the task is stuck at the same step.
- What may still run in the database after the task dropped a call on its clock: the running statement up to its limit (30 seconds without the lock, 10 seconds holding it), then up to 15 seconds of a blocked send, or, when the send does not block, up to 10 seconds of doing nothing (What each holder of the vault lock is bounded by).
- The log of the work: a line at debug for each step that passes (the kind of step, its time, its counts); a line at info at the end of a pass that found something (the rows placed, the entries read, the sessions, and the time of the pass). The numbers measured after the implementation are read from these lines.
- The sleeps: 200 ms after a pass that found something behind; 5 minutes after a pass that found nothing, cut short by a notice. Before a long sleep the task calls `close`, under its clock. Before a short one it does not close, and the next pass uses the same connection. DEC-30 amends this: `reconcile::run` takes the sender of where the tags stand, and until the task has been through everything since it began (a pass ended after the store answered `FillNext::Wrapped`) a pass that found nothing keeps its connection and takes the short sleep, not the long one.
- Stopping: `serve` takes the signal once and passes it by `tokio::sync::watch`; `http::serve` is given a future made from its receiver. The task leaves on the signal whether it is in a call, a backoff or a sleep, and drops `Conn`; the database rolls back a transaction not committed. After the HTTP server has drained, `serve` waits for the task at most 5 seconds. The kill timeout (the time of a request and a margin) keeps its value; the 5 seconds come out of the margin, which DEC-22 and the docs say.
- The task ending without the signal (a panic): `serve` logs an error and keeps the HTTP server running, since taking in the originals comes before bringing the tags in line. A panic in a derivation happens on a blocking thread and comes back as a `StoreError`, a failed step, so only a fault of the task itself ends it.

**The notice of a batch.**

- When it notifies, decided at the one place where the batch folds into a session's facts (`merged`): when it left the facts row untouched because it is of a lower version (its rules are in `$lower` of `stale_classes()`), and when it could not read the row and wrote the batch's share alone. It does not notify when it left a row of a higher version or of unknown form, or when it made a row that was not there.
- `merged` returns a sum type, where it returns an `Option` now and does not tell a lower version from a higher:
  - `Merged::Write { facts, subagents }`: there was no row, or the row is of its own version and was read.
  - `Merged::WriteBehind { facts, subagents }`: the row is of its own version and could not be read; the batch's share alone is written, and the count falls behind.
  - `Merged::LeftBehind`: a row of a lower version, left untouched.
  - `Merged::Left`: a row of a higher version or of unknown form, left untouched.
- `merge_sessions` returns `Sessions::{InLine, Behind}`: `Behind` when one session is `WriteBehind` or `LeftBehind`. The path of a batch notifies after its commit passed, when it is `Behind`; before the commit, the task's list would not see the session yet.
- How it is passed: `serve` makes an `Arc<Notify>`, gives it to the store by `PgStore::with_behind_notice(Arc<Notify>)`, a new builder (a store without it does not notify), and gives it to the task. It is rung by `notify_one`, which keeps one notice when nobody waits, so a notice during a pass is not lost.
- A task woken by a notice runs an ordinary pass; there is no pass of its own for a notice. A pass with nothing behind is light: a fixed number of fill windows, one read of each class's index, and one list of the sessions.
- What gives no notice (a batch reaching an old session that had no facts row and leaving its count behind; a binary of a lower version writing during the overlap of a deploy) is found by the next pass after a sleep, at most 5 minutes later while the service is up.

**What each holder of the vault lock is bounded by.** Written per holder in the doc of `lock.rs` and in DEC-1.

- A batch: as now. It runs its statements one after another and commits, with no limit on the wait for the lock and none on the time it does nothing. This decision does not change a batch's settings.
- The finishing step of the task (`fold_write`, the only place the task holds the lock): it waits for the lock at most 5 seconds, holds it doing nothing at most 10 seconds, runs one statement at most 10 seconds, and a blocked send at most 15 seconds.
  - The longest the task can hold the lock is `Pace::worst_lock_hold()`: the finishing step's clock, and after it is dropped the running statement's limit and the larger of a blocked send and of doing nothing. With the defaults that is 10 + 10 + 15 = 35 seconds; the 35 seconds below are that default, and other settings change it by the same sum, which `Pace::new` keeps shorter than the time of a request. It does not depend on the size of a session, which is read by the step without the lock. A session with so much after its snapshot that it is not finished in 10 seconds is an expired clock, under the rule of failure.
  - Usually the finishing step folds in a few entries that came after the snapshot and writes one session's rows, which is short.
  - What it does to batches: a batch of that vault waits for the lock 35 seconds at worst, less than the time of a request (120 seconds), so that alone does not make a `503`. But a batch takes its connection before it waits for the lock, and while it waits it holds a connection of the pool and its reservation of the memory of bodies. Many batches of the same vault waiting can drain the pool or the budget, and requests of other vaults then wait for a connection (`acquire_timeout`) or are answered `503 server_busy`. The effect is not confined to that vault. This worst case and its effect are written in DEC-1 and in `lock.rs`.
  - Batches waiting for each other have this property now; the task adds one holder of at most 35 seconds.
- A batch can keep the lock on a connection that died without notice, since its transaction has no limit on the time it does nothing. That touches the premise of DEC-1, an approved decision, so it is not changed here and is an issue of its own.

**Known limits.** What issue #102 decided not to solve, and the limits of this decision:

- A step that fails every time (an entry that cannot be read, a session that cannot be folded within the limits) stops the task at that step: it keeps backing off and logging it, and what lies behind it is not reached. Passing over such a thing and saying so is other work (issue #99).
- A setting that does not fit the store (a window or a page too large, a limit of a statement too short) is not refused at start; its step fails every time, and the task keeps backing off and logging it, as above.
- On a host that is stopped when no request is open, the service stops when no request comes, and the task with it.
- From the start of a binary that raised a rules version until no row of a lower version is left, a tag filter answers from rows of mixed versions. Knowing from outside whether they are in line is issue #103.
- An entry without a derived row is in no tag filter until the position of fill comes round to it, at most one round; its original is there. The length of a round is set by the number of entries and the sleeps, and when nothing is behind the round moves at the pace of the long sleep.
- When the task ends by its own fault, the service keeps running and the tags are not brought in line until the next start; only the error in the log says so.

**Who decides what.**

| Judgement | Its one entry | The value carried | Used by |
|---|---|---|---|
| The tags of an entry | `sesslog_core::infra::derive::derive` (as it is) | `Derived` | the batch, `entries`, `fold_read`, `fold_write` |
| The classes behind, `$lower`, `$current` | `stale_classes()` of the store (as it is) | `StaleClasses` | the statements that find what is behind, the guarded writes, `merged` |
| The order of the classes of entries and where to go on | `entries` of the store | `Next::{At(EntryCursor), End}` | the task, which passes it back |
| Where fill goes on, whether it passed the end, how many rows it placed | `fill` of the store | `Filled { placed, next: FillNext::{At(after), Wrapped} }` | the task |
| Whether a session is written or left | `facts_row_may_be_written` (as it is, under the lock) | `SessionWrite::{Written, Left}`, inside the store alone | `fold_write` of the store |
| Whether a transaction holds the lock, which picks the values of the limits | the argument of the store's function that sets the limits at the head of a transaction | `Holds::{NoLock, VaultLock}` | each operation of the store |
| What a batch does with a facts row, and whether it left one behind | `merged` (as it is, returning a sum type) | `Merged::{Write, WriteBehind, LeftBehind, Left}`, then `Sessions::{InLine, Behind}` | `merge_sessions`, and the notice after a batch's commit |
| Whether a call ended in time or failed | the task (its clock; the values are `Pace`) | `Call::{Done, Failed, Expired}`, inside the task | the task alone |
| What follows a failure | the task (the one rule of failure) | — | — |
| Whether a pass found something behind | the task (the definition above) | `Pass::{Found, Clean}` | how the task sleeps |
| How long the positions live | the task (the position of a pass for one pass; the position of fill for the process, going round) | `Position`, the `after` of fill | the arguments of the steps |
| The values of the task (windows, page, sleeps, backoff, clocks, limits), and whether they hold together | `Pace::new`, which holds the defaults and the checks, called by `serve` from its settings | `Pace` or `PaceError` | the task, and the start of `serve` |
| The longest the task can hold the vault lock | `Pace::worst_lock_hold` | a time | the checks of `Pace::new`, the log at start |
| The values the store is given | the task, from `Pace`, through `open(settings)` | `StoreSettings { limits: DbLimits, page, fill_window }` | each operation of the store, and its one function that sets the limits at the head of a transaction |
| Stopping | `serve`, which takes the signal once and passes it on | `watch::Receiver<bool>` | `http::serve`, the task |

Kept as they are: `derive`, `stale_classes()`, the `STALE_*` statements and their indexes (without the bind of the vault), the guarded `ENTRY_TAGS_WRITE`, what `fold_session_again` does, `SessionWrite` and `StoreError`. Replaced and removed: `derive_again`, `Rederived`, `admin derive` and `DeriveArgs`, the `Option` of `merged`, the store's constant `DERIVE_PAGE` (which becomes `page` of `Pace`), and the `FILL` that checks every entry in one statement, which becomes the statement of a window.

**The layers.**

- The server's `reconcile`, a new module (`src/reconcile.rs`): the task's loop, `Pace`, the trait `Behind` and the types it passes (`PaceError`, `StoreSettings`, `DbLimits`, `EntryCursor`, `Next`, `Entries`, `Filled`, `FillNext`, `SessionKey`). It does not use `sqlx` or `crate::postgres`. Its clock is `tokio::time`, paused in its tests; it does not read the system's clock (`SystemTime`, `std::time::Instant`). What the associated types `Conn` and `Folded` hold is decided by `postgres`; `SessionWrite` and `Holds` are types of `postgres` alone, which the task does not use.
- The server's `postgres`: the implementation of `Behind`, the windowed `FILL`, `with_behind_notice`, `Merged`, and the corrected text of `lock.rs`.
- `main.rs`: `serve` calls `Pace::new` from its settings, where it checks the limits of a request, passes the signal on, starts the task and waits for its end; `admin derive` is removed. It takes the values of the settings as numbers; their meaning, defaults and checks are `Pace`'s, and it writes no default number of its own.
- `arch-lint.toml`: a scope for `reconcile`, which denies `sqlx`, `axum`, `crate::postgres`, `crate::PgStore`, files, processes, the environment and the system's clock.
- The core's port (`Store`) does not change. The core's code does not change; its docs change by one sentence each.

**What the documentation says.** The crate doc of `sesslog-server` (the section on tags, the table of commands, the table of roles, the number of connections and the rows of the task's settings in the table of Configuration, the paragraph of `admin derive` under "An upgrade", Stopping); `main.rs` (the diagram at its top and the commands, and in the doc of `db_max_connections` that the task's connection is one more); `postgres/mod.rs` (the table of operations and of costs, and the paragraph of the migrations); the module doc of `postgres/tags.rs`; `postgres/lock.rs`; the module doc of `reconcile.rs` (its flow, its invariants, its errors) and the doc of `Pace` (each value, its range and the reason for the range); one sentence each where the core's `infra/derive/mod.rs` and the umbrella crate's `lib.rs` name `admin derive`; and `CHANGELOG.md`.

**What is measured after the implementation.** The shape is decided here; these are numbers.

- What is measured: the time of one entry step and of one fill window, and the time of folding a session again. They set `page`, `fill_window`, `fill_windows`, the sleeps, and the size of a session that can be folded within the limits.
- How: read from the lines the task of a service deployed on a real store writes to the log (the log of the work, above). No connection is opened to the database to measure. Whether and when to deploy is the maintainer's.
- Where they are written: in the rustdoc of `reconcile`. A default is changed in its one constant of `Pace`; a value for one deployment alone is changed by that deployment's settings (its environment).

**What it changes of approved decisions.**

- DEC-27, how it is made again: the command `sesslog-server admin derive` and `PgStore::derive_again` are removed; the running service's task makes the tags again, a window, a page or a session at a time, and an operator runs nothing after a deploy.
- DEC-28, who runs it: `derive_again` does not stay the operator's command; the task runs the same work in steps on a connection of its own, and the counts of `derive_again` go with it.
- DEC-28, the placing of the missing rows: `FILL` is no longer one statement at the start of `derive_again` over every entry; it places the rows of one window of arrival numbers a step, and every entry has a derived row once the position of fill has gone round once after the entry lost it, not right after `FILL`.
- DEC-28, throwing away and making again: what REQ-24 and REQ-27 ask holds while the service runs, not by running `derive_again`.
- DEC-28, the table of who decides what: the rows "the start of `derive_again`" and "the counts of `derive_again`" are replaced by `fill` and by the task.
- DEC-28, the plans with a vault named: the statements that find what is behind and `FILL` no longer take a vault, so the plan from a vault's index is not used by them.
- DEC-28, what is measured: the time written for `FILL` becomes the time of one window.
- DEC-1: the task holds the vault lock only in the finishing step of a session; it waits for it at most `lock_wait` and holds it at most `Pace::worst_lock_hold()` at worst (5 and 35 seconds with the default settings), which `Pace::new` keeps shorter than the time of a request; a batch of that vault waits that long at worst, which can drain the pool or the budget for other vaults; a batch's settings do not change.
- DEC-14: shutdown passes the signal to the task too, drops what the task is doing, and waits for it at most 5 seconds after the drain.
- DEC-22: the kill timeout keeps its value; the 5 seconds of waiting for the task come out of its margin.
- REQ-24 and REQ-28 are requirements, not decisions, and are not changed by this one: each gains a sentence that says REQ-29 sharpens it (the running service makes the derived tags again, a deleted derived row included; the running service brings the tags in line by one task on a connection of its own).
- V-27 and V-28: their items that name `derive_again` move to the new operations and to V-29.

**Not in this change.** Showing how far the tags are, a header of the search, a route of the state and a client that waits for it (issue #103). Passing over what cannot be derived, and the count left or a share done. The commands of operation and how migrations are run (issue #100). A limit on the side of a batch holding the lock (an issue of its own). A deploy to a real store.

The command kept beside the task was rejected: two owners of one piece of work, and the command is the shape that failed (F-28). Placing the missing rows in one statement on each pass was rejected: it reads every entry and passes the limit of a statement (F-29). A number in memory below which the rows are not looked at again was rejected: a derived row deleted later would not come back without a restart. The database's limits set on the session with `SET` were rejected: they would stay on the connection after the transaction, and a proxy on the connection could change how they act; set at the head of each transaction they end with it. A keepalive for the task's connection was rejected: the limit of doing nothing and the limit of a statement cover the time no send blocks. Folding a session in one step under one clock was rejected: the clock would have to cover reading the whole session, and the lock could be held for a time that grows with the session. A fold that returns whether it wrote was rejected: the task makes no use of the difference, and a trait does not carry what its caller does not use. Skipping a step that fails every time was rejected for this change: issue #102 asks for one rule of failure, and skipping and saying so is work of its own (issue #99). The task's values kept as constants were rejected: they are measured beside a real store, and a value fit for one deployment could then be changed only by a new build; as settings, a default is changed in one constant of `Pace` and one deployment's value in its environment, and all of them are settings so that none is kept in a second place. Waking the task before the batch commits was rejected: the task's list would not see the session yet. A pass of its own for a notice was rejected: an ordinary pass with nothing behind is light. A vault named to the task was rejected: nothing names one once the command goes. A connection opened to measure the task was rejected: nothing connects to the database from outside the service (REQ-29), and the task's log has the numbers. Stopping the service when the task ends without a signal was rejected: taking in the originals comes before bringing the tags in line.
