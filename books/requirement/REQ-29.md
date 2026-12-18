---
id: "01a28a10-3d02-7b19-8c47-5e0a93f2b6d8"
key: "REQ-29"
grounds: ["F-29"]
title: "The running service brings derived tags in line: one task beside its HTTP server, in small steps one after another, on one connection of its own with the runtime role, every call bounded by the service's clock and every transaction by the database's own limits, one rule for failure that skips nothing and marks nothing done it did not do, stopped with the service, woken by a batch that leaves a session behind; the vault lock is held by it for a time that does not grow with a session; and the command that did the work goes"
---
This is who brings the derived tags in line, when, and on what connection, which REQ-28 left to a later decision (F-29). It keeps what REQ-24, REQ-27 and REQ-28 keep: the original entries do not change, a derived tag can be thrown away and made again from them, a tag a person or an agent adds is not touched, and no write lowers a derived row's version.

- **The service is the owner.** The running service starts one task beside its HTTP server. No operator starts anything, and nothing connects to the database from outside the service to bring the tags in line.
- **Small steps, one after another.** The task goes through what is behind in small steps, each finished before the next. It sleeps briefly while it finds work, and for minutes when it found none. REQ-30 amends this: it sleeps for minutes after a pass that found none only once it has been through everything since the service started; until then it sleeps briefly.
- **One connection of its own, with the runtime role.** The task works on one connection at a time, taken from the service's pool and not given back to it, with the role and the grants the service already has.
- **Every call is bounded.** Every call the task makes to the database is bounded by a clock on the service's side; a call that runs out is dropped with its connection, so a connection that died without notice is never waited on. The database is told its own limits for the task's transactions too: for one statement, for the wait for a vault lock, for a transaction that holds a vault lock and does nothing, and for sending to a peer that has gone.
- **One rule for failure.** A step that fails or runs out is abandoned; the task backs off, from a second, doubling, to a few minutes, and tries the same step again. It never skips anything and never marks as done what it did not do.
- **Stopped with the service.** A signal to stop reaches the task as it reaches the HTTP server. The task drops what it is doing, and the service waits for it a few seconds at most.
- **Woken by a batch.** A batch that leaves a session behind, because it met a facts row of a lower version or one it could not read, wakes the task.
- **Missing rows come back.** An entry that has no derived row, whenever it lost it, is given one and derived by the running service, with no restart and no command.
- **The vault lock is held briefly.** The time the task can hold a vault lock, counted to the worst case, has a bound that does not grow with the size of a session, and the documents state that bound and what it does to the batches of the vault.
- **The task's values in one place.** Every value of the task (its sizes, sleeps, backoff, clocks and the database's limits) is kept in one place and can be changed by a setting of the service; a value out of its range, or values that do not hold together, keep the service from starting.
- **The command goes.** `sesslog-server admin derive` is removed, with the procedure that told an operator to run it.
- **The storage port does not change.** The work is the PostgreSQL store's and the service's. The task's module does not use the database library; it reaches the store through one trait of its own, so that it is tested without a database and with a clock that is not the system's.

Not required here: showing how far the tags are, and saying so in a search (issue #103); passing over what cannot be derived (issue #99).
