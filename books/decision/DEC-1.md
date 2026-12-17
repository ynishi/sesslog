---
id: "01a268cb-915a-7490-a3b4-9a236b2d8c7a"
key: "DEC-1"
rejected: ["Bound each read by the oldest running transaction", "Hold the reader back by a fixed time"]
serves: ["REQ-1"]
title: "Writes to one vault take a lock before they take a sequence number"
---
The PostgreSQL store takes a transaction-level advisory lock, keyed by the vault, as the first statement of a batch write, before any row is inserted. The lock is held until the transaction commits, so within a vault the order of the sequence numbers is the order of the commits. The in-memory store keeps the same order with a mutex. DEC-26 amends this: the read `held` takes no lock, since it gives no sequence number and answers from what is committed.

The cost is that two batches for one vault do not run at once. A vault is written by a few collectors. The lock stays as long as the 95th percentile of the time of a typical batch, with three writers on one vault, is under one second. DEC-29 amends this: the service's task holds the lock too, only to finish folding a session, waiting for it at most the time its settings give and holding it at worst for the time `Pace` computes from them, shorter than the time of a request (5 and 35 seconds with the default settings); a batch of that vault then waits as long at worst, holding a connection of the pool and its reservation of the memory of bodies, which can make requests of other vaults wait for a connection or be answered `503 server_busy`; a batch's own settings do not change.

That wait was measured (#7) with `crates/sesslog-server/tests/lock_wait.rs`, on PostgreSQL 17 in a container on the same machine, in a release build, at the time of the first store, whose entries were opaque to the database; it is a dated result and not a measurement of the table of plain entries. A typical batch was 200 entries of 2 KiB; the largest was 64 entries of 64 KiB (4 MiB). With three writers on one vault, a typical batch took 44.6 ms at the median, 108.0 ms at the 95th percentile and 136.2 ms at the longest (150 batches); a largest batch took 192.2, 283.6 and 307.5 ms (30 batches). One writer alone took 16.0, 29.3 and 66.6 ms for a typical batch and 56.7, 128.6 and 128.6 ms for a largest one. The 95th percentile was about a tenth of the bound, so the lock stays. The doc of `PgStore` has the command that repeats the measurement and gives no times, which depend on the machine, the database and the size of the entries; the same test writes entries of raw text and can be run where the service runs.

Bounding each read by the oldest running transaction was rejected as the first choice: it needs no lock, but any long transaction in the database holds every reader back. It is the way to move to if the measured wait is too long.

Holding the reader back by a fixed time was rejected: it makes a miss less likely and promises nothing.
