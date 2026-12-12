---
id: "01a268cb-915a-7490-a3b4-9a236b2d8c7a"
key: "DEC-1"
rejected: ["Bound each read by the oldest running transaction", "Hold the reader back by a fixed time"]
serves: ["REQ-1"]
title: "Writes to one vault take a lock before they take a sequence number"
---
The PostgreSQL store takes a transaction-level advisory lock, keyed by the vault, as the first statement of a batch write, before any row is inserted. The lock is held until the transaction commits, so within a vault the order of the sequence numbers is the order of the commits. The in-memory store keeps the same order with a mutex.

The cost is that two batches for one vault do not run at once. A vault is one keyring's entries, written by a few collectors. The lock stays as long as the 95th percentile of the time of a typical batch, with three writers on one vault, is under one second.

That wait was measured (#7) with `crates/sesslog-server/tests/lock_wait.rs`, on PostgreSQL 17 in a container on the same machine, in a release build. A typical batch is 200 entries of 2 KiB of ciphertext; the largest is 64 entries of 64 KiB (4 MiB), the most the service takes in one batch. With three writers on one vault, a typical batch took 44.6 ms at the median, 108.0 ms at the 95th percentile and 136.2 ms at the longest (150 batches); a largest batch took 192.2, 283.6 and 307.5 ms (30 batches). One writer alone took 16.0, 29.3 and 66.6 ms for a typical batch and 56.7, 128.6 and 128.6 ms for a largest one. The 95th percentile is about a tenth of the bound, so the lock stays. The doc of `PgStore` keeps the full table and the command that repeats it.

Bounding each read by the oldest running transaction was rejected as the first choice: it needs no lock, but any long transaction in the database holds every reader back. It is the way to move to if the measured wait is too long.

Holding the reader back by a fixed time was rejected: it makes a miss less likely and promises nothing.
