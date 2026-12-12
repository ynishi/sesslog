---
id: "01a268cb-915a-7490-a3b4-9a236b2d8c7a"
key: "DEC-1"
rejected: ["Bound each read by the oldest running transaction", "Hold the reader back by a fixed time"]
serves: ["REQ-1"]
title: "Writes to one vault take a lock before they take a sequence number"
---
The PostgreSQL store takes a transaction-level advisory lock, keyed by the vault, as the first statement of a batch write, before any row is inserted. The lock is held until the transaction commits, so within a vault the order of the sequence numbers is the order of the commits. The in-memory store keeps the same order with a mutex.

The cost is that two batches for one vault do not run at once. A vault is one keyring's entries, written by a few collectors, and this is taken to be enough. It is a judgement, not a measurement: the wait under collectors writing at once is to be measured, and this decision is read again with the result.

Bounding each read by the oldest running transaction was rejected as the first choice: it needs no lock, but any long transaction in the database holds every reader back. It is the way to move to if the measured wait is too long.

Holding the reader back by a fixed time was rejected: it makes a miss less likely and promises nothing.
