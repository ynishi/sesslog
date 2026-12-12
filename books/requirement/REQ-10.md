---
id: "01a26a51-949d-72d4-b6fb-6a56b8ed922d"
key: "REQ-10"
grounds: ["F-10"]
title: "The storage port is kept on PostgreSQL by a store that runs the contract suite and needs no key"
---
`sesslog-server` has a store of the storage port of `sesslog-core::app` on PostgreSQL.

- It runs every case of the contract suite of `sesslog-core::app::contract`, among them the case of writers at once and a reader following the range cursor (REQ-1) and the case that both times come back exactly as put.
- Its schema is made and changed only by migrations built into the crate, and a store is not given out on a database the migrations have not brought up to date.
- The tables are those of issue #7: `vaults`; `raw_entries`, one row per entry with the fields of the outer envelope, an ingest sequence from a sequence and the time of ingest, keyed by vault and entry identifier, with a length check on every binary column that has a fixed length and the ciphertext stored without compression by the database; `session_heads`, derived, updated in the transaction of a batch from the rows that were really inserted.
- Every operation of the port reads through an index, and the indexes the issue names are there: session scan, range scan, the time of an entry, the latest revision of a slot.
- A batch is written by one statement that skips what is stored, under the lock of DEC-1, and stores nothing when any part of the answer cannot be built.
- It never needs a key: the crate does not depend on `sesslog-crypto`, and no statement reads, compares or computes anything from the ciphertext.
- Its tests run against PostgreSQL in CI and in the gate before a hand-over, on every change. A check run where no database is given says that the store was not tested, and is not shown as a pass of those tests.
