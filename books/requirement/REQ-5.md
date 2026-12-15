---
id: "01a26991-b853-7290-a294-609bd1965f60"
key: "REQ-5"
grounds: ["F-5"]
title: "One storage port, and one contract suite that every store runs"
---
`sesslog-core::app` declares the storage port: one trait with the operations `put_batch`, `get_by_id`, `scan_session`, `scan_range` and `search`, and no other way into a store. It takes and returns domain types and values of the port built from them, and does no I/O.

What every implementation keeps:

- Every operation is about one vault. Entries of one vault are never returned for another, and one entry identifier can be stored in two vaults.
- `put_batch` is idempotent: an entry identifier already stored in the vault, or repeated within the batch, is skipped and the rest of the batch is stored. The result says, for each entry of the batch, whether it was stored or skipped, and why it was skipped.
- `get_by_id` returns the entry as it was put, with the ingest sequence and the time of ingest the store gave it, or nothing for an identifier the vault does not hold.
- `scan_session` returns the entries of one session of one source, or of one stream of it, ordered by (stream, sequence, ingest sequence), all revisions of a slot included, and pages with a session cursor.
- `scan_range` returns entries in ingest order after a range cursor, optionally only those of one source and of a time window, and keeps REQ-1.
- `search` returns the entries whose raw text holds a given text, with the filters and in the order REQ-25 gives, newest first by ingest sequence, and pages with a search cursor.
- A page holds at most the number of entries asked for and says whether more follow; when more follow, it gives the cursor to continue from.

A contract suite, written against the trait and not against a store, checks all of this, including writers running at once and a reader that follows the range cursor. It is reachable from another crate, so the PostgreSQL store runs the same cases. The in-memory store of `sesslog-core::infra` implements the trait and passes the suite.

The core stays free of I/O, clock and randomness (`arch-lint.toml`): a store that needs the time of ingest gets it from its caller.
