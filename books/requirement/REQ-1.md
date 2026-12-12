---
id: "01a268cb-915a-7490-a3b4-9a22e97b84bc"
key: "REQ-1"
grounds: ["F-1"]
title: "A reader that follows the range cursor misses no entry"
---
Within a vault, an entry never appears with an ingest sequence lower than one a range scan has already returned. A reader that keeps the last ingest sequence it saw, and asks for what is above it, sees every entry of the vault, once.

Every derived view (a schema, a search index, a copy in another store) is rebuilt by following this cursor, so an entry the cursor skips is missing from all of them.

This holds for every implementation of the storage port, whatever its backend. The ingest sequence rises with arrival; it is not expected to be without gaps.
