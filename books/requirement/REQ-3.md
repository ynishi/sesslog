---
id: "01a26935-73cd-70fb-b4fb-c4e030f87cc4"
key: "REQ-3"
grounds: ["F-3"]
title: "A part of an entry that breaks its rule cannot be built, and no part can be passed for another"
---
Each part of an entry, the vault identifier, the ingest sequence and the cursors is a type of its own in `sesslog-core::domain`. A constructor that can be given a wrong value returns an error and builds nothing; no public field or other way in makes a value without that check.

The rules a type keeps:

- An entry identifier is 32 bytes and a vault identifier is 16.
- A source is one of the three harnesses (Claude Code, Antigravity CLI, OpenCode). A schema version is one of the values the format knows. An unknown name or number is refused.
- The host, the profile, the session, the parent session, the stream, the slot and the workspace hint are text labels: not empty, with no NUL character and within a limit in bytes, which is longer for the workspace hint. The raw bytes of an entry are kept as given, and their length fits the stored signed 32-bit integer.
- A number with a range keeps it: a time is one a stored record can hold, an ingest sequence is at least 1, a raw size fits the stored signed 32-bit integer.
- An entry is not altered after it is built, and its identifier is the SHA-256 of its content, computed when it is built, so that an entry whose identifier disagrees with its content cannot exist.
- A session cursor, a range cursor and a search cursor are different types and cannot be passed for each other, and neither can a sequence and an ingest sequence.

The domain stays pure: no I/O, clock or randomness, which `arch-lint.toml` checks. It needs no key.
