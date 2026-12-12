---
id: "01a26935-73cd-70fb-b4fb-c4e030f87cc4"
key: "REQ-3"
grounds: ["F-3"]
title: "A part of an envelope that breaks its rule cannot be built, and no part can be passed for another"
---
Each part of the outer envelope, the vault identifier, the ingest sequence and the two cursors is a type of its own in `sesslog-core::domain`. A constructor that can be given a wrong value returns an error and builds nothing; no public field or other way in makes a value without that check.

The rules a type keeps:

- An entry identifier is 32 bytes; a session, stream or slot key and a vault identifier are 16; a nonce is 24.
- A source is one of the three harnesses (Claude Code, Antigravity CLI, OpenCode). A schema version, a codec and a cipher are each one of the values the format knows. An unknown name or number is refused.
- A number with a range keeps it: a time is one a stored record can hold, an ingest sequence is at least 1, a raw size fits the stored signed 32-bit integer, a key generation is at least 1.
- An envelope is not altered after it is built.
- A session cursor and a range cursor are different types and cannot be passed for each other, and neither can a sequence and an ingest sequence.

The domain stays pure: no I/O, clock or randomness, which `arch-lint.toml` checks. The ciphertext is opaque bytes: nothing here opens it, checks it or needs a key.
