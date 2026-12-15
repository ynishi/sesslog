---
id: "01a2b0c4-5e9a-7c14-8f27-3b6d0a9e4c72"
key: "REQ-25"
grounds: ["F-25"]
replaces: ["REQ-6"]
title: "An entry is stored as written and read back byte for byte, with where it came from in plain columns and a SHA-256 identifier that the service computes again, and it is found by a search for a substring of its original text, with filters and newest first"
---
This is how REQ-24 is met by the store. The entry is the original; every search and view is made from it.

- **Stored as written.** The raw bytes of an entry are stored exactly as the harness wrote them and are read back byte for byte, whatever they hold: JSON or not, valid UTF-8 or not, with or without a NUL character, small or large. Nothing of them is parsed, cut, masked, normalised or converted for storage. A raw that is not UTF-8 is kept byte for byte as well.
- **Where it came from, in plain columns.** The harness and its version, the machine, the account or profile, the session and its parent, the stream, the slot, the sequence, the workspace hint and the times of the entry are stored as plain values that the database can compare and filter by.
- **The identifier is a SHA-256 of the content.** It covers the source, the session, the stream, the slot and the raw bytes, and nothing else: not the machine, the profile or any time. The same line in the same place is the same entry from any machine. The service computes the identifier of every entry it receives again from the entry, and refuses a batch in which one does not match. A store that reads an entry back computes it again, and reports a mismatch as a corrupt value.
- **Repeats are skipped.** An entry whose identifier the vault already holds is skipped and the stored one stays, as REQ-5 says.
- **Search by substring.** A search finds the entries of the vault whose raw text contains the given text as a substring, compared without regard to ASCII letter case (the case of other letters is left to the store). The text is matched as written: it is not cut into words, not reduced to a stem and not dropped as common, so a path, an identifier, part of a word or a Japanese term is found where it stands. The raw text of an entry whose raw is not valid UTF-8 is the raw read as UTF-8 with the invalid sequences replaced and the NUL characters removed; the entry itself is returned unchanged.
- **Filters and order.** A search can be limited by source, host, profile and session, and to a window of time by the entry's effective time (its event time, or its observed time when it has none), as the range scan does. The filters combine. The answer is newest first by arrival, and a long answer is read in pages that continue from a cursor, with none skipped or repeated.
- **The answer does not depend on an index.** An index makes a search faster and changes no answer. What is made for searching is derived from the stored entries and can be dropped and made again.
- **Reached through the port, the service and a command.** The storage port has a search operation; the service has a route that needs the `read` scope; the command has a command that prints what a search finds.
