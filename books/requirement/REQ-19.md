---
id: "01a26ea0-0166-74af-8cf0-8c91a887a7b5"
key: "REQ-19"
grounds: ["F-19"]
title: "A command that reads every entry through the storage port and prints a derived report of kinds, keys, types and counts per source and source version, with what each version changed, in bounded memory and holding no value of an entry but the one the maintainer accepts, the token that names a kind"
---
`sesslog schema` reports the shape of the stored entries.

- **Reading.** It follows the range scan of the vault from the start to the end, through the storage port only. Nothing is added to the store or the service. The report is derived and can be thrown away.
- **Content.** Per source and source version, with an absent version as a group of its own, it gives the kinds of entry, the keys of each kind with their JSON types, and in how many entries each kind, key and type occurs. Nested keys and the elements of arrays are reported as paths. Integers and other numbers are told apart. The way a kind is named does not assume one harness's format.
- **Versions.** For each version of a source, the report shows the kinds and keys added or dropped and the keys whose types changed, compared with the version before it.
- **No value, with one exception.** The report holds keys, types and counts, and no value of any entry, with exactly one exception, which the maintainer accepts explicitly with this requirement: a kind is named by the value of one top-level key, and that value is kept only when it is a string of 1 to 32 bytes of ASCII letters, digits, `_`, `.` and `-`. Any other value of that key, of any type or length, is reported under a fixed marker, never as itself. No other value of an entry enters the report. Naming a kind by its shape (the set of its top-level keys), which would hold no value, was weighed and not taken: it turns a key a version added into a new kind.
- **Faults.** An entry that is not JSON, including one that is not UTF-8, is counted in its group and does not stop the run, and nothing else of it is counted. A failure to read a page ends the command with exit 1, an error naming the cause, and nothing printed.
- **Bounds.** A run holds at most one page of entries, the raw bytes of the entry being read with what the parser needs for one of its strings, and the report within a fixed budget. Neither the depth, the number of distinct keys, the length of a key or a version, nor the number of kinds or groups makes it grow past that. What a bound left out is counted, never silently dropped.
- **Purity.** The part that builds the report takes the source, the version and the raw bytes as values. It reads no store, file or variable, and a rule of `arch-lint.toml` holds it to that.
- **Output.** One JSON document on standard output, in an order that does not depend on the run. Messages go to standard error. The exits are those of DEC-17.
- **Documentation.** The crate doc's "Command line" section has the command, an example, the output and its definitions, and the exits. The Limitations give the bounds and what the report cannot tell. The changelog has the command.
- **Tests** on generated entries only: two kinds, a key with two types, two source versions where the later adds a key, and an entry that is not JSON. They run over the in-memory store and through the binary against a service started in the test process. No real session log, no log output checked, no variable or home directory of the machine, no fixed port, no dependence on another test.
