# sesslog

Keeps the original session logs of AI coding harnesses, readable by the database

sesslog keeps the original session logs of AI coding harnesses. An entry leaves
the machine as it was written and is stored in one PostgreSQL database that can
read it. An entry says which harness, machine and account it came from. Search
and views are derived from the stored entries.

A collector reads a harness's log (Claude Code, Antigravity CLI, OpenCode) and
sends each line or row as one entry, unchanged. The `sesslog` command lists the
sessions, prints an entry or a session, searches the raw text, reports what the
stored entries look like, and exports and imports the vault.

The crate doc of `sesslog` (`cargo doc`) is the front page of the
documentation: the commands, the glossary, what protects the data and the
limits are there. [SECURITY.md](SECURITY.md) says in plain words who can read an
entry.

## Crates

| crate | role |
|---|---|
| `sesslog` | Umbrella: the name users depend on and the `sesslog` command (`cargo install sesslog`). Re-exports the core and holds the client of the hosted service; the command and what only it needs are behind the default `cli` feature, so a library user writes `default-features = false`. |
| `sesslog-core` | Core (SDK): `domain` (the entry, its labels, identifiers and cursors), `app` (the storage port and its use cases), `infra` (the in-memory store and the stream format). |
| `sesslog-server` | The storage port as a hosted service on PostgreSQL, with its own binary. Depends on the core alone. |

The layer rules are in `arch-lint.toml` and run with `cargo test`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
