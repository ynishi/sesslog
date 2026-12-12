# sesslog

Append-only, client-side encrypted store for AI agent session logs

sesslog collects the session logs that coding agent harnesses write, from any
machine, into one store, and keeps each entry exactly as it was read. Entries
are compressed and encrypted on the client, so the store holds ciphertext and
blind identifiers only. A schema, a search index or a conversation view is
derived from the raw entries by a reader that holds the keys.

The crate doc of `sesslog` (`cargo doc`) is the front page of the
documentation: the glossary, the security boundary and the limits are there.

## Crates

| crate | role |
|---|---|
| `sesslog` | Umbrella: the name users depend on and the `sesslog` command (`cargo install sesslog`). Re-exports the core and the crypto layer; the command and what only it needs are behind the default `cli` feature, so a library user writes `default-features = false`. |
| `sesslog-core` | Core (SDK): `domain` (the envelope, identifiers and cursors), `app` (the storage port and its use cases), `infra` (adapters that need no service). |
| `sesslog-crypto` | Codec and crypto layer: seals and opens an entry, derives its identifiers. The only crate that handles keys. |
| `sesslog-server` | The storage port as a hosted service, with its own binary. Depends on the core alone and holds no key. |

The layer rules are in `arch-lint.toml` and run with `cargo test`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
