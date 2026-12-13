---
id: "01a26d9b-4958-745f-a138-e720feedd289"
key: "DEC-15"
rejected: ["The getrandom crate called directly", "rand's OsRng", "The adapter inside the binary", "The adapter in the infra layer of sesslog-core", "A struct that holds a SystemRandom", "Retrying a failed fill", "A second name at the top level of the umbrella crate"]
serves: ["REQ-15"]
title: "OsRandom, a stateless adapter over ring's SystemRandom in the module random of the umbrella crate's library"
---
DEC-4 says that the crypto crate has no adapter of `RandomSource` and that the command supplies the one over the operating system. This decision places that adapter: in the library of the umbrella crate, outside the `cli` feature, so that the command passes it and a library user reaches it too. The rest of DEC-4 stands.

- **Type.** `sesslog::random::OsRandom`, a `#[non_exhaustive]` struct with no field, `Debug`, `Clone`, `Copy` and `Default`, built with `OsRandom::new()`. It holds no state, as ring's `SystemRandom` holds none; `non_exhaustive` keeps it from being built by its literal outside the crate, so a state added later is no breaking change.
- **Fill.** `impl RandomSource for OsRandom`: `fill` calls `ring::rand::SystemRandom::new().fill(dest)` and maps `ring::error::Unspecified` to `RandomError`, keeping no source. It neither retries nor falls back. An empty `dest` succeeds.
- **Who decides.** Which operating system source gives the bytes of keys is decided in `OsRandom` alone; the command and a library user pass it and do not call `ring::rand`. How a failure is reported is the port's (`RandomError`). That the crypto crate reaches no random source stays the rule of `arch-lint.toml`, unchanged. The service keeps its own `SystemRandom` for the secret of a token: it depends on the core alone and cannot reach this crate; the two agree through the exact pin of `ring` in the workspace.
- **Dependency.** `ring` from the workspace in the umbrella crate's dependencies; no new crate is resolved, and the lock file gains only the edge from `sesslog` to `ring`.
- **Documentation.** The module doc has the flow, the invariants and the error; the crate doc's Map names the module; the changelog notes it.

The `getrandom` crate called directly was rejected: a dependency more, for what `ring` already does over it. `rand`'s `OsRng` was rejected: a larger tree and a `rand_core` version to keep in step. The adapter inside the binary was rejected: a library user could not reach it. The infra layer of the core was rejected: the core does not depend on the crypto crate, so it cannot implement the port. A struct that holds a `SystemRandom` was rejected: it is zero-sized and free to make, and holding it adds nothing. Retrying a failed fill was rejected: the port leaves retrying to its caller. A second name at the top level was rejected: one name in one module.
