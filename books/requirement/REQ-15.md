---
id: "01a26d9b-4958-745f-a138-e71fc58f385d"
key: "REQ-15"
grounds: ["F-15"]
title: "One adapter of RandomSource over the operating system, outside the crate that holds keys, that a library user reaches and that fails rather than falls back"
---
The umbrella crate offers an implementation of `RandomSource` over the operating system's cryptographically secure generator.

- **Reach.** A library user reaches it without the `cli` feature; the command takes the same one.
- **Boundary.** `sesslog-crypto` stays without it and without any random source of its own.
- **Failure.** A failure of the generator is a `RandomError`, never a fallback to a weaker source and never a partial fill. The adapter does not retry; the port leaves that to its caller.
- **Documentation.** The module doc states where the bytes come from, the invariants and the error.
- **Tests.** The adapter fills a buffer with bytes that are not all zero and differ from one call to the next, accepts an empty buffer, and creates a keyring when passed as the port.
