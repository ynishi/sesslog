---
id: "01a26b4e-dd38-76c3-b2ea-26489f26a597"
key: "REQ-11"
grounds: ["F-11"]
title: "The storage port is served over HTTP to keys that are scoped, revocable at once and kept only as hashes"
---
`sesslog-server` serves the storage port of `sesslog-core::app` over HTTP to clients that present an API key.

- Each route needs one scope: writing a batch needs `ingest`; getting an entry, listing the sessions of the vault, scanning one session, scanning the vault after an ingest sequence and searching the vault need `read`; issuing, listing and revoking keys need `admin`. Scopes are independent: a key with only `ingest` cannot read, and `admin` alone neither reads nor writes entries.
- The vault of a request is the vault of its key, never a value the request names.
- Entries travel in the canonical stream format of `sesslog-core::infra::stream`, in a request body and in the answers of get, of the scans and of search. The session cursor is opaque on the wire: a client passes back what it was given and never builds one, and a cursor that is malformed or belongs to another scan is refused. The range scan continues after the ingest sequence the client gives. A search takes the text and the filters, answers the matching entries newest first, and continues from the cursor of its last entry.
- An API key is a row: a prefix that tells keys apart, the SHA-256 of its token, a label, its scopes, an expiry and a revocation time. The token is 256 random bits from an audited random source, sent as a bearer token, compared in constant time and stored only as its hash. It is never written to a log, an error, or any answer but the one that issues it.
- A revoked or expired key is refused from the next request on, without a restart; no cache outlives a revocation.
- A key's row records the time of its last use, written by every request that authenticates with it; a use whose write fails is not recorded. Recording it never delays an authenticated request or turns it into an error, plays no part in deciding whether a key is accepted, and is shown wherever keys are listed.
- Keys are issued, listed and revoked by an admin command of the `sesslog-server` binary, which reaches the database directly, and by a key with the `admin` scope, which reaches the keys of its own vault only.
- Body limits apply to the encoded body: 8 MiB for a batch, and for a batch of exactly one entry the longest stream of one record the stream format allows, taken from the format's line limit and not written as a second number.
- The service is meant to be reached over TLS, and its doc says how it is deployed so that a token never crosses a network in clear.
- The service holds no key of an entry. It computes the identifier of every entry of a batch again from its content, and refuses a batch in which one does not match (REQ-25).
- Tests show each route with each scope, a revoked key, an expired key, a body over a limit and a tampered cursor. The tests that need no database run in every `cargo test`; the ones that need PostgreSQL run where the store's tests run.
