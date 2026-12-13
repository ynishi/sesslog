---
id: "01a26cc2-3f4e-77dc-84ee-ef450ab75347"
key: "REQ-13"
grounds: ["F-13"]
title: "The service connects to PostgreSQL over TLS and verifies the server's certificate and host name, unless the operator turns a plain connection on"
---
`sesslog-server` connects to PostgreSQL over TLS and verifies the server, unless the operator turns a plain connection on.

- By default every connection the binary opens, for `migrate`, `serve` and the admin commands alike, uses TLS, verifies that the server's certificate chains to a trusted root, and verifies that the certificate names the host of the URL. A server that does not offer TLS, or whose certificate fails either check, is refused before any statement is sent.
- The configuration says whether TLS is used and which roots are trusted. The roots can include a CA bundle the operator gives, as managed PostgreSQL services hand them out.
- A connection without TLS is used only when the operator's configuration asks for it explicitly. No default, no fallback, and no value read from another source can turn TLS off or weaken the verification.
- The store keeps taking a pool it is given and knows nothing of TLS; the binary that builds the pool owns the choice.
- A failure to connect says what to fix (the roots, the host name, the server's TLS, the configuration) and never shows the password or the URL.
- The TLS library and every crate it pulls have a licence and an advisory record that `cargo deny` accepts with the licence list as it is.
- The crate doc of the server says how TLS is configured, and what is and is not protected on the way to the database.
- Tests show the mapping of the configuration without a database, and show against a PostgreSQL server with TLS that a verified connection succeeds and that an untrusted certificate, a certificate of another host and a server without TLS are refused. A certificate a test needs is made by the test run; no real secret is committed.
