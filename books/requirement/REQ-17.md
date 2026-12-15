---
id: "01a26df2-b1c1-767b-a100-5a30bf67a512"
key: "REQ-17"
grounds: ["F-17"]
title: "An adapter that keeps the storage port's rules over the service's API, reached over TLS with a key that is never an argument, and six commands that list, fetch, search, export and import with output for a program on standard output"
---
The client reaches a store through an adapter of the storage port over the service's HTTP API, and the `sesslog` command has six commands over it.

- **The adapter** implements `Store` and keeps its rules as the contract suite states them: a page holds at most what was asked for and says that more follow exactly when they do, whatever the service's budget cut; a session cursor a caller was given continues its scan; a batch is stored whole or not at all, so a batch the service cannot take in one request is refused before it is sent rather than split. It also lists the sessions of the vault. It checks that every answer is of the vault it was asked about, since the request cannot name one. It returns entries as they were stored and changes none.
- **The API key** is read from a file or from the environment, never from an argument. A key file that others can read is refused. The key is never printed, logged or put into an error.
- **Transport.** The service is reached over TLS with the workspace's TLS stack and the system's roots, using no crate whose licence `deny.toml` does not allow. A key is never sent in clear to another machine.
- **Limits of the service.** What the client does on `408`, `429` and `503`, with and without `Retry-After`, is decided once and bounded: a command never waits without end, and never retries what a retry does not cure.
- **Commands.**
  - `sesslog sessions` lists the sessions of the vault.
  - `sesslog get <entry>` and `sesslog scan <session>` fetch entries and print the raw entries. An entry that cannot be read is an error naming the entry, never an empty or missing line passed over.
  - `sesslog search <text>` finds the entries whose raw text holds a text, with filters, newest first (REQ-25 says what a search is, DEC-25 the command).
  - `sesslog export` writes the vault to a file in the canonical stream format, and `sesslog import` reads such a file into the vault. Neither changes an entry: they move entries as they are. A failed export does not leave a file that looks whole; an import may be run again.
- **Output.** Output for a program is one JSON document or JSON Lines on standard output; messages for a person go to standard error. The exits are three: success, failure, usage error.
- **Configuration** is read in the one place the command reads the environment, and the order of a flag and a variable is decided in one place.
- **Documentation.** The crate doc's "Command line" section has the six commands with an example each, their output, the configuration and the exits; the Security section the variables read; the Limitations what is not done.
- **Tests** against the in-memory store and against a local service, started in the test process on a free port, never a fixed one: put then get; scan a session with more than one stream; export from one store and import into an empty one, then compare a range scan of both. The tests that run the binary do so with an emptied environment in a temporary directory, setting only what each needs. No test checks log output, depends on another test, on a variable or home directory of the machine, or on a fixed port, and no real session log is a fixture or an example.
