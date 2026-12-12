---
id: "01a26bfa-b3da-739a-86ee-43808f2b59b2"
key: "REQ-12"
grounds: ["F-12"]
title: "Failed authentications, refused scopes and key changes are recorded as audit events that the service's own role cannot change or delete"
---
`sesslog-server` keeps audit events in a PostgreSQL table made by a migration of the crate, to which rows are only ever added by the service.

- An event is recorded for an authentication that fails because the key is unknown, revoked or expired, with the key and its vault when a row was found; for a request refused because its key lacks the scope of the route; and for each key issued or revoked, through the service and through the admin command. Each event has the time, the vault when there is one, who acted (the key, or the command), what was acted on, and the outcome.
- No event holds a token, any part or prefix of a token, a hash of a token, a header, a request body, or a value of a query or path.
- An admin key reads the events of its own vault and of no other; the admin command reads every event.
- Recording the event of a refused request never changes the answer to that request and never delays it. A key change and its event are stored together or not at all, so a key is never issued or revoked without its record; when the event cannot be written, the change is not made and the answer says it failed.
- A flood of failed authentications cannot make the table grow without bound: the rate at which such events are added is bounded by the service whatever a client sends, and the crate doc says how, and what the size is for a given retention.
- The request's log line stays on standard output, and successful reads and writes are not audit events.
- The role the service runs as cannot change or delete a stored event, as far as PostgreSQL roles allow. The crate doc says which roles a deployment creates, what each is granted, which command needs which, and what the guarantee does not cover.
- The crate doc says what is recorded, how long it is kept and how it is pruned.
- Tests show each kind of event, that an event of one vault is not shown to another, that no secret reaches an event, and that the service's role cannot change or delete one. The tests that need no database run in every `cargo test`; the ones that need PostgreSQL run where the store's tests run.
