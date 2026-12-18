---
id: "01a286dc-17f2-723f-85ac-6fc3962f5b15"
key: "REQ-31"
grounds: ["F-31"]
title: "An upgrade that stops half way is not an outage: a service starts when every migration it embeds is applied as it embeds it, and is not refused for a later migration it does not know; a migration adds first, so the previous binary runs on the schema after it; a rollback is of the binary and the schema only moves forward; and the recipe checks what its later steps need, and pushes the image, before it migrates"
---
This is the part of issue #100 that the store's check and the recipe can meet alone (F-31). It keeps what REQ-22 and DEC-12 keep: the migration is never run by `serve`, the role that serves cannot change the schema, and what is migrated is what is deployed.

- **A later migration does not refuse a start.** A service starts when every migration it embeds is applied with the text it embeds, and none was left half done. A migration applied after the last one it embeds does not stop it; the service says at its start that the database is ahead of it, and by which migrations.
- **What still refuses.** A database never migrated; a migration the binary embeds that is not applied; one applied with other text; one left half done; and a migration the binary does not embed whose version is not after every one it embeds, which is a database of another line and not a later one.
- **A migration adds first.** A migration is written so that the binary before it runs on the schema after it. A change the previous binary cannot run on (a column dropped, a type changed, a constraint tightened on what it writes) comes in a later migration, after a binary that no longer needs the old shape is deployed. The rule is stated where migrations are written, with what to check before one is added.
- **A value is read before it is written.** A value the previous binary cannot read (a new name of a scope or of a kind, a new form of a stored text) is understood by one release and written only by a later one.
- **A rollback is of the binary.** The previous image can be deployed again on the migrated database, for as long as the newer binary has written nothing the previous one cannot read. The schema only moves forward: no down migration is written or run.
- **The recipe checks first.** Before it changes the database, the deploy recipe has checked that the login at the platform holds and the app is there, and has pushed the image. A failure after the migration leaves a running service that can still start, and the recipe says to run it again.
- **The documents say what changed.** The sentences that say the previous image is refused after a migration, and that a failed deploy can only be fixed forward, are replaced.

Not required here: a job of the release run on the platform, the commands that go around the service's API, the first key, and that no command connects an operator's machine to the production database (issue #100, a later decision); what `migrate` says when the binary and the database differ (issue #106).
