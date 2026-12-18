---
id: "01a286dc-18ec-7450-b4e6-ec51aec1cd1f"
key: "DEC-31"
rejected: ["Keeping the exact match and making the deploy atomic", "Accepting any applied migration the binary does not embed", "Checking that a later migration is compatible, at start", "sqlx's `ignore_missing` for the check at start", "Applying the migrations when the service starts", "A down migration for a rollback", "A warning on every request while the database is ahead", "Migrating before the push because the push is slow", "The rule of adding first stated in the documentation alone", "An older `migrate` that passes on a database ahead of it"]
serves: ["REQ-31"]
title: "`verify` passes a database whose applied migrations hold every embedded one as embedded and, beyond them, only migrations of a later version, and answers which those are (`Ahead`); `PgStore::connect` keeps them and `serve` logs them once at its start; an applied migration the binary does not embed that is not later than all it embeds is `ConnectError::Foreign`; a test reads the text of every embedded migration for statements the binary before it may not run on; `just deploy` checks the owner's variables, the login and the app, builds and pushes, and only then migrates, grants and deploys"
---
**What is decided.** The check at start asks whether this binary's migrations are all applied, not whether they are the only ones. A migration is written so that the binary before it runs on the schema after it, and a test reads the migrations for what would break that. The deploy recipe does everything that can fail without touching the database before it touches it.

**The check at start.** `connect::verify(embedded, applied)` answers `Result<Ahead, ConnectError>`, in this order:

- no migration table: `ConnectError::NotMigrated`;
- a migration left half done, of any version: `ConnectError::Dirty`;
- an applied migration the binary does not embed whose version is not greater than every embedded version: `ConnectError::Foreign { version }`, which says that the binary and the database are of different lines and to run the binary the database was migrated by;
- an embedded migration not applied: `ConnectError::Missing`; applied with another checksum: `ConnectError::Changed`;
- otherwise `Ok(Ahead)`, the versions of the applied migrations greater than every embedded one, in order, empty when the database holds exactly what the binary embeds.

`ConnectError::Newer` is removed: the case it named now passes. A binary that embeds no migration has none of its own to miss, and every applied one is ahead of it.

`Ahead` is a type of `connect`, a list of versions with `is_empty`. `PgStore::connect` keeps it, and `PgStore::migrations_ahead()` answers it. `serve` logs one warning at its start when it is not empty, with the versions: the database was migrated by a newer binary, and this one runs as the previous version of an upgrade. The `admin` commands say nothing of it. No request is answered differently.

The check cannot know what a later migration does. That it is safe to run on is the rule below, kept by whoever writes the migration, not by the binary that starts.

**`migrate` does not change.** `sesslog-server migrate` of a binary older than the database still fails, since sqlx's run refuses an applied migration its source does not have. Running an older `migrate` is a mistake of the operator and has nothing to apply; what it says then is issue #106.

**A migration adds first.** The rule, stated in the crate doc of the server under "An upgrade" and in the doc of `PgStore` where the migrations are listed:

- The binary before a migration runs on the schema after it: it can still read what it reads and write what it writes.
- A change it cannot run on comes in a later migration, in a release after the one whose binary stopped needing the old shape: dropping or renaming a table or a column, changing a column's type, a constraint that narrows what it writes (`NOT NULL`, a check, a unique index over what it may repeat), a new column that is `NOT NULL` with no default.
- A value the binary before cannot read is read before it is written: a new name of a scope, of a kind or of any text the stored rows are checked against is first understood by a release, and written only by a later one. The rows a binary cannot read are `Corrupt` to it.
- A rollback is the previous image deployed again, and it holds for as long as the newer binary has written nothing the previous one cannot read, which the rule above is there to keep. No down migration is written.

A unit test of the store reads the text of every embedded migration and fails on a statement of these forms: `DROP TABLE`, `DROP COLUMN`, `RENAME`, `ALTER COLUMN … TYPE`, `SET NOT NULL`. A migration that needs one is entered in a list in the test, by its version, with the sentence that says from which release no binary needs the old shape; the list is empty now. Of the rule, the test sees: a dropped or renamed table or column, a changed type, `NOT NULL` set on a column. It does not see: a check or a unique index that narrows, a new `NOT NULL` column with no default, and a value the previous binary cannot read, which is in no migration's text at all. The test reads text and proves nothing about what it does not look for: it is there so that the forms it sees are written on purpose.

**The recipe.** `just deploy <app>`, in this order:

1. refuses a dirty tree and an app name out of form, as now;
2. refuses when the owner's variables are not set (the check `deploy-migrate` makes, made first);
3. `fly auth whoami` and `fly status --app <app>`: the login holds and the app is there;
4. `just image-build <tag>`;
5. `fly auth docker`, `docker push <tag>`: the image is in the registry, deployed nowhere;
6. `just deploy-migrate <tag>`, `just deploy-grants`;
7. `fly deploy … --image <tag>`.

A failure in 1 to 5 has changed no database. A failure in 6 or 7 leaves the previous image running, and able to start again; the recipe's message after a migration says that the database is migrated, that the running service goes on, and to run the recipe again. The recipes still run on the operator's machine with the owner's connection: that is the part of issue #100 this decision does not meet. DEC-32 amends this: step 2 checks the secret names of a second app, the job's, in place of the owner's variables, and step 6 runs `migrate` and then `grant` as one-off machines of that app; the order is kept.

**Who decides what.**

| Judgement | Its one entry | The value carried | Used by |
|---|---|---|---|
| Whether this binary may run on this database | `connect::verify` | `Result<Ahead, ConnectError>` | `PgStore::connect` |
| Which applied migrations are later than the binary's | `connect::verify` | `Ahead` | `PgStore::migrations_ahead`, the warning of `serve` |
| Whether a migration's text holds a statement the binary before it may not run on | the unit test over the embedded migrations, with its list | the test's failure | the person who adds a migration |
| The order of a deploy | the recipe `deploy` of the `Justfile` | — | the operator |

Kept as they are: `embedded`, `read_applied`, the other cases of `ConnectError`, `PgStore::open`, the migrations themselves, `deploy-migrate` and `deploy-grants`.

**The layers.** The server's `postgres` module (`connect.rs`, the doc and `connect` of `mod.rs`), one warning in `main.rs`, the crate doc of the server, and the `Justfile`. The core, the HTTP module, the client and the schema do not change.

**What it changes of approved decisions.** DEC-12: `PgStore::connect` gives a store when every embedded migration is applied as embedded and none is half done, also when later migrations are applied; a migration the database has and the binary does not is an error only when it is not later than all the binary's. DEC-22: the order of an upgrade is build, push, migrate, grants, deploy, after the login and the app are checked; between the migration and the end of the deploy a machine of the old image that starts is not refused; the previous image can be deployed again after a migration, so a deploy that fails is run again and may be rolled back to the previous image. DEC-28: with 0005 applied and 0006 not, the new binary refuses to start and the previous one starts; a binary that does not know 0005 and 0006 starts on a database they were applied to. V-12: its case of a migration the binary does not embed is taken over by V-31.

**What of issue #100 it leaves.** The maintainer asked that migrations no longer be run from the operator's machine. This decision does not meet that: `deploy-migrate` and `deploy-grants` still run there, with the owner's connection. The platform gives a release job the secrets of the whole app, which DEC-22 rejected, and no documented way was found to give a job alone another credential; an app of its own for the job is an inference that has not been tried. That part, with the commands that go around the service's API and the first key, stays with issue #100 for a decision of its own, after it is tried on a real platform.

**Known limits.**

- A later migration that breaks the rule breaks the previous binary at the statement that meets it, not at its start. The test looks for the forms listed and no others.
- The warning is in the log of `serve` alone, once at its start.
- Whether the previous binary is correct on a later schema is checked by no test of two versions.

Keeping the exact match and making the deploy atomic was rejected: no recipe can make a migration and a deploy on a platform one step, and the exact match is what turns the gap into an outage. Accepting any applied migration the binary does not embed was rejected: one below the binary's own is a database of another line. Checking at start that a later migration is compatible was rejected: the binary does not have its text. sqlx's `ignore_missing` was rejected for the check: the check is the store's own pure function over two lists and never runs sqlx's migrator. Applying the migrations when the service starts was rejected: the role that serves would have to own the schema (DEC-12, DEC-22), and a migration that fails would leave the service down. A down migration was rejected: it destroys what the newer binary wrote. A warning on every request was rejected: the state does not change while the process runs. Migrating before the push was rejected: the push is where an expired login is met. The rule stated in the documentation alone was rejected: the one time it matters, nobody has read it. An older `migrate` that passes was rejected: it would report success for a command that should not have been run.
