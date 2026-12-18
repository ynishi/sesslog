---
id: "01a28747-335c-7417-af96-dd0c814d6349"
key: "REQ-32"
grounds: ["F-31", "F-32"]
title: "What needs the owner's role is a job on the platform: the migration, the grants and the pruning of audit events run from the image being deployed, in an app of their own whose secrets are the owner's connection, started and awaited by the recipe, which fails when the job fails; the owner's connection is given to that app once and is in no shell and on no machine of the service; the image can apply the grants itself; and the recipes that ran them on the operator's machine go"
---
This is the job of the release that issue #100 asks for, which REQ-31 left to a later decision (F-31, F-32). It keeps what REQ-22, DEC-12 and REQ-31 keep: the migration is never run by `serve`, the role that serves does not own the tables, what is migrated is what is deployed, and everything that can fail without touching the database comes first.

- **A job on the platform.** The migration, the grants script and the pruning of audit events are run by a machine on the platform, from the image being deployed (for the pruning, the image that is deployed), and not on the operator's machine.
- **The owner's connection reaches the job alone.** It is the secret of an app that holds nothing but such jobs. The operator gives it to that app once. After that, no machine of the service has it, the recipe does not read it, and it is in no shell, no command line and no machine's configuration.
- **The recipe starts the job and waits for it.** It reads the job's exit code and prints its log. A job that fails, or does not end within its time, fails the recipe before the deploy, and the machine of the job is removed either way.
- **The image applies the grants.** The grants script is applied by a command of the server binary, in one transaction, from the text the crate embeds, so that it needs no psql and is the script of the image being deployed.
- **The recipes on the operator's machine go.** `deploy-migrate` and `deploy-grants` are removed, with the steps of the walk-through that set the owner's variables in a shell.
- **The documents say who can use the owner's role now.** Whoever may start a machine in the job's app can use its secrets; the walk-through says so and says how the app is made.

Known limits, stated and not solved here:

- The commands that issue, list and revoke keys and list audit events still connect to the database from where they are run, with the runtime role's URL. Removing them, the client's commands for the same routes and the first key are the third decision of issue #100.
- The job runs in the platform's organization of the service; an organization of its own for it is not asked.

Not required here: a schedule for the pruning; a platform other than the one DEC-22 chose.
