---
id: "01a28747-344b-73a4-9e63-298be450f90a"
key: "DEC-32"
rejected: ["The platform's release command", "The owner's connection passed to `fly machine run` with `--env`", "The owner's connection written to the job's machine as a file secret from the operator's shell", "A machine of the job's app that stays", "Removing the job's machine with `--rm`", "Waiting with `fly machine wait`", "psql in the image", "The grants applied by `migrate`", "The grants as a migration", "Keeping the local recipes beside the job", "An organization of its own for the job's app", "The owner's role granted to the runtime role for the time of a job", "A job runner written in the server binary"]
serves: ["REQ-32"]
title: "A second app on the platform holds the owner's connection as its secrets and no machine of its own; `scripts/fly-job.sh` starts one machine of it from an image with `fly machine run --restart no --detach`, waits until it has stopped, prints its log, removes it and exits with the job's exit code, read from the machine's exit event; `just deploy <app> <job-app>` checks, builds, pushes, runs `migrate` and then `grant` as such jobs, and deploys; `sesslog-server grant` applies the embedded grants script in one transaction; `just audit-prune` runs the pruning the same way; `deploy-migrate` and `deploy-grants` are removed"
---
**What is decided.** Everything that needs the owner's role runs as a one-off machine in an app that exists for that alone. The operator's machine starts the machine and reads its outcome; it does not connect to the database, and after the app is set up it does not hold the owner's connection.

**Who runs what, where, and on what connection.**

| Work | Who starts it | Where it runs | Connection | Role |
|---|---|---|---|---|
| `migrate` | `just deploy`, by `scripts/fly-job.sh` | a one-off machine of the job's app, from the image being deployed | the job's app's secrets: the bare URL and libpq's variables | owner |
| `grant` | the same, after `migrate` | the same | the same | owner |
| `admin audit prune` | `just audit-prune`, by the same script | a one-off machine of the job's app, from the image the service runs | the same | owner |
| `serve` | the platform | the service's app | the service's app's secret | runtime |

**The job's app.** A Fly app beside the service's, in the same organization, named by the operator (the walk-through takes `<app>-job`). It has no machine that stays, no service and no address. Its secrets are the owner's connection in the form `migrate` already takes (DEC-22): `SESSLOG_SERVER_DATABASE_URL=postgres://` and `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE`, given once with `fly secrets import --stage --app <job-app>` from standard input. A secret of an app reaches the machines of that app alone, which is what lets the owner's connection be on the platform at all. Whoever may start a machine in that app can use those secrets: the crate doc's Security section says so, and that a deploy token of the service's app does not reach the job's app.

**The script.** `scripts/fly-job.sh <job-app> <image> <name> <region> -- <arguments of the image's entry point>`:

1. looks for a machine of that name in the job's app: one that is `stopped` was left by an earlier run and is removed; one in any other state is a job that may still be running, and the script fails without touching it, saying so;
2. `fly machine run <image> --app <job-app> --name <name> --region <region> --restart no --detach -- <arguments>`;
3. every 5 seconds reads `fly machine list --app <job-app> --json` until that machine's state is `stopped`, for at most `FLY_JOB_LIMIT` seconds (1800 by default);
4. prints the machine's log (`fly logs --app <job-app> --machine <id> --no-tail`);
5. takes the job's exit code from the last event of type `exit` of the machine: its `exit_code`, 0 when the field is absent, and a failure when there is no such event;
6. removes the machine (`fly machine destroy --force`), also when the job failed or its time ran out;
7. exits 0 only when the job exited 0; a job that did not stop in time is a failure, said as such.

When the script itself is interrupted (a signal to it while it waits), it removes the machine it started before it ends: a job nobody waits for does not go on unseen. A migration cut so is rolled back by the database, since sqlx runs each migration file in one transaction, and `grant` is one transaction.

It uses `fly` and `jq`, reads no secret and prints none; the log it prints is the job's own, and `migrate`, `grant` and the pruning print no connection value. `--restart no` is given because the default would start a failed migration again; `--rm` is not, because with it the exit event goes with the machine.

**`sesslog-server grant`.** A command of the server binary beside `migrate`, taking no argument: it connects as `migrate` does and executes the grants script, the one file `sql/runtime_grants.sql` the crate embeds, in one transaction, and exits 0; any error rolls it back and exits 1 with the database's message. It is run after `migrate`, since it names tables the migrations make; on a database not migrated it fails and grants nothing. It applies no migration and checks none. The script stays idempotent, so the command is run on every deploy. This is not the "grants built by the binary" that DEC-12 rejected as a second place that knows the grants: the grants stay the one file, shown and tested as it is, and the binary executes its text unchanged.

**The recipes.**

- `just deploy <app> <job-app>`: refuses a dirty tree and names out of form; `fly auth whoami`; `fly status --app <app>`; reads the secret names of the job's app (`fly secrets list --app <job-app> --json`) and refuses when one of the five it needs but `PGPORT` is missing; builds the image; `fly auth docker` and pushes it; runs `migrate` and then `grant` by the script; `fly deploy`. The region of the jobs is the region of the service's machine (`fly machine list --app <app> --json`); when the service has no machine yet, on a first deployment, it is `primary_region` of `fly.toml`, and the recipe refuses the placeholder of that file by name. The order of DEC-31 is kept: what can fail without touching the database comes first.
- `just audit-prune <app> <job-app> [keep-days]`: takes the image the service's machine runs (`fly machine list --app <app> --json`) and runs `admin audit prune` in it by the script, in that machine's region; when the service's machines do not all run one image, a deploy is under way and the recipe refuses.
- `deploy-migrate` and `deploy-grants` are removed. A database on the operator's own machine is migrated with `sesslog-server migrate`, as the tests do.

**Who decides what.**

| Judgement | Its one entry | The value carried | Used by |
|---|---|---|---|
| Whether a job passed | `scripts/fly-job.sh`, from the machine's exit event | its exit status | `deploy`, `audit-prune` |
| The text of the grants | `sql/runtime_grants.sql`, embedded once by the crate | text | `grant`, the crate doc, the tests |
| Which secrets the job's app must have | the recipe `deploy`, one list | — | its check before the build |
| The order of a deploy | the recipe `deploy` (DEC-31) | — | the operator |

**The layers.** The server binary gains `grant` (`main.rs`, with the statement run through the store's module). The `Justfile` changes in `deploy`, gains `audit-prune` and loses two recipes. `scripts/fly-job.sh` is new. Its test is `crates/sesslog-server/tests/fly_job.rs`, an integration test of the server crate that runs the script with a stand-in for `fly` first on its `PATH` (a script the test writes to a temporary directory, which records its arguments and answers from files); it runs with the other tests of `just check` and of CI, and needs `bash` and `jq`, which the gate of the books already needs. V-32 names both files once they exist. The crate doc of the server changes in Command line, Two roles, the first deployment, An upgrade and Security. The schema, the HTTP module, the core and the client do not change.

**What it changes of approved decisions.** DEC-22: the migration and the grants are run by one-off machines of a second app on the platform, not from the operator's host; the recipes no longer take the owner's connection as libpq's variables of the shell, and `deploy-migrate` and `deploy-grants` are removed; the grants are applied by `sesslog-server grant` and not by psql; a first deployment makes the job's app and gives it the owner's connection, and `deploy` takes both apps; nothing given to `docker run` holds a credential any more. REQ-22: the recipes that migrate and grant with the owner's role run them on the platform. DEC-12: the grants script is applied by a command of the binary; the pruning is run as a job. DEC-31: steps 2 and 6 of the recipe are the check of the job's app's secrets and the two jobs.

**Known limits.**

- The commands of the server binary for keys and for the list of audit events still connect to the database from where they are run, with the runtime role's URL; the first key is issued that way. That is the third decision of issue #100. DEC-33 amends this: the commands that list and revoke are run as jobs, the one that issued a key is removed, and the first key is stored by a job from a digest; no recipe and no step of the walk-through connects an operator's machine to the database.
- Access to the job's app is access to the owner's role. The platform's own access control is all that guards it.
- A job that the platform cannot start (its image not found, no capacity) is seen as a machine that never stops, and fails by its time.
- The trial ran jobs of seconds; one of minutes was not tried.
- The log the script prints is read right after the machine stopped and may lack its last lines. Whether the job passed is decided by the exit event, never by the log.
- Making the database, its owner and runtime logins and the group role, and granting that role to the runtime login, is done once in the database provider's own console, as the walk-through says. It is the provider's door and not a command of this project; no recipe and no command of the repository connects an operator's machine to the database as the owner.

The platform's release command was rejected: its machine has the secrets of the service's app, so the owner's connection would be on every machine of the service (DEC-22, and still so). `--env` was rejected: the value is kept in the machine's configuration. A file secret written from the operator's shell was rejected: the operator's machine would hold the owner's connection at every deploy. A machine that stays was rejected: it would be a standing holder of the owner's role with nothing to do. `--rm` was rejected: the exit code goes with the machine. `fly machine wait` was rejected: it waits for a state, not for the exit, and its own limit is five minutes. psql in the image was rejected: a shell-less image would gain a client and its libraries for one script. The grants applied by `migrate` was rejected: two things with two reasons to fail would be one command. The grants as a migration was rejected: a migration is frozen by its checksum, and the grants are run again after every migration. Keeping the local recipes was rejected: the door that is to be closed would stay open. An organization of its own was rejected: the image could not be pulled across it without more setup, and it was not tried. Granting the owner's role to the runtime role for a time was rejected: the service's machines would hold a credential that can become the owner. A job runner in the server binary was rejected: the binary would need the platform's API and a token for it.
