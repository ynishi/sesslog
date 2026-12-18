---
id: "01a28791-18a1-74bc-aaa0-1f3ddf516d6a"
key: "REQ-33"
grounds: ["F-31", "F-33"]
title: "No command connects an operator's machine to the production database: keys and the audit events of a vault are reached by commands of the client over the service's routes; what reaches beyond a vault or needs no key (the keys and events of every vault, the events without a vault, revoking a key nobody holds an admin key for, the first key) runs as a job on the platform; and the first key's token is made on the operator's machine, never leaves it, and is stored from a digest only while the vault has no usable admin key"
---
This is the last part of issue #100 (F-31, F-33). It keeps what DEC-11, DEC-12 and REQ-32 keep: a key acts within its vault, the token of a key is shown once and only its hash is stored, the events without a vault are read by the operator alone, and what a key of the service cannot do runs as a job on the platform.

- **The everyday door is the service's.** Issuing, listing and revoking keys and listing the audit events of a vault are done through the service's routes, with their scope, their rate, their time limit and their audit events. The client's command has commands for them, with the key the client is configured with. The token of a key it issues is printed once, on standard output, and nowhere else.
- **The operator's door is a job.** What no key of a vault can do stays possible, and only as a job on the platform, as DEC-32 runs the owner's work: listing the keys of every vault, listing the audit events of every vault and those without a vault, revoking a key by its id, and storing a first key. The walk-through and the recipes run these as jobs; none sets a database URL in a shell.
- **No command prints a token into a log.** The command that issued a key and printed its token is removed from the server binary, since as a job it would print a credential into the platform's log.
- **The first key's token never leaves the operator's machine.** It is made there, by a command that reaches no network and no database. What is given to the job is a digest from which the token cannot be had.
- **Only while there is none.** The job stores a first key only while the vault has no admin key that is usable, by the same judgement that authenticates a request. Otherwise it stores nothing and fails.
- **A token is never lost by the recipe.** Whatever the job's outcome, the operator is shown the token, and told whether the key is known to be stored.
- **The form of a token stays decided in one place.**

Known limits, stated and not solved here:

- Whoever may start a machine in the job's app can list and revoke the keys of every vault and store a first admin key for a vault that has none usable; they can already use the owner's role (DEC-32).
- What a job prints is in the platform's log: key ids, labels, prefixes and audit events, and the digest of a first key, which holds its hash; never a token.

Not required here: a route that reaches beyond a vault; a schedule for anything.
