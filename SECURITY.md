# Security policy

sesslog is maintained by one person. This document says what protects the data
sesslog keeps, where to send a vulnerability report, what happens after you do,
and what is in scope.

## What protects the data

sesslog keeps the original session logs of AI coding harnesses, and an entry is
stored as it was written, in one PostgreSQL database that can read it. Nothing
is encrypted by sesslog before it is stored. What stands between an entry and a
reader is, in order:

- **TLS in transit.** The client sends an API key only to an `https` URL, or to
  an IP loopback address, and checks the certificate of the service against the
  system's roots. The service listens in plain HTTP behind a proxy that
  terminates TLS, and its connection to the database is TLS with the
  certificate checked by default.
- **The API key and its scopes.** A key belongs to one vault and has the scopes
  `ingest`, `read` and `admin`; the service decides the vault of a request from
  the key and refuses what the key's scopes do not allow. A token is kept only
  as a hash, is compared in constant time and is never logged.
- **The database operator can read the entries.** Whoever runs the database, a
  host of it, and anyone who holds a copy or a backup of it sees every raw
  entry, including whatever a harness wrote into its log: prompts, file
  contents and secrets that appeared in them. Raw entries are stored unmasked.
- **Whoever needs otherwise hosts the database themselves.** To keep the
  entries out of the hands of a provider, run `sesslog-server` and PostgreSQL on
  a machine you control, with the disk protection and the access rules you
  choose. Protection options of a deployment are the deployment's.

Treat a vault as holding everything that was ever in the logs it collected.

## Reporting

**Use GitHub's private vulnerability reporting on this repository** — the
"Report a vulnerability" button under the Security tab. It opens a private
thread visible only to the maintainer, so the report never sits in a public
issue while a fix is being written.

Please do not open a public issue for a suspected vulnerability. If private
reporting is unavailable to you for any reason, open a public issue that says
only that you have a security report and asks for a contact — no details.

What helps most in a report: what an attacker can reach, the steps to reproduce
it, and the version or commit you saw it on. A proof of concept is welcome but
not required.

## What happens next

This is a single-maintainer project, so these are commitments a single person
can keep rather than a team SLA:

| Stage                                                      | Target                                                              |
| ---------------------------------------------------------- | ------------------------------------------------------------------- |
| Acknowledge the report                                     | within 7 days                                                       |
| Initial assessment — is it a vulnerability, and how severe | within 30 days                                                      |
| Fix, or an explanation of why it will not be fixed         | discussed with you once assessed                                    |
| Public disclosure                                          | when the fix ships, or 90 days after the report, whichever is first |

The 90-day deadline is the industry norm and it runs regardless of whether a fix
is ready, because an unfixed issue that stays secret indefinitely protects
nobody but the project. If you need it held longer — a coordinated release with
another project, for example — say so and it can be agreed.

Reports are handled through GitHub security advisories, which means you are
credited on the published advisory unless you ask not to be. There is no bug
bounty; nothing here is offered in exchange for a report.

## Scope

In scope: behaviour of sesslog itself that lets input it does not
control reach memory, resources, or data it should not — including a panic the
API does not document — and a dependency with a known vulnerability that
sesslog actually exercises. In particular: anything that lets an API key do
more than its scopes allow or reach a vault that is not its own; anything that
makes the client send an API key over a connection that is not TLS or a
loopback address; and anything that lets an entry be stored or returned
different from what was written.

Out of scope: that the database operator can read the entries (stated above),
anything that assumes the attacker already controls the machine of the service,
the database or a collector, and bugs in third-party software — report those
upstream.

## Safe harbour

Good-faith research on your own installation is welcome and will not be met with
legal action. "Good faith" means: your own data, no third party's, no attempt to
reach anyone else's machine, and no public disclosure before the window above
closes.

## Handling a report that turns out to be a disclosure

If a report shows that protected content is already published — a credential in
history, personal data in a fixture — it stops being a vulnerability report and
follows [After a disclosure](PUBLIC_DEVELOPMENT.md#after-a-disclosure), which is
where the containment and notification steps live.
