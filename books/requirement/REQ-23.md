---
id: "01a26ffe-aa99-770e-926d-0bbe5a478020"
key: "REQ-23"
grounds: ["F-23"]
title: "Collect commands limited by --project and --session with one meaning on the three collectors, a value that matches nothing an error, the selection in the summary, and a dry run that counts what would be sent, sends nothing and touches no secret"
---
A collect command can be limited to some projects and some sessions, and can be run to count what it would send without sending it.

- **Select by project.** `--project NAME`, given once for each project, limits a run to those projects, on each collector whose harness groups its sessions in projects.
- **Select by session.** `--session ID`, given once for each session, limits a run to those sessions, named as the harness names them, on each collector.
- **One meaning on every collector.** The flags mean the same on the three collectors. A collector whose harness has no projects, or whose projects it does not read, refuses `--project` with a message that says so, as a usage error. For `opencode` this departs from the issue, which refuses the flag only where a harness has no projects: OpenCode has them, and DEC-23 says why they are not selected yet, for the approver to accept or refuse.
- **No match is an error.** A value of a flag that matches nothing the harness holds makes the run fail; it is not an empty success.
- **The selection is reported.** The summary says what was selected, and which values matched nothing, so a reader tells a small result from a small selection.
- **Dry run.** `--dry-run` reads what a run would read and counts what it would send (sources read, entries and their bytes, by project where the harness has projects) and sends nothing: it reads no store configuration, opens no keyring, asks for no passphrase and uses no host name. What it would skip, it reports as a run does.
- **A selection does not change what is stored.** An entry sent by a selected run and the same entry sent by a full run are one entry: no identifier, header field or byte depends on the selection.
- **What is not selected is not read**, where the harness's layout lets a selection act before a file is opened.
- **Leaving out** a project is decided in the decision, with its reason.
- **Room for #68.** The design states how a record of what was sent would meet the selection and the dry run, and takes nothing from it.
- **Output and exits** as DEC-16 and DEC-18: one JSON document on standard output, messages on standard error, exit 1 when something was skipped or a value matched nothing, 2 for a usage error.
- **Documentation.** The crate doc's collecting section has the flags with examples, the dry run's output and its exits; the Limitations what a dry run cannot foresee and what cannot be selected.
- **Tests** on hand-written fixtures through the binary for each collector: a selected run stores only what was selected and a full run after it stores only the rest; a value that matches nothing fails; a refused `--project`; a dry run that stores nothing and needs no keyring, passphrase or store. No real transcript, database or project name is a fixture or an example.
