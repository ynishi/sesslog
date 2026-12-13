---
id: "01a26ffe-aa99-770e-926d-0bbe5a478020"
key: "REQ-23"
grounds: ["F-23"]
title: "One filter of the sessions a collect sends, --include and --exclude with one meaning on the three collectors over one hierarchical name per session, exclude winning, an include that matches nothing an error, the filter in the summary, and a dry run that lists the names with their counts and sends nothing and touches no secret"
---
A collect is a batch over sessions, and one filter, the same on every collector, limits the batch and leaves parts of it out; a dry run counts what the batch would send and shows the names the filter is written in.

- **One name per session.** Every session a collector reads has one selection name, hierarchical, whose last part is the session and whose parts before it are the grouping the harness or the command gives, where there is one. The form of each collector's name is fixed and documented.
- **One filter.** `--include PATTERN` and `--exclude PATTERN`, each repeatable, with one meaning on the three collectors. A whole group and a single session are named by the same flag. No flag is named after one harness's grouping and none is refused by a collector.
- **The issue's "by project, by session" is served by this filter.** The issue asks for a flag by project and one by session; the maintainer decided on 2026-12-13 that one filter over the session names serves both, because flags named after one harness's concepts would mean something on one collector and be refused on the others. Leaving out, which the issue lets this change decide, is part of it.
- **Exclude wins.** A session that an exclude matches is not sent, whatever an include says.
- **No match.** An include that matches nothing makes the run fail; it is not an empty success. What an exclude that matches nothing does is decided in the decision, with its reason. Either is reported.
- **The filter is reported.** The summary says what the filter was and which patterns matched nothing, so a reader tells a small result from a small selection.
- **Dry run.** `--dry-run` reads what a run would read and counts what it would send, by selection name (each group and each session, with its entries and bytes), so a person sees what to write in a filter, and sends nothing: it reads no store configuration, opens no keyring, asks for no passphrase and uses no host name. What it would skip, it reports as a run does.
- **A filter does not change what is stored.** An entry sent by a filtered run and the same entry sent by a full run are one entry: no identifier, header field or byte depends on the filter.
- **What is not selected is not read**, where the harness's layout lets a filter act before a file or a database is opened.
- **Room for #68 and for a standing filter.** The design states how a record of what was sent would meet the filter and the dry run, and how the flags would map onto a filter kept in a configuration, and takes nothing from either.
- **Output and exits** as DEC-16 and DEC-18: one JSON document on standard output, messages on standard error, exit 1 when something was skipped or an include matched nothing, 2 for a usage error.
- **Documentation.** The crate doc's collecting section has each collector's selection name, the pattern rules with examples, the dry run's output and its exits; the Limitations what a dry run cannot foresee and what a pattern cannot say.
- **Tests** on hand-written fixtures through the binary for each collector: a filtered run stores only what was selected and a full run after it stores only the rest; an exclude wins over an include; an include that matches nothing fails; a dry run that stores nothing, lists the names and needs no keyring, passphrase or store. No real transcript, database or project name is a fixture or an example.
