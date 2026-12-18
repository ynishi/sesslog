---
id: "01a28252-fd3a-7088-ba06-7efea7a2e427"
key: "REQ-28"
grounds: ["F-28"]
title: "A derived tag is the store's index over the original entries, and the store itself keeps it in line with the rules of the binary that runs: which rows are behind is decided by the order of the rules' versions, they are found cheaply wherever they are, and no write lowers a row's version; who brings them in line and how far it has got is the store's to say, with no step of a deploy, and nothing takes a derivation to be complete"
---
This is what a derived tag is, which REQ-27 left unsaid (F-28). It keeps what REQ-24 and REQ-25 keep: the original entries do not change, and what is derived from them can be thrown away and made again from them.

- **The store's index.** A derived tag is made from the original entries and can always be made again; it is the store's own index over them, and the store owns it. A tag a person or an agent adds is that person's data and is not made again; this requirement does not reach it.
- **In line with the binary's rules, by the store.** The store keeps its derived tags in line with the rules of the binary that runs, with no command and no step of a deploy, and nothing in the code takes a derivation to be complete: rows of other rules and of the current rules may be there together at any time, and every read is right about what it returns.
- **Behind is an order, not a difference.** Which rows are behind is decided by the order of the rules' versions: a row made by rules of a lower version, or one no rules have derived yet, is behind; a row of a higher version, or with a rules text the binary does not know, is left alone and makes nothing fail. The form of the rules text is defined once, by the core; the SQL does not take it apart.
- **Found cheaply, wherever it is.** What is behind is found without reading every entry, whatever its place in the store.
- **No write lowers a version.** No write of a binary changes a derived row, or a session's derived rows, to a lower version than they have, and a session's rows are always of one version.
- **Who brings them in line, and how far it is.** The work is the running service's, bounded, going on from where it was after a stop, and never marking as done what it did not do; how far it is can be seen, and a search filtered by a tag says when the tags it read are not all current.
- **A running service is not stopped for long** by a change of the schema this needs, and a write of entries is not held up by the work for longer than a batch is.
- **No table is added** unless the documents show a need the rows cannot meet.

The decisions that serve this are taken one issue at a time. DEC-28 meets the order of the versions, the finding of what is behind and the guarded writes. Who brings the tags in line, when, and on what connection, and how far it has got and how that is shown, are left to later decisions. REQ-29 sharpens this: the running service brings the tags in line, by one task on a connection of its own; how far it has got and how that is shown are left to a later decision. REQ-30 sharpens this: how far it has got is one value the task decides and keeps in memory, shown in a header of a search filtered by a tag, by one route and by the client.
