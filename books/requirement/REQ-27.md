---
id: "01a2c5e0-7a1c-73d5-8e02-5b9c3f7a4d61"
key: "REQ-27"
grounds: ["F-27"]
title: "An entry and a session carry tags, free name and value pairs beside the original entries that never change them, of two origins kept apart: tags derived from the entries by versioned rules, made out of the box for Claude Code and made again when the rules change, and tags a person or an agent adds, which a derivation leaves alone; a search takes tags of the entry and of its session as filters, may leave out the text when it has a tag filter, and can list by the time of the event"
---
This is how the questions of F-27 are met without changing what REQ-24 and REQ-25 keep. What is derived from the originals is derived (REQ-24): it can be thrown away and made again from them.

- **Tags, beside the entries.** An entry and a session carry any number of tags, each a name and a value; a name may have several values. There is no fixed set of names, and no name becomes a column: what goes into a tag may change (a project today, a directory or a category later). The original entries are not changed by tags, by their derivation or by a search with them.
- **Two origins, kept apart.** A tag is derived from the original entries, or added by a person or an agent. A derivation replaces the tags it derived and leaves the added ones as they are. Where tags are stored, the two are told apart.
- **Derived by versioned rules.** The tags of an entry are made from that entry alone by the rules of its harness, and the tags of a session from its entries. Each harness's rules have a version; what is stored says which rules made it. When the rules change, or were wrong, what the earlier rules made can be found and made again from the entries, without the original entries changing.
- **Defaults out of the box for Claude Code.** For an entry: its layer (conversation, the harness's bookkeeping, the traffic of its API), who speaks (the user, the assistant, a tool call, a tool result, the harness), the tool it calls, the paths it touches, and whether it failed. For a session: its title (the harness's title, else the first thing the user said), the directory it started in, the paths it touched, whether a person or a program drove it, and how many sub-agent streams it has. A layer is read from the record's own kind, never from a nested one; a path is taken only from a field that holds a path, never cut out of a command. The other two harnesses have no defaults until their logs are looked at, and the documentation says so.
- **No derivation on the client.** The collectors send each entry as it was written; the store derives.
- **Tags as filters of a search.** A search can be limited to the entries that have given tags and to the entries whose session has given tags. Several values of one name match an entry that has any of them; several names must all match. A filter compares whole values.
- **A search by tags alone.** A search with a tag filter may leave out the text, and then finds every entry that passes the filters.
- **Ordered by the time of the event.** A search can list newest first by the time of the event (the event time, or the observed time of an entry that has none, the time the window of a search is placed by) as well as by arrival, and pages either way with none skipped or repeated.
- **The session list shows a session's tags.**
- **Callers that pass none of this see what they saw.** A search with no tag filter and no order lists, refuses and pages as before; the cursor of a search by arrival keeps its form.
- **Reached through the port, the service and the command**, as a search is (REQ-25).
