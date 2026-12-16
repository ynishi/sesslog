---
id: "01a2c6e8-3b6f-7e19-a4c2-5d80b7f13e96"
key: "REQ-26"
grounds: ["F-26"]
title: "A collect run sends only the entries the vault does not hold, deciding from the service and keeping nothing on the machine, never leaves out a new or changed line or row, fails rather than guess when the service cannot be asked, keeps its summary's form, and takes the host name from a flag when one is given"
---
- **Only what is new is sent.** A collect run leaves out an entry the vault already holds, and sends every other entry as it sends today. Which entries the vault holds is decided by the service, at the time of the run; nothing about earlier runs is kept on the machine.
- **Nothing new is hidden.** A line or row that is new, or whose bytes changed, is sent, whatever was sent before and however a harness writes its files. The set of entries stored after a run is the one a run that put everything would leave.
- **An answer can only cost a send, never an entry.** The service's answer says which identifiers the vault holds, and only what was asked; an answer that leaves an identifier out makes that entry be sent again, which the store skips. A failure to ask fails the run, as a failed batch does: it is never taken for "all held".
- **The vault is the key's.** The question names the vault it is asked of, and one that is not the key's is refused, as a batch of another vault is. The answer names its vault, and the client checks it.
- **The question is cheap and safe.** It carries identifiers only, changes nothing, needs the scope `ingest` (what a key of that scope learns from it, it learns from the outcome of a put already), is bounded in size, and keeps a run of the motivating scale well inside a key's rate.
- **Nothing of an entry changes.** A line or row is sent unchanged, and the identifier of an entry, its labels and its place are what they are today. An entry no store can take is still a skip, found where the collector hands it over.
- **The summary keeps its form.** `entries` counts the entries built; the ones the vault held are counted in `already_stored`.
- **The dry run is unchanged.** It reads no store configuration and asks the service nothing.
- **A flag gives the host.** A collect command takes the host name from a flag when one is given, in place of the system's name, with the rule of a host label; the system's name is then not read. Without the flag the system's name is used as before.
