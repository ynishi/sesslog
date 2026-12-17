---
id: "01a2757b-dbbf-71ad-b055-2e36ee5e4f22"
key: "REQ-24"
grounds: ["F-24"]
title: "sesslog keeps the original session logs of the harnesses, each entry exactly as read, sent off the machine as it is written, into one store that every harness, machine and account sends to, a database that can read them, so that a session is found without knowing where it was made, each entry saying which harness, machine and account or profile it came from, with what is made from them derived and made again from them; protections are a layer chosen on top, at the level of an ordinary storage service and by how the service is placed, and one that breaks a requirement is not chosen; whether an operator reads what is stored is not settled by any design, and a log may hold a secret that whoever runs the database or holds a backup can read"
---
This is what sesslog is for. Every other requirement and decision is held against it, and one that contradicts it is changed, not this.

The requirements:

- **The originals.** sesslog manages the session logs that coding agent harnesses write: each entry exactly as it was read. An entry of a log written as lines is the line's bytes, unchanged; an entry of a log kept as rows of a database is the row's values in one documented form, the same on every read. An entry is never summarised, cut or masked, and never parsed to decide whether it is worth keeping. Reading an entry to find where it sits in the log is not such a decision: an entry that cannot be placed is reported. What a run sets out to read is sent or reported; what a filter the user gave leaves out is the user's choice.
- **Off the machine as it is written.** An entry leaves the machine as the harness writes it, so that losing the machine loses nothing the harness had written.
- **In one store, a database that can read them.** Every harness, machine and account sends to one store, and the entries are kept in a database that can read them. A person's sessions are scattered over harnesses, machines and accounts; someone looking for one does not remember which harness, machine or account it was made on, searches the place they think of, and does not find it. Files are found only by whoever knows where they are. One store that everything sends to, and that can be searched, lets a session be found without knowing where it was made: a difference of kind, not of speed. The same logs grow large and keep growing, and searching them, processing them and tracking how their form changes is one place's work in a database.
- **An entry says where it came from.** An entry that is found says which harness wrote it, on which machine, and under which account or profile, so that a session found in the one store can be traced back to where it was made.
- **What is made from the entries is derived.** A search, a view of a conversation, a hand-over to another harness and a report of the entries' form are made from the originals, later, and can be thrown away and made again from them. Nothing derived takes the place of an original. REQ-29 sharpens this for the derived tags: the running service makes them again, a derived row that was deleted included, with no command and no restart.

The protections are a second layer, above the requirements:

- **What they are for.** Keeping the entries from leaking, and unreadable to whoever takes them without right.
- **Their level** is that of an ordinary storage service: authentication, TLS, and encryption of the database and of the disk it sits on.
- **How much of it is needed** is set by how the service is placed, and so is whether the hops behind the service's front (from a proxy, to the database) carry TLS; the client never sends an API key in clear off its machine (REQ-17). On one machine or inside a private network, little. Facing the internet, the host, the keys, the transport and the storage are each hardened. The documentation states each placement and what it needs.
- **A protection that breaks a requirement is not chosen**, however strong: one that keeps the database from reading the entries, or that changes an entry, is not a protection of this product but the loss of one of its requirements.

What no design settles:

- **Whether an operator reads what is stored.** The database reads the entries, so whoever runs it can. Whether the operator of a hosted service reads what its customers store is a matter of the operator's word. Whoever does not accept that word hosts the service themself; the source is open for that.

The accepted risk, which the documentation states where the protections are stated:

- **A log may hold a secret** that passed through the session: a token, a password, a key pasted into a prompt or printed by a command. It is kept as written, since the original is not masked.
- **Whoever runs the database, and whoever holds a backup of it, can read the entries**, that secret included.
