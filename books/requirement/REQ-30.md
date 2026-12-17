---
id: "01a2865e-c83f-7785-b9c1-977b809101d9"
key: "REQ-30"
grounds: ["F-28", "F-30"]
title: "Where the derived tags stand is one value the task alone decides and keeps in memory: not yet through everything since the service started, changing, or current; a search filtered by a tag carries it in a header, one route answers it with the rules' versions, the client warns on a search by a tag that is not told the tags are current and has a command that prints it and can wait; no handler asks the database for it and nothing reads tags differently because of it; and the first round after a start ends soon"
---
This is how far the derived tags are and how that is shown, which REQ-28 and REQ-29 left to a later decision (F-28, F-30). It keeps what they keep: nothing takes a derivation to be complete, every read is right about what it returns, and the task never marks as done what it did not do.

- **One value, decided by the task alone.** Where the derived tags stand is one of three: the task has not been through everything since the service started; a pass of it found something behind; its last pass found nothing behind. The task decides it and no other code does. Until it has been through everything it says so, whatever a pass finds; after that it says "changing" as soon as a pass finds something, and "current" only at the end of a pass that found nothing.
- **In memory, read by the handlers.** The value is kept in the memory of the process. A handler reads it from there; no handler asks the database for it, and it is not stored.
- **Nothing reads tags differently because of it.** The value is told, never acted on by the service: a search answers the same entries whatever it is.
- **A search filtered by a tag says it.** The answer of a search that filters by a tag, of the entry or of its session, carries the value in a header. A search with no such filter carries none.
- **The client warns.** When a search filtered by a tag and the answer does not say the tags are current, or says nothing (a service older than this), the client's command prints one line on standard error. The results and the exit code are unchanged.
- **One route.** A route for a key that may read answers the value and the version of the rules the binary holds for each harness, and nothing else: no counts, no times, no errors.
- **One command, which can wait.** A command of the client prints what the route answers. With a flag it asks again every few seconds until the tags are current or a time runs out. It is a way to wait; it brings nothing in line.
- **One place for the question about a query.** Whether a search filters by a tag, and by which kind, is asked of the query in one place, which the service's handler and the client both use.
- **One place for the form on the wire.** The value is defined in the application layer of the core, and its text on the wire in one place, together with what an absent header means.
- **The first round ends soon.** After a start the task goes through everything without its long sleeps in between, so that "not yet through everything" lasts as long as the work does, not as long as the sleeps.

Known limits, stated and not solved here:

- After a binary whose rules were only rolled back, rows made by the newer rules stay, and the value does not speak of them.
- The value is one for the whole service: it tells a key of one vault that tags somewhere in the service are not current.
- Whether asking again keeps a host up that is stopped when no request is open depends on the platform's proxy, and is not promised.
- A step that fails every time keeps the value where it was when the step first failed.
- "Current" is what the last pass found. What comes to be behind without a notice to the task (an entry that lost its derived row after the task went round, a write of a binary of lower rules during a deploy) is said only once a pass finds it.

Not required here: a count of what is left or a share done; passing over what cannot be derived (issue #99).
