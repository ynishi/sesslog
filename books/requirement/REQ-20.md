---
id: "01a26e5b-4417-7728-95c8-a95eeaa539d2"
key: "REQ-20"
grounds: ["F-20"]
title: "A collector of Antigravity CLI that sends every complete line of each conversation's full transcript as one entry in the slot of its step, a changed step again in the same slot, with the parent read read-only from the summaries database and never in the way of the transcript, over the frame of DEC-18"
---
`sesslog collect` reads the full transcript of each Antigravity CLI conversation and sends each line as one entry, over the frame the collectors share (REQ-18, DEC-18).

- **Each line is one entry**: the raw bytes are the line without its newline; the session is the conversation's directory name; the stream is `transcript_full`; the slot is `step:<step index>` and the sequence the step index; the event time is the line's creation time; the parent session, when the summaries database names one, is the entry's parent session.
- **The truncated transcript is not collected**: it is a lossy copy of the full one.
- **A step whose line changed** is sent again as a new entry in the same slot. Both stay, and the later one is the slot's latest revision.
- **The summaries database** is opened read-only, and a failure to read it does not stop the transcript from being collected; it is reported.
- **The rules of the Claude Code collector** hold for parsing, batching, repeated runs, configuration and files being written: a line is never changed, parsing is for the entry's fields; batches are the frame's; collecting again stores nothing new; the harness's directory is configuration with the harness's default as the default, decided in one place from values the command's one reader of the environment gives; a file being written is read to its last complete line.
- **Only a module and a variant are added** to the frame: the sending (build the entry, batch, send, count, report) is the frame's and does not change.
- **Output and exits** as DEC-18: what is found and not sent makes the run exit 1; what is only reported does not change the exit.
- **Documentation.** The crate doc's "Command line" has the command with an example, the fields an entry gets, the output and the exits; the Security section what is read; the Limitations what is not done. What was confirmed of the harness's files, and against which version, is said, and what is not confirmed is said as such. A step index that the harness uses again for another step is said to be, with what a reader of the latest revision then does not see.
- **Tests** on hand-written fixtures: a transcript, a step that changes from running to done between two runs (two entries, one slot), a conversation with a parent, and a missing summaries database. No real session log or real database is a fixture or an example, and none is read to copy its shape. No test checks log output, depends on another test, on a variable or home directory of the machine, or on a fixed port.
