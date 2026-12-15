---
id: "01a26e4f-6326-7187-95df-3ba48ac50b21"
key: "REQ-18"
grounds: ["F-18"]
title: "A collector of Claude Code that sends every complete line as one entry, unparsed and unchanged, placed by its file and line, in batches cut by count and size, idempotent over repeated runs, over a frame the other collectors share"
---
`sesslog collect` reads Claude Code's transcripts and sends each line as one entry, and its shape is the one the other collectors take.

- **Each line is one entry**: the raw bytes are the line without its newline; the session is the transcript's file name (for a subagent, the name of the session it belongs to), so a line with no session identifier is still placed; the stream is `main` or `subagent:<agent id>`; the slot is `line:<n>` and the sequence `n`, the 0-based line number; the event time is the line's timestamp when it has one, and none otherwise.
- **Lines are not judged.** A line is never parsed to decide whether to send it, and never changed. Parsing is for the entry's optional fields only, and a line that does not parse is still sent. The line number is part of the identifier: two identical lines in one file are two entries.
- **Batches** are cut by count and by encoded size. A line too large for a batch is sent alone.
- **Repeated runs.** Collecting again sends nothing new and changes nothing: the store skips what it holds.
- **Files being written** are read up to their last complete line.
- **Configuration.** The log directory is configuration, with the harness's default as the default, decided in one place, from values the command's one reader of the environment gives.
- **The shape for the other collectors.** What a collector does (find a harness's records and say where each sits) is apart from what every collector shares (build the entry, batch, send, count, report), so the collectors of #12 and #13 add a reader of their harness and nothing of the sending.
- **Output and exits**: a summary for a program on standard output, messages on standard error, and the exits success, failure and usage error; a run that could not send every entry it found says so and does not exit 0.
- **Documentation.** The crate doc's "Command line" has the command with an example, the fields an entry gets, the directory's order, the output and the exits; the Security section the variables read; the Limitations what is not done.
- **Tests** on hand-written fixtures: a main file and a subagent file, a line with no timestamp, two identical lines, a line over the batch size, a file whose last line is incomplete, and a second run that stores nothing. No real session log is a fixture or an example, and none is read to copy its shape. No test checks log output, depends on another test, on a variable or home directory of the machine, or on a fixed port.
