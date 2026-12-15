---
id: "01a269ed-bbbe-76e7-9988-9d8ea52bc17e"
key: "REQ-7"
grounds: ["F-7"]
title: "One streaming format carries entries in a request, a response and an export, exactly and refusing a cut"
---
`sesslog-core` reads and writes one format, `sesslog-stream-v1`, for a batch write, a scan's answer and an export file. It needs no key, so the server reads and writes it with the core alone.

- JSON Lines: UTF-8, every line ended by `\n`, no byte order mark, no blank line. One JSON object a line.
- The first line is a header: `{"sesslog_stream":1,"vault_id":"<uuid>"}`. The number is the version of the format, apart from the crate version; a reader refuses a version it does not know.
- The last line is a footer: `{"sesslog_stream_end":1,"count":<records>}`. Input with no footer, or with a count that does not match the records read, is refused as cut short.
- A record line carries every field of the entry in plain form. The raw is a JSON string when its bytes are valid UTF-8, and base64url in a field of its own otherwise, exactly one of the two. The entry identifier is base64url without padding (RFC 4648, section 5); the decoder refuses padding and non-canonical encodings, and a field of the wrong length, and the reader computes the identifier again from the entry and refuses a record that disagrees. Times are RFC 3339 in UTC, carried exactly to the microsecond over the whole range of the domain's timestamp. The sequence is a JSON integer. A missing value is `null`.
- `ingest_seq` and `ingested_at` are written on output and ignored on input.
- Records are written in the order given and read in file order, so an export written in ingest order and an import that stores in file order keep the order of the revisions of a slot.

The constraints:

- Reading and writing are streaming: neither the input nor the output is held whole in memory. The format has one limit on the length of a line, which the writer keeps and the reader checks without reading a longer line whole, so a stream the writer accepts is one the reader accepts.
- The end of a stream is a distinct answer: a reader tells a stream that ended whole from one that was cut or failed.
- The domain stays free of serde: the written form is a set of DTOs and mappers at the boundary.
- The size of a line holding an entry of tens of megabytes is measured, reading and writing, and recorded in the module doc.
