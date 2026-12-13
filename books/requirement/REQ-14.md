---
id: "01a26d21-1aaa-7415-9f27-464fc728affe"
key: "REQ-14"
grounds: ["F-14"]
title: "The service ends a request that is too slow, bounds the memory of the bodies it holds at once, and limits the rate of each key, within one process"
---
`sesslog-server` bounds how long a request may take, the memory its request bodies hold at once, and how often one key may call, within one process and with no second service.

- **Time.** A connection that does not send its request head in time is closed. A request whose body does not arrive in time is ended with `408`, and a request that is not answered in time is ended with an answer that says so. Each limit has a default.
- **Bodies held at once.** The memory the request bodies being collected and decoded may hold at once has a stated ceiling. A request that would pass it is refused at once with a status and a time to retry, never queued without end. One body of the largest size the service accepts always fits under the ceiling. The ceiling counts a batch for as long as the service holds it, also after its request was answered, and the crate doc says what it counts and what it leaves out.
- **Rate.** Each key has a rate. A request over it is refused with `429` and `Retry-After`, before its body is read and without writing the key's last use. The memory the rate needs is bounded.
- **A batch whole or not at all.** No limit stores part of a batch: a batch a limit ends is stored whole or not at all, and the answer says whether a resend is safe.
- **Answers.** Every refusal of a limit has its own status and code, with the error body the service gives every failure and no part of the request in it.
- **Configuration.** Each limit is a setting of the binary with a flag and an environment variable. The settings are checked together when `serve` starts, and a value that cannot work is refused with the setting named. A limit is turned off only by an explicit value, never by a default or a zero.
- **Documentation.** The crate doc of the server states each limit, its default, how it is configured and what it does not cover.
- **Tests.** Tests show a request too slow to send its head, one too slow to send its body, one too slow to be answered (and its batch stored whole), more bodies at once than the ceiling, and a key over its rate, without a database and without waiting the real time.
