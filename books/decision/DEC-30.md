---
id: "01a2865e-c8f8-736e-969f-137dd0773787"
key: "DEC-30"
rejected: ["A handler that counts the rows behind", "A count or a share in the route", "A value for each vault", "The header on every search", "The value in the body of a search", "A client that refuses an answer that is not current", "A route held open by the service until the tags are current", "The value kept in a table", "The long sleep kept during the first round", "A second request of the command after its search", "The value carried by the storage port", "A truth value for whether the tags are current", "The value set only at the end of a pass"]
serves: ["REQ-30"]
title: "`TagsStanding` of the core's application layer has three cases; the task `reconcile::run` is its one writer, through a watch channel, and takes its short sleep until the fill has gone round once; the router reads it by a function `serve` gives it; a search that filters by a tag answers the header `Sesslog-Tags-Standing`, and `GET /v1/tags/standing` answers it with the rules' versions in JSON; `SearchQuery::tag_filters` is the one question about a query; the client keeps the weakest thing its searches by a tag were told, the command prints one line on standard error from it, and `sesslog tags` prints the route's answer and with `--wait` asks again until current or its time runs out"
---
**What is decided.** Where the derived tags stand is one value in the memory of the service, written by the task alone and read by the HTTP handlers through a function. It is told in a header of a search that filters by a tag and by one route, and the client hears both. Nothing in the service acts on it.

**The value.** `sesslog_core::app::TagsStanding`, a sum type of three cases:

- `NotThrough`: the task has not been through everything since the service started.
- `Changing`: a pass of the task found something behind.
- `Current`: the last pass of the task found nothing behind.

What a client was told is `sesslog_core::app::TagsTold`: `Said(TagsStanding)` or `NotSaid`. Its order, weakest first, is `NotSaid`, `Said(NotThrough)`, `Said(Changing)`, `Said(Current)`, and `TagsTold::is_current` is the one test of it.

**The text on the wire.** `sesslog_core::infra::wire` holds, in one place: the header name `TAGS_STANDING`, `sesslog-tags-standing`; the text of each case, `not-through`, `changing`, `current` (`tags_standing_to_text`); and `tags_told(Option<&str>) -> TagsTold`, which reads a header value or its absence. An absent header, a value that is not text and a text that is none of the three are all `NotSaid`: a service older than this says nothing, and a later one may say what this client does not know, and neither is a claim that the tags are current. The JSON of the route uses the same three texts.

**The writer: the task.** `reconcile::run` takes one more argument, a `tokio::sync::watch::Sender<TagsStanding>` made by `serve` with `NotThrough`. The task writes it by these rules and no other code writes it:

- The task is through everything when a pass has ended after the store answered `FillNext::Wrapped` at least once since `run` began. Until then the value stays `NotThrough`, whatever a pass finds.
- Once through, the value becomes `Changing` at the first step of a pass that finds something behind (a fill that placed a row, a page of entries that read one, a list of sessions that is not empty), and `Current` at the end of a pass that found nothing. The pass during which the task becomes through ends as `Changing` or `Current` by what that pass found.
- A step that fails changes nothing: the value stays what it was until a step finds something or a pass ends.

"Found" is the task's own notion of DEC-29, decided by what was found, not by what was written; there is no second definition.

**The first round.** DEC-29 has a pass that found nothing close its connection and take `clean_sleep`. Until the task is through everything, a pass that found nothing keeps its connection and takes `found_sleep` instead, so the first round of the fill takes the time of its windows and not `clean_sleep` between each `fill_windows` of them. After that the sleeps are those of DEC-29. No setting is added: the two sleeps are the values `Pace` already has.

**The reader: the router.** `ServiceOptions` gains `standing`, an `Arc<dyn Fn() -> TagsStanding + Send + Sync>` (the type `StandingOf`), set by `ServiceOptions::with_standing`; `ServiceOptions::new` gives one that answers `NotThrough`, so a router that no task stands behind never says the tags are current. `serve` gives the router a function that reads the receiver of the task's channel. The HTTP module does not know the task or the channel, as it does not know the clock's source, and `arch-lint.toml` keeps `crate::reconcile` out of it.

**The header of a search.** `GET /v1/search` answers `Sesslog-Tags-Standing: <text>` exactly when `SearchQuery::tag_filters` of its query is not `TagFilters::None`. The handler reads the value once, before the store call, and changes nothing else of the answer: a value read as `current` before the rows are read speaks of rows the last pass saw in line, where one read after the call could say `current` of rows read while a pass was still changing them. `Sesslog-Search-Honours` stays as it is, on every answer.

**The question about a query.** `SearchQuery::tag_filters() -> TagFilters`, with `TagFilters::{None, Entry, Session, Both}`, is the one place that says whether a search filters by a tag and by which kind. The service's handler uses it for the header. The client's `needs_honours` uses it in place of its own two tests of emptiness.

**The route.** `GET /v1/tags/standing`, scope `read`, authenticated and rated as every route with a key. It reads no store and writes no audit event. Its answer is JSON, `Cache-Control: no-store`:

```json
{"standing": "current", "rules": {"claude-code": 1, "antigravity-cli": 0, "opencode": 0}}
```

`rules` has one member for each harness of `Source::ALL`, named by `Source::as_str`, whose value is the version of `derive::rules(source)`; the numbers above are an example. There are no counts, no times and no errors in it. It is in `http/tags.rs`.

**The client.**

- `HttpStore` keeps the weakest `TagsTold` among the answers of its searches whose query filters by a tag, from its making on, and `HttpStore::search_tags_told() -> Option<TagsTold>` answers it: `None` when no such search was made. A search stays the storage port's `search` and `search_by_time`; the port does not change. The record is behind a `Mutex`, since a search takes `&self`; the command reads it after its search through `BlockingStore::store`, in `cli/mod.rs`, where the store is known to be an `HttpStore`, and `cli/search.rs` stays generic over the port.
- `HttpStore::tags_standing()` asks the route and answers `TagsReport { standing: TagsTold, rules }`. A `404` is the error that the service is older than this route.
- The command `sesslog search`, after it printed its hits, prints one line on standard error when `search_tags_told()` is `Some` and not current: that the service does not say its derived tags are current, with the text it said or that it said nothing, and that a search by a tag may then miss entries or answer from tags of older rules. The hits and the exit code are unchanged.
- The command `sesslog tags` prints the route's answer as one JSON line and exits `0` whatever the value. With `--wait` it asks again every 5 seconds until the value is current, then prints it and exits `0`; when `--timeout <seconds>` (600 by default, 1 to 86,400) has passed first it prints the last answer and exits `1` with a line on standard error. `1` is the command's one code of failure, so a script tells a time that ran out from a request that failed by the answer printed on standard output, which is there only in the first case. It reads nothing but the route.

**Who decides what.**

| Judgement | Its one entry | The value carried | Used by |
|---|---|---|---|
| Where the derived tags stand | the task `reconcile::run`, through its sender | `TagsStanding` | the router's `standing` function |
| Whether the task is through everything | the task: a pass ended after a `FillNext::Wrapped` | a field of the task | the sender, and the sleep after a pass |
| Whether a pass found something | the task, as in DEC-29 | `Pass` | the sender, the sleep, the log |
| The text of the value, and what an absent header means | `infra::wire`: `tags_standing_to_text`, `tags_told` | text, `TagsTold` | the header, the route's JSON, the client |
| Whether what was told is current | `TagsTold::is_current` | a truth value at the place of use | the warning of `sesslog search`, the wait of `sesslog tags` |
| Whether a search filters by a tag, and by which kind | `SearchQuery::tag_filters` | `TagFilters` | the handler of the search, the client's `needs_honours` and its record of what was told |
| A harness's current rules version | `derive::rules(source)`, as in DEC-28 | `Rules` | the route |

**The layers.** The core gains `TagsStanding`, `TagsTold`, `TagFilters` and `SearchQuery::tag_filters` in `app`, and the header name and the two functions in `infra::wire`; the storage port does not change. The server changes in `reconcile.rs` (the sender, through, the sleep of the first round), `http` (the option, the header, the route in `http/tags.rs`) and `main.rs` (the channel). The umbrella crate changes in `client` and `cli` (a module `cli/tags.rs`). The PostgreSQL store does not change, and no migration is added.

**What it changes of approved decisions.** DEC-11: the routes include `GET /v1/tags/standing` (`read`), and the search route answers the header `Sesslog-Tags-Standing` when its query filters by a tag. DEC-29: `reconcile::run` takes the sender of the standing; until the task is through everything a pass that found nothing keeps its connection and takes `found_sleep`, not `clean_sleep`. REQ-29: the task sleeps for minutes after a pass that found none only once it has been through everything.

**Known limits.**

- The value is the task's since this process started. After a binary whose rules were only rolled back, rows of the newer rules stay, in no class, and `current` does not speak of them.
- It is one value for the service, not for a vault: a key of one vault learns that tags somewhere in the service are not current.
- A task stuck at a step that fails every time keeps the value it had: `not-through` when it was stuck before it was through, and otherwise `changing` or `current` as the pass had found something before that step or not. The log of the task, not this value, says that it is stuck.
- Between a batch that leaves a session behind and the step of the next pass that finds it, the value may still say `current`.
- `current` says that the last pass found nothing, and a pass looks for entries without a derived row in `fill_windows` windows only. An entry that lost its derived row after the task went round (the owner deleted it, or an image from before the tags wrote the entry) is in no tag filter until the fill comes round to it, at most one round at the pace of the long sleep (DEC-29), and the value says `current` meanwhile.
- A binary of lower rules that still writes during the overlap of a deploy gives no notice (DEC-29); what it wrote is found by the next pass, at most `clean_sleep` later, and the value says `current` until then.
- `sesslog tags --wait` is requests a few seconds apart. Whether they keep a host up that is stopped when no request is open is the platform's proxy's to decide.

A handler that counts the rows behind was rejected: it is a statement on the shared pool for every search by a tag, and a second owner of what the task decides. A count or a share in the route was rejected: the same statement, and REQ-30 asks for the value alone. A value for each vault was rejected: the task works across vaults by classes, and a value per vault would need the count per vault. The header on every search was rejected: a search with no tag filter reads no tag. The value in the body of a search was rejected: the body is the stream format. A client that refuses an answer that is not current was rejected: the entries it returns are right, and a refusal would make a search by a tag fail for as long as the task works. A route held open until the tags are current was rejected: a request that outlives the time of a request, for what a client asking again does. The value kept in a table was rejected: it is about this process, and REQ-28 adds no table the rows can do without. The long sleep kept during the first round was rejected: on a store of about 850,000 entries the round takes eleven passes, close to an hour by the defaults, and a host stopped when idle would start it again each time (F-30). A second request of the command after its search was rejected: the answer of the search is where the value belongs to that search. The value carried by the storage port was rejected: the port is the core's and has no header. A truth value for whether the tags are current was rejected: "not yet through" and "changing" are different things to wait for. The value set only at the end of a pass was rejected: a pass stuck after it found something would go on saying `current`.
