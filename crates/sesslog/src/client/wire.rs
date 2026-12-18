//! The JSON bodies of the service as the client reads them, and the mappers to
//! the domain: the error body, the outcome of a batch and the session list.
//!
//! The stream format carries entries and nothing else; what is not an entry
//! is JSON. The serde types here are private to the client and are how an
//! answer is read, nothing more. The domain derives no serde, and a binary
//! value or a time is read with the stream format's one text, never a second
//! form. A session of the list is `source`, `session`, `host`, `profile` (text
//! or `null`), the times, the counts, `last_ingest_seq` and `tags` (each name
//! with an array of its values; absent is none).
//!
//! # Flow
//!
//! ```text
//! error body   ──> ErrorBodyIn ──> ApiCode          (an unreadable body is ApiCode::Other)
//! batch answer ──> PutsIn ──> stored(&ids) ──> Vec<(EntryId, IngestSeq)>
//!                                  │ not one result per entry sent, in order,
//!                                  │ or a result the batch cannot have
//!                                  ▼ ClientError::Answer
//! session list ──> SessionsIn ──> SessionListPage     (a field of the wrong form is ClientError::Answer)
//! standing of the tags ──> TagsIn ──> TagsReport      (the text by wire::tags_told: one it does not
//!                                                      know is NotSaid; a body of another form is ClientError::Answer)
//! ```
//!
//! # Invariants
//!
//! - A JSON answer that does not match what was asked is
//!   [`ClientError::Answer`], never a guess: the outcome of a batch is checked
//!   against the entries sent before it reaches `PutPlan`.
//! - An error body is read for its code alone. Its message is not shown: the
//!   client has its own text for each code.
//! - Unknown keys are ignored, so a service that adds a key still answers.
//!
//! # Errors
//!
//! Every refusal is [`ClientError::Answer`], with a message naming the field.

use std::collections::BTreeMap;

use serde::Deserialize;
use sesslog_core::domain::{
    EntryId, Host, IngestSeq, Profile, SessionId, Source, TagName, TagValue, Tags, Timestamp,
};
use sesslog_core::infra::stream::{binary_from_text, time_from_text};
use sesslog_core::infra::wire::tags_told;

use super::error::{ApiCode, ClientError};
use super::{SessionHead, SessionListCursor, SessionListPage, TagsReport};

/// The error body: `{"error": code, "message": text}`.
#[derive(Deserialize)]
struct ErrorBodyIn {
    error: String,
}

/// The code of an error answer's body; [`ApiCode::Other`] when the body is not
/// the service's error body.
pub(super) fn error_code(body: &[u8]) -> ApiCode {
    serde_json::from_slice::<ErrorBodyIn>(body)
        .map_or(ApiCode::Other, |body| ApiCode::from_name(&body.error))
}

/// One result of a batch's outcome.
#[derive(Deserialize)]
struct PutIn {
    entry_id: String,
    result: String,
    ingest_seq: Option<i64>,
}

/// The outcome of a batch: one result per entry, in batch order.
#[derive(Deserialize)]
struct PutsIn {
    puts: Vec<PutIn>,
}

fn answer(message: impl Into<String>) -> ClientError {
    ClientError::Answer(message.into())
}

/// The entries a batch answer says were stored now, with the ingest sequence
/// each was given, after checking that the answer has one result for each entry
/// sent, in the order sent, and no result a batch of distinct entries cannot
/// have.
pub(super) fn stored_in(
    body: &[u8],
    sent: &[EntryId],
) -> Result<Vec<(EntryId, IngestSeq)>, ClientError> {
    let parsed: PutsIn = serde_json::from_slice(body)
        .map_err(|_| answer("the outcome of the batch is not JSON of the API"))?;
    if parsed.puts.len() != sent.len() {
        return Err(answer(format!(
            "the outcome has {} results for {} entries sent",
            parsed.puts.len(),
            sent.len()
        )));
    }
    let mut stored = Vec::new();
    for (put, expected) in parsed.puts.iter().zip(sent) {
        let bytes = binary_from_text(&put.entry_id)
            .map_err(|_| answer("an entry identifier of the outcome is not valid"))?;
        let id = EntryId::try_from(bytes.as_slice())
            .map_err(|_| answer("an entry identifier of the outcome is not valid"))?;
        if id != *expected {
            return Err(answer("the outcome is not in the order of the batch"));
        }
        match (put.result.as_str(), put.ingest_seq) {
            ("stored", Some(seq)) => {
                let seq = IngestSeq::new(seq)
                    .map_err(|_| answer("an ingest sequence of the outcome is not valid"))?;
                stored.push((id, seq));
            }
            ("already_stored", None) => {}
            _ => {
                return Err(answer(
                    "a result of the outcome is not one the batch can have",
                ));
            }
        }
    }
    Ok(stored)
}

/// One session of the list.
#[derive(Deserialize)]
struct SessionHeadIn {
    source: String,
    session: String,
    host: String,
    profile: Option<String>,
    first_event_time: Option<String>,
    last_event_time: Option<String>,
    first_ingested_at: String,
    last_ingested_at: String,
    entry_count: u64,
    raw_bytes_total: u64,
    last_ingest_seq: i64,
    /// The tags, each name with its values; a service that sends none gives
    /// none.
    #[serde(default)]
    tags: BTreeMap<String, Vec<String>>,
    /// How many values were not shown; absent is none.
    #[serde(default)]
    tags_omitted: u64,
}

/// The session list: the sessions of a page and the cursor of the next.
#[derive(Deserialize)]
struct SessionsIn {
    sessions: Vec<SessionHeadIn>,
    next_cursor: Option<String>,
}

fn time(field: &'static str, text: &str) -> Result<Timestamp, ClientError> {
    time_from_text(text)
        .map_err(|_| answer(format!("{field} of a session is not a time of the format")))
}

fn optional_time(
    field: &'static str,
    text: Option<&str>,
) -> Result<Option<Timestamp>, ClientError> {
    text.map(|text| time(field, text)).transpose()
}

fn head_of(body: SessionHeadIn) -> Result<SessionHead, ClientError> {
    let source = body
        .source
        .parse::<Source>()
        .map_err(|_| answer("source of a session is not a known source"))?;
    let session = SessionId::new(body.session)
        .map_err(|_| answer("session of a session is not a valid session"))?;
    let host = Host::new(body.host).map_err(|_| answer("host of a session is not a valid host"))?;
    let profile = body
        .profile
        .map(Profile::new)
        .transpose()
        .map_err(|_| answer("profile of a session is not a valid profile"))?;
    let last_ingest_seq = IngestSeq::new(body.last_ingest_seq)
        .map_err(|_| answer("last_ingest_seq of a session is not valid"))?;
    let mut tags = Tags::new();
    for (name, values) in body.tags {
        let name =
            TagName::new(name).map_err(|_| answer("a tag name of a session is not valid"))?;
        for value in values {
            let value = TagValue::new(value)
                .map_err(|_| answer("a tag value of a session is not valid"))?;
            tags.insert(name.clone(), value);
        }
    }
    Ok(SessionHead {
        source,
        session,
        host,
        profile,
        first_event_time: optional_time("first_event_time", body.first_event_time.as_deref())?,
        last_event_time: optional_time("last_event_time", body.last_event_time.as_deref())?,
        first_ingested_at: time("first_ingested_at", &body.first_ingested_at)?,
        last_ingested_at: time("last_ingested_at", &body.last_ingested_at)?,
        entry_count: body.entry_count,
        raw_bytes_total: body.raw_bytes_total,
        last_ingest_seq,
        tags,
        tags_omitted: body.tags_omitted,
    })
}

/// The page of the session list an answer holds.
pub(super) fn sessions_in(body: &[u8]) -> Result<SessionListPage, ClientError> {
    let parsed: SessionsIn = serde_json::from_slice(body)
        .map_err(|_| answer("the session list is not JSON of the API"))?;
    let heads = parsed
        .sessions
        .into_iter()
        .map(head_of)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SessionListPage {
        heads,
        next: parsed.next_cursor.map(SessionListCursor::new),
    })
}

/// The answer of the route of where the derived tags stand: `standing` (a text)
/// and `rules` (a version for each harness).
#[derive(Deserialize)]
struct TagsIn {
    standing: String,
    rules: BTreeMap<String, u16>,
}

/// The report an answer of the route holds. The standing is read by the one
/// function of the wire (`tags_told`), so a text this client does not know is
/// `NotSaid`; a body that is not the route's is [`ClientError::Answer`].
pub(super) fn tags_report_in(body: &[u8]) -> Result<TagsReport, ClientError> {
    let parsed: TagsIn = serde_json::from_slice(body)
        .map_err(|_| answer("the answer of the standing of the tags is not JSON of the API"))?;
    Ok(TagsReport {
        standing: tags_told(Some(&parsed.standing)),
        rules: parsed.rules,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sesslog_core::infra::stream::{binary_to_text, time_to_text};

    use super::*;

    fn id(n: u8) -> EntryId {
        EntryId::from_array([n; EntryId::LEN])
    }

    fn text_of(id: EntryId) -> String {
        binary_to_text(id.as_array())
    }

    fn body(value: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    #[test]
    fn a_known_code_and_an_unknown_one_are_read_from_the_error_body() {
        let known = body(&json!({"error": "rate_limited", "message": "slow down"}));
        assert_eq!(error_code(&known), ApiCode::RateLimited);
        let unknown = body(&json!({"error": "from_the_future", "message": "x"}));
        assert_eq!(error_code(&unknown), ApiCode::Other);
        assert_eq!(error_code(b"<html>bad gateway</html>"), ApiCode::Other);
        assert_eq!(error_code(b""), ApiCode::Other);
        assert_eq!(error_code(&body(&json!({"error": 7}))), ApiCode::Other);
    }

    #[test]
    fn the_outcome_of_a_batch_gives_the_entries_stored_now() {
        let sent = [id(1), id(2), id(3)];
        let answer = body(&json!({"puts": [
            {"entry_id": text_of(id(1)), "result": "stored", "ingest_seq": 7},
            {"entry_id": text_of(id(2)), "result": "already_stored"},
            {"entry_id": text_of(id(3)), "result": "stored", "ingest_seq": 8},
        ]}));
        let stored = stored_in(&answer, &sent).unwrap();
        assert_eq!(
            stored,
            vec![
                (id(1), IngestSeq::new(7).unwrap()),
                (id(3), IngestSeq::new(8).unwrap())
            ]
        );
        assert!(
            stored_in(&body(&json!({"puts": []})), &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_outcome_that_does_not_match_the_batch_is_refused() {
        let sent = [id(1), id(2)];
        let stored_1 = json!({"entry_id": text_of(id(1)), "result": "stored", "ingest_seq": 7});
        let stored_2 = json!({"entry_id": text_of(id(2)), "result": "stored", "ingest_seq": 8});
        let cases = [
            ("too few", json!({"puts": [stored_1.clone()]})),
            (
                "too many",
                json!({"puts": [stored_1.clone(), stored_2.clone(), stored_2.clone()]}),
            ),
            (
                "another order",
                json!({"puts": [stored_2.clone(), stored_1.clone()]}),
            ),
            (
                "no sequence",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "stored"}]}),
            ),
            (
                "a sequence below one",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "stored", "ingest_seq": 0}]}),
            ),
            (
                "a repeat in the batch",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "repeated_in_batch"}]}),
            ),
            (
                "an unknown result",
                json!({"puts": [stored_1.clone(), {"entry_id": text_of(id(2)), "result": "lost"}]}),
            ),
            (
                "an identifier that is not valid",
                json!({"puts": [stored_1.clone(), {"entry_id": "!", "result": "already_stored"}]}),
            ),
            ("not the API's shape", json!({"stored": 2})),
        ];
        for (name, answer) in cases {
            let error = stored_in(&body(&answer), &sent).unwrap_err();
            assert!(matches!(error, ClientError::Answer(_)), "{name}: {error:?}");
        }
        assert!(matches!(
            stored_in(b"not json", &sent),
            Err(ClientError::Answer(_))
        ));
    }

    fn head(
        overrides: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> serde_json::Value {
        let mut object = serde_json::Map::new();
        let time = time_to_text(Timestamp::from_unix_micros(1_700_000_000_000_001).unwrap());
        object.insert("source".into(), json!("claude-code"));
        object.insert("session".into(), json!("ses-1"));
        object.insert("host".into(), json!("host-a"));
        object.insert("profile".into(), json!(null));
        object.insert("first_event_time".into(), json!(time));
        object.insert("last_event_time".into(), json!(null));
        object.insert("first_ingested_at".into(), json!(time));
        object.insert("last_ingested_at".into(), json!(time));
        object.insert("entry_count".into(), json!(3));
        object.insert("raw_bytes_total".into(), json!(4096));
        object.insert("last_ingest_seq".into(), json!(9));
        overrides(&mut object);
        serde_json::Value::Object(object)
    }

    #[test]
    fn a_session_head_is_read_into_the_domain_types() {
        let answer = body(&json!({"sessions": [head(|_| {})], "next_cursor": "abc"}));
        let page = sessions_in(&answer).unwrap();
        assert_eq!(page.heads.len(), 1);
        let head = &page.heads[0];
        assert_eq!(head.source, Source::ClaudeCode);
        assert_eq!(head.session.as_str(), "ses-1");
        assert_eq!(head.host.as_str(), "host-a");
        assert_eq!(head.profile, None);
        assert_eq!(
            head.first_event_time,
            Some(Timestamp::from_unix_micros(1_700_000_000_000_001).unwrap())
        );
        assert_eq!(head.last_event_time, None);
        assert_eq!(head.entry_count, 3);
        assert_eq!(head.raw_bytes_total, 4096);
        assert_eq!(head.last_ingest_seq, IngestSeq::new(9).unwrap());
        assert_eq!(
            page.next.as_ref().map(SessionListCursor::as_str),
            Some("abc")
        );

        let last = body(&json!({"sessions": [], "next_cursor": null}));
        let page = sessions_in(&last).unwrap();
        assert!(page.heads.is_empty() && page.next.is_none());
    }

    #[test]
    fn the_tags_of_a_session_are_read_and_a_bad_one_is_refused() {
        let tagged = head(|object| {
            object.insert(
                "tags".into(),
                json!({"title": ["Fix the parser"], "path": ["/a", "/b"]}),
            );
            object.insert("tags_omitted".into(), json!(5));
        });
        let answer = body(&json!({"sessions": [tagged], "next_cursor": null}));
        let page = sessions_in(&answer).unwrap();
        assert_eq!(page.heads[0].tags_omitted, 5);
        let pairs: Vec<String> = page.heads[0]
            .tags
            .pairs()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(pairs, ["path=/a", "path=/b", "title=Fix the parser"]);
        // A head without tags, as an older service sends it, has none.
        let untagged = body(&json!({"sessions": [head(|_| {})], "next_cursor": null}));
        assert!(sessions_in(&untagged).unwrap().heads[0].tags.is_empty());
        for bad in [
            json!({"Bad": ["x"]}),
            json!({"title": [""]}),
            json!({"title": "x"}),
            json!(["title"]),
        ] {
            let session = head(|object| {
                object.insert("tags".into(), bad.clone());
            });
            let answer = body(&json!({"sessions": [session], "next_cursor": null}));
            assert!(
                matches!(sessions_in(&answer), Err(ClientError::Answer(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_session_field_of_the_wrong_form_is_refused() {
        let edits: [(&str, serde_json::Value); 8] = [
            ("source", json!("not-a-harness")),
            ("session", json!("")),
            ("host", json!("")),
            ("profile", json!("a\u{0}b")),
            ("first_ingested_at", json!("2023-11-14")),
            ("last_ingest_seq", json!(0)),
            ("entry_count", json!(-1)),
            ("first_event_time", json!(5)),
        ];
        for (field, value) in edits {
            let session = head(|object| {
                object.insert(field.to_owned(), value.clone());
            });
            let answer = body(&json!({"sessions": [session], "next_cursor": null}));
            assert!(
                matches!(sessions_in(&answer), Err(ClientError::Answer(_))),
                "{field}"
            );
        }
        assert!(matches!(sessions_in(b"[]"), Err(ClientError::Answer(_))));
    }

    #[test]
    fn the_answer_of_the_standing_route_is_read_and_a_text_not_known_says_nothing() {
        use sesslog_core::app::{TagsStanding, TagsTold};
        let rules = json!({"claude-code": 1, "antigravity-cli": 0, "opencode": 0});
        for (text, told) in [
            ("not-through", TagsTold::Said(TagsStanding::NotThrough)),
            ("changing", TagsTold::Said(TagsStanding::Changing)),
            ("current", TagsTold::Said(TagsStanding::Current)),
            ("paused", TagsTold::NotSaid),
        ] {
            let report = tags_report_in(&body(&json!({"standing": text, "rules": rules}))).unwrap();
            assert_eq!(report.standing, told, "{text}");
            assert_eq!(report.rules.get("claude-code"), Some(&1));
            assert_eq!(report.rules.get("opencode"), Some(&0));
            assert_eq!(report.rules.len(), 3);
        }
        for bad in [
            json!({"standing": "current"}),
            json!({"rules": {}}),
            json!({"standing": 1, "rules": {}}),
            json!({"standing": "current", "rules": {"claude-code": -1}}),
            json!([]),
        ] {
            assert!(
                matches!(tags_report_in(&body(&bad)), Err(ClientError::Answer(_))),
                "{bad}"
            );
        }
        assert!(matches!(
            tags_report_in(b"nope"),
            Err(ClientError::Answer(_))
        ));
    }
}
