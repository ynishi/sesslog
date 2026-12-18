//! The HTTP routes, each with each kind of key, over a fake backend and without
//! a database.
//!
//! The router of `sesslog_server::http` is driven with `tower`'s `oneshot`, so
//! no socket is opened, over the backend of `tests/fake/mod.rs`: the in-memory
//! store of the core, a list of keys that records every use it is told of, and a
//! clock the tests move. What the tests show is listed in the verification V-11
//! of the books: each route answers each scope as the route table says; a
//! revoked or expired key is refused everywhere and at once; the last use is
//! recorded off the request's path and never fails it; the limits of a body are
//! enforced while it arrives; a cursor of another scan is refused; a page over
//! the budget is cut and goes on; a bad stream is answered without its text; and
//! an admin key reaches only its own vault.

mod fake;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Method, StatusCode, header};
use sesslog_core::app::{EntryIdSet, QUESTION_MAX_IDS, Store, TagsStanding};
use sesslog_core::domain::{EntryId, IngestSeq, SearchCursor, Source};
use sesslog_core::infra::derive;
use sesslog_core::infra::held::{HELD_BODY_LIMIT, question_body};
use sesslog_core::infra::stream::{
    MAX_SINGLE_RECORD_STREAM_LEN, SINGLE_RECORD_FOOTER_LEN, binary_from_text, binary_to_text,
    time_to_text,
};
use sesslog_core::infra::wire::{
    SEARCH_HONOURS, SEARCH_HONOURS_VALUE, TAGS_STANDING, search_cursor_from_text,
    search_cursor_to_text, time_cursor_from_text,
};
use sesslog_server::auth::{Scope, Token, TokenEnv};
use sesslog_server::http::{BATCH_LIMIT, RESPONSE_BUDGET};

use fake::{
    Answer, Counted, Fake, Issued, OTHER_VAULT, START, Spec, VAULT, at, get, ids_of, post_batch,
    post_json, request, send, stream_of,
};

/// A router over a fake that holds the entry 1 of the vault, and a key that
/// may be revoked without harm to the others.
struct Setup {
    fake: Fake,
    app: Router,
    victim: Issued,
}

async fn setup() -> Setup {
    let fake = Fake::new();
    fake.put_batch(VAULT, vec![Spec::new(1).entry()])
        .await
        .expect("an entry");
    let victim = fake.add_key(VAULT, &[Scope::Ingest]);
    let app = fake.router();
    Setup { fake, app, victim }
}

/// The text of a token that no key has.
fn unknown_token() -> String {
    Token::generate(&TokenEnv::default(), [0x99; 32]).expose()
}

/// The path of the session scan of the session of this number: its text,
/// `session-N`, is plain.
fn session_path(source: &str, session: u8) -> String {
    format!(
        "/v1/sessions/{source}/{}/entries",
        Spec::session_text(session)
    )
}

fn id_text(spec: Spec) -> String {
    binary_to_text(spec.id().as_array())
}

// ---- The route table ----

/// The routes the scopes are checked on.
#[derive(Debug, Clone, Copy)]
enum Route {
    Batch,
    Held,
    GetEntry,
    Range,
    Search,
    Sessions,
    SessionScan,
    TagsStanding,
    IssueKey,
    ListKeys,
    RevokeKey,
    AuditEvents,
}

const ROUTES: [Route; 12] = [
    Route::Batch,
    Route::Held,
    Route::GetEntry,
    Route::Range,
    Route::Search,
    Route::Sessions,
    Route::SessionScan,
    Route::TagsStanding,
    Route::IssueKey,
    Route::ListKeys,
    Route::RevokeKey,
    Route::AuditEvents,
];

impl Route {
    /// The scope the route needs, and the status it answers with.
    fn needs(self) -> (Scope, StatusCode) {
        match self {
            Self::Batch | Self::Held => (Scope::Ingest, StatusCode::OK),
            Self::GetEntry
            | Self::Range
            | Self::Search
            | Self::Sessions
            | Self::SessionScan
            | Self::TagsStanding => (Scope::Read, StatusCode::OK),
            Self::IssueKey => (Scope::Admin, StatusCode::CREATED),
            Self::ListKeys | Self::RevokeKey | Self::AuditEvents => (Scope::Admin, StatusCode::OK),
        }
    }
}

async fn call(setup: &Setup, route: Route, token: Option<&str>) -> Answer {
    let app = &setup.app;
    match route {
        Route::Batch => post_batch(app, token, stream_of(VAULT, &[Spec::new(2).entry()])).await,
        Route::Held => post_json(app, HELD, token, &question(VAULT, &[Spec::new(1).id()])).await,
        Route::GetEntry => {
            get(
                app,
                &format!("/v1/entries/{}", id_text(Spec::new(1))),
                token,
            )
            .await
        }
        Route::Range => get(app, "/v1/entries", token).await,
        Route::Search => get(app, "/v1/search?q=tag", token).await,
        Route::Sessions => get(app, "/v1/sessions", token).await,
        Route::SessionScan => get(app, &session_path("claude-code", 1), token).await,
        Route::TagsStanding => get(app, "/v1/tags/standing", token).await,
        Route::IssueKey => {
            post_json(
                app,
                "/v1/keys",
                token,
                r#"{"label": "new", "scopes": ["read"]}"#,
            )
            .await
        }
        Route::ListKeys => get(app, "/v1/keys", token).await,
        Route::AuditEvents => get(app, "/v1/audit-events", token).await,
        Route::RevokeKey => {
            let uri = format!("/v1/keys/{}/revoke", setup.victim.key_id);
            let request = request(Method::POST, &uri, token)
                .body(Body::empty())
                .expect("a request");
            send(app, request).await
        }
    }
}

#[tokio::test]
async fn every_route_answers_each_scope_as_its_table_says() {
    let setup = setup().await;
    let kinds: [(&str, &[Scope]); 4] = [
        ("ingest", &[Scope::Ingest]),
        ("read", &[Scope::Read]),
        ("admin", &[Scope::Admin]),
        ("ingest and read", &[Scope::Ingest, Scope::Read]),
    ];
    let keys: Vec<(&str, &[Scope], Issued)> = kinds
        .iter()
        .map(|(name, scopes)| (*name, *scopes, setup.fake.add_key(VAULT, scopes)))
        .collect();
    for route in ROUTES {
        let (needed, success) = route.needs();
        for (name, scopes, key) in &keys {
            let answer = call(&setup, route, Some(&key.token)).await;
            if scopes.contains(&needed) {
                assert_eq!(answer.status, success, "{route:?} with a key of {name}");
            } else {
                assert_eq!(
                    answer.status,
                    StatusCode::FORBIDDEN,
                    "{route:?} with a key of {name}"
                );
                assert_eq!(answer.code(), "insufficient_scope");
            }
        }
        let anonymous = call(&setup, route, None).await;
        assert_eq!(
            anonymous.status,
            StatusCode::UNAUTHORIZED,
            "{route:?} with no key"
        );
        assert_eq!(
            anonymous.header("www-authenticate").as_deref(),
            Some("Bearer"),
            "{route:?}"
        );
    }
}

#[tokio::test]
async fn a_key_with_only_ingest_reads_nothing_and_one_with_only_admin_neither_reads_nor_writes() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let admin = setup.fake.add_key(VAULT, &[Scope::Admin]);
    for uri in ["/v1/entries", "/v1/sessions", "/v1/search?q=tag"] {
        assert_eq!(
            get(&setup.app, uri, Some(&ingest.token)).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get(&setup.app, uri, Some(&admin.token)).await.status,
            StatusCode::FORBIDDEN
        );
    }
    let batch = stream_of(VAULT, &[Spec::new(3).entry()]);
    assert_eq!(
        post_batch(&setup.app, Some(&admin.token), batch)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_401_is_one_answer_whatever_the_reason() {
    let setup = setup().await;
    let revoked = setup.fake.add_key(VAULT, &[Scope::Read]);
    setup.fake.keys.revoke(revoked.key_id, START - 1);
    let expired = setup
        .fake
        .add_key_expiring(VAULT, &[Scope::Read], Some(START));
    let uri = "/v1/sessions";
    let answers = [
        get(&setup.app, uri, None).await,
        get(&setup.app, uri, Some("not-a-token")).await,
        get(&setup.app, uri, Some(&unknown_token())).await,
        get(&setup.app, uri, Some(&revoked.token)).await,
        get(&setup.app, uri, Some(&expired.token)).await,
    ];
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer.header("www-authenticate").as_deref(), Some("Bearer"));
        assert_eq!(
            answer.json(),
            answers[0].json(),
            "one body for every reason"
        );
    }
    assert_eq!(answers[0].code(), "unauthorized");
}

#[tokio::test]
async fn a_token_in_another_scheme_or_twice_is_refused() {
    let setup = setup().await;
    let key = setup.fake.add_key(VAULT, &[Scope::Read]);
    let basic = request(Method::GET, "/v1/sessions", None)
        .header(header::AUTHORIZATION, format!("Basic {}", key.token))
        .body(Body::empty())
        .expect("a request");
    assert_eq!(
        send(&setup.app, basic).await.status,
        StatusCode::UNAUTHORIZED
    );
    let twice = request(Method::GET, "/v1/sessions", Some(&key.token))
        .header(header::AUTHORIZATION, format!("Bearer {}", key.token))
        .body(Body::empty())
        .expect("a request");
    assert_eq!(
        send(&setup.app, twice).await.status,
        StatusCode::UNAUTHORIZED
    );
}

// ---- Revocation and expiry ----

#[tokio::test]
async fn a_revoked_key_is_refused_on_every_route() {
    let setup = setup().await;
    let key = setup
        .fake
        .add_key(VAULT, &[Scope::Ingest, Scope::Read, Scope::Admin]);
    for route in ROUTES {
        assert_eq!(
            call(&setup, route, Some(&key.token)).await.status,
            route.needs().1
        );
    }
    setup.fake.keys.revoke(key.key_id, START);
    for route in ROUTES {
        let answer = call(&setup, route, Some(&key.token)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{route:?}");
    }
}

#[tokio::test]
async fn an_expired_key_is_refused_on_every_route() {
    let setup = setup().await;
    let key = setup.fake.add_key_expiring(
        VAULT,
        &[Scope::Ingest, Scope::Read, Scope::Admin],
        Some(START + 1_000),
    );
    for route in ROUTES {
        assert_eq!(
            call(&setup, route, Some(&key.token)).await.status,
            route.needs().1
        );
    }
    // The key expires at its expiry, not after it.
    setup.fake.clock.set(START + 1_000);
    for route in ROUTES {
        let answer = call(&setup, route, Some(&key.token)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{route:?}");
    }
}

#[tokio::test]
async fn a_key_revoked_over_http_is_refused_on_the_next_request() {
    let setup = setup().await;
    let admin = setup.fake.add_key(VAULT, &[Scope::Admin]);
    let reader = setup.fake.add_key(VAULT, &[Scope::Read]);
    assert_eq!(
        get(&setup.app, "/v1/sessions", Some(&reader.token))
            .await
            .status,
        StatusCode::OK
    );

    let uri = format!("/v1/keys/{}/revoke", reader.key_id);
    let revoked = send(
        &setup.app,
        request(Method::POST, &uri, Some(&admin.token))
            .body(Body::empty())
            .expect("a request"),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK);
    let body = revoked.json();
    assert_eq!(body["key_id"], reader.key_id.to_string());
    assert_eq!(body["revoked_at"], time_to_text(at(START)));

    assert_eq!(
        get(&setup.app, "/v1/sessions", Some(&reader.token))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // Revoking again keeps the first time.
    setup.fake.clock.set(START + 5_000_000);
    let again = send(
        &setup.app,
        request(Method::POST, &uri, Some(&admin.token))
            .body(Body::empty())
            .expect("a request"),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.json()["revoked_at"], time_to_text(at(START)));
}

// ---- The last use ----

#[tokio::test]
async fn a_request_sets_last_used_at() {
    let setup = setup().await;
    let key = setup.fake.add_key(VAULT, &[Scope::Read]);
    assert_eq!(setup.fake.keys.last_used(key.key_id), None);
    setup.fake.clock.set(START + 7_000_000);
    let answer = get(&setup.app, "/v1/sessions", Some(&key.token)).await;
    assert_eq!(answer.status, StatusCode::OK);
    setup.fake.keys.wait_for_use().await;
    assert_eq!(
        setup.fake.keys.last_used(key.key_id),
        Some(at(START + 7_000_000))
    );
}

#[tokio::test]
async fn a_failing_use_record_still_answers() {
    let setup = setup().await;
    let key = setup.fake.add_key(VAULT, &[Scope::Read]);
    setup.fake.keys.fail_uses(true);
    let answer = get(&setup.app, "/v1/sessions", Some(&key.token)).await;
    assert_eq!(answer.status, StatusCode::OK);
    setup.fake.keys.wait_for_use().await;
    assert_eq!(setup.fake.keys.calls(), 1, "the write was tried");
    assert_eq!(
        setup.fake.keys.last_used(key.key_id),
        None,
        "and it failed, and was dropped"
    );
    // The next request answers as well, and a write that works is recorded.
    setup.fake.keys.fail_uses(false);
    let next = get(&setup.app, "/v1/sessions", Some(&key.token)).await;
    assert_eq!(next.status, StatusCode::OK);
    setup.fake.keys.wait_for_use().await;
    assert_eq!(setup.fake.keys.last_used(key.key_id), Some(at(START)));
}

#[tokio::test]
async fn a_revoked_or_expired_key_writes_no_use() {
    let setup = setup().await;
    let revoked = setup.fake.add_key(VAULT, &[Scope::Read]);
    setup.fake.keys.revoke(revoked.key_id, START - 1);
    let expired = setup
        .fake
        .add_key_expiring(VAULT, &[Scope::Read], Some(START));
    let lacking = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    for token in [&revoked.token, &expired.token, &lacking.token] {
        let answer = get(&setup.app, "/v1/sessions", Some(token)).await;
        assert!(
            answer.status == StatusCode::UNAUTHORIZED || answer.status == StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        get(&setup.app, "/v1/sessions", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    // One request that authenticates, after the refused ones: it is the only
    // one that wrote.
    let good = setup.fake.add_key(VAULT, &[Scope::Read]);
    assert_eq!(
        get(&setup.app, "/v1/sessions", Some(&good.token))
            .await
            .status,
        StatusCode::OK
    );
    setup.fake.keys.wait_for_use().await;
    assert_eq!(setup.fake.keys.calls(), 1);
    assert_eq!(setup.fake.keys.last_used(revoked.key_id), None);
    assert_eq!(setup.fake.keys.last_used(expired.key_id), None);
    assert_eq!(setup.fake.keys.last_used(lacking.key_id), None);
}

#[tokio::test]
async fn the_key_list_shows_last_used_at() {
    let setup = setup().await;
    let admin = setup.fake.add_key(VAULT, &[Scope::Admin]);
    let first = get(&setup.app, "/v1/keys", Some(&admin.token)).await;
    assert_eq!(first.status, StatusCode::OK);
    setup.fake.keys.wait_for_use().await;
    let second = get(&setup.app, "/v1/keys", Some(&admin.token)).await.json();
    let own = second["keys"]
        .as_array()
        .expect("a list")
        .iter()
        .find(|key| key["key_id"] == admin.key_id.to_string())
        .expect("the admin key is listed");
    assert_eq!(own["last_used_at"], time_to_text(at(START)));
    let never_used = second["keys"]
        .as_array()
        .expect("a list")
        .iter()
        .find(|key| key["key_id"] == setup.victim.key_id.to_string())
        .expect("the victim key is listed");
    assert!(never_used["last_used_at"].is_null());
    assert!(never_used.get("secret_hash").is_none() && never_used.get("token").is_none());
}

// ---- The question held ----

/// The route of the question.
const HELD: &str = "/v1/entries:held";

/// The body of a question of `ids` of `vault`, as the client writes it.
fn question(vault: sesslog_core::domain::VaultId, ids: &[EntryId]) -> String {
    let set = EntryIdSet::new(ids.to_vec()).expect("a set");
    serde_json::to_string(&question_body(vault, &set)).expect("JSON")
}

#[tokio::test]
async fn held_answers_a_bitmap_of_what_the_vault_holds_and_changes_nothing() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    // The setup stored the entry 1; the entry 9 is not stored.
    let asked = [Spec::new(9).id(), Spec::new(1).id()];
    let answer = post_json(
        &setup.app,
        HELD,
        Some(&ingest.token),
        &question(VAULT, &asked),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.header("cache-control").as_deref(), Some("no-store"));
    let json = answer.json();
    assert_eq!(json["vault"], VAULT.to_string());
    assert_eq!(json["count"], 2);
    assert_eq!(
        binary_from_text(json["held"].as_str().expect("text")).expect("base64url"),
        [0b0000_0010],
        "the second identifier asked is held"
    );
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let stored = get(&setup.app, "/v1/entries", Some(&read.token)).await;
    assert_eq!(ids_of(&stored.body).len(), 1, "asking stored nothing");
}

#[tokio::test]
async fn held_for_another_vault_is_refused() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let answer = post_json(
        &setup.app,
        HELD,
        Some(&ingest.token),
        &question(OTHER_VAULT, &[Spec::new(1).id()]),
    )
    .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.code(), "wrong_vault");
}

#[tokio::test]
async fn a_question_that_is_not_a_set_or_over_its_limits_is_refused() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let one = id_text(Spec::new(1));
    let vault = VAULT.to_string();
    let too_many: Vec<String> = (0..=QUESTION_MAX_IDS)
        .map(|n| {
            let mut bytes = [0xC3; EntryId::LEN];
            bytes[..8].copy_from_slice(&u64::try_from(n).expect("small").to_le_bytes());
            binary_to_text(&bytes)
        })
        .collect();
    let bad = [
        format!(r#"{{"vault":"{vault}","entry_ids":[]}}"#),
        format!(r#"{{"vault":"{vault}","entry_ids":["{one}","{one}"]}}"#),
        format!(r#"{{"vault":"{vault}","entry_ids":["not base64!"]}}"#),
        format!(r#"{{"vault":"not a vault","entry_ids":["{one}"]}}"#),
        format!(r#"{{"vault":"{vault}","entry_ids":["{one}"],"more":1}}"#),
        format!(
            r#"{{"vault":"{vault}","entry_ids":{}}}"#,
            serde_json::to_string(&too_many).expect("JSON")
        ),
        "not json".to_owned(),
    ];
    for body in bad {
        let answer = post_json(&setup.app, HELD, Some(&ingest.token), &body).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{}",
            &body[..body.len().min(80)]
        );
        assert_eq!(answer.code(), "bad_request");
    }
    // A body over the limit is refused, and so is one with no JSON type.
    let huge = format!(
        r#"{{"vault":"{vault}","entry_ids":["{}"]}}"#,
        "A".repeat(HELD_BODY_LIMIT)
    );
    let answer = post_json(&setup.app, HELD, Some(&ingest.token), &huge).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    let request = request(Method::POST, HELD, Some(&ingest.token))
        .body(Body::from(question(VAULT, &[Spec::new(1).id()])))
        .expect("a request");
    assert_eq!(
        send(&setup.app, request).await.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
}

// ---- The batch ----

#[tokio::test]
async fn the_outcome_says_stored_already_stored_and_repeated_for_each_entry() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let (one, two) = (Spec::new(5), Spec::new(6));
    let first = post_batch(
        &setup.app,
        Some(&ingest.token),
        stream_of(VAULT, &[one.entry(), two.entry(), one.entry()]),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    let puts = first.json()["puts"].clone();
    let puts = puts.as_array().expect("a list");
    assert_eq!(puts.len(), 3);
    assert_eq!(puts[0]["entry_id"], id_text(one));
    assert_eq!(puts[0]["result"], "stored");
    assert!(puts[0]["ingest_seq"].is_i64());
    assert_eq!(puts[1]["result"], "stored");
    assert_eq!(puts[2]["result"], "repeated_in_batch");
    assert!(puts[2].get("ingest_seq").is_none());

    let again = post_batch(
        &setup.app,
        Some(&ingest.token),
        stream_of(VAULT, &[one.entry()]),
    )
    .await;
    assert_eq!(
        again.status,
        StatusCode::OK,
        "an all-skipped resend is a success"
    );
    assert_eq!(again.json()["puts"][0]["result"], "already_stored");
}

#[tokio::test]
async fn a_batch_for_another_vault_is_refused() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let answer = post_batch(
        &setup.app,
        Some(&ingest.token),
        stream_of(OTHER_VAULT, &[Spec::new(7).entry()]),
    )
    .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.code(), "wrong_vault");
    let read = setup.fake.add_key(OTHER_VAULT, &[Scope::Read]);
    let stored = get(&setup.app, "/v1/entries", Some(&read.token)).await;
    assert!(ids_of(&stored.body).is_empty(), "nothing was stored");
}

#[tokio::test]
async fn a_batch_without_the_stream_type_is_refused() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let stream = stream_of(VAULT, &[Spec::new(8).entry()]);
    for content_type in [None, Some("application/json"), Some("text/plain")] {
        let mut builder = request(Method::POST, "/v1/entries:batch", Some(&ingest.token));
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let answer = send(
            &setup.app,
            builder.body(Body::from(stream.clone())).expect("a request"),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type:?}"
        );
        assert_eq!(answer.code(), "unsupported_media_type");
    }
    // A parameter is ignored.
    let with_charset = send(
        &setup.app,
        request(Method::POST, "/v1/entries:batch", Some(&ingest.token))
            .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
            .body(Body::from(stream))
            .expect("a request"),
    )
    .await;
    assert_eq!(with_charset.status, StatusCode::OK);
}

#[tokio::test]
async fn a_cut_stream_stores_nothing() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let mut stream = stream_of(VAULT, &[Spec::new(20).entry(), Spec::new(21).entry()]);
    // Take the footer off: the stream ends after its last record.
    stream.pop();
    let end = stream
        .iter()
        .rposition(|byte| *byte == b'\n')
        .expect("a line feed")
        + 1;
    stream.truncate(end);
    let answer = post_batch(&setup.app, Some(&ingest.token), stream).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.code(), "bad_stream");
    let scan = get(
        &setup.app,
        "/v1/entries?source=claude-code",
        Some(&read.token),
    )
    .await;
    let ids = ids_of(&scan.body);
    assert!(!ids.contains(&Spec::new(20).id()) && !ids.contains(&Spec::new(21).id()));
}

/// The text the tests plant in a request and look for in an answer.
const MARKER: &str = "zz-marker-zz";

#[tokio::test]
async fn a_bad_stream_does_not_echo_the_body() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let header_line = format!("{{\"sesslog_stream\":1,\"vault_id\":\"{VAULT}\"}}\n");

    // An unknown key and a value no record has.
    let unknown = format!("{header_line}{{\"{MARKER}\":\"{MARKER}\"}}\n");
    let answer = post_batch(&setup.app, Some(&ingest.token), unknown.into_bytes()).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.code(), "bad_stream");
    assert!(!answer.text().contains(MARKER), "{}", answer.text());
    assert_eq!(answer.json()["line"], 2);

    // A field with a bad value: the answer names the field, never the value.
    let good = String::from_utf8(stream_of(VAULT, &[Spec::new(30).entry()])).expect("text");
    let bad_value = good.replace(&id_text(Spec::new(30)), MARKER);
    let answer = post_batch(&setup.app, Some(&ingest.token), bad_value.into_bytes()).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.json()["field"], "entry_id");
    assert!(!answer.text().contains(MARKER), "{}", answer.text());

    // An identifier that is well formed and is not the content's: the same.
    let other_id = binary_to_text(&[0x5A; 32]);
    let mismatched = good.replace(&id_text(Spec::new(30)), &other_id);
    let answer = post_batch(&setup.app, Some(&ingest.token), mismatched.into_bytes()).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.code(), "bad_stream");
    assert_eq!(answer.json()["field"], "entry_id");
    assert!(!answer.text().contains(&other_id), "{}", answer.text());

    // Text that is no stream at all.
    let answer = post_batch(
        &setup.app,
        Some(&ingest.token),
        format!("{MARKER}\n").into_bytes(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(!answer.text().contains(MARKER));
}

// ---- Body limits ----

const FRAME: usize = 64 * 1024;

/// `total` bytes of one repeated byte in frames, the first bytes as given.
fn frames_of(prefix: Vec<u8>, total: usize) -> impl Iterator<Item = Bytes> + Send + 'static {
    let mut data = vec![b'x'; total];
    data[..prefix.len()].copy_from_slice(&prefix);
    let data = Bytes::from(data);
    (0..total)
        .step_by(FRAME)
        .map(move |start| data.slice(start..(start + FRAME).min(total)))
}

fn batch_request(token: &str, body: Body) -> axum::http::Request<Body> {
    request(Method::POST, "/v1/entries:batch", Some(token))
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .body(body)
        .expect("a request")
}

#[tokio::test]
async fn a_batch_over_eight_mib_with_two_entries_is_too_large() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let five_mib = 5 * 1024 * 1024;
    let stream = stream_of(
        VAULT,
        &[
            Spec::new(40).raw_len(five_mib).entry(),
            Spec::new(41).raw_len(five_mib).entry(),
        ],
    );
    assert!(stream.len() > BATCH_LIMIT);
    let answer = post_batch(&setup.app, Some(&ingest.token), stream).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(answer.code(), "payload_too_large");
}

#[tokio::test]
async fn a_chunked_batch_of_two_entries_is_refused_before_sixty_four_mib_is_read() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    // A header, two records of 5 MiB each, then an endless tail.
    let five_mib = 5 * 1024 * 1024;
    let mut start = b"{\"sesslog_stream\":1}\n".to_vec();
    start.extend(std::iter::repeat_n(b'a', five_mib));
    start.push(b'\n');
    start.extend(std::iter::repeat_n(b'b', five_mib));
    start.push(b'\n');
    let start = Bytes::from(start);
    let frames = (0..start.len())
        .step_by(FRAME)
        .map(move |from| start.slice(from..(from + FRAME).min(start.len())))
        .chain(std::iter::repeat_with(|| Bytes::from(vec![b'c'; FRAME])));
    let (body, polled) = Counted::body(frames);
    let answer = send(&setup.app, batch_request(&ingest.token, body)).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    let read = polled.load(Ordering::SeqCst);
    assert!(read <= BATCH_LIMIT + FRAME, "{read} bytes were read");
    assert!(read < 64 * 1024 * 1024);
}

#[tokio::test]
async fn a_small_record_then_a_huge_one_is_refused_right_after_eight_mib() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let mut start = b"{\"sesslog_stream\":1}\n".to_vec();
    start.extend(std::iter::repeat_n(b'a', 1024));
    start.push(b'\n');
    let endless = std::iter::repeat_with(|| Bytes::from(vec![b'c'; FRAME]));
    let frames = std::iter::once(Bytes::from(start)).chain(endless);
    let (body, polled) = Counted::body(frames);
    let answer = send(&setup.app, batch_request(&ingest.token, body)).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    let read = polled.load(Ordering::SeqCst);
    assert!(
        read > BATCH_LIMIT,
        "the refusal came at the limit, not before: {read}"
    );
    assert!(
        read <= BATCH_LIMIT + FRAME + 2_048,
        "and within a frame of it: {read}"
    );
}

#[tokio::test]
async fn a_batch_of_one_entry_over_eight_mib_is_stored() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let big = Spec::new(50).raw_len(9 * 1024 * 1024);
    let stream = stream_of(VAULT, &[big.entry()]);
    assert!(stream.len() > BATCH_LIMIT && stream.len() < MAX_SINGLE_RECORD_STREAM_LEN);
    let answer = post_batch(&setup.app, Some(&ingest.token), stream).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    assert_eq!(answer.json()["puts"][0]["result"], "stored");
    let fetched = get(
        &setup.app,
        &format!("/v1/entries/{}", id_text(big)),
        Some(&read.token),
    )
    .await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(ids_of(&fetched.body), [big.id()]);
}

#[tokio::test]
async fn a_body_over_the_single_entry_limit_is_refused_before_it_is_read() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let (body, polled) = Counted::body(frames_of(b"h\nr\n".to_vec(), FRAME));
    let request = request(Method::POST, "/v1/entries:batch", Some(&ingest.token))
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .header(header::CONTENT_LENGTH, MAX_SINGLE_RECORD_STREAM_LEN + 1)
        .body(body)
        .expect("a request");
    let answer = send(&setup.app, request).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        polled.load(Ordering::SeqCst),
        0,
        "no byte of the body was read"
    );
}

#[tokio::test]
async fn a_chunked_body_over_the_limit_is_cut() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    // A body with no line feed that never ends, generated as it is read from one
    // shared frame.
    let frame = Bytes::from(vec![b'q'; 1024 * 1024]);
    let (body, polled) = Counted::body(std::iter::repeat_with(move || frame.clone()));
    let answer = send(&setup.app, batch_request(&ingest.token, body)).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    let read = polled.load(Ordering::SeqCst);
    assert!(read > MAX_SINGLE_RECORD_STREAM_LEN, "{read}");
    assert!(read <= MAX_SINGLE_RECORD_STREAM_LEN + 1024 * 1024, "{read}");
}

// ---- Reads, pages and cursors ----

#[tokio::test]
async fn get_of_an_unknown_id_is_404_and_a_bad_id_is_400() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let unknown = format!("/v1/entries/{}", id_text(Spec::new(99)));
    let answer = get(&setup.app, &unknown, Some(&read.token)).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(answer.code(), "not_found");
    let too_short = binary_to_text(&[1; 31]);
    for bad in ["not-base64!", too_short.as_str()] {
        let answer = get(&setup.app, &format!("/v1/entries/{bad}"), Some(&read.token)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(answer.code(), "bad_request");
    }
    let found = get(
        &setup.app,
        &format!("/v1/entries/{}", id_text(Spec::new(1))),
        Some(&read.token),
    )
    .await;
    assert_eq!(found.status, StatusCode::OK);
    assert_eq!(
        found.header("content-type").as_deref(),
        Some("application/x-ndjson")
    );
    assert_eq!(ids_of(&found.body), [Spec::new(1).id()]);
}

#[tokio::test]
async fn a_vault_cannot_read_another_vaults_entry() {
    let setup = setup().await;
    let other = setup.fake.add_key(OTHER_VAULT, &[Scope::Read]);
    let answer = get(
        &setup.app,
        &format!("/v1/entries/{}", id_text(Spec::new(1))),
        Some(&other.token),
    )
    .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bad_query_values_are_a_bad_request() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let since = time_to_text(at(2_000_000));
    let until = time_to_text(at(1_000_000));
    let window = format!("/v1/entries?since={since}&until={until}");
    for uri in [
        "/v1/entries?limit=0",
        "/v1/entries?limit=1001",
        "/v1/entries?limit=ten",
        "/v1/entries?after_ingest_seq=0",
        "/v1/entries?after_ingest_seq=-1",
        "/v1/entries?after_ingest_seq=x",
        "/v1/entries?source=nowhere",
        "/v1/entries?since=yesterday",
        window.as_str(),
        "/v1/sessions?limit=0",
        "/v1/sessions/nowhere/session-1/entries",
        // A session or a stream that is no label: a NUL character, percent-encoded.
        "/v1/sessions/claude-code/a%00b/entries",
        "/v1/sessions/claude-code/session-1/entries?stream=a%00b",
        "/v1/sessions/claude-code/session-1/entries?stream=",
        "/v1/sessions/claude-code/session-1/entries?limit=0",
    ] {
        let answer = get(&setup.app, uri, Some(&read.token)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(answer.code(), "bad_request", "{uri}");
    }
}

/// Puts the entries as one batch.
async fn put(fake: &Fake, vault: sesslog_core::domain::VaultId, specs: &[Spec]) {
    let batch = specs.iter().map(|spec| spec.entry()).collect();
    fake.put_batch(vault, batch).await.expect("a batch");
}

#[tokio::test]
async fn a_session_and_a_range_page_to_the_end_through_the_headers() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let specs: Vec<Spec> = (10..15).map(Spec::new).collect();
    put(&setup.fake, VAULT, &specs).await;
    let expected: Vec<EntryId> = specs.iter().map(|spec| spec.id()).collect();

    // The session scan, two at a time.
    let mut seen = Vec::new();
    let mut uri = format!("{}?limit=2", session_path("claude-code", 1));
    let mut pages = 0;
    loop {
        let answer = get(&setup.app, &uri, Some(&read.token)).await;
        assert_eq!(answer.status, StatusCode::OK);
        let ids = ids_of(&answer.body);
        seen.extend(ids.iter().copied().filter(|id| expected.contains(id)));
        pages += 1;
        match answer.header("sesslog-next-cursor") {
            Some(cursor) => {
                uri = format!("{}?limit=2&cursor={cursor}", session_path("claude-code", 1));
            }
            None => break,
        }
    }
    assert_eq!(seen, expected);
    assert!(pages >= 3);

    // The range scan, two at a time, to the end.
    let mut seen = Vec::new();
    let mut uri = "/v1/entries?limit=2".to_owned();
    let mut last_resume = None;
    loop {
        let answer = get(&setup.app, &uri, Some(&read.token)).await;
        assert_eq!(answer.status, StatusCode::OK);
        seen.extend(
            ids_of(&answer.body)
                .into_iter()
                .filter(|id| expected.contains(id)),
        );
        last_resume = answer
            .header("sesslog-resume-after-ingest-seq")
            .or(last_resume);
        match answer.header("sesslog-next-after-ingest-seq") {
            Some(after) => uri = format!("/v1/entries?limit=2&after_ingest_seq={after}"),
            None => break,
        }
    }
    assert_eq!(seen, expected);

    // A follower that asks again after its resume position gets nothing and
    // keeps its position.
    let resume = last_resume.expect("a resume position");
    let idle = get(
        &setup.app,
        &format!("/v1/entries?after_ingest_seq={resume}"),
        Some(&read.token),
    )
    .await;
    assert!(ids_of(&idle.body).is_empty());
    assert_eq!(idle.header("sesslog-resume-after-ingest-seq"), Some(resume));
    assert_eq!(idle.header("sesslog-next-after-ingest-seq"), None);
}

#[tokio::test]
async fn the_session_list_is_newest_first_and_pages() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let other_vault_key = setup.fake.add_key(OTHER_VAULT, &[Scope::Read]);
    // Three sessions written one after the other: session 4 is the newest. The
    // newest was read on another machine, under a profile.
    for session in [2, 3, 4] {
        let spec = Spec::new(60 + session).session(session);
        let spec = if session == 4 {
            spec.host("desktop").profile("work")
        } else {
            spec
        };
        put(&setup.fake, VAULT, &[spec]).await;
    }
    put(&setup.fake, OTHER_VAULT, &[Spec::new(70).session(9)]).await;

    let first = get(&setup.app, "/v1/sessions?limit=2", Some(&read.token))
        .await
        .json();
    let listed: Vec<&str> = first["sessions"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|session| session["session"].as_str().expect("a session"))
        .collect();
    assert_eq!(listed, ["session-4", "session-3"]);
    let cursor = first["next_cursor"]
        .as_str()
        .expect("more follow")
        .to_owned();
    assert_eq!(first["sessions"][0]["entry_count"], 1);
    assert_eq!(first["sessions"][0]["source"], "claude-code");
    // The session, the host and the profile are plain text, and an entry with
    // no profile gives null.
    assert_eq!(first["sessions"][0]["host"], "desktop");
    assert_eq!(first["sessions"][0]["profile"], "work");
    assert_eq!(first["sessions"][1]["host"], "host-test");
    assert!(first["sessions"][1]["profile"].is_null());

    let second = get(
        &setup.app,
        &format!("/v1/sessions?limit=2&cursor={cursor}"),
        Some(&read.token),
    )
    .await
    .json();
    let rest: Vec<&str> = second["sessions"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|session| session["session"].as_str().expect("a session"))
        .collect();
    // Session 1 holds the entry the setup put; session 2 is the oldest of ours.
    assert_eq!(rest, ["session-2", "session-1"]);
    assert!(second["next_cursor"].is_null());

    // Another vault's key sees its own session alone.
    let theirs = get(&setup.app, "/v1/sessions", Some(&other_vault_key.token))
        .await
        .json();
    assert_eq!(theirs["sessions"].as_array().expect("a list").len(), 1);
    assert_eq!(theirs["sessions"][0]["session"], "session-9");
}

#[tokio::test]
async fn a_session_with_a_slash_and_other_text_in_its_name_is_scanned_by_its_encoded_name() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    // The session and the stream of an entry are the harness's text.
    let entry = sesslog_core::domain::Entry::new(sesslog_core::domain::EntryParts {
        session: sesslog_core::domain::SessionId::new("セッション/1 a+b%").expect("a session"),
        stream: sesslog_core::domain::StreamId::new("side tab/1").expect("a stream"),
        ..Spec::new(120).entry().into_parts()
    });
    setup
        .fake
        .put_batch(VAULT, vec![entry.clone()])
        .await
        .expect("a batch");
    let path = "/v1/sessions/claude-code/%E3%82%BB%E3%83%83%E3%82%B7%E3%83%A7%E3%83%B3%2F1%20a%2Bb%25/entries";

    let all = get(&setup.app, path, Some(&read.token)).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.text());
    assert_eq!(ids_of(&all.body), [entry.entry_id()]);
    let one_stream = get(
        &setup.app,
        &format!("{path}?stream=side%20tab%2F1"),
        Some(&read.token),
    )
    .await;
    assert_eq!(ids_of(&one_stream.body), [entry.entry_id()]);
    let other_stream = get(
        &setup.app,
        &format!("{path}?stream=main"),
        Some(&read.token),
    )
    .await;
    assert!(ids_of(&other_stream.body).is_empty());

    let listed = get(&setup.app, "/v1/sessions", Some(&read.token))
        .await
        .json();
    let names: Vec<&str> = listed["sessions"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|session| session["session"].as_str().expect("a session"))
        .collect();
    assert!(names.contains(&"セッション/1 a+b%"), "{names:?}");
}

/// The cursor of the next page of a session scan.
async fn next_cursor(setup: &Setup, token: &str, source: &str, session: u8) -> String {
    let answer = get(
        &setup.app,
        &format!("{}?limit=1", session_path(source, session)),
        Some(token),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    answer
        .header("sesslog-next-cursor")
        .expect("more follow, so there is a cursor")
}

#[tokio::test]
async fn a_tampered_cursor_is_refused() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    put(
        &setup.fake,
        VAULT,
        &[Spec::new(80), Spec::new(81), Spec::new(82)],
    )
    .await;
    put(
        &setup.fake,
        VAULT,
        &[Spec::new(90).session(2), Spec::new(91).session(2)],
    )
    .await;
    put(
        &setup.fake,
        VAULT,
        &[
            Spec::new(95).source(Source::OpenCode),
            Spec::new(96).source(Source::OpenCode),
        ],
    )
    .await;

    let cursor = next_cursor(&setup, &read.token, "claude-code", 1).await;
    let scan = |cursor: String, source: &'static str, session: u8| {
        let uri = format!("{}?cursor={cursor}", session_path(source, session));
        let app = setup.app.clone();
        let token = read.token.clone();
        async move { get(&app, &uri, Some(&token)).await }
    };
    // The honest cursor works.
    assert_eq!(
        scan(cursor.clone(), "claude-code", 1).await.status,
        StatusCode::OK
    );

    let mut bytes = binary_from_text(&cursor).expect("a canonical cursor");
    let mut tampered = Vec::new();
    // A character changed: the first holds the kind, the fourth the source.
    for index in [0, 4] {
        let mut chars: Vec<char> = cursor.chars().collect();
        chars[index] = if chars[index] == 'A' { 'B' } else { 'A' };
        tampered.push(("a character changed", chars.into_iter().collect::<String>()));
    }
    // A byte dropped.
    let mut dropped = bytes.clone();
    dropped.pop();
    tampered.push(("a byte dropped", binary_to_text(&dropped)));
    // An ingest sequence of 0.
    let end = bytes.len();
    bytes[end - 8..].fill(0);
    tampered.push(("an ingest sequence of 0", binary_to_text(&bytes)));
    // The cursor of another session, of another source, and the cursor of the
    // session list.
    tampered.push((
        "another session's cursor",
        next_cursor(&setup, &read.token, "claude-code", 2).await,
    ));
    let list = get(&setup.app, "/v1/sessions?limit=1", Some(&read.token))
        .await
        .json();
    tampered.push((
        "a list cursor",
        list["next_cursor"]
            .as_str()
            .expect("more sessions follow")
            .to_owned(),
    ));
    for (what, text) in tampered {
        let answer = scan(text, "claude-code", 1).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(answer.code(), "bad_cursor", "{what}");
    }
    // The same session key under another source.
    let other_source = next_cursor(&setup, &read.token, "opencode", 1).await;
    let answer = scan(cursor, "opencode", 1).await;
    assert_eq!(
        answer.status,
        StatusCode::BAD_REQUEST,
        "another source's session"
    );
    assert_eq!(answer.code(), "bad_cursor");
    assert_eq!(
        scan(other_source, "opencode", 1).await.status,
        StatusCode::OK
    );
    // A session cursor given to the session list.
    let session_cursor = next_cursor(&setup, &read.token, "claude-code", 1).await;
    let answer = get(
        &setup.app,
        &format!("/v1/sessions?cursor={session_cursor}"),
        Some(&read.token),
    )
    .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.code(), "bad_cursor");
}

#[tokio::test]
async fn a_page_over_the_response_budget_is_cut_and_goes_on() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let five_mib = 5 * 1024 * 1024;
    let specs: Vec<Spec> = (100..103)
        .map(|tag| Spec::new(tag).session(7).raw_len(five_mib))
        .collect();
    put(&setup.fake, VAULT, &specs).await;
    let ids: Vec<EntryId> = specs.iter().map(|spec| spec.id()).collect();
    assert_eq!(RESPONSE_BUDGET, BATCH_LIMIT);

    // The session scan: two records, the second reaching 8 MiB, and a cursor.
    let uri = format!("{}?limit=10", session_path("claude-code", 7));
    let first = get(&setup.app, &uri, Some(&read.token)).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(
        ids_of(&first.body),
        ids[..2],
        "the page is cut after the record that reached the budget"
    );
    let cursor = first.header("sesslog-next-cursor").expect("more follow");
    let second = get(
        &setup.app,
        &format!("{uri}&cursor={cursor}"),
        Some(&read.token),
    )
    .await;
    assert_eq!(
        ids_of(&second.body),
        ids[2..],
        "nothing skipped or repeated"
    );
    assert_eq!(second.header("sesslog-next-cursor"), None);

    // The range scan: the next and the resume headers name the second record.
    let first = get(
        &setup.app,
        "/v1/entries?limit=10&source=claude-code&since=1970-01-01T00:00:00.000000Z",
        Some(&read.token),
    )
    .await;
    let served = ids_of(&first.body);
    assert!(served.len() < 10);
    let last = served.last().copied().expect("a record");
    let last_seq = setup
        .fake
        .get_by_id(VAULT, last)
        .await
        .expect("a lookup")
        .expect("the entry")
        .ingest_seq()
        .get()
        .to_string();
    let next = first
        .header("sesslog-next-after-ingest-seq")
        .expect("more follow");
    assert_eq!(next, last_seq);
    assert_eq!(
        first.header("sesslog-resume-after-ingest-seq"),
        Some(last_seq.clone())
    );
    // Going on after it returns the rest of the vault, with the third record
    // of the session among it and the second never repeated.
    let mut rest = Vec::new();
    let mut after = last_seq;
    loop {
        let page = get(
            &setup.app,
            &format!("/v1/entries?limit=10&after_ingest_seq={after}"),
            Some(&read.token),
        )
        .await;
        rest.extend(ids_of(&page.body));
        match page.header("sesslog-next-after-ingest-seq") {
            Some(next) => after = next,
            None => break,
        }
    }
    assert!(rest.contains(&ids[2]));
    assert!(!rest.contains(&ids[1]) && !rest.contains(&last));
}

// ---- Admin ----

#[tokio::test]
async fn an_admin_key_reaches_only_its_vault() {
    let setup = setup().await;
    let admin_a = setup.fake.add_key(VAULT, &[Scope::Admin]);
    let read_a = setup.fake.add_key(VAULT, &[Scope::Read]);
    let read_b = setup.fake.add_key(OTHER_VAULT, &[Scope::Read]);

    // The list is its vault's keys.
    let listed = get(&setup.app, "/v1/keys", Some(&admin_a.token))
        .await
        .json();
    let keys = listed["keys"].as_array().expect("a list");
    assert!(!keys.is_empty());
    assert!(keys.iter().all(|key| key["vault_id"] == VAULT.to_string()));
    assert!(
        keys.iter()
            .any(|key| key["key_id"] == read_a.key_id.to_string())
    );
    assert!(
        !keys
            .iter()
            .any(|key| key["key_id"] == read_b.key_id.to_string())
    );

    // Another vault's key is not found, and is not revoked.
    let uri = format!("/v1/keys/{}/revoke", read_b.key_id);
    let answer = send(
        &setup.app,
        request(Method::POST, &uri, Some(&admin_a.token))
            .body(Body::empty())
            .expect("a request"),
    )
    .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(answer.code(), "not_found");
    assert_eq!(
        get(&setup.app, "/v1/sessions", Some(&read_b.token))
            .await
            .status,
        StatusCode::OK
    );

    // A key it issues is of its vault, issued by it, and works there.
    let issued = post_json(
        &setup.app,
        "/v1/keys",
        Some(&admin_a.token),
        r#"{"label": "minted", "scopes": ["read"], "env": "test"}"#,
    )
    .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text());
    assert_eq!(issued.header("cache-control").as_deref(), Some("no-store"));
    let body = issued.json();
    assert_eq!(body["vault_id"], VAULT.to_string());
    assert_eq!(body["issued_by"], admin_a.key_id.to_string());
    assert_eq!(body["scopes"], serde_json::json!(["read"]));
    assert!(body["last_used_at"].is_null() && body["revoked_at"].is_null());
    let token = body["token"].as_str().expect("the token, shown once");
    assert!(token.starts_with("slk_test_"));
    assert_eq!(
        get(&setup.app, "/v1/sessions", Some(token)).await.status,
        StatusCode::OK
    );
    // It is listed without its token.
    let listed = get(&setup.app, "/v1/keys", Some(&admin_a.token)).await;
    assert!(!listed.text().contains(token));
    assert!(!listed.text().contains("secret_hash"));
}

#[tokio::test]
async fn issuing_a_key_refuses_what_breaks_a_rule_and_names_no_vault() {
    let setup = setup().await;
    let admin = setup.fake.add_key(VAULT, &[Scope::Admin]);
    let past = time_to_text(at(START - 1));
    let future = time_to_text(at(START + 1_000_000));
    let with_past = format!(r#"{{"label": "x", "scopes": ["read"], "expires_at": "{past}"}}"#);
    let with_future = format!(r#"{{"label": "x", "scopes": ["read"], "expires_at": "{future}"}}"#);
    let with_vault = format!(r#"{{"label": "x", "scopes": ["read"], "vault": "{OTHER_VAULT}"}}"#);
    for (what, json) in [
        ("an expiry in the past", with_past.as_str()),
        ("a vault in the request", with_vault.as_str()),
        ("no label", r#"{"scopes": ["read"]}"#),
        ("an empty label", r#"{"label": "", "scopes": ["read"]}"#),
        ("no scopes", r#"{"label": "x", "scopes": []}"#),
        ("an unknown scope", r#"{"label": "x", "scopes": ["root"]}"#),
        (
            "a bad env",
            r#"{"label": "x", "scopes": ["read"], "env": "Live"}"#,
        ),
        ("not JSON", "label = x"),
    ] {
        let answer = post_json(&setup.app, "/v1/keys", Some(&admin.token), json).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{what}: {}",
            answer.text()
        );
        assert_eq!(answer.code(), "bad_request", "{what}");
    }
    let ok = post_json(&setup.app, "/v1/keys", Some(&admin.token), &with_future).await;
    assert_eq!(ok.status, StatusCode::CREATED);
    assert_eq!(ok.json()["expires_at"], future);

    // JSON needs its content type.
    let untyped = send(
        &setup.app,
        request(Method::POST, "/v1/keys", Some(&admin.token))
            .body(Body::from(r#"{"label": "x", "scopes": ["read"]}"#))
            .expect("a request"),
    )
    .await;
    assert_eq!(untyped.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(untyped.code(), "unsupported_media_type");
    let bad_id = send(
        &setup.app,
        request(
            Method::POST,
            "/v1/keys/not-a-uuid/revoke",
            Some(&admin.token),
        )
        .body(Body::empty())
        .expect("a request"),
    )
    .await;
    assert_eq!(bad_id.status, StatusCode::BAD_REQUEST);
}

// ---- Routing ----

#[tokio::test]
async fn the_literal_batch_route_and_the_entry_route_both_reach_their_handlers() {
    let setup = setup().await;
    // Both are answered by the extractor of their handler: no key, so 401, and
    // neither is a 404 of the router.
    let batch = send(
        &setup.app,
        request(Method::POST, "/v1/entries:batch", None)
            .body(Body::empty())
            .expect("a request"),
    )
    .await;
    assert_eq!(batch.status, StatusCode::UNAUTHORIZED);
    let entry = get(
        &setup.app,
        &format!("/v1/entries/{}", id_text(Spec::new(1))),
        None,
    )
    .await;
    assert_eq!(entry.status, StatusCode::UNAUTHORIZED);
    // With a key each reaches the right one.
    let both = setup.fake.add_key(VAULT, &[Scope::Ingest, Scope::Read]);
    let stored = post_batch(
        &setup.app,
        Some(&both.token),
        stream_of(VAULT, &[Spec::new(110).entry()]),
    )
    .await;
    assert_eq!(stored.status, StatusCode::OK);
    let fetched = get(
        &setup.app,
        &format!("/v1/entries/{}", id_text(Spec::new(110))),
        Some(&both.token),
    )
    .await;
    assert_eq!(fetched.status, StatusCode::OK);
}

#[tokio::test]
async fn an_unknown_path_is_404_and_a_wrong_method_is_405_with_the_error_body() {
    let setup = setup().await;
    let key = setup.fake.add_key(VAULT, &[Scope::Read]);
    let unknown = get(&setup.app, "/v2/entries", Some(&key.token)).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), "not_found");
    let root = get(&setup.app, "/", None).await;
    assert_eq!(root.status, StatusCode::NOT_FOUND);
    let wrong = get(&setup.app, "/v1/entries:batch", Some(&key.token)).await;
    assert_eq!(wrong.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(wrong.code(), "method_not_allowed");
    let delete = send(
        &setup.app,
        request(Method::DELETE, "/v1/keys", Some(&key.token))
            .body(Body::empty())
            .expect("a request"),
    )
    .await;
    assert_eq!(delete.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn the_footer_length_the_service_reads_is_the_one_the_writer_writes() {
    let stream = stream_of(VAULT, &[Spec::new(1).entry()]);
    let last_line_start = stream[..stream.len() - 1]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .expect("a line feed")
        + 1;
    assert_eq!(stream.len() - last_line_start, SINGLE_RECORD_FOOTER_LEN);
}

// ---- Search ----

/// Every page of a search, following `Sesslog-Next-Before`: the identifiers in
/// the order they came, and how many pages it took.
async fn search_pages(
    setup: &Setup,
    token: &str,
    query: &str,
    limit: u32,
) -> (Vec<EntryId>, usize) {
    let mut seen = Vec::new();
    let mut pages = 0;
    let mut uri = format!("/v1/search?{query}&limit={limit}");
    loop {
        let answer = get(&setup.app, &uri, Some(token)).await;
        assert_eq!(answer.status, StatusCode::OK, "{uri}: {}", answer.text());
        seen.extend(ids_of(&answer.body));
        pages += 1;
        assert!(pages < 100, "the search does not end");
        match answer.header("sesslog-next-before") {
            Some(before) => uri = format!("/v1/search?{query}&limit={limit}&before={before}"),
            None => return (seen, pages),
        }
    }
}

/// Puts these entries in the vault, in this order, as one batch.
async fn put_specs(setup: &Setup, specs: &[Spec]) -> Vec<EntryId> {
    put(&setup.fake, VAULT, specs).await;
    specs.iter().map(|spec| spec.id()).collect()
}

#[tokio::test]
async fn a_search_answers_with_the_matching_entries_newest_first_as_a_stream() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let ids = put_specs(
        &setup,
        &[
            Spec::new(130).text("Alpha needle one"),
            Spec::new(131).text("nothing to see"),
            Spec::new(132).text("Gamma NEEDLE two"),
            Spec::new(133).text("日本語の needle と 見直し"),
        ],
    )
    .await;

    let answer = get(&setup.app, "/v1/search?q=needle", Some(&read.token)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    assert_eq!(
        answer.header("content-type").as_deref(),
        Some("application/x-ndjson")
    );
    assert_eq!(
        ids_of(&answer.body),
        [ids[3], ids[2], ids[0]],
        "newest first, without regard to ASCII letter case"
    );
    assert_eq!(
        answer.header("sesslog-next-before"),
        None,
        "nothing follows"
    );
    // The records are the entries as they were put: their text is in the body.
    assert!(
        answer.text().contains("Alpha needle one"),
        "{}",
        answer.text()
    );

    // The text is trimmed, a Japanese term is found, and a miss is an empty page
    // of a whole stream.
    let trimmed = get(&setup.app, "/v1/search?q=%20needle%0A", Some(&read.token)).await;
    assert_eq!(ids_of(&trimmed.body), [ids[3], ids[2], ids[0]]);
    let japanese = get(
        &setup.app,
        "/v1/search?q=%E8%A6%8B%E7%9B%B4%E3%81%97",
        Some(&read.token),
    )
    .await;
    assert_eq!(ids_of(&japanese.body), [ids[3]]);
    let miss = get(&setup.app, "/v1/search?q=absent+term", Some(&read.token)).await;
    assert_eq!(miss.status, StatusCode::OK);
    assert!(ids_of(&miss.body).is_empty());
    assert_eq!(miss.header("sesslog-next-before"), None);
}

#[tokio::test]
async fn the_text_of_a_search_is_not_a_pattern() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let ids = put_specs(
        &setup,
        &[
            Spec::new(140).text("100% sure"),
            Spec::new(141).text("1000 sure"),
            Spec::new(142).text("a_b"),
            Spec::new(143).text("axb"),
            Spec::new(144).text("c:\\dir"),
        ],
    )
    .await;
    for (query, expected) in [
        ("100%25", vec![ids[0]]),
        ("a_b", vec![ids[2]]),
        ("c:%5Cdir", vec![ids[4]]),
        ("%25", vec![ids[0]]),
    ] {
        let answer = get(
            &setup.app,
            &format!("/v1/search?q={query}"),
            Some(&read.token),
        )
        .await;
        assert_eq!(ids_of(&answer.body), expected, "q={query}");
    }
}

#[tokio::test]
async fn a_search_keeps_the_entries_that_pass_its_filter() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let ids = put_specs(
        &setup,
        &[
            Spec::new(150).text("hit zero").event_time(1_000_000),
            Spec::new(151)
                .text("hit one")
                .host("desktop")
                .event_time(2_000_000),
            Spec::new(152)
                .text("hit two")
                .profile("work")
                .session(2)
                .event_time(3_000_000),
            Spec::new(153)
                .text("hit three")
                .source(Source::OpenCode)
                .profile("home"),
            Spec::new(154).text("only hay"),
        ],
    )
    .await;
    let found = |query: &'static str| {
        let app = setup.app.clone();
        let token = read.token.clone();
        async move {
            let answer = get(&app, &format!("/v1/search?q=hit&{query}"), Some(&token)).await;
            assert_eq!(answer.status, StatusCode::OK, "{query}: {}", answer.text());
            ids_of(&answer.body)
        }
    };

    assert_eq!(
        found("").await,
        [ids[3], ids[2], ids[1], ids[0]],
        "no filter"
    );
    assert_eq!(found("source=opencode").await, [ids[3]], "source");
    assert_eq!(found("source=claude-code").await, [ids[2], ids[1], ids[0]]);
    assert_eq!(found("host=desktop").await, [ids[1]], "host");
    assert_eq!(found("profile=work").await, [ids[2]], "profile");
    assert_eq!(
        found("profile=nobody").await,
        Vec::<EntryId>::new(),
        "a profile no entry has"
    );
    assert_eq!(found("session=session-2").await, [ids[2]], "session");
    assert_eq!(
        found("source=claude-code&session=session-1&host=host-test").await,
        [ids[0]],
        "three together"
    );

    // The window is half open, on the event time, else the observed time (every
    // entry without an event time was observed at START, far after these).
    let from = |micros: i64| time_to_text(at(micros));
    let window = format!("since={}&until={}", from(2_000_000), from(3_000_000));
    let answer = get(
        &setup.app,
        &format!("/v1/search?q=hit&{window}"),
        Some(&read.token),
    )
    .await;
    assert_eq!(ids_of(&answer.body), [ids[1]], "since held, until not held");
    let since = format!("/v1/search?q=hit&since={}", from(2_000_000));
    let answer = get(&setup.app, &since, Some(&read.token)).await;
    assert_eq!(ids_of(&answer.body), [ids[3], ids[2], ids[1]]);
    let until = format!("/v1/search?q=hit&until={}", from(2_000_000));
    let answer = get(&setup.app, &until, Some(&read.token)).await;
    assert_eq!(ids_of(&answer.body), [ids[0]]);
}

#[tokio::test]
async fn a_search_pages_newest_first_with_the_cursor_in_a_header() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let specs: Vec<Spec> = (0..7)
        .map(|n| Spec::new(160 + n).text("a hit of the page test"))
        .collect();
    let ids = put_specs(&setup, &specs).await;
    let newest_first: Vec<EntryId> = ids.iter().rev().copied().collect();

    for limit in [1, 2, 3, 7, 8] {
        let (seen, pages) = search_pages(&setup, &read.token, "q=page+test", limit).await;
        assert_eq!(seen, newest_first, "limit {limit}");
        let expected_pages = usize::try_from(7_u32.div_ceil(limit)).expect("a count");
        assert_eq!(pages, expected_pages, "limit {limit}");
    }

    // The header is present exactly when more follow, and it is the text of the
    // search cursor of the last entry of the page.
    let first = get(
        &setup.app,
        "/v1/search?q=page+test&limit=3",
        Some(&read.token),
    )
    .await;
    assert_eq!(ids_of(&first.body), newest_first[..3]);
    let cursor = first.header("sesslog-next-before").expect("more follow");
    let before = search_cursor_from_text(&cursor).expect("a search cursor");
    let third = setup
        .fake
        .get_by_id(VAULT, newest_first[2])
        .await
        .expect("a lookup")
        .expect("the entry");
    assert_eq!(before, third.search_cursor());
    assert_eq!(cursor, search_cursor_to_text(third.search_cursor()));
    assert_eq!(first.header("sesslog-next-after-ingest-seq"), None);

    // `before` continues after that entry, whatever the query: the entries that
    // arrived before it.
    let rest = get(
        &setup.app,
        &format!("/v1/search?q=page+test&limit=10&before={cursor}"),
        Some(&read.token),
    )
    .await;
    assert_eq!(ids_of(&rest.body), newest_first[3..]);
    assert_eq!(rest.header("sesslog-next-before"), None);
}

/// Three lines in the form of Claude Code's records, written by hand: a prompt
/// at time 300 from a person's interface, an assistant's text at time 100, and
/// a prompt at time 200.
fn tagged_specs() -> [Spec; 3] {
    [
        Spec::new(190)
            .text(r#"{"type":"user","entrypoint":"cli","message":{"role":"user","content":"tag needle one"}}"#)
            .event_time(300),
        Spec::new(191)
            .text(r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"tag needle two"}]}}"#)
            .event_time(100),
        Spec::new(192)
            .text(r#"{"type":"user","message":{"role":"user","content":"tag needle three"}}"#)
            .event_time(200),
    ]
}

#[tokio::test]
async fn a_search_keeps_to_tags_and_takes_no_text_with_a_tag() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let ids = put_specs(&setup, &tagged_specs()).await;
    let search = |query: &'static str| {
        let app = setup.app.clone();
        let token = read.token.clone();
        async move { get(&app, &format!("/v1/search?{query}"), Some(&token)).await }
    };

    let users = search("q=needle&tag=speaker%3Duser").await;
    assert_eq!(users.status, StatusCode::OK, "{}", users.text());
    assert_eq!(ids_of(&users.body), [ids[2], ids[0]]);
    // A `=` of the pair may be sent as it is.
    let plain = search("q=needle&tag=speaker=assistant").await;
    assert_eq!(ids_of(&plain.body), [ids[1]]);
    let either = search("q=needle&tag=speaker%3Duser&tag=speaker%3Dassistant").await;
    assert_eq!(ids_of(&either.body), [ids[2], ids[1], ids[0]]);
    let by_session = search("q=needle&session_tag=driver%3Dperson").await;
    assert_eq!(ids_of(&by_session.body), [ids[2], ids[1], ids[0]]);
    let nobody = search("q=needle&session_tag=driver%3Dautomation").await;
    assert!(ids_of(&nobody.body).is_empty());
    // No text, with a tag.
    let no_text = search("tag=layer%3Dconversation").await;
    assert_eq!(no_text.status, StatusCode::OK, "{}", no_text.text());
    assert_eq!(ids_of(&no_text.body), [ids[2], ids[1], ids[0]]);

    for bad in [
        "tag=speaker",
        "q=needle&tag=Speaker%3Duser",
        "q=needle&session_tag=%3Dx",
        "q=needle&order=newest",
        "order=time",
    ] {
        let answer = search(bad).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(answer.code(), "bad_request", "{bad}");
    }
}

#[tokio::test]
async fn a_search_by_time_lists_by_event_time_with_a_cursor_of_its_own() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let ids = put_specs(&setup, &tagged_specs()).await;

    let whole = get(
        &setup.app,
        "/v1/search?q=needle&order=time",
        Some(&read.token),
    )
    .await;
    assert_eq!(whole.status, StatusCode::OK, "{}", whole.text());
    assert_eq!(
        ids_of(&whole.body),
        [ids[0], ids[2], ids[1]],
        "300, 200, 100"
    );

    let first = get(
        &setup.app,
        "/v1/search?q=needle&order=time&limit=1",
        Some(&read.token),
    )
    .await;
    assert_eq!(ids_of(&first.body), [ids[0]]);
    let cursor = first.header("sesslog-next-before").expect("more follow");
    let decoded = time_cursor_from_text(&cursor).expect("a cursor of a search by time");
    assert_eq!(decoded.time(), at(300));
    let rest = get(
        &setup.app,
        &format!("/v1/search?q=needle&order=time&before={cursor}"),
        Some(&read.token),
    )
    .await;
    assert_eq!(ids_of(&rest.body), [ids[2], ids[1]]);
    assert_eq!(rest.header("sesslog-next-before"), None);

    // A cursor of one order is refused by the other.
    let arrival = get(&setup.app, "/v1/search?q=needle&limit=1", Some(&read.token)).await;
    let arrival_cursor = arrival.header("sesslog-next-before").expect("more follow");
    for uri in [
        format!("/v1/search?q=needle&before={cursor}"),
        format!("/v1/search?q=needle&order=time&before={arrival_cursor}"),
    ] {
        let answer = get(&setup.app, &uri, Some(&read.token)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(answer.code(), "bad_cursor", "{uri}");
    }
}

#[tokio::test]
async fn the_session_list_shows_the_tags_of_a_session() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    put_specs(&setup, &tagged_specs()).await;
    let list = get(&setup.app, "/v1/sessions", Some(&read.token))
        .await
        .json();
    assert_eq!(
        list["sessions"][0]["tags"]["driver"],
        serde_json::json!(["person"])
    );
}

#[tokio::test]
async fn a_search_reads_the_vault_of_its_key_alone() {
    let setup = setup().await;
    let ours = setup.fake.add_key(VAULT, &[Scope::Read]);
    let theirs = setup.fake.add_key(OTHER_VAULT, &[Scope::Read]);
    let mine = put_specs(&setup, &[Spec::new(170).text("shared secret word")]).await;
    put(
        &setup.fake,
        OTHER_VAULT,
        &[Spec::new(171).text("shared secret word, theirs")],
    )
    .await;

    let answer = get(&setup.app, "/v1/search?q=secret+word", Some(&ours.token)).await;
    assert_eq!(ids_of(&answer.body), mine);
    let answer = get(&setup.app, "/v1/search?q=secret+word", Some(&theirs.token)).await;
    assert_eq!(
        ids_of(&answer.body),
        [Spec::new(171).text("shared secret word, theirs").id()]
    );
    // A request names no vault: a `vault` parameter is no part of it.
    let answer = get(
        &setup.app,
        &format!("/v1/search?q=secret+word&vault={OTHER_VAULT}"),
        Some(&ours.token),
    )
    .await;
    assert_eq!(ids_of(&answer.body), mine);
}

#[tokio::test]
async fn a_search_is_refused_without_the_read_scope_and_before_its_query_is_read() {
    let setup = setup().await;
    let ingest = setup.fake.add_key(VAULT, &[Scope::Ingest]);
    let admin = setup.fake.add_key(VAULT, &[Scope::Admin]);
    for token in [&ingest.token, &admin.token] {
        // A query that would be a bad request is not read: the answer is the
        // refusal of the scope.
        for uri in ["/v1/search?q=tag", "/v1/search"] {
            let answer = get(&setup.app, uri, Some(token)).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(answer.code(), "insufficient_scope");
        }
    }
    let anonymous = get(&setup.app, "/v1/search?q=tag", None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    // The refusal of a scope is an audit event, as for every read.
    setup.fake.audit.wait_for_calls(1).await;
}

#[tokio::test]
async fn a_search_with_a_bad_text_filter_limit_or_cursor_is_a_bad_request() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let since = time_to_text(at(2_000_000));
    let until = time_to_text(at(1_000_000));
    let window = format!("/v1/search?q=x&since={since}&until={until}");
    let too_long = format!("/v1/search?q={}", "x".repeat(1025));
    for uri in [
        "/v1/search",
        "/v1/search?q=",
        "/v1/search?q=%20%20%09",
        "/v1/search?q=a%00b",
        too_long.as_str(),
        "/v1/search?q=x&source=nowhere",
        "/v1/search?q=x&host=",
        "/v1/search?q=x&profile=",
        "/v1/search?q=x&session=a%00b",
        "/v1/search?q=x&since=yesterday",
        "/v1/search?q=x&until=tomorrow",
        window.as_str(),
        "/v1/search?q=x&limit=0",
        "/v1/search?q=x&limit=1001",
        "/v1/search?q=x&limit=ten",
    ] {
        let answer = get(&setup.app, uri, Some(&read.token)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(answer.code(), "bad_request", "{uri}");
    }

    // A cursor that is not a search cursor: the text of another kind, a plain
    // number, text that is no cursor at all.
    put(
        &setup.fake,
        VAULT,
        &[Spec::new(180), Spec::new(181), Spec::new(182).session(2)],
    )
    .await;
    let session_cursor = next_cursor(&setup, &read.token, "claude-code", 1).await;
    let list = get(&setup.app, "/v1/sessions?limit=1", Some(&read.token))
        .await
        .json();
    let list_cursor = list["next_cursor"]
        .as_str()
        .expect("more follow")
        .to_owned();
    for (what, cursor) in [
        ("a session cursor", session_cursor),
        ("a list cursor", list_cursor),
        ("a range cursor", "5".to_owned()),
        ("no cursor", "not-a-cursor!".to_owned()),
        ("an empty cursor", String::new()),
    ] {
        let answer = get(
            &setup.app,
            &format!("/v1/search?q=tag&before={cursor}"),
            Some(&read.token),
        )
        .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(answer.code(), "bad_cursor", "{what}");
    }
    // And a search cursor given to the other reads is as refused.
    let search_cursor =
        search_cursor_to_text(SearchCursor::new(IngestSeq::new(3).expect("a number")));
    for uri in [
        format!("/v1/sessions?cursor={search_cursor}"),
        format!("{}?cursor={search_cursor}", session_path("claude-code", 1)),
    ] {
        let answer = get(&setup.app, &uri, Some(&read.token)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(answer.code(), "bad_cursor", "{uri}");
    }
}

#[tokio::test]
async fn a_search_page_over_the_response_budget_is_cut_and_goes_on() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let five_mib = 5 * 1024 * 1024;
    let specs: Vec<Spec> = (190..193)
        .map(|tag| Spec::new(tag).text("big needle").raw_len(five_mib))
        .collect();
    let ids = put_specs(&setup, &specs).await;
    let newest_first: Vec<EntryId> = ids.iter().rev().copied().collect();

    // Newest first: two records, the second reaching 8 MiB, and a cursor.
    let first = get(
        &setup.app,
        "/v1/search?q=needle&limit=10",
        Some(&read.token),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(
        ids_of(&first.body),
        newest_first[..2],
        "the page is cut after the record that reached the budget"
    );
    let cursor = first.header("sesslog-next-before").expect("more follow");
    let second = get(
        &setup.app,
        &format!("/v1/search?q=needle&limit=10&before={cursor}"),
        Some(&read.token),
    )
    .await;
    assert_eq!(
        ids_of(&second.body),
        newest_first[2..],
        "nothing skipped or repeated"
    );
    assert_eq!(second.header("sesslog-next-before"), None);
}

// ---- Where the derived tags stand ----

/// Where the derived tags stand as a test sets it, and how many times the
/// router read it.
#[derive(Clone)]
struct Standing {
    value: Arc<Mutex<TagsStanding>>,
    reads: Arc<AtomicUsize>,
}

impl Standing {
    fn new(value: TagsStanding) -> Self {
        Self {
            value: Arc::new(Mutex::new(value)),
            reads: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set(&self, value: TagsStanding) {
        *self.value.lock().expect("the value is not poisoned") = value;
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// The function the router is given.
    fn reader(&self) -> impl Fn() -> TagsStanding + Send + Sync + 'static {
        let this = self.clone();
        move || {
            this.reads.fetch_add(1, Ordering::SeqCst);
            *this.value.lock().expect("the value is not poisoned")
        }
    }
}

/// [`setup`], with a router that reads where the tags stand from `standing`.
async fn setup_standing(standing: &Standing) -> Setup {
    let fake = Fake::new();
    fake.put_batch(VAULT, vec![Spec::new(1).entry()])
        .await
        .expect("an entry");
    let victim = fake.add_key(VAULT, &[Scope::Ingest]);
    let app = fake.router_with_standing(standing.reader());
    Setup { fake, app, victim }
}

const STANDINGS: [(TagsStanding, &str); 3] = [
    (TagsStanding::NotThrough, "not-through"),
    (TagsStanding::Changing, "changing"),
    (TagsStanding::Current, "current"),
];

#[tokio::test]
async fn a_search_by_a_tag_says_where_the_tags_stand_and_a_search_without_one_does_not() {
    let standing = Standing::new(TagsStanding::NotThrough);
    let setup = setup_standing(&standing).await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    let ids = put_specs(&setup, &tagged_specs()).await;
    let by_a_tag = [
        "q=needle&tag=speaker%3Duser",
        "q=needle&session_tag=driver%3Dperson",
        "tag=layer%3Dconversation",
        "q=needle&tag=speaker%3Duser&session_tag=driver%3Dperson",
        "q=needle&tag=speaker%3Duser&order=time",
    ];
    let by_no_tag = ["q=needle", "q=needle&order=time"];
    for (value, text) in STANDINGS {
        standing.set(value);
        for query in by_a_tag {
            let uri = format!("/v1/search?{query}");
            let answer = get(&setup.app, &uri, Some(&read.token)).await;
            assert_eq!(answer.status, StatusCode::OK, "{uri}: {}", answer.text());
            assert_eq!(answer.header(TAGS_STANDING).as_deref(), Some(text), "{uri}");
            assert_eq!(
                answer.header(SEARCH_HONOURS).as_deref(),
                Some(SEARCH_HONOURS_VALUE),
                "{uri}"
            );
        }
        for query in by_no_tag {
            let uri = format!("/v1/search?{query}");
            let answer = get(&setup.app, &uri, Some(&read.token)).await;
            assert_eq!(answer.status, StatusCode::OK, "{uri}: {}", answer.text());
            assert_eq!(answer.header(TAGS_STANDING), None, "{uri}");
            assert_eq!(
                answer.header(SEARCH_HONOURS).as_deref(),
                Some(SEARCH_HONOURS_VALUE),
                "{uri}"
            );
        }
        // The value is told and never acted on: the same entries come back.
        let users = get(
            &setup.app,
            "/v1/search?q=needle&tag=speaker%3Duser",
            Some(&read.token),
        )
        .await;
        assert_eq!(ids_of(&users.body), [ids[2], ids[0]], "{text}");
    }
}

#[tokio::test]
async fn a_search_without_a_tag_does_not_read_where_the_tags_stand() {
    let standing = Standing::new(TagsStanding::Current);
    let setup = setup_standing(&standing).await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    put_specs(&setup, &tagged_specs()).await;
    let answer = get(&setup.app, "/v1/search?q=needle", Some(&read.token)).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(standing.reads(), 0);
    let answer = get(
        &setup.app,
        "/v1/search?q=needle&tag=speaker%3Duser",
        Some(&read.token),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(standing.reads(), 1, "once, for the one search by a tag");
}

#[tokio::test]
async fn the_standing_a_search_tells_is_the_one_read_before_its_store_call() {
    let standing = Standing::new(TagsStanding::Changing);
    let setup = setup_standing(&standing).await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    put_specs(&setup, &tagged_specs()).await;
    // A read of the store waits while the gate is shut.
    setup.fake.puts.hold();
    let app = setup.app.clone();
    let token = read.token.clone();
    let pending = tokio::spawn(async move {
        get(&app, "/v1/search?q=needle&tag=speaker%3Duser", Some(&token)).await
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while standing.reads() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the handler read the standing");
    // The tags come to be current while the store call runs.
    standing.set(TagsStanding::Current);
    setup.fake.puts.release();
    let answer = pending.await.expect("the request ended");
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.header(TAGS_STANDING).as_deref(),
        Some("changing"),
        "the value read before the call"
    );
    assert_eq!(standing.reads(), 1);
}

#[tokio::test]
async fn a_router_made_with_the_options_alone_says_not_through() {
    let setup = setup().await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    put_specs(&setup, &tagged_specs()).await;
    let search = get(
        &setup.app,
        "/v1/search?q=needle&tag=speaker%3Duser",
        Some(&read.token),
    )
    .await;
    assert_eq!(search.status, StatusCode::OK);
    assert_eq!(search.header(TAGS_STANDING).as_deref(), Some("not-through"));
    let route = get(&setup.app, "/v1/tags/standing", Some(&read.token)).await;
    assert_eq!(route.status, StatusCode::OK);
    assert_eq!(route.json()["standing"], "not-through");
}

#[tokio::test]
async fn the_standing_route_answers_the_standing_and_the_rules_versions_and_nothing_else() {
    let standing = Standing::new(TagsStanding::NotThrough);
    let setup = setup_standing(&standing).await;
    let read = setup.fake.add_key(VAULT, &[Scope::Read]);
    // A read of the store waits while the gate is shut: the route answers
    // without one.
    setup.fake.puts.hold();
    for (value, text) in STANDINGS {
        standing.set(value);
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            get(&setup.app, "/v1/tags/standing", Some(&read.token)),
        )
        .await
        .expect("the route made no store call");
        assert_eq!(answer.status, StatusCode::OK, "{text}");
        assert_eq!(
            answer.header("cache-control").as_deref(),
            Some("no-store"),
            "{text}"
        );
        let json = answer.json();
        let object = json.as_object().expect("an object");
        let mut members: Vec<&str> = object.keys().map(String::as_str).collect();
        members.sort_unstable();
        assert_eq!(members, ["rules", "standing"], "{text}");
        assert_eq!(json["standing"], text);
        let rules = json["rules"]
            .as_object()
            .expect("the rules of each harness");
        assert_eq!(rules.len(), Source::ALL.len(), "{text}");
        for source in Source::ALL {
            assert_eq!(
                rules[source.as_str()],
                derive::rules(source).version(),
                "{source:?}"
            );
        }
    }
    setup.fake.puts.release();
    assert!(
        setup.fake.audit.events().is_empty(),
        "the route writes no audit event"
    );
}
