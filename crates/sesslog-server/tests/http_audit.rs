//! The audit events of the HTTP service, over a fake backend and without a
//! database.
//!
//! The router of `sesslog_server::http` is driven with `tower`'s `oneshot` over
//! the backend of `tests/fake/mod.rs`, whose audit log records events, applies
//! the one-minute coalescing itself, and can be made to fail its writes. What the
//! tests show is listed in the verification V-12 of the books: each kind of event
//! is recorded as the module doc of `audit` gives it; a flood of one token in a
//! minute is one event and still answers `401`; what is not an event leaves none;
//! a failing write of a failure event changes no answer, and a failing write of
//! the event of a key change fails the change; an admin key reads the events of
//! its own vault and no other, newest first and paged; and no event or answer
//! holds a token, a hash, a body marker or a query marker.

mod fake;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, StatusCode, header};
use sesslog_core::infra::stream::binary_to_text;
use sesslog_server::audit::{Actor, AuditEvent, AuditKind, AuditOutcome, RecordedEvent};
use sesslog_server::auth::{KeyId, KeyRefusal, Scope, Scopes, Token, TokenEnv};

use fake::{
    Answer, Fake, Issued, OTHER_VAULT, START, Spec, VAULT, at, get, post_batch, post_json, request,
    send, stream_of,
};

/// A minute, in microseconds.
const MINUTE: i64 = 60_000_000;

/// Planted in a body, a query and a label, and looked for in the events.
const MARKER: &str = "zz-marker-zz";

/// The text of a token that no key has; `n` makes another.
fn unknown_token(n: u8) -> String {
    Token::generate(&TokenEnv::default(), [n; 32]).expose()
}

/// The events the fake recorded, oldest first.
fn events(fake: &Fake) -> Vec<AuditEvent> {
    fake.audit
        .events()
        .iter()
        .map(|recorded| *recorded.event())
        .collect()
}

/// `POST uri` with no body.
async fn post_empty(app: &Router, uri: &str, token: &str) -> Answer {
    let request = request(Method::POST, uri, Some(token))
        .body(Body::empty())
        .expect("a request");
    send(app, request).await
}

/// The key identifier an issue or a revoke answered with.
fn key_of(answer: &Answer) -> KeyId {
    answer.json()["key_id"]
        .as_str()
        .expect("a key id in the answer")
        .parse()
        .expect("a key id")
}

/// The event identifiers of a page of the events route, in the order given.
fn ids_of(answer: &Answer) -> Vec<i64> {
    answer.json()["events"]
        .as_array()
        .expect("a list of events")
        .iter()
        .map(|event| event["event_id"].as_i64().expect("an event id"))
        .collect()
}

/// A fake, its router, and an admin key of the vault `VAULT`.
fn setup() -> (Fake, Router, Issued) {
    let fake = Fake::new();
    let app = fake.router();
    let admin = fake.add_key(VAULT, &[Scope::Admin]);
    (fake, app, admin)
}

#[tokio::test]
async fn an_unknown_token_is_one_event_with_no_vault_and_the_scope_of_the_route() {
    let fake = Fake::new();
    let app = fake.router();
    let answer = get(&app, "/v1/sessions", Some(&unknown_token(1))).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    fake.audit.wait_for_calls(1).await;

    let recorded = events(&fake);
    assert_eq!(
        recorded,
        [AuditEvent::UnknownKey {
            scope: Scope::Read,
            at: at(START)
        }]
    );
    let event = &recorded[0];
    assert_eq!(event.kind(), AuditKind::Authentication);
    assert_eq!(event.outcome(), AuditOutcome::UnknownKey);
    assert_eq!(event.vault(), None);
    assert_eq!(event.actor_key(), None);
    assert_eq!(event.actor_kind().as_str(), "unidentified");
}

#[tokio::test]
async fn a_revoked_and_an_expired_key_are_events_with_their_key_and_vault() {
    let fake = Fake::new();
    let app = fake.router();
    let revoked = fake.add_key(VAULT, &[Scope::Read]);
    fake.keys.revoke(revoked.key_id, START - 1);
    let expired = fake.add_key_expiring(OTHER_VAULT, &[Scope::Ingest], Some(START));

    assert_eq!(
        get(&app, "/v1/sessions", Some(&revoked.token)).await.status,
        StatusCode::UNAUTHORIZED
    );
    fake.audit.wait_for_calls(1).await;
    let stream = stream_of(OTHER_VAULT, &[Spec::new(1).envelope()]);
    assert_eq!(
        post_batch(&app, Some(&expired.token), stream).await.status,
        StatusCode::UNAUTHORIZED
    );
    fake.audit.wait_for_calls(2).await;

    assert_eq!(
        events(&fake),
        [
            AuditEvent::KeyRefused {
                key: revoked.key_id,
                vault: VAULT,
                reason: KeyRefusal::Revoked,
                scope: Scope::Read,
                at: at(START),
            },
            AuditEvent::KeyRefused {
                key: expired.key_id,
                vault: OTHER_VAULT,
                reason: KeyRefusal::Expired,
                scope: Scope::Ingest,
                at: at(START),
            },
        ]
    );
    let refused = events(&fake);
    assert_eq!(refused[0].outcome(), AuditOutcome::RevokedKey);
    assert_eq!(refused[0].actor_key(), Some(revoked.key_id));
    assert_eq!(refused[1].outcome(), AuditOutcome::ExpiredKey);
}

#[tokio::test]
async fn a_key_without_the_scope_of_the_route_is_an_authorization_event_with_the_missing_scope() {
    let fake = Fake::new();
    let app = fake.router();
    let ingest = fake.add_key(VAULT, &[Scope::Ingest]);
    let answer = get(&app, "/v1/sessions", Some(&ingest.token)).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    fake.audit.wait_for_calls(1).await;

    let recorded = events(&fake);
    assert_eq!(
        recorded,
        [AuditEvent::KeyRefused {
            key: ingest.key_id,
            vault: VAULT,
            reason: KeyRefusal::MissingScope,
            scope: Scope::Read,
            at: at(START),
        }]
    );
    assert_eq!(recorded[0].kind(), AuditKind::Authorization);
    assert_eq!(recorded[0].outcome(), AuditOutcome::MissingScope);
}

#[tokio::test]
async fn issuing_and_revoking_over_http_are_events_of_the_admin_key() {
    let (fake, app, admin) = setup();
    let issued = post_json(
        &app,
        "/v1/keys",
        Some(&admin.token),
        r#"{"label": "new", "scopes": ["read", "ingest"]}"#,
    )
    .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text());
    let new_key = key_of(&issued);

    let uri = format!("/v1/keys/{new_key}/revoke");
    assert_eq!(
        post_empty(&app, &uri, &admin.token).await.status,
        StatusCode::OK
    );
    assert_eq!(
        post_empty(&app, &uri, &admin.token).await.status,
        StatusCode::OK
    );

    let by_admin = Actor::Key(admin.key_id);
    assert_eq!(
        events(&fake),
        [
            AuditEvent::KeyIssued {
                vault: VAULT,
                actor: by_admin,
                key: new_key,
                scopes: Scopes::new([Scope::Ingest, Scope::Read]).unwrap(),
                at: at(START),
            },
            AuditEvent::KeyRevoked {
                vault: VAULT,
                actor: by_admin,
                key: new_key,
                first: true,
                at: at(START),
            },
            AuditEvent::KeyRevoked {
                vault: VAULT,
                actor: by_admin,
                key: new_key,
                first: false,
                at: at(START),
            },
        ]
    );
    let recorded = events(&fake);
    assert_eq!(recorded[0].kind(), AuditKind::KeyIssue);
    assert_eq!(recorded[0].target_key(), Some(new_key));
    assert_eq!(recorded[1].outcome(), AuditOutcome::Revoked);
    assert_eq!(recorded[2].outcome(), AuditOutcome::AlreadyRevoked);
    assert_eq!(fake.audit.calls(), 0, "no refusal was recorded");
}

#[tokio::test]
async fn many_refusals_of_one_token_in_a_minute_are_one_event_and_each_answers_401() {
    let fake = Fake::new();
    let app = fake.router();
    let token = unknown_token(2);
    for second in 0..6 {
        fake.clock.set(START + second * 1_000_000);
        let answer = get(&app, "/v1/sessions", Some(&token)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer.code(), "unauthorized");
    }
    fake.audit.wait_for_calls(1).await;
    fake.audit.settle().await;
    assert_eq!(fake.audit.calls(), 1, "the gate asked for one write");
    assert_eq!(events(&fake).len(), 1);

    // Another route scope is another bucket, in the same minute.
    let other = get(&app, "/v1/keys", Some(&token)).await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
    fake.audit.wait_for_calls(2).await;

    // A minute later the first bucket records once more.
    fake.clock.set(START + MINUTE);
    let later = get(&app, "/v1/sessions", Some(&token)).await;
    assert_eq!(later.status, StatusCode::UNAUTHORIZED);
    fake.audit.wait_for_calls(3).await;
    fake.audit.settle().await;
    let recorded = events(&fake);
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[2].occurred_at(), at(START + MINUTE));
}

#[tokio::test]
async fn what_is_not_an_event_leaves_none() {
    let (fake, app, admin) = setup();
    let ingest = fake.add_key(VAULT, &[Scope::Ingest]);
    let read = fake.add_key(VAULT, &[Scope::Read]);
    let foreign = fake.add_key(OTHER_VAULT, &[Scope::Read]);

    // No usable credentials: no header, another scheme, a token that does not
    // parse.
    assert_eq!(
        get(&app, "/v1/sessions", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let basic = request(Method::GET, "/v1/sessions", None)
        .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .body(Body::empty())
        .expect("a request");
    assert_eq!(send(&app, basic).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(&app, "/v1/sessions", Some("not-a-token")).await.status,
        StatusCode::UNAUTHORIZED
    );

    // A batch whose stream names another vault.
    let wrong = stream_of(OTHER_VAULT, &[Spec::new(9).envelope()]);
    let answer = post_batch(&app, Some(&ingest.token), wrong).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.code(), "wrong_vault");

    // An issue refused before its insert, and a revoke of a key of another vault.
    let past = post_json(
        &app,
        "/v1/keys",
        Some(&admin.token),
        r#"{"label": "old", "scopes": ["read"], "expires_at": "2000-01-01T00:00:00.000000Z"}"#,
    )
    .await;
    assert_eq!(past.status, StatusCode::BAD_REQUEST);
    let uri = format!("/v1/keys/{}/revoke", foreign.key_id);
    assert_eq!(
        post_empty(&app, &uri, &admin.token).await.status,
        StatusCode::NOT_FOUND
    );

    // A read of the audit route.
    assert_eq!(
        get(&app, "/v1/audit-events", Some(&admin.token))
            .await
            .status,
        StatusCode::OK
    );

    // Requests that succeed on every read and write route.
    let entry = Spec::new(1);
    let stored = post_batch(
        &app,
        Some(&ingest.token),
        stream_of(VAULT, &[entry.envelope()]),
    )
    .await;
    assert_eq!(stored.status, StatusCode::OK);
    let entry_path = format!("/v1/entries/{}", binary_to_text(entry.id().as_array()));
    let session_path = format!(
        "/v1/sessions/claude-code/{}/entries",
        binary_to_text(&[1; 16])
    );
    for uri in [
        entry_path.as_str(),
        "/v1/entries",
        "/v1/sessions",
        session_path.as_str(),
    ] {
        assert_eq!(
            get(&app, uri, Some(&read.token)).await.status,
            StatusCode::OK,
            "{uri}"
        );
    }
    assert_eq!(
        get(&app, "/v1/keys", Some(&admin.token)).await.status,
        StatusCode::OK
    );

    fake.audit.settle().await;
    assert_eq!(fake.audit.calls(), 0, "no write of a failure was asked for");
    assert!(events(&fake).is_empty(), "{:?}", events(&fake));
}

#[tokio::test]
async fn a_failing_failure_write_changes_no_answer_and_the_next_failure_tries_again() {
    let fake = Fake::new();
    let app = fake.router();
    let token = unknown_token(3);
    let normal = get(&app, "/v1/sessions", Some(&token)).await;
    fake.audit.wait_for_calls(1).await;

    fake.audit.fail_failures(true);
    fake.clock.set(START + MINUTE);
    let failing = get(&app, "/v1/sessions", Some(&token)).await;
    fake.audit.wait_for_calls(2).await;
    // The gate forgets its bucket after the failed write returns, a moment
    // after the fake counted it.
    fake.audit.settle().await;
    assert_eq!(failing.status, normal.status);
    assert_eq!(failing.body, normal.body);
    assert_eq!(failing.headers, normal.headers);
    assert_eq!(events(&fake).len(), 1, "the failed write recorded nothing");

    // The failed write made the gate forget its bucket: the next failure of it,
    // in the same minute, asks for the write again.
    fake.audit.fail_failures(false);
    let again = get(&app, "/v1/sessions", Some(&token)).await;
    assert_eq!(again.status, normal.status);
    fake.audit.wait_for_calls(3).await;
    fake.audit.settle().await;
    assert_eq!(events(&fake).len(), 2);
}

#[tokio::test]
async fn a_key_change_whose_event_cannot_be_written_is_not_made_and_answers_503() {
    let (fake, app, admin) = setup();
    let victim = fake.add_key(VAULT, &[Scope::Read]);

    fake.audit.fail_key_events(true);
    let issue = post_json(
        &app,
        "/v1/keys",
        Some(&admin.token),
        r#"{"label": "new", "scopes": ["read"]}"#,
    )
    .await;
    assert_eq!(issue.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(issue.code(), "store_unavailable");
    let revoke = post_empty(
        &app,
        &format!("/v1/keys/{}/revoke", victim.key_id),
        &admin.token,
    )
    .await;
    assert_eq!(revoke.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(revoke.code(), "store_unavailable");

    let listed = get(&app, "/v1/keys", Some(&admin.token)).await.json();
    assert_eq!(
        listed["keys"].as_array().unwrap().len(),
        2,
        "no key was issued"
    );
    let row = fake.keys.row(victim.key_id).expect("the victim's row");
    assert_eq!(row.revoked_at, None, "the revoke was not made");
    assert!(events(&fake).is_empty());

    // Once the events can be written again, the same requests go through.
    fake.audit.fail_key_events(false);
    assert_eq!(
        post_empty(
            &app,
            &format!("/v1/keys/{}/revoke", victim.key_id),
            &admin.token
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(events(&fake).len(), 1);
}

#[tokio::test]
async fn an_admin_key_lists_only_its_own_vaults_events_newest_first_and_paged() {
    let fake = Fake::new();
    let app = fake.router();
    let admin_a = fake.add_key(VAULT, &[Scope::Admin]);
    let admin_b = fake.add_key(OTHER_VAULT, &[Scope::Admin]);
    let weak_a = fake.add_key(VAULT, &[Scope::Ingest]);
    let revoked_b = fake.add_key(OTHER_VAULT, &[Scope::Read]);
    fake.keys.revoke(revoked_b.key_id, START - 1);

    // 1: an unknown token, which has no vault.
    get(&app, "/v1/sessions", Some(&unknown_token(4))).await;
    fake.audit.wait_for_calls(1).await;
    // 2, 3: two keys issued in the other vault.
    for label in ["b1", "b2"] {
        let body = format!(r#"{{"label": "{label}", "scopes": ["read"]}}"#);
        let answer = post_json(&app, "/v1/keys", Some(&admin_b.token), &body).await;
        assert_eq!(answer.status, StatusCode::CREATED);
    }
    // 4, 5, 6: three keys issued in this vault.
    for label in ["a1", "a2", "a3"] {
        let body = format!(r#"{{"label": "{label}", "scopes": ["read"]}}"#);
        let answer = post_json(&app, "/v1/keys", Some(&admin_a.token), &body).await;
        assert_eq!(answer.status, StatusCode::CREATED);
    }
    // 7: a key of this vault without `admin` asks for the events.
    let refused = get(&app, "/v1/audit-events", Some(&weak_a.token)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    fake.audit.wait_for_calls(2).await;
    // 8: a revoked key of the other vault.
    get(&app, "/v1/sessions", Some(&revoked_b.token)).await;
    fake.audit.wait_for_calls(3).await;
    assert_eq!(fake.audit.events().len(), 8);

    // This vault: its three issues and the refusal of its key, newest first.
    let all = get(&app, "/v1/audit-events", Some(&admin_a.token)).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.text());
    assert_eq!(ids_of(&all), [7, 6, 5, 4]);
    assert!(all.json()["next_before"].is_null());
    for event in all.json()["events"].as_array().unwrap() {
        assert_eq!(event["vault_id"], VAULT.to_string(), "{event}");
    }
    let refusal = &all.json()["events"][0];
    assert_eq!(refusal["kind"], "authorization");
    assert_eq!(refusal["outcome"], "missing_scope");
    assert_eq!(refusal["actor"], "key");
    assert_eq!(refusal["actor_key_id"], weak_a.key_id.to_string());
    assert_eq!(refusal["scope"], "admin");
    assert!(refusal["target_key_id"].is_null());
    assert!(refusal["granted_scopes"].is_null());
    let issue = &all.json()["events"][1];
    assert_eq!(issue["kind"], "key_issue");
    assert_eq!(issue["actor_key_id"], admin_a.key_id.to_string());
    assert_eq!(issue["granted_scopes"], serde_json::json!(["read"]));
    assert!(issue["window_start"].is_null());

    // Paged to the end by the identifier the answer gives.
    let first = get(&app, "/v1/audit-events?limit=3", Some(&admin_a.token)).await;
    assert_eq!(ids_of(&first), [7, 6, 5]);
    assert_eq!(first.json()["next_before"], 5);
    let rest = get(
        &app,
        "/v1/audit-events?limit=3&before=5",
        Some(&admin_a.token),
    )
    .await;
    assert_eq!(ids_of(&rest), [4]);
    assert!(rest.json()["next_before"].is_null());

    // The other vault sees its own, and neither the unknown token's event nor
    // this vault's.
    let theirs = get(&app, "/v1/audit-events", Some(&admin_b.token)).await;
    assert_eq!(ids_of(&theirs), [8, 3, 2]);
    for event in theirs.json()["events"].as_array().unwrap() {
        assert_eq!(event["vault_id"], OTHER_VAULT.to_string(), "{event}");
    }
}

#[tokio::test]
async fn the_events_route_refuses_a_bad_page_request() {
    let (_fake, app, admin) = setup();
    for uri in [
        "/v1/audit-events?limit=0",
        "/v1/audit-events?limit=1001",
        "/v1/audit-events?limit=many",
        "/v1/audit-events?before=0",
        "/v1/audit-events?before=-3",
        "/v1/audit-events?before=abc",
    ] {
        let answer = get(&app, uri, Some(&admin.token)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(answer.code(), "bad_request", "{uri}");
    }
}

/// The text a token would leave in an event: the whole token, its secret, the
/// prefix of the secret, and its hash in hex and in base64url.
fn traces_of(token: &str) -> Vec<String> {
    let secret = token
        .strip_prefix("slk_live_")
        .expect("a token of the default environment");
    let parsed = Token::parse(token).expect("a token");
    let hash = parsed.hash();
    let hex: String = hash
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    vec![
        token.to_owned(),
        secret.to_owned(),
        secret[..8].to_owned(),
        hex,
        binary_to_text(hash.as_bytes()),
    ]
}

#[tokio::test]
async fn no_event_and_no_answer_of_the_events_route_holds_a_token_a_hash_or_a_marker() {
    let (fake, app, admin) = setup();
    let unknown = unknown_token(5);
    let revoked = fake.add_key(VAULT, &[Scope::Read]);
    fake.keys.revoke(revoked.key_id, START - 1);
    let under_scoped = fake.add_key(VAULT, &[Scope::Ingest]);

    // A key issued with a marker for a label, over a body that holds the marker.
    let body = format!(r#"{{"label": "{MARKER}-label", "scopes": ["read"]}}"#);
    let issued = post_json(&app, "/v1/keys", Some(&admin.token), &body).await;
    assert_eq!(issued.status, StatusCode::CREATED);
    let new_token = issued.json()["token"].as_str().unwrap().to_owned();
    let new_key = key_of(&issued);
    assert_eq!(
        post_empty(&app, &format!("/v1/keys/{new_key}/revoke"), &admin.token)
            .await
            .status,
        StatusCode::OK
    );

    // Refusals with a marker in the query and in the body.
    let marked_query = format!("/v1/entries?source={MARKER}&since={MARKER}");
    assert_eq!(
        get(&app, &marked_query, Some(&unknown)).await.status,
        StatusCode::UNAUTHORIZED
    );
    fake.audit.wait_for_calls(1).await;
    let marked_body = format!("{MARKER}\n{MARKER}\n").into_bytes();
    assert_eq!(
        post_batch(&app, Some(&revoked.token), marked_body)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    fake.audit.wait_for_calls(2).await;
    assert_eq!(
        get(&app, &marked_query, Some(&under_scoped.token))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    fake.audit.wait_for_calls(3).await;
    assert_eq!(fake.audit.events().len(), 5);

    let listed = get(&app, "/v1/audit-events?limit=1000", Some(&admin.token)).await;
    assert_eq!(listed.status, StatusCode::OK);
    let shown = format!("{:?}", fake.audit.events());
    let answered = listed.text();

    let mut traces = Vec::new();
    for token in [
        &unknown,
        &revoked.token,
        &under_scoped.token,
        &new_token,
        &admin.token,
    ] {
        traces.extend(traces_of(token));
    }
    traces.push(MARKER.to_owned());
    for trace in &traces {
        assert!(
            !shown.contains(trace.as_str()),
            "{trace} is in an event: {shown}"
        );
        assert!(
            !answered.contains(trace.as_str()),
            "{trace} is in the answer: {answered}"
        );
    }

    // What the events hold is ids, names and times: the route lists this
    // vault's four (the issue, the revoke, and the two refusals of its keys),
    // and not the unknown token's.
    let recorded: Vec<RecordedEvent> = fake.audit.events();
    assert_eq!(ids_of(&listed), [5, 4, 2, 1]);
    assert!(recorded.iter().all(|event| event.id().get() >= 1));
}
