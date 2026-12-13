//! The health route, over a fake backend and without a database.
//!
//! The router of `sesslog_server::http` is driven with `tower`'s `oneshot`, so
//! no socket and no fixed port are opened and no environment is read, over the
//! backend of `tests/fake/mod.rs`. What the tests show is listed in the
//! verification V-22 of the books: `GET /healthz` is `200` with an empty body
//! without a key; an unknown token and an `Authorization` that is not a bearer
//! change nothing, and the fake is asked for no audit event and no use record;
//! `HEAD` is `200`; and `POST` is `405`.

mod fake;

use axum::body::Body;
use axum::http::{Method, StatusCode, header};
use sesslog_server::auth::{Token, TokenEnv};

use fake::{Fake, get, request, send};

/// The text of a token that no key has.
fn unknown_token() -> String {
    Token::generate(&TokenEnv::default(), [0x99; 32]).expose()
}

/// Asserts that the fake was asked for no audit event and no use record. The
/// answer has been read, so a task the request spawned would have had its turn.
async fn assert_nothing_recorded(fake: &Fake) {
    fake.audit.settle().await;
    assert!(fake.audit.events().is_empty());
    assert_eq!(fake.audit.calls(), 0);
    assert_eq!(fake.keys.calls(), 0);
}

#[tokio::test]
async fn get_without_a_key_is_200_with_an_empty_body() {
    let fake = Fake::new();
    let answer = get(&fake.router(), "/healthz", None).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.body.is_empty());
    assert_nothing_recorded(&fake).await;
}

#[tokio::test]
async fn an_unknown_token_is_still_200_and_records_nothing() {
    let fake = Fake::new();
    let answer = get(&fake.router(), "/healthz", Some(&unknown_token())).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.body.is_empty());
    assert_nothing_recorded(&fake).await;
}

#[tokio::test]
async fn an_authorization_that_is_not_a_bearer_is_still_200_and_records_nothing() {
    let fake = Fake::new();
    let basic = request(Method::GET, "/healthz", None)
        .header(header::AUTHORIZATION, "Basic abc")
        .body(Body::empty())
        .expect("a request");
    let answer = send(&fake.router(), basic).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.body.is_empty());
    assert_nothing_recorded(&fake).await;
}

#[tokio::test]
async fn head_is_200() {
    let fake = Fake::new();
    let head = request(Method::HEAD, "/healthz", None)
        .body(Body::empty())
        .expect("a request");
    let answer = send(&fake.router(), head).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.body.is_empty());
}

#[tokio::test]
async fn post_is_405() {
    let fake = Fake::new();
    let post = request(Method::POST, "/healthz", None)
        .body(Body::empty())
        .expect("a request");
    let answer = send(&fake.router(), post).await;
    assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_nothing_recorded(&fake).await;
}
