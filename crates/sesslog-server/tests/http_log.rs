//! What the service writes to its log: never a token, never a body.
//!
//! This binary has one test and installs a global log subscriber at the most
//! verbose level, writing to a buffer. A global subscriber, which can be set
//! once for the binary, catches the events of every thread, the blocking threads
//! that read and write a body included; a subscriber of one thread would miss
//! them. The test sends requests that succeed, are refused, and carry a bad
//! body, with a known token and a marker planted in the body, and then reads the
//! buffer: the token, its secret part and the marker are not in it, and the event
//! the blocking thread emits after it read a body is, which shows the blocking
//! path is captured. A refused request still writes its line with the reason,
//! beside its audit event.

mod fake;

use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};

use axum::http::StatusCode;
use sesslog_server::auth::{Scope, Token, TokenEnv};
use tracing_subscriber::fmt::MakeWriter;

use fake::{Fake, Spec, VAULT, get, post_batch, stream_of};

/// What the subscriber wrote.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Buffer {
    fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// The writer the subscriber gets for one event.
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buffer {
    type Writer = Sink;

    fn make_writer(&'a self) -> Sink {
        Sink(Arc::clone(&self.0))
    }
}

/// Planted in a body and a header, and looked for in the log.
const MARKER: &str = "zz-marker-zz";

#[tokio::test]
async fn the_token_and_the_body_are_never_written_to_the_log() {
    let buffer = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buffer.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("this binary sets its one global subscriber");

    let fake = Fake::new();
    let app = fake.router();
    let key = fake.add_key(VAULT, &[Scope::Ingest, Scope::Read]);
    let revoked = fake.add_key(VAULT, &[Scope::Read]);
    fake.keys.revoke(revoked.key_id, 1);
    let expired = fake.add_key_expiring(VAULT, &[Scope::Read], Some(1));
    let secret_of = |token: &str| {
        token
            .strip_prefix("slk_live_")
            .expect("a token of the default environment")
            .to_owned()
    };

    // A request that succeeds, then a batch whose body is read on a blocking
    // thread, then a write of the last use that fails.
    assert_eq!(
        get(&app, "/v1/sessions", Some(&key.token)).await.status,
        StatusCode::OK
    );
    fake.keys.wait_for_calls(1).await;
    let batch = post_batch(
        &app,
        Some(&key.token),
        stream_of(VAULT, &[Spec::new(1).envelope()]),
    )
    .await;
    assert_eq!(batch.status, StatusCode::OK);
    fake.keys.wait_for_calls(2).await;
    fake.keys.fail_uses(true);
    assert_eq!(
        get(&app, "/v1/sessions", Some(&key.token)).await.status,
        StatusCode::OK
    );
    fake.keys.wait_for_calls(3).await;

    // Requests that are refused: a revoked key, an expired one, a token that
    // does not parse and one that no key has.
    let unknown = Token::generate(&TokenEnv::default(), [0x99; 32]).expose();
    let malformed = format!("slk_live_{MARKER}");
    for token in [&revoked.token, &expired.token, &malformed, &unknown] {
        let answer = get(&app, "/v1/sessions", Some(token)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }

    // A bad body that holds the marker, in a key no record has and in the
    // header of the stream.
    let bad = format!(
        "{{\"sesslog_stream\":1,\"vault_id\":\"{VAULT}\"}}\n{{\"{MARKER}\":\"{MARKER}\"}}\n"
    );
    let answer = post_batch(&app, Some(&key.token), bad.into_bytes()).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let not_a_stream = format!("{MARKER}\n");
    let answer = post_batch(&app, Some(&key.token), not_a_stream.into_bytes()).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);

    // The warning of the failed write is logged after the write returns, off the
    // request's path: wait for it.
    for _ in 0..200 {
        if buffer.text().contains("could not be recorded") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let log = buffer.text();
    assert!(!log.is_empty(), "the subscriber was installed");
    for token in [
        &key.token,
        &revoked.token,
        &expired.token,
        &malformed,
        &unknown,
    ] {
        assert!(!log.contains(token.as_str()), "a whole token is in the log");
        let secret = secret_of(token);
        assert!(
            !log.contains(&secret),
            "the secret of a token is in the log: {secret}"
        );
    }
    assert!(!log.contains(MARKER), "a part of a body is in the log");
    assert!(
        !log.contains("Bearer"),
        "the Authorization header is in the log"
    );

    // The event the blocking thread emits once it has read a body is there:
    // the blocking path is captured.
    assert!(
        log.contains("stream read"),
        "the event of the blocking thread is missing:\n{log}"
    );
    // A failed use record is logged with the key's id and without the token.
    assert!(log.contains("could not be recorded"), "{log}");
    assert!(log.contains(&key.key_id.to_string()));

    // A refused request still writes its line, with the reason, alongside its
    // audit event: the revoked, the expired and the unknown token each have
    // one (the token that does not parse has no key and no event).
    fake.audit.wait_for_calls(3).await;
    assert_eq!(fake.audit.events().len(), 3);
    assert!(log.contains("a request was refused"), "{log}");
    for reason in ["Revoked", "Expired", "Unknown"] {
        assert!(
            log.contains(&format!("reason={reason}")),
            "no line with the reason {reason}:\n{log}"
        );
    }
    assert!(log.contains(&revoked.key_id.to_string()));
}
