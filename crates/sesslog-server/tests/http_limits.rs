//! The limits of a request, over the fake backend and without a database.
//!
//! The router of `sesslog_server::http` is driven with `tower`'s `oneshot` on
//! tokio's paused clock, so no test waits the real time: a body that stalls, a
//! put that is held, bodies held mid-read and a key's rate are all measured in
//! virtual seconds. Only the head timeout is tested over a socket, through
//! `http::serve`, because it is hyper's and needs a connection; its time is the
//! least a `Limits` takes, one second. What the tests show is listed in the
//! verification V-14 of the books.

mod fake;

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Method, StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use sesslog_server::auth::Scope;
use sesslog_server::http::{ByteSize, KeyRate, Limits, LimitsError, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep};

use fake::{Answer, Counted, Fake, Issued, Spec, VAULT, get, post_batch, request, send, stream_of};

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// The least memory of bodies a `Limits` takes, in MiB, which the error of
/// `Limits::new` names.
fn min_mib() -> u64 {
    let one = ByteSize::from_mib(1).expect("a size");
    match Limits::new(secs(30), secs(60), secs(120), one, KeyRate::Off) {
        Err(LimitsError::BodyMemoryBelowOneBody { min_mib }) => min_mib,
        other => panic!("one MiB is below one body of the worst case: {other:?}"),
    }
}

/// The default times, the least memory that holds one body, and this rate.
fn limits(rate: KeyRate) -> Limits {
    let memory = ByteSize::from_mib(min_mib()).expect("a size");
    Limits::new(secs(30), secs(60), secs(120), memory, rate).expect("limits")
}

fn rate(per_second: u32, burst: u32) -> KeyRate {
    KeyRate::PerKey {
        per_second: NonZeroU32::new(per_second).expect("a rate"),
        burst: NonZeroU32::new(burst).expect("a burst"),
    }
}

/// A body that sends its frames one `gap` apart, the first after `first`, and
/// then ends after one more `gap`.
struct Trickle {
    frames: VecDeque<Bytes>,
    gap: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl Trickle {
    fn body(frames: &[&'static [u8]], first: Duration, gap: Duration) -> Body {
        Body::new(Self {
            frames: frames
                .iter()
                .map(|frame| Bytes::from_static(frame))
                .collect(),
            gap,
            sleep: Box::pin(tokio::time::sleep(first)),
        })
    }
}

impl HttpBody for Trickle {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.sleep.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        match this.frames.pop_front() {
            Some(frame) => {
                this.sleep.as_mut().reset(Instant::now() + this.gap);
                Poll::Ready(Some(Ok(Frame::data(frame))))
            }
            None => Poll::Ready(None),
        }
    }
}

/// A batch request with this body, and the length it declares, if any.
fn batch_request(token: &str, body: Body, declared: Option<u64>) -> axum::http::Request<Body> {
    let mut builder = request(Method::POST, "/v1/entries:batch", Some(token))
        .header(header::CONTENT_TYPE, "application/x-ndjson");
    if let Some(declared) = declared {
        builder = builder.header(header::CONTENT_LENGTH, declared.to_string());
    }
    builder.body(body).expect("a request")
}

/// Lets the tasks that can run, run. The clock does not move while the test
/// task only yields.
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

/// Starts batches that declare `declared` bytes and then stall, one after the
/// other, until one is answered `503 server_busy`. It returns the batches held
/// mid-read and that answer.
async fn fill(app: &Router, key: &Issued, declared: u64) -> (Vec<JoinHandle<Answer>>, Answer) {
    let mut held = Vec::new();
    for _ in 0..30 {
        let body = Trickle::body(&[b"h\n"], Duration::ZERO, secs(86_400));
        let request = batch_request(&key.token, body, Some(declared));
        let app = app.clone();
        let task = tokio::spawn(async move { send(&app, request).await });
        settle().await;
        if task.is_finished() {
            let busy = task.await.expect("the request task");
            return (held, busy);
        }
        held.push(task);
    }
    panic!("the budget never ran out");
}

/// Lets the held batches time out, and checks each is a `408`.
async fn drain(held: Vec<JoinHandle<Answer>>) {
    tokio::time::advance(secs(61)).await;
    for task in held {
        let answer = task.await.expect("the request task");
        assert_eq!(answer.status, StatusCode::REQUEST_TIMEOUT);
    }
}

fn five_entries() -> Vec<u8> {
    let entries: Vec<_> = (1..=5)
        .map(|tag| Spec::new(tag).ciphertext(1024 * 1024).envelope())
        .collect();
    stream_of(VAULT, &entries)
}

// ---- Time ----

#[tokio::test(start_paused = true)]
async fn a_body_that_sends_a_frame_and_stalls_is_a_408_and_stores_nothing() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Ingest]);
    let app = fake.router_with(limits(KeyRate::Off));
    let started = Instant::now();
    let body = Trickle::body(&[b"h\n"], Duration::ZERO, secs(86_400));
    let answer = send(&app, batch_request(&key.token, body, None)).await;
    assert_eq!(answer.status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(answer.code(), "request_timeout");
    assert_eq!(answer.header("connection").as_deref(), Some("close"));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= secs(60) && elapsed < secs(61),
        "at the time of a body: {elapsed:?}"
    );
    assert_eq!(fake.puts.reached(), 0, "nothing reached the store");
    assert!(!answer.text().contains(&key.token));
}

#[tokio::test(start_paused = true)]
async fn a_body_sent_a_frame_at_a_time_within_the_time_but_longer_in_all_is_a_408() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Ingest]);
    let app = fake.router_with(limits(KeyRate::Off));
    // A frame every 40 seconds: each is within the 60 seconds of a body, three
    // of them are not.
    let body = Trickle::body(&[b"a\n", b"b\n", b"c\n"], Duration::ZERO, secs(40));
    let answer = send(&app, batch_request(&key.token, body, None)).await;
    assert_eq!(answer.status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(answer.code(), "request_timeout");
    assert_eq!(fake.puts.reached(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_put_held_past_the_time_of_a_request_is_a_503_and_is_stored_whole_after() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Ingest, Scope::Read]);
    let app = fake.router_with(limits(KeyRate::Off));
    let stream = five_entries();

    fake.puts.hold();
    let started = Instant::now();
    let answer = post_batch(&app, Some(&key.token), stream.clone()).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.code(), "timeout");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= secs(120) && elapsed < secs(121),
        "at the time of a request: {elapsed:?}"
    );
    assert!(!answer.text().contains(&key.token));
    assert_eq!(fake.puts.reached(), 1);
    assert_eq!(fake.puts.ended(), 0, "the put is held, not dropped");

    // The put still holds its reservation (some 34 MiB of the 385): with it,
    // five bodies of the largest size fit beside it, and without it six do.
    let single =
        u64::try_from(sesslog_core::infra::stream::MAX_SINGLE_RECORD_STREAM_LEN).expect("a length");
    let (held, busy) = fill(&app, &key, single).await;
    assert_eq!(held.len(), 5, "the held put counts against the budget");
    assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.code(), "server_busy");
    drain(held).await;

    // The gate opens: the batch is stored whole and the reservation is released.
    fake.puts.release();
    fake.puts.wait_until_ended(1).await;
    settle().await;
    let resent = post_batch(&app, Some(&key.token), stream).await;
    assert_eq!(resent.status, StatusCode::OK);
    let puts = resent.json()["puts"].clone();
    let results: Vec<_> = puts
        .as_array()
        .expect("the outcomes")
        .iter()
        .map(|put| put["result"].as_str().expect("a result").to_owned())
        .collect();
    assert_eq!(
        results,
        vec!["already_stored"; 5],
        "the first put stored it"
    );
    let (held, busy) = fill(&app, &key, single).await;
    assert_eq!(held.len(), 6, "the reservation was released");
    assert_eq!(busy.code(), "server_busy");
    drain(held).await;
}

#[tokio::test(start_paused = true)]
async fn a_read_route_held_past_the_time_of_a_request_is_a_503_timeout() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Read]);
    let app = fake.router_with(limits(KeyRate::Off));
    fake.puts.hold();
    let answer = get(&app, "/v1/entries", Some(&key.token)).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.code(), "timeout");
}

#[tokio::test(start_paused = true)]
async fn a_put_whose_task_panics_is_a_500_internal() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Ingest]);
    let app = fake.router_with(limits(KeyRate::Off));
    fake.puts.panic(true);
    let answer = post_batch(&app, Some(&key.token), five_entries()).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(answer.code(), "internal");
    assert!(!answer.text().contains("panic"), "no part of the cause");
}

// ---- Memory ----

#[tokio::test(start_paused = true)]
async fn bodies_held_mid_read_use_the_budget_and_the_next_is_busy_before_a_byte_is_read() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Ingest]);
    let app = fake.router_with(limits(KeyRate::Off));
    let single =
        u64::try_from(sesslog_core::infra::stream::MAX_SINGLE_RECORD_STREAM_LEN).expect("a length");

    // One body of the largest size always fits, and so do six.
    let (held, busy) = fill(&app, &key, single).await;
    assert_eq!(held.len(), 6);
    assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.code(), "server_busy");
    assert_eq!(busy.header("retry-after").as_deref(), Some("1"));
    assert!(!busy.text().contains(&key.token));

    // A declared length over what is left is refused before a byte is read.
    let (body, bytes) = Counted::body(std::iter::once(Bytes::from_static(b"h\n")));
    let refused = send(&app, batch_request(&key.token, body, Some(single))).await;
    assert_eq!(refused.code(), "server_busy");
    assert_eq!(bytes.load(std::sync::atomic::Ordering::SeqCst), 0);

    // A body without a declared length needs the first step of 1 MiB: what is
    // left of the budget is under 1 MiB, so it is refused before a byte is read.
    let (body, bytes) = Counted::body(std::iter::once(Bytes::from_static(b"h\n")));
    let refused = send(&app, batch_request(&key.token, body, None)).await;
    assert_eq!(refused.code(), "server_busy");
    assert_eq!(bytes.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Once the held bodies end, a batch is accepted again.
    drain(held).await;
    let stream = stream_of(VAULT, &[Spec::new(1).envelope()]);
    let accepted = post_batch(&app, Some(&key.token), stream).await;
    assert_eq!(accepted.status, StatusCode::OK);
}

// ---- Rate ----

#[tokio::test(start_paused = true)]
async fn a_key_over_its_burst_is_a_429_with_retry_after_and_another_key_is_not() {
    let fake = Fake::new();
    let one = fake.add_key(VAULT, &[Scope::Read]);
    let other = fake.add_key(VAULT, &[Scope::Read]);
    let app = fake.router_with(limits(rate(1, 3)));
    for _ in 0..3 {
        let answer = get(&app, "/v1/sessions", Some(&one.token)).await;
        assert_eq!(answer.status, StatusCode::OK);
    }
    fake.keys.wait_for_calls(3).await;

    let limited = get(&app, "/v1/sessions", Some(&one.token)).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.code(), "rate_limited");
    let wait: u64 = limited
        .header("retry-after")
        .expect("a Retry-After")
        .parse()
        .expect("whole seconds");
    assert!(wait >= 1);
    assert!(!limited.text().contains(&one.token));

    // It wrote no last use.
    fake.audit.settle().await;
    assert_eq!(fake.keys.calls(), 3);

    // Another key is admitted at the same time.
    let admitted = get(&app, "/v1/sessions", Some(&other.token)).await;
    assert_eq!(admitted.status, StatusCode::OK);

    // After the time the answer named, the key is admitted again.
    tokio::time::advance(secs(wait)).await;
    let again = get(&app, "/v1/sessions", Some(&one.token)).await;
    assert_eq!(again.status, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn a_request_over_the_rate_reads_no_body() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Ingest]);
    let app = fake.router_with(limits(rate(1, 1)));
    let stream = stream_of(VAULT, &[Spec::new(1).envelope()]);
    let first = post_batch(&app, Some(&key.token), stream).await;
    assert_eq!(first.status, StatusCode::OK);

    let (body, bytes) = Counted::body(std::iter::once(Bytes::from_static(b"h\n")));
    let limited = send(&app, batch_request(&key.token, body, None)).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        bytes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no body read"
    );
    assert_eq!(fake.puts.reached(), 1, "no store call");
}

#[tokio::test(start_paused = true)]
async fn with_the_rate_off_no_request_is_limited() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Read]);
    let app = fake.router_with(limits(KeyRate::Off));
    for _ in 0..300 {
        let answer = get(&app, "/v1/sessions", Some(&key.token)).await;
        assert_eq!(answer.status, StatusCode::OK);
    }
}

// ---- The head, over a socket ----

#[tokio::test]
async fn a_connection_that_does_not_finish_its_head_is_closed_without_an_answer() {
    let fake = Fake::new();
    let key = fake.add_key(VAULT, &[Scope::Read]);
    // One second is the least a head timeout takes.
    let memory = ByteSize::from_mib(min_mib()).expect("a size");
    let limits = Limits::new(secs(1), secs(60), secs(120), memory, KeyRate::Off).expect("limits");
    let app = fake.router_with(limits);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
    let address = listener.local_addr().expect("an address");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, app, &limits, async move {
            // The sender is dropped or sends: either stops the server.
            drop(stopped.await);
        })
        .await
    });

    // Part of a head, and then nothing.
    let mut slow = TcpStream::connect(address).await.expect("a connection");
    slow.write_all(b"GET /v1/sessions HTTP/1.1\r\nHost: sesslog\r\n")
        .await
        .expect("a write");

    // A whole request on another connection is answered.
    let mut whole = TcpStream::connect(address).await.expect("a connection");
    let head = format!(
        "GET /v1/sessions HTTP/1.1\r\nHost: sesslog\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        key.token
    );
    whole.write_all(head.as_bytes()).await.expect("a write");
    let mut answer = Vec::new();
    whole.read_to_end(&mut answer).await.expect("an answer");
    assert!(
        answer.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&answer)
    );

    // The slow one is closed, and nothing was written to it, not a 408.
    let mut received = Vec::new();
    let closed = tokio::time::timeout(secs(10), slow.read_to_end(&mut received))
        .await
        .expect("the connection is closed within the time of the test");
    match closed {
        Ok(_) => {}
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
    assert!(received.is_empty(), "no answer: {received:?}");

    stop.send(())
        .expect("the server is still running and holds the receiver");
    server
        .await
        .expect("the server task")
        .expect("the server stops cleanly");
}
