//! The service's own accept loop: [`serve`] accepts connections itself and serves
//! each with hyper's HTTP/1 connection, so the request head has a time limit.
//!
//! `axum::serve` builds hyper's connection without a timer, which leaves hyper's
//! own head timeout off, and it has no setting for it. So the service accepts the
//! connections, gives each a timer and the head timeout of the [`Limits`] the
//! router was given, and stops them gracefully.
//!
//! # Flow
//!
//! ```text
//! TcpListener::accept ──┬─ Ok: hyper http1 Connection(TokioTimer, header_read_timeout) ──> the router
//!                       │        a task of its own, watched by hyper-util's GracefulShutdown
//!                       │        a head not whole in time, an idle keep-alive one included:
//!                       │        the connection is closed and no answer is written (not a 408);
//!                       │        hyper's error is logged at debug
//!                       └─ Err: accept_error
//!                                 ├─ Skip: an error of one connection (refused, aborted, reset): go on
//!                                 └─ Pause: logged at error, wait one second, go on (so a process
//!                                           out of file descriptors does not spin)
//! shutdown resolves ──> stop accepting ──> every connection finishes its request and closes
//!                       (a connection idle in keep-alive closes at once) ──> serve returns
//! ```
//!
//! # Invariants
//!
//! - The head timeout is the [`Limits`]'s: `serve` takes the limits the router
//!   was given, and no second source of it exists.
//! - What an accept error does is decided by `accept_error`, the rule of
//!   `axum::serve` kept.
//! - A request being served when the shutdown comes is answered; a connection
//!   waits at most the time of a request for it, since the router ends a request
//!   not answered in that time. A batch put whose request was answered `503
//!   timeout` runs on in its own task and is cut when the process exits (the
//!   crate doc says what that means for the batch).
//!
//! # Errors
//!
//! `serve` returns `Ok` once it has drained, and never an error of one
//! connection; the `io::Result` is kept for the signature of a server.

use std::future::Future;
use std::io;
use std::pin::pin;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;

use super::limits::Limits;

/// How long the loop waits after an accept error that is not one connection's.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// What the loop does with an error of `accept`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptError {
    /// The error is of one connection: go on.
    Skip,
    /// The error is of the process or the listener: log it, wait, go on.
    Pause,
}

/// Decides what an error of `accept` does: an error of one connection (refused,
/// aborted, reset) is passed over, and any other is logged and followed by a
/// wait.
fn accept_error(error: &io::Error) -> AcceptError {
    match error.kind() {
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => AcceptError::Skip,
        _ => AcceptError::Pause,
    }
}

/// Serves `app` on `listener` until `shutdown` resolves, then drains.
///
/// `limits` is the value the router was given: its head timeout is what a
/// connection has to send the head of a request. The shutdown stops the accepting
/// and lets every connection finish the request it is serving.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    limits: &Limits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let header_read = limits.header_read();
    let graceful = GracefulShutdown::new();
    let mut shutdown = pin!(shutdown);
    loop {
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _peer)) => stream,
                Err(error) => {
                    if accept_error(&error) == AcceptError::Pause {
                        tracing::error!(%error, "accept error");
                        tokio::select! {
                            () = tokio::time::sleep(ACCEPT_PAUSE) => {}
                            () = &mut shutdown => break,
                        }
                    }
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(header_read);
        let connection =
            builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app.clone()));
        let connection = graceful.watch(connection);
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "a connection ended with an error");
            }
        });
    }
    drop(listener);
    graceful.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_of_one_connection_is_passed_over_and_any_other_waits() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
        ] {
            assert_eq!(accept_error(&io::Error::from(kind)), AcceptError::Skip);
        }
        for kind in [
            io::ErrorKind::Other,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::TimedOut,
            io::ErrorKind::BrokenPipe,
        ] {
            assert_eq!(accept_error(&io::Error::from(kind)), AcceptError::Pause);
        }
        // A process out of file descriptors reports `EMFILE`.
        assert_eq!(
            accept_error(&io::Error::from_raw_os_error(24)),
            AcceptError::Pause
        );
    }
}
