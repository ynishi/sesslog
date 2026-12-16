//! The bodies of the stream routes: how a request body is collected within its
//! limit and read, and how a page is written within its budget and what cursors
//! its headers carry.
//!
//! # Limits of a request body
//!
//! A batch is at most [`BATCH_LIMIT`], 8 MiB; or, for a batch of exactly one
//! entry, at most the stream format's bound for a stream of one record
//! ([`MAX_SINGLE_RECORD_STREAM_LEN`], published by the core and tested against
//! its writer there). The service writes no number of the format and runs no
//! writer to measure it. The canonical writer's header is the measure: a stream
//! from another writer with JSON whitespace in its header may be refused as too
//! large though each of its lines is within the line limit.
//!
//! A single-entry batch is not recognised before the body is read. Both limits
//! are enforced while it is read, by [`collect_batch`]:
//!
//! ```text
//! Content-Length over `single` ──> 413 before a byte is read
//!
//! frame by frame: the running length, the line feeds, and where the second one is
//!   running length over `single` ──────────────────────────────────> 413 at once
//!   running length over `batch` and more than `footer` bytes after
//!   the second line feed ──────────────────────────────────────────> 413 at once
//!        (a stream of one record is three lines: header, record, footer, and the
//!         reader splits at every line feed, so the second line feed ends the record
//!         and only a footer of at most `footer` bytes can follow it; a second
//!         record, small or huge, is never read past `batch` plus one frame)
//! ```
//!
//! [`read_batch`] then parses in `spawn_blocking` (a 64 MiB line takes about
//! 113 ms of CPU to read, which would block a runtime worker): the header's
//! vault must be the key's (`403`, before any record is decoded), the records
//! must be the stream format (`400`), and a body over `batch` that does not hold
//! exactly one record is `413`: this last check is the authority, and the early
//! exit above only keeps a body of two records from being read beyond `batch`
//! plus one frame.
//!
//! # Time and memory of a body
//!
//! The body is read under one deadline for the whole of it, counted from the start
//! of the handler (`Limits::body_read`, [`DEFAULT_BODY_READ_SECS`]). It is a
//! deadline, not a time between frames, so a body sent a byte at a time does not
//! pass it. Past it [`collect_batch`] answers `408 request_timeout` with
//! `Connection: close`, and what it had reserved is released.
//!
//! The memory is a reservation against the body budget (the `budget` module),
//! tried and never waited for (`503 server_busy` with `Retry-After: 1`):
//!
//! ```text
//! before a byte is read   reserve Content-Length (the buffer is allocated to exactly that)
//!                         or FIRST_STEP, 1 MiB, with a buffer of that capacity
//! the buffer must grow    grow_to(the doubled capacity), then the buffer grows: what is
//!                         reserved is always the capacity of the buffer, never less
//! the body is whole       grow_to(held + decoded_bound(len, line feeds)): nine times
//!                         the length and a constant for each line feed, before it is parsed;
//!                         a bound over the whole budget cannot fit by waiting: 413, not 503
//! ```
//!
//! The reservation is returned with the bytes in [`Collected`] and moves with the
//! entries into the task that stores the batch; the budget module says what it
//! counts (the worst case of a raw entry that is not UTF-8, which the store keeps
//! twice, once as bytes and once as its lossy text) and what it leaves out. The
//! length of what is collected never passes its limit plus one frame; the
//! buffer's capacity can be up to twice that.
//!
//! [`DEFAULT_BODY_READ_SECS`]: super::DEFAULT_BODY_READ_SECS
//!
//! # The budget of a response
//!
//! [`write_stream`] writes a page with the core's writer in `spawn_blocking`
//! over a `Vec<u8>` behind a byte counter. After each record it looks at the
//! bytes written: once they reach [`RESPONSE_BUDGET`] and records remain, it
//! stops and writes the footer. At least one record is always written, so a body
//! is at most 8 MiB plus one record plus the footer. [`Written::count`] says how
//! many records of the page went out. [`RESPONSE_BUDGET`] is defined as
//! [`BATCH_LIMIT`] and not as a second 8 MiB: the meaning is the same, a body of
//! records is no larger than the largest batch body (above the single-entry
//! exception), so a client that holds a batch it sends can hold a page it reads.
//!
//! The cursors of what was written come from the core: [`session_next`],
//! [`range_cursors`], [`search_next`] and [`time_next`] are the one place that turns a page and
//! its [`Written`] into the cursors of the headers. A page that was cut says more
//! follow with the cursor of the last record written, so a follower that carries
//! the resume header goes on after the last record it received, never after one
//! it did not.
//!
//! ```text
//! entries ──> write_stream ──> Written { body, count }
//!                                   │ count < entries.len(): cut
//!                                   ▼
//! cut:    next (and resume) = the cursor of entries[count - 1]
//! whole:  next = Page::next, resume = Page::resume_after(after)
//! ```
//!
//! A search is cut the same way: its next cursor is that of the last record
//! written, newest first, and goes in the header `Sesslog-Next-Before`.
//!
//! # Invariants
//!
//! - No body is read for a request that is not authorised: the extractor runs
//!   first.
//! - The length of what is collected never passes its limit plus one frame; the
//!   memory the buffer takes can be up to about twice that, as Vec growth
//!   allocates, and every byte of it is reserved before it is allocated.
//! - A body is read within its deadline or not at all, and a refused body holds
//!   no reservation.
//! - A record the writer cannot write (a stored record too long for a line) is
//!   the service's fault, [`ApiError::Internal`], never a bad request.
//!
//! # Errors
//!
//! `408` for a body that did not arrive in time, `503 server_busy` for a body the
//! budget cannot hold, `413` for a body over its limit, `415` for a batch that is not
//! `application/x-ndjson`, `403` for a stream of another vault, `400` for a
//! body that is not the stream format (the answer says the variant, the line and
//! the field key, never the text), `500` for a response that could not be
//! written.

use std::cell::Cell;
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::HeaderMap;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::response::Response;
use http_body_util::BodyExt;
use sesslog_core::app::StoredEntry;
use sesslog_core::domain::{Entry, RangeCursor, SearchCursor, SessionCursor, TimeCursor, VaultId};
use sesslog_core::infra::stream::{
    MAX_SINGLE_RECORD_STREAM_LEN, SINGLE_RECORD_FOOTER_LEN, StreamReader, StreamWriter,
};

use tokio::time::Instant;

use super::budget::{BodyBudget, Reservation};
use super::error::ApiError;

/// The most bytes a batch body has, 8 MiB, and the bytes a response body
/// reaches before the page is cut, the same number. Both are written once, in
/// the core, where the client reads them too, and re-exported here as the
/// service's public names.
pub use sesslog_core::infra::wire::{BATCH_LIMIT, RESPONSE_BUDGET};

/// The media type of a stream.
pub const NDJSON: &str = "application/x-ndjson";

/// The header with the cursor of the next page of a session scan.
pub const NEXT_CURSOR: HeaderName = HeaderName::from_static("sesslog-next-cursor");

/// The header with the ingest sequence a reader of a range goes on after, when
/// more follow.
pub const NEXT_AFTER_INGEST_SEQ: HeaderName =
    HeaderName::from_static("sesslog-next-after-ingest-seq");

/// The header with the ingest sequence a follower of a range resumes after.
pub const RESUME_AFTER_INGEST_SEQ: HeaderName =
    HeaderName::from_static("sesslog-resume-after-ingest-seq");

/// The header with the cursor of the next page of a search, when more follow:
/// the text of `infra::wire::search_cursor_to_text`, which the next request
/// passes as `before`.
pub const NEXT_BEFORE: HeaderName = HeaderName::from_static("sesslog-next-before");

/// The limits of a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// The most bytes a batch has.
    pub batch: usize,
    /// The most bytes a batch of exactly one record has.
    pub single: usize,
    /// The most bytes the footer line of a stream of one record has, with its
    /// line feed.
    pub footer: usize,
}

impl BodyLimits {
    /// The limits of the service: the issue's 8 MiB, and the two numbers the
    /// core publishes for a stream of one record.
    pub const SERVICE: BodyLimits = BodyLimits {
        batch: BATCH_LIMIT,
        single: MAX_SINGLE_RECORD_STREAM_LEN,
        footer: SINGLE_RECORD_FOOTER_LEN,
    };
}

/// The length the request declares, if it declares one it can be read as.
pub fn declared_length(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(header::CONTENT_LENGTH)?;
    // arch-lint: allow(no-silent-result-drop) reason="a length header that is not a number is simply not a declared length; the running count of the body still limits it"
    let text = value.to_str().ok()?;
    // arch-lint: allow(no-silent-result-drop) reason="as above"
    text.trim().parse::<u64>().ok()
}

/// Refuses a request whose content type is not `application/x-ndjson`
/// (parameters ignored) with `415`.
pub fn require_ndjson(headers: &HeaderMap) -> Result<(), ApiError> {
    // A value that is not text is simply not the media type.
    let is_ndjson = match headers.get(header::CONTENT_TYPE).map(HeaderValue::to_str) {
        Some(Ok(text)) => text
            .split(';')
            .next()
            .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(NDJSON)),
        _ => false,
    };
    if is_ndjson {
        Ok(())
    } else {
        Err(ApiError::UnsupportedMediaType)
    }
}

/// A collected body, and the memory it holds against the budget.
#[derive(Debug)]
pub(crate) struct Collected {
    /// The body.
    pub(crate) bytes: Bytes,
    /// What the body holds against the budget: its buffer, and the bound of its
    /// decoded batch. The caller keeps it until the batch is stored.
    pub(crate) reservation: Reservation,
}

/// A length as a count of bytes for the budget; one a `u64` cannot hold is the
/// most it can, which no budget has.
fn bytes_of(length: usize) -> u64 {
    // arch-lint: allow(no-silent-result-drop) reason="a length too long for a u64 saturates, and no budget holds that many bytes, so the reservation is refused"
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// Counts the line feeds of a frame that starts `offset` bytes into the body, and
/// notes where the second one is.
fn note_line_feeds(data: &[u8], offset: usize, seen: &mut u64, second: &mut Option<usize>) {
    let count = |bytes: &[u8]| bytes_of(bytes.iter().filter(|byte| **byte == b'\n').count());
    if second.is_some() {
        *seen = seen.saturating_add(count(data));
        return;
    }
    for (at, byte) in data.iter().enumerate() {
        if *byte == b'\n' {
            *seen += 1;
            if *seen == 2 {
                *second = Some(offset + at);
                *seen = seen.saturating_add(count(&data[at + 1..]));
                return;
            }
        }
    }
}

/// Collects the body of a batch within its limits, its deadline and the budget,
/// as the module doc says.
///
/// `content_length` is the length the request declared, if it did. The bytes are
/// at most `limits.single`, and over `limits.batch` only when they can still be a
/// stream of one record. `deadline` is the time the whole body must have arrived
/// by: past it the answer is `408`. A body the budget cannot hold is
/// [`ApiError::Busy`], before any byte of it is read when the reservation of its
/// declared length or first step does not fit. A body whose buffer and decoded
/// bound together are more than the whole budget (a body of line feeds) is
/// [`ApiError::PayloadTooLarge`]: it would not fit by waiting.
pub async fn collect_batch(
    body: Body,
    content_length: Option<u64>,
    limits: &BodyLimits,
    budget: &BodyBudget,
    deadline: Instant,
) -> Result<Collected, ApiError> {
    let collecting = collect(body, content_length, limits, budget);
    match tokio::time::timeout_at(deadline, collecting).await {
        Ok(collected) => collected,
        Err(_) => Err(ApiError::RequestTimeout),
    }
}

async fn collect(
    mut body: Body,
    content_length: Option<u64>,
    limits: &BodyLimits,
    budget: &BodyBudget,
) -> Result<Collected, ApiError> {
    if let Some(declared) = content_length {
        let over = match usize::try_from(declared) {
            Ok(declared) => declared > limits.single,
            Err(_) => true,
        };
        if over {
            return Err(ApiError::PayloadTooLarge);
        }
    }
    // What is reserved is the capacity of the buffer, before the buffer has it.
    // arch-lint: allow(no-silent-result-drop) reason="an Option, not a Result: a body that declares no length starts at the first step"
    let first = content_length.unwrap_or(BodyBudget::FIRST_STEP);
    let mut reservation = budget.reserve(first).map_err(|_| ApiError::Busy)?;
    // `first` is at most `limits.single` here, which a `usize` holds.
    let mut collected: Vec<u8> =
        Vec::with_capacity(usize::try_from(first).map_err(|_| ApiError::PayloadTooLarge)?);
    let mut line_feeds = 0_u64;
    let mut second_line_feed: Option<usize> = None;
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|_| ApiError::BadRequest("the request body could not be read"))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        note_line_feeds(
            &data,
            collected.len(),
            &mut line_feeds,
            &mut second_line_feed,
        );
        let length = collected.len().saturating_add(data.len());
        if length > limits.single {
            return Err(ApiError::PayloadTooLarge);
        }
        if length > limits.batch
            && second_line_feed.is_some_and(|at| length - (at + 1) > limits.footer)
        {
            return Err(ApiError::PayloadTooLarge);
        }
        if length > collected.capacity() {
            let doubled = collected.capacity().saturating_mul(2);
            let target = length.max(doubled);
            reservation
                .grow_to(bytes_of(target))
                .map_err(|_| ApiError::Busy)?;
            collected.reserve_exact(target - collected.len());
            // The allocator may give more than was asked: that too is reserved.
            reservation
                .grow_to(bytes_of(collected.capacity()))
                .map_err(|_| ApiError::Busy)?;
        }
        collected.extend_from_slice(&data);
    }
    let decoded = Reservation::decoded_bound(bytes_of(collected.len()), line_feeds);
    let wanted = reservation.bytes().saturating_add(decoded);
    if wanted > budget.total() {
        // A body whose bound is more than the whole budget (one made of line
        // feeds, which each count a record) fits however long it waits: it is
        // refused as too large, not as busy.
        return Err(ApiError::PayloadTooLarge);
    }
    reservation.grow_to(wanted).map_err(|_| ApiError::Busy)?;
    Ok(Collected {
        bytes: Bytes::from(collected),
        reservation,
    })
}

/// Reads a collected batch: the stream's vault must be `vault`, its records must
/// be the stream format, and a body over `limits.batch` must hold exactly one
/// record. It runs on a blocking thread.
///
/// The reservation goes into the blocking task and comes back with the
/// entries, so a deadline that drops the caller while the task runs does not
/// release it: the task drops it when it ends.
///
/// The reader computes the identifier of every record from its content and
/// compares it with the record's `entry_id`, so a batch that holds a record
/// whose identifier is not its own is refused here as a bad stream (`entry_id`
/// is the field it names), before anything is stored.
pub async fn read_batch(
    bytes: Bytes,
    vault: VaultId,
    limits: &BodyLimits,
    reservation: Reservation,
) -> Result<(Vec<Entry>, Reservation), ApiError> {
    let limits = *limits;
    let task = tokio::task::spawn_blocking(move || {
        read_records(&bytes, vault, &limits).map(|entries| (entries, reservation))
    });
    match task.await {
        Ok(result) => result,
        Err(_) => Err(ApiError::Internal("the task that reads a body failed")),
    }
}

fn read_records(bytes: &[u8], vault: VaultId, limits: &BodyLimits) -> Result<Vec<Entry>, ApiError> {
    let mut reader = StreamReader::new(bytes).map_err(|error| ApiError::bad_stream(&error))?;
    if reader.vault_id() != vault {
        return Err(ApiError::WrongVault);
    }
    let mut entries = Vec::new();
    loop {
        match reader.next_record() {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => break,
            Err(error) => return Err(ApiError::bad_stream(&error)),
        }
    }
    if bytes.len() > limits.batch && entries.len() != 1 {
        return Err(ApiError::PayloadTooLarge);
    }
    tracing::debug!(records = entries.len(), "stream read");
    Ok(entries)
}

/// A page written as a stream: the body, and how many records of the page it
/// holds.
#[derive(Debug)]
pub struct Written {
    /// The body: a header, the records written, and a footer.
    pub body: Bytes,
    /// How many records of the page went out. It is less than the page's length
    /// when the byte budget cut the page.
    pub count: usize,
}

/// A sink that keeps what is written and how much, where the count can be read
/// while the stream writer still owns the sink.
struct Tally {
    buffer: Vec<u8>,
    written: Rc<Cell<usize>>,
}

impl Write for Tally {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(bytes);
        self.written
            .set(self.written.get().saturating_add(bytes.len()));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes the entries as a stream of `vault`, within [`RESPONSE_BUDGET`]. It
/// runs on a blocking thread.
pub async fn write_stream(
    vault: VaultId,
    entries: Arc<[StoredEntry]>,
) -> Result<Written, ApiError> {
    let task = tokio::task::spawn_blocking(move || write_records(vault, &entries, RESPONSE_BUDGET));
    match task.await {
        Ok(result) => result,
        Err(_) => Err(ApiError::Internal("the task that writes a body failed")),
    }
}

/// A failure of the writer is the service's, whatever it was: the data it
/// writes is the server's own.
fn write_fault(error: &sesslog_core::infra::stream::StreamError) -> ApiError {
    let report = super::error::StreamReport::of(error);
    tracing::error!(
        variant = report.variant(),
        line = ?report.line(),
        "a response could not be written"
    );
    ApiError::Internal("a response could not be written")
}

fn write_records(
    vault: VaultId,
    entries: &[StoredEntry],
    budget: usize,
) -> Result<Written, ApiError> {
    let written = Rc::new(Cell::new(0));
    let sink = Tally {
        buffer: Vec::new(),
        written: Rc::clone(&written),
    };
    let mut writer = StreamWriter::new(sink, vault).map_err(|error| write_fault(&error))?;
    let mut count = 0;
    for entry in entries {
        writer
            .write_stored(entry)
            .map_err(|error| write_fault(&error))?;
        count += 1;
        if written.get() >= budget && count < entries.len() {
            break;
        }
    }
    let sink = writer.finish().map_err(|error| write_fault(&error))?;
    Ok(Written {
        body: Bytes::from(sink.buffer),
        count,
    })
}

/// The last entry written when the page was cut, or `None` when the whole page
/// went out.
fn cut_at<'a>(entries: &'a [StoredEntry], written: &Written) -> Option<&'a StoredEntry> {
    if written.count < entries.len() {
        written
            .count
            .checked_sub(1)
            .and_then(|last| entries.get(last))
    } else {
        None
    }
}

/// The cursor of the next page of a session scan: the cursor of the last record
/// written when the budget cut the page, else `whole`, the page's own
/// [`Page::next`](sesslog_core::app::Page::next).
pub fn session_next(
    whole: Option<SessionCursor>,
    entries: &[StoredEntry],
    written: &Written,
) -> Option<SessionCursor> {
    match cut_at(entries, written) {
        Some(last) => Some(last.session_cursor()),
        None => whole,
    }
}

/// The cursor of the next page of a search: the cursor of the last record
/// written when the budget cut the page, else `whole`, the page's own
/// [`Page::next`](sesslog_core::app::Page::next).
pub fn search_next(
    whole: Option<SearchCursor>,
    entries: &[StoredEntry],
    written: &Written,
) -> Option<SearchCursor> {
    match cut_at(entries, written) {
        Some(last) => Some(last.search_cursor()),
        None => whole,
    }
}

/// The cursor of the next page of a search by time: the cursor of the last
/// record written when the budget cut the page, else `whole`, the page's own
/// [`Page::next`](sesslog_core::app::Page::next).
pub fn time_next(
    whole: Option<TimeCursor>,
    entries: &[StoredEntry],
    written: &Written,
) -> Option<TimeCursor> {
    match cut_at(entries, written) {
        Some(last) => Some(last.time_cursor()),
        None => whole,
    }
}

/// The cursors of a range scan's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeCursors {
    /// Where a reader to the end goes on, present when more follow.
    pub next: Option<RangeCursor>,
    /// Where a follower resumes.
    pub resume: Option<RangeCursor>,
}

/// The cursors of a range scan's page: both are the cursor of the last record
/// written when the budget cut the page, else the page's own `whole_next`
/// ([`Page::next`](sesslog_core::app::Page::next)) and `whole_resume`
/// ([`Page::resume_after`](sesslog_core::app::Page::resume_after)).
pub fn range_cursors(
    whole_next: Option<RangeCursor>,
    whole_resume: Option<RangeCursor>,
    entries: &[StoredEntry],
    written: &Written,
) -> RangeCursors {
    match cut_at(entries, written) {
        Some(last) => {
            let cursor = last.range_cursor();
            RangeCursors {
                next: Some(cursor),
                resume: Some(cursor),
            }
        }
        None => RangeCursors {
            next: whole_next,
            resume: whole_resume,
        },
    }
}

/// A `200` answer with a stream body and these headers.
pub fn stream_response(
    body: Bytes,
    headers: &[(HeaderName, String)],
) -> Result<Response, ApiError> {
    let mut response = Response::new(Body::from(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(NDJSON));
    for (name, value) in headers {
        let value = HeaderValue::from_str(value)
            .map_err(|_| ApiError::Internal("a cursor is not a header value"))?;
        response.headers_mut().insert(name.clone(), value);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use http_body::{Body as HttpBody, Frame};
    use sesslog_core::domain::{
        EntryId, EntryParts, Host, IngestSeq, Raw, SchemaVersion, Sequence, SessionId, SlotId,
        Source, StreamId, Timestamp,
    };
    use sesslog_core::infra::stream::binary_to_text;

    use std::time::Duration;

    use super::super::limits::{ByteSize, MAX_BODY_MEMORY_MIB};
    use super::*;

    const VAULT: VaultId = VaultId::from_array([0x11; VaultId::LEN]);

    /// A body made of frames from an iterator, which counts the bytes and the
    /// frames it has handed out.
    struct Frames {
        frames: Box<dyn Iterator<Item = Bytes> + Send>,
        bytes: Arc<AtomicUsize>,
        polled: Arc<AtomicUsize>,
    }

    impl HttpBody for Frames {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            let this = self.get_mut();
            match this.frames.next() {
                Some(frame) => {
                    this.bytes.fetch_add(frame.len(), Ordering::SeqCst);
                    this.polled.fetch_add(1, Ordering::SeqCst);
                    Poll::Ready(Some(Ok(Frame::data(frame))))
                }
                None => Poll::Ready(None),
            }
        }
    }

    /// The body, and what was polled of it.
    fn body_of(
        frames: impl Iterator<Item = Bytes> + Send + 'static,
    ) -> (Body, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let bytes = Arc::new(AtomicUsize::new(0));
        let polled = Arc::new(AtomicUsize::new(0));
        let body = Frames {
            frames: Box::new(frames),
            bytes: Arc::clone(&bytes),
            polled: Arc::clone(&polled),
        };
        (Body::new(body), bytes, polled)
    }

    /// `total` bytes in frames of `frame` bytes, the first `prefix` as given.
    fn chunks(
        prefix: &'static [u8],
        total: usize,
        frame: usize,
    ) -> impl Iterator<Item = Bytes> + Send {
        let mut data = vec![b'x'; total];
        data[..prefix.len()].copy_from_slice(prefix);
        let data = Bytes::from(data);
        (0..total)
            .step_by(frame)
            .map(move |start| data.slice(start..(start + frame).min(total)))
    }

    const FRAME: usize = 64 * 1024;

    /// A budget that holds any body, and a deadline far away.
    fn big_budget() -> BodyBudget {
        BodyBudget::new(ByteSize::from_mib(MAX_BODY_MEMORY_MIB).unwrap())
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }

    /// The bytes of a body collected under no pressure.
    async fn collected(
        body: Body,
        content_length: Option<u64>,
        limits: &BodyLimits,
    ) -> Result<Bytes, ApiError> {
        collect_batch(body, content_length, limits, &big_budget(), far())
            .await
            .map(|collected| collected.bytes)
    }

    const KIB: u64 = 1024;

    /// A reservation to hand to `read_batch`.
    fn held() -> Reservation {
        big_budget().reserve(0).unwrap()
    }

    /// The entries of a batch read, without the reservation that came back.
    async fn read(
        bytes: Bytes,
        vault: VaultId,
        limits: &BodyLimits,
    ) -> Result<Vec<Entry>, ApiError> {
        read_batch(bytes, vault, limits, held())
            .await
            .map(|(entries, _)| entries)
    }

    #[tokio::test]
    async fn the_reservation_comes_back_from_the_reader_with_the_entries() {
        let budget = BodyBudget::of_kib(10);
        let reservation = budget.reserve(4 * KIB).unwrap();
        let bytes = stream_of(&[entry_of(1, 8)]);
        let (entries, reservation) = read_batch(bytes, VAULT, &BodyLimits::SERVICE, reservation)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(reservation.bytes(), 4 * KIB);
        assert_eq!(budget.available(), 6 * KIB);
        // A body refused by the reader gives it back at once.
        let reservation = budget.reserve(4 * KIB).unwrap();
        let refused = read_batch(
            Bytes::from_static(b"not a stream\n"),
            VAULT,
            &BodyLimits::SERVICE,
            reservation,
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(budget.available(), 6 * KIB);
    }

    #[tokio::test]
    async fn a_declared_length_that_does_not_fit_is_busy_before_a_byte_is_read() {
        let budget = BodyBudget::of_kib(100);
        let (body, bytes, _) = body_of(chunks(b"", 10, 10));
        let refused =
            collect_batch(body, Some(200 * KIB), &BodyLimits::SERVICE, &budget, far()).await;
        assert!(matches!(refused, Err(ApiError::Busy)));
        assert_eq!(bytes.load(Ordering::SeqCst), 0, "no byte was read");
        assert_eq!(budget.available(), 100 * KIB, "nothing stays reserved");
    }

    #[tokio::test]
    async fn a_body_without_a_length_reserves_the_first_step_before_a_byte_is_read() {
        // Less than the first step of 1 MiB.
        let budget = BodyBudget::of_kib(1023);
        let (body, bytes, _) = body_of(chunks(b"", 10, 10));
        let refused = collect_batch(body, None, &BodyLimits::SERVICE, &budget, far()).await;
        assert!(matches!(refused, Err(ApiError::Busy)));
        assert_eq!(bytes.load(Ordering::SeqCst), 0, "no byte was read");
    }

    #[tokio::test]
    async fn a_body_that_outgrows_its_buffer_is_busy_when_the_doubled_capacity_does_not_fit() {
        // 1 MiB reserved for the first step; the doubled 2 MiB does not fit in
        // 1.5 MiB.
        let budget = BodyBudget::of_kib(1536);
        let (body, _, _) = body_of(chunks(b"h\nr\n", 1024 * 1024 + FRAME, FRAME));
        let refused = collect_batch(body, None, &BodyLimits::SERVICE, &budget, far()).await;
        assert!(matches!(refused, Err(ApiError::Busy)));
        assert_eq!(
            budget.available(),
            1536 * KIB,
            "the reservation is released"
        );
    }

    #[tokio::test]
    async fn the_reservation_covers_the_buffer_and_the_decoded_bound_until_it_is_dropped() {
        let budget = BodyBudget::of_kib(10 * 1024);
        // Three lines: header, record, footer, in a body of 3000 bytes with a
        // declared length.
        let mut data = vec![b'x'; 3000];
        data[99] = b'\n';
        data[1999] = b'\n';
        data[2999] = b'\n';
        let (body, _, _) = body_of(std::iter::once(Bytes::from(data)));
        let collected = collect_batch(body, Some(3000), &BodyLimits::SERVICE, &budget, far())
            .await
            .unwrap();
        assert_eq!(collected.bytes.len(), 3000);
        // The buffer: 3000 bytes, 3 KiB. The decoded bound: nine times the
        // length and the constant of three records, 27000 + 3 * PER_RECORD.
        let bound = Reservation::decoded_bound(3000, 3);
        assert_eq!(bound, 27_000 + 3 * BodyBudget::PER_RECORD);
        let expected = (3 * KIB + bound).div_ceil(KIB) * KIB;
        assert_eq!(collected.reservation.bytes(), expected);
        assert_eq!(budget.available(), 10 * 1024 * KIB - expected);
        drop(collected);
        assert_eq!(budget.available(), 10 * 1024 * KIB);
    }

    #[tokio::test]
    async fn a_decoded_bound_that_does_not_fit_is_busy_and_releases_what_the_body_held() {
        // The whole budget could hold the body (3 KiB and 27000 bytes), but
        // another body holds 20 KiB of it.
        let budget = BodyBudget::of_kib(40);
        let other = budget.reserve(20 * KIB).unwrap();
        let (body, _, _) = body_of(std::iter::once(Bytes::from(vec![b'x'; 3000])));
        let refused = collect_batch(body, Some(3000), &BodyLimits::SERVICE, &budget, far()).await;
        assert!(matches!(refused, Err(ApiError::Busy)));
        assert_eq!(budget.available(), 20 * KIB);
        drop(other);
        assert_eq!(budget.available(), 40 * KIB);
    }

    #[tokio::test]
    async fn a_bound_over_the_whole_budget_is_too_large_and_not_busy() {
        // Waiting never makes room for it, so it is not a `503` to retry.
        let budget = BodyBudget::of_kib(4);
        let (body, _, _) = body_of(std::iter::once(Bytes::from(vec![b'\n'; 3000])));
        let refused = collect_batch(body, Some(3000), &BodyLimits::SERVICE, &budget, far()).await;
        assert!(matches!(refused, Err(ApiError::PayloadTooLarge)));
        assert_eq!(budget.available(), 4 * KIB);
    }

    #[tokio::test]
    async fn a_body_of_the_largest_size_is_collected_under_the_default_budget() {
        let limits = BodyLimits::SERVICE;
        let budget = BodyBudget::new(super::super::limits::Limits::DEFAULT.body_memory());
        // A header line, a record line that fills the body, and the footer.
        let one_record = |total: usize| {
            let mut data = vec![b'x'; total];
            data[1] = b'\n';
            data[total - SINGLE_RECORD_FOOTER_LEN - 1] = b'\n';
            let data = Bytes::from(data);
            (0..total)
                .step_by(FRAME)
                .map(move |start| data.slice(start..(start + FRAME).min(total)))
        };
        let (body, _, _) = body_of(one_record(limits.single));
        let collected = collect_batch(body, None, &limits, &budget, far())
            .await
            .unwrap();
        assert_eq!(collected.bytes.len(), limits.single);
        drop(collected);
        // A declared length of the same size fits as well.
        let (body, _, _) = body_of(one_record(limits.single));
        let declared = u64::try_from(limits.single).unwrap();
        assert!(
            collect_batch(body, Some(declared), &limits, &budget, far())
                .await
                .is_ok()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_stalls_or_trickles_past_its_deadline_is_a_request_timeout() {
        struct Stalled(bool);
        impl HttpBody for Stalled {
            type Data = Bytes;
            type Error = Infallible;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
                let this = self.get_mut();
                if this.0 {
                    Poll::Pending
                } else {
                    this.0 = true;
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"h\n")))))
                }
            }
        }
        let budget = big_budget();
        let deadline = Instant::now() + Duration::from_secs(60);
        let refused = collect_batch(
            Body::new(Stalled(false)),
            None,
            &BodyLimits::SERVICE,
            &budget,
            deadline,
        )
        .await;
        assert!(matches!(refused, Err(ApiError::RequestTimeout)));
        assert!(Instant::now() >= deadline);
        let all = budget.available();
        assert_eq!(
            all,
            big_budget().available(),
            "what it reserved is released"
        );
    }

    #[test]
    fn the_limits_are_the_ones_the_core_publishes() {
        let limits = BodyLimits::SERVICE;
        assert_eq!(limits.batch, 8 * 1024 * 1024);
        assert_eq!(limits.single, MAX_SINGLE_RECORD_STREAM_LEN);
        assert_eq!(limits.footer, SINGLE_RECORD_FOOTER_LEN);
        assert_eq!(RESPONSE_BUDGET, BATCH_LIMIT);
        assert!(limits.single > limits.batch);
    }

    #[tokio::test]
    async fn a_body_at_the_batch_limit_is_collected() {
        let (body, _, _) = body_of(chunks(b"h\nr\n", BATCH_LIMIT, FRAME));
        let bytes = collected(body, None, &BodyLimits::SERVICE).await.unwrap();
        assert_eq!(bytes.len(), BATCH_LIMIT);
    }

    #[tokio::test]
    async fn one_byte_over_the_batch_limit_is_collected_when_a_footer_follows_the_record() {
        // A header line, a record line that fills the body, and a footer of the
        // exact length the core publishes: a stream that can be of one record.
        let total = BATCH_LIMIT + 1;
        let mut data = vec![b'x'; total];
        data[1] = b'\n';
        data[total - SINGLE_RECORD_FOOTER_LEN - 1] = b'\n';
        let data = Bytes::from(data);
        let frames = (0..total)
            .step_by(FRAME)
            .map(move |start| data.slice(start..(start + FRAME).min(total)));
        let (body, _, _) = body_of(frames);
        let bytes = collected(body, None, &BodyLimits::SERVICE).await.unwrap();
        assert_eq!(bytes.len(), total);
    }

    #[tokio::test]
    async fn two_records_over_the_batch_limit_are_refused_before_the_rest_is_read() {
        // Header and a small first record, then a second record that never
        // ends: more than a footer follows the second line feed as soon as the
        // body passes the batch limit.
        let (body, bytes, polled) = body_of(chunks(b"h\nr\n", 64 * 1024 * 1024, FRAME));
        let refused = collected(body, None, &BodyLimits::SERVICE).await;
        assert!(matches!(refused, Err(ApiError::PayloadTooLarge)));
        // The frame that passed the batch limit was the last one polled.
        assert_eq!(bytes.load(Ordering::SeqCst), BATCH_LIMIT + FRAME);
        assert_eq!(polled.load(Ordering::SeqCst), BATCH_LIMIT / FRAME + 1);
    }

    #[tokio::test]
    async fn a_small_record_followed_by_an_endless_one_is_refused_in_the_frame_that_passes_the_batch_limit()
     {
        let first_record = vec![b'x'; 1024];
        let mut head = b"{header}\n".to_vec();
        head.extend_from_slice(&first_record);
        head.push(b'\n');
        let head = Bytes::from(head);
        let endless = std::iter::repeat_with(|| Bytes::from(vec![b'y'; FRAME]));
        let (body, bytes, _) = body_of(std::iter::once(head).chain(endless));
        let refused = collected(body, None, &BodyLimits::SERVICE).await;
        assert!(matches!(refused, Err(ApiError::PayloadTooLarge)));
        let polled = bytes.load(Ordering::SeqCst);
        assert!(
            polled > BATCH_LIMIT,
            "the refusal came at the batch limit, not before"
        );
        assert!(
            polled <= BATCH_LIMIT + FRAME,
            "and no later than one frame after: {polled}"
        );
    }

    #[tokio::test]
    async fn a_body_over_the_single_limit_is_refused_by_its_length_or_as_it_arrives() {
        let limits = BodyLimits {
            batch: 100,
            single: 1_000,
            footer: 35,
        };
        // By the declared length, before a byte is read.
        let (body, bytes, _) = body_of(chunks(b"", 10, 10));
        let refused = collected(body, Some(1_001), &limits).await;
        assert!(matches!(refused, Err(ApiError::PayloadTooLarge)));
        assert_eq!(bytes.load(Ordering::SeqCst), 0, "no byte was read");
        // As it arrives, without a declared length: a header line, a record
        // and a footer that fit, then more.
        let (body, bytes, _) = body_of(chunks(b"h\nr\n", 100_000, 100));
        let refused = collected(body, None, &limits).await;
        assert!(matches!(refused, Err(ApiError::PayloadTooLarge)));
        assert!(bytes.load(Ordering::SeqCst) <= 1_000 + 100);
        // One line that is too long, with no line feed at all.
        let (body, _, _) =
            body_of(std::iter::repeat_with(|| Bytes::from(vec![b'x'; 100])).take(1_000));
        assert!(matches!(
            collected(body, None, &limits).await,
            Err(ApiError::PayloadTooLarge)
        ));
    }

    #[tokio::test]
    async fn a_body_that_cannot_be_read_is_a_bad_request() {
        struct Failing;
        impl HttpBody for Failing {
            type Data = Bytes;
            type Error = io::Error;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
                Poll::Ready(Some(Err(io::Error::other("the connection dropped"))))
            }
        }
        let refused = collected(Body::new(Failing), None, &BodyLimits::SERVICE).await;
        assert!(matches!(refused, Err(ApiError::BadRequest(_))));
    }

    #[test]
    fn the_declared_length_and_the_content_type_are_read_from_the_headers() {
        let mut headers = HeaderMap::new();
        assert_eq!(declared_length(&headers), None);
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("123"));
        assert_eq!(declared_length(&headers), Some(123));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("many"));
        assert_eq!(declared_length(&headers), None);

        assert!(matches!(
            require_ndjson(&headers),
            Err(ApiError::UnsupportedMediaType)
        ));
        for accepted in [
            "application/x-ndjson",
            "application/x-ndjson; charset=utf-8",
            "Application/X-NDJSON",
        ] {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(accepted).unwrap(),
            );
            assert!(require_ndjson(&headers).is_ok(), "{accepted}");
        }
        for refused in [
            "application/json",
            "text/plain",
            "application/x-ndjson-not",
            "",
        ] {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(refused).unwrap(),
            );
            assert!(
                matches!(
                    require_ndjson(&headers),
                    Err(ApiError::UnsupportedMediaType)
                ),
                "{refused:?}"
            );
        }
    }

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// An entry of invented text: its slot and sequence come from `tag`, and its
    /// raw bytes are `raw_len` letters.
    fn entry_of(tag: u8, raw_len: usize) -> Entry {
        Entry::new(EntryParts {
            schema_version: SchemaVersion::V1,
            source: Source::ClaudeCode,
            source_version: None,
            host: Host::new("host-a").unwrap(),
            profile: None,
            session: SessionId::new("session-a").unwrap(),
            parent_session: None,
            stream: StreamId::new("main").unwrap(),
            slot: SlotId::new(format!("slot-{tag}")).unwrap(),
            seq: Sequence::new(i64::from(tag)),
            workspace_hint: None,
            source_updated_at: None,
            event_time: None,
            observed_at: time(0),
            raw: Raw::new(vec![b'a' + (tag % 26); raw_len]).unwrap(),
        })
    }

    fn stored_of(tag: u8, raw_len: usize) -> StoredEntry {
        StoredEntry::new(
            entry_of(tag, raw_len),
            IngestSeq::new(i64::from(tag) * 10).unwrap(),
            time(0),
        )
    }

    fn stream_of(entries: &[Entry]) -> Bytes {
        let mut writer = StreamWriter::new(Vec::new(), VAULT).unwrap();
        for entry in entries {
            writer.write_entry(entry).unwrap();
        }
        Bytes::from(writer.finish().unwrap())
    }

    #[tokio::test]
    async fn a_batch_of_the_right_vault_is_read_and_one_of_another_is_forbidden() {
        let bytes = stream_of(&[entry_of(1, 8), entry_of(2, 8)]);
        let read_back = read(bytes.clone(), VAULT, &BodyLimits::SERVICE)
            .await
            .unwrap();
        assert_eq!(read_back.len(), 2);
        let other = VaultId::from_array([0x22; VaultId::LEN]);
        let refused = read(bytes, other, &BodyLimits::SERVICE).await;
        assert!(matches!(refused, Err(ApiError::WrongVault)));
    }

    #[tokio::test]
    async fn a_body_that_is_not_the_stream_format_is_a_bad_stream() {
        for body in [
            &b""[..],
            b"not a stream\n",
            b"{\"sesslog_stream\":1,\"vault_id\":\"11111111-1111-1111-1111-111111111111\"}\n",
        ] {
            let refused = read(Bytes::copy_from_slice(body), VAULT, &BodyLimits::SERVICE).await;
            assert!(matches!(refused, Err(ApiError::BadStream(_))), "{body:?}");
        }
    }

    #[tokio::test]
    async fn a_body_over_the_batch_limit_must_hold_exactly_one_record() {
        let small = BodyLimits {
            batch: 600,
            single: 100_000,
            footer: SINGLE_RECORD_FOOTER_LEN,
        };
        // One record over the limit is a batch of one entry.
        let one = stream_of(&[entry_of(1, 1_000)]);
        assert!(one.len() > small.batch);
        assert_eq!(read(one, VAULT, &small).await.unwrap().len(), 1);
        // Two records over the limit, and none over it, are too large.
        let two = stream_of(&[entry_of(1, 1_000), entry_of(2, 8)]);
        assert!(matches!(
            read(two, VAULT, &small).await,
            Err(ApiError::PayloadTooLarge)
        ));
        let mut padded =
            b"{\"sesslog_stream\":1,\"vault_id\":\"11111111-1111-1111-1111-111111111111\"}"
                .to_vec();
        padded.extend_from_slice(&[b' '; 700]);
        padded.extend_from_slice(b"\n{\"sesslog_stream_end\":1,\"count\":0}\n");
        assert!(matches!(
            read(Bytes::from(padded), VAULT, &small).await,
            Err(ApiError::PayloadTooLarge)
        ));
    }

    #[tokio::test]
    async fn a_record_whose_identifier_is_not_its_own_is_a_bad_stream_naming_the_field() {
        let text = String::from_utf8(stream_of(&[entry_of(1, 8)]).to_vec()).unwrap();
        let id = binary_to_text(entry_of(1, 8).entry_id().as_array());
        let changed = text.replace(&id, &binary_to_text(&[0; EntryId::LEN]));
        assert_ne!(changed, text);
        let refused = read(Bytes::from(changed), VAULT, &BodyLimits::SERVICE).await;
        let Err(ApiError::BadStream(report)) = refused else {
            panic!("a changed identifier is a bad stream: {refused:?}");
        };
        assert_eq!(report.field(), Some("entry_id"));
    }

    #[test]
    fn a_page_is_cut_at_the_budget_after_at_least_one_record() {
        let entries: Vec<StoredEntry> = (1..=4).map(|tag| stored_of(tag, 600)).collect();
        // The size of the header and of one record, as the writer writes them.
        let empty = write_records(VAULT, &[], 1).unwrap();
        let single = write_records(VAULT, &entries, 1).unwrap();
        let header = empty.body.len() - SINGLE_RECORD_FOOTER_LEN;
        let record = single.body.len() - empty.body.len();
        // A budget just over the header and one record is reached by the second.
        let written = write_records(VAULT, &entries, header + record + 1).unwrap();
        assert_eq!(written.count, 2);
        // The body is a whole stream of the records written.
        let mut reader = StreamReader::new(&written.body[..]).unwrap();
        let mut read = 0;
        while reader.next_record().unwrap().is_some() {
            read += 1;
        }
        assert_eq!(read, 2);
        // A budget no record can stay under still writes one.
        let one = write_records(VAULT, &entries, 1).unwrap();
        assert_eq!(one.count, 1);
        // A budget the page stays under writes it whole.
        let whole = write_records(VAULT, &entries, 1_000_000).unwrap();
        assert_eq!(whole.count, 4);
        // An empty page is a header and a footer.
        let empty = write_records(VAULT, &[], 1_024).unwrap();
        assert_eq!(empty.count, 0);
    }

    #[tokio::test]
    async fn a_stored_entry_that_cannot_be_written_is_the_services_fault_not_a_bad_stream() {
        // Raw bytes that are not UTF-8 go in a line as base64url, four thirds of
        // their length, so 51 million of them make a line over the format's line
        // limit of 64 MiB.
        let too_long = StoredEntry::new(
            Entry::new(EntryParts {
                raw: Raw::new(vec![0xFF; 51_000_000]).unwrap(),
                ..entry_of(1, 1).into_parts()
            }),
            IngestSeq::new(10).unwrap(),
            time(0),
        );
        let outcome = write_stream(VAULT, Arc::from(vec![too_long])).await;
        assert!(matches!(outcome, Err(ApiError::Internal(_))), "{outcome:?}");
    }

    #[test]
    fn the_cursors_of_a_cut_page_are_the_last_record_written_and_of_a_whole_page_the_pages() {
        let entries: Vec<StoredEntry> = (1..=3).map(|tag| stored_of(tag, 8)).collect();
        let page_next = Some(RangeCursor::new(IngestSeq::new(999).unwrap()));
        let page_resume = Some(RangeCursor::new(IngestSeq::new(888).unwrap()));
        let page_session = Some(SessionCursor::new(
            StreamId::new("other").unwrap(),
            Sequence::new(9),
            IngestSeq::new(9).unwrap(),
        ));
        let page_search = Some(SearchCursor::new(IngestSeq::new(777).unwrap()));

        let cut = Written {
            body: Bytes::new(),
            count: 2,
        };
        assert_eq!(
            session_next(page_session.clone(), &entries, &cut),
            Some(entries[1].session_cursor())
        );
        let cursors = range_cursors(page_next, page_resume, &entries, &cut);
        assert_eq!(cursors.next, Some(entries[1].range_cursor()));
        assert_eq!(cursors.resume, Some(entries[1].range_cursor()));
        assert_eq!(
            search_next(page_search, &entries, &cut),
            Some(entries[1].search_cursor())
        );

        let whole = Written {
            body: Bytes::new(),
            count: 3,
        };
        assert_eq!(
            session_next(page_session.clone(), &entries, &whole),
            page_session
        );
        let cursors = range_cursors(page_next, page_resume, &entries, &whole);
        assert_eq!(cursors.next, page_next);
        assert_eq!(cursors.resume, page_resume);
        assert_eq!(session_next(None, &entries, &whole), None);
        assert_eq!(search_next(page_search, &entries, &whole), page_search);
        assert_eq!(search_next(None, &entries, &whole), None);
    }

    #[test]
    fn a_stream_response_has_the_type_and_the_headers() {
        let response =
            stream_response(Bytes::from_static(b"x"), &[(NEXT_CURSOR, "abc".to_owned())]).unwrap();
        assert_eq!(response.headers()[header::CONTENT_TYPE], NDJSON);
        assert_eq!(response.headers()["sesslog-next-cursor"], "abc");
        let bad = stream_response(Bytes::new(), &[(NEXT_CURSOR, "a\nb".to_owned())]);
        assert!(matches!(bad, Err(ApiError::Internal(_))));
    }
}
