//! The budget of the bodies held at once: [`BodyBudget`], a count of bytes in a
//! tokio semaphore, and the [`Reservation`] that a body holds against it.
//!
//! # Flow
//!
//! ```text
//! collect_batch
//!   reserve(Content-Length)  or  reserve(FIRST_STEP)          before a byte is read
//!        │ Busy: 503 server_busy, Retry-After: 1
//!        ▼ a body without a declared length outgrows its buffer:
//!   grow_to(the doubled capacity)                              before the buffer grows
//!        ▼ the body is whole:
//!   grow_to(held + decoded_bound(len, line feeds))             before it is parsed
//!        ▼
//!   the reservation moves with the entries into the task that runs the put,
//!   and is released when that task ends, whatever became of the request
//! ```
//!
//! The permits are KiB, so one reservation fits the `u32` a semaphore takes for
//! each acquire (the memory is at most 64 GiB, which is 64 Mi permits).
//!
//! # What a reservation counts
//!
//! With `L` the body's length. A record carries its raw bytes either as a JSON
//! string (`raw`, valid UTF-8) or as base64url (`raw_b64`, anything else), and
//! every other field as text. What the entries decode to is never more than `L`
//! of data: an escape in a JSON string is shorter once decoded (`\u0000` is six
//! bytes of body and one of text), base64url is four thirds of the bytes it
//! carries, and any other text of a record, such as a harness's version, is at
//! most its own length and has no bound but the line's.
//!
//! The store then writes the raw bytes into its columns (`postgres::row` says
//! which). That can be more than the bytes themselves, and the worst case is
//! `3L`, which is `C` below:
//!
//! | the raw bytes | body | the columns `raw` and `raw_bytes` | at most |
//! |---|---|---|---|
//! | valid UTF-8, no NUL | `x` bytes of text | the text moves into `raw`, `raw_bytes` is null | `L` |
//! | valid UTF-8 with NUL characters, `y` of them | `x + 6y` | the text without them, and the exact bytes: `x` and `x + y` | `2L` |
//! | not UTF-8 | `4n/3` for `n` bytes | the exact bytes (`n`), and the lossy reading, which writes up to three bytes (U+FFFD) for one invalid byte (`3n`) | `4n`, that is `3L` |
//!
//! These are held at once in the copies below:
//!
//! - the buffer the body is collected in, always its capacity, never less;
//! - the columns of the batch, `C`, each bound by value into the arguments, so
//!   that a column is freed once it is encoded;
//! - the buffer sqlx encodes the arguments into, which grows by doubling and so
//!   holds up to `2C`;
//! - the bind message in the connection's write buffer, `C`;
//! - for each line feed of the body, [`BodyBudget::PER_RECORD`]: the fixed part of
//!   a record, an entry in a `Vec` that doubles (twice its size) and the
//!   fixed-width values and names it holds on the heap, which the columns copy.
//!
//! The columns and the arguments overlap while the arguments are bound, and the
//! arguments and the bind message overlap after it, so no more than `3C` of them
//! are held at once. The decoded part is `9L` and a constant for each line feed
//! ([`Reservation::decoded_bound`]). The factor is the worst case of a body of
//! bytes that are not UTF-8, which a harness's log line is almost never; a body
//! of text takes a third of it. It is counted for every body because the body is
//! not read before the reservation is made, and the size of one record's
//! columns is known only once it is. Each copy is counted on its own: the bound
//! does not rely on the reservation of the buffer being kept after the body is
//! freed. The store gives the write buffer of a large batch back before its put
//! returns, while the reservation is still held (`PgStore` says how).
//!
//! The bound does not count the transient of a buffer that grows (while a
//! `Vec` or sqlx's buffer is moved to a larger allocation the old and the new
//! one exist together), and it does not count the per-record overhead of the
//! encoded arguments (the length words and the array framing of the protocol).
//!
//! # Invariants
//!
//! - A reservation is only tried, never waited for: one that does not fit is
//!   [`Busy`], so a large body cannot hold small ones in a queue.
//! - A reservation is released when it is dropped, by whoever holds it last.
//! - The worst case of one body, a single-record stream without a declared
//!   length, is [`BodyBudget::MIN`]; `Limits::new` refuses a memory below it, so
//!   one body of the largest size always fits.
//!
//! # Errors
//!
//! [`Busy`] is the only failure.

use std::sync::Arc;

use sesslog_core::infra::stream::MAX_SINGLE_RECORD_STREAM_LEN;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::limits::ByteSize;

/// One permit is this many bytes.
const UNIT: u64 = 1024;

/// The permits for these bytes, rounded up.
fn units(bytes: u64) -> u64 {
    bytes.div_ceil(UNIT)
}

/// The budget does not have the bytes: the answer is `503 server_busy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Busy;

/// The bytes the bodies being collected and decoded may hold at once.
#[derive(Debug, Clone)]
pub(crate) struct BodyBudget {
    permits: Arc<Semaphore>,
    /// The whole budget, in KiB.
    total: u64,
}

impl BodyBudget {
    /// What is reserved before a body without a declared length is read: 1 MiB,
    /// with a buffer of that capacity.
    pub(crate) const FIRST_STEP: u64 = 1 << 20;

    /// What each line feed of a body adds to the decoded bound: the fixed part of
    /// a record. It is at least twice the size of an entry plus twice what its
    /// fixed-width values and names hold on the heap (the entry identifier and
    /// the longest name of a source; a unit test computes it), rounded up. It
    /// assumes nothing about a free text such as a label or `source_version`:
    /// those bytes are counted with the rest of the body.
    pub(crate) const PER_RECORD: u64 = 2048;

    /// What each byte of a body adds to the decoded bound: nine, the worst case
    /// of the table of the module doc (`3C`, with `C` up to `3L`).
    pub(crate) const PER_BYTE: u64 = 9;

    /// The worst case of one body: a single-record stream without a declared
    /// length has a buffer of up to twice its bound and then the decoded bound of
    /// nine times its length, with the three line feeds of a stream of one record
    /// (header, record, footer).
    pub(crate) const MIN: u64 = 2 * Self::SINGLE + Self::decoded_bound(Self::SINGLE, 3);

    // A `usize` of a length widens to a `u64` on every platform the service
    // runs on, and `as` is the only form a `const` allows.
    const SINGLE: u64 = MAX_SINGLE_RECORD_STREAM_LEN as u64;

    /// A budget of this many bytes, in whole KiB.
    pub(crate) fn new(total: ByteSize) -> Self {
        Self::with_units(total.bytes() / UNIT)
    }

    fn with_units(total: u64) -> Self {
        let permits = match usize::try_from(total) {
            Ok(permits) => permits.min(Semaphore::MAX_PERMITS),
            Err(_) => Semaphore::MAX_PERMITS,
        };
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            total,
        }
    }

    /// The whole budget, in bytes, whatever is reserved: a reservation over it
    /// cannot fit however long it waits.
    pub(crate) fn total(&self) -> u64 {
        self.total.saturating_mul(UNIT)
    }

    /// The bound of what a body of `body_len` bytes and `line_feeds` line feeds
    /// holds once decoded, at the same time: [`BodyBudget::PER_BYTE`] times its
    /// length (the columns of the store, the arguments' buffer and the bind
    /// message) and [`BodyBudget::PER_RECORD`] for each line feed.
    pub(crate) const fn decoded_bound(body_len: u64, line_feeds: u64) -> u64 {
        body_len
            .saturating_mul(Self::PER_BYTE)
            .saturating_add(line_feeds.saturating_mul(Self::PER_RECORD))
    }

    /// Reserves these bytes if the budget has them, and does not wait.
    pub(crate) fn reserve(&self, bytes: u64) -> Result<Reservation, Busy> {
        let count = u32::try_from(units(bytes)).map_err(|_| Busy)?;
        let permit = Arc::clone(&self.permits)
            .try_acquire_many_owned(count)
            .map_err(|_| Busy)?;
        Ok(Reservation {
            budget: Arc::clone(&self.permits),
            permit,
            held: u64::from(count),
        })
    }

    /// The bytes not reserved, in whole KiB.
    #[cfg(test)]
    pub(crate) fn available(&self) -> u64 {
        u64::try_from(self.permits.available_permits()).unwrap_or(u64::MAX) * UNIT
    }

    /// A budget of this many KiB.
    #[cfg(test)]
    pub(crate) fn of_kib(kib: u64) -> Self {
        Self::with_units(kib)
    }
}

/// Bytes held against a [`BodyBudget`], released when it is dropped.
#[derive(Debug)]
pub(crate) struct Reservation {
    budget: Arc<Semaphore>,
    permit: OwnedSemaphorePermit,
    held: u64,
}

impl Reservation {
    /// The bytes held, in whole KiB.
    pub(crate) fn bytes(&self) -> u64 {
        self.held.saturating_mul(UNIT)
    }

    /// Grows the reservation to hold at least `bytes` in all, if the budget has
    /// the difference, and does not wait. A failure leaves what is held as it
    /// was.
    pub(crate) fn grow_to(&mut self, bytes: u64) -> Result<(), Busy> {
        let wanted = units(bytes);
        if wanted <= self.held {
            return Ok(());
        }
        let more = u32::try_from(wanted - self.held).map_err(|_| Busy)?;
        let extra = Arc::clone(&self.budget)
            .try_acquire_many_owned(more)
            .map_err(|_| Busy)?;
        self.permit.merge(extra);
        self.held = wanted;
        Ok(())
    }

    /// See [`BodyBudget::decoded_bound`].
    pub(crate) const fn decoded_bound(body_len: u64, line_feeds: u64) -> u64 {
        BodyBudget::decoded_bound(body_len, line_feeds)
    }
}

#[cfg(test)]
mod tests {
    use sesslog_core::domain::{Entry, EntryId, Source};

    use super::*;

    #[test]
    fn a_reservation_is_tried_never_waited_for_and_released_on_drop() {
        let budget = BodyBudget::of_kib(10);
        let first = budget.reserve(6 * 1024).unwrap();
        assert_eq!(first.bytes(), 6 * 1024);
        assert_eq!(budget.available(), 4 * 1024);
        assert_eq!(budget.reserve(5 * 1024).unwrap_err(), Busy);
        let second = budget.reserve(4 * 1024).unwrap();
        assert_eq!(budget.available(), 0);
        drop(first);
        assert_eq!(budget.available(), 6 * 1024);
        drop(second);
        assert_eq!(budget.available(), 10 * 1024);
    }

    #[test]
    fn bytes_are_counted_in_whole_kib_rounded_up() {
        let budget = BodyBudget::of_kib(4);
        let one = budget.reserve(1).unwrap();
        assert_eq!(one.bytes(), 1024);
        let none = budget.reserve(0).unwrap();
        assert_eq!(none.bytes(), 0);
        assert_eq!(budget.available(), 3 * 1024);
    }

    #[test]
    fn a_reservation_grows_to_a_total_and_a_refused_growth_changes_nothing() {
        let budget = BodyBudget::of_kib(10);
        let mut held = budget.reserve(2 * 1024).unwrap();
        held.grow_to(1024).unwrap();
        assert_eq!(held.bytes(), 2 * 1024, "growing to less is no change");
        held.grow_to(7 * 1024).unwrap();
        assert_eq!(held.bytes(), 7 * 1024);
        assert_eq!(budget.available(), 3 * 1024);
        assert_eq!(held.grow_to(11 * 1024), Err(Busy));
        assert_eq!(held.bytes(), 7 * 1024);
        assert_eq!(budget.available(), 3 * 1024);
        drop(held);
        assert_eq!(budget.available(), 10 * 1024);
    }

    #[test]
    fn a_body_of_a_count_that_no_permit_count_holds_is_busy() {
        let budget = BodyBudget::of_kib(10);
        assert_eq!(budget.reserve(u64::MAX).unwrap_err(), Busy);
    }

    #[test]
    fn the_decoded_bound_is_nine_times_the_length_and_a_constant_for_each_line_feed() {
        assert_eq!(BodyBudget::PER_BYTE, 9);
        assert_eq!(Reservation::decoded_bound(0, 0), 0);
        assert_eq!(Reservation::decoded_bound(1_000, 0), 9_000);
        assert_eq!(
            Reservation::decoded_bound(1_000, 5),
            9_000 + 5 * BodyBudget::PER_RECORD
        );
        assert_eq!(
            Reservation::decoded_bound(u64::MAX, u64::MAX),
            u64::MAX,
            "no overflow"
        );
    }

    #[test]
    fn the_constant_for_a_record_is_not_below_what_an_entry_and_its_small_values_hold() {
        // Twice the size of an entry (a `Vec` that doubles), and twice the most
        // the fixed part of one entry holds on the heap, which the columns of the
        // store copy: the entry identifier and the longest name of a source. A
        // free text such as a label or the version of a harness is not here: its
        // bytes are in the length of the body, which the bound counts nine times.
        let fixed = EntryId::LEN;
        let source = Source::ALL
            .iter()
            .map(|source| source.as_str().len())
            .max()
            .unwrap();
        let small = fixed + source;
        let needed = 2 * size_of::<Entry>() + 2 * small;
        assert!(
            BodyBudget::PER_RECORD >= u64::try_from(needed).unwrap(),
            "PER_RECORD {} is below the {needed} an entry and its values can hold",
            BodyBudget::PER_RECORD
        );
    }

    #[test]
    fn the_worst_case_of_one_body_is_about_eleven_times_the_single_bound() {
        let single = u64::try_from(MAX_SINGLE_RECORD_STREAM_LEN).unwrap();
        assert!(BodyBudget::MIN >= 11 * single);
        assert_eq!(
            BodyBudget::MIN,
            2 * single + 9 * single + 3 * BodyBudget::PER_RECORD
        );
        assert!(BodyBudget::MIN < 12 * single);
        // The default memory holds it.
        assert!(super::super::limits::Limits::DEFAULT.body_memory().bytes() >= BodyBudget::MIN);
    }
}
