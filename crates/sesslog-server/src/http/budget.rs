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
//!   the reservation moves with the envelopes into the task that runs the put,
//!   and is released when that task ends, whatever became of the request
//! ```
//!
//! The permits are KiB, so one reservation fits the `u32` a semaphore takes for
//! each acquire (the memory is at most 64 GiB, which is 64 Mi permits).
//!
//! # What a reservation counts
//!
//! With `L` the body's length. What the batch holds once decoded is never more
//! than `L` of data (the ciphertext is three quarters of its text, and any other
//! text of a record, such as a harness's version, is at most its own length, and
//! has no bound but the line's), and it is held in these copies at once:
//!
//! - the buffer the body is collected in, always its capacity, never less;
//! - the envelopes, `L`, which the store moves into its columns without a copy
//!   (a text is copied, and the copy is the same `L` counted again below);
//! - the buffer sqlx encodes the arguments into, which grows by doubling and so
//!   holds up to `2L`;
//! - the bind message in the connection's write buffer, `L`;
//! - for each line feed of the body, [`BodyBudget::PER_RECORD`]: the fixed part of
//!   a record, an envelope in a `Vec` that doubles (twice its size) and the
//!   fixed-width values and names it holds on the heap, which the columns copy.
//!
//! The decoded part is `4L` and a constant for each line feed
//! ([`Reservation::decoded_bound`]). Counting every byte of the body one to one,
//! text or ciphertext, assumes no bound of a text the stream format does not
//! give. Each copy is counted on its own: the bound does not rely on the
//! reservation of the buffer being kept after the body is freed. The store gives
//! the write buffer of a large batch back before its put returns, while the
//! reservation is still held (`PgStore` says how).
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
    /// a record. It is at least twice the size of an envelope plus twice what its
    /// fixed-width values and names hold on the heap (the keys and the nonce, the
    /// longest name of a source and the label of a key generation; a unit test
    /// computes it), rounded up. It assumes nothing about a free text such as
    /// `source_version`: those bytes are counted with the rest of the body.
    pub(crate) const PER_RECORD: u64 = 2048;

    /// The worst case of one body: a single-record stream without a declared
    /// length has a buffer of up to twice its bound and then the decoded bound of
    /// four times its length, with the three line feeds of a stream of one record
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
    /// holds once decoded, at the same time: four times its length (the
    /// envelopes, up to twice in the arguments' buffer, and the bind message) and
    /// [`BodyBudget::PER_RECORD`] for each line feed.
    pub(crate) const fn decoded_bound(body_len: u64, line_feeds: u64) -> u64 {
        body_len
            .saturating_mul(4)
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
    use sesslog_core::domain::{EntryId, Envelope, Nonce, SessionKey, SlotKey, Source, StreamKey};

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
    fn the_decoded_bound_is_four_times_the_length_and_a_constant_for_each_line_feed() {
        assert_eq!(Reservation::decoded_bound(0, 0), 0);
        assert_eq!(Reservation::decoded_bound(1_000, 0), 4_000);
        assert_eq!(
            Reservation::decoded_bound(1_000, 5),
            4_000 + 5 * BodyBudget::PER_RECORD
        );
        assert_eq!(
            Reservation::decoded_bound(u64::MAX, u64::MAX),
            u64::MAX,
            "no overflow"
        );
    }

    #[test]
    fn the_constant_for_a_record_is_not_below_what_an_envelope_and_its_small_values_hold() {
        // Twice the size of an envelope (a `Vec` that doubles), and twice the
        // most the fixed part of one envelope holds on the heap, which the
        // columns of the store copy: the fixed-width values, the longest name of
        // a source, and the label of a key generation (`k` and a `u32`). A free
        // text such as the version of a harness is not here: its bytes are in the
        // length of the body, which the bound counts four times.
        let fixed = EntryId::LEN + SessionKey::LEN + StreamKey::LEN + SlotKey::LEN + Nonce::LEN;
        let source = Source::ALL
            .iter()
            .map(|source| source.as_str().len())
            .max()
            .unwrap();
        let generation = 1 + u32::MAX.to_string().len();
        let small = fixed + source + generation;
        let needed = 2 * size_of::<Envelope>() + 2 * small;
        assert!(
            BodyBudget::PER_RECORD >= u64::try_from(needed).unwrap(),
            "PER_RECORD {} is below the {needed} an envelope and its values can hold",
            BodyBudget::PER_RECORD
        );
    }

    #[test]
    fn the_worst_case_of_one_body_is_about_six_times_the_single_bound() {
        let single = u64::try_from(MAX_SINGLE_RECORD_STREAM_LEN).unwrap();
        assert!(BodyBudget::MIN >= 6 * single);
        assert_eq!(
            BodyBudget::MIN,
            2 * single + 4 * single + 3 * BodyBudget::PER_RECORD
        );
        assert!(BodyBudget::MIN < 7 * single);
        // The default memory holds it.
        assert!(super::super::limits::Limits::DEFAULT.body_memory().bytes() >= BodyBudget::MIN);
    }
}
