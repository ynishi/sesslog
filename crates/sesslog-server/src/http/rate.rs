//! The rate of a key: [`RateGate`], an in-process generic cell rate algorithm
//! (GCRA) with one theoretical arrival time for each key.
//!
//! # Flow
//!
//! ```text
//! Authenticated<S>: authenticate returned a principal
//!   RateGate::admit(key_id, now)
//!        │ KeyRate::Off ──> Admitted
//!        │ the key's arrival time TAT, none or passed = now
//!        │   new = TAT + T            T = 1 second / per_second
//!        │   new - burst * T <= now ? ── yes ──> TAT = new, Admitted
//!        │                          └─ no  ──> Limited { retry_after = new - burst * T - now }
//!        ▼                                       (TAT is not moved by a refusal)
//!   Limited: 429 rate_limited, Retry-After in whole seconds, rounded up, at least 1;
//!            no body read, no last use written, no store call
//! ```
//!
//! # Invariants
//!
//! - A key that rests gets `burst` requests at once, and then one every `T`.
//! - The map holds at most [`RATE_CAPACITY`] keys, all of which authenticated: a
//!   token that names no key adds nothing. An entry whose arrival time has
//!   passed is the same as no entry. When the map is full, those entries are
//!   purged; if every entry is still live, the one with the earliest arrival
//!   time is evicted (that key gets at most one fresh burst) and a warning is
//!   logged. No key is refused or let through for want of room.
//! - The lock of the map is held for one operation and never across an `.await`,
//!   as the failure gate's is.
//! - The time is tokio's monotonic clock, passed in as a value, so a test pauses
//!   and moves it.
//!
//! # Errors
//!
//! None: [`RateGate::admit`] cannot fail.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::limits::KeyRate;
use crate::auth::KeyId;

/// The most keys the gate remembers.
pub(crate) const RATE_CAPACITY: usize = 65_536;

/// What the gate says of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The key may go on.
    Admitted,
    /// The key is over its rate: it may try again after this long.
    Limited {
        /// The time to wait.
        retry_after: Duration,
    },
}

/// The gate: the rate, and the arrival time of each key.
#[derive(Debug)]
pub(crate) struct RateGate {
    rate: KeyRate,
    tat: Mutex<HashMap<KeyId, Instant>>,
}

impl RateGate {
    pub(crate) fn new(rate: KeyRate) -> Self {
        Self {
            rate,
            tat: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<KeyId, Instant>> {
        // arch-lint: allow(no-silent-result-drop) reason="the map holds arrival times only, each valid on its own, so a poisoned lock is as good as any"
        self.tat.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the key may make a request at `now`.
    pub(crate) fn admit(&self, key: KeyId, now: Instant) -> Admission {
        let KeyRate::PerKey { per_second, burst } = self.rate else {
            return Admission::Admitted;
        };
        let interval = (Duration::from_secs(1) / per_second.get()).max(Duration::from_nanos(1));
        let window = interval.saturating_mul(burst.get());
        let mut tat = self.lock();
        // Room is made only for a new key in a full map: the conditions are
        // evaluated in order, so `make_room` runs only when both hold.
        if !tat.contains_key(&key)
            && tat.len() >= RATE_CAPACITY
            && let Room::Evicted = make_room(&mut tat, now)
        {
            tracing::warn!(
                capacity = RATE_CAPACITY,
                "the map of key rates is full of live keys; the key with the earliest arrival time was evicted"
            );
        }
        // arch-lint: allow(no-silent-result-drop) reason="an Option, not a Result: a key with no entry, or one whose arrival time has passed, starts from now"
        let current = tat.get(&key).copied().filter(|at| *at > now).unwrap_or(now);
        let Some(new) = current.checked_add(interval) else {
            return Admission::Admitted;
        };
        // The earliest time at which the request is within the burst.
        match new.checked_sub(window) {
            Some(allowed) if allowed > now => Admission::Limited {
                retry_after: allowed - now,
            },
            _ => {
                tat.insert(key, new);
                Admission::Admitted
            }
        }
    }
}

/// How room was made for a new key in a full map; [`RateGate::admit`] logs a
/// warning for [`Room::Evicted`] and for nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// Arrival times that had passed were purged, and that made room.
    Purged,
    /// Every entry was live: the one with the earliest arrival time was evicted.
    Evicted,
}

/// Makes room for a key: purges the arrival times that have passed, and if the
/// map is still full evicts the earliest. Says which it did.
fn make_room(tat: &mut HashMap<KeyId, Instant>, now: Instant) -> Room {
    tat.retain(|_, at| *at > now);
    if tat.len() < RATE_CAPACITY {
        return Room::Purged;
    }
    // The map holds RATE_CAPACITY (> 0) entries here, so there is an earliest.
    let earliest = tat.iter().min_by_key(|(_, at)| **at).map(|(key, _)| *key);
    if let Some(key) = earliest {
        tat.remove(&key);
    }
    Room::Evicted
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use uuid::Uuid;

    use super::*;

    fn key(n: u128) -> KeyId {
        KeyId::from_uuid(Uuid::from_u128(n))
    }

    fn gate(per_second: u32, burst: u32) -> RateGate {
        RateGate::new(KeyRate::PerKey {
            per_second: NonZeroU32::new(per_second).unwrap(),
            burst: NonZeroU32::new(burst).unwrap(),
        })
    }

    fn after(base: Instant, millis: u64) -> Instant {
        base + Duration::from_millis(millis)
    }

    #[test]
    fn a_burst_is_admitted_and_the_next_request_waits_for_one_interval() {
        let gate = gate(2, 3);
        let base = Instant::now();
        for _ in 0..3 {
            assert_eq!(gate.admit(key(1), base), Admission::Admitted);
        }
        // Two a second: an interval is 500 ms.
        assert_eq!(
            gate.admit(key(1), base),
            Admission::Limited {
                retry_after: Duration::from_millis(500)
            }
        );
        // A refusal does not move the arrival time: the wait shrinks with time.
        assert_eq!(
            gate.admit(key(1), after(base, 200)),
            Admission::Limited {
                retry_after: Duration::from_millis(300)
            }
        );
        assert_eq!(gate.admit(key(1), after(base, 500)), Admission::Admitted);
        assert!(matches!(
            gate.admit(key(1), after(base, 500)),
            Admission::Limited { .. }
        ));
    }

    #[test]
    fn another_key_is_not_affected() {
        let gate = gate(1, 1);
        let base = Instant::now();
        assert_eq!(gate.admit(key(1), base), Admission::Admitted);
        assert!(matches!(
            gate.admit(key(1), base),
            Admission::Limited { .. }
        ));
        assert_eq!(gate.admit(key(2), base), Admission::Admitted);
    }

    #[test]
    fn a_key_that_rests_gets_its_burst_again() {
        let gate = gate(1, 2);
        let base = Instant::now();
        assert_eq!(gate.admit(key(1), base), Admission::Admitted);
        assert_eq!(gate.admit(key(1), base), Admission::Admitted);
        assert!(matches!(
            gate.admit(key(1), base),
            Admission::Limited { .. }
        ));
        let later = after(base, 10_000);
        assert_eq!(gate.admit(key(1), later), Admission::Admitted);
        assert_eq!(gate.admit(key(1), later), Admission::Admitted);
        assert!(matches!(
            gate.admit(key(1), later),
            Admission::Limited { .. }
        ));
    }

    #[test]
    fn with_the_rate_off_no_request_is_limited() {
        let gate = RateGate::new(KeyRate::Off);
        let base = Instant::now();
        for _ in 0..1_000 {
            assert_eq!(gate.admit(key(1), base), Admission::Admitted);
        }
        assert!(gate.lock().is_empty(), "nothing is remembered");
    }

    #[test]
    fn a_map_full_of_passed_arrival_times_is_purged_for_a_new_key() {
        let gate = gate(1, 1);
        let base = Instant::now();
        for n in 0..RATE_CAPACITY {
            assert_eq!(gate.admit(key(n as u128), base), Admission::Admitted);
        }
        assert_eq!(gate.lock().len(), RATE_CAPACITY);
        // A second later every arrival time has passed.
        let later = after(base, 2_000);
        assert_eq!(
            gate.admit(key(RATE_CAPACITY as u128), later),
            Admission::Admitted
        );
        assert_eq!(gate.lock().len(), 1);
    }

    #[test]
    fn a_map_full_of_live_keys_evicts_the_earliest_and_refuses_no_key() {
        let gate = gate(1, 1);
        let base = Instant::now();
        // Key n arrives n microseconds after the base, so key 0 has the earliest
        // arrival time; every arrival time is live a moment later.
        for n in 0..RATE_CAPACITY {
            let at = base + Duration::from_micros(n as u64);
            assert_eq!(gate.admit(key(n as u128), at), Admission::Admitted);
        }
        let now = after(base, 100);
        // A new key is admitted, and the map does not grow past its capacity.
        assert_eq!(
            gate.admit(key(RATE_CAPACITY as u128), now),
            Admission::Admitted
        );
        assert_eq!(gate.lock().len(), RATE_CAPACITY);
        assert!(
            !gate.lock().contains_key(&key(0)),
            "the earliest was evicted"
        );
        // The evicted key's next request is admitted: a fresh burst.
        assert_eq!(gate.admit(key(0), now), Admission::Admitted);
        assert_eq!(gate.lock().len(), RATE_CAPACITY);
        // And is limited after it: one burst only.
        assert!(matches!(gate.admit(key(0), now), Admission::Limited { .. }));
    }

    /// A full map whose key n arrives n + 1 microseconds after `base`, so every
    /// arrival time is live at `base` and key 0's is the earliest.
    fn full_map(base: Instant) -> HashMap<KeyId, Instant> {
        (0..RATE_CAPACITY)
            .map(|n| (key(n as u128), base + Duration::from_micros(n as u64 + 1)))
            .collect()
    }

    #[test]
    fn a_map_full_of_live_keys_says_it_evicted_which_is_what_is_warned_of() {
        let base = Instant::now();
        let mut tat = full_map(base);
        assert_eq!(make_room(&mut tat, base), Room::Evicted);
        assert_eq!(tat.len(), RATE_CAPACITY - 1);
        assert!(!tat.contains_key(&key(0)), "the earliest was evicted");
    }

    #[test]
    fn a_map_with_passed_arrival_times_says_it_purged_which_is_not_warned_of() {
        let base = Instant::now();
        let mut tat = full_map(base);
        // One second is past the last arrival time (some 66 ms): every entry has
        // passed.
        assert_eq!(make_room(&mut tat, after(base, 1_000)), Room::Purged);
        assert!(tat.is_empty());
    }
}
