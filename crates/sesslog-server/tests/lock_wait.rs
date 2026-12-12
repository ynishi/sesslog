//! The measurement of the lock of a vault: how long one `put_batch` takes when
//! writers meet on one vault, and when they do not.
//!
//! No recipe and no CI job runs it. Run it by hand, in a release build, against
//! a PostgreSQL server:
//!
//! ```text
//! SESSLOG_TEST_DATABASE_URL=postgres://... \
//!     cargo test -p sesslog-server --release --test lock_wait -- --ignored --nocapture
//! ```
//!
//! It writes synthetic entries in two shapes of batch, a typical one and the
//! largest the service takes (the longest a batch holds the lock), in three
//! scenarios: one writer; three writers at once on one vault; and, as a control
//! without contention for a lock, three writers at once on three vaults. Every
//! writer puts the batches of the shape one after another. It prints the median,
//! the 95th percentile and the longest time of one `put_batch` for each
//! scenario and shape, and the time the whole scenario took.

use std::thread;
use std::time::{Duration, Instant};

use sesslog_core::app::Store;
use sesslog_core::domain::VaultId;

mod support;

use support::{block_on, entry_of_size, fresh_vault, shared};

/// A shape of batch, and how many of them each writer puts.
struct Shape {
    name: &'static str,
    batches: usize,
    entries: usize,
    ciphertext: usize,
}

/// A typical batch: 50 batches of 200 entries of 2 KiB of ciphertext.
const TYPICAL: Shape = Shape {
    name: "typical",
    batches: 50,
    entries: 200,
    ciphertext: 2 * 1024,
};

/// The largest batch: 10 batches of 64 entries of 64 KiB, which is 4 MiB, the
/// byte limit of a batch the service will have.
const LARGEST: Shape = Shape {
    name: "largest",
    batches: 10,
    entries: 64,
    ciphertext: 64 * 1024,
};

/// Who writes where.
struct Scenario {
    name: &'static str,
    writers: usize,
    one_vault: bool,
}

const SCENARIOS: [Scenario; 3] = [
    Scenario {
        name: "one writer",
        writers: 1,
        one_vault: true,
    },
    Scenario {
        name: "three writers, one vault",
        writers: 3,
        one_vault: true,
    },
    Scenario {
        name: "three writers, three vaults",
        writers: 3,
        one_vault: false,
    },
];

/// The times of every `put_batch` of a scenario, and how long it took in all.
struct Run {
    times: Vec<Duration>,
    total: Duration,
}

/// Runs one scenario with one shape of batch: every writer is a thread that puts
/// its batches one after another, and the time of each `put_batch` is taken
/// without the time it took to build the batch.
fn run(scenario: &Scenario, shape: &Shape) -> Run {
    let store = &shared().store;
    let first = fresh_vault();
    let vaults: Vec<VaultId> = (0..scenario.writers)
        .map(|writer| {
            if scenario.one_vault || writer == 0 {
                first
            } else {
                fresh_vault()
            }
        })
        .collect();
    let started = Instant::now();
    let times: Vec<Duration> = thread::scope(|scope| {
        let writers: Vec<_> = vaults
            .iter()
            .map(|&vault| {
                scope.spawn(move || {
                    let mut times = Vec::with_capacity(shape.batches);
                    for _ in 0..shape.batches {
                        let batch = (0..shape.entries)
                            .map(|_| entry_of_size(shape.ciphertext))
                            .collect();
                        let begun = Instant::now();
                        block_on(store.put_batch(vault, batch)).expect("a batch is stored");
                        times.push(begun.elapsed());
                    }
                    times
                })
            })
            .collect();
        writers
            .into_iter()
            .flat_map(|writer| writer.join().expect("a writer thread"))
            .collect()
    });
    Run {
        times,
        total: started.elapsed(),
    }
}

/// The time at the `percent`th percentile of sorted times, by nearest rank.
fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    let rank = (sorted.len() * percent).div_ceil(100).max(1);
    *sorted
        .get(rank - 1)
        .expect("a rank inside the times of a run")
}

/// A time as milliseconds with one digit, for the table.
fn ms(time: Duration) -> String {
    format!("{:.1} ms", time.as_secs_f64() * 1000.0)
}

#[test]
#[ignore = "a measurement, run by hand: see the doc of this file"]
fn how_long_a_batch_waits_for_the_lock_of_its_vault() {
    let version: String =
        block_on(sqlx::query_scalar("SELECT version()").fetch_one(&shared().pool))
            .expect("the version of the server");
    println!("server: {version}");
    println!("each writer puts the batches of the shape one after another");
    println!();
    println!(
        "{:<28} {:<8} {:>8} {:>12} {:>12} {:>12} {:>12}",
        "scenario", "shape", "batches", "p50", "p95", "max", "total"
    );
    for shape in [&TYPICAL, &LARGEST] {
        for scenario in &SCENARIOS {
            let Run { mut times, total } = run(scenario, shape);
            times.sort();
            println!(
                "{:<28} {:<8} {:>8} {:>12} {:>12} {:>12} {:>12}",
                scenario.name,
                shape.name,
                times.len(),
                ms(percentile(&times, 50)),
                ms(percentile(&times, 95)),
                ms(*times.last().expect("a scenario puts at least one batch")),
                ms(total),
            );
        }
    }
}
