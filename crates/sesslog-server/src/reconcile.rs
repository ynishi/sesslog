//! The task that brings the derived tags in line with the rules of this
//! binary, beside the HTTP server of `serve`.
//!
//! A derived tag is behind when rules of a lower version made it, when no rules
//! have derived it yet, or, for an entry, when it has no derived row at all
//! (the doc of the PostgreSQL store, `PgStore`, says which rows are behind and
//! how they are found). [`run`] is the one owner of the work of making them again:
//! `serve` starts it once, it goes through what is behind in small steps, one
//! after another, and sleeps. No command does this work and no operator starts
//! anything.
//!
//! The task reaches the store through the trait [`Behind`], which this module
//! declares and the PostgreSQL store implements: each step is one call of it.
//! Every value of the task is one [`Pace`], made only by [`Pace::new`] from the
//! settings of `serve`.
//!
//! # Flow
//!
//! ```text
//! serve ── Pace::new(settings, the time of a request) ──> Pace (or PaceError: serve does not start)
//!   └─ run(store, pace, notice, stop, standing)
//!        a pass:
//!          open(StoreSettings) ─> fill(after) ... at most `fill_windows` windows, ended early by Wrapped
//!            ─> entries(cursor) ... from EntryCursor::START until Next::End
//!            ─> sessions() ─> for each: fold_read (no lock, read clock)
//!                                         ─> fold_write (the vault lock, finish clock)
//!        a call ends with Err or its clock runs out:
//!          drop the connection ─> back off (backoff_first, doubling, at most backoff_longest)
//!            ─> open ─> the same unit at the same position
//!        after a pass:
//!          something found ─> sleep found_sleep, keep the connection ─> the next pass
//!          nothing found, not through everything yet
//!                          ─> sleep found_sleep, keep the connection ─> the next pass
//!          nothing found, through everything
//!                          ─> close (call clock) ─> sleep clean_sleep, or until a notice ─> the next pass
//!        where the tags stand (the sender `standing`, written here and nowhere else):
//!          NotThrough ── a pass ends after Wrapped ──> Current, or Changing if it found something
//!          once through: a step that finds something ─> Changing at that step;
//!                        a pass that found nothing ─> Current at its end
//!        the signal to stop, in a call, a backoff or a sleep: drop the call and the connection, end
//! ```
//!
//! # The steps and the position
//!
//! A unit is what is tried again after a failure: one window of fill, one page
//! of entries, the list of sessions, or one session, whose read and finish are
//! one unit. A failed finish throws the folded value away and reads the session
//! again.
//!
//! The position of fill (`after`, 0 at start) lives in the memory of the
//! process, across passes; one pass moves it by at most `fill_windows` windows,
//! and when the store answers [`FillNext::Wrapped`] the pass ends its fill and
//! the position goes back to 0, so every entry is looked at again within a
//! fixed number of passes. Losing it (a restart) only starts the round again.
//! Whether a window passed the highest arrival number, the order of the classes
//! of entries and what an [`EntryCursor`] holds are the store's: the task
//! passes back what the store returned.
//!
//! A pass found something behind when its fill placed a row, an entry step read
//! a row behind, or the list of sessions had one. It is decided by what was
//! found, not by what was written: a row the guard of a write left is in no
//! class on the next pass, so it does not keep the task going round.
//!
//! # Where the tags stand
//!
//! The task is the one writer of [`TagsStanding`], through the sender `serve`
//! gives it; the HTTP module reads it through a function and knows neither the
//! task nor the channel. The task is through everything when a pass has ended
//! after the store answered [`FillNext::Wrapped`] at least once since [`run`]
//! began. Until then the value is [`TagsStanding::NotThrough`], whatever a pass
//! finds, and a pass that found nothing keeps its connection and takes
//! `found_sleep`, so the first round takes the time of its windows and not
//! `clean_sleep` between each `fill_windows` of them. The pass during which the
//! task becomes through ends as `Changing` or `Current` by what that pass
//! found. Once through, the value becomes `Changing` at the first step of a
//! pass that finds something (a fill that placed a row, a page of entries that
//! read one, a list of sessions that is not empty), and `Current` at the end of
//! a pass that found nothing. A step that fails changes nothing. "Found" is the
//! notion above, by what was found and not by what was written.
//!
//! # The values
//!
//! Every value is a field of [`PaceInput`], whose doc says what it is, and a
//! setting of `serve`; the names of the settings are in the table of
//! Configuration of the crate doc, the one place that lists them. Each default
//! is one constant of this module (`DEFAULT_*`), a whole number in the unit of
//! its setting; the binary's flags name the same constants, and no other place
//! writes the number. [`Pace::new`] checks the ranges and the combinations:
//!
//! - every time is 1 to 3600 seconds, and the short sleep 1 ms to 3600 seconds;
//! - `fill_window` is 1 to [`MAX_FILL_WINDOW`], `fill_windows` 1 to
//!   [`MAX_FILL_WINDOWS`] and `page` 1 to [`MAX_PAGE`];
//! - `backoff_first` is at most `backoff_longest`, `finish_statement` at most
//!   `statement`, `lock_wait` less than `finish_clock`, and `statement` at most
//!   `call_clock` and at most `read_clock`;
//! - [`Pace::worst_lock_hold`] is shorter than the time of a request.
//!
//! Why these ranges:
//!
//! - Every time is 1 to 3600 seconds, as for the limits of a request, and the
//!   short sleep 1 ms to 3600 seconds. The database's limits are given to it in
//!   whole milliseconds, and in this range the database takes them.
//! - `fill_windows` is 1 to 1,000.
//! - `page` is 1 to 5,000: it bounds the rows of a page; the memory the task
//!   holds is the rows times the size of an entry, which the rows alone do not
//!   bound.
//! - `fill_window` is 1 to 1,000,000: it stops a mistake of a digit, and does
//!   not promise that the statement of one window ends within its limit.
//! - The longest the task can hold the lock of a vault
//!   ([`Pace::worst_lock_hold`]) is shorter than the time of a request, so that
//!   a batch waiting for it is not made a `503` by that alone.
//!
//! What is refused at start is only what the values decide alone: a value the
//! database cannot take, a relation turned round. A window or a page too large
//! for the store, or a limit of a statement too short for it, cannot be told
//! from the values; it shows as a step that fails every time.
//!
//! The values are set from the lines this task writes to the log of a deployed
//! service (the time of each step at debug, and of each pass that found
//! something at info): a default is changed in its constant here, and the value
//! of one deployment by that deployment's settings.
//!
//! # Invariants
//!
//! - Nothing is skipped, and nothing is written as done that was not done: a
//!   failed unit is tried again at the same position, and no later step is
//!   called until it passes. The position of the pass, the position of fill and
//!   the list of sessions with the place in it are kept meanwhile.
//! - Every call of the store runs under the task's clock (`tokio::time`):
//!   `read_clock` for [`Behind::fold_read`], `finish_clock` for
//!   [`Behind::fold_write`], `call_clock` for every other call. When the clock
//!   runs out the call and its connection are dropped.
//! - The backoff goes back to `backoff_first` only when a unit passes: a read
//!   of a session passing alone does not set it back, so a session whose finish
//!   fails every time does not read the whole session again and again without
//!   the backoff growing.
//! - The task holds one connection at a time, and closes it before a long
//!   sleep; before a short one it keeps it for the next pass. The long sleep
//!   follows a pass that found nothing only once the task is through
//!   everything; until then that pass takes the short one.
//! - A notice ([`Notify::notify_one`]) keeps one permit when nobody waits, so a
//!   notice during a pass is not lost: the next long sleep ends at once. A
//!   notice starts an ordinary pass; there is no pass of its own for it.
//! - The task reads no clock of the system, no file, no process and no
//!   environment, and knows nothing of the database (`arch-lint.toml` keeps
//!   them out of this module); what [`Behind::Conn`] and [`Behind::Folded`]
//!   hold is the store's.
//! - Its log never holds the text of an entry: a step is named by its kind and
//!   its position (an arrival number, a cursor, a vault and a session).
//!
//! # Errors
//!
//! [`run`] returns nothing and fails on nothing: every [`StoreError`] of a call,
//! and a clock that ran out, is a failed step under the one rule above. Each
//! failure is a warning in the log, with the kind of the step, its position and
//! the error; a failure while the backoff is at its longest is an error, saying
//! that the task is stuck at the same step. A step that fails every time (an
//! entry that cannot be read, a session that cannot be folded within the
//! limits, a setting that does not fit the store) stops the task at that step,
//! and what lies behind it is not reached until it is fixed.
//!
//! [`PaceError`] is a value of a setting that is out of its range or does not
//! hold with another; it names the value, and `serve` does not start.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sesslog_core::app::{StoreError, TagsStanding};
use sesslog_core::domain::{SessionId, Source, VaultId};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep, timeout};

/// The default arrival numbers of one window of fill.
pub const DEFAULT_FILL_WINDOW: u64 = 20_000;

/// The default windows of fill of one pass.
pub const DEFAULT_FILL_WINDOWS: u64 = 4;

/// The default rows of a page of entries and of a session.
pub const DEFAULT_PAGE: u64 = 500;

/// The default sleep after a pass that found something behind, in
/// milliseconds.
pub const DEFAULT_FOUND_SLEEP_MS: u64 = 200;

/// The default sleep after a pass that found nothing behind, in seconds.
pub const DEFAULT_CLEAN_SLEEP_SECS: u64 = 300;

/// The default first backoff after a failed step, in seconds.
pub const DEFAULT_BACKOFF_FIRST_SECS: u64 = 1;

/// The default longest backoff, in seconds.
pub const DEFAULT_BACKOFF_LONGEST_SECS: u64 = 300;

/// The default clock of reading a session, in seconds.
pub const DEFAULT_READ_CLOCK_SECS: u64 = 120;

/// The default clock of finishing a session, in seconds.
pub const DEFAULT_FINISH_CLOCK_SECS: u64 = 10;

/// The default clock of any other call of the store, in seconds.
pub const DEFAULT_CALL_CLOCK_SECS: u64 = 60;

/// The default limit of one statement of the task in the database, in
/// seconds.
pub const DEFAULT_STATEMENT_SECS: u64 = 30;

/// The default limit of one statement in a transaction that holds the lock of
/// a vault, in seconds.
pub const DEFAULT_FINISH_STATEMENT_SECS: u64 = 10;

/// The default wait for the lock of a vault, in seconds.
pub const DEFAULT_LOCK_WAIT_SECS: u64 = 5;

/// The default time a transaction that holds the lock of a vault may do
/// nothing, in seconds.
pub const DEFAULT_IDLE_SECS: u64 = 10;

/// The default time data sent to the database may go unacknowledged, in
/// seconds.
pub const DEFAULT_SEND_SECS: u64 = 15;

/// The most arrival numbers of one window of fill.
pub const MAX_FILL_WINDOW: u64 = 1_000_000;

/// The most windows of fill of one pass.
pub const MAX_FILL_WINDOWS: u64 = 1_000;

/// The most rows of a page.
pub const MAX_PAGE: u64 = 5_000;

/// The longest time of a value, in seconds.
const MAX_SECS: u64 = 3600;

/// The milliseconds in a second.
const MILLIS_PER_SEC: u64 = 1_000;

/// The settings of the task as `serve` takes them, each in the unit of its
/// setting: a struct of named fields, so that values of one type are not
/// passed by their position. [`Pace::new`] checks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaceInput {
    /// The arrival numbers of one window of fill.
    pub fill_window: u64,
    /// The windows of fill of one pass.
    pub fill_windows: u64,
    /// The rows of a page of entries and of a session.
    pub page: u64,
    /// The sleep after a pass that found something, in milliseconds.
    pub found_sleep_ms: u64,
    /// The sleep after a pass that found nothing, in seconds.
    pub clean_sleep_secs: u64,
    /// The first backoff, in seconds.
    pub backoff_first_secs: u64,
    /// The longest backoff, in seconds.
    pub backoff_longest_secs: u64,
    /// The clock of reading a session, in seconds.
    pub read_clock_secs: u64,
    /// The clock of finishing a session, in seconds.
    pub finish_clock_secs: u64,
    /// The clock of any other call, in seconds.
    pub call_clock_secs: u64,
    /// The database's limit of a statement, in seconds.
    pub statement_secs: u64,
    /// The limit of a statement in a transaction that holds the vault lock, in
    /// seconds.
    pub finish_statement_secs: u64,
    /// The wait for the vault lock, in seconds.
    pub lock_wait_secs: u64,
    /// The time a transaction that holds the vault lock may do nothing, in
    /// seconds.
    pub idle_secs: u64,
    /// The time sent data may go unacknowledged, in seconds.
    pub send_secs: u64,
}

impl PaceInput {
    /// The defaults of this module's constants.
    pub const DEFAULT: PaceInput = PaceInput {
        fill_window: DEFAULT_FILL_WINDOW,
        fill_windows: DEFAULT_FILL_WINDOWS,
        page: DEFAULT_PAGE,
        found_sleep_ms: DEFAULT_FOUND_SLEEP_MS,
        clean_sleep_secs: DEFAULT_CLEAN_SLEEP_SECS,
        backoff_first_secs: DEFAULT_BACKOFF_FIRST_SECS,
        backoff_longest_secs: DEFAULT_BACKOFF_LONGEST_SECS,
        read_clock_secs: DEFAULT_READ_CLOCK_SECS,
        finish_clock_secs: DEFAULT_FINISH_CLOCK_SECS,
        call_clock_secs: DEFAULT_CALL_CLOCK_SECS,
        statement_secs: DEFAULT_STATEMENT_SECS,
        finish_statement_secs: DEFAULT_FINISH_STATEMENT_SECS,
        lock_wait_secs: DEFAULT_LOCK_WAIT_SECS,
        idle_secs: DEFAULT_IDLE_SECS,
        send_secs: DEFAULT_SEND_SECS,
    };
}

impl Default for PaceInput {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which value of the task a [`PaceError`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceSetting {
    /// The arrival numbers of one window of fill.
    FillWindow,
    /// The windows of fill of one pass.
    FillWindows,
    /// The rows of a page.
    Page,
    /// The sleep after a pass that found something.
    FoundSleep,
    /// The sleep after a pass that found nothing.
    CleanSleep,
    /// The first backoff.
    BackoffFirst,
    /// The longest backoff.
    BackoffLongest,
    /// The clock of reading a session.
    ReadClock,
    /// The clock of finishing a session.
    FinishClock,
    /// The clock of any other call.
    CallClock,
    /// The database's limit of a statement.
    StatementLimit,
    /// The limit of a statement holding the vault lock.
    FinishStatementLimit,
    /// The wait for the vault lock.
    LockWaitLimit,
    /// The time a transaction holding the vault lock may do nothing.
    IdleLimit,
    /// The time sent data may go unacknowledged.
    SendLimit,
}

impl PaceSetting {
    /// The unit of the setting, as it follows a number.
    fn unit(self) -> &'static str {
        match self {
            Self::FillWindow | Self::FillWindows | Self::Page => "",
            Self::FoundSleep => " milliseconds",
            _ => " seconds",
        }
    }
}

impl fmt::Display for PaceSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FillWindow => "tags fill window",
            Self::FillWindows => "tags fill windows",
            Self::Page => "tags page",
            Self::FoundSleep => "tags found sleep",
            Self::CleanSleep => "tags clean sleep",
            Self::BackoffFirst => "tags first backoff",
            Self::BackoffLongest => "tags longest backoff",
            Self::ReadClock => "tags read clock",
            Self::FinishClock => "tags finish clock",
            Self::CallClock => "tags call clock",
            Self::StatementLimit => "tags statement limit",
            Self::FinishStatementLimit => "tags finish statement limit",
            Self::LockWaitLimit => "tags lock wait limit",
            Self::IdleLimit => "tags idle limit",
            Self::SendLimit => "tags send limit",
        })
    }
}

/// A value of the task that is out of its range or does not hold with
/// another. It names the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceError {
    /// A value is not within its range.
    OutOfRange {
        /// Which value.
        setting: PaceSetting,
        /// The least it may be, in the unit of its setting.
        min: u64,
        /// The most it may be, in the unit of its setting.
        max: u64,
    },
    /// A value is more than the value it must be at most.
    AboveBound {
        /// Which value.
        setting: PaceSetting,
        /// The value it must be at most.
        bound: PaceSetting,
    },
    /// A value is not less than the value it must be less than.
    NotBelowBound {
        /// Which value.
        setting: PaceSetting,
        /// The value it must be less than.
        bound: PaceSetting,
    },
    /// The longest the task can hold the lock of a vault is not shorter than
    /// the time of a request.
    LockHoldNotShorterThanRequest {
        /// The longest hold ([`Pace::worst_lock_hold`]).
        hold: Duration,
        /// The time of a request.
        request: Duration,
    },
}

impl fmt::Display for PaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { setting, min, max } => write!(
                f,
                "the {setting} must be from {min} to {max}{}",
                setting.unit()
            ),
            Self::AboveBound { setting, bound } => {
                write!(f, "the {setting} must be at most the {bound}")
            }
            Self::NotBelowBound { setting, bound } => {
                write!(f, "the {setting} must be less than the {bound}")
            }
            Self::LockHoldNotShorterThanRequest { hold, request } => write!(
                f,
                "the longest the task can hold the lock of a vault ({} seconds: the tags finish \
                 clock, the tags finish statement limit and the larger of the tags send limit \
                 and the tags idle limit) must be shorter than the request timeout ({} seconds)",
                hold.as_secs(),
                request.as_secs()
            ),
        }
    }
}

impl std::error::Error for PaceError {}

/// The limits the database is told for the task's transactions. Every
/// transaction gets the limit of a statement, of the wait for a lock and of
/// sending; one that holds the lock of a vault gets the shorter limit of a
/// statement and the limit of the time it does nothing besides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbLimits {
    statement: Duration,
    finish_statement: Duration,
    lock_wait: Duration,
    idle: Duration,
    send: Duration,
}

impl DbLimits {
    /// The limit of one statement (`statement_timeout`).
    pub const fn statement(&self) -> Duration {
        self.statement
    }

    /// The limit of one statement in a transaction that holds the lock of a
    /// vault (`statement_timeout` there).
    pub const fn finish_statement(&self) -> Duration {
        self.finish_statement
    }

    /// The wait for a lock (`lock_timeout`).
    pub const fn lock_wait(&self) -> Duration {
        self.lock_wait
    }

    /// The time a transaction that holds the lock of a vault may do nothing
    /// (`idle_in_transaction_session_timeout`).
    pub const fn idle(&self) -> Duration {
        self.idle
    }

    /// The time sent data may go unacknowledged (`tcp_user_timeout`).
    pub const fn send(&self) -> Duration {
        self.send
    }
}

/// What the store is given by [`Behind::open`]: the database's limits, the rows
/// of a page and the arrival numbers of a window of fill. The task makes it
/// from its [`Pace`] ([`Pace::store_settings`]); the store keeps no value of
/// its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreSettings {
    limits: DbLimits,
    page: u64,
    fill_window: u64,
}

impl StoreSettings {
    /// The database's limits.
    pub const fn limits(&self) -> DbLimits {
        self.limits
    }

    /// The rows of a page of entries and of a session.
    pub const fn page(&self) -> u64 {
        self.page
    }

    /// The arrival numbers of one window of fill.
    pub const fn fill_window(&self) -> u64 {
        self.fill_window
    }
}

/// Every value of the task: the sizes, the sleeps, the backoff, the task's
/// clocks and the database's limits. The module doc gives each, its default
/// and its range. Made only by [`Pace::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    fill_window: u64,
    fill_windows: u64,
    page: u64,
    found_sleep: Duration,
    clean_sleep: Duration,
    backoff_first: Duration,
    backoff_longest: Duration,
    read_clock: Duration,
    finish_clock: Duration,
    call_clock: Duration,
    limits: DbLimits,
}

impl Pace {
    /// Checks the values of the task and makes them; `request` is the time of a
    /// request of `serve`.
    ///
    /// Each value is within its range (the module doc); `backoff_first` is at
    /// most `backoff_longest`, `finish_statement` at most `statement`,
    /// `lock_wait` less than `finish_clock`, and `statement` at most
    /// `call_clock` and at most `read_clock`, so that the database's limit of a
    /// statement acts before the task's clock; and [`Pace::worst_lock_hold`] is
    /// shorter than `request`.
    pub fn new(input: PaceInput, request: Duration) -> Result<Self, PaceError> {
        let ranges = [
            (PaceSetting::FillWindow, input.fill_window, MAX_FILL_WINDOW),
            (
                PaceSetting::FillWindows,
                input.fill_windows,
                MAX_FILL_WINDOWS,
            ),
            (PaceSetting::Page, input.page, MAX_PAGE),
            (
                PaceSetting::FoundSleep,
                input.found_sleep_ms,
                MAX_SECS * MILLIS_PER_SEC,
            ),
            (PaceSetting::CleanSleep, input.clean_sleep_secs, MAX_SECS),
            (
                PaceSetting::BackoffFirst,
                input.backoff_first_secs,
                MAX_SECS,
            ),
            (
                PaceSetting::BackoffLongest,
                input.backoff_longest_secs,
                MAX_SECS,
            ),
            (PaceSetting::ReadClock, input.read_clock_secs, MAX_SECS),
            (PaceSetting::FinishClock, input.finish_clock_secs, MAX_SECS),
            (PaceSetting::CallClock, input.call_clock_secs, MAX_SECS),
            (PaceSetting::StatementLimit, input.statement_secs, MAX_SECS),
            (
                PaceSetting::FinishStatementLimit,
                input.finish_statement_secs,
                MAX_SECS,
            ),
            (PaceSetting::LockWaitLimit, input.lock_wait_secs, MAX_SECS),
            (PaceSetting::IdleLimit, input.idle_secs, MAX_SECS),
            (PaceSetting::SendLimit, input.send_secs, MAX_SECS),
        ];
        for (setting, value, max) in ranges {
            if !(1..=max).contains(&value) {
                return Err(PaceError::OutOfRange {
                    setting,
                    min: 1,
                    max,
                });
            }
        }
        let secs = Duration::from_secs;
        let pace = Self {
            fill_window: input.fill_window,
            fill_windows: input.fill_windows,
            page: input.page,
            found_sleep: Duration::from_millis(input.found_sleep_ms),
            clean_sleep: secs(input.clean_sleep_secs),
            backoff_first: secs(input.backoff_first_secs),
            backoff_longest: secs(input.backoff_longest_secs),
            read_clock: secs(input.read_clock_secs),
            finish_clock: secs(input.finish_clock_secs),
            call_clock: secs(input.call_clock_secs),
            limits: DbLimits {
                statement: secs(input.statement_secs),
                finish_statement: secs(input.finish_statement_secs),
                lock_wait: secs(input.lock_wait_secs),
                idle: secs(input.idle_secs),
                send: secs(input.send_secs),
            },
        };
        let at_most = |setting, bound| PaceError::AboveBound { setting, bound };
        if pace.backoff_first > pace.backoff_longest {
            return Err(at_most(
                PaceSetting::BackoffFirst,
                PaceSetting::BackoffLongest,
            ));
        }
        if pace.limits.finish_statement > pace.limits.statement {
            return Err(at_most(
                PaceSetting::FinishStatementLimit,
                PaceSetting::StatementLimit,
            ));
        }
        if pace.limits.lock_wait >= pace.finish_clock {
            return Err(PaceError::NotBelowBound {
                setting: PaceSetting::LockWaitLimit,
                bound: PaceSetting::FinishClock,
            });
        }
        if pace.limits.statement > pace.call_clock {
            return Err(at_most(PaceSetting::StatementLimit, PaceSetting::CallClock));
        }
        if pace.limits.statement > pace.read_clock {
            return Err(at_most(PaceSetting::StatementLimit, PaceSetting::ReadClock));
        }
        let hold = pace.worst_lock_hold();
        if hold >= request {
            return Err(PaceError::LockHoldNotShorterThanRequest { hold, request });
        }
        Ok(pace)
    }

    /// The longest the task can hold the lock of a vault, the one place it is
    /// computed: `finish_clock` + `finish_statement` + the larger of `send` and
    /// `idle`.
    ///
    /// After the clock drops the finishing step, its statement may run to its
    /// limit; then a blocked send lasts up to `send`, or, when the send does
    /// not block, the transaction stays doing nothing up to `idle`, and the
    /// larger is added. It does not depend on the size of a session, which is
    /// read by the step without the lock. A batch of that vault waits this long
    /// at worst, and while it waits it holds a connection of the pool and its
    /// reservation of the memory of bodies (the doc of the store's lock says
    /// what that does to other vaults).
    pub fn worst_lock_hold(&self) -> Duration {
        self.finish_clock
            .saturating_add(self.limits.finish_statement)
            .saturating_add(self.limits.send.max(self.limits.idle))
    }

    /// What the store is given by [`Behind::open`].
    pub const fn store_settings(&self) -> StoreSettings {
        StoreSettings {
            limits: self.limits,
            page: self.page,
            fill_window: self.fill_window,
        }
    }

    /// The arrival numbers of one window of fill.
    pub const fn fill_window(&self) -> u64 {
        self.fill_window
    }

    /// The windows of fill of one pass.
    pub const fn fill_windows(&self) -> u64 {
        self.fill_windows
    }

    /// The rows of a page of entries and of a session.
    pub const fn page(&self) -> u64 {
        self.page
    }

    /// The sleep after a pass that found something behind.
    pub const fn found_sleep(&self) -> Duration {
        self.found_sleep
    }

    /// The sleep after a pass that found nothing behind.
    pub const fn clean_sleep(&self) -> Duration {
        self.clean_sleep
    }

    /// The first backoff after a failed step.
    pub const fn backoff_first(&self) -> Duration {
        self.backoff_first
    }

    /// The longest backoff.
    pub const fn backoff_longest(&self) -> Duration {
        self.backoff_longest
    }

    /// The clock of a call of [`Behind::fold_read`].
    pub const fn read_clock(&self) -> Duration {
        self.read_clock
    }

    /// The clock of a call of [`Behind::fold_write`].
    pub const fn finish_clock(&self) -> Duration {
        self.finish_clock
    }

    /// The clock of every other call of the store.
    pub const fn call_clock(&self) -> Duration {
        self.call_clock
    }

    /// The database's limits.
    pub const fn limits(&self) -> DbLimits {
        self.limits
    }
}

/// Where an entry step goes on: the store's own position in its classes of
/// entries behind. The task starts from [`EntryCursor::START`] and passes back
/// the cursor the store returned; it does not read what the cursor holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryCursor {
    class: usize,
    after: i64,
}

impl EntryCursor {
    /// The start of the first class.
    pub const START: EntryCursor = EntryCursor { class: 0, after: 0 };

    /// The cursor of the store's class at `class`, after the arrival number
    /// `after`. Made by the store.
    pub const fn new(class: usize, after: i64) -> Self {
        Self { class, after }
    }

    /// The store's class.
    pub const fn class(&self) -> usize {
        self.class
    }

    /// The last arrival number read in the class.
    pub const fn after(&self) -> i64 {
        self.after
    }
}

/// Where the entry steps go on after a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Go on from this cursor.
    At(EntryCursor),
    /// No class has more behind for this pass.
    End,
}

/// What one entry step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entries {
    /// The rows behind it read: what it found, not what the guard let it
    /// write.
    pub found: u64,
    /// Where the next step goes on.
    pub next: Next,
}

/// Where fill goes on after a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillNext {
    /// The next window starts after this arrival number.
    At(i64),
    /// The window passed the highest arrival number: the next starts from the
    /// beginning.
    Wrapped,
}

/// What one window of fill did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filled {
    /// The derived rows without rules it placed.
    pub placed: u64,
    /// Where the next window starts.
    pub next: FillNext,
}

/// A session behind, as the list of sessions names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKey {
    /// The vault of the session.
    pub vault: VaultId,
    /// Its harness.
    pub source: Source,
    /// Its session text.
    pub session: SessionId,
}

/// The store's operations the task brings the derived tags in line with. Each
/// is one step; the task calls them one after another, on the connection
/// [`Behind::open`] gave, under its clock.
///
/// Which rows are behind, how they are found and how they are written with a
/// guard are the store's; so are the order of the classes of entries, where a
/// window of fill ends, and whether a session is written or left.
pub trait Behind: Send + Sync {
    /// The task's connection and the [`StoreSettings`] it was opened with. The
    /// task does not look into it; dropping it closes its socket.
    type Conn: Send;
    /// A session folded by [`Behind::fold_read`], which the task hands to
    /// [`Behind::fold_write`] without looking into it.
    type Folded: Send;

    /// Takes one connection for the task, its own alone, with the values the
    /// store reads in every operation.
    fn open(
        &self,
        settings: StoreSettings,
    ) -> impl Future<Output = Result<Self::Conn, StoreError>> + Send;

    /// Says goodbye on the connection and closes it: the usual way, before a
    /// long sleep.
    fn close(&self, conn: Self::Conn) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// For the entries whose arrival number is above `after` and at most
    /// `after` and the window, places a derived row without rules for each
    /// that has none.
    fn fill(
        &self,
        conn: &mut Self::Conn,
        after: i64,
    ) -> impl Future<Output = Result<Filled, StoreError>> + Send;

    /// Reads at most a page of rows behind at `cursor`, derives them once the
    /// reading transaction is closed, and writes them with the guard.
    fn entries(
        &self,
        conn: &mut Self::Conn,
        cursor: EntryCursor,
    ) -> impl Future<Output = Result<Entries, StoreError>> + Send;

    /// The sessions behind, once.
    fn sessions(
        &self,
        conn: &mut Self::Conn,
    ) -> impl Future<Output = Result<Vec<SessionKey>, StoreError>> + Send;

    /// Folds a session from one snapshot, page by page, without the lock of its
    /// vault.
    fn fold_read(
        &self,
        conn: &mut Self::Conn,
        key: &SessionKey,
    ) -> impl Future<Output = Result<Self::Folded, StoreError>> + Send;

    /// Takes the lock of the session's vault, folds in what came after the
    /// snapshot of `folded`, and writes the session when its version may be
    /// written, or leaves it.
    fn fold_write(
        &self,
        conn: &mut Self::Conn,
        key: &SessionKey,
        folded: Self::Folded,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// How a call of the store ended, within the task.
enum Call<T> {
    /// It returned its value in time.
    Done(T),
    /// It returned an error.
    Failed(StoreError),
    /// Its clock ran out, and it was dropped.
    Expired,
}

/// Whether a pass found something behind, which decides how the task sleeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    Found,
    Clean,
}

/// Where a step of the task was, for the log of a failure.
#[derive(Debug, Clone)]
enum Position {
    Open,
    Fill { after: i64 },
    Entries { cursor: EntryCursor },
    Sessions,
    Read { key: SessionKey },
    Finish { key: SessionKey },
}

impl Position {
    /// The kind of the step.
    fn step(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Fill { .. } => "fill",
            Self::Entries { .. } => "entries",
            Self::Sessions => "sessions",
            Self::Read { .. } => "read a session",
            Self::Finish { .. } => "finish a session",
        }
    }
}

/// The position alone, as the log of a failure names it: an arrival number, a
/// cursor, or a vault and a session; never the text of an entry.
impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open | Self::Sessions => f.write_str("-"),
            Self::Fill { after } => write!(f, "after {after}"),
            Self::Entries { cursor } => {
                write!(f, "class {} after {}", cursor.class(), cursor.after())
            }
            Self::Read { key } | Self::Finish { key } => write!(
                f,
                "vault {} source {} session {}",
                key.vault,
                key.source.as_str(),
                key.session.as_str()
            ),
        }
    }
}

/// How a step failed: the two ways a call does not end in time with its value.
enum FailureKind {
    /// The call returned an error.
    Failed(StoreError),
    /// The call's clock ran out, and it was dropped.
    Expired,
}

/// A failed step: where it was, and how it failed.
struct Failure {
    position: Position,
    kind: FailureKind,
}

impl Failure {
    /// What happened, for the log: the error with its sources, or the clock.
    fn reason(&self) -> String {
        match &self.kind {
            FailureKind::Failed(error) => {
                let mut reason = error.to_string();
                let mut source = std::error::Error::source(error);
                while let Some(cause) = source {
                    reason.push_str(": ");
                    reason.push_str(&cause.to_string());
                    source = cause.source();
                }
                reason
            }
            FailureKind::Expired => "its clock ran out".to_owned(),
        }
    }
}

/// The value of a call, or the failure at `position`, of the kind the call
/// ended with.
fn settle<T>(call: Call<T>, position: Position) -> Result<T, Failure> {
    match call {
        Call::Done(value) => Ok(value),
        Call::Failed(error) => Err(Failure {
            position,
            kind: FailureKind::Failed(error),
        }),
        Call::Expired => Err(Failure {
            position,
            kind: FailureKind::Expired,
        }),
    }
}

/// Resolves when the signal to stop is given, or when its sender is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    while !*stop.borrow_and_update() {
        if stop.changed().await.is_err() {
            return;
        }
    }
}

/// Runs one call of the store under `clock`, or `None` when the signal to stop
/// comes first; the call is dropped either way it does not finish.
async fn call<T>(
    stop: &mut watch::Receiver<bool>,
    clock: Duration,
    work: impl Future<Output = Result<T, StoreError>>,
) -> Option<Call<T>> {
    tokio::select! {
        biased;
        () = stopped(stop) => None,
        outcome = timeout(clock, work) => Some(match outcome {
            Ok(Ok(value)) => Call::Done(value),
            Ok(Err(error)) => Call::Failed(error),
            Err(_) => Call::Expired,
        }),
    }
}

/// The state of the task between its steps.
struct Worker<'s, B: Behind> {
    store: &'s B,
    pace: Pace,
    stop: watch::Receiver<bool>,
    conn: Option<B::Conn>,
    backoff: Duration,
    /// The position of fill, kept across passes.
    fill_after: i64,
    /// Where the derived tags stand: the one value this task decides and no
    /// other code writes.
    standing: watch::Sender<TagsStanding>,
    /// Whether the store has answered [`FillNext::Wrapped`] since the task
    /// began.
    wrapped: bool,
    /// Whether a pass has ended after the store answered
    /// [`FillNext::Wrapped`]: the task has been through everything since it
    /// began. It does not go back.
    through: bool,
}

impl<B: Behind> Worker<'_, B> {
    /// Says where the derived tags stand, waking a reader only when the value
    /// changes.
    fn say(&self, standing: TagsStanding) {
        self.standing.send_if_modified(|now| {
            if *now == standing {
                false
            } else {
                *now = standing;
                true
            }
        });
    }

    /// A step found something behind: once the task is through everything,
    /// that is said at once, not at the end of the pass.
    fn found_behind(&self) {
        if self.through {
            self.say(TagsStanding::Changing);
        }
    }

    /// Takes the task's connection for one try of a step, opening one when the
    /// task has none: the try puts it back when its step passes, and a failed
    /// try drops it. A failed open is the failure of the try, as it happened.
    async fn take_conn(&mut self) -> Option<Result<B::Conn, Failure>> {
        if let Some(conn) = self.conn.take() {
            return Some(Ok(conn));
        }
        let store = self.store;
        let started = Instant::now();
        let opened = call(
            &mut self.stop,
            self.pace.call_clock,
            store.open(self.pace.store_settings()),
        )
        .await?;
        let conn = settle(opened, Position::Open);
        if conn.is_ok() {
            tracing::debug!(step = "open", took = ?started.elapsed(), "a step of the task passed");
        }
        Some(conn)
    }

    /// One try of a window of fill.
    async fn try_fill(&mut self, after: i64) -> Option<Result<Filled, Failure>> {
        let mut conn = match self.take_conn().await? {
            Ok(conn) => conn,
            Err(failure) => return Some(Err(failure)),
        };
        let store = self.store;
        let started = Instant::now();
        let outcome = call(
            &mut self.stop,
            self.pace.call_clock,
            store.fill(&mut conn, after),
        )
        .await?;
        let filled = match settle(outcome, Position::Fill { after }) {
            Ok(filled) => filled,
            Err(failure) => return Some(Err(failure)),
        };
        self.conn = Some(conn);
        tracing::debug!(
            step = "fill",
            after,
            placed = filled.placed,
            next = ?filled.next,
            took = ?started.elapsed(),
            "a step of the task passed"
        );
        Some(Ok(filled))
    }

    /// One try of a page of entries.
    async fn try_entries(&mut self, cursor: EntryCursor) -> Option<Result<Entries, Failure>> {
        let mut conn = match self.take_conn().await? {
            Ok(conn) => conn,
            Err(failure) => return Some(Err(failure)),
        };
        let store = self.store;
        let started = Instant::now();
        let outcome = call(
            &mut self.stop,
            self.pace.call_clock,
            store.entries(&mut conn, cursor),
        )
        .await?;
        let entries = match settle(outcome, Position::Entries { cursor }) {
            Ok(entries) => entries,
            Err(failure) => return Some(Err(failure)),
        };
        self.conn = Some(conn);
        tracing::debug!(
            step = "entries",
            cursor = ?cursor,
            found = entries.found,
            next = ?entries.next,
            took = ?started.elapsed(),
            "a step of the task passed"
        );
        Some(Ok(entries))
    }

    /// One try of the list of sessions.
    async fn try_sessions(&mut self) -> Option<Result<Vec<SessionKey>, Failure>> {
        let mut conn = match self.take_conn().await? {
            Ok(conn) => conn,
            Err(failure) => return Some(Err(failure)),
        };
        let store = self.store;
        let started = Instant::now();
        let outcome = call(
            &mut self.stop,
            self.pace.call_clock,
            store.sessions(&mut conn),
        )
        .await?;
        let sessions = match settle(outcome, Position::Sessions) {
            Ok(sessions) => sessions,
            Err(failure) => return Some(Err(failure)),
        };
        self.conn = Some(conn);
        tracing::debug!(
            step = "sessions",
            sessions = sessions.len(),
            took = ?started.elapsed(),
            "a step of the task passed"
        );
        Some(Ok(sessions))
    }

    /// One try of a session: its read, then its finish, one unit. The folded
    /// value of a read lives only within the try.
    async fn try_session(&mut self, key: &SessionKey) -> Option<Result<(), Failure>> {
        let mut conn = match self.take_conn().await? {
            Ok(conn) => conn,
            Err(failure) => return Some(Err(failure)),
        };
        let store = self.store;
        let started = Instant::now();
        let read = call(
            &mut self.stop,
            self.pace.read_clock,
            store.fold_read(&mut conn, key),
        )
        .await?;
        let folded = match settle(read, Position::Read { key: key.clone() }) {
            Ok(folded) => folded,
            Err(failure) => return Some(Err(failure)),
        };
        tracing::debug!(
            step = "read a session",
            vault = %key.vault,
            source = key.source.as_str(),
            session = key.session.as_str(),
            took = ?started.elapsed(),
            "a step of the task passed"
        );
        let started = Instant::now();
        let finish = call(
            &mut self.stop,
            self.pace.finish_clock,
            store.fold_write(&mut conn, key, folded),
        )
        .await?;
        if let Err(failure) = settle(finish, Position::Finish { key: key.clone() }) {
            return Some(Err(failure));
        }
        self.conn = Some(conn);
        tracing::debug!(
            step = "finish a session",
            vault = %key.vault,
            source = key.source.as_str(),
            session = key.session.as_str(),
            took = ?started.elapsed(),
            "a step of the task passed"
        );
        Some(Ok(()))
    }

    /// A unit passed: the backoff goes back to its first value.
    fn passed(&mut self) {
        self.backoff = self.pace.backoff_first;
    }

    /// The one rule of failure: drop the connection, log, and back off; `None`
    /// when the signal to stop comes during the backoff.
    async fn failed(&mut self, failure: Failure) -> Option<()> {
        self.conn = None;
        let wait = self.backoff;
        let reason = failure.reason();
        let step = failure.position.step();
        if wait >= self.pace.backoff_longest {
            tracing::error!(
                step,
                position = %failure.position,
                %reason,
                backoff = ?wait,
                "the task is stuck at the same step: it failed again with its backoff at its longest"
            );
        } else {
            tracing::warn!(
                step,
                position = %failure.position,
                %reason,
                backoff = ?wait,
                "a step of the task failed: its connection is dropped and the step is tried again after the backoff"
            );
        }
        self.backoff = wait.saturating_mul(2).min(self.pace.backoff_longest);
        tokio::select! {
            biased;
            () = stopped(&mut self.stop) => None,
            () = sleep(wait) => Some(()),
        }
    }

    /// One pass, or `None` when the signal to stop came.
    async fn pass(&mut self) -> Option<Pass> {
        let started = Instant::now();
        let mut placed = 0_u64;
        for _ in 0..self.pace.fill_windows {
            let after = self.fill_after;
            let filled = loop {
                match self.try_fill(after).await? {
                    Ok(filled) => break filled,
                    Err(failure) => self.failed(failure).await?,
                }
            };
            self.passed();
            placed = placed.saturating_add(filled.placed);
            if filled.placed > 0 {
                self.found_behind();
            }
            match filled.next {
                FillNext::At(next) => self.fill_after = next,
                FillNext::Wrapped => {
                    self.fill_after = 0;
                    self.wrapped = true;
                    break;
                }
            }
        }
        let mut read = 0_u64;
        let mut cursor = EntryCursor::START;
        loop {
            let entries = loop {
                match self.try_entries(cursor).await? {
                    Ok(entries) => break entries,
                    Err(failure) => self.failed(failure).await?,
                }
            };
            self.passed();
            read = read.saturating_add(entries.found);
            if entries.found > 0 {
                self.found_behind();
            }
            match entries.next {
                Next::At(next) => cursor = next,
                Next::End => break,
            }
        }
        let sessions = loop {
            match self.try_sessions().await? {
                Ok(sessions) => break sessions,
                Err(failure) => self.failed(failure).await?,
            }
        };
        self.passed();
        if !sessions.is_empty() {
            self.found_behind();
        }
        for key in &sessions {
            loop {
                match self.try_session(key).await? {
                    Ok(()) => break,
                    Err(failure) => self.failed(failure).await?,
                }
            }
            self.passed();
        }
        let found = placed > 0 || read > 0 || !sessions.is_empty();
        // A pass that ended after the store answered `Wrapped` is the one that
        // makes the task through everything; it says what it found.
        self.through = self.through || self.wrapped;
        if self.through {
            self.say(if found {
                TagsStanding::Changing
            } else {
                TagsStanding::Current
            });
        }
        if found {
            tracing::info!(
                placed,
                entries = read,
                sessions = sessions.len(),
                took = ?started.elapsed(),
                "a pass of the task found derived tags behind and brought them in line"
            );
            Some(Pass::Found)
        } else {
            tracing::debug!(took = ?started.elapsed(), "a pass of the task found nothing behind");
            Some(Pass::Clean)
        }
    }

    /// Closes the connection before a long sleep, under the call clock. A close
    /// that fails or runs out drops the connection; nothing is tried again.
    async fn close(&mut self) -> Option<()> {
        let Some(conn) = self.conn.take() else {
            return Some(());
        };
        let store = self.store;
        match call(&mut self.stop, self.pace.call_clock, store.close(conn)).await? {
            Call::Done(()) => tracing::debug!(step = "close", "a step of the task passed"),
            Call::Failed(error) => tracing::warn!(
                step = "close",
                %error,
                "the task's connection did not close cleanly and was dropped"
            ),
            Call::Expired => tracing::warn!(
                step = "close",
                "the close of the task's connection ran out of its clock and it was dropped"
            ),
        }
        Some(())
    }

    /// Sleeps `length`, cut short by a notice when one is given; `None` when
    /// the signal to stop comes.
    async fn rest(&mut self, length: Duration, notice: Option<&Notify>) -> Option<()> {
        match notice {
            Some(notice) => tokio::select! {
                biased;
                () = stopped(&mut self.stop) => None,
                () = notice.notified() => Some(()),
                () = sleep(length) => Some(()),
            },
            None => tokio::select! {
                biased;
                () = stopped(&mut self.stop) => None,
                () = sleep(length) => Some(()),
            },
        }
    }
}

/// The task that brings the derived tags in line: passes over what is behind
/// in `store`, with the values of `pace`, until `stop` says to stop (or its
/// sender is gone). A notice on `notice` ends a long sleep.
///
/// `standing` is the sender of where the derived tags stand, made by `serve`
/// with [`TagsStanding::NotThrough`]; the task is its one writer (the module
/// doc gives the rules).
///
/// It returns only on the signal to stop; the module doc gives the flow, the
/// rule of failure and the log.
pub async fn run<B>(
    store: B,
    pace: Pace,
    notice: Arc<Notify>,
    stop: watch::Receiver<bool>,
    standing: watch::Sender<TagsStanding>,
) where
    B: Behind + 'static,
{
    let mut worker = Worker {
        store: &store,
        pace,
        stop,
        conn: None,
        backoff: pace.backoff_first,
        fill_after: 0,
        standing,
        wrapped: false,
        through: false,
    };
    loop {
        let Some(pass) = worker.pass().await else {
            return;
        };
        let rested = match pass {
            // Until the task has been through everything, a pass that found
            // nothing keeps its connection and takes the short sleep, so the
            // first round takes the time of its windows.
            Pass::Clean if worker.through => {
                if worker.close().await.is_none() {
                    return;
                }
                worker.rest(pace.clean_sleep, Some(notice.as_ref())).await
            }
            Pass::Found | Pass::Clean => worker.rest(pace.found_sleep, None).await,
        };
        if rested.is_none() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Mutex, MutexGuard};

    use tokio::task::JoinHandle;

    use super::*;

    fn request() -> Duration {
        Duration::from_secs(crate::http::DEFAULT_REQUEST_SECS)
    }

    fn pace() -> Pace {
        Pace::new(PaceInput::DEFAULT, request()).unwrap()
    }

    fn pace_of(change: impl FnOnce(&mut PaceInput)) -> Pace {
        let mut input = PaceInput::DEFAULT;
        change(&mut input);
        Pace::new(input, request()).unwrap()
    }

    fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn millis(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    // The fake store: it answers from a script, records each call with the time
    // of the paused clock, and fails or hangs where the script says.

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        Fail,
        Hang,
    }

    #[derive(Default)]
    struct Script {
        /// A window whose upper bound reaches this number wraps.
        highest: i64,
        /// The rows each call of fill placed, in order; none after.
        placed: VecDeque<u64>,
        /// The rows found by each page of entries of a pass.
        pages: Vec<u64>,
        /// The sessions of each list, in order; none after.
        lists: VecDeque<Vec<&'static str>>,
        /// A call's name, what it does, and how many more times.
        faults: Vec<(&'static str, Fault, u32)>,
        /// How long each fill takes.
        slow_fill: Option<Duration>,
    }

    struct State {
        start: Instant,
        script: Script,
        calls: Vec<(Duration, String)>,
        settings: Vec<StoreSettings>,
        conns: u32,
        folds: u64,
    }

    #[derive(Clone)]
    struct Fake(Arc<Mutex<State>>);

    impl Fake {
        fn new(script: Script) -> Self {
            Self(Arc::new(Mutex::new(State {
                start: Instant::now(),
                script,
                calls: Vec::new(),
                settings: Vec::new(),
                conns: 0,
                folds: 0,
            })))
        }

        fn lock(&self) -> MutexGuard<'_, State> {
            self.0.lock().unwrap()
        }

        fn record(&self, call: String) {
            let mut state = self.lock();
            let at = state.start.elapsed();
            state.calls.push((at, call));
        }

        /// Records a call and takes the fault the script has for it.
        fn enter(&self, name: &str, call: String) -> Option<Fault> {
            self.record(call);
            let mut state = self.lock();
            let fault = state
                .script
                .faults
                .iter_mut()
                .find(|(of, _, times)| *of == name && *times > 0)?;
            fault.2 -= 1;
            Some(fault.1)
        }

        fn change(&self, change: impl FnOnce(&mut Script)) {
            change(&mut self.lock().script);
        }

        fn calls(&self) -> Vec<String> {
            self.lock()
                .calls
                .iter()
                .map(|(_, call)| call.clone())
                .collect()
        }

        fn times(&self, call: &str) -> Vec<Duration> {
            self.lock()
                .calls
                .iter()
                .filter(|(_, of)| of == call)
                .map(|(at, _)| *at)
                .collect()
        }

        fn settings(&self) -> Vec<StoreSettings> {
            self.lock().settings.clone()
        }
    }

    async fn act(fault: Option<Fault>) -> Result<(), StoreError> {
        match fault {
            None => Ok(()),
            Some(Fault::Fail) => Err(StoreError::Backend("a fault of the fake store".into())),
            Some(Fault::Hang) => std::future::pending().await,
        }
    }

    struct FakeConn {
        id: u32,
        settings: StoreSettings,
        fake: Fake,
        closed: bool,
    }

    impl Drop for FakeConn {
        fn drop(&mut self) {
            if !self.closed {
                self.fake.record(format!("drop {}", self.id));
            }
        }
    }

    fn key(session: &str) -> SessionKey {
        SessionKey {
            vault: VaultId::from_array([1; VaultId::LEN]),
            source: Source::ClaudeCode,
            session: SessionId::new(session).unwrap(),
        }
    }

    impl Behind for Fake {
        type Conn = FakeConn;
        type Folded = u64;

        async fn open(&self, settings: StoreSettings) -> Result<FakeConn, StoreError> {
            act(self.enter("open", "open".to_owned())).await?;
            let id = {
                let mut state = self.lock();
                state.conns += 1;
                state.settings.push(settings);
                state.conns
            };
            Ok(FakeConn {
                id,
                settings,
                fake: self.clone(),
                closed: false,
            })
        }

        async fn close(&self, mut conn: FakeConn) -> Result<(), StoreError> {
            act(self.enter("close", "close".to_owned())).await?;
            conn.closed = true;
            Ok(())
        }

        async fn fill(&self, conn: &mut FakeConn, after: i64) -> Result<Filled, StoreError> {
            act(self.enter("fill", format!("fill {after}"))).await?;
            let slow = self.lock().script.slow_fill;
            if let Some(slow) = slow {
                sleep(slow).await;
            }
            let upper = after + i64::try_from(conn.settings.fill_window()).unwrap();
            let mut state = self.lock();
            let placed = state.script.placed.pop_front().unwrap_or(0);
            let next = if upper >= state.script.highest {
                FillNext::Wrapped
            } else {
                FillNext::At(upper)
            };
            Ok(Filled { placed, next })
        }

        async fn entries(
            &self,
            _conn: &mut FakeConn,
            cursor: EntryCursor,
        ) -> Result<Entries, StoreError> {
            act(self.enter("entries", format!("entries {}", cursor.after()))).await?;
            let pages = self.lock().script.pages.clone();
            let index = usize::try_from(cursor.after()).unwrap();
            let found = pages.get(index).copied().unwrap_or(0);
            let next = if index + 1 < pages.len() {
                Next::At(EntryCursor::new(0, cursor.after() + 1))
            } else {
                Next::End
            };
            Ok(Entries { found, next })
        }

        async fn sessions(&self, _conn: &mut FakeConn) -> Result<Vec<SessionKey>, StoreError> {
            act(self.enter("sessions", "sessions".to_owned())).await?;
            let list = self.lock().script.lists.pop_front().unwrap_or_default();
            Ok(list.into_iter().map(key).collect())
        }

        async fn fold_read(
            &self,
            _conn: &mut FakeConn,
            key: &SessionKey,
        ) -> Result<u64, StoreError> {
            act(self.enter("read", format!("read {}", key.session.as_str()))).await?;
            let mut state = self.lock();
            state.folds += 1;
            Ok(state.folds)
        }

        async fn fold_write(
            &self,
            _conn: &mut FakeConn,
            key: &SessionKey,
            folded: u64,
        ) -> Result<(), StoreError> {
            let call = format!("write {} {folded}", key.session.as_str());
            act(self.enter("write", call)).await
        }
    }

    struct Running {
        notice: Arc<Notify>,
        stop: watch::Sender<bool>,
        task: JoinHandle<()>,
        standing: watch::Receiver<TagsStanding>,
    }

    fn start(fake: &Fake, pace: Pace) -> Running {
        let (stop, receiver) = watch::channel(false);
        let (sender, standing) = watch::channel(TagsStanding::NotThrough);
        let notice = Arc::new(Notify::new());
        let task = tokio::spawn(run(
            fake.clone(),
            pace,
            Arc::clone(&notice),
            receiver,
            sender,
        ));
        Running {
            notice,
            stop,
            task,
            standing,
        }
    }

    impl Running {
        /// Where the tags stand now.
        fn standing(&self) -> TagsStanding {
            *self.standing.borrow()
        }

        /// Gives the signal to stop and checks that the task ends without the
        /// clock moving on.
        async fn stop(self) {
            self.stop.send_modify(|stopped| *stopped = true);
            let ended = timeout(millis(1), self.task).await;
            assert!(matches!(ended, Ok(Ok(()))), "the task ends at once");
        }
    }

    /// The calls of each pass, cut at each `open` of a pass that starts with
    /// one.
    fn passes(calls: &[String]) -> Vec<Vec<String>> {
        let mut passes: Vec<Vec<String>> = Vec::new();
        for call in calls {
            if call == "open" || passes.is_empty() {
                passes.push(Vec::new());
            }
            if let Some(pass) = passes.last_mut() {
                pass.push(call.clone());
            }
        }
        passes
    }

    fn gaps(times: &[Duration]) -> Vec<u64> {
        times
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).as_secs())
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_pass_goes_from_open_through_fill_entries_and_sessions_to_its_sleep() {
        let fake = Fake::new(Script {
            highest: i64::MAX,
            pages: vec![2, 1],
            lists: VecDeque::from([vec!["a", "b"]]),
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(millis(100)).await;
        assert_eq!(
            fake.calls(),
            [
                "open",
                "fill 0",
                "fill 20000",
                "fill 40000",
                "fill 60000",
                "entries 0",
                "entries 1",
                "sessions",
                "read a",
                "write a 1",
                "read b",
                "write b 2",
            ]
        );
        sleep(millis(200)).await;
        let calls = fake.calls();
        assert_eq!(calls[12], "fill 80000", "the next pass goes on with fill");
        assert!(
            !calls
                .iter()
                .any(|call| call == "close" || call.starts_with("drop"))
        );
        assert_eq!(
            fake.times("fill 80000"),
            [millis(200)],
            "after the short sleep"
        );
        assert_eq!(fake.times("open").len(), 1, "on the same connection");
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_finish_that_fails_reads_the_session_again_with_a_new_folded_value() {
        let fake = Fake::new(Script {
            lists: VecDeque::from([vec!["a"]]),
            faults: vec![("write", Fault::Fail, 1)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(2)).await;
        assert_eq!(
            fake.calls()[..10],
            [
                "open",
                "fill 0",
                "entries 0",
                "sessions",
                "read a",
                "write a 1",
                "drop 1",
                "open",
                "read a",
                "write a 2",
            ]
        );
        assert_eq!(fake.times("open"), [secs(0), secs(1)]);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_finishing_step_runs_under_the_shorter_clock() {
        let fake = Fake::new(Script {
            lists: VecDeque::from([vec!["a"]]),
            faults: vec![("write", Fault::Hang, 1)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(20)).await;
        // The finish clock (10 s), then the first backoff (1 s).
        assert_eq!(fake.times("drop 1"), [secs(DEFAULT_FINISH_CLOCK_SECS)]);
        assert_eq!(fake.times("open"), [secs(0), secs(11)]);
        assert_eq!(fake.times("write a 2"), [secs(11)]);
        running.stop().await;
    }

    /// The log lines of the task, captured.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Logs {
        /// Captures the log of this thread until the guard is dropped.
        fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
            let logs = Self::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer({
                    let logs = logs.clone();
                    move || logs.clone()
                })
                .with_ansi(false)
                .without_time()
                .with_max_level(tracing::Level::DEBUG)
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            (logs, guard)
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }

        fn lines_at(&self, level: &str) -> usize {
            self.text()
                .lines()
                .filter(|line| line.trim_start().starts_with(level))
                .count()
        }

        /// The lines at warn that name `step`.
        fn warnings_of(&self, step: &str) -> Vec<String> {
            self.text()
                .lines()
                .filter(|line| line.trim_start().starts_with("WARN"))
                .filter(|line| line.contains(&format!("step=\"{step}\"")))
                .map(str::to_owned)
                .collect()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_log_of_a_failure_says_what_happened_an_error_or_a_clock_that_ran_out() {
        let (logs, _guard) = Logs::capture();
        let fake = Fake::new(Script {
            faults: vec![("open", Fault::Fail, 1), ("entries", Fault::Hang, 1)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(70)).await;
        // A failed open is its error, with its source, and no clock.
        let opens = logs.warnings_of("open");
        assert_eq!(opens.len(), 1, "{opens:?}");
        assert!(
            opens[0].contains("the store backend failed: a fault of the fake store"),
            "{opens:?}"
        );
        assert!(!opens[0].contains("clock"), "{opens:?}");
        // A call cut by the clock is the clock, at its own step.
        let entries = logs.warnings_of("entries");
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].contains("its clock ran out"), "{entries:?}");
        // No other step failed: a step is not failed for want of a connection.
        assert_eq!(logs.lines_at("WARN"), 2, "{}", logs.text());
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_finish_that_keeps_failing_grows_the_backoff_though_its_read_passes() {
        let (logs, _guard) = Logs::capture();

        let fake = Fake::new(Script {
            lists: VecDeque::from([vec!["a"]]),
            faults: vec![("write", Fault::Fail, 5)],
            ..Script::default()
        });
        let running = start(&fake, pace_of(|input| input.backoff_longest_secs = 4));
        sleep(secs(10)).await;
        // Each read passes, and the backoff after each failed finish grows to
        // its longest: four failures by now, at 0, 1, 3 and 7 seconds.
        assert_eq!(gaps(&fake.times("read a")), [1, 2, 4]);
        assert_eq!(logs.lines_at("WARN"), 2);
        assert_eq!(
            logs.lines_at("ERROR"),
            2,
            "a failure with the backoff at its longest"
        );
        // The fifth failure, then the finish passes; the next failure backs off
        // from the first value again.
        fake.change(|script| script.faults.push(("sessions", Fault::Fail, 1)));
        sleep(secs(12)).await;
        assert_eq!(gaps(&fake.times("read a")), [1, 2, 4, 4, 4]);
        assert_eq!(fake.times("write a 6"), [secs(15)]);
        assert_eq!(logs.lines_at("ERROR"), 3);
        // The next pass starts after the short sleep; its list fails, and the
        // connection is opened again one second later.
        let opens = fake.times("open");
        assert_eq!(opens.last(), Some(&millis(16_200)));
        assert_eq!(fake.times("sessions").last(), Some(&millis(16_200)));
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_step_drops_its_connection_backs_off_and_is_tried_again_at_its_position() {
        let fake = Fake::new(Script {
            highest: i64::MAX,
            faults: vec![("fill", Fault::Fail, 3)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(8)).await;
        assert_eq!(
            fake.calls()[..12],
            [
                "open",
                "fill 0",
                "drop 1",
                "open",
                "fill 0",
                "drop 2",
                "open",
                "fill 0",
                "drop 3",
                "open",
                "fill 0",
                "fill 20000",
            ],
            "nothing later is called before the step passes"
        );
        assert_eq!(fake.times("open"), [secs(0), secs(1), secs(3), secs(7)]);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_that_keeps_failing_only_backs_off_up_to_the_longest() {
        let fake = Fake::new(Script {
            faults: vec![("open", Fault::Fail, 12)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(1_500)).await;
        let calls = fake.calls();
        let opens = fake.times("open");
        assert_eq!(
            gaps(&opens)[..12],
            [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300]
        );
        assert!(
            calls[..12].iter().all(|call| call == "open"),
            "no other operation is called: {calls:?}"
        );
        assert_eq!(calls[13], "fill 0", "the thirteenth open passed");
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_store_that_does_not_answer_is_cut_by_the_clock_and_tried_again() {
        let fake = Fake::new(Script {
            faults: vec![("entries", Fault::Hang, 1)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(70)).await;
        assert_eq!(
            fake.calls()[..8],
            [
                "open",
                "fill 0",
                "entries 0",
                "drop 1",
                "open",
                "entries 0",
                "sessions",
                "close",
            ]
        );
        assert_eq!(fake.times("drop 1"), [secs(DEFAULT_CALL_CLOCK_SECS)]);
        assert_eq!(fake.times("open"), [secs(0), secs(61)]);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_pass_that_found_nothing_closes_and_takes_the_long_sleep() {
        let fake = Fake::new(Script::default());
        let running = start(&fake, pace());
        sleep(secs(301)).await;
        let calls = fake.calls();
        assert_eq!(
            calls[..6],
            ["open", "fill 0", "entries 0", "sessions", "close", "open"]
        );
        assert_eq!(fake.times("open"), [secs(0), secs(300)]);
        assert!(!calls.iter().any(|call| call.starts_with("drop")));
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_during_the_long_sleep_starts_the_next_pass_at_once() {
        let fake = Fake::new(Script::default());
        let running = start(&fake, pace());
        sleep(secs(10)).await;
        running.notice.notify_one();
        sleep(millis(1)).await;
        assert_eq!(fake.times("open"), [secs(0), secs(10)]);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_during_a_pass_is_not_lost() {
        let fake = Fake::new(Script {
            slow_fill: Some(secs(5)),
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(1)).await;
        running.notice.notify_one();
        sleep(secs(20)).await;
        // The pass found nothing, so it closed; the notice it was given ended
        // the long sleep at once, and the pass after it sleeps long.
        assert_eq!(fake.times("open"), [secs(0), secs(5)]);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_position_of_fill_goes_on_across_passes_and_back_to_zero_after_wrapped() {
        let fake = Fake::new(Script {
            highest: 45,
            ..Script::default()
        });
        let pace = pace_of(|input| {
            input.fill_window = 10;
            input.fill_windows = 2;
        });
        let running = start(&fake, pace);
        sleep(secs(1_000)).await;
        let fills: Vec<String> = fake
            .calls()
            .into_iter()
            .filter(|call| call.starts_with("fill"))
            .collect();
        assert_eq!(
            fills[..7],
            [
                "fill 0", "fill 10", // at most two windows
                "fill 20", "fill 30", // the next pass goes on
                "fill 40", // wrapped: the rest of the windows are not used
                "fill 0", "fill 10", // the pass after starts from zero
            ]
        );
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_pass_whose_fill_placed_a_row_found_something() {
        let fake = Fake::new(Script {
            // The third window of fill wraps, so the second pass is the one
            // after which the task is through everything.
            highest: 40,
            placed: VecDeque::from([0, 1]),
            ..Script::default()
        });
        let pace = pace_of(|input| {
            input.fill_window = 10;
            input.fill_windows = 2;
        });
        let running = start(&fake, pace);
        sleep(secs(1)).await;
        assert_eq!(
            fake.times("fill 20"),
            [millis(200)],
            "after the short sleep"
        );
        assert_eq!(
            fake.calls()[..10],
            [
                "open",
                "fill 0",
                "fill 10",
                "entries 0",
                "sessions", // placed a row: no close
                "fill 20",
                "fill 30",
                "entries 0",
                "sessions",
                "close", // placed none
            ]
        );
        running.stop().await;
    }

    /// A script whose third window of fill, of windows of ten, wraps, and whose
    /// passes take one window each.
    fn three_windows() -> (Script, Pace) {
        let script = Script {
            highest: 25,
            ..Script::default()
        };
        let pace = pace_of(|input| {
            input.fill_window = 10;
            input.fill_windows = 1;
        });
        (script, pace)
    }

    #[tokio::test(start_paused = true)]
    async fn the_standing_is_not_through_until_a_pass_has_ended_after_wrapped() {
        let (script, pace) = three_windows();
        let fake = Fake::new(Script {
            // The first pass finds a session; the two after find nothing.
            lists: VecDeque::from([vec!["a"]]),
            ..script
        });
        let running = start(&fake, pace);
        assert_eq!(running.standing(), TagsStanding::NotThrough, "at the start");
        sleep(millis(100)).await;
        assert_eq!(fake.times("fill 0").len(), 1);
        assert_eq!(
            running.standing(),
            TagsStanding::NotThrough,
            "the first pass found something, and the task is not through"
        );
        sleep(millis(200)).await;
        assert_eq!(fake.times("fill 10"), [millis(200)]);
        assert_eq!(
            running.standing(),
            TagsStanding::NotThrough,
            "a pass that found nothing is not enough before the store wrapped"
        );
        sleep(millis(200)).await;
        assert_eq!(fake.times("fill 20"), [millis(400)], "the store wrapped");
        assert_eq!(running.standing(), TagsStanding::Current);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_pass_that_makes_the_task_through_ends_by_what_it_found() {
        let found = Fake::new(Script {
            lists: VecDeque::from([vec!["a"]]),
            ..Script::default()
        });
        let running = start(&found, pace());
        sleep(millis(100)).await;
        assert_eq!(found.times("fill 0").len(), 1, "one pass");
        assert_eq!(running.standing(), TagsStanding::Changing);
        sleep(millis(300)).await;
        assert_eq!(
            running.standing(),
            TagsStanding::Current,
            "the pass after found nothing"
        );
        running.stop().await;

        let clean = Fake::new(Script::default());
        let running = start(&clean, pace());
        sleep(millis(100)).await;
        assert_eq!(running.standing(), TagsStanding::Current);
        running.stop().await;
    }

    /// The standing while a second pass of a task that is through everything
    /// is stopped at a call that never answers, after `find` made the pass
    /// find something before it.
    async fn standing_in_a_pass_stopped_after_it_found(
        find: impl FnOnce(&mut Script),
    ) -> TagsStanding {
        let fake = Fake::new(Script::default());
        let running = start(&fake, pace());
        sleep(secs(1)).await;
        assert_eq!(running.standing(), TagsStanding::Current);
        fake.change(find);
        // The first pass closed, and the long sleep ends at 300 s.
        sleep(secs(301)).await;
        assert_eq!(fake.times("open").len(), 2, "the second pass began");
        let standing = running.standing();
        running.stop().await;
        standing
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_that_finds_something_says_changing_before_its_pass_ends() {
        // A fill that placed a row.
        let placed = standing_in_a_pass_stopped_after_it_found(|script| {
            script.placed.push_back(1);
            script.faults.push(("entries", Fault::Hang, 1));
        })
        .await;
        assert_eq!(placed, TagsStanding::Changing);
        // A page of entries that read one.
        let read = standing_in_a_pass_stopped_after_it_found(|script| {
            script.pages = vec![1];
            script.faults.push(("sessions", Fault::Hang, 1));
        })
        .await;
        assert_eq!(read, TagsStanding::Changing);
        // A list of sessions that is not empty.
        let listed = standing_in_a_pass_stopped_after_it_found(|script| {
            script.lists.push_back(vec!["a"]);
            script.faults.push(("read", Fault::Hang, 1));
        })
        .await;
        assert_eq!(listed, TagsStanding::Changing);
        // A step that found nothing says nothing.
        let nothing = standing_in_a_pass_stopped_after_it_found(|script| {
            script.faults.push(("sessions", Fault::Hang, 1));
        })
        .await;
        assert_eq!(nothing, TagsStanding::Current);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pass_that_found_nothing_says_current_again_after_changing() {
        let fake = Fake::new(Script {
            lists: VecDeque::from([vec![], vec!["a"]]),
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(1)).await;
        assert_eq!(running.standing(), TagsStanding::Current);
        // The second pass, at 300 s, finds a session; the third, 200 ms after
        // it, finds nothing.
        sleep(secs(299) + millis(100)).await;
        assert_eq!(running.standing(), TagsStanding::Changing);
        sleep(millis(300)).await;
        assert_eq!(running.standing(), TagsStanding::Current);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_that_fails_and_its_backoff_leave_the_standing_as_it_was() {
        // Before the task is through: the fill fails three times, 1, 2 and 4
        // seconds of backoff, and the standing stays.
        let fake = Fake::new(Script {
            faults: vec![("fill", Fault::Fail, 3)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(2)).await;
        assert_eq!(fake.times("fill 0").len(), 2, "in the second backoff");
        assert_eq!(running.standing(), TagsStanding::NotThrough);
        sleep(secs(2)).await;
        assert_eq!(running.standing(), TagsStanding::NotThrough, "the third");
        sleep(secs(4)).await;
        assert_eq!(fake.times("sessions").len(), 1, "the pass went on");
        assert_eq!(running.standing(), TagsStanding::Current);
        running.stop().await;

        // Through, with nothing found: a failing step leaves `Current`.
        let fake = Fake::new(Script::default());
        let running = start(&fake, pace());
        sleep(secs(1)).await;
        fake.change(|script| script.faults.push(("fill", Fault::Fail, 100)));
        sleep(secs(305)).await;
        assert!(fake.times("open").len() >= 2, "the second pass began");
        assert!(fake.times("fill 0").len() >= 2, "and its fill failed");
        assert_eq!(running.standing(), TagsStanding::Current);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_stuck_after_it_found_something_says_changing() {
        let fake = Fake::new(Script::default());
        let running = start(&fake, pace());
        sleep(secs(1)).await;
        fake.change(|script| {
            script.lists.push_back(vec!["a"]);
            script.faults.push(("write", Fault::Fail, 100));
        });
        sleep(secs(400)).await;
        let writes = fake
            .calls()
            .iter()
            .filter(|call| call.starts_with("write a"))
            .count();
        assert!(writes >= 3, "the finish is tried again: {writes}");
        assert_eq!(running.standing(), TagsStanding::Changing);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn until_through_a_clean_pass_keeps_its_connection_and_takes_the_short_sleep() {
        let (script, pace) = three_windows();
        let fake = Fake::new(script);
        let running = start(&fake, pace);
        sleep(secs(1)).await;
        assert_eq!(fake.times("fill 10"), [millis(200)]);
        assert_eq!(fake.times("fill 20"), [millis(400)]);
        assert_eq!(
            fake.calls()[..10],
            [
                "open",
                "fill 0",
                "entries 0",
                "sessions", // nothing found, not through: no close
                "fill 10",
                "entries 0",
                "sessions",
                "fill 20", // wrapped
                "entries 0",
                "sessions",
            ],
            "the kinds and the number of the calls of a pass are the same"
        );
        assert_eq!(
            fake.calls()[10],
            "close",
            "through: the pass that found nothing closes"
        );
        // And takes the long sleep: the next pass opens 300 s after the third.
        sleep(secs(301)).await;
        assert_eq!(fake.times("open"), [secs(0), millis(300_400)]);
        let dropped = fake
            .calls()
            .iter()
            .filter(|call| call.starts_with("drop"))
            .count();
        assert_eq!(dropped, 0);
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_signal_to_stop_ends_the_task_in_a_call() {
        let fake = Fake::new(Script {
            faults: vec![("entries", Fault::Hang, 1)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(1)).await;
        running.stop().await;
        assert_eq!(fake.calls().last().map(String::as_str), Some("drop 1"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_signal_to_stop_ends_the_task_in_a_backoff() {
        let fake = Fake::new(Script {
            faults: vec![("open", Fault::Fail, 100)],
            ..Script::default()
        });
        let running = start(&fake, pace());
        sleep(secs(2)).await;
        running.stop().await;
        assert_eq!(fake.calls(), ["open", "open"]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_signal_to_stop_ends_the_task_in_a_sleep() {
        let fake = Fake::new(Script::default());
        let running = start(&fake, pace());
        sleep(secs(10)).await;
        running.stop().await;
        assert_eq!(fake.times("open"), [secs(0)]);
    }

    #[tokio::test(start_paused = true)]
    async fn passes_with_nothing_behind_keep_the_kind_and_number_of_their_calls() {
        let fake = Fake::new(Script::default());
        let running = start(&fake, pace());
        sleep(secs(300 * 6 + 1)).await;
        let passes = passes(&fake.calls());
        assert!(passes.len() >= 6, "{passes:?}");
        for pass in &passes {
            assert_eq!(pass, &["open", "fill 0", "entries 0", "sessions", "close"]);
        }
        running.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_loop_and_the_store_settings_use_the_values_of_the_pace_alone() {
        let fake = Fake::new(Script {
            // The last window of the second pass wraps: after that pass the
            // task is through everything.
            highest: 42,
            placed: VecDeque::from([1]),
            faults: vec![("entries", Fault::Hang, 1)],
            ..Script::default()
        });
        let pace = pace_of(|input| {
            input.fill_window = 7;
            input.fill_windows = 3;
            input.page = 9;
            input.found_sleep_ms = 50;
            input.clean_sleep_secs = 20;
            input.call_clock_secs = 30;
            input.backoff_first_secs = 2;
        });
        let running = start(&fake, pace);
        sleep(secs(60)).await;
        let settings = fake.settings();
        assert_eq!(settings[0], pace.store_settings());
        assert_eq!((settings[0].page(), settings[0].fill_window()), (9, 7));
        assert_eq!(settings[0].limits(), pace.limits());
        let fills: Vec<String> = fake
            .calls()
            .into_iter()
            .filter(|call| call.starts_with("fill"))
            .collect();
        assert_eq!(
            fills[..6],
            [
                "fill 0", "fill 7", "fill 14", "fill 21", "fill 28", "fill 35"
            ]
        );
        // The call clock (30 s) cut the entry step, the first backoff (2 s)
        // followed; the pass had placed a row, so the short sleep (50 ms), and
        // the next found nothing, so the long sleep (20 s).
        assert_eq!(fake.times("drop 1"), [secs(30)]);
        assert_eq!(fake.times("open"), [secs(0), secs(32), millis(52_050)]);
        running.stop().await;
    }

    #[test]
    fn the_defaults_pass_and_hold_the_lock_at_most_35_seconds() {
        let pace = pace();
        assert_eq!(pace.worst_lock_hold(), secs(35));
        assert_eq!(pace.fill_window(), DEFAULT_FILL_WINDOW);
        assert_eq!(pace.fill_windows(), DEFAULT_FILL_WINDOWS);
        assert_eq!(pace.page(), DEFAULT_PAGE);
        assert_eq!(pace.found_sleep(), millis(DEFAULT_FOUND_SLEEP_MS));
        assert_eq!(pace.clean_sleep(), secs(DEFAULT_CLEAN_SLEEP_SECS));
        assert_eq!(pace.backoff_first(), secs(DEFAULT_BACKOFF_FIRST_SECS));
        assert_eq!(pace.backoff_longest(), secs(DEFAULT_BACKOFF_LONGEST_SECS));
        assert_eq!(pace.read_clock(), secs(DEFAULT_READ_CLOCK_SECS));
        assert_eq!(pace.finish_clock(), secs(DEFAULT_FINISH_CLOCK_SECS));
        assert_eq!(pace.call_clock(), secs(DEFAULT_CALL_CLOCK_SECS));
        let limits = pace.limits();
        assert_eq!(limits.statement(), secs(DEFAULT_STATEMENT_SECS));
        assert_eq!(
            limits.finish_statement(),
            secs(DEFAULT_FINISH_STATEMENT_SECS)
        );
        assert_eq!(limits.lock_wait(), secs(DEFAULT_LOCK_WAIT_SECS));
        assert_eq!(limits.idle(), secs(DEFAULT_IDLE_SECS));
        assert_eq!(limits.send(), secs(DEFAULT_SEND_SECS));
        assert_eq!(PaceInput::default(), PaceInput::DEFAULT);
        // With `idle` larger than `send`, the hold adds `idle`.
        let idle = pace_of(|input| input.idle_secs = 20);
        assert_eq!(idle.worst_lock_hold(), secs(10 + 10 + 20));
    }

    fn refused(change: impl FnOnce(&mut PaceInput)) -> PaceError {
        let mut input = PaceInput::DEFAULT;
        change(&mut input);
        Pace::new(input, request()).unwrap_err()
    }

    #[test]
    fn a_value_out_of_its_range_is_refused_naming_it() {
        type Set = fn(&mut PaceInput, u64);
        let settings: [(PaceSetting, Set, u64); 15] = [
            (
                PaceSetting::FillWindow,
                |i, v| i.fill_window = v,
                MAX_FILL_WINDOW,
            ),
            (
                PaceSetting::FillWindows,
                |i, v| i.fill_windows = v,
                MAX_FILL_WINDOWS,
            ),
            (PaceSetting::Page, |i, v| i.page = v, MAX_PAGE),
            (
                PaceSetting::FoundSleep,
                |i, v| i.found_sleep_ms = v,
                3_600_000,
            ),
            (PaceSetting::CleanSleep, |i, v| i.clean_sleep_secs = v, 3600),
            (
                PaceSetting::BackoffFirst,
                |i, v| i.backoff_first_secs = v,
                3600,
            ),
            (
                PaceSetting::BackoffLongest,
                |i, v| i.backoff_longest_secs = v,
                3600,
            ),
            (PaceSetting::ReadClock, |i, v| i.read_clock_secs = v, 3600),
            (
                PaceSetting::FinishClock,
                |i, v| i.finish_clock_secs = v,
                3600,
            ),
            (PaceSetting::CallClock, |i, v| i.call_clock_secs = v, 3600),
            (
                PaceSetting::StatementLimit,
                |i, v| i.statement_secs = v,
                3600,
            ),
            (
                PaceSetting::FinishStatementLimit,
                |i, v| i.finish_statement_secs = v,
                3600,
            ),
            (
                PaceSetting::LockWaitLimit,
                |i, v| i.lock_wait_secs = v,
                3600,
            ),
            (PaceSetting::IdleLimit, |i, v| i.idle_secs = v, 3600),
            (PaceSetting::SendLimit, |i, v| i.send_secs = v, 3600),
        ];
        for (setting, set, max) in settings {
            for value in [0, max + 1] {
                let error = refused(|input| set(input, value));
                assert_eq!(
                    error,
                    PaceError::OutOfRange {
                        setting,
                        min: 1,
                        max
                    },
                    "{setting} = {value}"
                );
                assert!(error.to_string().contains(&setting.to_string()), "{error}");
            }
        }
    }

    #[test]
    fn values_that_do_not_hold_together_are_refused_naming_them() {
        assert_eq!(
            refused(|input| input.backoff_first_secs = 301),
            PaceError::AboveBound {
                setting: PaceSetting::BackoffFirst,
                bound: PaceSetting::BackoffLongest
            }
        );
        assert_eq!(
            refused(|input| input.finish_statement_secs = 31),
            PaceError::AboveBound {
                setting: PaceSetting::FinishStatementLimit,
                bound: PaceSetting::StatementLimit
            }
        );
        assert_eq!(
            refused(|input| input.lock_wait_secs = 10),
            PaceError::NotBelowBound {
                setting: PaceSetting::LockWaitLimit,
                bound: PaceSetting::FinishClock
            }
        );
        assert_eq!(
            refused(|input| input.statement_secs = 61),
            PaceError::AboveBound {
                setting: PaceSetting::StatementLimit,
                bound: PaceSetting::CallClock
            }
        );
        assert_eq!(
            refused(|input| input.read_clock_secs = 20),
            PaceError::AboveBound {
                setting: PaceSetting::StatementLimit,
                bound: PaceSetting::ReadClock
            }
        );
        // The longest hold of the lock, 35 s by default, against the time of a
        // request.
        assert_eq!(
            Pace::new(PaceInput::DEFAULT, secs(35)),
            Err(PaceError::LockHoldNotShorterThanRequest {
                hold: secs(35),
                request: secs(35)
            })
        );
        assert!(Pace::new(PaceInput::DEFAULT, secs(36)).is_ok());
        let error = Pace::new(PaceInput::DEFAULT, secs(35)).unwrap_err();
        assert!(error.to_string().contains("request timeout"), "{error}");
    }
}
