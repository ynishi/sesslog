//! Audit events: what the service records of failed authentications, refused
//! scopes and key changes, the port that records and reads them, and the rule
//! that bounds how many a flood can add.
//!
//! The events are rows of one append-only table, `audit_events`, made by the
//! migration `0003_create_audit_events.sql`. This module is the port
//! ([`AuditLog`]), the event values ([`AuditEvent`]), the names of the table's
//! columns as Rust enums, and the coalescing rule ([`window_of`],
//! [`FailureGate`]); its child `pg` is the PostgreSQL adapter, which owns the
//! table.
//!
//! **The direction of dependency.** `audit` depends on [`auth`](crate::auth)
//! and [`keys`](crate::keys), and `keys` names nothing of `audit`: the key port
//! says who acts ([`Reach::issuer`]) and `audit` derives the actor from it. The
//! adapters depend on both: the key store's adapter writes the event of a key
//! change through the one function of `audit::pg` that inserts an event.
//!
//! # What is recorded
//!
//! | Kind | Outcome | Vault | Actor | Target key | Scope | Granted scopes | Coalesced |
//! |---|---|---|---|---|---|---|---|
//! | `authentication` | `unknown_key` | none | `unidentified` | none | the route's | none | yes |
//! | `authentication` | `revoked_key`, `expired_key` | the key's | `key` (the presented key) | none | the route's | none | yes |
//! | `authorization` | `missing_scope` | the key's | `key` (the presented key) | none | the missing one | none | yes |
//! | `key_issue` | `issued` | the reach's | `key` (the admin key) or `command` | the new key | none | the new key's | no |
//! | `key_revoke` | `revoked`, `already_revoked` | the reach's, or the key's under the deployment reach | `key` (the admin key) or `command` | the revoked key | none | none | no |
//!
//! The vault of a key event is the reach's when the reach is one vault, so a
//! store cannot record another one; only under the deployment reach, which has
//! none, is it the vault of the row that was found.
//!
//! **Not events:** a request with no `Authorization` header, with another
//! scheme or with a token text that does not parse (no key exists yet, and they
//! are the noise of scanners; the log line of the request stays), a revoke that
//! finds no key, an issue refused before its insert, a batch whose stream names
//! another vault, a read of the events, and every request that succeeds.
//!
//! **Never in an event:** a token or any part of it, the prefix of a presented
//! token, its hash, a header, the route or URI, a query or path value, a body, a
//! client address, a user agent, the label of a key.
//!
//! The time of an event is the service's clock, a [`Timestamp`] of the domain.
//!
//! # The flood bound
//!
//! A failure is coalesced to **the first of each kind, outcome, vault, key and
//! scope in each minute** of the service's clock ([`FAILURE_WINDOW_MICROS`]).
//! Two things enforce it, and only the second is the bound:
//!
//! 1. [`FailureGate`], in the process, remembers the minute of each bucket it
//!    let through and lets the next failure of a bucket through only when its
//!    minute differs. It saves the database call and the pool connection a
//!    refused request would otherwise take. It is a cache with no truth in it:
//!    past a fixed number of buckets it lets failures through unstored, and a
//!    write that failed makes it forget its bucket.
//! 2. A partial unique index of the table over the same columns and the start of
//!    the minute, nulls equal, written to with an insert that does nothing on a
//!    conflict. It holds across processes and restarts, and it needs no right
//!    to update.
//!
//! So per minute at most 3 rows are added for unknown tokens, one for each scope
//! a route needs, whatever an attacker without a token sends, and at most 3 for
//! each known key whose token is presented while it is refused (one reason at a
//! time, and at most 3 route scopes); those rows exist only for keys an admin
//! issued. With `K` the keys whose tokens are refused, rows grow by at most
//! `1440 × (3 + 3K)` a day, and **the size of the table is that rate times the
//! retention the operator enforces with the prune**: nothing prunes on its own,
//! so without a scheduled prune the table grows by at most 365 times the daily
//! figure in a year. What is lost is the count of failures within a minute; the
//! log line of each refused request keeps every one.
//!
//! # Flow
//!
//! ```text
//! a refused request (the extractor)
//!   AuthFailure ──> AuditEvent::of_failure ──> FailureGate::admit ──┬─ false: nothing (the bucket has its row)
//!                                                                   └─ true: spawn( AuditLog::record_failure )   not awaited
//!                                                                        failed: FailureGate::forget, a warning, dropped
//!   the answer depends on the refusal alone, whatever becomes of the event
//!
//! a key issued or revoked (the key store, for the service and the command alike)
//!   BEGIN ── the change ── insert_event(AuditEvent::key_issued | key_revoked) ── COMMIT
//!   an event that cannot be written rolls back the change; no row, no key
//!
//! a read
//!   Reach ──> AuditLog::list_events(reach, before, limit) ──> AuditPage { events, next_before }
//! ```
//!
//! # Invariants
//!
//! - The names of kinds, outcomes, actors and scopes come from the Rust enums
//!   ([`AuditKind`], [`AuditOutcome`], [`ActorKind`] and
//!   [`Scope`]) and from nowhere else in code; a test against PostgreSQL ties
//!   them to the `CHECK`s of the migration.
//! - An [`AuditEvent`] is an enum whose variants carry what each kind has, so no
//!   field is optional because of the kind. The service's write paths use only
//!   [`AuditEvent::of_failure`], [`AuditEvent::key_issued`] and
//!   [`AuditEvent::key_revoked`], which make an event from an [`AuthFailure`] or
//!   a reach.
//! - No type here holds a token, a hash or a request: an event is made of ids,
//!   names and times. None derives serde: the written form belongs to the HTTP
//!   layer.
//! - A failure event never changes the answer to the request it records: it is
//!   written off the request's path and its failure is dropped. A key change
//!   and its event are stored together or not at all.
//! - Which events a reader sees is the reach's: a vault's reach reads that
//!   vault's events and none without a vault; only the deployment reach reads
//!   every event, those of unknown tokens included.
//! - Events are only added by the service. Pruning is not on the port: it is a
//!   method of [`PgStore`](crate::PgStore) that takes the deployment reach.
//!
//! # Errors
//!
//! [`AuditError`] has the meanings of the store's two variants of the same
//! names: `Backend` when the database failed or could not be reached, `Corrupt`
//! when a stored row is not an event (a name no enum knows, or a row that breaks
//! its kind's shape). Reading again returns the same row.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use sesslog_core::app::split_overfetch;
use sesslog_core::domain::{Timestamp, VaultId};

use crate::auth::{AuthFailure, FailedKey, KeyId, KeyRefusal, Scope, Scopes};
use crate::keys::{NewKey, Reach, ReachScope, VaultReach};

pub(crate) mod pg;

/// The length of the window failures are coalesced in: one minute, in
/// microseconds. The rule is in the module doc.
pub const FAILURE_WINDOW_MICROS: i64 = 60_000_000;

/// How many buckets the [`FailureGate`] remembers before it stops storing new
/// ones. The gate is not the bound; the index of the table is.
const GATE_CAPACITY: usize = 4096;

/// The start of the minute `at` falls in, floored on Unix microseconds (so also
/// before 1970), which is the window a failure event is coalesced in.
///
/// It is not `date_trunc`, which follows the session's time zone. A time in the
/// domain's range has its window in the range, because both ends of the range
/// are whole minutes.
pub fn window_of(at: Timestamp) -> Timestamp {
    let floored = at.unix_micros().div_euclid(FAILURE_WINDOW_MICROS) * FAILURE_WINDOW_MICROS;
    match Timestamp::from_unix_micros(floored) {
        Ok(window) => window,
        // Out of reach for a time in the range; clamped rather than assumed.
        Err(_) if floored < 0 => Timestamp::MIN,
        Err(_) => Timestamp::MAX,
    }
}

/// The identifier of a stored event: a positive whole number the database
/// gives, which rises with every event added. Gaps are possible (a rolled-back
/// key change, a failure insert that conflicted) and mean nothing.
///
/// Its text is the decimal number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AuditEventId(i64);

/// A text or a number is not an event identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an event identifier is a whole number of at least 1")]
pub struct AuditEventIdError;

impl AuditEventId {
    /// The one place a number becomes an event identifier: at least 1.
    pub const fn new(id: i64) -> Result<Self, AuditEventIdError> {
        if id >= 1 {
            Ok(Self(id))
        } else {
            Err(AuditEventIdError)
        }
    }

    /// The number, for a store or a written form.
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl fmt::Display for AuditEventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for AuditEventId {
    type Err = AuditEventIdError;

    /// The one place a text becomes an event identifier: decimal digits only,
    /// at least 1.
    fn from_str(text: &str) -> Result<Self, AuditEventIdError> {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(AuditEventIdError);
        }
        let number = text.parse::<i64>().map_err(|_| AuditEventIdError)?;
        Self::new(number)
    }
}

/// Who made a key change: the admin key of the reach, or the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// An admin key, over HTTP.
    Key(KeyId),
    /// The command line.
    Command,
}

impl Actor {
    /// The actor of a change made through `reach`: its issuer, or the command
    /// when the reach has none.
    pub fn of(reach: &impl Reach) -> Self {
        reach.issuer().map_or(Self::Command, Self::Key)
    }
}

/// The kind of an event, as the table names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditKind {
    /// A token was refused as unknown, revoked or expired.
    Authentication,
    /// A known key lacks the scope the route needs.
    Authorization,
    /// A key was issued.
    KeyIssue,
    /// A key was revoked.
    KeyRevoke,
}

impl AuditKind {
    /// Every kind.
    pub const ALL: [AuditKind; 4] = [
        AuditKind::Authentication,
        AuditKind::Authorization,
        AuditKind::KeyIssue,
        AuditKind::KeyRevoke,
    ];

    /// The name the table stores.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::Authorization => "authorization",
            Self::KeyIssue => "key_issue",
            Self::KeyRevoke => "key_revoke",
        }
    }

    /// The kind a stored name stands for, or `None` for a name no kind has.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// What became of the request or the change an event records, as the table
/// names it. Each outcome belongs to one kind ([`AuditOutcome::kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditOutcome {
    /// No key has the presented token.
    UnknownKey,
    /// The key was revoked.
    RevokedKey,
    /// The key expired.
    ExpiredKey,
    /// The key lacks the scope the route needs.
    MissingScope,
    /// A key was issued.
    Issued,
    /// A key was revoked now.
    Revoked,
    /// A key that was already revoked was revoked again.
    AlreadyRevoked,
}

impl AuditOutcome {
    /// Every outcome.
    pub const ALL: [AuditOutcome; 7] = [
        AuditOutcome::UnknownKey,
        AuditOutcome::RevokedKey,
        AuditOutcome::ExpiredKey,
        AuditOutcome::MissingScope,
        AuditOutcome::Issued,
        AuditOutcome::Revoked,
        AuditOutcome::AlreadyRevoked,
    ];

    /// The name the table stores.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownKey => "unknown_key",
            Self::RevokedKey => "revoked_key",
            Self::ExpiredKey => "expired_key",
            Self::MissingScope => "missing_scope",
            Self::Issued => "issued",
            Self::Revoked => "revoked",
            Self::AlreadyRevoked => "already_revoked",
        }
    }

    /// The kind this outcome belongs to: the pairs of kind and outcome the
    /// table accepts are these and no others.
    pub const fn kind(self) -> AuditKind {
        match self {
            Self::UnknownKey | Self::RevokedKey | Self::ExpiredKey => AuditKind::Authentication,
            Self::MissingScope => AuditKind::Authorization,
            Self::Issued => AuditKind::KeyIssue,
            Self::Revoked | Self::AlreadyRevoked => AuditKind::KeyRevoke,
        }
    }

    /// The outcome a stored name stands for, or `None` for a name no outcome
    /// has.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == name)
    }
}

/// The kind of actor of an event, as the table names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActorKind {
    /// A key: the presented key of a refusal, or the admin key of a change.
    Key,
    /// The command line.
    Command,
    /// Nobody is known: the token belongs to no key.
    Unidentified,
}

impl ActorKind {
    /// Every kind of actor.
    pub const ALL: [ActorKind; 3] = [ActorKind::Key, ActorKind::Command, ActorKind::Unidentified];

    /// The name the table stores.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Command => "command",
            Self::Unidentified => "unidentified",
        }
    }

    /// The kind of actor a stored name stands for, or `None` for a name no
    /// kind has.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// An audit event, as recorded or as read back.
///
/// Each variant carries what its kind has and nothing else, so what the
/// table's checks say is in the type. The column values of an event are read
/// out by the methods below, which is the one place they come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEvent {
    /// A token that no key has was presented.
    UnknownKey {
        /// The scope the route needs.
        scope: Scope,
        /// The time of the request.
        at: Timestamp,
    },
    /// A known key was refused: revoked, expired, or without the scope.
    KeyRefused {
        /// The key that was presented.
        key: KeyId,
        /// The vault of the key.
        vault: VaultId,
        /// Why it was refused.
        reason: KeyRefusal,
        /// The scope the route needs, which is the missing one for
        /// [`KeyRefusal::MissingScope`].
        scope: Scope,
        /// The time of the request.
        at: Timestamp,
    },
    /// A key was issued.
    KeyIssued {
        /// The vault the key was issued in.
        vault: VaultId,
        /// Who issued it.
        actor: Actor,
        /// The new key.
        key: KeyId,
        /// What the new key may do.
        scopes: Scopes,
        /// The time of the change.
        at: Timestamp,
    },
    /// A key was revoked.
    KeyRevoked {
        /// The vault of the key.
        vault: VaultId,
        /// Who revoked it.
        actor: Actor,
        /// The key that was revoked.
        key: KeyId,
        /// Whether this revoke made the revocation (`false`: the key had been
        /// revoked before).
        first: bool,
        /// The time of the change.
        at: Timestamp,
    },
}

impl AuditEvent {
    /// The event of a refused request.
    pub fn of_failure(failure: &AuthFailure) -> Self {
        match failure.key() {
            FailedKey::Unknown => Self::UnknownKey {
                scope: failure.scope(),
                at: failure.at(),
            },
            FailedKey::Known { key, vault, reason } => Self::KeyRefused {
                key,
                vault,
                reason,
                scope: failure.scope(),
                at: failure.at(),
            },
        }
    }

    /// The event of a key issued through `reach`: the vault and the actor are
    /// the reach's, the key and its scopes and time are the new key's.
    pub fn key_issued(reach: &VaultReach, key: &NewKey) -> Self {
        Self::KeyIssued {
            vault: reach.vault(),
            actor: Actor::of(reach),
            key: key.key_id(),
            scopes: key.scopes(),
            at: key.created_at(),
        }
    }

    /// The event of a revoke made through `reach` at `at`, of the key `key`;
    /// `first` says whether it made the revocation.
    ///
    /// The vault is the reach's when the reach is one vault. `found_vault`, the
    /// vault of the row that was revoked, is used only under the deployment
    /// reach, which has none: a store cannot record a vault other than the
    /// reach's.
    pub fn key_revoked(
        reach: &impl Reach,
        found_vault: VaultId,
        key: KeyId,
        at: Timestamp,
        first: bool,
    ) -> Self {
        let vault = match reach.scope() {
            ReachScope::Vault(vault) => vault,
            ReachScope::Deployment => found_vault,
        };
        Self::KeyRevoked {
            vault,
            actor: Actor::of(reach),
            key,
            first,
            at,
        }
    }

    /// The outcome column.
    pub fn outcome(&self) -> AuditOutcome {
        match self {
            Self::UnknownKey { .. } => AuditOutcome::UnknownKey,
            Self::KeyRefused { reason, .. } => match reason {
                KeyRefusal::Revoked => AuditOutcome::RevokedKey,
                KeyRefusal::Expired => AuditOutcome::ExpiredKey,
                KeyRefusal::MissingScope => AuditOutcome::MissingScope,
            },
            Self::KeyIssued { .. } => AuditOutcome::Issued,
            Self::KeyRevoked { first, .. } => {
                if *first {
                    AuditOutcome::Revoked
                } else {
                    AuditOutcome::AlreadyRevoked
                }
            }
        }
    }

    /// The kind column.
    pub fn kind(&self) -> AuditKind {
        self.outcome().kind()
    }

    /// The vault column: none exactly for an unknown token.
    pub fn vault(&self) -> Option<VaultId> {
        match self {
            Self::UnknownKey { .. } => None,
            Self::KeyRefused { vault, .. }
            | Self::KeyIssued { vault, .. }
            | Self::KeyRevoked { vault, .. } => Some(*vault),
        }
    }

    /// The actor column.
    pub fn actor_kind(&self) -> ActorKind {
        match self {
            Self::UnknownKey { .. } => ActorKind::Unidentified,
            Self::KeyRefused { .. } => ActorKind::Key,
            Self::KeyIssued { actor, .. } | Self::KeyRevoked { actor, .. } => match actor {
                Actor::Key(_) => ActorKind::Key,
                Actor::Command => ActorKind::Command,
            },
        }
    }

    /// The acting key column: present exactly when the actor is a key.
    pub fn actor_key(&self) -> Option<KeyId> {
        match self {
            Self::UnknownKey { .. } => None,
            Self::KeyRefused { key, .. } => Some(*key),
            Self::KeyIssued { actor, .. } | Self::KeyRevoked { actor, .. } => match actor {
                Actor::Key(key) => Some(*key),
                Actor::Command => None,
            },
        }
    }

    /// The target key column: present exactly for a key change.
    pub fn target_key(&self) -> Option<KeyId> {
        match self {
            Self::UnknownKey { .. } | Self::KeyRefused { .. } => None,
            Self::KeyIssued { key, .. } | Self::KeyRevoked { key, .. } => Some(*key),
        }
    }

    /// The scope column: present exactly for a refusal.
    pub fn scope(&self) -> Option<Scope> {
        match self {
            Self::UnknownKey { scope, .. } | Self::KeyRefused { scope, .. } => Some(*scope),
            Self::KeyIssued { .. } | Self::KeyRevoked { .. } => None,
        }
    }

    /// The granted scopes column: present exactly for an issue.
    pub fn granted_scopes(&self) -> Option<Scopes> {
        match self {
            Self::KeyIssued { scopes, .. } => Some(*scopes),
            _ => None,
        }
    }

    /// The time column.
    pub fn occurred_at(&self) -> Timestamp {
        match self {
            Self::UnknownKey { at, .. }
            | Self::KeyRefused { at, .. }
            | Self::KeyIssued { at, .. }
            | Self::KeyRevoked { at, .. } => *at,
        }
    }

    /// The start of the window of a failure event; none for a key change,
    /// which is never coalesced.
    pub fn window(&self) -> Option<Timestamp> {
        match self {
            Self::UnknownKey { at, .. } | Self::KeyRefused { at, .. } => Some(window_of(*at)),
            Self::KeyIssued { .. } | Self::KeyRevoked { .. } => None,
        }
    }
}

/// An event with the identifier the store gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedEvent {
    id: AuditEventId,
    event: AuditEvent,
}

impl RecordedEvent {
    /// An event with its identifier.
    pub fn new(id: AuditEventId, event: AuditEvent) -> Self {
        Self { id, event }
    }

    /// The identifier.
    pub fn id(&self) -> AuditEventId {
        self.id
    }

    /// The event.
    pub fn event(&self) -> &AuditEvent {
        &self.event
    }
}

/// One page of events, newest first, and where the next page starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPage {
    events: Vec<RecordedEvent>,
    next_before: Option<AuditEventId>,
}

impl AuditPage {
    /// Builds a page from up to `limit + 1` events, newest first. The rule that
    /// keeps `limit` of them and says whether more follow is
    /// [`split_overfetch`], the one the other pages of the service use.
    pub fn from_overfetch(rows: Vec<RecordedEvent>, limit: NonZeroU32) -> Self {
        let (events, more) = split_overfetch(rows, limit);
        let next_before = if more {
            events.last().map(RecordedEvent::id)
        } else {
            None
        };
        Self {
            events,
            next_before,
        }
    }

    /// The events of the page, newest first.
    pub fn events(&self) -> &[RecordedEvent] {
        &self.events
    }

    /// The identifier to list the next page below: the last event of the page
    /// when more follow, and `None` at the end.
    pub fn next_before(&self) -> Option<AuditEventId> {
        self.next_before
    }
}

/// The audit port: records the event of a refused request and lists the events
/// of a reach.
///
/// It is declared here, by its consumers (the extractor, the route of the
/// events, the command), and implemented by [`PgStore`](crate::PgStore). It has
/// no method that writes an event of the caller's choosing: the HTTP layer can
/// record a failure it was given by [`authenticate`](crate::auth::authenticate)
/// and nothing else, and the events of key changes are written by the key
/// store inside the change.
pub trait AuditLog: Send + Sync {
    /// Records the event of a refused request, once for its bucket and minute:
    /// a second failure of the same bucket in the same minute adds nothing, and
    /// is not an error.
    fn record_failure(
        &self,
        failure: &AuthFailure,
    ) -> impl Future<Output = Result<(), AuditError>> + Send;

    /// At most `limit` events of the reach, newest first, below `before` when
    /// given. A vault's reach lists the events of that vault; the deployment
    /// reach lists every event, those without a vault included.
    fn list_events(
        &self,
        reach: &impl Reach,
        before: Option<AuditEventId>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<AuditPage, AuditError>> + Send;
}

/// The audit port could not do what it was asked.
///
/// The two variants have the meanings of the store's own of the same names.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// The backend failed or could not be reached. A retry may help.
    #[error("the audit log backend failed")]
    Backend(#[source] Box<dyn Error + Send + Sync>),
    /// A stored row is not an event: a name no version of the service knows, or
    /// a row that breaks the shape of its kind. Reading again returns the same
    /// row.
    #[error("a stored audit event is not an event")]
    Corrupt(#[source] Box<dyn Error + Send + Sync>),
}

/// What a failure is coalesced by: the key and reason of a known key, or the
/// unknown token, and the scope the route needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Bucket {
    Unknown(Scope),
    Known {
        key: KeyId,
        reason: KeyRefusal,
        scope: Scope,
    },
}

impl Bucket {
    fn of(failure: &AuthFailure) -> Self {
        match failure.key() {
            FailedKey::Unknown => Self::Unknown(failure.scope()),
            FailedKey::Known { key, reason, .. } => Self::Known {
                key,
                reason,
                scope: failure.scope(),
            },
        }
    }
}

/// Saves the database call for a failure whose bucket already has its row this
/// minute. It is a cache, not the bound: the unique index of the table is (the
/// rule is in the module doc).
///
/// A bucket is the key and reason of a known key, or the unknown token, with
/// the scope the route needs. The gate keeps at most one entry for a bucket,
/// the window it let through, so known buckets are bounded by the keys that
/// exist and unknown ones by the three scopes. Past a fixed number of entries it
/// drops the entries of other windows and, if it is still full, lets a failure
/// through without storing it.
///
/// It holds a lock for one map operation and never across an `.await`: the
/// entries are not truth, only a hint that a row probably exists.
#[derive(Debug, Default)]
pub struct FailureGate {
    seen: Mutex<HashMap<Bucket, Timestamp>>,
}

impl FailureGate {
    /// An empty gate.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Bucket, Timestamp>> {
        // arch-lint: allow(no-silent-result-drop) reason="the map is a cache with no truth in it, so a poisoned lock is as good as any: its entries are only hints"
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this failure should be written: `true` when the window the gate
    /// stored for its bucket differs from the failure's, in which case the
    /// failure's is stored. It compares for difference, not age, so a clock that
    /// steps back lets the bucket through once more and the index dedupes it.
    pub fn admit(&self, failure: &AuthFailure) -> bool {
        let bucket = Bucket::of(failure);
        let window = window_of(failure.at());
        let mut seen = self.lock();
        if seen.get(&bucket) == Some(&window) {
            return false;
        }
        if seen.len() >= GATE_CAPACITY && !seen.contains_key(&bucket) {
            seen.retain(|_, stored| *stored == window);
            if seen.len() >= GATE_CAPACITY {
                return true;
            }
        }
        seen.insert(bucket, window);
        true
    }

    /// Forgets the entry of this failure's bucket and window, because its write
    /// failed: the next failure of the bucket tries again.
    pub fn forget(&self, failure: &AuthFailure) {
        let bucket = Bucket::of(failure);
        let window = window_of(failure.at());
        let mut seen = self.lock();
        if seen.get(&bucket) == Some(&window) {
            seen.remove(&bucket);
        }
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::auth::{
        Admin, ApiKey, Ingest, KeyLabel, Read, RequiredScope, Token, TokenEnv, authenticate,
    };

    const MINUTE: i64 = FAILURE_WINDOW_MICROS;
    /// A time at the start of a minute.
    const BASE: i64 = 1_700_000_040_000_000;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn token() -> Token {
        Token::generate(&TokenEnv::default(), [5; 32])
    }

    /// A row of this key number, for the token of the tests.
    fn row(n: u128, scopes: &[Scope]) -> ApiKey {
        let token = token();
        ApiKey {
            key_id: KeyId::from_uuid(Uuid::from_u128(n)),
            vault: VaultId::from_array([7; VaultId::LEN]),
            prefix: token.prefix(),
            secret_hash: token.hash(),
            label: KeyLabel::new("probe").unwrap(),
            scopes: Scopes::new(scopes.iter().copied()).unwrap(),
            created_at: time(0),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            issued_by: None,
        }
    }

    /// The failure of a request for the route scope `S`.
    fn refused<S: RequiredScope>(found: Option<&ApiKey>, at: i64) -> AuthFailure {
        authenticate::<S>(found, &token().hash(), time(at))
            .err()
            .expect("the request is refused")
    }

    fn revoked(n: u128, at: i64) -> AuthFailure {
        let mut key = row(n, &[Scope::Read]);
        key.revoked_at = Some(time(1));
        refused::<Read>(Some(&key), at)
    }

    #[test]
    fn a_window_is_the_minute_of_the_time() {
        assert_eq!(window_of(time(BASE)), time(BASE));
        assert_eq!(window_of(time(BASE + MINUTE - 1)), time(BASE));
        assert_eq!(window_of(time(BASE + MINUTE)), time(BASE + MINUTE));
        assert_eq!(window_of(time(0)), time(0));
        assert_eq!(window_of(time(1)), time(0));
    }

    #[test]
    fn a_window_floors_before_1970_and_at_the_ends_of_the_range() {
        assert_eq!(window_of(time(-1)), time(-MINUTE));
        assert_eq!(window_of(time(-MINUTE)), time(-MINUTE));
        assert_eq!(window_of(time(-MINUTE - 1)), time(-2 * MINUTE));
        assert_eq!(window_of(Timestamp::MIN), Timestamp::MIN);
        assert_eq!(
            window_of(time(Timestamp::MIN.unix_micros() + 1)),
            Timestamp::MIN
        );
        let last = Timestamp::MAX.unix_micros();
        assert_eq!(window_of(Timestamp::MAX), time(last - (last % MINUTE)));
        assert!(window_of(Timestamp::MAX) <= Timestamp::MAX);
    }

    #[test]
    fn the_gate_admits_the_first_failure_of_a_bucket_and_not_a_second_in_its_minute() {
        let gate = FailureGate::new();
        assert!(gate.admit(&refused::<Read>(None, BASE + 1)));
        assert!(!gate.admit(&refused::<Read>(None, BASE + 2)));
        assert!(!gate.admit(&refused::<Read>(None, BASE + MINUTE - 1)));
        assert!(gate.admit(&revoked(1, BASE)));
        assert!(!gate.admit(&revoked(1, BASE + 5)));
    }

    #[test]
    fn the_gate_admits_the_first_failure_of_the_next_minute() {
        let gate = FailureGate::new();
        assert!(gate.admit(&refused::<Read>(None, BASE)));
        assert!(gate.admit(&refused::<Read>(None, BASE + MINUTE)));
        assert!(!gate.admit(&refused::<Read>(None, BASE + MINUTE + 1)));
    }

    #[test]
    fn the_gate_keeps_apart_another_key_reason_or_scope() {
        let gate = FailureGate::new();
        assert!(gate.admit(&revoked(1, BASE)));
        assert!(gate.admit(&revoked(2, BASE)), "another key");

        let mut expired = row(1, &[Scope::Read]);
        expired.expires_at = Some(time(1));
        assert!(
            gate.admit(&refused::<Read>(Some(&expired), BASE)),
            "another reason"
        );
        assert!(gate.admit(&refused::<Read>(None, BASE)));
        assert!(gate.admit(&refused::<Ingest>(None, BASE)), "another scope");
        assert!(gate.admit(&refused::<Admin>(None, BASE)));

        let under_scoped = row(1, &[Scope::Ingest]);
        assert!(gate.admit(&refused::<Admin>(Some(&under_scoped), BASE)));
        assert!(!gate.admit(&refused::<Admin>(Some(&under_scoped), BASE + 1)));
    }

    #[test]
    fn the_gate_admits_again_after_the_clock_steps_back() {
        let gate = FailureGate::new();
        assert!(gate.admit(&refused::<Read>(None, BASE + MINUTE)));
        assert!(
            gate.admit(&refused::<Read>(None, BASE)),
            "an earlier minute"
        );
        assert!(gate.admit(&refused::<Read>(None, BASE + MINUTE)));
    }

    #[test]
    fn the_gate_admits_again_after_a_failed_write_made_it_forget() {
        let gate = FailureGate::new();
        let failure = refused::<Read>(None, BASE);
        assert!(gate.admit(&failure));
        assert!(!gate.admit(&failure));
        gate.forget(&failure);
        assert!(gate.admit(&failure));
        assert!(!gate.admit(&failure));
    }

    #[test]
    fn forgetting_an_old_window_leaves_the_current_one() {
        let gate = FailureGate::new();
        let old = refused::<Read>(None, BASE);
        let current = refused::<Read>(None, BASE + MINUTE);
        assert!(gate.admit(&old));
        assert!(gate.admit(&current));
        gate.forget(&old);
        assert!(!gate.admit(&current));
    }

    #[test]
    fn past_its_size_the_gate_still_admits_every_failure() {
        let gate = FailureGate::new();
        let capacity = u128::try_from(GATE_CAPACITY).unwrap();
        for n in 0..capacity {
            assert!(gate.admit(&revoked(n, BASE)));
        }
        let beyond = revoked(capacity + 1, BASE);
        assert!(gate.admit(&beyond), "past the size");
        assert!(gate.admit(&beyond), "and not stored, so again");
        assert!(
            !gate.admit(&revoked(0, BASE)),
            "a bucket it holds stays held"
        );
        // The next minute drops the entries of other windows and stores again.
        let later = revoked(capacity + 1, BASE + MINUTE);
        assert!(gate.admit(&later));
        assert!(!gate.admit(&later));
    }

    #[test]
    fn an_event_id_is_a_positive_decimal_number() {
        assert_eq!(AuditEventId::new(0), Err(AuditEventIdError));
        assert_eq!(AuditEventId::new(-3), Err(AuditEventIdError));
        assert_eq!(AuditEventId::new(7).unwrap().get(), 7);
        assert_eq!("42".parse::<AuditEventId>().unwrap().to_string(), "42");
        for bad in [
            "",
            "0",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "abc",
            "99999999999999999999",
        ] {
            assert_eq!(
                bad.parse::<AuditEventId>(),
                Err(AuditEventIdError),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn every_outcome_belongs_to_one_kind_and_every_name_round_trips() {
        for outcome in AuditOutcome::ALL {
            assert_eq!(AuditOutcome::from_name(outcome.as_str()), Some(outcome));
            assert!(AuditKind::ALL.contains(&outcome.kind()));
        }
        for kind in AuditKind::ALL {
            assert_eq!(AuditKind::from_name(kind.as_str()), Some(kind));
            assert!(
                AuditOutcome::ALL
                    .iter()
                    .any(|outcome| outcome.kind() == kind)
            );
        }
        for actor in ActorKind::ALL {
            assert_eq!(ActorKind::from_name(actor.as_str()), Some(actor));
        }
        assert_eq!(AuditKind::from_name("Authentication"), None);
        assert_eq!(AuditOutcome::from_name("root"), None);
        assert_eq!(ActorKind::from_name(""), None);
    }

    #[test]
    fn an_event_of_a_failure_carries_what_its_kind_has() {
        let unknown = AuditEvent::of_failure(&refused::<Ingest>(None, BASE));
        assert_eq!(
            unknown,
            AuditEvent::UnknownKey {
                scope: Scope::Ingest,
                at: time(BASE)
            }
        );
        assert_eq!(unknown.kind(), AuditKind::Authentication);
        assert_eq!(unknown.outcome(), AuditOutcome::UnknownKey);
        assert_eq!(unknown.vault(), None);
        assert_eq!(unknown.actor_kind(), ActorKind::Unidentified);
        assert_eq!(unknown.actor_key(), None);
        assert_eq!(unknown.target_key(), None);
        assert_eq!(unknown.scope(), Some(Scope::Ingest));
        assert_eq!(unknown.granted_scopes(), None);
        assert_eq!(unknown.window(), Some(time(BASE)));

        let key = row(9, &[Scope::Ingest]);
        let missing = AuditEvent::of_failure(&refused::<Admin>(Some(&key), BASE + 3));
        assert_eq!(missing.kind(), AuditKind::Authorization);
        assert_eq!(missing.outcome(), AuditOutcome::MissingScope);
        assert_eq!(missing.vault(), Some(key.vault));
        assert_eq!(missing.actor_kind(), ActorKind::Key);
        assert_eq!(missing.actor_key(), Some(key.key_id));
        assert_eq!(missing.scope(), Some(Scope::Admin));
        assert_eq!(missing.occurred_at(), time(BASE + 3));
        assert_eq!(missing.window(), Some(time(BASE)));

        let revoked = AuditEvent::of_failure(&revoked(4, BASE));
        assert_eq!(revoked.kind(), AuditKind::Authentication);
        assert_eq!(revoked.outcome(), AuditOutcome::RevokedKey);
    }

    #[test]
    fn a_page_keeps_the_limit_and_goes_on_from_its_last_event_only_when_more_follow() {
        let event = |id: i64| {
            RecordedEvent::new(
                AuditEventId::new(id).unwrap(),
                AuditEvent::of_failure(&refused::<Read>(None, BASE)),
            )
        };
        let limit = |n: u32| NonZeroU32::new(n).unwrap();
        let exact = AuditPage::from_overfetch(vec![event(9), event(7)], limit(2));
        assert_eq!(exact.events().len(), 2);
        assert_eq!(exact.next_before(), None);
        let more = AuditPage::from_overfetch(vec![event(9), event(7), event(3)], limit(2));
        assert_eq!(more.events().len(), 2);
        assert_eq!(more.next_before(), Some(AuditEventId::new(7).unwrap()));
        let none = AuditPage::from_overfetch(Vec::new(), limit(2));
        assert!(none.events().is_empty());
        assert_eq!(none.next_before(), None);
    }
}
