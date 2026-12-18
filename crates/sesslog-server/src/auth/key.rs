//! An API key, and the one decision of whether a presented token may do
//! something now: [`authenticate`].
//!
//! # Flow
//!
//! ```text
//! the row a lookup returned ──┐
//! the hash of the token ──────┼──> authenticate::<S>(found, &presented, now)
//! the time of now ────────────┘            │
//!                                          ├─ no row, or a row of another hash ──> FailedKey::Unknown
//!                                          │   the next three are check_usable(key, S::SCOPE, now), which needs no hash
//!                                          │   and which the first key of a vault asks of each key it holds:
//!                                          ├─ any revocation time ───────────────> KeyRefusal::Revoked
//!                                          ├─ expires_at <= now ─────────────────> KeyRefusal::Expired
//!                                          ├─ S::SCOPE not in the key's scopes ──> KeyRefusal::MissingScope
//!                                          │     the last three: FailedKey::Known { key, vault, reason }
//!                                          │     each failure is an AuthFailure { key, S::SCOPE, now },
//!                                          │     which reads out as the bare Refusal
//!                                          ▼
//!                                   Principal<S> { key id, vault, scopes }
//!                                          │ used_at(now)
//!                                          ▼
//!                                   KeyUse { key id, at }   what the extractor records
//! ```
//!
//! # Invariants
//!
//! - Every refusal of a key that parsed is decided here and nowhere else, scope
//!   included. What goes wrong before a token exists (no header, another
//!   scheme, a text that does not parse) is not part of this result.
//! - A refusal names the key it is about, and an unknown token names none: a
//!   row found under another hash is of another key, so it is not named. This
//!   is decided here, in the [`AuthFailure`], and no caller reads the row again
//!   to find out. Only [`authenticate`] makes an [`AuthFailure`], and it holds
//!   no hash and no token.
//! - The refusals are checked in this order: the hash, then revocation, then
//!   expiry, then the scope. A revoked key is refused whatever the revocation
//!   time, so a clock that disagrees with the database's never lets a revoked
//!   key through. A key whose expiry is `now` is already expired.
//! - A [`Principal<S>`] is made by [`authenticate`] only, so holding one is the
//!   proof that the key was checked for `S`, and no later code checks a scope
//!   again. Its vault is the vault of the key, never a value of the request.
//! - A [`KeyUse`] is made by [`Principal::used_at`] only, so a use can be
//!   recorded for the key that authenticated and for no other. The last use
//!   plays no part in a decision: [`authenticate`] does not read it.
//! - The presented hash is compared with the row's in constant time.
//!
//! # Errors
//!
//! [`AuthFailure`] is the one error of the decision. It reads out as a
//! [`Refusal`], which the HTTP layer maps to a status, and as the key, the
//! reason and the scope an audit event records. [`LabelError`] and
//! [`KeyIdError`] refuse a label or a key id that breaks its rule.

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use sesslog_core::domain::{Timestamp, VaultId};
use uuid::Uuid;

use super::scope::{RequiredScope, Scope, Scopes};
use super::token::{KeyPrefix, TokenHash};

/// The longest label, in characters.
const MAX_LABEL_CHARS: usize = 100;

/// The identifier of an API key: a UUID, version 7 when the service made it.
///
/// Its text is the hyphenated UUID in lower case.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(Uuid);

impl KeyId {
    /// Wraps the UUID of a key.
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// The UUID, for a store that keeps it as such.
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.hyphenated())
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// A text is not the written form of a key id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a key id is a UUID in its hyphenated form")]
pub struct KeyIdError;

impl FromStr for KeyId {
    type Err = KeyIdError;

    /// The one place a text becomes a key id: 36 characters, the hyphenated
    /// UUID, in either case.
    fn from_str(text: &str) -> Result<Self, KeyIdError> {
        if text.len() != 36 {
            return Err(KeyIdError);
        }
        Uuid::parse_str(text).map(Self).map_err(|_| KeyIdError)
    }
}

/// A label breaks its rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    /// The label is empty.
    #[error("a label is not empty")]
    Empty,
    /// The label is longer than 100 characters.
    #[error("a label is at most 100 characters")]
    TooLong,
    /// The label has a control character.
    #[error("a label has no control character")]
    Control,
}

/// The label of a key: what a person calls it. 1 to 100 characters, none a
/// control character, because it is printed in lists and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLabel(String);

impl KeyLabel {
    /// The one place a text becomes a label.
    pub fn new(label: impl Into<String>) -> Result<Self, LabelError> {
        let label = label.into();
        if label.is_empty() {
            return Err(LabelError::Empty);
        }
        if label.chars().count() > MAX_LABEL_CHARS {
            return Err(LabelError::TooLong);
        }
        if label.chars().any(char::is_control) {
            return Err(LabelError::Control);
        }
        Ok(Self(label))
    }

    /// The label.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An API key as the service stores it: a row. It holds the hash of the
/// token, never the token.
///
/// Every field is a checked type and no rule spans them, so the fields are
/// public. A value of this type decides nothing: [`authenticate`] does, over
/// the row a lookup returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    /// The identifier of the key.
    pub key_id: KeyId,
    /// The vault the key reaches, and the only one.
    pub vault: VaultId,
    /// What tells the key apart: the label and the first characters of the
    /// secret.
    pub prefix: KeyPrefix,
    /// The SHA-256 of the token.
    pub secret_hash: TokenHash,
    /// What a person calls the key.
    pub label: KeyLabel,
    /// What the key may do.
    pub scopes: Scopes,
    /// When the key was made, by the service's clock.
    pub created_at: Timestamp,
    /// When the key stops working; `None` for a key that does not expire.
    pub expires_at: Option<Timestamp>,
    /// When the key was revoked; `None` while it is not.
    pub revoked_at: Option<Timestamp>,
    /// The time of the last request that authenticated with the key; `None`
    /// before the first, or when none was recorded. A use whose write failed
    /// is not recorded.
    pub last_used_at: Option<Timestamp>,
    /// The admin key that issued this key over HTTP; `None` when the command
    /// issued it.
    pub issued_by: Option<KeyId>,
}

/// Why a token that parsed may not do this now. The reason goes to the log and
/// not to the client, which sees one answer for the first three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No key has this token: no row, or a row of another hash.
    #[error("no key has this token")]
    Unknown,
    /// The key was revoked.
    #[error("the key was revoked")]
    Revoked,
    /// The key expired.
    #[error("the key expired")]
    Expired,
    /// The key lacks the scope the route needs.
    #[error("the key lacks the scope {0}")]
    MissingScope(Scope),
}

/// Why a known key is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyRefusal {
    /// The key was revoked.
    Revoked,
    /// The key expired.
    Expired,
    /// The key lacks the scope the route needs.
    MissingScope,
}

/// Which key a refusal is about: none for a token no row has, which includes a
/// row found under another hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailedKey {
    /// No key has this token.
    Unknown,
    /// The token is a known key's, and the key is refused.
    Known {
        /// The key that is refused.
        key: KeyId,
        /// The vault of the key.
        vault: VaultId,
        /// Why it is refused.
        reason: KeyRefusal,
    },
}

/// A refused request: which key, the scope the route needs, and when.
///
/// Only [`authenticate`] makes one, so every failure is the decision's. It holds
/// no hash and no token, and its `Debug` shows none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthFailure {
    key: FailedKey,
    scope: Scope,
    at: Timestamp,
}

impl AuthFailure {
    /// The key the refusal is about.
    pub fn key(&self) -> FailedKey {
        self.key
    }

    /// The scope the route needs. For [`KeyRefusal::MissingScope`] it is the
    /// scope the key lacks.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// The time of the request, as it was given to [`authenticate`].
    pub fn at(&self) -> Timestamp {
        self.at
    }

    /// The bare refusal, whose status the HTTP layer maps.
    pub fn refusal(&self) -> Refusal {
        match self.key {
            FailedKey::Unknown => Refusal::Unknown,
            FailedKey::Known { reason, .. } => match reason {
                KeyRefusal::Revoked => Refusal::Revoked,
                KeyRefusal::Expired => Refusal::Expired,
                KeyRefusal::MissingScope => Refusal::MissingScope(self.scope),
            },
        }
    }
}

/// A key that was checked for the scope `S` and may act in its vault.
///
/// Only [`authenticate`] makes one, from the row the lookup returned, so
/// holding a `Principal<Admin>` is the proof that the key was checked for
/// `admin`. A row can be built by any code, because [`ApiKey`] has public
/// fields: what keeps other code of the HTTP layer from forging a principal is
/// that `arch-lint.toml` denies it `authenticate` and `ApiKey`; only the
/// extractor calls it.
#[derive(Debug, Clone)]
pub struct Principal<S: RequiredScope> {
    key_id: KeyId,
    vault: VaultId,
    scopes: Scopes,
    scope: PhantomData<fn() -> S>,
}

impl<S: RequiredScope> Principal<S> {
    /// The key that authenticated.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The vault of the key: the vault of every request it makes.
    pub fn vault(&self) -> VaultId {
        self.vault
    }

    /// Everything the key may do, which includes `S`.
    pub fn scopes(&self) -> Scopes {
        self.scopes
    }

    /// The use of the key by a request made at `now`: what the extractor
    /// records after [`authenticate`] succeeded.
    pub fn used_at(&self, now: Timestamp) -> KeyUse {
        KeyUse {
            key_id: self.key_id,
            at: now,
        }
    }
}

/// That the key authenticated a request at a time. Only
/// [`Principal::used_at`] makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUse {
    key_id: KeyId,
    at: Timestamp,
}

impl KeyUse {
    /// The key that was used.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The time of the request.
    pub fn at(&self) -> Timestamp {
        self.at
    }
}

/// Whether a stored key may do what `scope` allows at `now`, once its hash has
/// matched: revoked, expired, or lacking the scope are the refusals, checked in
/// that order.
///
/// It is the one place that decides it. [`authenticate`] calls it for the key a
/// request presented, and the transaction that stores the first key of a vault
/// calls it for each key the vault holds, so a key is usable for the one and
/// for the other by the same rule. The answer is [`authenticate`]'s, not a
/// `bool`: it says which of the three refused. It looks at no hash, so it
/// answers for a row whatever token it was made from.
pub fn check_usable(key: &ApiKey, scope: Scope, now: Timestamp) -> Result<(), KeyRefusal> {
    if key.revoked_at.is_some() {
        return Err(KeyRefusal::Revoked);
    }
    if key.expires_at.is_some_and(|expires_at| expires_at <= now) {
        return Err(KeyRefusal::Expired);
    }
    if !key.scopes.contains(scope) {
        return Err(KeyRefusal::MissingScope);
    }
    Ok(())
}

/// Whether the token with hash `presented` may do what scope `S` allows at
/// `now`, given the row `found` that the lookup by that hash returned, passed
/// in as it came.
///
/// This is the one function that decides it; its flow and the order of the
/// checks are in the module doc. The part that needs no hash, whether a stored
/// key is usable for a scope at a time, is [`check_usable`], which it calls.
pub fn authenticate<S: RequiredScope>(
    found: Option<&ApiKey>,
    presented: &TokenHash,
    now: Timestamp,
) -> Result<Principal<S>, AuthFailure> {
    let failure = |key: FailedKey| AuthFailure {
        key,
        scope: S::SCOPE,
        at: now,
    };
    let Some(key) = found else {
        return Err(failure(FailedKey::Unknown));
    };
    if key.secret_hash != *presented {
        return Err(failure(FailedKey::Unknown));
    }
    let known = |reason: KeyRefusal| {
        failure(FailedKey::Known {
            key: key.key_id,
            vault: key.vault,
            reason,
        })
    };
    check_usable(key, S::SCOPE, now).map_err(known)?;
    Ok(Principal {
        key_id: key.key_id,
        vault: key.vault,
        scopes: key.scopes,
        scope: PhantomData,
    })
}

#[cfg(test)]
mod tests {
    use super::super::scope::{Admin, Ingest, Read};
    use super::super::token::{Token, TokenEnv};
    use super::*;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn token() -> Token {
        Token::generate(&TokenEnv::default(), [7; 32])
    }

    fn key_of(token: &Token, scopes: &[Scope]) -> ApiKey {
        ApiKey {
            key_id: KeyId::from_uuid(Uuid::from_bytes([1; 16])),
            vault: VaultId::from_array([2; VaultId::LEN]),
            prefix: token.prefix(),
            secret_hash: token.hash(),
            label: KeyLabel::new("collector").unwrap(),
            scopes: Scopes::new(scopes.iter().copied()).unwrap(),
            created_at: time(0),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            issued_by: None,
        }
    }

    const NOW: i64 = 1_000;

    #[test]
    fn no_row_and_a_row_of_another_hash_are_both_unknown() {
        let token = token();
        let hash = token.hash();
        let none = authenticate::<Read>(None, &hash, time(NOW)).unwrap_err();
        assert_eq!(none.refusal(), Refusal::Unknown);
        assert_eq!(none.key(), FailedKey::Unknown);
        let other = Token::generate(&TokenEnv::default(), [8; 32]);
        let row = key_of(&other, &[Scope::Read]);
        let another_hash = authenticate::<Read>(Some(&row), &hash, time(NOW)).unwrap_err();
        assert_eq!(another_hash.refusal(), Refusal::Unknown);
        assert_eq!(
            another_hash.key(),
            FailedKey::Unknown,
            "a row of another hash is of another key, so it is not named"
        );
    }

    #[test]
    fn a_refusal_names_its_key_vault_and_reason_the_route_scope_and_the_time() {
        let token = token();
        let hash = token.hash();

        let mut revoked = key_of(&token, &[Scope::Read]);
        revoked.revoked_at = Some(time(5));
        let failure = authenticate::<Read>(Some(&revoked), &hash, time(NOW)).unwrap_err();
        assert_eq!(
            failure.key(),
            FailedKey::Known {
                key: revoked.key_id,
                vault: revoked.vault,
                reason: KeyRefusal::Revoked,
            }
        );
        assert_eq!(failure.scope(), Scope::Read);
        assert_eq!(failure.at(), time(NOW));

        let mut expired = key_of(&token, &[Scope::Ingest]);
        expired.expires_at = Some(time(NOW));
        let failure = authenticate::<Ingest>(Some(&expired), &hash, time(NOW + 7)).unwrap_err();
        assert_eq!(
            failure.key(),
            FailedKey::Known {
                key: expired.key_id,
                vault: expired.vault,
                reason: KeyRefusal::Expired,
            }
        );
        assert_eq!(failure.scope(), Scope::Ingest);
        assert_eq!(failure.at(), time(NOW + 7));

        let under_scoped = key_of(&token, &[Scope::Ingest]);
        let failure = authenticate::<Admin>(Some(&under_scoped), &hash, time(NOW)).unwrap_err();
        assert_eq!(
            failure.key(),
            FailedKey::Known {
                key: under_scoped.key_id,
                vault: under_scoped.vault,
                reason: KeyRefusal::MissingScope,
            }
        );
        assert_eq!(failure.scope(), Scope::Admin, "the scope that is missing");
        assert_eq!(failure.refusal(), Refusal::MissingScope(Scope::Admin));
    }

    #[test]
    fn a_failure_shows_no_hash() {
        let token = token();
        let hash = token.hash();
        let mut row = key_of(&token, &[Scope::Read]);
        row.revoked_at = Some(time(5));
        let shown = format!(
            "{:?}",
            authenticate::<Read>(Some(&row), &hash, time(NOW)).unwrap_err()
        );
        let hex: String = hash
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(!shown.contains(&hex), "{shown}");
        assert!(!shown.contains(&token.expose()), "{shown}");
        assert!(!shown.contains("secret_hash"), "{shown}");
    }

    #[test]
    fn a_key_that_may_do_it_gives_a_principal_of_its_vault() {
        let token = token();
        let row = key_of(&token, &[Scope::Read, Scope::Ingest]);
        let principal = authenticate::<Read>(Some(&row), &token.hash(), time(NOW)).unwrap();
        assert_eq!(principal.key_id(), row.key_id);
        assert_eq!(principal.vault(), row.vault);
        assert_eq!(principal.scopes(), row.scopes);
        let ingest = authenticate::<Ingest>(Some(&row), &token.hash(), time(NOW)).unwrap();
        assert_eq!(ingest.vault(), row.vault);
    }

    #[test]
    fn a_revoked_key_is_refused_whatever_its_revocation_time() {
        let token = token();
        for revoked in [-1, 0, NOW - 1, NOW, NOW + 1_000_000] {
            let mut row = key_of(&token, &[Scope::Read]);
            row.revoked_at = Some(time(revoked));
            assert_eq!(
                authenticate::<Read>(Some(&row), &token.hash(), time(NOW))
                    .unwrap_err()
                    .refusal(),
                Refusal::Revoked,
                "revoked at {revoked}"
            );
        }
    }

    #[test]
    fn a_key_is_expired_from_the_instant_of_its_expiry() {
        let token = token();
        let mut row = key_of(&token, &[Scope::Read]);
        row.expires_at = Some(time(NOW));
        assert_eq!(
            authenticate::<Read>(Some(&row), &token.hash(), time(NOW))
                .unwrap_err()
                .refusal(),
            Refusal::Expired
        );
        assert_eq!(
            authenticate::<Read>(Some(&row), &token.hash(), time(NOW + 1))
                .unwrap_err()
                .refusal(),
            Refusal::Expired
        );
        assert!(authenticate::<Read>(Some(&row), &token.hash(), time(NOW - 1)).is_ok());
    }

    #[test]
    fn each_missing_scope_is_refused_by_the_marker_that_asked() {
        let token = token();
        let hash = token.hash();
        let ingest_only = key_of(&token, &[Scope::Ingest]);
        assert_eq!(
            authenticate::<Read>(Some(&ingest_only), &hash, time(NOW))
                .unwrap_err()
                .refusal(),
            Refusal::MissingScope(Scope::Read)
        );
        assert_eq!(
            authenticate::<Admin>(Some(&ingest_only), &hash, time(NOW))
                .unwrap_err()
                .refusal(),
            Refusal::MissingScope(Scope::Admin)
        );
        let admin_only = key_of(&token, &[Scope::Admin]);
        assert_eq!(
            authenticate::<Ingest>(Some(&admin_only), &hash, time(NOW))
                .unwrap_err()
                .refusal(),
            Refusal::MissingScope(Scope::Ingest)
        );
        assert_eq!(
            authenticate::<Read>(Some(&admin_only), &hash, time(NOW))
                .unwrap_err()
                .refusal(),
            Refusal::MissingScope(Scope::Read)
        );
    }

    #[test]
    fn the_refusals_are_checked_in_order() {
        let token = token();
        let mut row = key_of(&token, &[Scope::Ingest]);
        row.revoked_at = Some(time(5));
        row.expires_at = Some(time(5));
        assert_eq!(
            authenticate::<Read>(Some(&row), &token.hash(), time(NOW))
                .unwrap_err()
                .refusal(),
            Refusal::Revoked
        );
        row.revoked_at = None;
        assert_eq!(
            authenticate::<Read>(Some(&row), &token.hash(), time(NOW))
                .unwrap_err()
                .refusal(),
            Refusal::Expired
        );
    }

    #[test]
    fn a_use_names_the_key_that_authenticated_and_the_time_given() {
        let token = token();
        let row = key_of(&token, &[Scope::Admin]);
        let principal = authenticate::<Admin>(Some(&row), &token.hash(), time(NOW)).unwrap();
        let usage = principal.used_at(time(NOW + 5));
        assert_eq!(usage.key_id(), row.key_id);
        assert_eq!(usage.at(), time(NOW + 5));
    }

    #[test]
    fn a_stored_key_is_usable_for_a_scope_at_a_time_as_authenticate_says() {
        let token = token();
        let hash = token.hash();
        let cases = {
            let usable = key_of(&token, &[Scope::Read, Scope::Admin]);
            let mut revoked = key_of(&token, &[Scope::Admin]);
            revoked.revoked_at = Some(time(5));
            let mut expired_at_now = key_of(&token, &[Scope::Admin]);
            expired_at_now.expires_at = Some(time(NOW));
            let mut not_yet = key_of(&token, &[Scope::Admin]);
            not_yet.expires_at = Some(time(NOW + 1));
            let without_scope = key_of(&token, &[Scope::Ingest, Scope::Read]);
            let mut every_refusal = key_of(&token, &[Scope::Ingest]);
            every_refusal.revoked_at = Some(time(5));
            every_refusal.expires_at = Some(time(5));
            [
                (usable, Ok(())),
                (revoked, Err(KeyRefusal::Revoked)),
                (expired_at_now, Err(KeyRefusal::Expired)),
                (not_yet, Ok(())),
                (without_scope, Err(KeyRefusal::MissingScope)),
                (every_refusal, Err(KeyRefusal::Revoked)),
            ]
        };
        for (key, expected) in cases {
            assert_eq!(check_usable(&key, Scope::Admin, time(NOW)), expected);
            // `authenticate` gives the answer the function gives, as its failure.
            let answered = authenticate::<Admin>(Some(&key), &hash, time(NOW));
            match expected {
                Ok(()) => assert!(answered.is_ok()),
                Err(reason) => match answered.unwrap_err().key() {
                    FailedKey::Known { reason: given, .. } => assert_eq!(given, reason),
                    FailedKey::Unknown => panic!("the key is known"),
                },
            }
        }
    }

    #[test]
    fn a_label_follows_its_rule() {
        assert_eq!(KeyLabel::new("").unwrap_err(), LabelError::Empty);
        assert_eq!(
            KeyLabel::new("x".repeat(101)).unwrap_err(),
            LabelError::TooLong
        );
        assert_eq!(KeyLabel::new("a\nb").unwrap_err(), LabelError::Control);
        assert_eq!(KeyLabel::new("a\u{7f}").unwrap_err(), LabelError::Control);
        assert!(KeyLabel::new("x".repeat(100)).is_ok());
        // A character counts once, whatever its width in bytes.
        assert!(KeyLabel::new("\u{3042}".repeat(100)).is_ok());
        assert_eq!(
            KeyLabel::new("collector 2").unwrap().as_str(),
            "collector 2"
        );
    }

    #[test]
    fn a_key_id_has_one_written_form() {
        let id = KeyId::from_uuid(Uuid::from_bytes([0xAB; 16]));
        let text = id.to_string();
        assert_eq!(text, "abababab-abab-abab-abab-abababababab");
        assert_eq!(text.parse::<KeyId>(), Ok(id));
        assert_eq!(text.to_uppercase().parse::<KeyId>(), Ok(id));
        for bad in [
            "",
            "abababababababababababababababab",
            "{abababab-abab-abab-abab-abababababab}",
        ] {
            assert_eq!(bad.parse::<KeyId>(), Err(KeyIdError), "{bad:?}");
        }
        assert_eq!(format!("{id:?}"), format!("KeyId({text})"));
    }
}
