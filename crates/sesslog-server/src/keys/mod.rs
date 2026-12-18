//! The key port and the one use case of key administration: [`KeyStore`],
//! the reaches an admin call carries, and [`issue_key`].
//!
//! The port is declared here, by its consumers (the extractor of the HTTP layer
//! and the command line), and implemented by [`PgStore`](crate::PgStore) in the
//! child module `pg`. The pure rules of a key are in [`auth`](crate::auth); this
//! module holds what needs a store, a random source or a reach.
//!
//! # Reaches
//!
//! The reach of an admin call is passed through the port itself, so that
//! nothing below the handler takes a vault or a scope value of the caller's
//! choosing:
//!
//! - [`VaultReach`]: one vault, and the key that acts. [`VaultReach::of`] makes
//!   one from a [`Principal<Admin>`](crate::auth::Principal), which is the proof
//!   that the key was checked for `admin` (only `authenticate` makes one, from
//!   the row the lookup returned; `arch-lint.toml` keeps the HTTP code other
//!   than the extractor from calling it); its vault and issuer are the
//!   principal's. [`DeploymentReach::for_vault`] makes one for the command, with
//!   no issuer.
//! - [`DeploymentReach`]: every vault. Only
//!   [`PgStore::deployment_reach`](crate::PgStore::deployment_reach) makes one,
//!   and the command line is its one caller.
//! - [`Reach`] is sealed, so the two reaches are all there are. It reads out as
//!   a [`ReachScope`], a plain value a store uses to bound its statement; no
//!   port method takes a `ReachScope`. It also says who acts
//!   ([`Reach::issuer`]): the admin key of a [`VaultReach::of`], and none for
//!   the command. What an audit event records as its actor is derived from that
//!   by the `audit` module, so this module names nothing of `audit`.
//!
//! What may build a reach is a matter of Rust's privacy, which is by module
//! tree: [`DeploymentReach`], [`NewKey`] and the sealing module are private to
//! this module and its child `pg`, and `http`, a sibling, cannot build them.
//! **Their constructors must stay private to `keys`; never widen one to
//! `pub(crate)`.** The `compile_fail` doc tests below compile as an outside
//! crate and so cannot see such a widening; the privacy rule is what holds it.
//!
//! # Flow
//!
//! ```text
//! issue_key(store, &VaultReach, now, IssueRequest)
//!    │ expires_at <= now ──────────────> AdminError::ExpiryInPast
//!    │ draw 32 + 10 random bytes ──────> AdminError::Random (the OS source failed)
//!    ▼
//! Token::generate ──> NewKey { key id (v7), prefix, hash, label, scopes, times }
//!    │ KeyStore::insert_key(&reach, new)   the vault and the issuer are the reach's;
//!    │                                     the key and its event are stored together
//!    ▼                                     KeyStoreError ──> AdminError::Store
//! IssuedKey { key, token }                 the only time the token is shown
//!
//! list_keys(&reach)            the keys of the reach: one vault, or all
//! revoke_key(&reach, id, now)  Revoked / AlreadyRevoked (the first time is kept) /
//!                              NotFound (also for a key outside the reach; nothing
//!                              is recorded then)
//! find_key(&hash)              the row of a presented token; decides nothing
//! record_use(&KeyUse)          the last use of the key that authenticated
//!
//! draw_token(&TokenEnv)        the one place a token is drawn: issue_key and `key draw` call it
//!
//! PgStore::store_first_key(&DeploymentReach, vault, label, &TokenDigest, now)    not of the port
//!    BEGIN ── the vault's row made when it is not there, and locked ── the vault's keys read ──
//!    usable_admin(&keys, now)    check_usable(key, admin, now) of each key: the rule of authenticate
//!       ├─ one is usable ──> FirstKeyOutcome::HasUsableAdmin(its id), nothing stored
//!       └─ none ──> one key of the scope `admin` alone, the digest's prefix and hash, no expiry,
//!                   no issuer, and the event of a key issued by the deployment ── COMMIT
//!                   ──> FirstKeyOutcome::Stored(key)
//! ```
//!
//! # Invariants
//!
//! - Every method of the port that acts on keys takes a reach, never a vault,
//!   except [`KeyStore::find_key`], the lookup by hash that authentication makes
//!   before any principal exists (it answers only for the token presented), and
//!   [`KeyStore::record_use`], whose argument only `auth` makes.
//! - The token exists in [`IssuedKey`] and nowhere else here: a [`NewKey`] and
//!   an [`ApiKey`] hold its hash and prefix.
//! - The randomness of a token is the one this crate draws, from the operating
//!   system's source (`ring::rand::SystemRandom`).
//! - A key issued for a vault that has no entries yet makes the vault's row.
//! - A key can expire only in the future: an expiry at or before the time of
//!   issue is refused.
//! - The first key of a vault is stored through the deployment's reach by an
//!   inherent method of the PostgreSQL store, never through the port, so no
//!   route reaches it. It is stored only while no key of the vault is usable
//!   for `admin` by [`check_usable`], the judgement `authenticate` makes, asked
//!   in Rust of the rows read under the lock of the vault's row; the
//!   transaction's SQL compares no time and no scope. Its scope is `admin`
//!   alone, because an admin key issues every other key through a route.
//! - A key change and the audit event that records it are stored together or
//!   not at all, whoever makes the change (the service or the command): the
//!   port's implementation writes both in one transaction. The `audit` module
//!   says what the event holds.
//!
//! # Errors
//!
//! [`KeyStoreError`] has the meanings of the store's two variants of the same
//! names, and `Backend` is also what a change answers when its event could not
//! be stored, because the change was then not made; [`AdminError`] is what
//! issuing a key can refuse.

use std::error::Error;
use std::future::Future;

use ring::rand::{SecureRandom, SystemRandom};
use sesslog_core::domain::{Timestamp, VaultId};
use uuid::Builder;

use crate::auth::{
    Admin, ApiKey, KeyId, KeyLabel, KeyPrefix, KeyUse, Principal, Scope, Scopes, Token, TokenEnv,
    TokenHash, check_usable,
};

mod pg;

/// Keeps [`Reach`] from being implemented outside this module. **It must stay
/// private to `keys`; never widen it to `pub(crate)`.**
mod sealed {
    /// The supertrait only `keys` and its child `pg` can name.
    pub trait Sealed {}
}

/// What a reach covers, as a plain value a store reads out of a [`Reach`] to
/// bound its statement.
///
/// It can be built anywhere and is harmless: no method of the port takes one,
/// so building one gives no reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachScope {
    /// The keys of this one vault.
    Vault(VaultId),
    /// The keys of every vault.
    Deployment,
}

/// The vaults an admin call reaches. Sealed: [`VaultReach`] and
/// [`DeploymentReach`] are the only two.
///
/// Code outside this crate cannot implement it:
///
/// ```compile_fail
/// use sesslog_server::keys::{Reach, ReachScope};
///
/// use sesslog_server::auth::KeyId;
///
/// struct Anywhere;
/// impl Reach for Anywhere {
///     fn scope(&self) -> ReachScope {
///         ReachScope::Deployment
///     }
///     fn issuer(&self) -> Option<KeyId> {
///         None
///     }
/// }
/// ```
///
/// Nor can another module of this crate, such as `http`: the supertrait is in a
/// module private to `keys`. That module must stay private to `keys`, never
/// `pub(crate)`.
pub trait Reach: sealed::Sealed + Send + Sync {
    /// What the reach covers.
    fn scope(&self) -> ReachScope;

    /// The admin key that acts through this reach, or `None` for the command
    /// line. It is what a key change records as its actor.
    fn issuer(&self) -> Option<KeyId>;
}

/// One vault, and the key that acts in it.
///
/// Made by [`VaultReach::of`] for a principal checked for `admin`, or by
/// [`DeploymentReach::for_vault`] for the command. It has no other
/// constructor, and its fields are private to `keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultReach {
    vault: VaultId,
    issuer: Option<KeyId>,
}

impl VaultReach {
    /// The reach of a key that was checked for `admin`: its own vault, with
    /// the key as the issuer of what it issues. It cannot fail: the type of the
    /// principal says the check was made.
    pub fn of(principal: &Principal<Admin>) -> Self {
        Self {
            vault: principal.vault(),
            issuer: Some(principal.key_id()),
        }
    }

    /// The vault of the reach.
    pub fn vault(&self) -> VaultId {
        self.vault
    }

    /// The admin key that acts, or `None` for the command line.
    pub fn issuer(&self) -> Option<KeyId> {
        self.issuer
    }
}

impl sealed::Sealed for VaultReach {}

impl Reach for VaultReach {
    fn scope(&self) -> ReachScope {
        ReachScope::Vault(self.vault)
    }

    fn issuer(&self) -> Option<KeyId> {
        self.issuer
    }
}

/// Every vault of the deployment. Only
/// [`PgStore::deployment_reach`](crate::PgStore::deployment_reach) makes one.
///
/// Code outside this crate cannot build one:
///
/// ```compile_fail
/// use sesslog_server::keys::DeploymentReach;
///
/// let _ = DeploymentReach(());
/// ```
///
/// ```compile_fail
/// use sesslog_server::keys::DeploymentReach;
///
/// let _ = DeploymentReach::new();
/// ```
///
/// Nor can the module `http`, which is outside `keys` in the same sense
/// (Rust's privacy is by module tree, not by crate). The constructor is private
/// to `keys` and must never become `pub(crate)`: the tests above cannot tell,
/// because a doc test is an outside crate either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentReach(());

impl DeploymentReach {
    /// The reach of every vault. Private to `keys`, and so to its child `pg`
    /// alone; never `pub(crate)`.
    fn new() -> Self {
        Self(())
    }

    /// The reach of one vault of the deployment, with no issuer: what the
    /// command uses to issue and list the keys of a vault.
    pub fn for_vault(&self, vault: VaultId) -> VaultReach {
        VaultReach {
            vault,
            issuer: None,
        }
    }
}

impl sealed::Sealed for DeploymentReach {}

impl Reach for DeploymentReach {
    fn scope(&self) -> ReachScope {
        ReachScope::Deployment
    }

    fn issuer(&self) -> Option<KeyId> {
        None
    }
}

/// The row of a key to insert: everything but the vault and the issuer, which
/// come from the [`VaultReach`] given beside it.
///
/// Only [`issue_key`] builds one. Its fields are private to `keys`, and so is
/// its constructor; the getters are for a store implementation outside this
/// module.
///
/// Code outside this crate cannot build one:
///
/// ```compile_fail
/// use sesslog_server::keys::NewKey;
///
/// let _ = NewKey::new;
/// ```
///
/// The constructor must stay private to `keys`, never `pub(crate)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    key_id: KeyId,
    prefix: KeyPrefix,
    secret_hash: TokenHash,
    label: KeyLabel,
    scopes: Scopes,
    created_at: Timestamp,
    expires_at: Option<Timestamp>,
}

impl NewKey {
    /// The key to store. Private to `keys`; never `pub(crate)`.
    fn new(parts: NewKeyParts) -> Self {
        Self {
            key_id: parts.key_id,
            prefix: parts.prefix,
            secret_hash: parts.secret_hash,
            label: parts.label,
            scopes: parts.scopes,
            created_at: parts.created_at,
            expires_at: parts.expires_at,
        }
    }

    /// The identifier of the key.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// What tells the key apart.
    pub fn prefix(&self) -> &KeyPrefix {
        &self.prefix
    }

    /// The SHA-256 of the token.
    pub fn secret_hash(&self) -> &TokenHash {
        &self.secret_hash
    }

    /// What a person calls the key.
    pub fn label(&self) -> &KeyLabel {
        &self.label
    }

    /// What the key may do.
    pub fn scopes(&self) -> Scopes {
        self.scopes
    }

    /// When the key was made.
    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// When the key stops working.
    pub fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }
}

/// The parts of a [`NewKey`], so that its one constructor does not take seven
/// arguments.
struct NewKeyParts {
    key_id: KeyId,
    prefix: KeyPrefix,
    secret_hash: TokenHash,
    label: KeyLabel,
    scopes: Scopes,
    created_at: Timestamp,
    expires_at: Option<Timestamp>,
}

/// What became of a revoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// The key was revoked now, at this time.
    Revoked(Timestamp),
    /// The key had been revoked at this earlier time, which is kept.
    AlreadyRevoked(Timestamp),
    /// No key of the reach has this identifier. A key of another vault is
    /// not found.
    NotFound,
}

/// A key store could not do what it was asked.
///
/// The two variants have the meanings of the store's own of the same names.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// The backend failed or could not be reached. A retry may help.
    #[error("the key store backend failed")]
    Backend(#[source] Box<dyn Error + Send + Sync>),
    /// A stored key does not read back as a domain value, such as a scope no
    /// version of the service knows. Reading again returns the same value.
    #[error("a stored key is not a domain value")]
    Corrupt(#[source] Box<dyn Error + Send + Sync>),
}

/// The key port: the rows of `api_keys`, and nothing that decides.
///
/// The decisions are [`authenticate`](crate::auth::authenticate)'s, and the
/// reaches are the ones this module makes. A store implementation outside the
/// crate (a test's) reads a [`NewKey`] through its getters and a reach through
/// [`Reach::scope`].
pub trait KeyStore: Send + Sync {
    /// The row of the key whose token hashes to `hash`, as it is, or `None`.
    /// It decides nothing: it answers only for the token presented, before any
    /// principal exists, and [`authenticate`](crate::auth::authenticate)
    /// decides what the row means.
    fn find_key(
        &self,
        hash: &TokenHash,
    ) -> impl Future<Output = Result<Option<ApiKey>, KeyStoreError>> + Send;

    /// Records that the key `usage` names authenticated a request at its time:
    /// the key's last use is the later of the stored value and this time, so
    /// two writes that finish out of order never move it back.
    ///
    /// It takes no reach, because a [`KeyUse`] is made only by `auth`, for the
    /// principal that authenticated.
    fn record_use(&self, usage: &KeyUse) -> impl Future<Output = Result<(), KeyStoreError>> + Send;

    /// Stores a new key in the vault of `reach`, with the reach's issuer as
    /// `issued_by`. The vault's row is made in the same statement when it does
    /// not exist, so a key can be issued before the vault's first entry.
    ///
    /// The key and the audit event of its issue are stored together or not at
    /// all: when the event cannot be stored the key is not, and the error says
    /// the backend failed.
    fn insert_key(
        &self,
        reach: &VaultReach,
        key: NewKey,
    ) -> impl Future<Output = Result<(), KeyStoreError>> + Send;

    /// The keys of the reach, one vault or every vault, in the order they were
    /// made.
    fn list_keys(
        &self,
        reach: &impl Reach,
    ) -> impl Future<Output = Result<Vec<ApiKey>, KeyStoreError>> + Send;

    /// Revokes the key `key_id` at `now` when it is within the reach, and keeps
    /// the first time when it was already revoked. A key outside the reach is
    /// [`RevokeOutcome::NotFound`], and nothing is recorded for it.
    ///
    /// A revoke of a key within the reach, including one already revoked, is
    /// stored together with its audit event or not at all, as for
    /// [`KeyStore::insert_key`].
    fn revoke_key(
        &self,
        reach: &impl Reach,
        key_id: KeyId,
        now: Timestamp,
    ) -> impl Future<Output = Result<RevokeOutcome, KeyStoreError>> + Send;
}

/// What a person asks for when a key is issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    /// What a person calls the key.
    pub label: KeyLabel,
    /// What the key may do.
    pub scopes: Scopes,
    /// When the key stops working; `None` for a key that does not expire.
    pub expires_at: Option<Timestamp>,
    /// The `<env>` label of its token.
    pub env: TokenEnv,
}

/// A key just issued, with its token: the only time the token exists outside
/// the request that presents it.
#[derive(Debug, Clone)]
pub struct IssuedKey {
    key: ApiKey,
    token: Token,
}

impl IssuedKey {
    /// The key as stored: it holds the hash of the token.
    pub fn key(&self) -> &ApiKey {
        &self.key
    }

    /// The token, to hand to the person who asked for the key.
    pub fn token(&self) -> &Token {
        &self.token
    }
}

/// Issuing a key was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    /// The expiry is at or before the time of issue.
    #[error("the expiry is not in the future")]
    ExpiryInPast,
    /// The operating system's random source failed while the token was made.
    #[error("the random source failed")]
    Random,
    /// The key store failed.
    #[error("the key store failed")]
    Store(#[from] KeyStoreError),
}

/// Issues a key in the vault of `reach` at `now`: refuses an expiry that is not
/// in the future, draws the token, builds the row, and stores it.
///
/// The vault and the issuer of the key are the reach's, so a request names no
/// vault. The token is returned once, in the [`IssuedKey`]; only its hash is
/// stored.
pub async fn issue_key<S: KeyStore>(
    store: &S,
    reach: &VaultReach,
    now: Timestamp,
    request: IssueRequest,
) -> Result<IssuedKey, AdminError> {
    if request
        .expires_at
        .is_some_and(|expires_at| expires_at <= now)
    {
        return Err(AdminError::ExpiryInPast);
    }
    let (token, key_id) = draw(&request.env, now)?;
    let new = NewKey::new(NewKeyParts {
        key_id,
        prefix: token.prefix(),
        secret_hash: token.hash(),
        label: request.label,
        scopes: request.scopes,
        created_at: now,
        expires_at: request.expires_at,
    });
    let key = ApiKey {
        key_id,
        vault: reach.vault,
        prefix: new.prefix.clone(),
        secret_hash: new.secret_hash,
        label: new.label.clone(),
        scopes: new.scopes,
        created_at: now,
        expires_at: new.expires_at,
        revoked_at: None,
        last_used_at: None,
        issued_by: reach.issuer,
    };
    store.insert_key(reach, new).await?;
    Ok(IssuedKey { key, token })
}

/// Draws a token of this environment label: 32 bytes from the operating
/// system's random source.
///
/// This is the one place a token is drawn. [`issue_key`] draws through it, and
/// so does the command that draws the token of a vault's first key
/// (`sesslog-server key draw`), which opens no database and stores nothing.
///
/// # Errors
///
/// [`AdminError::Random`] when the operating system's source failed.
pub fn draw_token(env: &TokenEnv) -> Result<Token, AdminError> {
    let mut secret = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| AdminError::Random)?;
    Ok(Token::generate(env, secret))
}

/// The identifier of a key being made at `now`: a UUID version 7, 10 random
/// bytes from the operating system's source and the time.
fn draw_key_id(now: Timestamp) -> Result<KeyId, AdminError> {
    let mut id_random = [0_u8; 10];
    SystemRandom::new()
        .fill(&mut id_random)
        .map_err(|_| AdminError::Random)?;
    // A time before 1970 has no millisecond count; version 7 then holds 0.
    // arch-lint: allow(no-silent-result-drop) reason="a time before 1970 has no millisecond count, and version 7 then holds 0 by design"
    let millis = u64::try_from(now.unix_micros() / 1_000).unwrap_or_default();
    let uuid = Builder::from_unix_timestamp_millis(millis, &id_random).into_uuid();
    Ok(KeyId::from_uuid(uuid))
}

/// The token and the key id of a key being issued.
fn draw(env: &TokenEnv, now: Timestamp) -> Result<(Token, KeyId), AdminError> {
    Ok((draw_token(env)?, draw_key_id(now)?))
}

/// The key of `keys`, the keys of one vault as a store read them, that is
/// usable for the scope `admin` at `now`: the first one, in the order given.
/// A vault may get a first key only when there is none.
///
/// Whether a key is usable is [`check_usable`]'s answer, the one
/// [`authenticate`](crate::auth::authenticate) gives a request; this decides
/// nothing of its own about a key.
pub fn usable_admin(keys: &[ApiKey], now: Timestamp) -> Option<KeyId> {
    keys.iter()
        .find(|key| check_usable(key, Scope::Admin, now).is_ok())
        .map(|key| key.key_id)
}

/// What storing the first key of a vault came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstKeyOutcome {
    /// The vault had no key usable for `admin`; this key is now stored, with
    /// the scope `admin` alone.
    Stored(ApiKey),
    /// The vault has a key usable for `admin`, this one. Nothing was stored.
    HasUsableAdmin(KeyId),
}

/// Storing the first key of a vault failed.
#[derive(Debug, thiserror::Error)]
pub enum FirstKeyError {
    /// The operating system's random source failed while the key's identifier
    /// was made.
    #[error("the random source failed")]
    Random,
    /// The key store failed. The key was not stored.
    #[error("the key store failed")]
    Store(#[from] KeyStoreError),
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use crate::auth::authenticate;

    use super::*;

    fn time(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    const NOW: i64 = 1_700_000_000_000_000;
    const VAULT_A: VaultId = VaultId::from_array([0xA; VaultId::LEN]);
    const VAULT_B: VaultId = VaultId::from_array([0xB; VaultId::LEN]);

    /// A key store in memory, which stores a key as `insert_key` is told and
    /// reads a reach out through `Reach::scope`, as a real one does.
    #[derive(Default)]
    struct MemoryKeys {
        rows: Mutex<Vec<ApiKey>>,
    }

    impl MemoryKeys {
        fn rows(&self) -> MutexGuard<'_, Vec<ApiKey>> {
            self.rows.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    fn within(scope: ReachScope, key: &ApiKey) -> bool {
        match scope {
            ReachScope::Vault(vault) => key.vault == vault,
            ReachScope::Deployment => true,
        }
    }

    impl KeyStore for MemoryKeys {
        async fn find_key(&self, hash: &TokenHash) -> Result<Option<ApiKey>, KeyStoreError> {
            Ok(self
                .rows()
                .iter()
                .find(|key| key.secret_hash == *hash)
                .cloned())
        }

        async fn record_use(&self, usage: &KeyUse) -> Result<(), KeyStoreError> {
            for key in self
                .rows()
                .iter_mut()
                .filter(|key| key.key_id == usage.key_id())
            {
                key.last_used_at = key.last_used_at.max(Some(usage.at()));
            }
            Ok(())
        }

        async fn insert_key(&self, reach: &VaultReach, key: NewKey) -> Result<(), KeyStoreError> {
            self.rows().push(ApiKey {
                key_id: key.key_id(),
                vault: reach.vault(),
                prefix: key.prefix().clone(),
                secret_hash: *key.secret_hash(),
                label: key.label().clone(),
                scopes: key.scopes(),
                created_at: key.created_at(),
                expires_at: key.expires_at(),
                revoked_at: None,
                last_used_at: None,
                issued_by: reach.issuer(),
            });
            Ok(())
        }

        async fn list_keys(&self, reach: &impl Reach) -> Result<Vec<ApiKey>, KeyStoreError> {
            let scope = reach.scope();
            Ok(self
                .rows()
                .iter()
                .filter(|key| within(scope, key))
                .cloned()
                .collect())
        }

        async fn revoke_key(
            &self,
            reach: &impl Reach,
            key_id: KeyId,
            now: Timestamp,
        ) -> Result<RevokeOutcome, KeyStoreError> {
            let scope = reach.scope();
            let mut rows = self.rows();
            let Some(key) = rows
                .iter_mut()
                .find(|key| key.key_id == key_id && within(scope, key))
            else {
                return Ok(RevokeOutcome::NotFound);
            };
            Ok(match key.revoked_at {
                Some(at) => RevokeOutcome::AlreadyRevoked(at),
                None => {
                    key.revoked_at = Some(now);
                    RevokeOutcome::Revoked(now)
                }
            })
        }
    }

    fn request(label: &str, scopes: &[Scope]) -> IssueRequest {
        IssueRequest {
            label: KeyLabel::new(label).unwrap(),
            scopes: Scopes::new(scopes.iter().copied()).unwrap(),
            expires_at: None,
            env: TokenEnv::default(),
        }
    }

    /// The reach a command gets for a vault. The unit tests may build a
    /// deployment reach because they are inside `keys`.
    fn command_reach(vault: VaultId) -> VaultReach {
        DeploymentReach::new().for_vault(vault)
    }

    /// The reach of an admin principal of `vault`, made the way the HTTP layer
    /// makes it: a key issued by the command, authenticated for `admin`, and
    /// read through [`VaultReach::of`].
    async fn admin_reach(store: &MemoryKeys, vault: VaultId) -> (VaultReach, ApiKey) {
        let command = command_reach(vault);
        let issued = issue_key(
            store,
            &command,
            time(NOW),
            request("admin", &[Scope::Admin]),
        )
        .await
        .unwrap();
        let token = issued.token().clone();
        let found = store.find_key(&token.hash()).await.unwrap();
        let principal = authenticate::<Admin>(found.as_ref(), &token.hash(), time(NOW)).unwrap();
        (VaultReach::of(&principal), issued.key().clone())
    }

    #[tokio::test]
    async fn an_issued_key_returns_its_token_once_and_stores_only_its_hash() {
        let store = MemoryKeys::default();
        let reach = command_reach(VAULT_A);
        let issued = issue_key(&store, &reach, time(NOW), request("ci", &[Scope::Ingest]))
            .await
            .unwrap();
        let token = issued.token();
        assert_eq!(issued.key().secret_hash, token.hash());
        assert_eq!(issued.key().prefix, token.prefix());
        assert_eq!(issued.key().vault, VAULT_A);
        assert_eq!(issued.key().created_at, time(NOW));
        assert_eq!(issued.key().issued_by, None);
        assert_eq!(issued.key().revoked_at, None);
        assert_eq!(issued.key().last_used_at, None);

        let stored = store.rows();
        assert_eq!(stored.len(), 1);
        assert_eq!(&stored[0], issued.key());
        let shown = format!("{stored:?}");
        assert!(
            !shown.contains(&token.expose()),
            "the token is not stored: {shown}"
        );
    }

    #[tokio::test]
    async fn the_key_id_is_a_uuid_version_7_of_the_time_of_issue() {
        let store = MemoryKeys::default();
        let reach = command_reach(VAULT_A);
        let issued = issue_key(&store, &reach, time(NOW), request("ci", &[Scope::Read]))
            .await
            .unwrap();
        let uuid = issued.key().key_id.as_uuid();
        assert_eq!(uuid.get_version_num(), 7);
        let millis = u64::try_from(NOW / 1_000).unwrap();
        // The first 48 bits of a version 7 UUID are the Unix time in
        // milliseconds.
        let bytes = uuid.as_bytes();
        let stamped = bytes[..6]
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        assert_eq!(stamped, millis);
    }

    #[tokio::test]
    async fn two_issued_keys_have_other_tokens_and_ids() {
        let store = MemoryKeys::default();
        let reach = command_reach(VAULT_A);
        let first = issue_key(&store, &reach, time(NOW), request("a", &[Scope::Read]))
            .await
            .unwrap();
        let second = issue_key(&store, &reach, time(NOW), request("b", &[Scope::Read]))
            .await
            .unwrap();
        assert_ne!(first.token().hash(), second.token().hash());
        assert_ne!(first.key().key_id, second.key().key_id);
    }

    #[tokio::test]
    async fn an_expiry_at_or_before_the_time_of_issue_is_refused() {
        let store = MemoryKeys::default();
        let reach = command_reach(VAULT_A);
        for expires_at in [NOW - 1, NOW] {
            let mut asked = request("old", &[Scope::Read]);
            asked.expires_at = Some(time(expires_at));
            let refused = issue_key(&store, &reach, time(NOW), asked).await;
            assert!(
                matches!(refused, Err(AdminError::ExpiryInPast)),
                "{expires_at}"
            );
        }
        assert!(store.rows().is_empty(), "a refused key is not stored");
        let mut later = request("later", &[Scope::Read]);
        later.expires_at = Some(time(NOW + 1));
        let issued = issue_key(&store, &reach, time(NOW), later).await.unwrap();
        assert_eq!(issued.key().expires_at, Some(time(NOW + 1)));
    }

    #[tokio::test]
    async fn the_issuer_is_the_principal_through_a_vault_reach_and_none_through_the_command() {
        let store = MemoryKeys::default();
        let (admin, admin_key) = admin_reach(&store, VAULT_A).await;
        assert_eq!(admin.vault(), VAULT_A);
        assert_eq!(admin.issuer(), Some(admin_key.key_id));
        let by_admin = issue_key(
            &store,
            &admin,
            time(NOW),
            request("by-admin", &[Scope::Read]),
        )
        .await
        .unwrap();
        assert_eq!(by_admin.key().issued_by, Some(admin_key.key_id));
        assert_eq!(
            admin_key.issued_by, None,
            "the command issued the admin key"
        );
    }

    #[tokio::test]
    async fn a_vault_reach_lists_and_revokes_only_its_vault() {
        let store = MemoryKeys::default();
        let (reach_a, _) = admin_reach(&store, VAULT_A).await;
        let (reach_b, key_b) = admin_reach(&store, VAULT_B).await;
        issue_key(&store, &reach_a, time(NOW), request("a2", &[Scope::Read]))
            .await
            .unwrap();

        let listed_a = store.list_keys(&reach_a).await.unwrap();
        assert_eq!(listed_a.len(), 2);
        assert!(listed_a.iter().all(|key| key.vault == VAULT_A));
        let listed_b = store.list_keys(&reach_b).await.unwrap();
        assert_eq!(listed_b.len(), 1);

        // Another vault's key is not found through this reach, and stays valid.
        let outcome = store
            .revoke_key(&reach_a, key_b.key_id, time(NOW + 5))
            .await
            .unwrap();
        assert_eq!(outcome, RevokeOutcome::NotFound);
        assert_eq!(store.list_keys(&reach_b).await.unwrap()[0].revoked_at, None);
    }

    #[tokio::test]
    async fn a_deployment_reach_lists_every_vault() {
        let store = MemoryKeys::default();
        admin_reach(&store, VAULT_A).await;
        admin_reach(&store, VAULT_B).await;
        let everywhere = DeploymentReach::new();
        assert_eq!(store.list_keys(&everywhere).await.unwrap().len(), 2);
        let one = everywhere.for_vault(VAULT_B);
        assert_eq!(one.issuer(), None);
        assert_eq!(store.list_keys(&one).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn revoking_twice_keeps_the_first_time_and_an_unknown_key_is_not_found() {
        let store = MemoryKeys::default();
        let everywhere = DeploymentReach::new();
        let (reach, key) = admin_reach(&store, VAULT_A).await;
        let first = store
            .revoke_key(&reach, key.key_id, time(NOW + 1))
            .await
            .unwrap();
        assert_eq!(first, RevokeOutcome::Revoked(time(NOW + 1)));
        let second = store
            .revoke_key(&everywhere, key.key_id, time(NOW + 9))
            .await
            .unwrap();
        assert_eq!(second, RevokeOutcome::AlreadyRevoked(time(NOW + 1)));
        let missing = KeyId::from_uuid(uuid::Uuid::from_bytes([9; 16]));
        let none = store
            .revoke_key(&everywhere, missing, time(NOW))
            .await
            .unwrap();
        assert_eq!(none, RevokeOutcome::NotFound);
    }

    async fn keys_of(store: &MemoryKeys, reach: &VaultReach) -> Vec<ApiKey> {
        store.list_keys(reach).await.unwrap()
    }

    #[test]
    fn a_token_is_drawn_with_its_label_and_two_draws_differ() {
        let env = TokenEnv::new("test").unwrap();
        let first = draw_token(&env).unwrap();
        let second = draw_token(&env).unwrap();
        assert!(first.expose().starts_with("slk_test_"));
        assert!(Token::parse(&first.expose()).is_ok());
        assert_ne!(first.hash(), second.hash());
        assert_ne!(first.expose(), second.expose());
    }

    #[tokio::test]
    async fn a_vault_has_a_usable_admin_key_by_the_rule_of_authenticate() {
        let store = MemoryKeys::default();
        let reach = command_reach(VAULT_A);
        assert_eq!(
            usable_admin(&keys_of(&store, &reach).await, time(NOW)),
            None,
            "no key"
        );

        issue_key(&store, &reach, time(NOW), request("reader", &[Scope::Read]))
            .await
            .unwrap();
        assert_eq!(
            usable_admin(&keys_of(&store, &reach).await, time(NOW)),
            None,
            "a key without the scope admin"
        );

        let mut expiring = request("expiring", &[Scope::Admin]);
        expiring.expires_at = Some(time(NOW + 10));
        let expiring = issue_key(&store, &reach, time(NOW), expiring)
            .await
            .unwrap();
        let id = expiring.key().key_id;
        let held = keys_of(&store, &reach).await;
        assert_eq!(usable_admin(&held, time(NOW)), Some(id));
        assert_eq!(usable_admin(&held, time(NOW + 9)), Some(id));
        assert_eq!(
            usable_admin(&held, time(NOW + 10)),
            None,
            "expired at its time, as for a request"
        );

        let revoked = issue_key(&store, &reach, time(NOW), request("gone", &[Scope::Admin]))
            .await
            .unwrap();
        store
            .revoke_key(&reach, revoked.key().key_id, time(NOW + 1))
            .await
            .unwrap();
        assert_eq!(
            usable_admin(&keys_of(&store, &reach).await, time(NOW + 10)),
            None,
            "a revoked key is not usable"
        );

        let live = issue_key(&store, &reach, time(NOW), request("live", &[Scope::Admin]))
            .await
            .unwrap();
        assert_eq!(
            usable_admin(&keys_of(&store, &reach).await, time(NOW + 10)),
            Some(live.key().key_id)
        );
    }

    #[tokio::test]
    async fn the_use_record_never_moves_the_last_use_back() {
        let store = MemoryKeys::default();
        let (reach, key) = admin_reach(&store, VAULT_A).await;
        let token_hash = key.secret_hash;
        let found = store.find_key(&token_hash).await.unwrap();
        let principal = authenticate::<Admin>(found.as_ref(), &token_hash, time(NOW)).unwrap();
        store
            .record_use(&principal.used_at(time(NOW + 10)))
            .await
            .unwrap();
        store
            .record_use(&principal.used_at(time(NOW + 5)))
            .await
            .unwrap();
        let listed = store.list_keys(&reach).await.unwrap();
        assert_eq!(listed[0].last_used_at, Some(time(NOW + 10)));
    }
}
