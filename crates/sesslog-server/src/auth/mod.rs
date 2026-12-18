//! The pure domain of API keys: what a token, a key and a scope are, and the one
//! decision of who may do what now, [`authenticate`].
//!
//! Nothing here reaches the outside world. The time is an argument, the 32
//! random bytes of a token are an argument, and the lookup of a key is done by
//! the caller, whose answer is passed in as it came. `arch-lint.toml` keeps
//! the environment, files, the network, the clock, the runtime, the database,
//! HTTP types and the random source out of this module. SHA-256 and the
//! constant-time comparison come from audited crates (`ring`, `subtle`); no
//! cryptographic primitive is written here.
//!
//! The submodules decide one thing each: `token` the text of a token and what
//! is kept of it, `scope` what a key may do and the types a route names it by,
//! and `key` the stored key and the decision.
//!
//! # Flow
//!
//! ```text
//! header text ──> Token::parse ──> Token ──> hash() ──> TokenHash ──> KeyStore::find_key
//!                                                                          │ Option<ApiKey>
//!                                                                          ▼
//!                         authenticate::<S>(found, &hash, now) ──> Principal<S>  or  AuthFailure
//!                                                                      │ used_at(now)
//!                                                                      ▼
//!                                                                   KeyUse
//! ```
//!
//! # Invariants
//!
//! - A token is `slk_<env>_<secret>` with 256 random bits, kept only as its
//!   SHA-256 and compared in constant time, and never shown by `Debug` or
//!   `Display` (`token` says how).
//! - The decision of [`authenticate`] is made once and in one place; a
//!   [`Principal`] is the proof of it, typed by the scope it was checked for.
//!   Whether a stored key is usable for a scope at a time (not revoked, not
//!   expired, with the scope) is one function, [`check_usable`], which
//!   [`authenticate`] calls and which the store of a vault's first key calls
//!   for each key the vault holds; nothing decides it a second time.
//! - A [`TokenDigest`] is the prefix and the hash of a token, with one text
//!   form: what `sesslog-server key draw` prints and `admin key first` stores.
//! - Scopes are independent (`scope` says which they are).
//!
//! # Errors
//!
//! [`AuthFailure`] is why a token that parsed may not act (which key, if any,
//! and the bare [`Refusal`] it reads out as); [`TokenError`],
//! [`EnvError`], [`ScopeError`], [`LabelError`], [`KeyIdError`] and
//! [`TokenHashError`] say which rule a value broke. None holds a part of the
//! text it refused.

mod key;
mod scope;
mod token;

pub use key::{
    ApiKey, AuthFailure, FailedKey, KeyId, KeyIdError, KeyLabel, KeyRefusal, KeyUse, LabelError,
    Principal, Refusal, authenticate, check_usable,
};
pub use scope::{Admin, Ingest, Read, RequiredScope, Scope, ScopeError, Scopes};
pub use token::{
    DigestError, EnvError, KeyPrefix, Token, TokenDigest, TokenEnv, TokenError, TokenHash,
    TokenHashError,
};
