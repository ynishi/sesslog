//! What a key may do, as values and as types: [`Scope`], [`Scopes`], and the
//! markers [`Ingest`], [`Read`] and [`Admin`] that a route names in its
//! signature.
//!
//! # Flow
//!
//! ```text
//! a stored key ──> Scopes (the set it holds)
//!
//! a route's handler ──> Authenticated<Read>       the marker is a type parameter
//!                            │ RequiredScope::SCOPE
//!                            ▼
//!                 authenticate::<Read>(..) ──> is Scope::Read in the key's Scopes?
//! ```
//!
//! # Invariants
//!
//! - The scopes are independent: `admin` alone does not read or write entries,
//!   and `ingest` alone reads nothing: it learns of the vault only whether an
//!   entry is held, which the outcome of a put already says, and which
//!   `held` asks without the entry.
//! - A [`Scopes`] is never empty, and is a set: asking twice for one scope is
//!   asking once. It lists its scopes in one order, `ingest`, `read`, `admin`,
//!   which is also the order they are stored in.
//! - The markers are sealed: [`RequiredScope`] cannot be implemented outside
//!   this crate's `auth` module, so a route cannot invent a scope the decision
//!   does not know.
//!
//! # Errors
//!
//! [`ScopeError`] says a name is not a scope, or that a key was asked for with
//! none. Pass one of `ingest`, `read`, `admin`, and at least one.

use std::fmt;
use std::str::FromStr;

/// One thing a key may be allowed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// Put entries: the batch route.
    Ingest,
    /// Read entries and the session list: the get and the scans.
    Read,
    /// Issue, list and revoke the keys of the key's own vault.
    Admin,
}

impl Scope {
    /// Every scope, in the order a [`Scopes`] lists them.
    pub const ALL: [Scope; 3] = [Scope::Ingest, Scope::Read, Scope::Admin];

    /// The name of the scope, which is what is stored and what a client writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ingest => "ingest",
            Self::Read => "read",
            Self::Admin => "admin",
        }
    }

    /// The bit of the scope in a [`Scopes`].
    const fn bit(self) -> u8 {
        match self {
            Self::Ingest => 0b001,
            Self::Read => 0b010,
            Self::Admin => 0b100,
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Scope {
    type Err = ScopeError;

    /// The one place a name becomes a scope. The match is exact, case
    /// included.
    fn from_str(name: &str) -> Result<Self, ScopeError> {
        Self::ALL
            .into_iter()
            .find(|scope| scope.as_str() == name)
            .ok_or(ScopeError::Unknown)
    }
}

/// A scope name or a scope set was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    /// A name is none of `ingest`, `read` and `admin`.
    #[error("a scope is one of ingest, read and admin")]
    Unknown,
    /// A key was asked for with no scope.
    #[error("a key needs at least one scope")]
    Empty,
}

/// A non-empty set of scopes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scopes(u8);

impl Scopes {
    /// Builds the set of these scopes, or [`ScopeError::Empty`] when there are
    /// none.
    pub fn new(scopes: impl IntoIterator<Item = Scope>) -> Result<Self, ScopeError> {
        let bits = scopes
            .into_iter()
            .fold(0_u8, |bits, scope| bits | scope.bit());
        if bits == 0 {
            Err(ScopeError::Empty)
        } else {
            Ok(Self(bits))
        }
    }

    /// The set of this one scope. It cannot fail, since a set of one scope is
    /// not empty: what a first key of a vault holds is the set of `admin`.
    pub const fn only(scope: Scope) -> Self {
        Self(scope.bit())
    }

    /// Builds the set of the scopes these names say: every name must be a
    /// scope ([`ScopeError::Unknown`]), and there must be at least one
    /// ([`ScopeError::Empty`]).
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, ScopeError> {
        let scopes = names
            .into_iter()
            .map(str::parse::<Scope>)
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(scopes)
    }

    /// Whether the set holds the scope.
    pub fn contains(self, scope: Scope) -> bool {
        self.0 & scope.bit() != 0
    }

    /// The scopes of the set, in the order of [`Scope::ALL`].
    pub(crate) fn iter(self) -> impl Iterator<Item = Scope> {
        Scope::ALL
            .into_iter()
            .filter(move |scope| self.contains(*scope))
    }

    /// The names of the scopes of the set, in the order of [`Scope::ALL`]: the
    /// form they are stored and written in.
    pub fn names(self) -> Vec<&'static str> {
        self.iter().map(Scope::as_str).collect()
    }
}

impl fmt::Debug for Scopes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// Keeps [`RequiredScope`] from being implemented outside this module.
mod sealed {
    /// The supertrait only this module can name.
    pub trait Sealed {}
}

/// A scope a route needs, as a type: the type parameter of
/// [`Authenticated`](crate::http::Authenticated) in a handler's signature, and
/// of the [`Principal`](crate::auth::Principal) that
/// [`authenticate`](crate::auth::authenticate) returns for it.
///
/// Sealed: the three markers [`Ingest`], [`Read`] and [`Admin`] are all there
/// are, so the scope a principal was checked for is part of its type.
pub trait RequiredScope: sealed::Sealed + Send + Sync + 'static {
    /// The scope the key must hold.
    const SCOPE: Scope;
}

/// The marker of [`Scope::Ingest`].
#[derive(Debug, Clone, Copy)]
pub struct Ingest;

/// The marker of [`Scope::Read`].
#[derive(Debug, Clone, Copy)]
pub struct Read;

/// The marker of [`Scope::Admin`].
#[derive(Debug, Clone, Copy)]
pub struct Admin;

impl sealed::Sealed for Ingest {}
impl sealed::Sealed for Read {}
impl sealed::Sealed for Admin {}

impl RequiredScope for Ingest {
    const SCOPE: Scope = Scope::Ingest;
}

impl RequiredScope for Read {
    const SCOPE: Scope = Scope::Read;
}

impl RequiredScope for Admin {
    const SCOPE: Scope = Scope::Admin;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_has_one_name_and_it_reads_back() {
        for scope in Scope::ALL {
            assert_eq!(scope.as_str().parse::<Scope>(), Ok(scope));
            assert_eq!(scope.to_string(), scope.as_str());
        }
        for refused in ["", "Read", "READ", "write", "read ", "ingest,read"] {
            assert_eq!(
                refused.parse::<Scope>(),
                Err(ScopeError::Unknown),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_set_has_at_least_one_scope_and_lists_them_in_one_order() {
        assert_eq!(Scopes::new([]), Err(ScopeError::Empty));
        assert_eq!(Scopes::only(Scope::Admin).names(), ["admin"]);
        assert_eq!(
            Scopes::only(Scope::Read),
            Scopes::new([Scope::Read]).unwrap()
        );
        let set = Scopes::new([Scope::Admin, Scope::Ingest, Scope::Ingest]).unwrap();
        assert!(set.contains(Scope::Ingest));
        assert!(!set.contains(Scope::Read));
        assert!(set.contains(Scope::Admin));
        assert_eq!(set.names(), ["ingest", "admin"]);
        assert_eq!(format!("{set:?}"), "{Ingest, Admin}");
    }

    #[test]
    fn a_set_is_built_from_names_and_refuses_an_unknown_one() {
        let set = Scopes::from_names(["read", "ingest"]).unwrap();
        assert_eq!(set.names(), ["ingest", "read"]);
        assert_eq!(
            Scopes::from_names(["read", "root"]),
            Err(ScopeError::Unknown)
        );
        assert_eq!(Scopes::from_names([]), Err(ScopeError::Empty));
    }

    #[test]
    fn each_marker_names_its_scope() {
        assert_eq!(Ingest::SCOPE, Scope::Ingest);
        assert_eq!(Read::SCOPE, Scope::Read);
        assert_eq!(Admin::SCOPE, Scope::Admin);
    }
}
