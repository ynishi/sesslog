//! What a client is configured with, as values: the service's URL, the API
//! token and the time limits.
//!
//! The adapter reads no file and no variable: whoever builds an
//! [`HttpStore`](super::HttpStore) reads them and passes these values in (the
//! command does it in `src/main.rs` and `src/cli/store_config.rs`).
//!
//! # Flow
//!
//! ```text
//! text ──> ServiceUrl::parse ──(scheme, host, user information, query, fragment)──> ServiceUrl
//! Zeroizing<String> ──> ApiToken::new ──(empty, long, not visible ASCII)──> ApiToken
//! ```
//!
//! # Invariants
//!
//! - A [`ServiceUrl`] is made by [`ServiceUrl::parse`] alone. It is `https`, or
//!   `http` only when the host is an IP loopback literal (`127.0.0.0/8` or
//!   `::1`): a name such as `localhost` may resolve to another machine, so it
//!   gets no plain HTTP. A bearer token therefore never crosses a network in
//!   clear. It has no user information, query or fragment; its path is the base
//!   the routes are joined to.
//! - An [`ApiToken`] holds its header value only, marked sensitive, and its
//!   `Debug` shows nothing of it. The text it was made from is wiped when
//!   [`ApiToken::new`] returns.
//! - The default [`Timeouts`] are longer than the service's own limit of a
//!   request, so its `503 timeout` normally arrives before the deadline of an
//!   attempt.
//!
//! # Errors
//!
//! - [`UrlError`]: the URL is refused. The message names the rule and never
//!   quotes the text, which may hold a password.
//!   - `Syntax`: the text is not a URL.
//!   - `Scheme`: not `https` or `http`.
//!   - `PlainHttpHost`: `http` to a host that is not an IP loopback literal.
//!     Use `https`, or the literal `127.0.0.1` or `[::1]`.
//!   - `UserInfo`, `Query`, `Fragment`: remove it. The token is a separate
//!     value, not part of the URL.
//!   - `NoHost`: the URL names no host.
//! - [`TokenRefused`]: the token is empty, longer than 256 bytes, or has a
//!   character that is not visible ASCII. The message never quotes it.

use std::fmt;
use std::time::Duration;

use hyper::header::HeaderValue;
use url::{Host, Url};
use zeroize::Zeroizing;

/// The longest token the client accepts, in bytes.
pub const MAX_TOKEN_LEN: usize = 256;

/// Why a URL is refused. No variant holds the text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum UrlError {
    /// The text is not a URL.
    #[error("it is not a URL ({0})")]
    Syntax(url::ParseError),
    /// The scheme is not `https` or `http`.
    #[error("the scheme must be https, or http to an IP loopback address")]
    Scheme,
    /// Plain `http` to a host that is not an IP loopback literal.
    #[error("plain http is only for an IP loopback address such as 127.0.0.1 or [::1]; use https")]
    PlainHttpHost,
    /// The URL has a user name or a password.
    #[error("it has user information; the token is a separate value")]
    UserInfo,
    /// The URL has a query.
    #[error("it has a query")]
    Query,
    /// The URL has a fragment.
    #[error("it has a fragment")]
    Fragment,
    /// The URL names no host.
    #[error("it names no host")]
    NoHost,
}

/// The base URL of a service: `https`, or `http` to an IP loopback literal, a
/// host, an optional port and an optional base path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUrl {
    https: bool,
    /// `scheme://host[:port]`, as the URL serialises its origin.
    origin: String,
    /// The path the routes are joined to, with no trailing slash; empty for the
    /// root.
    base_path: String,
}

impl ServiceUrl {
    /// Reads and checks a URL.
    ///
    /// # Errors
    ///
    /// [`UrlError`], naming the first rule the text breaks.
    pub fn parse(text: &str) -> Result<Self, UrlError> {
        let url = Url::parse(text).map_err(UrlError::Syntax)?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(UrlError::Scheme),
        };
        let loopback = match url.host() {
            None => return Err(UrlError::NoHost),
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            Some(Host::Domain(_)) => false,
        };
        if !https && !loopback {
            return Err(UrlError::PlainHttpHost);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(UrlError::UserInfo);
        }
        if url.query().is_some() {
            return Err(UrlError::Query);
        }
        if url.fragment().is_some() {
            return Err(UrlError::Fragment);
        }
        Ok(Self {
            https,
            origin: url.origin().ascii_serialization(),
            base_path: url.path().trim_end_matches('/').to_owned(),
        })
    }

    /// Whether the scheme is `https`, so that the roots of the system are
    /// needed.
    pub fn is_https(&self) -> bool {
        self.https
    }

    /// The URL of a route: the base, then `target`, which starts with `/` and
    /// may hold a query.
    pub fn join(&self, target: &str) -> String {
        format!("{}{}{}", self.origin, self.base_path, target)
    }
}

impl fmt::Display for ServiceUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin, self.base_path)
    }
}

/// Why a token is refused. No variant holds the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenRefused {
    /// The token is empty.
    #[error("the token is empty")]
    Empty,
    /// The token is longer than [`MAX_TOKEN_LEN`] bytes.
    #[error("the token is longer than {MAX_TOKEN_LEN} bytes")]
    TooLong,
    /// The token has a character that is not visible ASCII.
    #[error("the token has a character that is not visible ASCII")]
    NotVisibleAscii,
}

/// The API token of a key, as the header value it is sent in.
///
/// Its `Debug` shows nothing of the token, it has no `Display`, and its header
/// value is marked sensitive, so a log of the request does not print it.
#[derive(Clone)]
pub struct ApiToken {
    header: HeaderValue,
}

impl ApiToken {
    /// Checks a token and makes its `Authorization` header value. The text is
    /// wiped when this returns.
    ///
    /// # Errors
    ///
    /// [`TokenRefused`] for an empty token, one over 256 bytes, or one with a
    /// character that is not visible ASCII (a space included).
    pub fn new(token: Zeroizing<String>) -> Result<Self, TokenRefused> {
        if token.is_empty() {
            return Err(TokenRefused::Empty);
        }
        if token.len() > MAX_TOKEN_LEN {
            return Err(TokenRefused::TooLong);
        }
        if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(TokenRefused::NotVisibleAscii);
        }
        let line = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let mut header =
            HeaderValue::from_str(line.as_str()).map_err(|_| TokenRefused::NotVisibleAscii)?;
        header.set_sensitive(true);
        Ok(Self { header })
    }

    /// The value of the `Authorization` header, marked sensitive.
    pub(crate) fn authorization(&self) -> HeaderValue {
        self.header.clone()
    }
}

impl fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiToken(..)")
    }
}

/// The time limits of a client, as a value given to
/// [`HttpStore::new`](super::HttpStore::new).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// The time to make a connection.
    pub connect: Duration,
    /// The time of one attempt, from sending the request to the last byte of
    /// the answer.
    pub attempt: Duration,
}

impl Timeouts {
    /// 10 seconds to connect and 300 seconds for one attempt: longer than the
    /// service's default limit of a request (120 seconds), so the service's own
    /// `503 timeout` normally arrives first. A test gives short ones.
    pub const DEFAULT: Timeouts = Timeouts {
        connect: Duration::from_secs(10),
        attempt: Duration::from_secs(300),
    };
}

impl Default for Timeouts {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> UrlError {
        ServiceUrl::parse(text).unwrap_err()
    }

    #[test]
    fn https_is_accepted_for_a_name_and_an_address() {
        for text in [
            "https://sesslog.example",
            "https://sesslog.example:8443/",
            "https://203.0.113.7",
            "https://[2001:db8::1]:8443",
        ] {
            let url = ServiceUrl::parse(text).unwrap();
            assert!(url.is_https(), "{text}");
        }
    }

    #[test]
    fn plain_http_is_for_an_ip_loopback_literal_in_both_families() {
        for text in [
            "http://127.0.0.1:8080",
            "http://127.9.9.9",
            "http://[::1]:8080",
        ] {
            let url = ServiceUrl::parse(text).unwrap();
            assert!(!url.is_https(), "{text}");
        }
    }

    #[test]
    fn plain_http_is_refused_to_a_name_and_to_a_non_loopback_address() {
        for text in [
            "http://localhost:8080",
            "http://sesslog.example",
            "http://192.0.2.1",
            "http://[2001:db8::1]",
            "http://0.0.0.0:8080",
        ] {
            assert_eq!(refused(text), UrlError::PlainHttpHost, "{text}");
        }
    }

    #[test]
    fn another_scheme_user_information_a_query_and_a_fragment_are_refused() {
        assert_eq!(refused("ftp://127.0.0.1"), UrlError::Scheme);
        assert_eq!(refused("https://user@sesslog.example"), UrlError::UserInfo);
        assert_eq!(
            refused("https://user:secret@sesslog.example"),
            UrlError::UserInfo
        );
        assert_eq!(refused("https://sesslog.example/?a=b"), UrlError::Query);
        assert_eq!(refused("https://sesslog.example/#top"), UrlError::Fragment);
        assert!(matches!(refused("not a url"), UrlError::Syntax(_)));
        assert!(matches!(refused(""), UrlError::Syntax(_)));
    }

    #[test]
    fn a_refusal_never_quotes_the_text() {
        let message = refused("https://user:hunter2@sesslog.example").to_string();
        assert!(!message.contains("hunter2"), "{message}");
    }

    #[test]
    fn a_base_path_is_kept_and_routes_are_joined_to_it() {
        let root = ServiceUrl::parse("https://sesslog.example").unwrap();
        assert_eq!(
            root.join("/v1/entries"),
            "https://sesslog.example/v1/entries"
        );
        let base = ServiceUrl::parse("https://sesslog.example:8443/api/").unwrap();
        assert_eq!(
            base.join("/v1/entries?limit=1"),
            "https://sesslog.example:8443/api/v1/entries?limit=1"
        );
        assert_eq!(base.to_string(), "https://sesslog.example:8443/api");
        let loopback = ServiceUrl::parse("http://[::1]:9/x").unwrap();
        assert_eq!(
            loopback.join("/v1/sessions"),
            "http://[::1]:9/x/v1/sessions"
        );
    }

    fn token(text: &str) -> Result<ApiToken, TokenRefused> {
        ApiToken::new(Zeroizing::new(text.to_owned()))
    }

    #[test]
    fn a_token_is_visible_ascii_of_one_to_256_bytes() {
        assert!(token("sl_live_abcDEF123-_.~").is_ok());
        assert!(token(&"a".repeat(MAX_TOKEN_LEN)).is_ok());
        assert_eq!(token("").unwrap_err(), TokenRefused::Empty);
        assert_eq!(
            token(&"a".repeat(MAX_TOKEN_LEN + 1)).unwrap_err(),
            TokenRefused::TooLong
        );
        for bad in [
            "has space",
            "tab\there",
            "line\nbreak",
            "caf\u{e9}",
            "\u{7f}",
        ] {
            assert_eq!(
                token(bad).unwrap_err(),
                TokenRefused::NotVisibleAscii,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_token_shows_nothing_of_itself_and_its_header_is_sensitive() {
        let token = token("sl_secret_value").unwrap();
        let shown = format!("{token:?}");
        assert!(!shown.contains("secret"), "{shown}");
        let header = token.authorization();
        assert!(header.is_sensitive());
        assert_eq!(header.as_bytes(), b"Bearer sl_secret_value");
        assert!(!format!("{header:?}").contains("secret"));
    }

    #[test]
    fn the_default_time_limits_are_10_and_300_seconds() {
        assert_eq!(Timeouts::DEFAULT.connect, Duration::from_secs(10));
        assert_eq!(Timeouts::DEFAULT.attempt, Duration::from_secs(300));
        assert_eq!(Timeouts::default(), Timeouts::DEFAULT);
    }
}
