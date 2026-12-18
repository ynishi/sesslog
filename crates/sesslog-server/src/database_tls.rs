//! How the connection to PostgreSQL is protected: the one place that decides it.
//!
//! The choice is made once, from two settings of the binary and the environment,
//! and every command's pool is built from the value it gives. The library does
//! not change: `PgStore::open` and `PgStore::connect` take a pool, and nothing of
//! TLS reaches them. How an operator sets it up is in the crate doc in
//! `src/lib.rs` (Configuration, Deployment, Security, Limits).
//!
//! # Flow
//!
//! ```text
//! settings (--database-tls, --database-ca-file) + the PGSSL* names present
//!   │ DatabaseTls::from_settings      refuses: a CA file with `disable`, a CA file sqlx
//!   ▼                                 would not accept, any PGSSL* variable
//! DatabaseTls  (VerifyFull { CA bundle? } | Disable)
//!   │ connect_options(url, tls)       sqlx parses the URL; the decision is on the parsed
//!   ▼                                 options; refuses TLS keys in the URL, and a Unix
//! PgConnectOptions                    socket under verify-full; sets the mode and the CA
//!   │ PgPoolOptions::connect_with     always explicitly, so sqlx's default never applies
//!   ▼
//! a connect error ──> explain_connect_error ──> what to fix (or sqlx's own error)
//! ```
//!
//! # Invariants
//!
//! - A [`DatabaseTls`] is made only by [`DatabaseTls::from_settings`]: its field
//!   and its enum are private to this module, so no caller can hold a
//!   `VerifyFull` or a `Disable` without the refusal of the `PGSSL` variables and
//!   the check of the CA file having run. [`connect_options`] relies on that: it
//!   takes a mode that is not the default `prefer` to be the URL's, which holds
//!   only because the `PGSSLMODE` variable, the other place sqlx reads a mode
//!   from, was refused.
//! - The decision is made on the options sqlx parsed, the ones it will connect
//!   with, and not on the text of the URL, so that the binary and sqlx cannot
//!   disagree. The one look at the text is the key of the mode, because a
//!   `prefer` named in the URL cannot be told from the default in the parsed
//!   options.
//! - Nothing outside this module matches on the cases of a [`DatabaseTls`] or
//!   reads the URL's query. The caller asks [`DatabaseTls::is_disabled`] and
//!   [`DatabaseTls::mode_name`], and hands the options to the pool.
//! - No message holds the URL, its host, its user or its password. A message
//!   names the setting, the variable or the key to fix, and the path of a CA
//!   file, which the operator gave. The text of a TLS error is never put in a
//!   message either: a certificate for another name carries the host of the URL.
//!
//! # What this relies on in sqlx and rustls
//!
//! These facts were read in sqlx 0.9.1 and rustls 0.23.46. **Check each again
//! on every upgrade of either**, and keep the test that fails if it changes:
//!
//! - The default mode of `PgConnectOptions` is `Prefer` (the unit test of the
//!   defaults), and the options write back `sslrootcert`, `sslcert` and
//!   `sslkey` through `to_url_lossy` when set (the unit test of the written-back
//!   keys, which also shows that the bytes of the CA bundle are the ones sqlx
//!   has). `to_url_lossy` builds a URL from the host and the user name and
//!   panics when it cannot parse it, as it cannot for a host that is a
//!   directory, so it is asked of a copy with a neutral host and user name (the
//!   unit test of the directory host).
//! - The keys sqlx reads as the mode are `sslmode` and `ssl-mode`, and it
//!   reads the query with `url::Url::query_pairs` (the unit tests of the
//!   spellings, including the percent-encoded ones).
//! - A socket is used when `socket` is set or the parsed host starts with `/`,
//!   wherever the host came from (the unit tests of the socket, and the process
//!   test with `PGHOST`).
//! - `Error::Io` holding an `io::Error` of kind `InvalidData` that wraps a
//!   `rustls::Error` is how a certificate that fails verification comes back,
//!   and `Error::Tls("server does not support TLS")` is a server that does not
//!   offer TLS (the unit tests of the explanations, and the cases against
//!   PostgreSQL with TLS, which are what show the real shapes).
//! - The certificate errors the rustls verifier returns: `UnknownIssuer`,
//!   `NotValidForNameContext { .. }` and `ExpiredContext { .. }`, and the plain
//!   `NotValidForName` and `Expired` for an invalid validity period (rustls
//!   0.23.46 `src/webpki/mod.rs`, `pki_error`). The case against PostgreSQL
//!   with the host `127.0.0.1` is the source of truth for the name.
//! - The options of a URL start from `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`
//!   and `PGDATABASE`, and a URL that names no host, port, user, password or
//!   database overrides none of them (`PgConnectOptions::parse_from_url`, which
//!   starts from `new_without_pgpass`). The job's app of a deploy relies on it:
//!   its secrets are the URL `postgres://` and those variables. The `plain_server_pg_variables_`
//!   tests of `tests/postgres_tls.rs` show it for the host, the port, the user and the
//!   database, each with one variable wrong, and not for `PGPASSWORD`, which the
//!   test servers cannot show because they trust every connection.
//! - A root certificate given to sqlx is added to the system's store and does
//!   not replace it (sqlx-core `tls_rustls.rs`, `connector`). This is only
//!   read; no test shows it, because the system's store is not the test's.
//! - `rustls::Error` here is the one sqlx returns: `rustls` is declared on the
//!   same 0.23 line without its default features, and `cargo deny` warns when a
//!   second copy appears.

use std::io;
use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::{self, PemObject};
use rustls::{CertificateError, RootCertStore};
use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use url::Url;

use crate::DatabaseUrl;

/// The environment variable that turns the TLS to the database off.
pub(crate) const TLS_VARIABLE: &str = "SESSLOG_SERVER_DATABASE_TLS";

/// The environment variable that names the operator's CA bundle.
pub(crate) const CA_FILE_VARIABLE: &str = "SESSLOG_SERVER_DATABASE_CA_FILE";

/// The environment variables of libpq that name TLS settings and that sqlx
/// reads. Each is refused when it is present: the settings above are the only
/// source. The binary reads which are present and passes their names.
pub(crate) const PGSSL_VARIABLES: [&str; 4] =
    ["PGSSLMODE", "PGSSLROOTCERT", "PGSSLCERT", "PGSSLKEY"];

/// The text of the error sqlx gives for a server that answers `N` to the
/// request for TLS.
const NO_TLS_TEXT: &str = "server does not support TLS";

/// The setting `--database-tls` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum TlsMode {
    /// TLS, with the certificate checked up to a trusted CA and against the
    /// host of the URL. The default.
    VerifyFull,
    /// A plain connection. A warning is written whenever a command starts.
    Disable,
}

/// How the connection to PostgreSQL is protected: the one answer.
///
/// Made only by [`DatabaseTls::from_settings`].
#[derive(Debug)]
pub(crate) struct DatabaseTls(Protection);

#[derive(Debug)]
enum Protection {
    /// TLS required; the chain and the host name verified against the system's
    /// store, plus the operator's CA bundle when given.
    VerifyFull { extra_roots: Option<CaBundle> },
    /// Plain TCP (or a Unix socket), turned on by the operator.
    Disable,
}

/// The PEM bytes of the operator's CA file, read once when the command starts.
///
/// The invariant is that sqlx accepts it: every PEM item parses as a certificate,
/// each is accepted by a root store, and there is at least one. Its path is kept
/// for messages.
#[derive(Debug)]
struct CaBundle {
    path: PathBuf,
    pem: Vec<u8>,
}

impl CaBundle {
    /// Reads the file and checks it the way sqlx will use it. sqlx itself takes
    /// a file with no certificate without a word, and its errors name no path.
    fn read(path: &Path) -> Result<Self, TlsConfigError> {
        let pem = std::fs::read(path).map_err(|error| TlsConfigError::CaFileUnreadable {
            path: path.to_owned(),
            error,
        })?;
        let mut store = RootCertStore::empty();
        let mut certificates = 0_usize;
        for item in CertificateDer::pem_slice_iter(&pem) {
            let der = item.map_err(|error| TlsConfigError::CaFileBadItem {
                path: path.to_owned(),
                error,
            })?;
            store
                .add(der)
                .map_err(|error| TlsConfigError::CaFileRefused {
                    path: path.to_owned(),
                    error: Box::new(error),
                })?;
            certificates += 1;
        }
        if certificates == 0 {
            return Err(TlsConfigError::CaFileNoCertificate {
                path: path.to_owned(),
            });
        }
        Ok(Self {
            path: path.to_owned(),
            pem,
        })
    }
}

impl DatabaseTls {
    /// The one entry that decides whether the connection is plain or TLS, and
    /// which roots are trusted.
    ///
    /// `pg_ssl_env` is the names of the [`PGSSL_VARIABLES`] present in the
    /// environment, read by the caller so that this is testable.
    ///
    /// Refuses: a CA file with `disable`; a CA file sqlx would not accept
    /// (unreadable, an item that does not parse as a certificate or that a root
    /// store refuses, or no certificate at all), naming its path; and any
    /// `PGSSL` variable present, because sqlx would read it and a second source
    /// of the mode or the roots would exist.
    pub(crate) fn from_settings(
        mode: TlsMode,
        ca_file: Option<&Path>,
        pg_ssl_env: &[&str],
    ) -> Result<Self, TlsConfigError> {
        if let Some(name) = pg_ssl_env.first() {
            return Err(TlsConfigError::PgSslVariable {
                name: (*name).to_owned(),
            });
        }
        match (mode, ca_file) {
            (TlsMode::Disable, Some(path)) => Err(TlsConfigError::CaFileWithDisable {
                path: path.to_owned(),
            }),
            (TlsMode::Disable, None) => Ok(Self(Protection::Disable)),
            (TlsMode::VerifyFull, None) => Ok(Self(Protection::VerifyFull { extra_roots: None })),
            (TlsMode::VerifyFull, Some(path)) => Ok(Self(Protection::VerifyFull {
                extra_roots: Some(CaBundle::read(path)?),
            })),
        }
    }

    /// Whether the connection is plain.
    pub(crate) fn is_disabled(&self) -> bool {
        matches!(self.0, Protection::Disable)
    }

    /// The name of the mode, as the setting spells it.
    pub(crate) fn mode_name(&self) -> &'static str {
        match self.0 {
            Protection::VerifyFull { .. } => "verify-full",
            Protection::Disable => "disable",
        }
    }
}

/// The connection options of the database the URL names, with the protection
/// `tls` says.
///
/// The URL is parsed by sqlx, and the decision is made on the parsed options.
/// TLS was asked for in the URL when the mode is not the default `prefer`, or
/// when the options write back a root certificate, a client certificate or a
/// client key; a `prefer` named in the URL, which the parsed options cannot tell
/// from the default, is caught by one look at the query, read as sqlx reads it
/// (keys and values percent-decoded): a key sqlx reads as the mode is refused
/// whatever its value. A Unix socket is what sqlx connects to by its own rule, a
/// socket path set or a host that starts with `/`, wherever the host came from;
/// it is refused under verify-full. Then the mode is set, and the CA bundle when
/// there is one, so the default of sqlx never applies.
///
/// This relies on the `PGSSL` variables having been refused: without it, "not
/// the default mode" would not mean "from the URL". A [`DatabaseTls`] exists
/// only through [`DatabaseTls::from_settings`], which refuses them.
pub(crate) fn connect_options(
    url: &DatabaseUrl,
    tls: &DatabaseTls,
) -> Result<PgConnectOptions, TlsConfigError> {
    let parsed = Url::parse(url.as_str())
        .map_err(|error| TlsConfigError::InvalidUrl(sqlx::Error::Configuration(Box::new(error))))?;
    let options = PgConnectOptions::from_url(&parsed).map_err(TlsConfigError::InvalidUrl)?;
    decide(options, &parsed, tls)
}

/// [`connect_options`] on options already parsed from `url`.
fn decide(
    options: PgConnectOptions,
    url: &Url,
    tls: &DatabaseTls,
) -> Result<PgConnectOptions, TlsConfigError> {
    if let Some(key) = tls_asked_in_url(&options, url) {
        return Err(TlsConfigError::UrlAsksForTls { key });
    }
    match &tls.0 {
        Protection::Disable => Ok(options.ssl_mode(PgSslMode::Disable)),
        Protection::VerifyFull { extra_roots } => {
            // The same test as sqlx's `make_socket_path`.
            if options.get_socket().is_some() || options.get_host().starts_with('/') {
                return Err(TlsConfigError::UnixSocketWithVerifyFull);
            }
            let options = options.ssl_mode(PgSslMode::VerifyFull);
            Ok(match extra_roots {
                Some(bundle) => options.ssl_root_cert_from_pem(bundle.pem.clone()),
                None => options,
            })
        }
    }
}

/// The key of the URL that asks for TLS, if one does. The keys are read from
/// what the parsed options write back, which is never shown.
fn tls_asked_in_url(options: &PgConnectOptions, url: &Url) -> Option<&'static str> {
    if !matches!(options.get_ssl_mode(), PgSslMode::Prefer) {
        return Some("sslmode");
    }
    // sqlx builds the URL it writes back from the host and the user name, and
    // panics when it cannot parse the result: a host that is a directory with no
    // socket set (`PGHOST`, or a socket directory sqlx found) gives
    // `postgres://user@/dir:5432`, which has no host. Only the query is read
    // here, so the copy that is asked has neutral ones.
    let written_back = options
        .clone()
        .host("localhost")
        .username("sesslog")
        .to_url_lossy();
    for (key, _) in written_back.query_pairs() {
        match &*key {
            "sslrootcert" => return Some("sslrootcert"),
            "sslcert" => return Some("sslcert"),
            "sslkey" => return Some("sslkey"),
            _ => {}
        }
    }
    // `prefer` is the default, so the mode cannot tell it from no mode at all.
    url.query_pairs()
        .find_map(|(key, _)| matches!(&*key, "sslmode" | "ssl-mode").then_some("sslmode"))
}

/// What a failed connection means, when the binary can say.
#[derive(Debug)]
pub(crate) enum ConnectFailure {
    /// What to fix, in a sentence that holds no URL, host, user or password.
    Explained(String),
    /// Not a TLS failure the binary reads: sqlx's own error is the report.
    Unexplained,
}

/// Turns a connect error into what to fix.
///
/// A certificate that fails verification comes back from sqlx as an I/O error
/// that holds the error of rustls, not as its TLS error; this reads that. The
/// message names the kind of the failure from a fixed table and never the text
/// or the debug form of the rustls error.
pub(crate) fn explain_connect_error(error: &sqlx::Error, tls: &DatabaseTls) -> ConnectFailure {
    let Protection::VerifyFull { extra_roots } = &tls.0 else {
        return ConnectFailure::Unexplained;
    };
    match error {
        sqlx::Error::Io(io_error) => {
            match io_error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                Some(handshake) => {
                    ConnectFailure::Explained(explain_handshake(handshake, extra_roots.as_ref()))
                }
                None => ConnectFailure::Unexplained,
            }
        }
        sqlx::Error::Tls(inner) if inner.to_string() == NO_TLS_TEXT => {
            ConnectFailure::Explained(format!(
                "the server does not offer TLS: turn ssl on in the server, or set \
                 {TLS_VARIABLE}=disable"
            ))
        }
        _ => ConnectFailure::Unexplained,
    }
}

fn explain_handshake(error: &rustls::Error, bundle: Option<&CaBundle>) -> String {
    match error {
        rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer) => match bundle {
            Some(bundle) => format!(
                "the server's certificate is not issued by a trusted CA: its issuer is in \
                 neither the CA file {} nor the system store",
                bundle.path.display()
            ),
            None => format!(
                "the server's certificate is not issued by a trusted CA: give its CA bundle in \
                 {CA_FILE_VARIABLE} (or install it in the system store)"
            ),
        },
        rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => "the server's certificate does not name the host of the database URL: connect by a \
              name it holds"
            .to_owned(),
        rustls::Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => "the server's certificate has expired".to_owned(),
        rustls::Error::InvalidCertificate(other) => handshake_failed(certificate_error_kind(other)),
        // `rustls::Error` is `#[non_exhaustive]`, and so is every kind not named.
        _ => handshake_failed("other"),
    }
}

fn handshake_failed(kind: &str) -> String {
    format!("the TLS handshake with the database failed ({kind})")
}

/// The kind of a certificate error, from a fixed table of words. Every kind the
/// table does not list, including those a later rustls adds, is `other`. The
/// text of the error is never used: it can carry the host of the URL.
#[allow(deprecated)]
fn certificate_error_kind(error: &CertificateError) -> &'static str {
    match error {
        CertificateError::BadEncoding => "bad encoding",
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            "not valid yet"
        }
        CertificateError::Revoked => "revoked",
        CertificateError::UnknownRevocationStatus => "unknown revocation status",
        CertificateError::UnsupportedSignatureAlgorithm
        | CertificateError::UnsupportedSignatureAlgorithmContext { .. } => {
            "unsupported signature algorithm"
        }
        CertificateError::ApplicationVerificationFailure => "application verification failure",
        _ => "other",
    }
}

/// A configuration of the TLS to the database that is refused. Each says what to
/// fix, and none holds the URL, its host, its user or its password.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TlsConfigError {
    /// A `PGSSL` variable is set.
    #[error(
        "{name} is set in the environment: unset it; the TLS to the database is set by {} and \
         {} alone",
        TLS_VARIABLE,
        CA_FILE_VARIABLE
    )]
    PgSslVariable { name: String },
    /// A CA file is given and TLS is off.
    #[error(
        "{} names {} but {} is disable: remove the CA file, or turn TLS on",
        CA_FILE_VARIABLE,
        .path.display(),
        TLS_VARIABLE
    )]
    CaFileWithDisable { path: PathBuf },
    /// The CA file cannot be read.
    #[error(
        "cannot read the CA file {} ({}): {error}",
        .path.display(),
        CA_FILE_VARIABLE
    )]
    CaFileUnreadable { path: PathBuf, error: io::Error },
    /// The CA file holds no certificate.
    #[error(
        "the CA file {} ({}) holds no certificate: it must be PEM with at least one CERTIFICATE",
        .path.display(),
        CA_FILE_VARIABLE
    )]
    CaFileNoCertificate { path: PathBuf },
    /// An item of the CA file does not parse.
    #[error(
        "the CA file {} ({}) is not valid PEM: {error}",
        .path.display(),
        CA_FILE_VARIABLE
    )]
    CaFileBadItem { path: PathBuf, error: pem::Error },
    /// A certificate of the CA file is refused by a root store.
    #[error(
        "the CA file {} ({}) holds a certificate that cannot be a trusted root: {error}",
        .path.display(),
        CA_FILE_VARIABLE
    )]
    CaFileRefused {
        path: PathBuf,
        error: Box<rustls::Error>,
    },
    /// The URL is not a PostgreSQL URL.
    #[error("the database URL is not valid: {0}")]
    InvalidUrl(sqlx::Error),
    /// The URL asks for TLS itself.
    #[error(
        "the database URL sets `{key}` (or a spelling of it): the TLS to the database is set by \
         {} and {} alone, so remove it from the URL",
        TLS_VARIABLE,
        CA_FILE_VARIABLE
    )]
    UrlAsksForTls { key: &'static str },
    /// The URL reaches a Unix socket, which does not carry TLS.
    #[error(
        "the database URL reaches a Unix socket, which does not carry TLS: set {}=disable",
        TLS_VARIABLE
    )]
    UnixSocketWithVerifyFull,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use rustls::pki_types::{ServerName, UnixTime};

    use super::*;

    // These tests build the options of sqlx from a URL, and for a URL with no
    // host sqlx reads the PG* variables, so they assume that none of them is
    // set in the environment of the test run, as the tests of `main.rs` assume
    // of SESSLOG_SERVER_*.

    /// The root certificate of ISRG Root X2, a public root: any root store takes
    /// it, which is all these tests need of a certificate.
    const ROOT_ONE: &str = "-----BEGIN CERTIFICATE-----
MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw
CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg
R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00
MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT
ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW
+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9
ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T
AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI
zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW
tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1
/q4AaOeMSQ+2b1tbFfLn
-----END CERTIFICATE-----
";

    /// The root certificate of SECOM TLS ECC Root CA 2024, a second public root.
    const ROOT_TWO: &str = "-----BEGIN CERTIFICATE-----
MIICTDCCAdGgAwIBAgIJAIF6LO+PI3pEMAoGCCqGSM49BAMDMFoxCzAJBgNVBAYT
AkpQMSYwJAYDVQQKEx1TRUNPTSBUcnVzdCBTeXN0ZW1zIENvLiwgTHRkLjEjMCEG
A1UEAxMaU0VDT00gVExTIEVDQyBSb290IENBIDIwMjQwHhcNMjQwMTMxMDU1MjM0
WhcNNDkwMTE0MDU1MjM0WjBaMQswCQYDVQQGEwJKUDEmMCQGA1UEChMdU0VDT00g
VHJ1c3QgU3lzdGVtcyBDby4sIEx0ZC4xIzAhBgNVBAMTGlNFQ09NIFRMUyBFQ0Mg
Um9vdCBDQSAyMDI0MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE7NzFMtu9dzQXSNC1
2fabk0+GlC5finB3R7XaZonRUd20aFiWObtuNBCLUZSfk6QXAE55BjEXsXQ/NG8y
UqicXjsu9ksDK3JZBgCwLOVh6+nwJXTvso/dEj/GUYH5mBdoo2MwYTAdBgNVHQ4E
FgQUO3YReyl04k4GTFaCQNAhL3qzydUwHwYDVR0jBBgwFoAUO3YReyl04k4GTFaC
QNAhL3qzydUwDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZI
zj0EAwMDaQAwZgIxAN3ib8fi1pMYtAPjMilB5e5/H+t5CL0xPL+cZ5oTTZuSCjpA
n1v7F/VAr8bFxQXAowIxAKsBVO1ACFp7skwzPvdv1EUY5a897WGLT4lb+bjxFAWy
l8wDcZJdwGZ/pAHxt1AJ1g==
-----END CERTIFICATE-----
";

    /// A certificate item that is PEM but not a certificate: a root store
    /// refuses it.
    const NOT_A_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
";

    /// An item with no end line: it does not parse as PEM.
    const BROKEN_ITEM: &str = "-----BEGIN CERTIFICATE-----
AAAA
";

    /// A key and not a certificate: the parser of certificates skips it.
    const ONLY_A_KEY: &str = "-----BEGIN PRIVATE KEY-----
AAAA
-----END PRIVATE KEY-----
";

    const PASSWORD: &str = "hunter2";
    const USER: &str = "alice";
    const HOST: &str = "db.internal.example";

    /// A file in the temporary directory that is removed when it drops.
    struct TempFile(PathBuf);

    impl TempFile {
        fn with(contents: &str) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "sesslog-server-ca-{}-{}.pem",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            // arch-lint: allow(no-error-swallowing) reason="a Drop of a test fixture: a file that cannot be removed is reported and left to the temporary directory"
            if let Err(error) = std::fs::remove_file(&self.0) {
                eprintln!("{} could not be removed: {error}", self.0.display());
            }
        }
    }

    fn database_url(query: &str) -> DatabaseUrl {
        DatabaseUrl(format!(
            "postgres://{USER}:{PASSWORD}@{HOST}/sesslog{query}"
        ))
    }

    fn verify_full() -> DatabaseTls {
        DatabaseTls::from_settings(TlsMode::VerifyFull, None, &[]).unwrap()
    }

    fn disabled() -> DatabaseTls {
        DatabaseTls::from_settings(TlsMode::Disable, None, &[]).unwrap()
    }

    fn bundled() -> (TempFile, DatabaseTls) {
        let file = TempFile::with(ROOT_ONE);
        let tls = DatabaseTls::from_settings(TlsMode::VerifyFull, Some(&file.0), &[]).unwrap();
        (file, tls)
    }

    /// The keys of the query the options write back, in order.
    fn written_back(options: &PgConnectOptions) -> Vec<(String, String)> {
        options
            .to_url_lossy()
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect()
    }

    fn mode_of(options: &PgConnectOptions) -> &'static str {
        match options.get_ssl_mode() {
            PgSslMode::Disable => "disable",
            PgSslMode::Allow => "allow",
            PgSslMode::Prefer => "prefer",
            PgSslMode::Require => "require",
            PgSslMode::VerifyCa => "verify-ca",
            PgSslMode::VerifyFull => "verify-full",
        }
    }

    #[test]
    fn with_no_setting_the_value_is_verify_full_with_no_bundle() {
        let tls = verify_full();
        assert!(matches!(
            tls.0,
            Protection::VerifyFull { extra_roots: None }
        ));
        assert!(!tls.is_disabled());
        assert_eq!(tls.mode_name(), "verify-full");
    }

    #[test]
    fn disable_gives_the_plain_value() {
        let tls = disabled();
        assert!(matches!(tls.0, Protection::Disable));
        assert!(tls.is_disabled());
        assert_eq!(tls.mode_name(), "disable");
    }

    #[test]
    fn a_ca_file_with_verify_full_gives_its_certificates() {
        let both = format!("{ROOT_ONE}{ROOT_TWO}");
        let file = TempFile::with(&both);
        let tls = DatabaseTls::from_settings(TlsMode::VerifyFull, Some(&file.0), &[]).unwrap();
        let Protection::VerifyFull {
            extra_roots: Some(bundle),
        } = &tls.0
        else {
            panic!("no bundle");
        };
        assert_eq!(bundle.pem, both.as_bytes());
        assert_eq!(bundle.path, file.0);
    }

    #[test]
    fn the_bytes_of_the_bundle_are_the_ones_sqlx_is_given() {
        let (_file, tls) = bundled();
        let options = connect_options(&database_url(""), &tls).unwrap();
        let written = written_back(&options);
        let root = written
            .iter()
            .find(|(key, _)| key == "sslrootcert")
            .expect("the options write the root certificate back");
        assert_eq!(root.1, ROOT_ONE);
    }

    #[test]
    fn a_ca_file_with_disable_is_refused_naming_its_path() {
        let file = TempFile::with(ROOT_ONE);
        let error = DatabaseTls::from_settings(TlsMode::Disable, Some(&file.0), &[]).unwrap_err();
        assert!(matches!(error, TlsConfigError::CaFileWithDisable { .. }));
        let text = error.to_string();
        assert!(text.contains(&file.0.display().to_string()), "{text}");
        assert!(text.contains(CA_FILE_VARIABLE), "{text}");
    }

    #[test]
    fn a_ca_file_sqlx_would_not_accept_is_refused_naming_its_path() {
        let missing = std::env::temp_dir().join("sesslog-server-ca-that-does-not-exist.pem");
        let error =
            DatabaseTls::from_settings(TlsMode::VerifyFull, Some(&missing), &[]).unwrap_err();
        assert!(matches!(error, TlsConfigError::CaFileUnreadable { .. }));
        assert!(error.to_string().contains(&missing.display().to_string()));

        let cases = [
            ("", "no certificate"),
            ("not a certificate at all\n", "no certificate"),
            (ONLY_A_KEY, "no certificate"),
            (BROKEN_ITEM, "not valid PEM"),
            (NOT_A_CERTIFICATE, "cannot be a trusted root"),
        ];
        for (contents, expected) in cases {
            let file = TempFile::with(contents);
            let error =
                DatabaseTls::from_settings(TlsMode::VerifyFull, Some(&file.0), &[]).unwrap_err();
            let text = error.to_string();
            assert!(text.contains(&file.0.display().to_string()), "{text}");
            assert!(text.contains(expected), "{expected}: {text}");
        }
    }

    #[test]
    fn a_good_certificate_after_a_bad_one_does_not_rescue_the_file() {
        for contents in [
            format!("{ROOT_ONE}{NOT_A_CERTIFICATE}"),
            format!("{ROOT_ONE}{BROKEN_ITEM}"),
        ] {
            let file = TempFile::with(&contents);
            assert!(
                DatabaseTls::from_settings(TlsMode::VerifyFull, Some(&file.0), &[]).is_err(),
                "{contents}"
            );
        }
    }

    #[test]
    fn each_pgssl_variable_is_refused_with_its_name() {
        for name in PGSSL_VARIABLES {
            for mode in [TlsMode::VerifyFull, TlsMode::Disable] {
                let error = DatabaseTls::from_settings(mode, None, &[name]).unwrap_err();
                assert!(
                    matches!(error, TlsConfigError::PgSslVariable { .. }),
                    "{name}"
                );
                assert!(error.to_string().contains(name), "{error}");
            }
        }
    }

    #[test]
    fn the_defaults_and_the_written_back_keys_are_what_the_refusal_rests_on() {
        // sqlx's default mode is `prefer`, the one value that is also "no mode".
        let plain = PgConnectOptions::from_url(&Url::parse("postgres://u@h/d").unwrap()).unwrap();
        assert_eq!(mode_of(&plain), "prefer");
        assert!(
            written_back(&plain)
                .iter()
                .any(|(key, value)| key == "sslmode" && value == "prefer")
        );
        // The options write back a root certificate, a client certificate and a
        // client key, which is how a URL asking for them is told.
        let asking = PgConnectOptions::from_url(
            &Url::parse("postgres://u@h/d?sslrootcert=/a&sslcert=/b&sslkey=/c").unwrap(),
        )
        .unwrap();
        let keys: Vec<String> = written_back(&asking)
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        for key in ["sslrootcert", "sslcert", "sslkey"] {
            assert!(keys.iter().any(|written| written == key), "{key}: {keys:?}");
        }
    }

    #[test]
    fn a_url_that_asks_for_tls_in_any_spelling_sqlx_reads_is_refused() {
        for query in [
            "sslmode=verify-full",
            "sslmode=disable",
            "ssl-mode=require",
            "sslrootcert=/ca.pem",
            "ssl-root-cert=/ca.pem",
            "ssl-ca=/ca.pem",
            "sslcert=/client.pem",
            "ssl-cert=/client.pem",
            "sslkey=/client.key",
            "ssl-key=/client.key",
        ] {
            for tls in [verify_full(), disabled()] {
                let error = connect_options(&database_url(&format!("?{query}")), &tls).unwrap_err();
                assert!(
                    matches!(error, TlsConfigError::UrlAsksForTls { .. }),
                    "{query}: {error}"
                );
            }
        }
    }

    #[test]
    fn a_url_that_names_prefer_is_refused_however_it_is_spelled() {
        for query in [
            "sslmode=prefer",
            "ssl-mode=prefer",
            "sslmode=PREFER",
            "ssl%2Dmode=prefer",
            "sslmode=pr%65fer",
            "%73slmode=PREFER",
            "application_name=x&sslmode=prefer",
        ] {
            let error =
                connect_options(&database_url(&format!("?{query}")), &verify_full()).unwrap_err();
            assert!(
                matches!(error, TlsConfigError::UrlAsksForTls { key: "sslmode" }),
                "{query}: {error}"
            );
        }
    }

    #[test]
    fn a_url_with_other_query_keys_is_accepted() {
        for query in [
            "",
            "?application_name=sesslog",
            "?statement-cache-capacity=10",
            "?options[search_path]=sesslog&application_name=x",
            "?unknown=1",
        ] {
            assert!(
                connect_options(&database_url(query), &verify_full()).is_ok(),
                "{query}"
            );
        }
    }

    #[test]
    fn a_url_that_is_not_a_url_is_refused_without_showing_it() {
        let url = DatabaseUrl(format!("postgres://{USER}:{PASSWORD}@{HOST}:notaport/db"));
        let error = connect_options(&url, &verify_full()).unwrap_err();
        assert!(matches!(error, TlsConfigError::InvalidUrl(_)), "{error}");
        let text = error.to_string();
        for secret in [PASSWORD, USER, HOST] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    #[test]
    fn a_unix_socket_is_refused_under_verify_full_and_accepted_under_disable() {
        for query in ["?host=/run/pg", "?host=%2Frun%2Fpg"] {
            let url = database_url(query);
            let error = connect_options(&url, &verify_full()).unwrap_err();
            assert!(
                matches!(error, TlsConfigError::UnixSocketWithVerifyFull),
                "{query}: {error}"
            );
            assert!(connect_options(&url, &disabled()).is_ok(), "{query}");
        }
        // A percent-encoded socket host: the host of the URL.
        let encoded = DatabaseUrl("postgres://alice@%2Frun%2Fpg/sesslog".to_owned());
        assert!(matches!(
            connect_options(&encoded, &verify_full()).unwrap_err(),
            TlsConfigError::UnixSocketWithVerifyFull
        ));
        assert!(connect_options(&encoded, &disabled()).is_ok());
    }

    #[test]
    fn options_whose_host_is_a_directory_are_a_socket_to_sqlx_and_to_us() {
        // What `postgres:///db` yields with PGHOST set, or with a socket
        // directory that sqlx finds: a host that starts with `/`.
        let url = Url::parse("postgres:///db").unwrap();
        let options = || PgConnectOptions::new_without_pgpass().host("/run/pg");
        let error = decide(options(), &url, &verify_full()).unwrap_err();
        assert!(matches!(error, TlsConfigError::UnixSocketWithVerifyFull));
        assert!(decide(options(), &url, &disabled()).is_ok());
    }

    #[test]
    fn a_host_name_is_accepted_under_both_modes() {
        let url = database_url("");
        assert!(connect_options(&url, &verify_full()).is_ok());
        assert!(connect_options(&url, &disabled()).is_ok());
        let ip = DatabaseUrl("postgres://alice@127.0.0.1:5432/sesslog".to_owned());
        assert!(connect_options(&ip, &verify_full()).is_ok());
    }

    #[test]
    fn the_options_always_carry_the_mode_of_the_value() {
        let url = database_url("");
        let full = connect_options(&url, &verify_full()).unwrap();
        assert_eq!(mode_of(&full), "verify-full");
        let has_root = |options: &PgConnectOptions| {
            written_back(options)
                .iter()
                .any(|(key, _)| key == "sslrootcert")
        };
        assert!(!has_root(&full));
        let plain = connect_options(&url, &disabled()).unwrap();
        assert_eq!(mode_of(&plain), "disable");
        let (_file, tls) = bundled();
        let with_bundle = connect_options(&url, &tls).unwrap();
        assert_eq!(mode_of(&with_bundle), "verify-full");
        assert!(has_root(&with_bundle));
    }

    fn certificate(error: CertificateError) -> sqlx::Error {
        handshake(rustls::Error::InvalidCertificate(error))
    }

    /// An error as sqlx returns a failed handshake: an I/O error of kind
    /// `InvalidData` that wraps the rustls error.
    fn handshake(error: rustls::Error) -> sqlx::Error {
        sqlx::Error::Io(io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn explained(error: &sqlx::Error, tls: &DatabaseTls) -> String {
        match explain_connect_error(error, tls) {
            ConnectFailure::Explained(message) => message,
            ConnectFailure::Unexplained => panic!("not explained: {error}"),
        }
    }

    fn time(seconds: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(seconds))
    }

    #[test]
    fn an_unknown_issuer_says_to_give_the_ca_bundle() {
        let message = explained(
            &certificate(CertificateError::UnknownIssuer),
            &verify_full(),
        );
        assert!(message.contains("not issued by a trusted CA"), "{message}");
        assert!(message.contains(CA_FILE_VARIABLE), "{message}");
        let (file, tls) = bundled();
        let message = explained(&certificate(CertificateError::UnknownIssuer), &tls);
        assert!(message.contains("not issued by a trusted CA"), "{message}");
        assert!(message.contains(&file.0.display().to_string()), "{message}");
    }

    #[test]
    fn a_certificate_of_another_name_is_explained_without_its_names() {
        let expected = ServerName::try_from(HOST).unwrap().to_owned();
        let context = CertificateError::NotValidForNameContext {
            expected,
            presented: vec!["other.example".to_owned()],
        };
        for error in [context, CertificateError::NotValidForName] {
            let message = explained(&certificate(error), &verify_full());
            assert!(message.contains("does not name the host"), "{message}");
            assert!(message.contains("connect by a name it holds"), "{message}");
            for name in [HOST, "other.example"] {
                assert!(!message.contains(name), "{message}");
            }
        }
    }

    #[test]
    fn an_expired_certificate_is_explained() {
        let context = CertificateError::ExpiredContext {
            time: time(2_000_000_000),
            not_after: time(1_000),
        };
        for error in [context, CertificateError::Expired] {
            let message = explained(&certificate(error), &verify_full());
            assert_eq!(message, "the server's certificate has expired");
        }
    }

    #[test]
    fn any_other_failure_of_the_handshake_names_its_kind_from_the_table() {
        let cases = [
            (CertificateError::BadEncoding, "bad encoding"),
            (CertificateError::NotValidYet, "not valid yet"),
            (
                CertificateError::NotValidYetContext {
                    time: time(1),
                    not_before: time(2),
                },
                "not valid yet",
            ),
            (CertificateError::Revoked, "revoked"),
            (
                CertificateError::UnknownRevocationStatus,
                "unknown revocation status",
            ),
            (
                CertificateError::ApplicationVerificationFailure,
                "application verification failure",
            ),
            (CertificateError::BadSignature, "other"),
            (CertificateError::InvalidPurpose, "other"),
        ];
        for (error, kind) in cases {
            let message = explained(&certificate(error), &verify_full());
            assert_eq!(
                message,
                format!("the TLS handshake with the database failed ({kind})")
            );
        }
    }

    #[test]
    fn a_kind_the_table_does_not_list_is_other_and_its_text_is_never_shown() {
        let hostile = io::Error::other(HOST);
        let error = certificate(CertificateError::Other(rustls::OtherError(Arc::new(
            hostile,
        ))));
        let message = explained(&error, &verify_full());
        assert_eq!(
            message,
            "the TLS handshake with the database failed (other)"
        );
        let general = handshake(rustls::Error::General(HOST.to_owned()));
        let message = explained(&general, &verify_full());
        assert_eq!(
            message,
            "the TLS handshake with the database failed (other)"
        );
    }

    #[test]
    fn a_server_that_does_not_offer_tls_is_explained() {
        let error = sqlx::Error::Tls(NO_TLS_TEXT.into());
        let message = explained(&error, &verify_full());
        assert!(message.contains("does not offer TLS"), "{message}");
        assert!(
            message.contains("SESSLOG_SERVER_DATABASE_TLS=disable"),
            "{message}"
        );
    }

    #[test]
    fn any_other_error_keeps_the_context_of_sqlx() {
        let refused = sqlx::Error::Io(io::Error::from(io::ErrorKind::ConnectionRefused));
        let other_tls = sqlx::Error::Tls("something else".into());
        let configuration = sqlx::Error::Configuration("bad".into());
        for error in [refused, other_tls, configuration, sqlx::Error::PoolTimedOut] {
            assert!(
                matches!(
                    explain_connect_error(&error, &verify_full()),
                    ConnectFailure::Unexplained
                ),
                "{error}"
            );
        }
    }

    #[test]
    fn under_disable_no_error_is_read_as_a_tls_failure() {
        let error = certificate(CertificateError::UnknownIssuer);
        assert!(matches!(
            explain_connect_error(&error, &disabled()),
            ConnectFailure::Unexplained
        ));
    }

    #[test]
    fn no_message_holds_the_password_the_user_or_the_host_of_the_url() {
        let mut messages = Vec::new();
        for query in [
            "?sslmode=require",
            "?sslrootcert=/ca.pem",
            "?sslmode=prefer",
            "?host=/run/pg",
        ] {
            let error = connect_options(&database_url(query), &verify_full()).unwrap_err();
            messages.push(format!("{error} / {error:#?}"));
        }
        let errors = [
            certificate(CertificateError::UnknownIssuer),
            certificate(CertificateError::NotValidForNameContext {
                expected: ServerName::try_from(HOST).unwrap().to_owned(),
                presented: vec![HOST.to_owned()],
            }),
            certificate(CertificateError::ExpiredContext {
                time: time(2),
                not_after: time(1),
            }),
            sqlx::Error::Tls(NO_TLS_TEXT.into()),
        ];
        for error in &errors {
            messages.push(explained(error, &verify_full()));
        }
        for message in &messages {
            for secret in [PASSWORD, USER, HOST] {
                assert!(!message.contains(secret), "{message}");
            }
        }
    }
}
