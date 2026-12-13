//! The five key commands: `init`, `import`, `export`, `rotate` and `show`.
//!
//! Each is a function over the key file's path, the sources of its secrets, and
//! the handles it writes to, so the binary tests drive them as the command.
//! None reaches a store.
//!
//! # Flow
//!
//! ```text
//! init, import:  exists? (early message only) ──> read every secret ──> build the keyring
//!                  ──> to_recovery, to_protected (Argon2id) ──> with_lock(Commit::New)
//!
//! rotate:        read the passphrase ──> with_lock { read file ──> from_protected
//!                  ──> add_generation ──> to_protected ──> Commit::Replace }
//!
//! export, show:  read the passphrase ──> read file ──> from_protected ──> print
//! ```
//!
//! # Invariants
//!
//! - Every secret is read before the lock is taken; nothing is asked of a
//!   person while it is held.
//! - No command ends a lock: `with_lock` commits on `Ok` and abandons on `Err`.
//!   On `Ok` the key file holds the new keyring, so the recovery string is
//!   printed, with any warning after the point of no return. On `Err` nothing
//!   was written. If printing itself fails after `Ok`, the error says the key
//!   file is written (and, where a recovery string is owed, to run
//!   `sesslog key export`), so exit 1 does not always mean nothing was written.
//! - What goes to standard output and what to standard error, and the exit
//!   codes, are in the "Command line" section of the crate doc.
//! - The Argon2id costs are `KdfParams::default()`, and `rotate` writes the file
//!   again under the passphrase it was opened with.
//!
//! # Errors
//!
//! Each command returns an [`anyhow::Error`] with its causes: the key file's
//! errors (`key_file`), the secret's (`secret_input`), and the crypto crate's
//! `KeyringError`, whose `Unlock` is a wrong passphrase or a damaged file.

use std::fmt;
use std::io::Write;

use anyhow::Context;
use sesslog::crypto::{KdfParams, Keyring, RandomSource, RecoveryString};
use sesslog::domain::{KeyGeneration, VaultId};

use super::key_file::{Commit, Committed, KeyFileError, KeyFilePath};
use super::secret_input::{PassphraseUse, SecretSource, read_passphrase, read_recovery};

/// What `show` prints: the vault, its generations and the current one.
struct KeyringView {
    vault: VaultId,
    generations: Vec<KeyGeneration>,
    current: KeyGeneration,
}

impl KeyringView {
    fn new(keyring: &Keyring) -> Self {
        Self {
            vault: keyring.vault_id(),
            generations: keyring.generations(),
            current: keyring.current_generation(),
        }
    }
}

impl fmt::Display for KeyringView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "vault: {}", self.vault)?;
        f.write_str("generations:")?;
        for generation in &self.generations {
            write!(f, " {generation}")?;
        }
        writeln!(f)?;
        write!(f, "current: {}", self.current)
    }
}

/// Creates the keyring of a new vault and prints its recovery string.
pub(super) fn init(
    path: &KeyFilePath,
    pass: &SecretSource,
    rng: &mut dyn RandomSource,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    refuse_existing(path)?;
    let passphrase = read_passphrase(pass, PassphraseUse::New)?;
    let keyring = Keyring::create(rng)?;
    let recovery = keyring.to_recovery()?;
    let bytes = keyring.to_protected(&passphrase, KdfParams::default(), rng)?;
    path.create_parent()?;
    let committed = path.with_lock::<anyhow::Error>(|_| Ok(Commit::New(bytes)))?;
    print_init(path, out, err, &recovery, &committed)
        .with_context(|| written_but_not_printed(path, true))
}

fn print_init(
    path: &KeyFilePath,
    out: &mut dyn Write,
    err: &mut dyn Write,
    recovery: &RecoveryString,
    committed: &Committed,
) -> anyhow::Result<()> {
    writeln!(
        err,
        "sesslog: wrote the key file {}",
        path.as_path().display()
    )?;
    print_recovery(out, recovery)?;
    print_warnings(err, committed)
}

/// Creates the key file from a recovery string, under a new passphrase.
pub(super) fn import(
    path: &KeyFilePath,
    recovery: &SecretSource,
    pass: &SecretSource,
    rng: &mut dyn RandomSource,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    refuse_existing(path)?;
    let recovery = read_recovery(recovery)?;
    let passphrase = read_passphrase(pass, PassphraseUse::New)?;
    let keyring = Keyring::from_recovery(&recovery)?;
    let bytes = keyring.to_protected(&passphrase, KdfParams::default(), rng)?;
    path.create_parent()?;
    let committed = path.with_lock::<anyhow::Error>(|_| Ok(Commit::New(bytes)))?;
    print_import(path, err, &committed).with_context(|| written_but_not_printed(path, false))
}

fn print_import(
    path: &KeyFilePath,
    err: &mut dyn Write,
    committed: &Committed,
) -> anyhow::Result<()> {
    writeln!(
        err,
        "sesslog: wrote the key file {}",
        path.as_path().display()
    )?;
    print_warnings(err, committed)
}

/// Prints the recovery string of the keyring in the key file.
pub(super) fn export(
    path: &KeyFilePath,
    pass: &SecretSource,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let keyring = open_keyring(path, pass)?;
    print_recovery(out, &keyring.to_recovery()?)
}

/// Adds a generation, writes the key file again, and prints the new recovery
/// string.
pub(super) fn rotate(
    path: &KeyFilePath,
    pass: &SecretSource,
    rng: &mut dyn RandomSource,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    let passphrase = read_passphrase(pass, PassphraseUse::Unlock)?;
    let mut recovery = None;
    let committed = path.with_lock::<anyhow::Error>(|lock| {
        let bytes = lock.read()?;
        let mut keyring = Keyring::from_protected(&bytes, &passphrase)?;
        keyring.add_generation(rng)?;
        recovery = Some(keyring.to_recovery()?);
        let protected = keyring.to_protected(&passphrase, KdfParams::default(), rng)?;
        Ok(Commit::Replace(protected))
    })?;
    print_rotate(out, err, recovery, &committed)
        .with_context(|| written_but_not_printed(path, true))
}

fn print_rotate(
    out: &mut dyn Write,
    err: &mut dyn Write,
    recovery: Option<RecoveryString>,
    committed: &Committed,
) -> anyhow::Result<()> {
    let recovery = recovery.context("the new recovery string was not made")?;
    writeln!(
        err,
        "sesslog: added a generation. The recovery string has changed: an earlier one restores none of the new generation, so keep this one."
    )?;
    print_recovery(out, &recovery)?;
    print_warnings(err, committed)
}

/// Prints the vault identifier and the generations, and no secret.
pub(super) fn show(
    path: &KeyFilePath,
    pass: &SecretSource,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let keyring = open_keyring(path, pass)?;
    writeln!(out, "{}", KeyringView::new(&keyring))?;
    Ok(())
}

/// What a failed write of the output means once the key file is written.
fn written_but_not_printed(path: &KeyFilePath, has_recovery: bool) -> String {
    let file = path.as_path().display();
    if has_recovery {
        format!(
            "the key file {file} is written, but its output could not be printed; run `sesslog key export` for the recovery string"
        )
    } else {
        format!("the key file {file} is written, but its output could not be printed")
    }
}

/// Tells the person early that a key file exists. The hard link of
/// `Commit::New` is what decides.
fn refuse_existing(path: &KeyFilePath) -> anyhow::Result<()> {
    if path.exists() {
        return Err(KeyFileError::Exists(path.as_path().to_path_buf()).into());
    }
    Ok(())
}

/// Reads the key file and opens the keyring in it under the passphrase. `get`
/// and `scan` call it too, without a lock.
pub(super) fn open_keyring(path: &KeyFilePath, pass: &SecretSource) -> anyhow::Result<Keyring> {
    let passphrase = read_passphrase(pass, PassphraseUse::Unlock)?;
    let bytes = path.read()?;
    Ok(Keyring::from_protected(&bytes, &passphrase)?)
}

/// A recovery string alone on one line, so that it can be piped.
fn print_recovery(out: &mut dyn Write, recovery: &RecoveryString) -> anyhow::Result<()> {
    writeln!(out, "{}", recovery.expose())?;
    out.flush()?;
    Ok(())
}

/// What failed after the key file was written, one line each.
fn print_warnings(err: &mut dyn Write, committed: &Committed) -> anyhow::Result<()> {
    for warning in &committed.warnings {
        writeln!(err, "sesslog: warning: {warning}")?;
    }
    Ok(())
}
