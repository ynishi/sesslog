//! Where a passphrase or a recovery string comes from, and reading it.
//!
//! A secret is never an argument and never read from the environment. It comes
//! from a prompt with the echo off, from a file, or from standard input.
//!
//! # Flow
//!
//! ```text
//! flags + "is stdin a terminal?" ──> SecretSource::resolve ──> Prompt | Stdin | File(path)
//!                                          │
//!                                          └─ neither flag, no terminal: NoTerminal (nothing is asked)
//!
//! Prompt ── rpassword (reads the terminal, echo off, restored) ──> Zeroizing<String>
//! Stdin / File ── read_bounded: Zeroizing<Vec<u8>> sized first, at most 64 KiB,
//!                 UTF-8 checked in place, then moved ──> Zeroizing<String>
//!
//! passphrase: strip one final line end (file, stdin) ──> Passphrase::new(take)
//! recovery:   trim white space at both ends         ──> RecoveryString::new(take)
//! ```
//!
//! # Invariants
//!
//! - Whether to prompt is decided by [`SecretSource::resolve`] alone: with no
//!   flag and no terminal nothing is asked, because the prompt reads the
//!   terminal and not standard input, and would wait for a person who is not
//!   there.
//! - Every buffer that holds secret text is a [`Zeroizing`] from its first
//!   byte, sized before the first byte is read, so every way out wipes it, a
//!   failure included.
//! - Bytes are checked as UTF-8 in place and only then moved into a `String`: a
//!   failed `String::from_utf8` would drop the bytes unwiped.
//! - The text is moved into [`Passphrase::new`] or [`RecoveryString::new`] only
//!   on success, so there is no copy left behind.
//! - No error holds a passphrase or a recovery string.
//!
//! # Errors
//!
//! - `NoTerminal`: no source was named and standard input is not a terminal.
//!   Pass `--passphrase-file` or `--passphrase-stdin` (`--recovery-file` or
//!   `--recovery-stdin` for the recovery string).
//! - `Mismatch`: the two entries of a new passphrase differ. Both are wiped.
//! - `MoreThanOneLine`: a passphrase has a line break before its end. Put the
//!   passphrase alone on one line.
//! - `TooLarge`: more than 64 KiB.
//! - `NotText`: the bytes are not UTF-8.
//! - `Empty`: the passphrase has no characters.
//! - `Passphrase`: the crypto crate refused the passphrase for a reason other
//!   than being empty; the cause is shown.
//! - `File`, `Io`: the file or the terminal could not be read, with the cause.

use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;

use sesslog::crypto::{KeyringError, Passphrase, RecoveryString};
use zeroize::Zeroizing;

/// The most a secret read from a file or standard input may be.
const MAX_SECRET_INPUT: u64 = 64 * 1024;

/// Where a secret is read from.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SecretSource {
    /// The terminal, with the echo off.
    Prompt,
    /// Standard input.
    Stdin,
    /// A file.
    File(PathBuf),
}

impl SecretSource {
    /// A file; else standard input; else the prompt, when standard input is a
    /// terminal; else `NoTerminal`.
    pub(crate) fn resolve(
        file: Option<PathBuf>,
        stdin_flag: bool,
        stdin_is_terminal: bool,
    ) -> Result<Self, SecretInputError> {
        if let Some(path) = file {
            Ok(Self::File(path))
        } else if stdin_flag {
            Ok(Self::Stdin)
        } else if stdin_is_terminal {
            Ok(Self::Prompt)
        } else {
            Err(SecretInputError::NoTerminal)
        }
    }
}

/// What a passphrase is for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PassphraseUse {
    /// Opens the key file.
    Unlock,
    /// Protects a key file about to be written; a prompt asks it twice.
    New,
}

/// Why a secret could not be read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SecretInputError {
    #[error(
        "standard input is not a terminal, so nothing is asked: name a source with --passphrase-file or --passphrase-stdin (--recovery-file or --recovery-stdin for the recovery string)"
    )]
    NoTerminal,
    #[error("the two entries of the passphrase differ")]
    Mismatch,
    #[error("the passphrase has more than one line")]
    MoreThanOneLine,
    #[error("the secret is larger than 64 KiB")]
    TooLarge,
    #[error("the secret is not text (UTF-8)")]
    NotText,
    #[error("the passphrase is empty")]
    Empty,
    #[error("the passphrase was refused")]
    Passphrase(#[source] KeyringError),
    #[error("could not read {}", .path.display())]
    File {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not read {what}")]
    Io {
        what: &'static str,
        #[source]
        source: io::Error,
    },
}

/// Reads a passphrase from `src`.
pub(crate) fn read_passphrase(
    src: &SecretSource,
    use_: PassphraseUse,
) -> Result<Passphrase, SecretInputError> {
    let prompt = match use_ {
        PassphraseUse::Unlock => "Passphrase: ",
        PassphraseUse::New => "New passphrase: ",
    };
    let mut text = read_text(src, prompt)?;
    match src {
        SecretSource::Prompt => {
            if matches!(use_, PassphraseUse::New) {
                let again = read_text(src, "Repeat the new passphrase: ")?;
                if *text != *again {
                    return Err(SecretInputError::Mismatch);
                }
            }
        }
        SecretSource::Stdin | SecretSource::File(_) => strip_one_line_end(&mut text)?,
    }
    Passphrase::new(std::mem::take(&mut *text)).map_err(|error| match error {
        KeyringError::EmptyPassphrase => SecretInputError::Empty,
        other => SecretInputError::Passphrase(other),
    })
}

/// Reads a recovery string from `src`.
pub(crate) fn read_recovery(src: &SecretSource) -> Result<RecoveryString, SecretInputError> {
    let mut text = read_text(src, "Recovery string: ")?;
    trim_in_place(&mut text);
    Ok(RecoveryString::new(std::mem::take(&mut *text)))
}

fn read_text(src: &SecretSource, prompt: &str) -> Result<Zeroizing<String>, SecretInputError> {
    match src {
        SecretSource::Prompt => rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|source| SecretInputError::Io {
                what: "the prompt",
                source,
            }),
        SecretSource::Stdin => read_bounded(io::stdin().lock(), MAX_SECRET_INPUT),
        SecretSource::File(path) => {
            let file_error = |source| SecretInputError::File {
                path: path.clone(),
                source,
            };
            let file = File::open(path).map_err(file_error)?;
            let meta = file.metadata().map_err(file_error)?;
            read_bounded(file, size_hint(meta.is_file(), meta.len()))
        }
    }
}

/// The size to expect from a file: its length when it is a regular file, else
/// the most a secret may be (a FIFO or a process substitution reports no
/// length).
fn size_hint(is_regular: bool, len: u64) -> u64 {
    if is_regular { len } else { MAX_SECRET_INPUT }
}

/// Reads all of `reader` into a wiping buffer sized before the first byte:
/// `min(hint, 64 KiB) + 1` bytes, so that the buffer never grows and a
/// reader with more than that is refused as `TooLarge`. The reads go straight
/// into that buffer, with no intermediate copy of ours.
fn read_bounded(mut reader: impl Read, hint: u64) -> Result<Zeroizing<String>, SecretInputError> {
    let cap = hint.min(MAX_SECRET_INPUT) + 1;
    let capacity = usize::try_from(cap).map_err(|_| SecretInputError::TooLarge)?;
    let mut buf = Zeroizing::new(vec![0_u8; capacity]);
    let mut filled = 0;
    while filled < capacity {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(source) => {
                return Err(SecretInputError::Io {
                    what: "the secret",
                    source,
                });
            }
        }
    }
    if filled >= capacity {
        return Err(SecretInputError::TooLarge);
    }
    buf.truncate(filled);
    // Checked in place: on failure `buf` is wiped when it drops.
    std::str::from_utf8(&buf).map_err(|_| SecretInputError::NotText)?;
    // Cannot fail now, and moves the bytes without a copy.
    let text =
        String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| SecretInputError::NotText)?;
    Ok(Zeroizing::new(text))
}

/// Removes one final `\n` or `\r\n`, and refuses any other line break.
fn strip_one_line_end(text: &mut Zeroizing<String>) -> Result<(), SecretInputError> {
    if text.ends_with("\r\n") {
        let end = text.len() - 2;
        text.truncate(end);
    } else if text.ends_with('\n') {
        let end = text.len() - 1;
        text.truncate(end);
    }
    if text.contains('\n') {
        return Err(SecretInputError::MoreThanOneLine);
    }
    Ok(())
}

/// Removes the white space at both ends in place: the end truncated, the start
/// drained, so no second copy is made.
fn trim_in_place(text: &mut Zeroizing<String>) {
    let end = text.trim_end().len();
    text.truncate(end);
    let start = text.len() - text.trim_start().len();
    text.replace_range(..start, "");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn path() -> Option<PathBuf> {
        Some(PathBuf::from("secret"))
    }

    #[test]
    fn a_file_is_read_whatever_else_is_given() {
        for stdin_flag in [false, true] {
            for terminal in [false, true] {
                let source = SecretSource::resolve(path(), stdin_flag, terminal).unwrap();
                assert_eq!(source, SecretSource::File(PathBuf::from("secret")));
            }
        }
    }

    #[test]
    fn the_stdin_flag_reads_standard_input_at_a_terminal_or_not() {
        for terminal in [false, true] {
            let source = SecretSource::resolve(None, true, terminal).unwrap();
            assert_eq!(source, SecretSource::Stdin);
        }
    }

    #[test]
    fn no_flag_prompts_at_a_terminal() {
        let source = SecretSource::resolve(None, false, true).unwrap();
        assert_eq!(source, SecretSource::Prompt);
    }

    #[test]
    fn no_flag_and_no_terminal_asks_nothing() {
        assert!(matches!(
            SecretSource::resolve(None, false, false),
            Err(SecretInputError::NoTerminal)
        ));
    }

    fn text(value: &str) -> Zeroizing<String> {
        Zeroizing::new(value.to_owned())
    }

    #[test]
    fn one_final_line_end_is_removed() {
        for (given, expected) in [
            ("secret", "secret"),
            ("secret\n", "secret"),
            ("secret\r\n", "secret"),
            ("  spaced  \n", "  spaced  "),
            ("lone\rreturn", "lone\rreturn"),
        ] {
            let mut value = text(given);
            assert!(strip_one_line_end(&mut value).is_ok(), "{given:?}");
            assert_eq!(value.as_str(), expected, "{given:?}");
        }
    }

    #[test]
    fn a_second_line_is_refused() {
        for given in [
            "one\ntwo",
            "one\ntwo\n",
            "one\n\n",
            "\n\n",
            "one\r\ntwo\r\n",
        ] {
            let mut value = text(given);
            assert!(
                matches!(
                    strip_one_line_end(&mut value),
                    Err(SecretInputError::MoreThanOneLine)
                ),
                "{given:?}"
            );
        }
    }

    #[test]
    fn white_space_around_a_recovery_string_is_trimmed() {
        for (given, expected) in [
            ("slkey1abc", "slkey1abc"),
            ("  slkey1abc", "slkey1abc"),
            ("slkey1abc \t\r\n", "slkey1abc"),
            ("\n  slkey1abc  \n", "slkey1abc"),
            ("   \n", ""),
            ("", ""),
        ] {
            let mut value = text(given);
            trim_in_place(&mut value);
            assert_eq!(value.as_str(), expected, "{given:?}");
        }
    }

    #[test]
    fn a_reader_is_read_to_its_end() {
        let read = read_bounded(Cursor::new(b"hello\n".to_vec()), 6).unwrap();
        assert_eq!(read.as_str(), "hello\n");
        let read = read_bounded(Cursor::new(Vec::new()), 0).unwrap();
        assert_eq!(read.as_str(), "");
    }

    #[test]
    fn the_largest_input_is_read_and_one_byte_more_is_refused() {
        let at = vec![b'a'; MAX_SECRET_INPUT as usize];
        let read = read_bounded(Cursor::new(at), MAX_SECRET_INPUT).unwrap();
        assert_eq!(read.len() as u64, MAX_SECRET_INPUT);
        let past = vec![b'a'; MAX_SECRET_INPUT as usize + 1];
        assert!(matches!(
            read_bounded(Cursor::new(past), MAX_SECRET_INPUT),
            Err(SecretInputError::TooLarge)
        ));
    }

    #[test]
    fn an_input_longer_than_its_hint_is_refused() {
        assert!(matches!(
            read_bounded(Cursor::new(b"0123456789".to_vec()), 5),
            Err(SecretInputError::TooLarge)
        ));
        let huge = vec![b'a'; MAX_SECRET_INPUT as usize * 2];
        assert!(matches!(
            read_bounded(Cursor::new(huge), u64::MAX),
            Err(SecretInputError::TooLarge)
        ));
    }

    #[test]
    fn a_source_with_no_length_is_read_up_to_the_most_a_secret_may_be() {
        assert_eq!(size_hint(true, 12), 12);
        assert_eq!(size_hint(false, 0), MAX_SECRET_INPUT);
        let hint = size_hint(false, 0);
        let read = read_bounded(Cursor::new(b"from a pipe\n".to_vec()), hint).unwrap();
        assert_eq!(read.as_str(), "from a pipe\n");
    }

    #[test]
    fn text_that_is_not_utf8_is_refused() {
        for bytes in [vec![0xff, 0xfe], b"ok\xc3".to_vec(), vec![0x80]] {
            let len = bytes.len() as u64;
            assert!(matches!(
                read_bounded(Cursor::new(bytes), len),
                Err(SecretInputError::NotText)
            ));
        }
    }

    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("broken"))
        }
    }

    #[test]
    fn a_read_error_is_io() {
        assert!(matches!(
            read_bounded(Failing, MAX_SECRET_INPUT),
            Err(SecretInputError::Io { .. })
        ));
    }
}
