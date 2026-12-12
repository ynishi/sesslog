//! Codec and crypto layer of sesslog: turns one raw entry into a sealed
//! envelope on the client, and back.
//!
//! This layer sits outside the storage port of `sesslog-core`. The port moves
//! opaque bytes, so the choice of cipher and the choice of store do not touch
//! each other, and a store never needs a key.
//!
//! # Flow
//!
//! ```text
//! seal:  RawEntry ──> inner payload ──> zstd ──> XChaCha20-Poly1305 ──> Envelope
//!           │                                          ▲
//!           └── blind identifiers ─────────────────────┘ (bound as associated data)
//!
//! open:  Envelope ──> AEAD open ──> decompress ──> inner payload ──> OpenedEntry
//!           │                                                           ▲
//!           └── content checked against the envelope's fields ──────────┘
//! ```
//!
//! [`seal()`] and [`open()`] run it, and the module [`seal`](mod@crate::seal)
//! says in what order. The input and output are in [`entry`].
//!
//! **The inner payload** is `[header_len: u32 BE][header JSON][raw bytes]`. The
//! header holds what the store must not see: the source, the raw session and
//! stream identifiers, the parent session, the slot, the host, the profile, a
//! workspace hint and the time the source updated the entry. It also holds
//! copies of the source version, the event time and the observed time, which
//! bind those three outer fields. The header is at most 64 KiB, and times in it
//! are integers of microseconds since the Unix epoch. The raw bytes follow the
//! header as they were read, without parsing or re-encoding. Opening reads at
//! most the length prefix, the largest header and the raw size the envelope
//! says of decompressed output, and caps the decoder's window.
//!
//! **The pipeline** compresses the inner payload with zstd at level 3 and seals
//! it with XChaCha20-Poly1305 under the session data key of the keyring's
//! newest generation, with a fresh 24-byte nonce drawn from the
//! [`RandomSource`] for every seal.
//!
//! **The identifiers** are HMAC-SHA256. In the formulas `||` joins bytes, `0`
//! is one zero byte, and each label ends in a zero byte:
//!
//! ```text
//! entry identifier = HMAC(dedup key, "sesslog:entry:v1\0" || source || 0 || session || 0
//!                                    || stream || 0 || slot || 0 || raw bytes)
//! session key      = HMAC(meta key,  "sesslog:session:v1\0" || source || 0 || session)[..16]
//! stream key       = HMAC(meta key,  "sesslog:stream:v1\0" || stream)[..16]
//! slot key         = HMAC(meta key,  "sesslog:slot:v1\0" || slot)[..16]
//! ```
//!
//! `source` is the canonical name of the source, and `session`, `stream` and
//! `slot` are the raw identifiers the harness wrote. No time and no host is
//! part of the entry identifier, so the same raw entry in the same slot has the
//! same identifier however often and wherever it is sealed.
//!
//! **The associated data** is, with integers big endian and a length prefix of
//! two bytes:
//!
//! ```text
//! "sesslog:aad:v1\0" || schema version (u16) || vault identifier (16)
//!   || entry identifier (32) || len(source) || source
//!   || session key (16) || stream key (16) || slot key (16)
//!   || sequence (i64) || codec (u16) || cipher (u16)
//!   || len(generation label) || generation label
//! ```
//!
//! # Keys
//!
//! A [`Keyring`] belongs to one vault and holds two kinds of secret, both
//! independent random values of 32 bytes that are made on the client and never
//! leave it:
//!
//! - the identity key, one per vault and never rotated. The entry identifier
//!   and the session, stream and slot keys are keyed hashes under it, so they
//!   stay the same on every machine and across every rotation.
//! - the encryption keys, one per generation. A new generation is added to
//!   rotate; the old ones stay to open what they sealed.
//!
//! Every other key is derived from one of them with HKDF-SHA256. None is
//! written to the file or the recovery string: the keyring derives them when
//! it is built and holds them, wiped on drop. The module [`kdf`] states each
//! derivation.
//!
//! ```text
//! identity key (random, never rotated)
//!   |-- HKDF, salt: vault id, info "sesslog:kdf:dedup:v1" --> dedup key
//!   |                                          the entry identifier is computed under it
//!   `-- HKDF, salt: vault id, info "sesslog:kdf:meta:v1"  --> meta key
//!                                              the session, stream and slot keys
//!
//! encryption key of kN (random, one per generation)
//!   `-- HKDF, salt: vault id, info "sesslog:kdf:enc:v1:" + "kN" --> generation key
//!         `-- HKDF, salt: session key, info "sesslog:dek:v1"    --> session data key
//!                                              seals the entries of one session
//! ```
//!
//! ## Rotation
//!
//! [`Keyring::add_generation`] draws a new encryption key and numbers it after
//! the last. The identity key, the vault identifier and every earlier key are
//! untouched, so every identifier stays the same and no session is split.
//! [`Keyring::sealing_key`] moves to the new generation, and entries sealed
//! under an earlier one open through [`Keyring::generation_key`].
//!
//! ## What a leak costs
//!
//! - **An encryption key** (or a generation key derived from it): the entries
//!   sealed under that generation are readable with it. New entries go under a
//!   new generation, which the leaked key does not open. Making the old entries
//!   unreadable to the holder of the key means sealing them again under a new
//!   key.
//! - **The identity key**: whoever holds it can test guesses of an entry's
//!   plaintext against its identifier, and can see which rows share a session,
//!   stream or slot. It decrypts nothing. The remedy is a new vault and every
//!   entry sealed again under it; all identifiers change, because they are
//!   computed under keys derived from the identity key.
//!
//! ## The file and the recovery string
//!
//! A keyring leaves memory in two forms, and both carry the same encoding of
//! it ([`keyring`], "The body"):
//!
//! - the protected file, sealed under a passphrase: [`keyfile`].
//! - the recovery string, as Bech32m text a person writes down: [`recovery`].
//!
//! The primitives are HKDF-SHA256, HMAC-SHA256 and the hash they stand on from
//! `ring`, XChaCha20-Poly1305 from `chacha20poly1305` and Argon2id from
//! `argon2`; each comes from an audited crate and is pinned to an exact
//! version. `bech32` is an encoding, `zeroize` is memory hygiene, `zstd` is
//! compression and `serde` with `serde_json` write the header: none of them is
//! a cryptographic primitive.
//!
//! # Map
//!
//! - [`entry`]: the raw entry that is sealed, the entry that is opened, and the
//!   header between them.
//! - [`seal`](mod@crate::seal): [`seal()`], [`open()`] and the order of their
//!   steps.
//! - [`keyring`]: the keyring, its generations and the body encoding.
//! - [`kdf`]: the derivations and the derived key types.
//! - [`keyfile`]: the protected file and the costs of its key derivation.
//! - [`recovery`]: the recovery string.
//! - [`secret`]: the passphrase and the recovery string as values that wipe
//!   themselves and print nothing.
//! - [`random`]: the port through which every random byte comes in.
//! - [`error`]: the error types and the names they point at.
//!
//! Three modules are private, and the modules above use them: `blind` (the
//! HMAC and the identifiers), `payload` (the header, the inner payload and
//! the compression) and `aad` (the associated data).
//!
//! # Limitations
//!
//! - Not everything is wiped. The internal state of `ring`'s HKDF and HMAC
//!   is not under this crate's control and is not wiped. The plaintext
//!   buffers of sealing and opening (the raw bytes, the inner payload and its
//!   compressed form) are not wiped either. A secret that moves leaves the copy
//!   it was moved from on the stack, which a wiping container cannot reach.
//!   The buffers inside the dependencies' own code are theirs. Wiping narrows
//!   what a memory dump shows; it does not make a dump safe.
//! - XChaCha20-Poly1305 is not an IETF standard: its draft expired. It is the
//!   extended-nonce construction of ChaCha20-Poly1305 that the draft described,
//!   and it is used through `chacha20poly1305`, whose implementation is the one
//!   this crate relies on.
//! - The crate builds C code: `zstd` binds the reference zstd library, so a C
//!   compiler is needed to build it.
//! - A keyring holds at most [`MAX_GENERATIONS`] generations; a new vault is
//!   the way out.
//! - `arch-lint.toml` keeps this crate from the file system, processes, the
//!   environment, the network, the clock and every random source but the
//!   port, but it checks `use` paths only. A call written as a full path in an
//!   expression, with no `use`, is outside what it checks, and review covers
//!   it.
//!
//! # Invariants
//!
//! - The same raw entry in the same slot yields the same entry identifier, on
//!   any machine holding the keyring, however often it is sealed.
//! - Every field of the outer envelope is bound, and changing any one makes
//!   opening fail, so a row that was swapped, reordered or relabelled does not
//!   open. How each is bound:
//!   - the associated data holds the schema version, the vault, the entry
//!     identifier, the source, the session, stream and slot keys, the sequence,
//!     the codec, the cipher and the key generation;
//!   - the AEAD holds the nonce and the ciphertext;
//!   - the checks after opening hold the raw size, the source version, the
//!     event time and the observed time (the header carries the last three as
//!     copies), and also recompute the entry identifier and the session,
//!     stream and slot keys from what opened.
//! - A store, and the stream format, must carry the event time and the
//!   observed time to the microsecond, unchanged. The header holds them as
//!   integers of microseconds, so an envelope whose time was rounded, shifted
//!   or re-zoned no longer opens.
//! - Each seal draws a fresh random nonce.
//! - A failure of the AEAD is one error whatever was changed, so opening is
//!   no oracle: see [`EnvelopeError::Open`].
#![warn(missing_docs)]

mod aad;
mod blind;
pub mod entry;
pub mod error;
pub mod kdf;
pub mod keyfile;
pub mod keyring;
mod payload;
pub mod random;
pub mod recovery;
pub mod seal;
pub mod secret;

pub use entry::{EntryHeader, OpenedEntry, RawEntry, RawSessionId, RawStreamId, SlotId};
pub use error::{
    EntryField, EnvelopeError, EnvelopeField, KdfParam, KeyringError, KeyringPart, PayloadPart,
    VersionField,
};
pub use kdf::{DedupKey, GenerationKey, MetaKey, SealingKey, SessionDataKey};
pub use keyfile::KdfParams;
pub use keyring::{Keyring, MAX_GENERATIONS};
pub use random::{RandomError, RandomSource};
pub use seal::{open, seal};
pub use secret::{Passphrase, RecoveryString};
