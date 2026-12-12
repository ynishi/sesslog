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
//! seal:  raw entry ──> inner payload ──> compress ──> AEAD seal ──> ciphertext
//!                           │                            ▲
//!                           └── blind identifiers ───────┘ (bound as associated data)
//!
//! open:  ciphertext ──> AEAD open ──> decompress ──> inner payload ──> raw entry
//! ```
//!
//! The inner payload is `[header_len: u32 BE][header JSON][raw bytes]`. The raw
//! bytes of the entry are carried as they were read, without parsing or
//! re-encoding.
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
//! The primitives are HKDF-SHA256 and the hash it stands on from `ring`,
//! XChaCha20-Poly1305 from `chacha20poly1305` and Argon2id from `argon2`; each
//! comes from an audited crate and is pinned to an exact version. `bech32` is
//! an encoding and `zeroize` is memory hygiene: neither is a cryptographic
//! primitive.
//!
//! # Map
//!
//! - [`keyring`]: the keyring, its generations and the body encoding.
//! - [`kdf`]: the derivations and the derived key types.
//! - [`keyfile`]: the protected file and the costs of its key derivation.
//! - [`recovery`]: the recovery string.
//! - [`secret`]: the passphrase and the recovery string as values that wipe
//!   themselves and print nothing.
//! - [`random`]: the port through which every random byte comes in.
//! - [`error`]: the error type and the names it points at.
//!
//! # Limitations
//!
//! - Not everything is wiped. The internal state of `ring`'s HKDF is not under
//!   this crate's control and is not wiped. A secret that moves leaves the copy
//!   it was moved from on the stack, which a wiping container cannot reach.
//!   The buffers inside the dependencies' own code are theirs. Wiping narrows
//!   what a memory dump shows; it does not make a dump safe.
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
//! - Every field of the outer envelope that the store can see is bound to the
//!   ciphertext as associated data. Opening fails when a row was swapped,
//!   reordered or relabelled.
//! - Each seal draws a fresh random nonce.
#![warn(missing_docs)]

pub mod error;
pub mod kdf;
pub mod keyfile;
pub mod keyring;
pub mod random;
pub mod recovery;
pub mod secret;

pub use error::{KdfParam, KeyringError, KeyringPart, VersionField};
pub use kdf::{DedupKey, GenerationKey, MetaKey, SealingKey, SessionDataKey};
pub use keyfile::KdfParams;
pub use keyring::{Keyring, MAX_GENERATIONS};
pub use random::{RandomError, RandomSource};
pub use secret::{Passphrase, RecoveryString};
