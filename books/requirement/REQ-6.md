---
id: "01a26991-ff1e-777e-ae1a-6154cf8e5f5f"
key: "REQ-6"
grounds: ["F-6"]
title: "A raw entry is sealed into an envelope the store cannot read, and opens only with the keyring and the outer fields it was sealed with"
---
`sesslog-crypto` seals a raw entry into an envelope and opens it again, with the keyring of #5 and the envelope types of #2.

- **Inner payload.** `[header_len: u32 BE][header JSON][raw bytes]`. The header carries what the store must not see: the source, the raw session and stream identifiers, the parent session, the slot, the host, the profile, a workspace hint and the source's update time, and copies of the source version, the event time and the observed time, which bind those outer fields. The raw bytes are carried untouched: what opens is byte for byte what was sealed.
- **Pipeline.** Inner payload, then zstd at level 3, then XChaCha20-Poly1305 under the session data key of the sealing generation, with a fresh 24-byte nonce from the random port for every seal.
- **Entry identifier.** HMAC-SHA256 under the dedup key over `"sesslog:entry:v1\0"`, the source, the raw session identifier, the raw stream identifier, the slot and the raw bytes, each separated by a zero byte. No time and no host is part of it.
- **Session, stream and slot keys.** HMAC-SHA256 under the meta key, cut to 16 bytes, each with its own label (`sesslog:session:v1`, `sesslog:stream:v1`, `sesslog:slot:v1`); the session key also covers the source.
- **Associated data.** `"sesslog:aad:v1\0"`, then the schema version (u16), the vault identifier (16), the entry identifier (32), the source (length-prefixed), the session, stream and slot keys (16 each), the sequence (i64), the codec (u16), the cipher (u16) and the key generation (length-prefixed). Integers are big endian; a length prefix is two bytes.

The constraints:

- The same raw entry in the same slot yields the same entry identifier on any machine holding the keyring, however often it is sealed.
- Opening fails when any field of the outer envelope was changed, or the ciphertext was moved to another row or another vault. The associated data binds the fields it lists; a field it does not list (the raw size, the source version, the event time, the observed time) is bound by being checked against what opens.
- A changed entry in the same slot is a new envelope with a new identifier and the same slot key; nothing is overwritten.
- An identifier that would make the separated input ambiguous (empty, or holding a zero byte) is refused before anything is sealed.
- No error and no `Debug` output carries a key, a value of the header or the raw bytes. A crypto primitive comes from an audited crate, as REQ-4 requires.
