---
id: "01a26955-6913-7176-b6a6-304d51016b74"
key: "REQ-4"
grounds: ["F-4"]
title: "Identifier keys never change with a rotation, encryption keys come in generations, and every secret stays on the client and out of sight"
---
A keyring belongs to one vault and holds two kinds of secret, each 32 random bytes made on the client: one identity key, never rotated, and one encryption key per generation (`k1`, `k2`, ...).

- From the identity key, by HKDF-SHA256 with the vault identifier as salt: the dedup key (info `sesslog:kdf:dedup:v1`), which the entry identifier is computed under, and the meta key (info `sesslog:kdf:meta:v1`), which the session, stream and slot keys are computed under.
- From each encryption key, by HKDF-SHA256 with the vault identifier as salt, the generation key (info `sesslog:kdf:enc:v1:` followed by the generation label); from that, a key per session (salt: the session key, info `sesslog:dek:v1`).
- Adding a generation changes neither the dedup key nor the meta key, nor the key of any earlier generation. One generation is the one new entries are sealed with.
- A keyring can be created, given a new generation, turned into the content of a file protected by a passphrase and read back from it, and exported to and imported from a recovery string that holds the vault identifier, the identity key and every generation. A keyring read back from either derives the same keys.
- A wrong passphrase, a damaged file or a damaged recovery string builds no keyring and is reported as an error.

The constraints:

- Secrets are generated on the client and never sent. The crate that holds them reads no environment, touches no file and opens no connection.
- A crypto primitive is never implemented here: it comes from an audited crate, and the versions of crypto crates are pinned exactly.
- Secrets are wiped from memory when dropped, and appear in no `Debug` output and no error, the passphrase and the recovery string included.
- Randomness comes in through a port, so that tests are deterministic.
