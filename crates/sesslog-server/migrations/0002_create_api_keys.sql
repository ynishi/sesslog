-- The API keys of sesslog-server, and the index of the session list. The doc of
-- `PgStore` in the crate says what reads each table and index.
--
-- No column has a default: the issuer writes `created_at` from the service's
-- clock, as the store writes its times, and a default would fill one without
-- anyone having chosen it.

CREATE TABLE api_keys (
    -- UUID version 7, made by the issuer.
    key_id       UUID        PRIMARY KEY,
    vault_id     UUID        NOT NULL REFERENCES vaults (vault_id),
    -- Shown to tell keys apart; never used for a lookup.
    key_prefix   TEXT        NOT NULL,
    -- SHA-256 of the token. The unique index is the index of the one lookup a
    -- request makes. The token itself is never stored.
    secret_hash  BYTEA       NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
    label        TEXT        NOT NULL,
    scopes       TEXT[]      NOT NULL,
    -- The times of a row stay within the range of the domain, as in the
    -- migration of the store, so that every row the service reads back decodes.
    created_at   TIMESTAMPTZ NOT NULL CHECK (created_at BETWEEN '0001-01-01 00:00:00+00'
                                                           AND '9999-12-31 23:59:59.999999+00'),
    expires_at   TIMESTAMPTZ CHECK (expires_at BETWEEN '0001-01-01 00:00:00+00'
                                                   AND '9999-12-31 23:59:59.999999+00'),
    revoked_at   TIMESTAMPTZ CHECK (revoked_at BETWEEN '0001-01-01 00:00:00+00'
                                                   AND '9999-12-31 23:59:59.999999+00'),
    -- The last request that authenticated with the key; NULL before the first.
    -- Written by the use record, never by the insert, and in no index: it is
    -- read with its row and written by the primary key.
    last_used_at TIMESTAMPTZ CHECK (last_used_at BETWEEN '0001-01-01 00:00:00+00'
                                                     AND '9999-12-31 23:59:59.999999+00'),
    -- The admin key that issued this key over HTTP; NULL when the command did.
    -- It is written once and never followed by the service: it lets the keys
    -- an admin key minted be listed after it leaks. Nothing here says the issuer
    -- is of the same vault as the key it issued (no composite foreign key): the
    -- service's reach alone keeps it so.
    issued_by    UUID        REFERENCES api_keys (key_id)
);

-- The keys of a vault, in the order they were made. `key_id` ends the index so
-- that the list's tie-break on it needs no sort.
CREATE INDEX idx_api_keys_vault
    ON api_keys (vault_id, created_at, key_id);

-- The session list: the sessions of a vault, the most recently written first.
-- `last_ingest_seq` is unique within a vault in practice (each ingest sequence
-- belongs to one entry of one session), so it is a total order without a
-- tie-breaker, unlike `last_ingested_at`, which is one value for every session
-- of one batch. `idx_session_heads_recent` of the first migration stays: it is
-- written by every batch and read by no statement, and is kept because a
-- released migration is not edited.
CREATE INDEX idx_session_heads_vault_last_ingest_seq
    ON session_heads (vault_id, last_ingest_seq DESC);
