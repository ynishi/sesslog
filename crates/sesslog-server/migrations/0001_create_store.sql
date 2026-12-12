-- The store of sesslog-server: vaults, the entries of a vault, and the derived
-- head of each session. The module doc of `postgres` in the crate says what
-- reads each table and index.

CREATE TABLE vaults (
    vault_id   UUID        PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per entry: the fields of the outer envelope, and the two values the
-- store gives. No envelope column has a default: the store writes every field,
-- and a default would fill one without anyone having chosen it.
CREATE TABLE raw_entries (
    vault_id       UUID        NOT NULL REFERENCES vaults (vault_id),
    entry_id       BYTEA       NOT NULL CHECK (length(entry_id) = 32),
    schema_ver     SMALLINT    NOT NULL,
    source         TEXT        NOT NULL,
    source_version TEXT,
    session_key    BYTEA       NOT NULL CHECK (length(session_key) = 16),
    stream_key     BYTEA       NOT NULL CHECK (length(stream_key) = 16),
    slot_key       BYTEA       NOT NULL CHECK (length(slot_key) = 16),
    seq            BIGINT      NOT NULL,
    -- The three times of a row stay within the range of the domain, from the
    -- start of the year 1 to the end of the year 9999, so that every row the
    -- store reads back is one it can return: the driver cannot read
    -- `infinity` or a year its calendar library does not hold into a time.
    event_time     TIMESTAMPTZ CHECK (event_time BETWEEN '0001-01-01 00:00:00+00'
                                                     AND '9999-12-31 23:59:59.999999+00'),
    observed_at    TIMESTAMPTZ NOT NULL CHECK (observed_at BETWEEN '0001-01-01 00:00:00+00'
                                                               AND '9999-12-31 23:59:59.999999+00'),
    codec          SMALLINT    NOT NULL,
    cipher         SMALLINT    NOT NULL,
    key_id         TEXT        NOT NULL,
    nonce          BYTEA       NOT NULL CHECK (length(nonce) = 24),
    raw_size       INTEGER     NOT NULL CHECK (raw_size >= 0),
    ciphertext     BYTEA       NOT NULL,
    -- The number the store gives an entry when it arrives. The sequence hands
    -- numbers out one at a time (CACHE 1, below).
    ingest_seq     BIGSERIAL   NOT NULL,
    -- The start of the statement that stores the entry, which runs after the
    -- lock of the vault is held. A batch writes it; there is no default.
    ingested_at    TIMESTAMPTZ NOT NULL CHECK (ingested_at BETWEEN '0001-01-01 00:00:00+00'
                                                               AND '9999-12-31 23:59:59.999999+00'),
    PRIMARY KEY (vault_id, entry_id)
);

-- With a cache per session, two sessions hand out numbers from separate
-- ranges, and the lock of a vault would no longer order the numbers by commit.
-- One is the default; it is stated so that nobody raises it.
ALTER SEQUENCE raw_entries_ingest_seq_seq CACHE 1;

-- The sealed payload is stored out of line and never compressed.
ALTER TABLE raw_entries ALTER COLUMN ciphertext SET STORAGE EXTERNAL;

-- A session scan: one session of a source, in the order of its cursor.
CREATE INDEX idx_raw_entries_session_scan
    ON raw_entries (vault_id, source, session_key, stream_key, seq, ingest_seq);

-- A range scan: the entries of a vault in arrival order.
CREATE UNIQUE INDEX idx_raw_entries_vault_ingest_seq
    ON raw_entries (vault_id, ingest_seq);

-- The entries of a source by effective time. The expression is the effective
-- time of the store's statements, written the same.
CREATE INDEX idx_raw_entries_source_time
    ON raw_entries (vault_id, source, COALESCE(event_time, observed_at), ingest_seq);

-- The latest revision of a slot.
CREATE INDEX idx_raw_entries_slot_rev
    ON raw_entries (vault_id, source, session_key, stream_key, slot_key, ingest_seq DESC);

-- Derived: one row per session, kept in the transaction of the batch that adds
-- entries to it, from the rows that batch really inserted.
CREATE TABLE session_heads (
    vault_id          UUID        NOT NULL REFERENCES vaults (vault_id),
    source            TEXT        NOT NULL,
    session_key       BYTEA       NOT NULL CHECK (length(session_key) = 16),
    first_event_time  TIMESTAMPTZ,
    last_event_time   TIMESTAMPTZ,
    first_ingested_at TIMESTAMPTZ NOT NULL,
    last_ingested_at  TIMESTAMPTZ NOT NULL,
    entry_count       BIGINT      NOT NULL,
    raw_bytes_total   BIGINT      NOT NULL,
    last_ingest_seq   BIGINT      NOT NULL,
    PRIMARY KEY (vault_id, source, session_key)
);

-- The sessions of a vault, the most recently written first.
CREATE INDEX idx_session_heads_recent
    ON session_heads (vault_id, last_ingested_at DESC);
