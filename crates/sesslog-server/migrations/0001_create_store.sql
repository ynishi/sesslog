-- The store of sesslog-server: vaults, the entries of a vault, and the derived
-- head of each session. The module doc of `postgres` in the crate says what
-- reads each table and index.
--
-- The entries are stored as they were written: the text of the harness's log
-- line is a column the database reads, and search runs over it with the
-- trigram index of `pg_trgm`. The role that runs this migration must be allowed
-- to create the extension (a trusted extension, from PostgreSQL 13, needs only
-- `CREATE` on the database; otherwise a superuser creates it once beforehand,
-- and `IF NOT EXISTS` then finds it).

-- Search reads the text of the entries as UTF-8, and a text column of another
-- encoding would hold it differently, so a database of another server encoding
-- is refused.
DO $$
BEGIN
    IF current_setting('server_encoding') <> 'UTF8' THEN
        RAISE EXCEPTION 'sesslog needs a database whose server_encoding is UTF8, this one is %',
            current_setting('server_encoding');
    END IF;
END
$$;

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE vaults (
    vault_id   UUID        PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per entry: the fields of the entry, and the two values the store
-- gives. No column but the arrival number has a default: the store writes every
-- field, and a default would fill one without anyone having chosen it.
--
-- The label columns (host, profile, session, parent_session, stream, slot) and
-- the hint are `COLLATE "C"`: a session scan orders by `stream`, and the core
-- orders streams by the bytes of their text, so the database must not order them
-- by the collation of its locale. The text of the entry (`raw`) keeps the
-- database's own collation: the trigram index and `ILIKE` read it.
CREATE TABLE raw_entries (
    -- The number the store gives an entry when it arrives. With a cache per
    -- session, two sessions would hand out numbers from separate ranges, and the
    -- lock of a vault would no longer order the numbers by commit: so the
    -- sequence hands them out one at a time (CACHE 1, the default, stated so
    -- that nobody raises it). An identity column needs no grant on its
    -- sequence: an insert takes the next value without one.
    ingest_seq        BIGINT      GENERATED ALWAYS AS IDENTITY (CACHE 1) PRIMARY KEY,
    vault_id          UUID        NOT NULL REFERENCES vaults (vault_id),
    entry_id          BYTEA       NOT NULL CHECK (octet_length(entry_id) = 32),
    schema_ver        SMALLINT    NOT NULL,
    source            TEXT        NOT NULL,
    source_version    TEXT,
    host              TEXT        NOT NULL COLLATE "C",
    profile           TEXT                 COLLATE "C",
    session           TEXT        NOT NULL COLLATE "C",
    parent_session    TEXT                 COLLATE "C",
    stream            TEXT        NOT NULL COLLATE "C",
    slot              TEXT        NOT NULL COLLATE "C",
    seq               BIGINT      NOT NULL,
    workspace_hint    TEXT                 COLLATE "C",
    -- The three times of a row stay within the range of the domain, from the
    -- start of the year 1 to the end of the year 9999, so that every row the
    -- store reads back is one it can return: the driver cannot read
    -- `infinity` or a year its calendar library does not hold into a time.
    source_updated_at TIMESTAMPTZ CHECK (source_updated_at BETWEEN '0001-01-01 00:00:00+00'
                                                               AND '9999-12-31 23:59:59.999999+00'),
    event_time        TIMESTAMPTZ CHECK (event_time BETWEEN '0001-01-01 00:00:00+00'
                                                        AND '9999-12-31 23:59:59.999999+00'),
    observed_at       TIMESTAMPTZ NOT NULL CHECK (observed_at BETWEEN '0001-01-01 00:00:00+00'
                                                                  AND '9999-12-31 23:59:59.999999+00'),
    -- What search reads: the raw bytes as text. When the bytes are valid UTF-8
    -- without a NUL character this is the entry itself and `raw_bytes` is NULL;
    -- otherwise it is the lossy reading with the NUL characters removed, and
    -- `raw_bytes` holds the exact bytes. `text`, never `jsonb`: jsonb changes
    -- the order of keys and the white space, and refuses `\u0000`.
    raw               TEXT        NOT NULL,
    raw_bytes         BYTEA,
    raw_size          INTEGER     NOT NULL CHECK (raw_size >= 0),
    -- The start of the statement that stores the entry, which runs after the
    -- lock of the vault is held. A batch writes it; there is no default.
    ingested_at       TIMESTAMPTZ NOT NULL CHECK (ingested_at BETWEEN '0001-01-01 00:00:00+00'
                                                                  AND '9999-12-31 23:59:59.999999+00'),
    CONSTRAINT uq_raw_entries_entry UNIQUE (vault_id, entry_id)
);

-- A session scan: one session of a source, in the order of its cursor.
CREATE INDEX idx_raw_entries_session_scan
    ON raw_entries (vault_id, source, session, stream, seq, ingest_seq);

-- A range scan: the entries of a vault in arrival order; a search: the same
-- order, backwards.
CREATE INDEX idx_raw_entries_vault_ingest_seq
    ON raw_entries (vault_id, ingest_seq);

-- The entries of a source by effective time. The expression is the effective
-- time of the store's statements, written the same.
CREATE INDEX idx_raw_entries_source_time
    ON raw_entries (vault_id, source, COALESCE(event_time, observed_at), ingest_seq);

-- The latest revision of a slot.
CREATE INDEX idx_raw_entries_slot_rev
    ON raw_entries (vault_id, source, session, stream, slot, ingest_seq DESC);

-- The entries of a machine and of an account.
CREATE INDEX idx_raw_entries_host
    ON raw_entries (vault_id, host);
CREATE INDEX idx_raw_entries_profile
    ON raw_entries (vault_id, profile);

-- Search: the trigram index serves `raw ILIKE '%term%'` for a term of three
-- characters or more. A term of fewer is answered by reading every row of the
-- vault. In a database whose character type is `C`, the trigrams of a text
-- outside ASCII are not made, and a Japanese term is read the same way.
CREATE INDEX idx_raw_entries_raw_trgm
    ON raw_entries USING gin (raw gin_trgm_ops);

-- Derived: a projection of the entries, not an entity of its own, keyed by what
-- it summarises (a vault, a source and a session text) and not by a surrogate.
-- One row per session, kept in the transaction of the batch that adds entries
-- to it, from the rows that batch really inserted. `host` and `profile` are
-- those of the latest entry of the session.
CREATE TABLE session_heads (
    vault_id          UUID        NOT NULL REFERENCES vaults (vault_id),
    source            TEXT        NOT NULL,
    session           TEXT        NOT NULL COLLATE "C",
    host              TEXT        NOT NULL COLLATE "C",
    profile           TEXT                 COLLATE "C",
    first_event_time  TIMESTAMPTZ,
    last_event_time   TIMESTAMPTZ,
    first_ingested_at TIMESTAMPTZ NOT NULL,
    last_ingested_at  TIMESTAMPTZ NOT NULL,
    entry_count       BIGINT      NOT NULL,
    raw_bytes_total   BIGINT      NOT NULL,
    last_ingest_seq   BIGINT      NOT NULL,
    PRIMARY KEY (vault_id, source, session)
);

-- The sessions of a vault, the most recently written first.
CREATE INDEX idx_session_heads_recent
    ON session_heads (vault_id, last_ingested_at DESC);
