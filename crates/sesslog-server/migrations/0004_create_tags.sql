-- The tags of the store: free name and value pairs on an entry and on a
-- session, kept beside the entries and never in them. The doc of `PgStore` in
-- the crate says what reads and writes each table.
--
-- A tag has an origin. `derived` tags are made from the original entries by
-- the rules of a harness (`claude-code/1`) and are replaced whenever they are
-- derived again. `added` tags are written by a person or an agent and are never
-- touched by a derivation. The two origins are rows of their own, so a
-- derivation that replaces its rows cannot reach the others.
--
-- No name of a tag is a column, so a new name needs no migration. The rules of
-- a name and a value are the core's (`TagName`, `TagValue`); where a tag is a
-- column of its own (`session_tags`) the schema checks them too.
--
-- This migration changes no table of the earlier ones. Over a store that
-- already holds entries the tables start empty: run `sesslog-server admin
-- derive` once, after the deploy is complete, to derive what is stored.

-- The tags of an entry: one row per entry and origin, the tags one JSON object
-- (each name a key, its values an array of texts). An entry's tags are few.
-- `ingest_seq` is the entry's arrival number, unique in the whole table of
-- entries.
CREATE TABLE entry_tags (
    ingest_seq BIGINT NOT NULL REFERENCES raw_entries (ingest_seq),
    origin     TEXT   NOT NULL CHECK (origin IN ('derived', 'added')),
    rules      TEXT,
    tags       JSONB  NOT NULL CHECK (jsonb_typeof(tags) = 'object'),
    PRIMARY KEY (ingest_seq, origin),
    CONSTRAINT entry_tags_rules_of_derived CHECK ((rules IS NOT NULL) = (origin = 'derived'))
);

-- The many-valued tags of a session, one row per value: of the origin
-- `derived`, each path the session touched and each sub-agent stream it has;
-- of the origin `added`, what a person or an agent added. A session can touch
-- any number of paths, so they are rows, which a batch adds to without reading
-- the others. The name and the value are checked as the core checks them, so
-- no row can be read back as something that is no tag.
CREATE TABLE session_tags (
    vault_id UUID NOT NULL REFERENCES vaults (vault_id),
    source   TEXT NOT NULL,
    session  TEXT NOT NULL COLLATE "C",
    name     TEXT NOT NULL COLLATE "C"
             CHECK (name ~ '^[a-z][a-z0-9._-]{0,63}$'),
    value    TEXT NOT NULL COLLATE "C"
             CHECK (octet_length(value) BETWEEN 1 AND 4096),
    origin   TEXT NOT NULL CHECK (origin IN ('derived', 'added')),
    PRIMARY KEY (vault_id, source, session, name, value, origin)
);

-- The derived facts of a session, one row per session: what its tags are
-- folded from (`facts`, the core's `SessionFacts` as JSON, a fixed number of
-- values), the rules that folded them, how many entries were folded
-- (`folded`), how many sub-agent streams it has (`subagents`, the number of its
-- derived `subagent` rows), and its single-valued tags (`tags`, a JSON object
-- as in `entry_tags`). A row is current when its rules are the binary's and
-- `folded` is the session's `entry_count`.
CREATE TABLE session_facts (
    vault_id  UUID   NOT NULL REFERENCES vaults (vault_id),
    source    TEXT   NOT NULL,
    session   TEXT   NOT NULL COLLATE "C",
    rules     TEXT   NOT NULL,
    folded    BIGINT NOT NULL CHECK (folded >= 0),
    subagents BIGINT NOT NULL CHECK (subagents >= 0),
    facts     JSONB  NOT NULL CHECK (jsonb_typeof(facts) = 'object'),
    tags      JSONB  NOT NULL CHECK (jsonb_typeof(tags) = 'object'),
    PRIMARY KEY (vault_id, source, session)
);
