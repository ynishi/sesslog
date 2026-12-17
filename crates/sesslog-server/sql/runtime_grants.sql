-- What the role that runs `sesslog-server serve` (and the key and audit-listing
-- commands) is granted. Run it as the owner of the tables, in the database the
-- service uses, after the migrations and again after any migration that adds a
-- table. It is idempotent.
--
-- It grants to the group role `sesslog_service`, which the operator creates once
-- (roles belong to the whole server, so no migration makes it):
--
--     CREATE ROLE sesslog_service NOLOGIN;
--     GRANT sesslog_service TO <the login the service connects as>;
--
-- The login must be neither a superuser nor a member of the role that owns the
-- tables. The crate doc says what that guarantees and what it does not.
--
-- The trigram index of the entries needs the extension `pg_trgm`, which the
-- first migration creates in the schema `public`; the runtime role needs no
-- grant on it beyond the usage of the schema below, since the functions of an
-- extension may be executed by everyone.
--
-- What is not granted is as much the point as what is. `audit_events` gets
-- SELECT and INSERT only: no UPDATE, DELETE or TRUNCATE, and neither TRIGGER nor
-- REFERENCES, since a role with TRIGGER can attach a trigger of its own and alter
-- every event before it is stored. Do not grant ALL on it. Its identity column
-- needs no grant on its sequence: an insert into an identity column takes the
-- next value without one, and the ingest sequence of an entry is an identity
-- column too.

GRANT USAGE ON SCHEMA public TO sesslog_service;

-- The store: vaults are made by the first batch or key of a vault, entries are
-- only ever added, and the audit events are only ever added.
GRANT SELECT, INSERT ON vaults, raw_entries, audit_events TO sesslog_service;

-- The session heads are updated by each batch, and a key is updated by its last
-- use and by its revoke.
GRANT SELECT, INSERT, UPDATE ON session_heads, api_keys TO sesslog_service;

-- The tags: a batch inserts the derived tags of its entries and of its
-- sessions and updates the facts of its sessions, and the task of `serve`
-- replaces derived rows, which for the many-valued tags of a session is a delete of the
-- session's derived rows and an insert of the new ones.
GRANT SELECT, INSERT, UPDATE ON entry_tags, session_facts TO sesslog_service;
GRANT SELECT, INSERT, DELETE ON session_tags TO sesslog_service;

-- `serve` and `admin` check the migrations against the ones the binary embeds,
-- and apply none: reading sqlx's table is all they need of it.
GRANT SELECT ON _sqlx_migrations TO sesslog_service;
