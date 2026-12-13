-- The audit events of sesslog-server: failed authentications, refused scopes and
-- key changes. The module doc of `audit` in the crate says what each event
-- holds and how a flood is bounded; the crate doc says who may change or delete
-- one.
--
-- This migration does nothing that names a role. Roles are shared by every
-- database of a server, so what the service's role is granted is the script
-- `sql/runtime_grants.sql`, run by the operator.
--
-- Needs PostgreSQL 15 or later: the unique index below treats nulls as equal.
--
-- No column has a default but the identity: the service writes every value from
-- its own clock and never chooses the identifier.

CREATE TABLE audit_events (
    -- Always the table's: the service cannot choose an identifier. An insert
    -- into an identity column needs no right on its sequence.
    event_id       BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The service's clock, within the range of the domain, as the other tables.
    occurred_at    TIMESTAMPTZ NOT NULL CHECK (occurred_at BETWEEN '0001-01-01 00:00:00+00'
                                                                AND '9999-12-31 23:59:59.999999+00'),
    kind           TEXT        NOT NULL,
    outcome        TEXT        NOT NULL,
    -- Null exactly for a token no key has. No event holds a vault that does not
    -- exist: a key's vault exists, as its row was made with it.
    vault_id       UUID        REFERENCES vaults (vault_id),
    actor          TEXT        NOT NULL,
    -- The presented key of a refusal, or the admin key of a change. No foreign
    -- key to api_keys, here or in target_key_id: an event outlives anything that
    -- happens to a key row.
    actor_key_id   UUID,
    target_key_id  UUID,
    scope          TEXT,
    granted_scopes TEXT[],
    -- The start of the minute of a failure, from the service's clock in Unix
    -- microseconds; the unique index below is what bounds a flood.
    window_start   TIMESTAMPTZ CHECK (window_start BETWEEN '0001-01-01 00:00:00+00'
                                                       AND '9999-12-31 23:59:59.999999+00'),

    -- The names. The Rust enums are the one source of these literals in code,
    -- and a test reads these constraints and compares them with the enums.
    CONSTRAINT audit_events_kind_outcome CHECK (
           (kind = 'authentication' AND outcome IN ('unknown_key', 'revoked_key', 'expired_key'))
        OR (kind = 'authorization'  AND outcome = 'missing_scope')
        OR (kind = 'key_issue'      AND outcome = 'issued')
        OR (kind = 'key_revoke'     AND outcome IN ('revoked', 'already_revoked'))
    ),
    CONSTRAINT audit_events_actor_names CHECK (actor IN ('key', 'command', 'unidentified')),
    CONSTRAINT audit_events_scope_names CHECK (scope IN ('ingest', 'read', 'admin')),
    CONSTRAINT audit_events_granted_scope_names CHECK (
        granted_scopes <@ ARRAY['ingest', 'read', 'admin']::text[] AND cardinality(granted_scopes) >= 1
    ),

    -- What each kind has, and nothing else.
    CONSTRAINT audit_events_vault_shape CHECK ((vault_id IS NULL) = (outcome = 'unknown_key')),
    CONSTRAINT audit_events_actor_shape CHECK (
            (actor = 'unidentified') = (outcome = 'unknown_key')
        AND (actor = 'key') = (actor_key_id IS NOT NULL)
        AND (actor <> 'command' OR kind IN ('key_issue', 'key_revoke'))
    ),
    CONSTRAINT audit_events_target_shape CHECK
        ((target_key_id IS NOT NULL) = (kind IN ('key_issue', 'key_revoke'))),
    CONSTRAINT audit_events_scope_shape CHECK
        ((scope IS NOT NULL) = (kind IN ('authentication', 'authorization'))),
    CONSTRAINT audit_events_granted_shape CHECK ((granted_scopes IS NOT NULL) = (kind = 'key_issue')),
    CONSTRAINT audit_events_window_shape CHECK
        ((window_start IS NOT NULL) = (kind IN ('authentication', 'authorization')))
);

-- A vault's events, newest first, with no sort. The deployment's list reads the
-- primary key backward.
CREATE INDEX idx_audit_events_vault
    ON audit_events (vault_id, event_id DESC);

-- The prune.
CREATE INDEX idx_audit_events_occurred_at
    ON audit_events (occurred_at);

-- The bound on a flood: one failure row for each kind, outcome, vault, key and
-- scope in each minute, across processes. Nulls are equal, so the failures of
-- an unknown token (no vault, no key) collide in their minute too. Written to
-- with an insert that does nothing on a conflict, so no right to update is
-- needed.
CREATE UNIQUE INDEX uq_audit_events_failure_window
    ON audit_events (kind, outcome, vault_id, actor_key_id, scope, window_start)
    NULLS NOT DISTINCT
    WHERE window_start IS NOT NULL;

-- Append only, as far as roles go: a second line behind the privileges the
-- runtime role is granted (`sql/runtime_grants.sql` says which). The triggers fire once for each statement, and the function runs
-- as the caller. The owner is read from the catalog, so no role name is written
-- here. A superuser passes the membership test, and the owner of the table can
-- always drop or alter it: the guarantee is about the runtime role.
CREATE FUNCTION audit_events_guard() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
AS $guard$
DECLARE
    owner_role oid;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'audit events are never updated'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT relowner INTO owner_role FROM pg_class WHERE oid = TG_RELID;
    IF NOT pg_has_role(current_user, owner_role, 'MEMBER') THEN
        RAISE EXCEPTION 'only the owner of audit_events may % it', TG_OP
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NULL;
END;
$guard$;

CREATE TRIGGER audit_events_no_update
    BEFORE UPDATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_guard();

CREATE TRIGGER audit_events_owner_delete
    BEFORE DELETE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_guard();

CREATE TRIGGER audit_events_owner_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_guard();
