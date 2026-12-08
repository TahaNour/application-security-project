-- V1: append-only, hash-chained audit log (SEC-NREP-02, SEC-AUDT-01/04, SEC-AUTZ-04).
-- Run by Flyway as traceit_migrator (table owner). Roles come from deploy/postgres/01-roles.sql.

CREATE TABLE audit_event (
    seq            BIGSERIAL   PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL,
    actor          TEXT        NOT NULL,
    action         TEXT        NOT NULL,
    target         TEXT,
    result         TEXT        NOT NULL,
    ip             INET,
    correlation_id UUID        NOT NULL,
    prev_hash      BYTEA       NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash           BYTEA       NOT NULL CHECK (octet_length(hash) = 32),
    -- A fork (two rows with the same predecessor) becomes an error, not a silent corruption.
    CONSTRAINT audit_event_prev_hash_uq UNIQUE (prev_hash),
    CONSTRAINT audit_event_hash_uq      UNIQUE (hash)
);

CREATE FUNCTION audit_forbid() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_event est en ajout seul';
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_no_change
    BEFORE UPDATE OR DELETE ON audit_event
    FOR EACH ROW EXECUTE FUNCTION audit_forbid();

CREATE TRIGGER audit_no_truncate
    BEFORE TRUNCATE ON audit_event
    FOR EACH STATEMENT EXECUTE FUNCTION audit_forbid();

-- Fire even when session_replication_role = replica.
ALTER TABLE audit_event ENABLE ALWAYS TRIGGER audit_no_change;
ALTER TABLE audit_event ENABLE ALWAYS TRIGGER audit_no_truncate;

-- Defense in depth, second layer: privileges. ALTER DEFAULT PRIVILEGES (01-roles.sql) would
-- otherwise hand traceit_app UPDATE/DELETE on every new table, so reset this table explicitly.
REVOKE ALL ON audit_event FROM PUBLIC;
REVOKE ALL ON audit_event FROM traceit_app;
REVOKE ALL ON audit_event FROM traceit_backup;
GRANT SELECT, INSERT ON audit_event TO traceit_app;
GRANT USAGE ON SEQUENCE audit_event_seq_seq TO traceit_app;
GRANT SELECT ON audit_event TO traceit_backup;
