-- Run ONCE as the PostgreSQL superuser, passwords come from the environment, never from Git:
--   psql -h localhost -U postgres -d traceit -v ON_ERROR_STOP=1 \
--        -v migrator_pw="$TRACEIT_MIGRATOR_PW" -v app_pw="$TRACEIT_APP_PW" -v backup_pw="$TRACEIT_BACKUP_PW" \
--        -f deploy/postgres/01-roles.sql
SELECT format('CREATE ROLE %I LOGIN', r)
  FROM (VALUES ('traceit_migrator'), ('traceit_app'), ('traceit_backup')) v(r)
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec

ALTER ROLE traceit_migrator PASSWORD :'migrator_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE traceit_app      PASSWORD :'app_pw'      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE traceit_backup   PASSWORD :'backup_pw'   NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;           -- already the default since PG 15
GRANT USAGE  ON SCHEMA public TO traceit_app, traceit_backup;
GRANT USAGE, CREATE ON SCHEMA public TO traceit_migrator;

-- Tables created later by Flyway (B's V2, V3...) are usable by the app without DDL rights.
ALTER DEFAULT PRIVILEGES FOR ROLE traceit_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO traceit_app;
ALTER DEFAULT PRIVILEGES FOR ROLE traceit_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO traceit_app;
ALTER DEFAULT PRIVILEGES FOR ROLE traceit_migrator IN SCHEMA public
    GRANT SELECT ON TABLES TO traceit_backup;
