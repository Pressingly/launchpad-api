-- =============================================================================
-- launchpad bootstrap: the database and the two LOGIN roles. Needs a superuser,
-- or on managed Postgres its CREATEDB + CREATEROLE admin (AlloyDB's
-- alloydbsuperuser), which is why it is the deployment's step and not the
-- image's. Run it with psql before `python -m src.migrate`, from Ansible, a
-- Kubernetes Job on a postgres image, or by hand, through sql/bootstrap.sh:
--
--   LAUNCHPAD_DB_PASSWORD=... LAUNCHPAD_MPASS_DB_PASSWORD=... \
--     sh sql/bootstrap.sh "postgresql://postgres:<pw>@<host>:5432/postgres"
--
-- Connect to the maintenance database, since `launchpad` does not exist on the
-- first run.
--
-- This file sets no password: a password in ALTER ROLE ends up in the server log
-- wherever DDL is logged. bootstrap.sh sets both with psql's \password, which
-- sends only a hash, and then checks them.
--
-- Idempotent: re-running creates what is missing.
-- =============================================================================

\set ON_ERROR_STOP on

-- CREATE DATABASE cannot run in a transaction block and has no IF NOT EXISTS,
-- hence \gexec: the SELECT yields the statement only when the database is absent.
SELECT 'CREATE DATABASE launchpad'
 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'launchpad')\gexec

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'launchpad_api_user') THEN
        CREATE ROLE launchpad_api_user WITH LOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mpass_auth_user') THEN
        CREATE ROLE mpass_auth_user WITH LOGIN;
    END IF;
END
$$;

-- A role that pre-existed as NOLOGIN would otherwise keep a password it can
-- never use.
ALTER ROLE launchpad_api_user WITH LOGIN;
ALTER ROLE mpass_auth_user    WITH LOGIN;

GRANT CONNECT ON DATABASE launchpad TO launchpad_api_user, mpass_auth_user;

\echo 'launchpad: database and roles exist. Their passwords are set by sql/bootstrap.sh, not by this file.'
