#!/bin/sh
# Creates the launchpad database and its two LOGIN roles (sql/bootstrap.sql) and
# sets both passwords. Arguments go to psql, for example a connection string:
#
#   LAUNCHPAD_DB_PASSWORD=... LAUNCHPAD_MPASS_DB_PASSWORD=... \
#     sh sql/bootstrap.sh "postgresql://postgres:<pw>@<host>:5432/postgres"
#
# Idempotent: re-running resets both passwords to the values given, so the
# cluster is reconciled with the deployment's secrets. Needs psql and setsid
# (both are in the postgres images).
set -eu

# Before any change: Postgres accepts an empty password with only a NOTICE while
# stripping authentication, and mpass_auth_user being unable to connect means
# /token returns 503 for every login platform-wide.
if [ -z "${LAUNCHPAD_DB_PASSWORD:-}" ] || [ -z "${LAUNCHPAD_MPASS_DB_PASSWORD:-}" ]; then
    echo "REFUSED: LAUNCHPAD_DB_PASSWORD and LAUNCHPAD_MPASS_DB_PASSWORD must both be set and non-empty. Nothing was changed." >&2
    exit 1
fi
command -v setsid >/dev/null || { echo "REFUSED: setsid is missing. Nothing was changed." >&2; exit 1; }

psql -f "$(dirname "$0")/bootstrap.sql" "$@"

# \password hashes the password in psql, so the server and its log never see it.
# It prefers a terminal over stdin; setsid takes the terminal away.
printf '%s\n%s\n' "$LAUNCHPAD_DB_PASSWORD" "$LAUNCHPAD_DB_PASSWORD" |
    setsid psql -q -c '\password launchpad_api_user' "$@" >/dev/null
printf '%s\n%s\n' "$LAUNCHPAD_MPASS_DB_PASSWORD" "$LAUNCHPAD_MPASS_DB_PASSWORD" |
    setsid psql -q -c '\password mpass_auth_user' "$@" >/dev/null

# Both halves of "can authenticate", because they fail independently: a role can
# have no password, and NOLOGIN blocks a role that has one.
#
# Only a true superuser can read pg_authid. Managed Postgres hands out a
# CREATEROLE admin instead (alloydbsuperuser on AlloyDB, cloudsqlsuperuser on
# Cloud SQL, rds_superuser on RDS), and pg_roles masks rolpassword. There only
# the NOLOGIN half can be checked here; the check at the top already refused the
# other before anything changed.
psql -v ON_ERROR_STOP=1 "$@" <<'SQL'
DO $$
DECLARE
    unauthenticated TEXT;
BEGIN
    IF has_table_privilege('pg_catalog.pg_authid', 'SELECT') THEN
        SELECT string_agg(rolname, ', ')
          INTO unauthenticated
          FROM pg_authid
         WHERE rolname IN ('launchpad_api_user', 'mpass_auth_user')
           AND (rolpassword IS NULL OR NOT rolcanlogin);
    ELSE
        RAISE NOTICE 'Not a superuser, so pg_authid is unreadable: checking LOGIN only. The empty-password guard covered the passwords.';
        SELECT string_agg(rolname, ', ')
          INTO unauthenticated
          FROM pg_roles
         WHERE rolname IN ('launchpad_api_user', 'mpass_auth_user')
           AND NOT rolcanlogin;
    END IF;

    IF unauthenticated IS NOT NULL THEN
        RAISE EXCEPTION
            'Provisioning left % unable to authenticate (no password, or NOLOGIN). Set LAUNCHPAD_DB_PASSWORD and LAUNCHPAD_MPASS_DB_PASSWORD and re-run.',
            unauthenticated;
    END IF;
END
$$;
SQL
echo "launchpad: database and roles are in place. Next: python -m src.migrate"
