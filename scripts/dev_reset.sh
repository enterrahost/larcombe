#!/usr/bin/env bash
# Reset the Larcombe test database to an empty schema and run all migrations.
#
# Only TEST_DATABASE_URL is read, and its database name must end in "_test".
# larcombe_stage is never a target, even when DATABASE_URL is set in the
# environment.
set -euo pipefail

ENV_FILE="${LARCOMBE_ENV_FILE:-/opt/larcombe/env/database.env}"
if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

if [[ -z "${TEST_DATABASE_URL:-}" ]]; then
  echo "dev_reset: TEST_DATABASE_URL is not set; refusing to guess a database" >&2
  exit 1
fi

db_name="${TEST_DATABASE_URL##*/}"
db_name="${db_name%%\?*}"
if [[ ! "$db_name" =~ _test$ ]]; then
  echo "dev_reset: refusing to reset database '$db_name' (name must end in _test)" >&2
  exit 1
fi

psql_url="${TEST_DATABASE_URL/postgresql+psycopg/postgresql}"
psql "$psql_url" -X -v ON_ERROR_STOP=1 <<'SQL'
DROP SCHEMA IF EXISTS larcombe CASCADE;
DROP SCHEMA IF EXISTS public CASCADE;
CREATE SCHEMA public;
SQL

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

alembic_bin="${ALEMBIC:-alembic}"
if ! command -v "$alembic_bin" >/dev/null 2>&1; then
  echo "dev_reset: alembic not found; activate the project venv or set ALEMBIC" >&2
  exit 1
fi

LARCOMBE_MIGRATION_URL="$TEST_DATABASE_URL" "$alembic_bin" upgrade head
echo "dev_reset: $db_name migrated to head"
