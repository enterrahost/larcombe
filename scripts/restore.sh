#!/usr/bin/env bash
# Larcombe restore drill: restore an encrypted backup ONLY into a brand-new
# temporary database (ADR 0009 section 6.3). The live database is never
# modified. Requires a separate GNUPGHOME holding the backup private key.
#
# Usage:
#   scripts/restore.sh <manifest-or-dump-file|DIR> [--keep] [--yes]
#                      [--require-head] [--config FILE]
#
# Environment: RESTORE_GNUPGHOME, optional RESTORE_GPG_PASSPHRASE_FILE,
# RESTORE_ADMIN_DATABASE_URL or RESTORE_DB_URL (fresh target URLs for
# alembic/audit verification), optional RESTORE_DB_NAME (must match
# larcombe_restore_*), PG* env / PGPASSFILE or BACKUP_DB_URL for the
# dedicated larcombe_backup database role (createdb/pg_restore/dropdb/psql;
# no sudo), RESTORE_APP_DATABASE_URL_BASE (or LARCOMBE_DATABASE_URL) for the
# runtime-role smoke, and LARCOMBE_BIN / LARCOMBE_CLI for the audit-verify
# CLI. Audit key-ring settings must be present in the restore environment for
# `larcombe audit verify`. Optional RESTORE_WORK_DIR (default
# /opt/larcombe/restore-work, mode 0700, owned by the restore account) holds
# the decrypted dump temporarily and must not be inside BACKUP_LOCAL_DIR or
# BACKUP_WORK_DIR; secrets are passed to helper processes via the environment,
# never argv.
#
# Exit codes: 0 restore drill passed; 1 restore/verification failed; 2 usage.
#
# PostgreSQL client tools must match the PostgreSQL server major version:
# pg_restore major == server major. The script checks this before decrypting/
# creating a database and fails with an actionable message on a mismatch (for
# example a PostgreSQL 18 client from `ubuntu-latest` against a PostgreSQL 16
# server; CI pins Ubuntu 24.04 / PG16). On a pg_restore failure the last lines
# of its stderr are printed (never dump contents) before the error exit.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd -P)"

TARGET=""
KEEP_DB=0
ASSUME_YES=0
REQUIRE_HEAD=0
CONFIG_FILE="${RESTORE_CONFIG_FILE:-${BACKUP_CONFIG_FILE:-}}"
WORK_DIR=""
DECRYPTED_FILE=""
CREATED_DB=""
RESTORE_SUCCEEDED=0
STAGE="init"

usage() {
    sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

log() { printf '%s restore: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
warn() { printf '%s restore: warning: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { printf '%s restore: error: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; exit 1; }

file_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }
file_uid() { stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"; }
file_size() { stat -c '%s' "$1" 2>/dev/null || stat -f '%z' "$1"; }
file_dev() { stat -c '%d' "$1" 2>/dev/null || stat -f '%d' "$1"; }

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        die "no SHA-256 tool found"
    fi
}

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }

pg_client_major() {
    local bin="$1" out major
    out="$("$bin" --version 2>/dev/null </dev/null || true)"
    major="$(printf '%s\n' "$out" | sed -nE 's/^[^(]*\(PostgreSQL\) ([0-9]+).*/\1/p')"
    [ -n "$major" ] || major="$(printf '%s\n' "$out" | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1 | cut -d. -f1 || true)"
    printf '%s\n' "$major"
}

check_pg_client_matches_server() {
    local client_bin="$1" client_label="$2" server_major="$3" client_major
    client_major="$(pg_client_major "$client_bin")"
    if ! [[ "$client_major" =~ ^[0-9]+$ ]]; then
        warn "$client_label version could not be parsed; ensure its major matches the PostgreSQL server major ($server_major)"
        return 0
    fi
    if [ "$client_major" != "$server_major" ]; then
        die "$client_label major version $client_major does not match PostgreSQL server major $server_major; install matching PostgreSQL client tools (PostgreSQL 16 server needs the PG16 client, e.g. Ubuntu 24.04; an ubuntu-latest PG18 client fails against PG16)"
    fi
}

server_major() {
    local db="$1" ver major
    ver="$(psql_admin -d "$db" -c "SHOW server_version" 2>/dev/null | head -n 1 || true)"
    major="$(printf '%s\n' "$ver" | sed -nE 's/^[^0-9]*([0-9]+).*/\1/p')"
    [ -n "$major" ] || die "could not determine PostgreSQL server major version"
    printf '%s\n' "$major"
}

is_forbidden_path() {
    local p="$1"
    case "$p" in
        /var/www|/var/www/*|/opt/larcombe/app|/opt/larcombe/app/*|"$REPO_ROOT"|"$REPO_ROOT"/*)
            return 0 ;;
    esac
    if [ "${RESTORE_ALLOW_TMP:-${BACKUP_ALLOW_TMP:-0}}" != "1" ]; then
        case "$p" in
            /tmp|/tmp/*|/var/tmp|/var/tmp/*|/private/tmp|/private/tmp/*)
                return 0 ;;
        esac
    fi
    return 1
}

check_secure_file() {
    local file="$1" label="$2"
    [ -f "$file" ] && [ ! -L "$file" ] || die "$label must be a regular file: $file"
    [ -r "$file" ] || die "$label is not readable: $file"
    local mode
    mode="$(file_mode "$file")"
    if [ $((8#$mode & 077)) -ne 0 ]; then
        die "$label must not be group/world accessible (expected 0600): $file"
    fi
}

check_secure_dir() {
    local dir="$1" label="$2"
    [ -n "$dir" ] || die "$label is not configured"
    is_forbidden_path "$dir" && die "$label must not be under /tmp, the web root or the repository: $dir"
    [ -d "$dir" ] || die "$label does not exist: $dir"
    local mode
    mode="$(file_mode "$dir")"
    if [ $((8#$mode & 077)) -ne 0 ]; then
        die "$label must not be group/world accessible (expected 0700): $dir"
    fi
    [ "$(file_uid "$dir")" = "$(id -u)" ] || die "$label must be owned by the restore account: $dir"
}

path_inside() {
    # Exit 0 when $1 is $2 or below $2 after resolving symlinks and '..'.
    CHILD_PATH="$1" PARENT_PATH="$2" python3 - <<'PY'
import os

child = os.path.realpath(os.environ["CHILD_PATH"])
parent = os.path.realpath(os.environ["PARENT_PATH"])
if child == parent or child.startswith(parent.rstrip("/") + "/"):
    raise SystemExit(0)
raise SystemExit(1)
PY
}

check_restore_work_outside_backups() {
    local parent
    for parent in "$BACKUP_LOCAL_DIR" "$BACKUP_WORK_DIR"; do
        [ -n "$parent" ] || continue
        if path_inside "$RESTORE_WORK_DIR" "$parent"; then
            die "RESTORE_WORK_DIR must be outside BACKUP_LOCAL_DIR and BACKUP_WORK_DIR (plaintext must never sit in backups or remote-copy scope): $RESTORE_WORK_DIR"
        fi
    done
}

load_config() {
    local file=""
    if [ -n "${CONFIG_FILE:-}" ]; then
        file="$CONFIG_FILE"
    elif [ -f /opt/larcombe/env/backup.env ]; then
        file="/opt/larcombe/env/backup.env"
    fi
    if [ -n "$file" ]; then
        [ -f "$file" ] && [ ! -L "$file" ] || die "config file must be a regular file: $file"
        [ -r "$file" ] || die "config file is not readable: $file"
        local mode
        mode="$(file_mode "$file")"
        if [ $((8#$mode & 077)) -ne 0 ]; then
            die "config file must be mode 0600 (no group/world bits): $file"
        fi
        set -a
        # shellcheck disable=SC1090
        . "$file"
        set +a
    fi
}

apply_defaults() {
    BACKUP_LOCAL_DIR="${BACKUP_LOCAL_DIR:-/opt/larcombe/backups}"
    BACKUP_WORK_DIR="${BACKUP_WORK_DIR:-${BACKUP_LOCAL_DIR}/.work}"
    BACKUP_LATEST_FILE="${BACKUP_LATEST_FILE:-latest}"
    RESTORE_DB_PREFIX="${RESTORE_DB_PREFIX:-larcombe_restore_}"
    RESTORE_DB_OWNER="${RESTORE_DB_OWNER:-}"
    RESTORE_APP_DIR="${RESTORE_APP_DIR:-$REPO_ROOT}"
    # Separate root-disk work directory, deliberately NOT under the backup
    # directory that retention and remote copies operate on.
    RESTORE_WORK_DIR="${RESTORE_WORK_DIR:-/opt/larcombe/restore-work}"
    RESTORE_MIN_FREE_MB="${RESTORE_MIN_FREE_MB:-${BACKUP_MIN_FREE_MB:-100}}"
    RESTORE_PSQL_BIN="${RESTORE_PSQL_BIN:-psql}"
    RESTORE_CREATEDB_BIN="${RESTORE_CREATEDB_BIN:-createdb}"
    RESTORE_DROPDB_BIN="${RESTORE_DROPDB_BIN:-dropdb}"
    RESTORE_PG_RESTORE_BIN="${RESTORE_PG_RESTORE_BIN:-pg_restore}"
    RESTORE_DB_NAME="${RESTORE_DB_NAME:-}"
    RESTORE_GNUPGHOME="${RESTORE_GNUPGHOME:-${BACKUP_RESTORE_GNUPGHOME:-}}"
    RESTORE_GPG_PASSPHRASE_FILE="${RESTORE_GPG_PASSPHRASE_FILE:-${BACKUP_GPG_PASSPHRASE_FILE:-}}"
    RESTORE_PGHOST="${RESTORE_PGHOST:-}"
    BACKUP_DB_URL="${BACKUP_DB_URL:-${BACKUP_DATABASE_URL:-}}"
}

setup_pg_connection() {
    if [ -n "${RESTORE_SUDO:-}" ]; then
        die "RESTORE_SUDO is not supported; restore runs as larcombe_backup through libpq PG*/PGPASSFILE"
    fi
    if [ -n "${BACKUP_DB_URL:-}" ]; then
        # Parse the backup-role URL into libpq environment; never pass it (or
        # its password) on a command line.
        eval "$(
            BDB_URL="$BACKUP_DB_URL" python3 - <<'PY'
import os
import shlex
from urllib.parse import unquote, urlsplit

u = urlsplit(os.environ["BDB_URL"])
values = {
    "PGHOST": u.hostname or "",
    "PGPORT": str(u.port or ""),
    "PGUSER": unquote(u.username or ""),
    "PGPASSWORD": unquote(u.password or ""),
}
for key, value in values.items():
    if value:
        print(f"export {key}={shlex.quote(value)}")
PY
        )"
    fi
    if [ -n "${RESTORE_PGHOST:-}" ]; then
        export PGHOST="$RESTORE_PGHOST"
    fi
}

run_pg() {
    # Direct libpq execution as the dedicated backup/restore database role;
    # no sudo and no superuser shell.
    "$@"
}

psql_admin() {
    local args=(-X -q -A -t -v ON_ERROR_STOP=1)
    run_pg "$RESTORE_PSQL_BIN" "${args[@]}" "$@"
}

resolve_cli() {
    if [ -n "${LARCOMBE_BIN:-${LARCOMBE_CLI:-}}" ]; then
        LARCOMBE_CLI_BIN="${LARCOMBE_BIN:-$LARCOMBE_CLI}"
    elif [ -x /opt/larcombe/venv/bin/larcombe ]; then
        LARCOMBE_CLI_BIN=/opt/larcombe/venv/bin/larcombe
    else
        LARCOMBE_CLI_BIN="larcombe"
    fi
}

rebase_url() {
    # Replace the database segment of a PostgreSQL URL without printing or
    # logging the URL (it can contain a password). Values travel via the
    # environment, never argv.
    REBASE_URL_BASE="$1" REBASE_URL_DB="$2" python3 - <<'PY'
import os
from urllib.parse import urlsplit, urlunsplit
base, db = os.environ["REBASE_URL_BASE"], os.environ["REBASE_URL_DB"]
u = urlsplit(base)
path = u.path or ""
if "/" in path[1:]:
    path = path.rsplit("/", 1)[0] + "/" + db
elif path.startswith("/") and path:
    path = "/" + db
else:
    path = "/" + db
print(urlunsplit((u.scheme, u.netloc, path, u.query, u.fragment)))
PY
}

url_from_pg_env() {
    local db_name="$1"
    RESTORE_DB_NAME_FOR_URL="$db_name" python3 - <<'PY'
import os
from urllib.parse import quote

user = os.environ.get("PGUSER", "")
password = os.environ.get("PGPASSWORD", "")
host = os.environ.get("PGHOST", "")
port = os.environ.get("PGPORT", "5432")
db = os.environ["RESTORE_DB_NAME_FOR_URL"]
if not user:
    raise SystemExit(1)
auth = quote(user, safe="")
if password:
    auth += ":" + quote(password, safe="")
if host and not host.startswith("/"):
    netloc = f"{auth}@{host}:{port}"
else:
    netloc = f"{auth}@"
print(f"postgresql+psycopg://{netloc}/{quote(db, safe='')}")
PY
}

parse_manifest() {
    local manifest="$1"
    check_secure_file "$manifest" "manifest"
    readarray -t V < <(python3 - "$manifest" <<'PY'
import json
import sys

try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit("invalid manifest JSON")
if doc.get("format", doc.get("format_version")) != 1:
    raise SystemExit("unsupported manifest format_version")
filename = doc.get("filename")
size = doc.get("size", doc.get("size_bytes"))
sha = doc.get("sha256")
anchor = doc.get("anchor") or {}
recipient = doc.get("gpg_recipient", (doc.get("encryption") or {}).get("recipient_fingerprint", ""))
if not filename or size is None or not sha:
    raise SystemExit("manifest missing filename/size/sha256")
if not anchor.get("file") or not anchor.get("sha256"):
    raise SystemExit("manifest missing anchor file/sha256")
print(filename)
print(size)
print(sha)
print(recipient)
print(anchor["file"])
print(anchor["sha256"])
print("true" if doc.get("anchor_exact_head") else "false")
print(doc.get("migration", doc.get("migration_head", "unknown")))
PY
    ) || die "manifest validation failed"
    [ "${#V[@]}" -eq 8 ] || die "manifest validation failed"
    MANIFEST_FILENAME="${V[0]}"
    MANIFEST_SIZE="${V[1]}"
    MANIFEST_SHA="${V[2]}"
    MANIFEST_RECIPIENT="${V[3]}"
    MANIFEST_ANCHOR="${V[4]}"
    MANIFEST_ANCHOR_SHA="${V[5]}"
    MANIFEST_EXACT="${V[6]}"
    MANIFEST_HEAD="${V[7]}"
    case "$MANIFEST_FILENAME" in
        */*|*..*) die "manifest filename must be a plain basename" ;;
    esac
    case "$MANIFEST_ANCHOR" in
        */*|*..*) die "manifest anchor filename must be a plain basename" ;;
    esac
}

counts_tsv() {
    local db="$1" sql="" table
    for table in tenants users contacts lists list_memberships compliance_policies campaigns messages delivery_events reply_events ledger_one_shot ledger_never_mail ledger_send_hold ledger_consent ledger_marks audit_log; do
        [ -n "$sql" ] && sql+=" UNION ALL "
        sql+="SELECT '$table|'||count(*) FROM public.$table"
    done
    psql_admin -d "$db" -c "$sql"
}

cleanup() {
    local rc=$?
    trap - EXIT
    if [ -n "$CREATED_DB" ]; then
        if [ "$rc" -ne 0 ] || [ "$KEEP_DB" != "1" ]; then
            if ! run_pg "$RESTORE_DROPDB_BIN" --if-exists "$CREATED_DB" >/dev/null 2>&1; then
                printf '%s restore: warning: could not drop temporary database %s; drop it manually\n' \
                    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$CREATED_DB" >&2
                [ "$rc" -ne 0 ] || rc=1
            else
                log "dropped temporary database $CREATED_DB"
            fi
        else
            log "kept temporary database $CREATED_DB (operator inspection)"
        fi
    fi
    if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
        # A decrypted plaintext dump is only ever written to the root-disk
        # work dir; shred it before removing the directory, including on
        # failures.
        if [ -n "${DECRYPTED_FILE:-}" ] && [ -f "$DECRYPTED_FILE" ]; then
            if command -v shred >/dev/null 2>&1; then
                shred -u "$DECRYPTED_FILE" 2>/dev/null || rm -f "$DECRYPTED_FILE"
            else
                rm -f "$DECRYPTED_FILE"
            fi
        fi
        rm -rf -- "$WORK_DIR"
    fi
    exit "$rc"
}

resolve_target() {
    local target="$1"
    [ -n "$target" ] || die "a backup manifest or .dump.gpg file is required"
    [ -e "$target" ] || die "backup target not found: $target"
    if [ -d "$target" ]; then
        [ -f "$target/$BACKUP_LATEST_FILE" ] || die "no latest pointer in directory: $target"
        local name
        name="$(head -n 1 "$target/$BACKUP_LATEST_FILE")"
        [ -n "$name" ] || die "latest pointer is empty"
        TARGET_DIR="$(cd -- "$target" >/dev/null 2>&1 && pwd -P)"
        MANIFEST_PATH="$TARGET_DIR/$name"
    elif [ "${target%.manifest.json}" != "$target" ]; then
        TARGET_DIR="$(cd -- "$(dirname -- "$target")" >/dev/null 2>&1 && pwd -P)"
        MANIFEST_PATH="$TARGET_DIR/$(basename -- "$target")"
    elif [ "${target%.dump.gpg}" != "$target" ]; then
        TARGET_DIR="$(cd -- "$(dirname -- "$target")" >/dev/null 2>&1 && pwd -P)"
        MANIFEST_PATH="$TARGET_DIR/$(basename -- "${target%.dump.gpg}").manifest.json"
    else
        die "backup target must be a manifest, a .dump.gpg file or a directory"
    fi
    [ -f "$MANIFEST_PATH" ] || die "manifest not found: $MANIFEST_PATH"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --keep) KEEP_DB=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        --require-head) REQUIRE_HEAD=1 ;;
        --config)
            shift
            [ $# -gt 0 ] || { echo "restore.sh: --config requires a file" >&2; exit 2; }
            CONFIG_FILE="$1"
            ;;
        --config=*) CONFIG_FILE="${1#--config=}" ;;
        -h|--help) usage; exit 0 ;;
        --*)
            echo "restore.sh: unknown option: $1" >&2
            exit 2
            ;;
        *)
            [ -z "$TARGET" ] || { echo "restore.sh: multiple backup targets given" >&2; exit 2; }
            TARGET="$1"
            ;;
    esac
    shift
done

[ -n "$TARGET" ] || { usage >&2; exit 2; }

trap cleanup EXIT

load_config
apply_defaults
setup_pg_connection

STAGE="prepare"
need_cmd gpg
need_cmd python3
need_cmd "$RESTORE_PSQL_BIN"
need_cmd "$RESTORE_PG_RESTORE_BIN"
STAGE="client-check"
PG_SERVER_MAJOR="$(server_major postgres)"
check_pg_client_matches_server "$RESTORE_PG_RESTORE_BIN" "pg_restore" "$PG_SERVER_MAJOR"
[ -n "$RESTORE_GNUPGHOME" ] || die "RESTORE_GNUPGHOME must point at a GNUPGHOME containing the backup private key"
check_secure_dir "$RESTORE_GNUPGHOME" "RESTORE_GNUPGHOME"
if [ -n "$RESTORE_GPG_PASSPHRASE_FILE" ]; then
    check_secure_file "$RESTORE_GPG_PASSPHRASE_FILE" "RESTORE_GPG_PASSPHRASE_FILE"
fi
is_forbidden_path "$RESTORE_WORK_DIR" && die "RESTORE_WORK_DIR must not be under /tmp, the web root or the repository"
check_restore_work_outside_backups
if [ ! -d "$RESTORE_WORK_DIR" ]; then
    mkdir -p -m 700 "$RESTORE_WORK_DIR" || die "cannot create RESTORE_WORK_DIR"
fi
check_secure_dir "$RESTORE_WORK_DIR" "RESTORE_WORK_DIR"
check_restore_work_outside_backups
WORK_DIR="$(mktemp -d "${RESTORE_WORK_DIR}/restore.XXXXXX")"
chmod 700 "$WORK_DIR"

STAGE="manifest"
resolve_target "$TARGET"
parse_manifest "$MANIFEST_PATH"
DUMP_PATH="$TARGET_DIR/$MANIFEST_FILENAME"
ANCHOR_PATH="$TARGET_DIR/$MANIFEST_ANCHOR"
check_secure_file "$DUMP_PATH" "encrypted backup"
check_secure_file "$ANCHOR_PATH" "anchor file"
[ "$(file_size "$DUMP_PATH")" = "$MANIFEST_SIZE" ] || die "backup size does not match manifest"
[ "$(sha256_file "$DUMP_PATH")" = "$MANIFEST_SHA" ] || die "backup SHA-256 does not match manifest"
[ "$(sha256_file "$ANCHOR_PATH")" = "$MANIFEST_ANCHOR_SHA" ] || die "anchor SHA-256 does not match manifest"
python3 - "$ANCHOR_PATH" <<'PY' >/dev/null 2>&1 || die "anchor file is not valid JSON"
import json
import sys
json.load(open(sys.argv[1], encoding="utf-8"))
PY

STAGE="gpg"
if [ -n "$MANIFEST_RECIPIENT" ]; then
    GNUPGHOME="$RESTORE_GNUPGHOME" gpg --batch --with-colons --list-secret-keys "$MANIFEST_RECIPIENT" 2>/dev/null \
        | grep -q '^sec:' || die "restore keyring has no secret key for the manifest recipient"
fi
GPG_BASE=(--batch --yes --homedir "$RESTORE_GNUPGHOME")
if [ -n "$RESTORE_GPG_PASSPHRASE_FILE" ]; then
    GPG_BASE+=(--pinentry-mode loopback --passphrase-file "$RESTORE_GPG_PASSPHRASE_FILE")
fi
STAGE="decrypt"
# Decrypt once to a 0600 root-disk work file before creating any database.
# Feeding pg_restore from a file (rather than a gpg | pg_restore pipeline)
# avoids a spurious gpg "Broken pipe" failure when pg_restore exits 0 after
# reading a custom-format archive. The work dir is removed (and this file
# shredded) by the EXIT trap on every path.
DECRYPTED_FILE="$WORK_DIR/restore.pgcustom"
if ! gpg "${GPG_BASE[@]}" --decrypt "$DUMP_PATH" >"$DECRYPTED_FILE" 2>"$WORK_DIR/decrypt.err"; then
    die "backup decryption failed (wrong key, wrong passphrase or corrupt ciphertext)"
fi
chmod 600 "$DECRYPTED_FILE"
[ -s "$DECRYPTED_FILE" ] || die "decrypted backup is empty"
PACKETS="$(gpg --batch --list-packets "$DUMP_PATH" 2>/dev/null || true)"
printf '%s\n' "$PACKETS" | grep -qE 'pubkey enc packet|symkey enc packet|encrypted data' \
    || die "backup is not a valid GPG container"

STAGE="fresh-db-name"
if [ -n "$RESTORE_DB_NAME" ]; then
    FRESH_DB="$RESTORE_DB_NAME"
else
    STAMP_LOWER="$(date -u +%Y%m%dT%H%M%SZ | tr 'A-Z' 'a-z')"
    FRESH_DB="${RESTORE_DB_PREFIX}${STAMP_LOWER}_$$"
fi
[[ "$FRESH_DB" =~ ^larcombe_restore_[a-z0-9_]+$ ]] \
    || die "fresh restore database name must match ^larcombe_restore_[a-z0-9_]+$ (got a refused name)"
case "$FRESH_DB" in
    larcombe_stage|larcombe_test|postgres|template0|template1) die "refusing to restore over a live/system database name" ;;
esac
EXISTS="$(psql_admin -d postgres -c "SELECT 1 FROM pg_database WHERE datname = '$FRESH_DB'")"
[ -z "$EXISTS" ] || die "fresh restore database already exists; refusing to overwrite it"

if [ "$ASSUME_YES" != "1" ] && [ -t 0 ]; then
    printf 'Restore %s into fresh database %s? [y/N] ' "$MANIFEST_FILENAME" "$FRESH_DB"
    read -r answer || true
    case "$answer" in
        y|Y|yes|YES) ;;
        *) die "restore cancelled" ;;
    esac
fi

STAGE="createdb"
need_cmd "$RESTORE_CREATEDB_BIN"
need_cmd "$RESTORE_DROPDB_BIN"
need_cmd "$RESTORE_PG_RESTORE_BIN"
if [ -n "${RESTORE_DB_OWNER:-}" ]; then
    run_pg "$RESTORE_CREATEDB_BIN" -O "$RESTORE_DB_OWNER" "$FRESH_DB" >/dev/null 2>&1 \
        || die "could not create fresh restore database"
else
    run_pg "$RESTORE_CREATEDB_BIN" "$FRESH_DB" >/dev/null 2>&1 \
        || die "could not create fresh restore database"
fi
CREATED_DB="$FRESH_DB"

STAGE="pg_restore"
# The fresh drill database is owned by the dedicated backup/restore role, not
# by a superuser; --no-owner keeps object creation/grants executable without
# superuser privileges. The temporary database is dropped after the drill.
if ! run_pg "$RESTORE_PG_RESTORE_BIN" --no-password --exit-on-error --no-owner --dbname="$FRESH_DB" \
    <"$DECRYPTED_FILE" >/dev/null 2>"$WORK_DIR/pg_restore.err"; then
    if [ -s "$WORK_DIR/pg_restore.err" ]; then
        warn "pg_restore stderr (last 20 lines):"
        tail -n 20 -- "$WORK_DIR/pg_restore.err" >&2 || true
    fi
    die "pg_restore failed; temporary database will be dropped"
fi
if command -v shred >/dev/null 2>&1; then
    shred -u "$DECRYPTED_FILE" 2>/dev/null || rm -f "$DECRYPTED_FILE"
else
    rm -f "$DECRYPTED_FILE"
fi
DECRYPTED_FILE=""
log "restore complete database=$FRESH_DB"

STAGE="urls"
# The fresh database's objects are owned by the restore role (pg_restore
# --no-owner), so the migration/audit checks must use a role that can read
# them: the privileged audit/admin URL (or the restore role's own PG* env),
# never the original owner/migrator URL by default.
ADMIN_BASE="${RESTORE_ADMIN_DATABASE_URL:-${LARCOMBE_ADMIN_DATABASE_URL:-${DATABASE_URL:-}}}"
MIGRATION_BASE="${RESTORE_MIGRATION_URL_BASE:-${RESTORE_ADMIN_DATABASE_URL:-$ADMIN_BASE}}"
if [ -n "${RESTORE_DB_URL:-}" ]; then
    FRESH_ADMIN_URL="$RESTORE_DB_URL"
    FRESH_MIGRATION_URL="$RESTORE_DB_URL"
else
    if [ -z "$ADMIN_BASE" ] && [ -n "${PGUSER:-}" ]; then
        ADMIN_BASE="$(url_from_pg_env "$FRESH_DB" || true)"
    fi
    if [ -z "$MIGRATION_BASE" ] && [ -n "${PGUSER:-}" ]; then
        MIGRATION_BASE="$(url_from_pg_env "$FRESH_DB" || true)"
    fi
    [ -n "$ADMIN_BASE" ] || die "RESTORE_ADMIN_DATABASE_URL/RESTORE_DB_URL (or PG* env) is required for audit verify"
    [ -n "$MIGRATION_BASE" ] || die "RESTORE_DB_URL or a migration/admin database URL is required for alembic current"
    FRESH_ADMIN_URL="$(rebase_url "$ADMIN_BASE" "$FRESH_DB")"
    FRESH_MIGRATION_URL="$(rebase_url "$MIGRATION_BASE" "$FRESH_DB")"
fi

STAGE="alembic"
if [ -n "${RESTORE_ALEMBIC_BIN:-}" ]; then
    ALEMBIC_BIN="$RESTORE_ALEMBIC_BIN"
elif [ -x /opt/larcombe/venv/bin/alembic ]; then
    ALEMBIC_BIN=/opt/larcombe/venv/bin/alembic
elif command -v alembic >/dev/null 2>&1; then
    ALEMBIC_BIN="alembic"
else
    die "alembic not found for restored-database check"
fi
if ! ( cd "$RESTORE_APP_DIR" && LARCOMBE_MIGRATION_URL="$FRESH_MIGRATION_URL" "$ALEMBIC_BIN" current ) \
    >"$WORK_DIR/alembic.out" 2>"$WORK_DIR/alembic.err"; then
    die "alembic current failed against the restored database"
fi
CURRENT_HEAD="$(awk 'NF && $1 !~ /^INFO/ {print $1; exit}' "$WORK_DIR/alembic.out")"
[ -n "$CURRENT_HEAD" ] || die "could not read alembic current output"
if [ -n "${MANIFEST_HEAD:-}" ] && [ "$MANIFEST_HEAD" != "unknown" ] && [ "$CURRENT_HEAD" != "$MANIFEST_HEAD" ]; then
    die "restored migration head ($CURRENT_HEAD) does not match manifest ($MANIFEST_HEAD)"
fi
log "alembic current=$CURRENT_HEAD"

STAGE="counts"
if ! counts_tsv "$FRESH_DB" >"$WORK_DIR/counts.tsv" 2>"$WORK_DIR/counts.err"; then
    die "could not read restored row counts"
fi
if ! python3 - "$MANIFEST_PATH" "$WORK_DIR/counts.tsv" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
expected = manifest.get("counts") or {}
fresh = {}
for line in open(sys.argv[2], encoding="utf-8"):
    line = line.strip()
    if "|" in line:
        key, value = line.split("|", 1)
        fresh[key] = int(value)
lower = []
for key, value in expected.items():
    if key not in fresh:
        lower.append(f"{key}: missing")
    elif fresh[key] < int(value):
        lower.append(f"{key}: restored={fresh[key]} manifest={value}")
if lower:
    print("restored counts are lower than the backup manifest counts:", "; ".join(lower), file=sys.stderr)
    raise SystemExit(1)
for key in ("tenants", "contacts", "lists", "ledger_one_shot", "ledger_never_mail", "ledger_send_hold", "ledger_consent", "ledger_marks", "audit_log"):
    if key in fresh:
        print(f"count {key}={fresh[key]}", file=sys.stderr)
PY
then
    die "restored row-count checks failed"
fi
log "row-count checks ok"

STAGE="audit-verify"
resolve_cli
command -v "$LARCOMBE_CLI_BIN" >/dev/null 2>&1 || [ -x "$LARCOMBE_CLI_BIN" ] \
    || die "larcombe CLI not found for audit verify"
VERIFY_ARGS=(audit verify --all --anchor-file "$ANCHOR_PATH" --json)
if [ "$REQUIRE_HEAD" = "1" ] || [ "$MANIFEST_EXACT" = "true" ]; then
    VERIFY_ARGS+=(--require-head)
fi
if ! LARCOMBE_ADMIN_DATABASE_URL="$FRESH_ADMIN_URL" "$LARCOMBE_CLI_BIN" "${VERIFY_ARGS[@]}" \
    >"$WORK_DIR/audit-verify.json" 2>"$WORK_DIR/audit-verify.err"; then
    die "audit verify failed against the restored database"
fi
python3 - "$WORK_DIR/audit-verify.json" <<'PY' >/dev/null 2>&1 \
    || die "audit verify did not return a valid JSON report"
import json
import sys
json.load(open(sys.argv[1], encoding="utf-8"))
PY
log "audit verify ok (anchor prefix check$([ "$REQUIRE_HEAD" = "1" ] || [ "$MANIFEST_EXACT" = "true" ] && echo ", require-head"))"

STAGE="runtime-smoke"
RUNTIME_BASE="${RESTORE_APP_DATABASE_URL_BASE:-${LARCOMBE_DATABASE_URL:-${APP_DATABASE_URL:-}}}"
if [ -n "$RUNTIME_BASE" ]; then
    FRESH_RUNTIME_URL="$(rebase_url "$RUNTIME_BASE" "$FRESH_DB")"
    readarray -t RT < <(RUNTIME_URL="$FRESH_RUNTIME_URL" python3 - <<'PY'
import os
from urllib.parse import unquote, urlsplit
u = urlsplit(os.environ["RUNTIME_URL"])
print(unquote(u.username or ""))
print(unquote(u.password or ""))
print(u.hostname or "")
print(u.port or 5432)
print(u.path.lstrip("/"))
PY
    )
    if [ "${#RT[@]}" -eq 5 ] && [ -n "${RT[0]}" ]; then
        if ! PGUSER="${RT[0]}" PGPASSWORD="${RT[1]}" PGHOST="${RT[2]}" PGPORT="${RT[3]}" PGDATABASE="${RT[4]}" \
            "$RESTORE_PSQL_BIN" -X -q -A -t -v ON_ERROR_STOP=1 \
            -c "SELECT current_user, (SELECT count(*) FROM public.tenants)" \
            >"$WORK_DIR/runtime.out" 2>"$WORK_DIR/runtime.err"; then
            die "runtime database role could not read the restored database"
        fi
        log "runtime smoke ok user=$(awk -F'|' '{print $1}' "$WORK_DIR/runtime.out") tenants=$(awk -F'|' '{print $2}' "$WORK_DIR/runtime.out")"
    else
        warn "runtime smoke skipped: could not parse runtime database URL"
    fi
else
    warn "runtime smoke skipped: set RESTORE_APP_DATABASE_URL_BASE or LARCOMBE_DATABASE_URL"
fi

STAGE="done"
RESTORE_SUCCEEDED=1
if [ "$KEEP_DB" = "1" ]; then
    log "restore drill passed database=$FRESH_DB (kept) head=$CURRENT_HEAD"
else
    log "restore drill passed database=$FRESH_DB head=$CURRENT_HEAD (will be dropped)"
fi
exit 0
