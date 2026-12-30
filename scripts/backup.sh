#!/usr/bin/env bash
# Larcombe encrypted database backup (ADR 0009 section 6.2).
#
# Configuration comes from a 0600 operator/backup-account environment file
# (default /opt/larcombe/env/backup.env, or --config FILE / BACKUP_CONFIG_FILE).
# It is separate from the application environment file. Never pass secrets on
# the command line or write plaintext dumps into /tmp, the web root or the
# repository.
#
# Usage:
#   scripts/backup.sh [--config FILE] [--dry-run]
#   scripts/backup.sh [--config FILE] --verify <manifest-or-dump-file|DIR>
#
# Exit codes: 0 success; 1 backup/verification failure; 2 usage error.
#
# PostgreSQL client tools must match the PostgreSQL server major version:
# pg_dump major == server major. The script checks this before the dump and
# fails with an actionable message on a mismatch (for example a PostgreSQL 18
# client from `ubuntu-latest` against a PostgreSQL 16 server; CI pins Ubuntu
# 24.04 / PG16). On a pg_dump failure the last lines of its stderr are printed
# (never dump contents) before the error exit.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd -P)"

MODE="backup"
VERIFY_TARGET=""
CONFIG_FILE="${BACKUP_CONFIG_FILE:-}"
WORK_RUN_DIR=""
CREATED_DB=""
PUBLISHED_FILE=""
MANIFEST_PUBLISHED=0
STAGE="init"

usage() {
    sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

log() {
    printf '%s backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

warn() {
    printf '%s backup: warning: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

die() {
    printf '%s backup: error: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

on_error() {
    local rc=$?
    if [ -n "${BACKUP_ALERT_CMD:-}" ]; then
        send_alert "backup_failed" "stage=${STAGE} exit=${rc}"
    fi
    exit "$rc"
}

send_alert() {
    [ -n "${BACKUP_ALERT_CMD:-}" ] || return 0
    # The alert hook receives only a sanitized summary as positional arguments.
    bash -c "$BACKUP_ALERT_CMD" _ "$1" "${2:-}" >/dev/null 2>&1 || true
}

# Portable file helpers (GNU coreutils on the reference host; BSD fallbacks for
# local developer runs).
file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

file_uid() {
    stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"
}

file_size() {
    stat -c '%s' "$1" 2>/dev/null || stat -f '%z' "$1"
}

file_dev() {
    stat -c '%d' "$1" 2>/dev/null || stat -f '%d' "$1"
}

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

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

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
    # Tests may use a temporary directory on a throwaway cluster with an
    # ephemeral GPG key. Real host runs keep this disabled.
    if [ "${BACKUP_ALLOW_TMP:-0}" != "1" ]; then
        case "$p" in
            /tmp|/tmp/*|/var/tmp|/var/tmp/*|/private/tmp|/private/tmp/*)
                return 0 ;;
        esac
    fi
    return 1
}

check_secure_dir() {
    local dir="$1" label="$2"
    [ -n "$dir" ] || die "$label is not configured"
    is_forbidden_path "$dir" && die "$label must not be under /tmp, the web root or the repository: $dir"
    [ -e "$dir" ] || mkdir -p -m 700 "$dir" || die "cannot create $label: $dir"
    [ -d "$dir" ] || die "$label is not a directory: $dir"
    local mode
    mode="$(file_mode "$dir")"
    if [ $((8#$mode & 077)) -ne 0 ]; then
        die "$label must not be group/world accessible (expected 0700): $dir"
    fi
    [ "$(file_uid "$dir")" = "$(id -u)" ] || die "$label must be owned by the backup account: $dir"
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
        is_forbidden_path "$file" && die "config file must not be inside the application/web root"
        set -a
        # shellcheck disable=SC1090
        . "$file"
        set +a
    fi
}

apply_defaults() {
    BACKUP_LOCAL_DIR="${BACKUP_LOCAL_DIR:-/opt/larcombe/backups}"
    BACKUP_WORK_DIR="${BACKUP_WORK_DIR:-${BACKUP_LOCAL_DIR}/.work}"
    BACKUP_TYPE="${BACKUP_TYPE:-full}"
    BACKUP_ENCRYPTION="${BACKUP_ENCRYPTION:-gpg}"
    BACKUP_RETENTION_COUNT="${BACKUP_RETENTION_COUNT:-14}"
    BACKUP_TIME_UTC="${BACKUP_TIME_UTC:-02:15}"
    BACKUP_DESTINATION_TYPE="${BACKUP_DESTINATION_TYPE:-local}"
    BACKUP_MIN_FREE_MB="${BACKUP_MIN_FREE_MB:-100}"
    BACKUP_PG_DUMP_BIN="${BACKUP_PG_DUMP_BIN:-pg_dump}"
    BACKUP_PSQL_BIN="${BACKUP_PSQL_BIN:-psql}"
    BACKUP_PGHOST="${BACKUP_PGHOST:-}"
    BACKUP_DB_URL="${BACKUP_DB_URL:-${BACKUP_DATABASE_URL:-}}"
    BACKUP_REMOTE_PORT="${BACKUP_REMOTE_PORT:-22}"
    BACKUP_LATEST_FILE="${BACKUP_LATEST_FILE:-latest}"
    GNUPGHOME="${GNUPGHOME:-/opt/larcombe/gpg-backup}"
    export GNUPGHOME
}

db_name_from_url() {
    # DB_URL_VALUE is supplied through the environment by the caller; a URL
    # with a password must never appear in argv.
    python3 - <<'PY'
import os
from urllib.parse import unquote, urlsplit

u = urlsplit(os.environ["DB_URL_VALUE"])
path = u.path.lstrip("/")
name = unquote(path.split("/", 1)[0]) if path else ""
if not name:
    raise SystemExit(1)
print(name)
PY
}

collect_db_candidate() {
    local source="$1" value="$2"
    [ -n "$value" ] || return 0
    if [ -z "${DB_CANDIDATE:-}" ]; then
        DB_CANDIDATE="$value"
        DB_SOURCES="$source"
    elif [ "$value" != "$DB_CANDIDATE" ]; then
        die "database name mismatch: $DB_SOURCES=$DB_CANDIDATE vs $source=$value; set BACKUP_DB_NAME/PGDATABASE/BACKUP_DB_URL/LARCOMBE_ADMIN_DATABASE_URL to the same target database"
    else
        DB_SOURCES="$DB_SOURCES,$source"
    fi
}

setup_pg_connection() {
    # No sudo/superuser shell. The backup job runs as the dedicated
    # larcombe_backup database role with libpq PG* variables or PGPASSFILE.
    if [ -n "${BACKUP_SUDO:-}" ]; then
        die "BACKUP_SUDO is not supported; backup runs as larcombe_backup through libpq PG*/PGPASSFILE"
    fi
    local url_db=""
    if [ -n "${BACKUP_DB_URL:-}" ]; then
        url_db="$(DB_URL_VALUE="$BACKUP_DB_URL" db_name_from_url 2>/dev/null || true)"
        [ -n "$url_db" ] || die "BACKUP_DB_URL has no database name"
    fi
    local admin_url_db=""
    if [ -n "${LARCOMBE_ADMIN_DATABASE_URL:-}" ]; then
        admin_url_db="$(DB_URL_VALUE="$LARCOMBE_ADMIN_DATABASE_URL" db_name_from_url 2>/dev/null || true)"
    fi
    DB_CANDIDATE=""
    DB_SOURCES=""
    collect_db_candidate "BACKUP_DB_NAME" "${BACKUP_DB_NAME:-}"
    collect_db_candidate "PGDATABASE" "${PGDATABASE:-}"
    collect_db_candidate "BACKUP_DB_URL" "$url_db"
    collect_db_candidate "LARCOMBE_ADMIN_DATABASE_URL" "$admin_url_db"
    if [ -z "$DB_CANDIDATE" ]; then
        DB_CANDIDATE="larcombe_stage"
        DB_SOURCES="default"
    fi
    case "$DB_CANDIDATE" in
        *[!A-Za-z0-9_]*|'') die "invalid target database name; use a plain PostgreSQL identifier" ;;
    esac
    BACKUP_DB_NAME="$DB_CANDIDATE"
    export BACKUP_DB_NAME

    if [ -n "${BACKUP_DB_URL:-}" ]; then
        # Parse the backup-role URL into libpq environment without putting it
        # (or its password) in any command line.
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
    if [ -n "${BACKUP_PGHOST:-}" ]; then
        export PGHOST="$BACKUP_PGHOST"
    fi
}

run_pg() {
    # Direct libpq execution as the configured dedicated role; no sudo.
    "$@"
}

psql_admin() {
    local args=(-X -q -A -t -v ON_ERROR_STOP=1)
    run_pg "$BACKUP_PSQL_BIN" "${args[@]}" "$@"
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

validate_common() {
    [ "$BACKUP_TYPE" = "full" ] || die "BACKUP_TYPE must be 'full' (unsupported type: $BACKUP_TYPE)"
    [ "$BACKUP_ENCRYPTION" = "gpg" ] || die "BACKUP_ENCRYPTION must be 'gpg'"
    case "$BACKUP_DESTINATION_TYPE" in
        local|rsync|scp|sftp) ;;
        *) die "BACKUP_DESTINATION_TYPE must be local, rsync, scp or sftp" ;;
    esac
    case "$BACKUP_RETENTION_COUNT" in
        ''|*[!0-9]*) die "BACKUP_RETENTION_COUNT must be a positive integer" ;;
    esac
    [ "$BACKUP_RETENTION_COUNT" -ge 1 ] || die "BACKUP_RETENTION_COUNT must be at least 1"
    [[ "$BACKUP_TIME_UTC" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] \
        || die "BACKUP_TIME_UTC must be HH:MM in UTC (00:00-23:59)"
    for var in BACKUP_RETENTION_DAILY BACKUP_RETENTION_WEEKLY BACKUP_RETENTION_MONTHLY; do
        local value="${!var:-}"
        if [ -n "$value" ]; then
            case "$value" in
                *[!0-9]*) die "$var must be a non-negative integer" ;;
            esac
        fi
    done
    [ -n "${BACKUP_GPG_FINGERPRINT:-}" ] || die "BACKUP_GPG_FINGERPRINT is required"
    [ -d "$GNUPGHOME" ] || die "GNUPGHOME does not exist: $GNUPGHOME"
    [ "$(file_mode "$GNUPGHOME")" = "700" ] || die "GNUPGHOME must be mode 0700: $GNUPGHOME"
    [ "$(file_uid "$GNUPGHOME")" = "$(id -u)" ] || die "GNUPGHOME must be owned by the backup account"
    local cols
    cols="$(gpg --batch --with-colons --list-keys "$BACKUP_GPG_FINGERPRINT" 2>/dev/null || true)"
    [ -n "$cols" ] || die "backup GPG recipient not found in GNUPGHOME"
    printf '%s\n' "$cols" | awk -F: '$1=="pub" && ($2=="e" || $2=="r") {bad=1} END {exit bad}' \
        || die "backup GPG recipient is expired or revoked"
    printf '%s\n' "$cols" | awk -F: '($1=="pub" || $1=="sub") && $12 ~ /[eE]/ {ok=1} END {exit !ok}' \
        || die "backup GPG recipient has no encryption-capable key"
    if gpg --batch --with-colons --list-secret-keys "$BACKUP_GPG_FINGERPRINT" 2>/dev/null | grep -q '^sec:'; then
        warn "GNUPGHOME contains a secret key; the host backup keyring should be public-only"
    fi
    need_cmd gpg
    need_cmd "$BACKUP_PSQL_BIN"
    need_cmd "$BACKUP_PG_DUMP_BIN"
    need_cmd python3
}

validate_remote() {
    [ "$BACKUP_DESTINATION_TYPE" = "local" ] && return 0
    [ -n "${BACKUP_REMOTE_HOST:-}" ] || die "BACKUP_REMOTE_HOST is required for $BACKUP_DESTINATION_TYPE"
    [ -n "${BACKUP_REMOTE_USER:-}" ] || die "BACKUP_REMOTE_USER is required for $BACKUP_DESTINATION_TYPE"
    [ -n "${BACKUP_REMOTE_PATH:-}" ] || die "BACKUP_REMOTE_PATH is required for $BACKUP_DESTINATION_TYPE"
    case "$BACKUP_REMOTE_HOST" in
        -*|*[!A-Za-z0-9._:-]*) die "BACKUP_REMOTE_HOST contains unsafe characters or starts with '-'" ;;
    esac
    case "$BACKUP_REMOTE_USER" in
        -*|*[!A-Za-z0-9._-]*) die "BACKUP_REMOTE_USER contains unsafe characters or starts with '-'" ;;
    esac
    case "$BACKUP_REMOTE_PATH" in
        /*) ;;
        *) die "BACKUP_REMOTE_PATH must be an absolute path" ;;
    esac
    case "$BACKUP_REMOTE_PATH" in
        *[!A-Za-z0-9._/-]*|*..*) die "BACKUP_REMOTE_PATH contains unsafe characters or '..'" ;;
    esac
    case "$BACKUP_REMOTE_PORT" in
        ''|*[!0-9]*) die "BACKUP_REMOTE_PORT must be numeric" ;;
    esac
    [ "$BACKUP_REMOTE_PORT" -ge 1 ] && [ "$BACKUP_REMOTE_PORT" -le 65535 ] \
        || die "BACKUP_REMOTE_PORT must be between 1 and 65535"
    if [ -n "${BACKUP_REMOTE_SSH_KEY:-}" ]; then
        case "$BACKUP_REMOTE_SSH_KEY" in
            /*) ;;
            *) die "BACKUP_REMOTE_SSH_KEY must be an absolute path" ;;
        esac
        case "$BACKUP_REMOTE_SSH_KEY" in
            *[!A-Za-z0-9._/-]*) die "BACKUP_REMOTE_SSH_KEY path contains unsafe characters" ;;
        esac
        check_secure_file "$BACKUP_REMOTE_SSH_KEY" "BACKUP_REMOTE_SSH_KEY"
    fi
    if [ -n "${BACKUP_REMOTE_PASSWORD_FILE:-}" ]; then
        check_secure_file "$BACKUP_REMOTE_PASSWORD_FILE" "BACKUP_REMOTE_PASSWORD_FILE"
        need_cmd sshpass
    fi
    if [ -n "${BACKUP_REMOTE_KNOWN_HOSTS:-}" ]; then
        case "$BACKUP_REMOTE_KNOWN_HOSTS" in
            /*) ;;
            *) die "BACKUP_REMOTE_KNOWN_HOSTS must be an absolute path" ;;
        esac
        check_secure_file "$BACKUP_REMOTE_KNOWN_HOSTS" "BACKUP_REMOTE_KNOWN_HOSTS"
    fi
    case "$BACKUP_DESTINATION_TYPE" in
        rsync) need_cmd rsync; need_cmd ssh ;;
        scp) need_cmd scp; need_cmd ssh ;;
        sftp) need_cmd sftp ;;
    esac
}

prepare_remote_prefix() {
    SSH_PREFIX=()
    SCP_PREFIX=()
    SFTP_PREFIX=()
    if [ -n "${BACKUP_REMOTE_PASSWORD_FILE:-}" ]; then
        SSH_PREFIX=(sshpass -f "$BACKUP_REMOTE_PASSWORD_FILE")
        SCP_PREFIX=(sshpass -f "$BACKUP_REMOTE_PASSWORD_FILE")
        SFTP_PREFIX=(sshpass -f "$BACKUP_REMOTE_PASSWORD_FILE")
    fi
}

prepare_remote_ssh_opts() {
    SSH_OPTS=(-o ConnectTimeout=20)
    if [ -n "${BACKUP_REMOTE_PASSWORD_FILE:-}" ]; then
        # sshpass supplies a password via the terminal helper; BatchMode=yes
        # would disable password authentication, so it must not be used here.
        if [ -n "${BACKUP_REMOTE_SSH_KEY:-}" ]; then
            SSH_OPTS+=(-o PreferredAuthentications=publickey,password,keyboard-interactive
                       -o PubkeyAuthentication=yes)
        else
            SSH_OPTS+=(-o PreferredAuthentications=password,keyboard-interactive
                       -o PubkeyAuthentication=no)
        fi
    else
        SSH_OPTS+=(-o BatchMode=yes)
    fi
    if [ -n "${BACKUP_REMOTE_KNOWN_HOSTS:-}" ]; then
        SSH_OPTS+=(-o StrictHostKeyChecking=yes
                   -o UserKnownHostsFile="$BACKUP_REMOTE_KNOWN_HOSTS")
    else
        SSH_OPTS+=(-o StrictHostKeyChecking=accept-new)
    fi
    if [ -n "${BACKUP_REMOTE_SSH_KEY:-}" ]; then
        SSH_OPTS+=(-i "$BACKUP_REMOTE_SSH_KEY")
    fi
}

remote_ssh() {
    "${SSH_PREFIX[@]}" ssh "${SSH_OPTS[@]}" -p "$BACKUP_REMOTE_PORT" \
        "$BACKUP_REMOTE_USER@$BACKUP_REMOTE_HOST" "$@"
}

check_free_space() {
    local dir="$1" need_kb=$((BACKUP_MIN_FREE_MB * 1024))
    local avail
    avail="$(df -Pk "$dir" | awk 'NR==2 {print $4}')"
    case "$avail" in
        ''|*[!0-9]*) die "cannot determine free space for $dir" ;;
    esac
    [ "$avail" -ge "$need_kb" ] || die "insufficient free space in $dir (need ${BACKUP_MIN_FREE_MB} MiB)"
}

prepare_dirs() {
    check_secure_dir "$BACKUP_LOCAL_DIR" "BACKUP_LOCAL_DIR"
    check_secure_dir "$BACKUP_WORK_DIR" "BACKUP_WORK_DIR"
    [ "$(file_dev "$BACKUP_LOCAL_DIR")" = "$(file_dev "$BACKUP_WORK_DIR")" ] \
        || die "BACKUP_WORK_DIR must be on the same filesystem as BACKUP_LOCAL_DIR"
    check_free_space "$BACKUP_WORK_DIR"
}

capture_anchor() {
    local out="$1"
    STAGE="anchor"
    if [ -n "${BACKUP_ANCHOR_FILE:-}" ]; then
        check_secure_file "$BACKUP_ANCHOR_FILE" "BACKUP_ANCHOR_FILE"
        cp -- "$BACKUP_ANCHOR_FILE" "$out"
    else
        [ -n "${LARCOMBE_ADMIN_DATABASE_URL:-}" ] \
            || die "LARCOMBE_ADMIN_DATABASE_URL or BACKUP_ANCHOR_FILE is required for audit anchor capture"
        resolve_cli
        command -v "$LARCOMBE_CLI_BIN" >/dev/null 2>&1 || [ -x "$LARCOMBE_CLI_BIN" ] \
            || die "larcombe CLI not found for audit anchor capture"
        if ! "$LARCOMBE_CLI_BIN" audit anchor --all --output "$out" >"$WORK_RUN_DIR/anchor.log" 2>&1; then
            die "audit anchor capture failed; see the service log"
        fi
    fi
    [ -s "$out" ] || die "audit anchor output is empty"
    python3 - "$out" <<'PY' >/dev/null 2>&1 || die "audit anchor output is not valid JSON"
import json
import sys
json.load(open(sys.argv[1], encoding="utf-8"))
PY
}

counts_tsv() {
    local db="$1" sql="" table
    for table in tenants users contacts lists list_memberships compliance_policies campaigns messages delivery_events reply_events ledger_one_shot ledger_never_mail ledger_send_hold ledger_consent ledger_marks audit_log; do
        [ -n "$sql" ] && sql+=" UNION ALL "
        sql+="SELECT '$table|'||count(*) FROM public.$table"
    done
    psql_admin -d "$db" -c "$sql"
}

write_manifest() {
    local manifest_path="$1"
    M_CREATED_AT="$CREATED_AT" \
    M_DB_NAME="$BACKUP_DB_NAME" \
    M_DB_VERSION="${DB_VERSION:-unknown}" \
    M_MIGRATION_HEAD="${MIGRATION_HEAD:-unknown}" \
    M_TYPE="$BACKUP_TYPE" \
    M_FILENAME="$DUMP_NAME" \
    M_SIZE="$DUMP_SIZE" \
    M_SHA="$DUMP_SHA" \
    M_FINGERPRINT="$BACKUP_GPG_FINGERPRINT" \
    M_ANCHOR_FILE="$ANCHOR_NAME" \
    M_ANCHOR_SHA="$ANCHOR_SHA" \
    M_COUNTS_FILE="${COUNTS_FILE:-}" \
    M_EXACT_HEAD="${ANCHOR_EXACT_HEAD:-false}" \
    M_DESTINATION_TYPE="$BACKUP_DESTINATION_TYPE" \
    M_ANCHOR_PATH="$FINAL_ANCHOR" \
    python3 - "$manifest_path" <<'PY'
import json
import os
import sys

counts = {}
counts_file = os.environ.get("M_COUNTS_FILE", "")
if counts_file:
    try:
        with open(counts_file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if "|" in line:
                    key, value = line.split("|", 1)
                    counts[key] = int(value)
    except (OSError, ValueError):
        counts = {}

anchor_content = None
anchor_path = os.environ.get("M_ANCHOR_PATH", "")
if anchor_path:
    try:
        with open(anchor_path, encoding="utf-8") as fh:
            anchor_content = json.load(fh)
    except (OSError, ValueError):
        anchor_content = None

destination = {
    "type": os.environ["M_DESTINATION_TYPE"],
    "remote_configured": os.environ["M_DESTINATION_TYPE"] != "local",
}
if destination["type"] == "local":
    destination["status"] = "local_only"

doc = {
    "format": 1,
    "format_version": 1,
    "created_at": os.environ["M_CREATED_AT"],
    "backup_type": os.environ["M_TYPE"],
    "database": {
        "name": os.environ["M_DB_NAME"],
        "server_version": os.environ["M_DB_VERSION"],
    },
    "migration": os.environ["M_MIGRATION_HEAD"],
    "migration_head": os.environ["M_MIGRATION_HEAD"],
    "filename": os.environ["M_FILENAME"],
    "size": int(os.environ["M_SIZE"]),
    "size_bytes": int(os.environ["M_SIZE"]),
    "sha256": os.environ["M_SHA"],
    "gpg_recipient": os.environ["M_FINGERPRINT"],
    "encryption": {
        "tool": "gpg",
        "recipient_fingerprint": os.environ["M_FINGERPRINT"],
    },
    "anchor": {
        "file": os.environ["M_ANCHOR_FILE"],
        "sha256": os.environ["M_ANCHOR_SHA"],
        "content": anchor_content,
    },
    "anchor_exact_head": os.environ["M_EXACT_HEAD"] == "true",
    "counts": counts,
    "retention_class": "daily",
    "destination": destination,
}
tmp = sys.argv[1] + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2, sort_keys=True)
    fh.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, sys.argv[1])
PY
}

write_remote_status() {
    local status="$1" detail="${2:-}"
    local target="$BACKUP_LOCAL_DIR/$REMOTE_NAME"
    R_STATUS="$status" R_DETAIL="$detail" R_TYPE="$BACKUP_DESTINATION_TYPE" \
    R_HOST="${BACKUP_REMOTE_HOST:-}" R_USER="${BACKUP_REMOTE_USER:-}" \
    R_PORT="${BACKUP_REMOTE_PORT:-}" R_PATH="${BACKUP_REMOTE_PATH:-}" \
    R_FILENAME="$DUMP_NAME" R_SHA="$DUMP_SHA" R_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    python3 - "$target" <<'PY'
import json
import os
import sys

tmp = sys.argv[1] + ".tmp"
doc = {
    "format_version": 1,
    "status": os.environ["R_STATUS"],
    "detail": os.environ["R_DETAIL"],
    "type": os.environ["R_TYPE"],
    "host": os.environ["R_HOST"],
    "user": os.environ["R_USER"],
    "port": os.environ["R_PORT"],
    "path": os.environ["R_PATH"],
    "filename": os.environ["R_FILENAME"],
    "sha256": os.environ["R_SHA"],
    "verified_at": os.environ["R_TIME"],
}
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2, sort_keys=True)
    fh.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, sys.argv[1])
PY
}

copy_remote() {
    local file="$1" sha="$2" base
    base="$(basename "$file")"
    local sha_file="$WORK_RUN_DIR/${base}.sha256"
    printf '%s  %s\n' "$sha" "$base" >"$sha_file"
    chmod 600 "$sha_file"
    local marker_local="$WORK_RUN_DIR/${base}.ok"
    printf 'verified_at=%s\nsha256=%s\nfilename=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$sha" "$base" >"$marker_local"
    chmod 600 "$marker_local"
    local rpath="${BACKUP_REMOTE_PATH%/}"
    local target="$BACKUP_REMOTE_USER@$BACKUP_REMOTE_HOST:$rpath/"
    case "$BACKUP_DESTINATION_TYPE" in
        rsync)
            # Build the remote-shell string for rsync with every option/path
            # shell-quoted; SSH_OPTS already contains only validated values.
            local ssh_cmd="ssh"
            local opt
            for opt in "${SSH_OPTS[@]}" -p "$BACKUP_REMOTE_PORT"; do
                ssh_cmd+=" $(printf '%q' "$opt")"
            done
            "${SSH_PREFIX[@]}" rsync -a --chmod=F600 -e "$ssh_cmd" "$file" "$sha_file" "$marker_local" "$target" \
                || return 1
            remote_ssh "cd $(printf '%q' "$rpath") && sha256sum -c $(printf '%q' "${base}.sha256") >/dev/null" || return 1
            ;;
        scp)
            "${SCP_PREFIX[@]}" scp -q -P "$BACKUP_REMOTE_PORT" "${SSH_OPTS[@]}" \
                "$file" "$sha_file" "$marker_local" "$target" || return 1
            remote_ssh "cd $(printf '%q' "$rpath") && sha256sum -c $(printf '%q' "${base}.sha256") >/dev/null" || return 1
            ;;
        sftp)
            local batch="$WORK_RUN_DIR/sftp.batch"
            # sftp has no remote command execution, so a copied .sha256 file
            # alone would only prove that file arrived. Fetch the uploaded
            # archive back and hash the fetched bytes locally: this verifies
            # the actual remote artifact (at the cost of downloading it).
            local fetched="$WORK_RUN_DIR/remote-verify.${base}"
            {
                printf 'put %s %s/%s\n' "$file" "$rpath" "$base"
                printf 'put %s %s/%s\n' "$sha_file" "$rpath" "${base}.sha256"
                printf 'put %s %s/%s\n' "$marker_local" "$rpath" "${base}.ok"
                printf 'get %s/%s %s/remote.sha256\n' "$rpath" "${base}.sha256" "$WORK_RUN_DIR"
                printf 'get %s/%s %s\n' "$rpath" "$base" "$fetched"
            } >"$batch"
            chmod 600 "$batch"
            "${SFTP_PREFIX[@]}" sftp -q -P "$BACKUP_REMOTE_PORT" "${SSH_OPTS[@]}" \
                -b "$batch" "$BACKUP_REMOTE_USER@$BACKUP_REMOTE_HOST" || return 1
            cmp -s "$WORK_RUN_DIR/remote.sha256" "$sha_file" || return 1
            [ -f "$fetched" ] || return 1
            [ "$(sha256_file "$fetched")" = "$sha" ] || return 1
            rm -f -- "$fetched"
            ;;
    esac
    return 0
}

offhost_hook() {
    local file="$1" sha="$2" manifest="$3"
    [ -n "${BACKUP_OFFHOST_CMD:-}" ] || return 0
    bash -c "$BACKUP_OFFHOST_CMD" _ "$file" "$sha" "$manifest"
}

remote_and_hook() {
    STAGE="copy"
    local file="$1" sha="$2" manifest="$3"
    if [ "$BACKUP_DESTINATION_TYPE" != "local" ]; then
        if copy_remote "$file" "$sha"; then
            write_remote_status "verified"
            log "remote copy verified type=$BACKUP_DESTINATION_TYPE host=$BACKUP_REMOTE_HOST path=$BACKUP_REMOTE_PATH filename=$DUMP_NAME sha256=$sha"
        else
            write_remote_status "failed" "copy_or_checksum_failed"
            send_alert "remote_copy_failed" "type=$BACKUP_DESTINATION_TYPE host=$BACKUP_REMOTE_HOST filename=$DUMP_NAME"
            die "remote copy or checksum verification failed"
        fi
    fi
    if [ -n "${BACKUP_OFFHOST_CMD:-}" ]; then
        if offhost_hook "$file" "$sha" "$manifest"; then
            local prev_type="$BACKUP_DESTINATION_TYPE"
            BACKUP_DESTINATION_TYPE="hook"
            write_remote_status "verified" "offhost_hook"
            BACKUP_DESTINATION_TYPE="$prev_type"
            log "off-host hook verified filename=$DUMP_NAME sha256=$sha"
        else
            local prev_type="$BACKUP_DESTINATION_TYPE"
            BACKUP_DESTINATION_TYPE="hook"
            write_remote_status "failed" "offhost_hook_failed"
            BACKUP_DESTINATION_TYPE="$prev_type"
            send_alert "offhost_hook_failed" "filename=$DUMP_NAME"
            die "off-host hook failed"
        fi
    fi
}

apply_retention() {
    STAGE="retention"
    local tier_mode=0
    if [ -n "${BACKUP_RETENTION_DAILY:-}" ] || [ -n "${BACKUP_RETENTION_WEEKLY:-}" ] || [ -n "${BACKUP_RETENTION_MONTHLY:-}" ]; then
        tier_mode=1
    fi
    local latest_name=""
    if [ -f "$BACKUP_LOCAL_DIR/$BACKUP_LATEST_FILE" ]; then
        latest_name="$(head -n 1 "$BACKUP_LOCAL_DIR/$BACKUP_LATEST_FILE" 2>/dev/null || true)"
    fi
    local delete_list
    delete_list="$(
        RET_DIR="$BACKUP_LOCAL_DIR" RET_MODE="$tier_mode" RET_COUNT="$BACKUP_RETENTION_COUNT" \
        RET_DAILY="${BACKUP_RETENTION_DAILY:-0}" RET_WEEKLY="${BACKUP_RETENTION_WEEKLY:-0}" \
        RET_MONTHLY="${BACKUP_RETENTION_MONTHLY:-0}" RET_LATEST="$latest_name" \
        python3 - <<'PY'
import datetime as dt
import os
import re
from pathlib import Path

local = Path(os.environ["RET_DIR"])
prefix = "larcombe-"
names = sorted(
    (p.name for p in local.glob(prefix + "*.manifest.json") if p.is_file()),
    reverse=True,
)
def stamp(name):
    m = re.match(r"larcombe-(\d{8}T\d{6}Z)\.manifest\.json$", name)
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None

items = [(n, stamp(n)) for n in names]
items = [(n, t) for n, t in items if t is not None]
latest = os.environ.get("RET_LATEST", "")
keep = set()
if os.environ["RET_MODE"] == "0":
    count = int(os.environ["RET_COUNT"])
    keep.update(n for n, _ in items[:count])
else:
    daily = int(os.environ["RET_DAILY"])
    weekly = int(os.environ["RET_WEEKLY"])
    monthly = int(os.environ["RET_MONTHLY"])
    days, weeks, months = [], [], []
    for name, t in items:
        day = t.date().isoformat()
        week = t.strftime("%G-%V")
        month = t.strftime("%Y-%m")
        if len(days) < daily and day not in days:
            days.append(day)
            keep.add(name)
        if len(weeks) < weekly and week not in weeks:
            weeks.append(week)
            keep.add(name)
        if len(months) < monthly and month not in months:
            months.append(month)
            keep.add(name)
if latest:
    keep.add(latest)
if items:
    keep.add(items[0][0])
for name, _ in items:
    if name not in keep:
        print(name)
PY
    )"
    [ -n "$delete_list" ] || return 0
    local manifest base suffix
    while IFS= read -r manifest; do
        [ -n "$manifest" ] || continue
        base="${manifest%.manifest.json}"
        # Only ever delete names generated by this script.
        case "$base" in
            larcombe-[0-9]*T[0-9]*Z) ;;
            *) warn "refusing to remove unexpected backup name: $manifest"; continue ;;
        esac
        for suffix in ".dump.gpg" ".manifest.json" ".anchor.json" ".remote.json"; do
            if [ -f "$BACKUP_LOCAL_DIR/$base$suffix" ]; then
                rm -f -- "$BACKUP_LOCAL_DIR/$base$suffix"
            fi
        done
        log "retention removed $base"
    done <<<"$delete_list"
}

cleanup_work() {
    if [ -n "$WORK_RUN_DIR" ] && [ -d "$WORK_RUN_DIR" ]; then
        if [ -f "$WORK_RUN_DIR/dump.pgcustom" ]; then
            if command -v shred >/dev/null 2>&1; then
                shred -u "$WORK_RUN_DIR/dump.pgcustom" 2>/dev/null || rm -f "$WORK_RUN_DIR/dump.pgcustom"
            else
                rm -f "$WORK_RUN_DIR/dump.pgcustom"
            fi
        fi
        rm -rf -- "$WORK_RUN_DIR"
    fi
    if [ -n "$PUBLISHED_FILE" ] && [ "$MANIFEST_PUBLISHED" = "0" ] && [ -f "$PUBLISHED_FILE" ]; then
        rm -f -- "$PUBLISHED_FILE"
    fi
}

on_exit() {
    local rc=$?
    cleanup_work
    if [ "$rc" -ne 0 ] && [ -n "${BACKUP_ALERT_CMD:-}" ] && [ "$MODE" = "backup" ]; then
        send_alert "backup_failed" "stage=${STAGE} exit=${rc}"
    fi
    exit "$rc"
}

parse_verify_target() {
    local target="$1"
    if [ -d "$target" ]; then
        [ -f "$target/$BACKUP_LATEST_FILE" ] || die "no latest pointer in directory: $target"
        local name
        name="$(head -n 1 "$target/$BACKUP_LATEST_FILE")"
        [ -n "$name" ] || die "latest pointer is empty"
        VERIFY_MANIFEST="$target/$name"
        VERIFY_DIR="$target"
    elif [ "${target%.manifest.json}" != "$target" ]; then
        VERIFY_MANIFEST="$target"
        VERIFY_DIR="$(cd -- "$(dirname -- "$target")" >/dev/null 2>&1 && pwd -P)"
    elif [ "${target%.dump.gpg}" != "$target" ]; then
        VERIFY_DIR="$(cd -- "$(dirname -- "$target")" >/dev/null 2>&1 && pwd -P)"
        VERIFY_MANIFEST="$VERIFY_DIR/$(basename -- "${target%.dump.gpg}").manifest.json"
    else
        die "--verify expects a manifest, a .dump.gpg file or a backup directory"
    fi
    [ -f "$VERIFY_MANIFEST" ] || die "manifest not found: $VERIFY_MANIFEST"
}

verify_backup() {
    STAGE="verify"
    need_cmd gpg
    need_cmd python3
    parse_verify_target "$VERIFY_TARGET"
    check_secure_file "$VERIFY_MANIFEST" "manifest"
    local dump anchor sha size fp exact dest_file
    readarray -t V < <(python3 - "$VERIFY_MANIFEST" <<'PY'
import json
import sys

try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit("invalid manifest JSON")
if doc.get("format", doc.get("format_version")) != 1:
    raise SystemExit("unsupported manifest format_version")
for key in ("filename", "sha256", "anchor"):
    if key not in doc:
        raise SystemExit(f"manifest missing {key}")
if "size" not in doc and "size_bytes" not in doc:
    raise SystemExit("manifest missing size")
print(doc["filename"])
print(doc.get("size", doc.get("size_bytes")))
print(doc["sha256"])
print(doc.get("gpg_recipient", doc.get("encryption", {}).get("recipient_fingerprint", "")))
print(doc.get("anchor", {}).get("file", ""))
print(doc.get("anchor", {}).get("sha256", ""))
print("true" if doc.get("anchor_exact_head") else "false")
print(doc.get("destination", {}).get("type", "local"))
PY
    ) || die "manifest validation failed"
    [ "${#V[@]}" -eq 8 ] || die "manifest validation failed"
    dump="${V[0]}"; size="${V[1]}"; sha="${V[2]}"; fp="${V[3]}"; anchor="${V[4]}"; anchor_sha="${V[5]}"; exact="${V[6]}"; dest_type="${V[7]}"
    local dump_path="$VERIFY_DIR/$dump" anchor_path="$VERIFY_DIR/$anchor"
    check_secure_file "$dump_path" "encrypted backup"
    [ "$(file_size "$dump_path")" = "$size" ] || die "backup size does not match manifest"
    [ "$(sha256_file "$dump_path")" = "$sha" ] || die "backup SHA-256 does not match manifest"
    if [ -n "$anchor" ]; then
        check_secure_file "$anchor_path" "anchor file"
        [ "$(sha256_file "$anchor_path")" = "$anchor_sha" ] || die "anchor SHA-256 does not match manifest"
        python3 - "$anchor_path" <<'PY' >/dev/null 2>&1 || die "anchor file is not valid JSON"
import json
import sys
json.load(open(sys.argv[1], encoding="utf-8"))
PY
    fi
    # Packet-level structure check: gpg may exit non-zero when it cannot
    # decrypt with the public-only keyring, but a valid container still emits
    # packet lines. Parse those lines rather than trusting the exit status.
    local packets
    packets="$(gpg --batch --list-packets "$dump_path" 2>/dev/null || true)"
    printf '%s\n' "$packets" | grep -qE 'pubkey enc packet|symkey enc packet|encrypted data' \
        || die "encrypted backup is not a valid GPG container"
    local decrypt_note="not-tested"
    local verify_gnupg="${RESTORE_GNUPGHOME:-${BACKUP_VERIFY_GNUPGHOME:-}}"
    local pass_file="${RESTORE_GPG_PASSPHRASE_FILE:-${BACKUP_GPG_PASSPHRASE_FILE:-}}"
    if [ "${BACKUP_VERIFY_DECRYPT:-0}" = "1" ] && [ -n "$verify_gnupg" ]; then
        [ -d "$verify_gnupg" ] || die "restore GNUPGHOME not found"
        local gpg_args=(--batch --yes --pinentry-mode loopback --homedir "$verify_gnupg")
        if [ -n "$pass_file" ]; then
            check_secure_file "$pass_file" "GPG passphrase file"
            gpg_args+=(--passphrase-file "$pass_file")
        fi
        if ! GNUPGHOME="$verify_gnupg" gpg "${gpg_args[@]}" --decrypt "$dump_path" 2>/dev/null | wc -c | grep -qE '^[1-9][0-9]*$'; then
            die "backup decryption test failed"
        fi
        decrypt_note="ok"
    fi
    log "verify ok manifest=$VERIFY_MANIFEST filename=$dump size=$size sha256=$sha recipient=$fp anchor=$anchor exact_head=$exact destination=$dest_type decrypt=$decrypt_note"
}

run_backup() {
    STAGE="validate"
    setup_pg_connection
    STAGE="client-check"
    PG_SERVER_MAJOR="$(server_major "$BACKUP_DB_NAME")"
    check_pg_client_matches_server "$BACKUP_PG_DUMP_BIN" "pg_dump" "$PG_SERVER_MAJOR"
    STAGE="validate"
    validate_common
    prepare_remote_prefix
    validate_remote
    prepare_remote_ssh_opts
    prepare_dirs
    [ -n "${BACKUP_GPG_FINGERPRINT:-}" ] || die "BACKUP_GPG_FINGERPRINT is required"
    if [ -z "${BACKUP_ANCHOR_FILE:-}" ]; then
        [ -n "${LARCOMBE_ADMIN_DATABASE_URL:-}" ] \
            || die "LARCOMBE_ADMIN_DATABASE_URL or BACKUP_ANCHOR_FILE is required for audit anchor capture"
        resolve_cli
        command -v "$LARCOMBE_CLI_BIN" >/dev/null 2>&1 || [ -x "$LARCOMBE_CLI_BIN" ] \
            || die "larcombe CLI not found for audit anchor capture"
    fi
    # Connectivity checks.
    STAGE="db-check"
    psql_admin -d "$BACKUP_DB_NAME" -c "SELECT 1" >/dev/null \
        || die "database connectivity check failed for configured backup database"
    STAGE="gpg-check"
    gpg --batch --with-colons --list-keys "$BACKUP_GPG_FINGERPRINT" >/dev/null 2>&1 \
        || die "backup GPG recipient is not available"
    if [ "$BACKUP_DESTINATION_TYPE" != "local" ]; then
        STAGE="remote-check"
        case "$BACKUP_DESTINATION_TYPE" in
            rsync|scp)
                remote_ssh "test -d $(printf '%q' "${BACKUP_REMOTE_PATH%/}")" >/dev/null 2>&1 \
                    || die "remote destination directory is not reachable"
                ;;
            sftp)
                "${SFTP_PREFIX[@]}" sftp -q -P "$BACKUP_REMOTE_PORT" "${SSH_OPTS[@]}" \
                    "$BACKUP_REMOTE_USER@$BACKUP_REMOTE_HOST" <<<"ls ${BACKUP_REMOTE_PATH%/}" >/dev/null 2>&1 \
                    || die "remote SFTP destination is not reachable"
                ;;
        esac
    fi
    if [ "$MODE" = "dry-run" ]; then
        log "dry-run ok database=$BACKUP_DB_NAME backup_dir=$BACKUP_LOCAL_DIR work_dir=$BACKUP_WORK_DIR recipient=$BACKUP_GPG_FINGERPRINT destination=$BACKUP_DESTINATION_TYPE retention_count=$BACKUP_RETENTION_COUNT time_utc=$BACKUP_TIME_UTC"
        return 0
    fi

    STAGE="lock"
    need_cmd flock
    local lock_file="$BACKUP_LOCAL_DIR/.larcombe-backup.lock"
    exec 9>"$lock_file"
    flock -n 9 || die "another backup is already running"

    CREATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    BASE="larcombe-${STAMP}"
    DUMP_NAME="${BASE}.dump.gpg"
    MANIFEST_NAME="${BASE}.manifest.json"
    ANCHOR_NAME="${BASE}.anchor.json"
    REMOTE_NAME="${BASE}.remote.json"
    FINAL_FILE="$BACKUP_LOCAL_DIR/$DUMP_NAME"
    FINAL_MANIFEST="$BACKUP_LOCAL_DIR/$MANIFEST_NAME"
    FINAL_ANCHOR="$BACKUP_LOCAL_DIR/$ANCHOR_NAME"
    WORK_RUN_DIR="$(mktemp -d "${BACKUP_WORK_DIR}/run.XXXXXX")"
    chmod 700 "$WORK_RUN_DIR"
    local anchor_work="$WORK_RUN_DIR/anchor.json"
    local counts_file="$WORK_RUN_DIR/counts.tsv"
    COUNTS_FILE="$counts_file"

    STAGE="metadata"
    if ! counts_tsv "$BACKUP_DB_NAME" >"$counts_file" 2>/dev/null; then
        warn "row-count metadata unavailable; manifest counts will be empty"
        : >"$counts_file"
    fi
    DB_VERSION="$(psql_admin -d "$BACKUP_DB_NAME" -c "SHOW server_version" 2>/dev/null | head -n 1 || true)"
    DB_VERSION="${DB_VERSION:-unknown}"
    MIGRATION_HEAD="$(psql_admin -d "$BACKUP_DB_NAME" -c "SELECT version_num FROM public.alembic_version LIMIT 1" 2>/dev/null | head -n 1 || true)"
    MIGRATION_HEAD="${MIGRATION_HEAD:-unknown}"

    capture_anchor "$anchor_work"
    ANCHOR_SHA="$(sha256_file "$anchor_work")"

    STAGE="dump"
    local dump_tmp="$WORK_RUN_DIR/dump.pgcustom"
    if ! run_pg "$BACKUP_PG_DUMP_BIN" -Fc --no-password --dbname="$BACKUP_DB_NAME" >"$dump_tmp" 2>"$WORK_RUN_DIR/dump.err"; then
        if [ -s "$WORK_RUN_DIR/dump.err" ]; then
            warn "pg_dump stderr (last 20 lines):"
            tail -n 20 -- "$WORK_RUN_DIR/dump.err" >&2 || true
        fi
        die "pg_dump failed; no backup was published"
    fi
    [ -s "$dump_tmp" ] || die "pg_dump produced an empty dump"
    STAGE="encrypt"
    local enc_tmp="$WORK_RUN_DIR/dump.pgcustom.gpg"
    if ! gpg --batch --yes --trust-model always --cipher-algo AES256 \
        --recipient "$BACKUP_GPG_FINGERPRINT" --output "$enc_tmp" --encrypt "$dump_tmp" \
        >/dev/null 2>"$WORK_RUN_DIR/encrypt.err"; then
        die "GPG encryption failed; no backup was published"
    fi
    [ -s "$enc_tmp" ] || die "GPG encryption produced an empty file"
    # The manifest describes the encrypted artifact that is published and
    # later checksum-verified/restored, never the plaintext dump.
    local dump_sha dump_size
    dump_sha="$(sha256_file "$enc_tmp")"
    dump_size="$(file_size "$enc_tmp")"
    rm -f -- "$dump_tmp"

    STAGE="publish"
    # Publish atomically on the same filesystem. Keep the encrypted artifact
    # hidden until the manifest and latest pointer are ready.
    chmod 600 "$enc_tmp"
    mv -f -- "$enc_tmp" "$FINAL_FILE"
    PUBLISHED_FILE="$FINAL_FILE"
    DUMP_SHA="$dump_sha"
    DUMP_SIZE="$dump_size"
    cp -- "$anchor_work" "$FINAL_ANCHOR"
    chmod 600 "$FINAL_ANCHOR"
    ANCHOR_EXACT_HEAD="false"
    if [ "${BACKUP_QUIESCED:-0}" = "1" ]; then
        ANCHOR_EXACT_HEAD="true"
    fi
    write_manifest "$FINAL_MANIFEST"
    MANIFEST_PUBLISHED=1
    printf '%s\n' "$MANIFEST_NAME" >"$BACKUP_LOCAL_DIR/.${BACKUP_LATEST_FILE}.tmp"
    mv -f -- "$BACKUP_LOCAL_DIR/.${BACKUP_LATEST_FILE}.tmp" "$BACKUP_LOCAL_DIR/$BACKUP_LATEST_FILE"
    log "backup published filename=$DUMP_NAME size=$dump_size sha256=$dump_sha recipient=$BACKUP_GPG_FINGERPRINT manifest=$MANIFEST_NAME"

    remote_and_hook "$FINAL_FILE" "$dump_sha" "$FINAL_MANIFEST"
    apply_retention
    log "backup complete filename=$DUMP_NAME database=$BACKUP_DB_NAME"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            MODE="dry-run"
            ;;
        --verify)
            MODE="verify"
            shift
            [ $# -gt 0 ] || { echo "backup.sh: --verify requires a manifest or dump path" >&2; exit 2; }
            VERIFY_TARGET="$1"
            ;;
        --verify=*)
            MODE="verify"
            VERIFY_TARGET="${1#--verify=}"
            [ -n "$VERIFY_TARGET" ] || { echo "backup.sh: --verify requires a manifest or dump path" >&2; exit 2; }
            ;;
        --config)
            shift
            [ $# -gt 0 ] || { echo "backup.sh: --config requires a file" >&2; exit 2; }
            CONFIG_FILE="$1"
            ;;
        --config=*)
            CONFIG_FILE="${1#--config=}"
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "backup.sh: unknown argument: $1" >&2
            exit 2
            ;;
    esac
    shift
done

trap on_exit EXIT
trap on_error ERR

load_config
apply_defaults

if [ "$MODE" = "verify" ]; then
    verify_backup
else
    run_backup
fi
