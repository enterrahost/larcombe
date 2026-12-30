#!/usr/bin/env bash
# Larcombe self-hosted installer for Ubuntu 24.04.
#
# Tested paths: bash -n, --dry-run and static template/unit generation.
# A full install has NOT been run by the authors on a fresh Ubuntu 24.04 host;
# read docs/install.md and test on a disposable host before production use.
#
# Safety: root/sudo required; --dry-run makes no changes. The installer only
# manages Larcombe paths, the configured database/roles, a dedicated nginx
# site/snippet/limits file and Larcombe systemd units. It never edits
# /etc/nginx/nginx.conf, PostgreSQL configuration, firewall rules or other
# sites. Existing Larcombe files are backed up under
# /var/backups/larcombe-install/ before replacement. It refuses an existing
# install unless --upgrade is given.

set -euo pipefail
umask 022

# ---------------------------------------------------------------------------
# Defaults and globals
# ---------------------------------------------------------------------------
INSTALL_DIR="${LARCOMBE_INSTALL_DIR:-/opt/larcombe}"
DOMAIN="${LARCOMBE_INSTALL_DOMAIN:-}"
ROOT_PATH="${LARCOMBE_INSTALL_ROOT_PATH:-/larcombe}"
APP_PORT="${LARCOMBE_INSTALL_APP_PORT:-8000}"
DB_NAME="${LARCOMBE_INSTALL_DB_NAME:-larcombe}"
ADMIN_TENANT_SLUG="${LARCOMBE_INSTALL_ADMIN_SLUG:-larcombe}"
ADMIN_EMAIL="${LARCOMBE_INSTALL_ADMIN_EMAIL:-}"
ADMIN_DISPLAY_NAME="${LARCOMBE_INSTALL_ADMIN_DISPLAY_NAME:-Larcombe Owner}"
ADMIN_CIDRS="${LARCOMBE_INSTALL_ADMIN_CIDRS:-}"
WORKER_CIDRS="${LARCOMBE_INSTALL_WORKER_CIDRS:-}"
NO_TLS="${LARCOMBE_INSTALL_NO_TLS:-0}"
TLS_CERT="${LARCOMBE_INSTALL_TLS_CERT:-}"
TLS_KEY="${LARCOMBE_INSTALL_TLS_KEY:-}"
NO_NGINX="${LARCOMBE_INSTALL_NO_NGINX:-0}"
NO_BACKUP="${LARCOMBE_INSTALL_NO_BACKUP:-0}"
BACKUP_TIME_UTC="${LARCOMBE_INSTALL_BACKUP_TIME_UTC:-02:15}"
CUSTODY_DIR="${LARCOMBE_INSTALL_CUSTODY_DIR:-/root/larcombe-backup-key-custody}"
UV_PIN="0.14.0"

CONFIG_FILE="${LARCOMBE_INSTALL_CONFIG:-}"
DRY_RUN=0
NON_INTERACTIVE=0
UPGRADE=0
FORCE_BOOTSTRAP=0
ENABLE_BACKUP=0

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
SRC_DIR="$(cd -- "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd -P)"

SCHEME="https"
ORIGIN=""
IS_LOOPBACK=0
ADMIN_CIDRS_NORM=""
WORKER_CIDRS_NORM=""
ADMIN_ALLOWED_IPS=""
TRUSTED_PROXY_IPS="127.0.0.1/32,::1/128"
UV_BIN=""
BACKUP_DIR=""
GPG_FINGERPRINT=""
INVITE_URL=""
BOOTSTRAP_RAN=0
BACKUP_FAILED=0
EXISTING_DB_NAME=""
LOADED_INSTALL_DIR=""
WEB_UNIT_FILE=""
SERVICE_UNITS_DIR="/etc/systemd/system"
NGINX_SITE_SOURCE=""
NGINX_SITE_ENABLED=""
BACKUP_LOCAL_DIR_EFFECTIVE=""
BACKUP_WORK_DIR_EFFECTIVE=""
INSTALL_TMPDIR=""

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
log() { printf '[larcombe-install] %s\n' "$*"; }
warn() { printf '[larcombe-install] WARNING: %s\n' "$*" >&2; }
die() { printf '[larcombe-install] ERROR: %s\n' "$*" >&2; exit 1; }
plan() {
    if (( DRY_RUN )); then
        printf '[dry-run] %s\n' "$*"
    else
        printf '[larcombe-install] %s\n' "$*"
    fi
}
cleanup_install_tmp() {
    if [ -n "${INSTALL_TMPDIR:-}" ] && [ -d "$INSTALL_TMPDIR" ]; then
        rm -rf -- "$INSTALL_TMPDIR"
    fi
}

usage() {
    cat <<'EOF'
Larcombe self-hosted installer (Ubuntu 24.04)

Usage:
  sudo bash scripts/install.sh [options]
  sudo bash scripts/install.sh --config /root/larcombe-install.conf
  bash scripts/install.sh --dry-run --config scripts/install.conf.example

Run from a git clone or an extracted release ZIP of Larcombe. The installer
refuses an existing install unless --upgrade is given. --dry-run makes no
changes; a full install must be tested on a fresh Ubuntu 24.04 host before
production use (see docs/install.md).

Options:
  --config FILE             Read KEY=VALUE settings from FILE (see
                            scripts/install.conf.example). CLI options override.
  --dry-run                 Validate and print the plan; change nothing.
  --non-interactive         Never prompt; require values from config/flags.
  --upgrade                 Update/resume an existing Larcombe install at
                            INSTALL_DIR (preserves env secrets, database, keys).
  --bootstrap               With --upgrade, explicitly run first-owner
                            bootstrap again (recovery for a partial fresh
                            install). Requires ADMIN_EMAIL; may issue one new
                            invite. Normal upgrades never issue invites.
  --enable-backup           With --upgrade, explicitly generate a new backup
                            GPG key/config if none exists (for installs made
                            with --no-backup). Never rotates existing keys.
  --install-dir DIR         Install root (default /opt/larcombe).
  --domain HOST             Canonical browser hostname (required).
  --root-path PATH          URL prefix (default /larcombe; non-root).
  --port PORT               Loopback app port (default 8000; 1024-65535).
  --db-name NAME            PostgreSQL database name (default larcombe).
  --admin-slug SLUG         First tenant slug (default larcombe).
  --admin-email EMAIL       First owner email (required for a fresh install).
  --admin-display-name NAME First owner display name.
  --admin-cidrs LIST        Comma-separated admin IP/CIDR allowlist (required).
  --worker-cidrs LIST       Comma-separated Sender App egress IP/CIDR allowlist
                            (optional; loopback is always allowed).
  --tls-cert FILE           Existing TLS certificate fullchain (PEM) path.
  --tls-key FILE            Existing TLS private key path.
  --no-tls                  Install an HTTP-only Larcombe site. For a public
                            domain this is for use behind an external TLS
                            terminator or before certbot; the app origin stays
                            HTTPS. For localhost/127.0.0.1 the origin is HTTP.
  --no-nginx                Do not install/configure nginx; configure your own
                            reverse proxy using the generated snippet (see docs).
  --no-backup               Skip GPG backup key/config/service/timer. The backup
                            database role is still provisioned; enable later
                            with --upgrade --enable-backup.
  --backup-time HH:MM       UTC daily backup time (default 02:15).
  --custody-dir DIR         Root-only GPG custody directory for the backup
                            private key/passphrase (default
                            /root/larcombe-backup-key-custody). Must be a
                            dedicated root-owned 0700 root-disk directory, not
                            under /tmp, /var/backups or the install directory.
  -h, --help                Show this help.

Never paste real admin/worker addresses or secrets into the repository. The
installer never prints generated secrets; it prints the one-time owner invite
URL once at the end. See docs/install.md for prerequisites, TLS/certbot,
firewall, key custody, doctor expectations, rollback and honest limits.
EOF
}

# ---------------------------------------------------------------------------
# Config and argument parsing
# ---------------------------------------------------------------------------
parse_bool() {
    local name="$1" value="$2"
    value="$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')"
    case "$value" in
        1|true|yes|on) printf '1' ;;
        0|false|no|off|'') printf '0' ;;
        *) die "$name must be true/false (or 1/0)" ;;
    esac
}

env_get() {
    local file="$1" key="$2" line
    [ -f "$file" ] || return 0
    line="$(grep -m1 "^${key}=" "$file" 2>/dev/null || true)"
    [ -n "$line" ] || return 0
    line="${line#*=}"
    line="${line%$'\r'}"
    line="${line#\"}"; line="${line%\"}"
    line="${line#\'}"; line="${line%\'}"
    printf '%s' "$line"
}

url_db_name() {
    local url="$1" db
    db="${url##*/}"
    db="${db%%\?*}"
    printf '%s' "$db"
}

url_host_name() {
    local url="$1" rest authority hostport host
    rest="${url#*://}"
    authority="${rest%%/*}"
    hostport="${authority##*@}"
    host="${hostport%%:*}"
    printf '%s' "$host"
}

load_config_file() {
    local file="$1" line key value
    [ -f "$file" ] || die "config file not found: $file"
    [ -r "$file" ] || die "config file not readable: $file"
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        case "$line" in
            ''|\#*) continue ;;
        esac
        line="${line#export }"
        case "$line" in
            *=*) ;;
            *) die "config line is not KEY=VALUE: $line" ;;
        esac
        key="${line%%=*}"
        value="${line#*=}"
        key="$(printf '%s' "$key" | tr -d '[:space:]')"
        value="$(printf '%s' "$value" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        case "$value" in
            \"*\") value="${value#\"}"; value="${value%\"}" ;;
            \'*\') value="${value#\'}"; value="${value%\'}" ;;
        esac
        case "$key" in
            INSTALL_DIR) INSTALL_DIR="$value" ;;
            DOMAIN) DOMAIN="$value" ;;
            ROOT_PATH) ROOT_PATH="$value" ;;
            APP_PORT) APP_PORT="$value" ;;
            DB_NAME) DB_NAME="$value" ;;
            ADMIN_TENANT_SLUG|ADMIN_SLUG) ADMIN_TENANT_SLUG="$value" ;;
            ADMIN_EMAIL) ADMIN_EMAIL="$value" ;;
            ADMIN_DISPLAY_NAME) ADMIN_DISPLAY_NAME="$value" ;;
            ADMIN_CIDRS) ADMIN_CIDRS="$value" ;;
            WORKER_CIDRS) WORKER_CIDRS="$value" ;;
            TLS_CERT) TLS_CERT="$value" ;;
            TLS_KEY) TLS_KEY="$value" ;;
            NO_TLS) NO_TLS="$(parse_bool NO_TLS "$value")" ;;
            NO_NGINX) NO_NGINX="$(parse_bool NO_NGINX "$value")" ;;
            NO_BACKUP) NO_BACKUP="$(parse_bool NO_BACKUP "$value")" ;;
            ENABLE_BACKUP) ENABLE_BACKUP="$(parse_bool ENABLE_BACKUP "$value")" ;;
            BOOTSTRAP) FORCE_BOOTSTRAP="$(parse_bool BOOTSTRAP "$value")" ;;
            BACKUP_TIME_UTC) BACKUP_TIME_UTC="$value" ;;
            CUSTODY_DIR) CUSTODY_DIR="$value" ;;
            *) die "unknown config key '$key' in $file (see scripts/install.conf.example)" ;;
        esac
    done < "$file"
}

load_existing_defaults() {
    # Prefill upgrade defaults from the existing install (read-only). Only
    # non-secret fields are read; URL parsing extracts the DB name/host only.
    local app_env="$INSTALL_DIR/env/app.env"
    local backup_env="$INSTALL_DIR/env/backup.env"
    local nginx_site="/etc/nginx/sites-available/larcombe.conf"
    local nginx_site_alt="/etc/nginx/conf.d/larcombe-site.conf"
    [ -f "$app_env" ] || die "cannot --upgrade: $app_env not found (restore the install or run without --upgrade)"
    LOADED_INSTALL_DIR="$INSTALL_DIR"
    local origin root admin db port site worker tls_cert tls_key
    origin="$(env_get "$app_env" LARCOMBE_ORIGIN)"
    root="$(env_get "$app_env" LARCOMBE_ROOT_PATH)"
    admin="$(env_get "$app_env" ADMIN_ALLOWED_IPS)"
    db="$(url_db_name "$(env_get "$app_env" LARCOMBE_DATABASE_URL)")"
    [ -n "$origin" ] && DOMAIN="$(url_host_name "$origin")"
    [ -n "$root" ] && ROOT_PATH="$root"
    [ -n "$admin" ] && ADMIN_CIDRS="$admin"
    [ -n "$db" ] && DB_NAME="$db"
    EXISTING_DB_NAME="$db"
    if [ -f "$SERVICE_UNITS_DIR/larcombe-web.service" ]; then
        port="$(grep -oE -- '--port [0-9]+' "$SERVICE_UNITS_DIR/larcombe-web.service" | awk '{print $2}' | head -n1 || true)"
        [ -n "$port" ] && APP_PORT="$port"
    fi
    if [ -f "$backup_env" ]; then
        local bt
        bt="$(env_get "$backup_env" BACKUP_TIME_UTC)"
        [ -n "$bt" ] && BACKUP_TIME_UTC="$bt"
    fi
    # Worker CIDRs: preserve values from the existing snippet's /api/v1/ block.
    local snippet="/etc/nginx/snippets/larcombe.conf"
    if [ -f "$snippet" ] && [ -n "$root" ]; then
        worker="$(ROOT_PATH="$root" python3 - "$snippet" <<'PY'
import os, re, sys
text = open(sys.argv[1], encoding="utf-8").read()
root = os.environ["ROOT_PATH"]
m = re.search(r"location \^~ " + re.escape(root) + r"/api/v1/\s*\{(.*?)\n\}", text, re.S)
if not m:
    raise SystemExit(0)
out = []
for line in m.group(1).splitlines():
    am = re.match(r"\s*allow\s+([^;]+);", line)
    if am:
        value = am.group(1).strip()
        if value not in ("127.0.0.1", "::1", "all", "127.0.0.1/32", "::1/128"):
            out.append(value)
print(",".join(out))
PY
)"
        [ -n "$worker" ] && WORKER_CIDRS="$worker"
    fi
    site=""
    [ -f "$nginx_site" ] && site="$nginx_site"
    [ -z "$site" ] && [ -f "$nginx_site_alt" ] && site="$nginx_site_alt"
    if [ -n "$site" ]; then
        tls_cert="$(sed -nE 's/^[[:space:]]*ssl_certificate[[:space:]]+([^;]+);.*/\1/p' "$site" | head -n1)"
        tls_key="$(sed -nE 's/^[[:space:]]*ssl_certificate_key[[:space:]]+([^;]+);.*/\1/p' "$site" | head -n1)"
        if [ -n "$tls_cert" ] && [ -n "$tls_key" ]; then
            TLS_CERT="$tls_cert"
            TLS_KEY="$tls_key"
            NO_TLS=0
        elif grep -qE '^[[:space:]]*listen[[:space:]].*80' "$site" && ! grep -qE '^[[:space:]]*listen[[:space:]].*443' "$site"; then
            NO_TLS=1
        fi
    fi
}

parse_cli() {
    while (($#)); do
        case "$1" in
            --config)
                [ $# -ge 2 ] || die "--config requires a file"
                CONFIG_FILE="$2"; shift 2 ;;
            --config=*) CONFIG_FILE="${1#*=}"; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            --non-interactive) NON_INTERACTIVE=1; shift ;;
            --upgrade) UPGRADE=1; shift ;;
            --bootstrap) FORCE_BOOTSTRAP=1; shift ;;
            --enable-backup) ENABLE_BACKUP=1; NO_BACKUP=0; shift ;;
            --install-dir)
                [ $# -ge 2 ] || die "--install-dir requires a directory"
                INSTALL_DIR="$2"; shift 2 ;;
            --install-dir=*) INSTALL_DIR="${1#*=}"; shift ;;
            --domain)
                [ $# -ge 2 ] || die "--domain requires a hostname"
                DOMAIN="$2"; shift 2 ;;
            --domain=*) DOMAIN="${1#*=}"; shift ;;
            --root-path)
                [ $# -ge 2 ] || die "--root-path requires a path"
                ROOT_PATH="$2"; shift 2 ;;
            --root-path=*) ROOT_PATH="${1#*=}"; shift ;;
            --port)
                [ $# -ge 2 ] || die "--port requires a number"
                APP_PORT="$2"; shift 2 ;;
            --port=*) APP_PORT="${1#*=}"; shift ;;
            --db-name)
                [ $# -ge 2 ] || die "--db-name requires a name"
                DB_NAME="$2"; shift 2 ;;
            --db-name=*) DB_NAME="${1#*=}"; shift ;;
            --admin-slug)
                [ $# -ge 2 ] || die "--admin-slug requires a slug"
                ADMIN_TENANT_SLUG="$2"; shift 2 ;;
            --admin-slug=*) ADMIN_TENANT_SLUG="${1#*=}"; shift ;;
            --admin-email)
                [ $# -ge 2 ] || die "--admin-email requires an address"
                ADMIN_EMAIL="$2"; shift 2 ;;
            --admin-email=*) ADMIN_EMAIL="${1#*=}"; shift ;;
            --admin-display-name)
                [ $# -ge 2 ] || die "--admin-display-name requires a value"
                ADMIN_DISPLAY_NAME="$2"; shift 2 ;;
            --admin-display-name=*) ADMIN_DISPLAY_NAME="${1#*=}"; shift ;;
            --admin-cidrs)
                [ $# -ge 2 ] || die "--admin-cidrs requires a list"
                ADMIN_CIDRS="$2"; shift 2 ;;
            --admin-cidrs=*) ADMIN_CIDRS="${1#*=}"; shift ;;
            --worker-cidrs)
                [ $# -ge 2 ] || die "--worker-cidrs requires a list"
                WORKER_CIDRS="$2"; shift 2 ;;
            --worker-cidrs=*) WORKER_CIDRS="${1#*=}"; shift ;;
            --tls-cert)
                [ $# -ge 2 ] || die "--tls-cert requires a file"
                TLS_CERT="$2"; NO_TLS=0; shift 2 ;;
            --tls-cert=*) TLS_CERT="${1#*=}"; NO_TLS=0; shift ;;
            --tls-key)
                [ $# -ge 2 ] || die "--tls-key requires a file"
                TLS_KEY="$2"; NO_TLS=0; shift 2 ;;
            --tls-key=*) TLS_KEY="${1#*=}"; NO_TLS=0; shift ;;
            --no-tls) NO_TLS=1; TLS_CERT=""; TLS_KEY=""; shift ;;
            --no-nginx) NO_NGINX=1; shift ;;
            --no-backup) NO_BACKUP=1; ENABLE_BACKUP=0; shift ;;
            --backup-time)
                [ $# -ge 2 ] || die "--backup-time requires HH:MM"
                BACKUP_TIME_UTC="$2"; shift 2 ;;
            --backup-time=*) BACKUP_TIME_UTC="${1#*=}"; shift ;;
            --custody-dir)
                [ $# -ge 2 ] || die "--custody-dir requires a directory"
                CUSTODY_DIR="$2"; shift 2 ;;
            --custody-dir=*) CUSTODY_DIR="${1#*=}"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "unknown option '$1' (try --help)" ;;
        esac
    done
}

# ---------------------------------------------------------------------------
# Validation and source checks
# ---------------------------------------------------------------------------
validate_source() {
    local missing=() f
    for f in pyproject.toml uv.lock alembic.ini migrations packages web deploy \
             scripts/setup_app_role.sql scripts/backup.sh scripts/restore.sh \
             deploy/larcombe-web.service deploy/larcombe-dispatch.service \
             deploy/larcombe-dispatch.timer deploy/nginx/larcombe-staging.conf.example \
             deploy/nginx/larcombe-limits.conf.example; do
        [ -e "$SRC_DIR/$f" ] || missing+=("$f")
    done
    if ((${#missing[@]})); then
        die "run from a Larcombe git clone or extracted release ZIP; missing: ${missing[*]}"
    fi
    # Refuse overlapping source/install trees (source == install, install
    # inside source, or source inside install) before any copy/delete could
    # recurse into itself. Canonicalize both sides.
    local src_real install_real
    src_real="$(cd -- "$SRC_DIR" && pwd -P)"
    install_real="$(python3 - "$INSTALL_DIR" <<'PY'
import os, sys
print(os.path.realpath(sys.argv[1]), end="")
PY
)" || die "could not canonicalize INSTALL_DIR: $INSTALL_DIR"
    case "$install_real" in
        "$src_real"|"$src_real"/*)
            die "INSTALL_DIR must not be the source checkout or inside it ($src_real); copy the checkout/ZIP outside the install path and run scripts/install.sh from there" ;;
    esac
    case "$src_real" in
        "$install_real"|"$install_real"/*)
            die "the source checkout must not be inside INSTALL_DIR ($install_real); run scripts/install.sh from a checkout/ZIP outside the install path (not from $INSTALL_DIR/app)" ;;
    esac
}

is_loopback_domain() {
    case "$DOMAIN" in
        localhost|127.0.0.1) return 0 ;;
        *) return 1 ;;
    esac
}

validate_no_unsafe_segments() {
    # $1 = label, $2 = absolute path. Raw '.'/'..' segments, empty segments
    # ('//') and trailing slashes are refused before canonicalization.
    local label="$1" path="$2"
    case "$path" in
        /?*) ;;
        *) die "$label must be an absolute path: $path" ;;
    esac
    case "$path" in
        */) die "$label must not end with '/': $path" ;;
        *//*) die "$label must not contain empty path components: $path" ;;
    esac
    case "/$path/" in
        */../*|*/./*) die "$label must not contain '.' or '..' path segments: $path" ;;
    esac
}

canonicalize_dir_path() {
    # $1 = label, $2 = path. Refuse symlink components (including a symlinked
    # target or ancestor): the result must equal the raw path. No filesystem
    # writes are performed; missing target directories are allowed.
    local label="$1" path="$2" canon
    canon="$(python3 - "$path" <<'PY'
import os, sys
print(os.path.realpath(sys.argv[1]), end="")
PY
)" || die "$label could not be canonicalized: $path"
    [ "$canon" = "$path" ] \
        || die "$label must be a canonical path with no symlink components or '.'/'..' segments ($path resolves to $canon)"
}

validate_install_dir_path() {
    validate_no_unsafe_segments "INSTALL_DIR" "$INSTALL_DIR"
    [[ "$INSTALL_DIR" =~ ^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$ ]] \
        || die "INSTALL_DIR must be an absolute path with at least two components (e.g. /opt/larcombe)"
    # Only dedicated data roots are allowed. System directories (/etc, /usr,
    # /bin, /lib, /var, /root, /home, /tmp, /proc, /sys, /run, /boot, /dev)
    # and backup/web paths are refused.
    case "$INSTALL_DIR" in
        /opt/?*|/srv/?*|/mnt/?*|/data/?*) ;;
        *)
            die "INSTALL_DIR must be a dedicated directory under /opt, /srv, /mnt or /data (system, tmp, home, root, backup and web paths are refused): $INSTALL_DIR" ;;
    esac
    case "/$INSTALL_DIR/" in
        */backups/*|*/backup/*|*/secrets/*)
            die "INSTALL_DIR must not be inside a backups/secrets directory: $INSTALL_DIR" ;;
    esac
    canonicalize_dir_path "INSTALL_DIR" "$INSTALL_DIR"
}

validate_custody_dir_path() {
    validate_no_unsafe_segments "CUSTODY_DIR" "$CUSTODY_DIR"
    [[ "$CUSTODY_DIR" =~ ^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$ ]] \
        || die "CUSTODY_DIR must be an absolute dedicated directory with at least two components"
    # Root-only key custody must live on the root disk, not /tmp, /var/backups,
    # /home, the web root or the install/backup tree.
    case "$CUSTODY_DIR" in
        /root/?*|/opt/?*|/srv/?*|/var/lib/?*) ;;
        *)
            die "CUSTODY_DIR must be a dedicated directory under /root, /opt, /srv or /var/lib (not /tmp, /var/backups, /home, web or system dirs): $CUSTODY_DIR" ;;
    esac
    case "/$CUSTODY_DIR/" in
        */backups/*|*/backup/*)
            die "CUSTODY_DIR must not be inside a backups directory: $CUSTODY_DIR" ;;
    esac
    case "$CUSTODY_DIR" in
        "$INSTALL_DIR"|"$INSTALL_DIR"/*)
            die "CUSTODY_DIR must not be inside INSTALL_DIR (key custody must be separate from the app/backup tree): $CUSTODY_DIR" ;;
    esac
    canonicalize_dir_path "CUSTODY_DIR" "$CUSTODY_DIR"
}

validate_tls_path() {
    local label="$1" path="$2"
    [ -n "$path" ] || die "$label is empty"
    case "$path" in
        /*) ;;
        *) die "$label must be an absolute path" ;;
    esac
    [[ "$path" =~ ^/[A-Za-z0-9._/-]+$ ]] \
        || die "$label contains unsupported characters (allowed: letters, digits, '.', '_', '/', '-'; no whitespace, quotes, ';' or control characters)"
    case "$path" in
        */|*//*) die "$label must not end with '/' or contain empty path components: $path" ;;
    esac
    case "/$path/" in
        */../*|*/./*) die "$label must not contain '.' or '..' path segments: $path" ;;
    esac
}

validate_cidrs_py() {
    # $1 = label, $2 = comma-separated list, $3 = required (1/0)
    local label="$1" value="$2" required="$3"
    CIDR_VALUE="$value" CIDR_LABEL="$label" CIDR_REQUIRED="$required" python3 - <<'PY'
import ipaddress, os, sys
label = os.environ["CIDR_LABEL"]
raw = os.environ["CIDR_VALUE"].strip()
required = os.environ["CIDR_REQUIRED"] == "1"
parts = [p.strip() for p in raw.split(",") if p.strip()]
if not parts:
    if required:
        print(f"{label} must contain at least one IP/CIDR", file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(0)
out = []
for part in parts:
    try:
        net = ipaddress.ip_network(part, strict=False)
    except ValueError:
        print(f"{label}: invalid IP/CIDR {part!r}", file=sys.stderr)
        raise SystemExit(1)
    if net.prefixlen == 0:
        print(f"{label}: refusing wildcard {part!r}; use narrow CIDRs", file=sys.stderr)
        raise SystemExit(1)
    text = str(net)
    if text not in out:
        out.append(text)
print(",".join(out))
PY
}

validate_config() {
    # Normalize booleans from env/defaults too.
    NO_TLS="$(parse_bool NO_TLS "${NO_TLS:-0}")"
    NO_NGINX="$(parse_bool NO_NGINX "${NO_NGINX:-0}")"
    NO_BACKUP="$(parse_bool NO_BACKUP "${NO_BACKUP:-0}")"
    ENABLE_BACKUP="$(parse_bool ENABLE_BACKUP "${ENABLE_BACKUP:-0}")"
    FORCE_BOOTSTRAP="$(parse_bool FORCE_BOOTSTRAP "${FORCE_BOOTSTRAP:-0}")"
    if (( NO_BACKUP && ENABLE_BACKUP )); then
        die "NO_BACKUP/--no-backup and ENABLE_BACKUP/--enable-backup are mutually exclusive"
    fi
    if (( ENABLE_BACKUP && ! UPGRADE )); then
        die "--enable-backup/ENABLE_BACKUP is only valid with --upgrade (fresh installs enable backups by default; omit --no-backup)"
    fi

    validate_install_dir_path

    DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]')"
    [ -n "$DOMAIN" ] || die "DOMAIN is required (use --domain or config DOMAIN)"
    ((${#DOMAIN} <= 253)) || die "DOMAIN is too long"
    [[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$ ]] \
        || die "DOMAIN is not a valid hostname: $DOMAIN"
    case "$DOMAIN" in
        *..*|*.-*|*-.*|*.-*) die "DOMAIN is not a valid hostname: $DOMAIN" ;;
    esac

    [[ "$ROOT_PATH" =~ ^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ ]] \
        || die "ROOT_PATH must be an absolute non-root path without a trailing slash (e.g. /larcombe)"
    [ "$ROOT_PATH" != "/" ] || die "ROOT_PATH must not be /"
    [[ "$ROOT_PATH" != *".."* ]] || die "ROOT_PATH must not contain '..'"

    [[ "$APP_PORT" =~ ^[0-9]+$ ]] || die "APP_PORT must be numeric"
    (( APP_PORT >= 1024 && APP_PORT <= 65535 )) || die "APP_PORT must be between 1024 and 65535"

    [[ "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] \
        || die "DB_NAME must be a lowercase PostgreSQL identifier (letters, digits, underscore; max 63)"
    [[ "$ADMIN_TENANT_SLUG" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] \
        || die "ADMIN_TENANT_SLUG must match ^[a-z0-9][a-z0-9-]{0,62}$"

    if (( ! UPGRADE || FORCE_BOOTSTRAP )); then
        [ -n "$ADMIN_EMAIL" ] || die "ADMIN_EMAIL is required for a fresh install or --bootstrap recovery"
        [[ "$ADMIN_EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] \
            || die "ADMIN_EMAIL is not a valid email address"
        ((${#ADMIN_EMAIL} <= 254)) || die "ADMIN_EMAIL is too long"
    fi

    ADMIN_CIDRS_NORM="$(validate_cidrs_py ADMIN_CIDRS "$ADMIN_CIDRS" 1)" \
        || die "ADMIN_CIDRS validation failed"
    WORKER_CIDRS_NORM="$(validate_cidrs_py WORKER_CIDRS "$WORKER_CIDRS" 0)" \
        || die "WORKER_CIDRS validation failed"
    ADMIN_ALLOWED_IPS="$ADMIN_CIDRS_NORM"
    case ",$ADMIN_ALLOWED_IPS," in
        *,127.0.0.1/32,*) ;;
        *) ADMIN_ALLOWED_IPS="${ADMIN_ALLOWED_IPS},127.0.0.1/32" ;;
    esac
    case ",$ADMIN_ALLOWED_IPS," in
        *,::1/128,*) ;;
        *) ADMIN_ALLOWED_IPS="${ADMIN_ALLOWED_IPS},::1/128" ;;
    esac

    [[ "$BACKUP_TIME_UTC" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] \
        || die "BACKUP_TIME_UTC must be HH:MM (UTC, 00:00-23:59)"
    validate_custody_dir_path

    if (( NO_TLS )); then
        # TLS to HTTP-only upgrades: --no-tls/NO_TLS=true wins over TLS paths
        # preloaded from the existing install (or supplied in config).
        if [ -n "$TLS_CERT" ] || [ -n "$TLS_KEY" ]; then
            warn "NO_TLS is enabled; ignoring TLS_CERT/TLS_KEY"
            TLS_CERT=""; TLS_KEY=""
        fi
    else
        [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ] \
            || die "provide both TLS_CERT and TLS_KEY, or use NO_TLS=true/--no-tls"
        validate_tls_path TLS_CERT "$TLS_CERT"
        validate_tls_path TLS_KEY "$TLS_KEY"
        if (( ! DRY_RUN )); then
            local tls_label tls_path
            for tls_label in TLS_CERT TLS_KEY; do
                if [ "$tls_label" = "TLS_CERT" ]; then tls_path="$TLS_CERT"; else tls_path="$TLS_KEY"; fi
                [ -f "$tls_path" ] || die "$tls_label is not a regular file: $tls_path"
                [ -r "$tls_path" ] || die "$tls_label is not readable: $tls_path"
                [ -s "$tls_path" ] || die "$tls_label is empty: $tls_path"
            done
        else
            local tls_label tls_path
            for tls_label in TLS_CERT TLS_KEY; do
                if [ "$tls_label" = "TLS_CERT" ]; then tls_path="$TLS_CERT"; else tls_path="$TLS_KEY"; fi
                if [ -e "$tls_path" ]; then
                    [ -f "$tls_path" ] || die "$tls_label is not a regular file: $tls_path"
                    [ -r "$tls_path" ] || warn "dry-run: $tls_label is not currently readable: $tls_path"
                else
                    warn "dry-run: $tls_label is not currently readable: $tls_path"
                fi
            done
        fi
    fi

    IS_LOOPBACK=0
    if is_loopback_domain; then IS_LOOPBACK=1; fi
    if (( NO_TLS && IS_LOOPBACK )); then
        SCHEME="http"
    else
        SCHEME="https"
    fi
    ORIGIN="${SCHEME}://${DOMAIN}"
}

prompt_for_missing() {
    if (( DRY_RUN || NON_INTERACTIVE )); then
        return 0
    fi
    [ -t 0 ] || return 0
    if [ -z "$DOMAIN" ]; then
        read -r -p "Canonical domain (e.g. larcombe.example): " DOMAIN
    fi
    if (( ! UPGRADE || FORCE_BOOTSTRAP )); then
        if [ -z "$ADMIN_EMAIL" ]; then
            read -r -p "First owner email: " ADMIN_EMAIL
        fi
    fi
    if (( ! UPGRADE )); then
        if [ -z "$ADMIN_CIDRS" ]; then
            read -r -p "Admin IP/CIDR allowlist (comma-separated): " ADMIN_CIDRS
        fi
    fi
    if (( ! NO_TLS )) && [ -z "$TLS_CERT" ] && [ -z "$TLS_KEY" ]; then
        read -r -p "TLS certificate fullchain path (leave empty for HTTP-only bootstrap/--no-tls): " TLS_CERT
        if [ -z "$TLS_CERT" ]; then
            NO_TLS=1
        else
            read -r -p "TLS private key path: " TLS_KEY
        fi
    fi
}

check_os_and_root() {
    if (( DRY_RUN )); then
        if [ -r /etc/os-release ]; then
            local id ver
            id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
            ver="$(. /etc/os-release 2>/dev/null; printf '%s' "${VERSION_ID:-}")"
            if [ "$id" = "ubuntu" ] && [ "$ver" = "24.04" ]; then
                log "OS check: Ubuntu 24.04 (dry-run)"
            else
                warn "dry-run on non-Ubuntu-24.04 host (${id:-unknown} ${ver:-unknown}); real install requires Ubuntu 24.04"
            fi
        else
            warn "dry-run: /etc/os-release not available; real install requires Ubuntu 24.04"
        fi
        return 0
    fi
    [ -r /etc/os-release ] || die "/etc/os-release not found; this installer targets Ubuntu 24.04"
    # shellcheck disable=SC1091
    . /etc/os-release
    [ "${ID:-}" = "ubuntu" ] || die "unsupported OS '${ID:-unknown}'; this installer targets Ubuntu 24.04"
    [ "${VERSION_ID:-}" = "24.04" ] || die "unsupported Ubuntu version '${VERSION_ID:-unknown}'; this installer targets Ubuntu 24.04"
    [ "$(id -u)" -eq 0 ] || die "run as root or with sudo: sudo bash scripts/install.sh ..."
}

check_existing_install() {
    local marker="$INSTALL_DIR/.larcombe-install"
    local present=0
    [ -e "$marker" ] && present=1
    [ -e "$INSTALL_DIR/env/app.env" ] && present=1
    [ -e /etc/nginx/sites-available/larcombe.conf ] && present=1
    [ -e /etc/nginx/conf.d/larcombe-site.conf ] && present=1
    [ -e "$SERVICE_UNITS_DIR/larcombe-web.service" ] && present=1
    if (( present && ! UPGRADE )); then
        die "an existing Larcombe install/config was detected at $INSTALL_DIR or /etc/nginx|/etc/systemd/system; refusing to overwrite. Re-run with --upgrade to update (preserves secrets/data), or choose a new INSTALL_DIR/domain."
    fi
    if (( UPGRADE )); then
        [ -f "$marker" ] || [ -f "$INSTALL_DIR/env/app.env" ] \
            || die "cannot --upgrade: no Larcombe install marker/env found at $INSTALL_DIR"
    fi
}

run_as() {
    local user="$1"; shift
    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$user" -- "$@"
    else
        sudo -u "$user" -- "$@"
    fi
}

run_app_cmd() {
    # run_app_cmd USER ENVFILE CWD CMD [ARGS...]
    local user="$1" envfile="$2" cwd="$3"; shift 3
    run_as "$user" bash -c 'set -euo pipefail; set -a; . "$1"; set +a; cd "$2"; shift 2; exec "$@"' \
        _ "$envfile" "$cwd" "$@"
}

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------
path_has_command() { command -v "$1" >/dev/null 2>&1; }

pg_major() {
    local out major
    out="$("$1" --version 2>/dev/null || true)"
    major="$(printf '%s\n' "$out" | sed -nE 's/^[^(]*\(PostgreSQL\) ([0-9]+).*/\1/p')"
    [ -n "$major" ] || major="$(printf '%s\n' "$out" | grep -oE '[0-9]+(\.[0-9]+)+' | head -n1 | cut -d. -f1 || true)"
    printf '%s' "$major"
}

install_apt_packages() {
    local pkgs=("$@")
    ((${#pkgs[@]})) || return 0
    if (( DRY_RUN )); then
        plan "would apt-get update and install: ${pkgs[*]}"
        return 0
    fi
    export DEBIAN_FRONTEND=noninteractive
    log "installing packages: ${pkgs[*]}"
    apt-get update -y >/dev/null
    apt-get install -y --no-install-recommends "${pkgs[@]}"
}

check_prerequisites() {
    local missing=()
    if ! path_has_command psql || ! path_has_command pg_dump || ! path_has_command pg_restore; then
        missing+=(postgresql-16 postgresql-client-16)
    else
        local pmaj
        pmaj="$(pg_major pg_dump)"
        if [ "$pmaj" != "16" ]; then
            missing+=(postgresql-16 postgresql-client-16)
        fi
    fi
    if (( ! NO_NGINX )); then
        path_has_command nginx || missing+=(nginx)
    fi
    path_has_command gpg || missing+=(gnupg)
    path_has_command git || missing+=(git)
    path_has_command curl || missing+=(curl)
    path_has_command openssl || missing+=(openssl)
    path_has_command python3 || missing+=(python3 python3-venv)
    if path_has_command python3; then
        if ! python3 -c 'import venv, ensurepip' >/dev/null 2>&1; then
            missing+=(python3-venv)
        fi
    fi
    path_has_command rsync || missing+=(rsync)
    path_has_command sudo || missing+=(sudo)
    missing+=(ca-certificates)
    # Deduplicate while preserving order.
    local unique=() p seen
    for p in ${missing[@]+"${missing[@]}"}; do
        seen=0
        for u in ${unique[@]+"${unique[@]}"}; do [ "$u" = "$p" ] && { seen=1; break; }; done
        (( seen )) || unique+=("$p")
    done
    if ((${#unique[@]})); then
        if (( DRY_RUN )); then
            plan "missing prerequisites; would install via apt: ${unique[*]}"
        else
            need_cmd apt-get
            install_apt_packages "${unique[@]}"
        fi
    fi
    if (( DRY_RUN )); then
        if ! path_has_command psql; then
            plan "PostgreSQL 16 server/client would be installed and started (postgresql@16-main), loopback only; no PostgreSQL config is edited"
        else
            plan "PostgreSQL client/server major check would require 16 (current pg_dump major=$(pg_major pg_dump))"
        fi
        return 0
    fi
    need_cmd pg_dump; need_cmd pg_restore; need_cmd psql
    [ "$(pg_major pg_dump)" = "16" ] || die "pg_dump major $(pg_major pg_dump) != 16; install PostgreSQL 16 client tools"
    [ "$(pg_major pg_restore)" = "16" ] || die "pg_restore major $(pg_major pg_restore) != 16; install PostgreSQL 16 client tools"
    # Start PostgreSQL without editing its configuration.
    if systemctl list-unit-files 'postgresql@16-main.service' >/dev/null 2>&1; then
        systemctl enable --now postgresql@16-main.service
    else
        systemctl enable --now postgresql.service
    fi
    local server_major
    server_major="$(run_as postgres psql -X -q -A -t -c 'SHOW server_version_num' 2>/dev/null | tr -dc '0-9' | head -c 8 || true)"
    if [ -z "$server_major" ]; then
        die "cannot connect to PostgreSQL as the postgres OS user; PostgreSQL 16 must be running locally for this installer"
    fi
    (( server_major / 10000 == 16 )) || die "PostgreSQL server major $((${server_major:-0} / 10000)) != 16; this release requires PostgreSQL 16"
    log "PostgreSQL 16 client/server check OK"
}

need_cmd() { path_has_command "$1" || die "required command not found: $1"; }

ensure_uv() {
    # Supply-chain pin: install uv from the pinned PyPI wheel into a dedicated
    # venv as the unprivileged service account. No unpinned curl|sh installer
    # is downloaded or executed. The Ubuntu python3-venv/pip TLS trust store
    # is used for the PyPI download; --only-binary avoids source builds.
    local uv_venv="$INSTALL_DIR/tools/uv-venv"
    local uv_bin="$uv_venv/bin/uv"
    UV_BIN="$uv_bin"
    if (( ! DRY_RUN )) && [ -x "$uv_bin" ] \
        && run_as larcombe test -x "$uv_bin" 2>/dev/null \
        && run_as larcombe env HOME="$INSTALL_DIR" "$uv_bin" --version 2>/dev/null \
            | grep -qE "^uv ${UV_PIN}([[:space:]]|$)"; then
        return 0
    fi
    if (( DRY_RUN )); then
        plan "ensure pinned uv==$UV_PIN in dedicated venv $INSTALL_DIR/tools/uv-venv via python3 -m venv + pip install --only-binary=:all: from PyPI over TLS as larcombe (no curl|sh; network required)"
        return 0
    fi
    need_cmd python3
    log "installing pinned uv==$UV_PIN into $uv_venv (PyPI wheel via pip, no curl|sh)"
    run_as larcombe env HOME="$INSTALL_DIR" PIP_DISABLE_PIP_VERSION_CHECK=1 \
        bash -c 'set -euo pipefail; python3 -m venv "$1"; "$1/bin/python" -m pip install --no-input --no-cache-dir --only-binary=:all: "uv==$2"' \
        _ "$uv_venv" "$UV_PIN" \
        || die "installing pinned uv==$UV_PIN from PyPI failed; check network/TLS and python3-venv/pip, then re-run"
    chmod 0700 "$uv_venv" 2>/dev/null || true
    [ -x "$uv_bin" ] || die "uv install did not produce $uv_bin"
    run_as larcombe env HOME="$INSTALL_DIR" "$uv_bin" --version 2>/dev/null \
        | grep -qE "^uv ${UV_PIN}([[:space:]]|$)" \
        || die "installed uv is not pinned version $UV_PIN at $uv_bin"
}

# ---------------------------------------------------------------------------
# Users, directories, application copy, venv
# ---------------------------------------------------------------------------
ensure_users() {
    if (( DRY_RUN )); then
        plan "ensure system users larcombe and larcombe-backup (nologin, no sudo/privileged groups; existing accounts fail closed if login shell or privileged); larcombe-backup in group larcombe"
        return 0
    fi
    local user shell uid groups g
    # Validate any pre-existing accounts before creating/modifying anything.
    # Fail closed: never adopt an account with a login shell, UID 0 or a
    # privileged group (sudo/admin/wheel/root/docker/lxd/disk).
    for user in larcombe larcombe-backup; do
        id -u "$user" >/dev/null 2>&1 || continue
        uid="$(id -u "$user")"
        [ "$uid" != "0" ] || die "existing user $user has UID 0; refusing to use it as a Larcombe service account"
        shell="$(awk -F: -v u="$user" '$1==u {print $7}' /etc/passwd)"
        case "$shell" in
            /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;;
            *) die "existing user $user has login shell '${shell:-<empty>}'; refusing to use it as a service account. Use dedicated no-login accounts or remove the conflicting user." ;;
        esac
        groups="$(id -nG "$user" 2>/dev/null | tr ' ' '\n')"
        for g in sudo admin wheel root docker lxd disk; do
            if printf '%s\n' "$groups" | grep -qx "$g"; then
                die "existing user $user is a member of privileged group '$g'; refusing to use a privileged account as a Larcombe service user"
            fi
        done
    done
    for user in larcombe larcombe-backup; do
        if ! id "$user" >/dev/null 2>&1; then
            useradd --system --home-dir "$INSTALL_DIR" --no-create-home \
                --shell /usr/sbin/nologin --user-group "$user"
            log "created system user $user"
        fi
    done
    usermod -aG larcombe larcombe-backup
}

ensure_dirs() {
    if (( DRY_RUN )); then
        plan "create/secure directories under $INSTALL_DIR (app, venv 0750 larcombe (not group-writable), python, tools 0700, env root:larcombe 0750, logs/theme, backups/restore-work/gpg-backup for larcombe-backup, 0600 env files)"
        return 0
    fi
    install -d -m 0755 -o root -g larcombe "$INSTALL_DIR"
    install -d -m 0755 -o larcombe -g larcombe "$INSTALL_DIR/app"
    install -d -m 0750 -o larcombe -g larcombe "$INSTALL_DIR/venv"
    chmod 0750 "$INSTALL_DIR/venv"
    install -d -m 0750 -o larcombe -g larcombe "$INSTALL_DIR/python"
    install -d -m 0700 -o larcombe -g larcombe "$INSTALL_DIR/tools"
    install -d -m 0750 -o root -g larcombe "$INSTALL_DIR/env"
    install -d -m 0750 -o larcombe -g larcombe "$INSTALL_DIR/logs"
    install -d -m 0750 -o larcombe -g larcombe "$INSTALL_DIR/theme"
    if (( ! NO_BACKUP )); then
        install -d -m 0700 -o larcombe-backup -g larcombe-backup "$INSTALL_DIR/backups"
        install -d -m 0700 -o larcombe-backup -g larcombe-backup "$INSTALL_DIR/backups/.work"
        install -d -m 0700 -o larcombe-backup -g larcombe-backup "$INSTALL_DIR/restore-work"
        install -d -m 0700 -o larcombe-backup -g larcombe-backup "$INSTALL_DIR/gpg-backup"
    fi
}

ensure_backup_dir() {
    if [ -n "$BACKUP_DIR" ]; then return 0; fi
    BACKUP_DIR="/var/backups/larcombe-install/$(date -u +%Y%m%dT%H%M%SZ)-$$"
    if (( DRY_RUN )); then
        plan "backup existing Larcombe env/units/nginx files (if any) to $BACKUP_DIR"
        return 0
    fi
    install -d -m 0700 -o root -g root "$BACKUP_DIR"
}

backup_existing() {
    # backup_existing ABS_PATH REL_PATH
    local target="$1" rel="$2"
    [ -e "$target" ] || [ -L "$target" ] || return 0
    ensure_backup_dir
    if (( DRY_RUN )); then
        plan "would back up existing $target"
        return 0
    fi
    mkdir -p "$(dirname "$BACKUP_DIR/$rel")"
    cp -a "$target" "$BACKUP_DIR/$rel"
}

copy_application() {
    if (( DRY_RUN )); then
        plan "clean-copy release source from $SRC_DIR to $INSTALL_DIR/app (excluding .git/.venv/caches/documents/install.conf/.env*/secrets/backups/local secret files)"
        plan "run uv sync --all-packages --dev --locked into $INSTALL_DIR/venv"
        return 0
    fi
    need_cmd rsync
    log "copying application to $INSTALL_DIR/app"
    rsync -a --delete \
        --exclude '.git' --exclude '.venv' --exclude '__pycache__' \
        --exclude '.pytest_cache' --exclude '.mypy_cache' --exclude '.ruff_cache' \
        --exclude 'node_modules' --exclude 'htmlcov' --exclude '.coverage' \
        --exclude '/documents/' --exclude 'documents/' \
        --exclude 'install.conf' \
        --exclude '.env' --exclude '.env.*' \
        --exclude 'secrets/' --exclude 'backups/' --exclude 'backup/' \
        --exclude 'custody/' --exclude 'gpg-backup/' --exclude 'restore-work/' \
        --exclude '.installer-*' \
        --exclude '*.pem' --exclude '*.key' --exclude '*.pgpass' --exclude '*.asc' \
        "$SRC_DIR/" "$INSTALL_DIR/app/"
    chown -R larcombe:larcombe "$INSTALL_DIR/app"
    chmod +x "$INSTALL_DIR/app/scripts/"*.sh 2>/dev/null || true
    chmod +x "$INSTALL_DIR/app/deploy/"*.sh 2>/dev/null || true
    run_as larcombe env HOME="$INSTALL_DIR" \
        UV_CACHE_DIR="$INSTALL_DIR/tools/uv-cache" \
        UV_PROJECT_ENVIRONMENT="$INSTALL_DIR/venv" \
        UV_PYTHON_INSTALL_DIR="$INSTALL_DIR/python" \
        bash -c 'cd "$1" && shift && exec "$@"' _ "$INSTALL_DIR/app" \
        "$UV_BIN" sync --all-packages --dev --locked
    [ -x "$INSTALL_DIR/venv/bin/larcombe" ] || die "venv sync did not produce $INSTALL_DIR/venv/bin/larcombe"
    # Keep the runtime venv non-writable by the larcombe group (which includes
    # larcombe-backup as a read-only supplementary member).
    chmod 0750 "$INSTALL_DIR/venv"
    log "venv synced (locked)"
}

# ---------------------------------------------------------------------------
# Secret and env file generation
# ---------------------------------------------------------------------------
app_public_vars() {
    # Prints non-secret KEY=VALUE lines used by both app and operator envs.
    cat <<EOF
LARCOMBE_ORIGIN=$ORIGIN
LARCOMBE_RP_ID=$DOMAIN
LARCOMBE_ROOT_PATH=$ROOT_PATH
LARCOMBE_WEB_DIR=$INSTALL_DIR/app/web
ADMIN_ALLOWED_IPS=$ADMIN_ALLOWED_IPS
TRUSTED_PROXY_IPS=$TRUSTED_PROXY_IPS
EOF
}

load_existing_backup_fingerprint() {
    local backup_env="$INSTALL_DIR/env/backup.env"
    if [ -f "$backup_env" ]; then
        local fp
        fp="$(env_get "$backup_env" BACKUP_GPG_FINGERPRINT)"
        if [ -n "$fp" ]; then GPG_FINGERPRINT="$fp"; return 0; fi
    fi
    return 0
}

generate_and_write_envs_fresh() {
    # Generates strong secrets and writes 0600 env files. Never prints values.
    local owner_pw app_pw audit_pw backup_pw master blind audit session worker key_id
    owner_pw="$(openssl rand -hex 24)"
    app_pw="$(openssl rand -hex 24)"
    audit_pw="$(openssl rand -hex 24)"
    backup_pw="$(openssl rand -hex 24)"
    master="$(openssl rand -base64 32 | tr -d '\n')"
    blind="$(openssl rand -base64 32 | tr -d '\n')"
    audit="$(openssl rand -base64 32 | tr -d '\n')"
    session="$(openssl rand -base64 48 | tr -d '\n')"
    worker="$(openssl rand -base64 48 | tr -d '\n')"
    key_id="larcombe-$(openssl rand -hex 4)"
    local app_url="postgresql+psycopg://larcombe_app:${app_pw}@127.0.0.1:5432/${DB_NAME}"
    local owner_url="postgresql+psycopg://larcombe:${owner_pw}@127.0.0.1:5432/${DB_NAME}"
    local audit_url="postgresql+psycopg://larcombe_audit:${audit_pw}@127.0.0.1:5432/${DB_NAME}"

    if (( DRY_RUN )); then
        plan "generate strong 0600 secrets (master/blind/audit/session/worker keys, owner/app/audit/backup role passwords) and write $INSTALL_DIR/env/app.env, operator-audit.env, operator-owner.env, backup.pgpass (no values printed)"
        return 0
    fi
    local envdir="$INSTALL_DIR/env"
    local tmp
    tmp="$(mktemp "${envdir}/.app.env.XXXXXX")"
    chmod 0600 "$tmp"
    cat > "$tmp" <<EOF
# Larcombe application environment (0600, owned by larcombe; outside web root).
# Generated by scripts/install.sh. Do not commit or paste this file anywhere.
LARCOMBE_MASTER_KEY=$master
LARCOMBE_BLIND_INDEX_KEY=$blind
LARCOMBE_KEY_ID=$key_id
LARCOMBE_KEY_VERSION=1
LARCOMBE_AUDIT_KEY=$audit
LARCOMBE_AUDIT_KEY_VERSION=1
LARCOMBE_SESSION_SECRET=$session
LARCOMBE_WORKER_TOKEN_SECRET=$worker
LARCOMBE_ORIGIN=$ORIGIN
LARCOMBE_RP_ID=$DOMAIN
LARCOMBE_ROOT_PATH=$ROOT_PATH
LARCOMBE_WEB_DIR=$INSTALL_DIR/app/web
LARCOMBE_DATABASE_URL=$app_url
LARCOMBE_ADMIN_DATABASE_URL=$owner_url
ADMIN_ALLOWED_IPS=$ADMIN_ALLOWED_IPS
TRUSTED_PROXY_IPS=$TRUSTED_PROXY_IPS
LARCOMBE_ENV_FILE=$envdir/app.env
EOF
    chown larcombe:larcombe "$tmp"
    mv -f "$tmp" "$envdir/app.env"

    tmp="$(mktemp "${envdir}/.operator-owner.env.XXXXXX")"; chmod 0600 "$tmp"
    cat > "$tmp" <<EOF
# Operator env for migrations, first-owner bootstrap and tenant DEK commands.
# Uses the owner larcombe URL. 0600, larcombe-backup; never print.
LARCOMBE_MASTER_KEY=$master
LARCOMBE_BLIND_INDEX_KEY=$blind
LARCOMBE_KEY_ID=$key_id
LARCOMBE_KEY_VERSION=1
LARCOMBE_AUDIT_KEY=$audit
LARCOMBE_AUDIT_KEY_VERSION=1
LARCOMBE_SESSION_SECRET=$session
LARCOMBE_WORKER_TOKEN_SECRET=$worker
LARCOMBE_ORIGIN=$ORIGIN
LARCOMBE_RP_ID=$DOMAIN
LARCOMBE_ROOT_PATH=$ROOT_PATH
LARCOMBE_WEB_DIR=$INSTALL_DIR/app/web
ADMIN_ALLOWED_IPS=$ADMIN_ALLOWED_IPS
TRUSTED_PROXY_IPS=$TRUSTED_PROXY_IPS
LARCOMBE_DATABASE_URL=$app_url
LARCOMBE_ADMIN_DATABASE_URL=$owner_url
LARCOMBE_MIGRATION_URL=$owner_url
LARCOMBE_ENV_FILE=$envdir/app.env
EOF
    chown larcombe-backup:larcombe-backup "$tmp"; mv -f "$tmp" "$envdir/operator-owner.env"

    tmp="$(mktemp "${envdir}/.operator-audit.env.XXXXXX")"; chmod 0600 "$tmp"
    cat > "$tmp" <<EOF
# Operator env for audit verify/anchor and doctor. Uses the larcombe_audit URL.
# 0600, larcombe-backup; never print.
LARCOMBE_MASTER_KEY=$master
LARCOMBE_BLIND_INDEX_KEY=$blind
LARCOMBE_KEY_ID=$key_id
LARCOMBE_KEY_VERSION=1
LARCOMBE_AUDIT_KEY=$audit
LARCOMBE_AUDIT_KEY_VERSION=1
LARCOMBE_SESSION_SECRET=$session
LARCOMBE_WORKER_TOKEN_SECRET=$worker
LARCOMBE_ORIGIN=$ORIGIN
LARCOMBE_RP_ID=$DOMAIN
LARCOMBE_ROOT_PATH=$ROOT_PATH
LARCOMBE_WEB_DIR=$INSTALL_DIR/app/web
ADMIN_ALLOWED_IPS=$ADMIN_ALLOWED_IPS
TRUSTED_PROXY_IPS=$TRUSTED_PROXY_IPS
LARCOMBE_DATABASE_URL=$app_url
LARCOMBE_ADMIN_DATABASE_URL=$audit_url
LARCOMBE_ENV_FILE=$envdir/app.env
BACKUP_LOCAL_DIR=$INSTALL_DIR/backups
EOF
    chown larcombe-backup:larcombe-backup "$tmp"; mv -f "$tmp" "$envdir/operator-audit.env"

    tmp="$(mktemp "${envdir}/.backup.pgpass.XXXXXX")"; chmod 0600 "$tmp"
    printf '127.0.0.1:5432:*:larcombe_backup:%s\n' "$backup_pw" > "$tmp"
    chown larcombe-backup:larcombe-backup "$tmp"; mv -f "$tmp" "$envdir/backup.pgpass"
    log "generated app/operator env files and PGPASSFILE (0600; values not printed)"
}

update_env_non_secret() {
    # update_env_non_secret FILE [KEY=VALUE ...] — preserves all other lines.
    local file="$1"; shift
    if (( DRY_RUN )); then return 0; fi
    [ -f "$file" ] || return 0
    local tmp owner_group
    owner_group="$(stat -c '%u:%g' "$file")"
    tmp="$(mktemp "${file}.XXXXXX")"
    chmod 0600 "$tmp"
    FILE="$file" UPDATES="$*" python3 - "$tmp" <<'PY'
import os, sys
path = os.environ["FILE"]
updates = {}
for item in os.environ.get("UPDATES", "").split("\n"):
    if "=" in item:
        k, v = item.split("=", 1)
        updates[k] = v
lines = open(path, encoding="utf-8").read().splitlines()
seen = set()
out = []
for raw in lines:
    if "=" in raw and not raw.strip().startswith("#"):
        key = raw.split("=", 1)[0].strip()
        if key in updates:
            out.append(f"{key}={updates[key]}")
            seen.add(key)
            continue
    out.append(raw)
for k, v in updates.items():
    if k not in seen:
        out.append(f"{k}={v}")
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write("\n".join(out) + "\n")
PY
    # Preserve the existing ownership: app.env is larcombe, operator/backup
    # env files are larcombe-backup. Never widen modes.
    chown "$owner_group" "$tmp"
    mv -f "$tmp" "$file"
}

update_operator_environments() {
    local envdir="$INSTALL_DIR/env"
    local backup_dir="$INSTALL_DIR/backups"
    if [ -f "$envdir/backup.env" ]; then
        local existing_backup_dir
        existing_backup_dir="$(env_get "$envdir/backup.env" BACKUP_LOCAL_DIR)"
        [ -n "$existing_backup_dir" ] && backup_dir="$existing_backup_dir"
    fi
    local public_updates="LARCOMBE_ORIGIN=$ORIGIN
LARCOMBE_RP_ID=$DOMAIN
LARCOMBE_ROOT_PATH=$ROOT_PATH
LARCOMBE_WEB_DIR=$INSTALL_DIR/app/web
ADMIN_ALLOWED_IPS=$ADMIN_ALLOWED_IPS
TRUSTED_PROXY_IPS=$TRUSTED_PROXY_IPS
LARCOMBE_ENV_FILE=$envdir/app.env"
    if (( DRY_RUN )); then
        plan "update non-secret origin/root/allowlist fields in existing env files; preserve all secrets/URLs and DB data"
        return 0
    fi
    update_env_non_secret "$envdir/app.env" "$public_updates"
    update_env_non_secret "$envdir/operator-owner.env" "$public_updates"
    update_env_non_secret "$envdir/operator-audit.env" "$public_updates"
    update_env_non_secret "$envdir/operator-audit.env" "BACKUP_LOCAL_DIR=$backup_dir"
    if (( ! NO_BACKUP )); then
        update_env_non_secret "$envdir/backup.env" "BACKUP_TIME_UTC=$BACKUP_TIME_UTC"
    fi
}

# ---------------------------------------------------------------------------
# Backup directory resolution for backup.env and larcombe-backup.service
# ---------------------------------------------------------------------------
validate_backup_dir_path() {
    local label="$1" path="$2"
    case "$path" in
        /?*) ;;
        *) die "$label must be an absolute path: $path" ;;
    esac
    case "$path" in
        *[!A-Za-z0-9._@+/-]*|*..*|*//*|*/.|*/..)
            die "$label contains unsupported characters or path segments: $path" ;;
    esac
}

validate_backup_dir_policy() {
    # The released backup unit sets ProtectHome=true and backup.sh forbids
    # /tmp, the web root and the repository; ReadWritePaths cannot usefully
    # override those. Fail early with a clear message instead of a unit that
    # starts and then cannot write.
    local label="$1" path="$2"
    case "$path" in
        /root|/root/*|/home|/home/*)
            die "$label must not be under /root or /home (the backup unit sets ProtectHome=true): $path" ;;
        /tmp|/tmp/*|/var/tmp|/var/tmp/*|/private/tmp|/private/tmp/*)
            die "$label must not be under /tmp (use a persistent root-disk directory): $path" ;;
        /var/www|/var/www/*)
            die "$label must not be under the web root /var/www: $path" ;;
    esac
}

resolve_backup_dirs() {
    # Effective dirs come from an existing backup.env (preserved on upgrade),
    # otherwise the installer defaults. backup.sh defaults an unset work dir to
    # ${BACKUP_LOCAL_DIR}/.work.
    local envdir="$INSTALL_DIR/env"
    local backup_env="$envdir/backup.env"
    BACKUP_LOCAL_DIR_EFFECTIVE="$(env_get "$backup_env" BACKUP_LOCAL_DIR)"
    BACKUP_WORK_DIR_EFFECTIVE="$(env_get "$backup_env" BACKUP_WORK_DIR)"
    [ -n "$BACKUP_LOCAL_DIR_EFFECTIVE" ] || BACKUP_LOCAL_DIR_EFFECTIVE="$INSTALL_DIR/backups"
    [ -n "$BACKUP_WORK_DIR_EFFECTIVE" ] || BACKUP_WORK_DIR_EFFECTIVE="$BACKUP_LOCAL_DIR_EFFECTIVE/.work"
    validate_backup_dir_path "BACKUP_LOCAL_DIR" "$BACKUP_LOCAL_DIR_EFFECTIVE"
    validate_backup_dir_path "BACKUP_WORK_DIR" "$BACKUP_WORK_DIR_EFFECTIVE"
}

ensure_backup_dirs() {
    # Create missing configured backup/work dirs for larcombe-backup and
    # validate existing ones match backup.sh's own 0700/owner/same-fs rules.
    resolve_backup_dirs
    (( DRY_RUN )) && return 0
    case "$CUSTODY_DIR" in
        "$BACKUP_LOCAL_DIR_EFFECTIVE"|"$BACKUP_LOCAL_DIR_EFFECTIVE"/*|"$BACKUP_WORK_DIR_EFFECTIVE"|"$BACKUP_WORK_DIR_EFFECTIVE"/*)
            die "CUSTODY_DIR must not be inside BACKUP_LOCAL_DIR or BACKUP_WORK_DIR: $CUSTODY_DIR" ;;
    esac
    validate_backup_dir_policy "BACKUP_LOCAL_DIR" "$BACKUP_LOCAL_DIR_EFFECTIVE"
    validate_backup_dir_policy "BACKUP_WORK_DIR" "$BACKUP_WORK_DIR_EFFECTIVE"
    local label path uid mode dev_local="" dev_work=""
    for label in BACKUP_LOCAL_DIR BACKUP_WORK_DIR; do
        if [ "$label" = "BACKUP_LOCAL_DIR" ]; then
            path="$BACKUP_LOCAL_DIR_EFFECTIVE"
        else
            path="$BACKUP_WORK_DIR_EFFECTIVE"
        fi
        if [ -e "$path" ] || [ -L "$path" ]; then
            [ -d "$path" ] && [ ! -L "$path" ] || die "$label is not a real directory: $path"
            uid="$(stat -c '%u' "$path")"
            [ "$uid" = "$(id -u larcombe-backup)" ] \
                || die "$label ($path) must be owned by larcombe-backup (uid $(id -u larcombe-backup)); found uid $uid. Fix ownership or choose a Larcombe-owned directory."
            mode="$(stat -c '%a' "$path")"
            [ $((8#$mode & 077)) -eq 0 ] \
                || die "$label ($path) must not be group/world accessible (expected 0700); found mode $mode. Run: chmod 0700 '$path'"
        else
            install -d -m 0700 -o larcombe-backup -g larcombe-backup "$path"
            log "created backup directory $path (0700 larcombe-backup)"
        fi
        if [ "$label" = "BACKUP_LOCAL_DIR" ]; then
            dev_local="$(stat -c '%d' "$path")"
        else
            dev_work="$(stat -c '%d' "$path")"
        fi
    done
    [ "$dev_local" = "$dev_work" ] \
        || die "BACKUP_WORK_DIR must be on the same filesystem as BACKUP_LOCAL_DIR (backup.sh requires it): $BACKUP_LOCAL_DIR_EFFECTIVE vs $BACKUP_WORK_DIR_EFFECTIVE"
}

# ---------------------------------------------------------------------------
# PostgreSQL, roles, migrations, audit, bootstrap, keys
# ---------------------------------------------------------------------------
db_python() {
    # Runs the embedded DB helper. Arguments are paths/names only, never secrets.
    python3 - "$INSTALL_DIR" "$DB_NAME" "$@" <<'PY'
import os, pathlib, subprocess, sys
from urllib.parse import unquote, urlsplit

install, db = sys.argv[1], sys.argv[2]
mode = sys.argv[3] if len(sys.argv) > 3 else "setup"
envdir = pathlib.Path(install) / "env"

def parse(path):
    vals = {}
    if not pathlib.Path(path).is_file():
        return vals
    for raw in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals

def url_parts(url):
    u = urlsplit(url)
    return unquote(u.username or ""), unquote(u.password or ""), u.path.lstrip("/")

app_env = parse(envdir / "app.env")
owner_url = app_env["LARCOMBE_ADMIN_DATABASE_URL"]
owner_user, owner_pw, owner_db = url_parts(owner_url)
assert owner_user == "larcombe" and owner_db == db, "owner URL mismatch"
app_url = app_env["LARCOMBE_DATABASE_URL"]
app_user, app_pw, app_db = url_parts(app_url)
assert app_user == "larcombe_app" and app_db == db, "app URL mismatch"

def sql_psql(sql, database="postgres"):
    return subprocess.run(
        ["sudo", "-u", "postgres", "--", "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", database],
        input=sql, text=True, check=True,
    )

def scalar(sql, database="postgres"):
    r = subprocess.run(
        ["sudo", "-u", "postgres", "--", "psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", sql],
        text=True, capture_output=True, check=True,
    )
    return r.stdout.strip()

def quote_literal(value):
    return "'" + value.replace("'", "''") + "'"

if mode == "precheck-fresh":
    roles = scalar("SELECT string_agg(rolname, ',') FROM pg_roles WHERE rolname IN ('larcombe','larcombe_app','larcombe_audit','larcombe_backup')")
    exists = scalar("SELECT count(*) FROM pg_database WHERE datname = " + quote_literal(db))
    problems = []
    if roles:
        problems.append("roles already exist: " + roles)
    if exists != "0":
        problems.append("database already exists: " + db)
    if problems:
        print("; ".join(problems), file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(0)

if mode == "ensure-db":
    role_exists = scalar("SELECT count(*) FROM pg_roles WHERE rolname = 'larcombe'")
    if role_exists == "0":
        sql_psql(
            "CREATE ROLE larcombe LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD "
            + quote_literal(owner_pw) + ";\n"
        )
        print("created owner role larcombe")
    db_exists = scalar("SELECT count(*) FROM pg_database WHERE datname = " + quote_literal(db))
    if db_exists == "0":
        sql_psql('CREATE DATABASE "' + db + '" OWNER larcombe;\n')
        print("created database " + db)
    print("database/owner role ready")
    raise SystemExit(0)

if mode == "setup-roles":
    audit_url = (parse(envdir / "operator-audit.env").get("LARCOMBE_ADMIN_DATABASE_URL")
                 or parse(envdir / "backup.env").get("LARCOMBE_ADMIN_DATABASE_URL", ""))
    audit_user, audit_pw, audit_db = url_parts(audit_url)
    assert audit_user == "larcombe_audit" and audit_db == db, "audit URL mismatch"
    pgline = (envdir / "backup.pgpass").read_text(encoding="utf-8").strip().splitlines()[0]
    parts = pgline.split(":")
    assert len(parts) >= 5 and parts[3] == "larcombe_backup", "backup.pgpass malformed"
    backup_pw = parts[4]
    env = dict(os.environ)
    env["LARCOMBE_APP_ROLE_PASSWORD"] = app_pw
    env["LARCOMBE_AUDIT_ROLE_PASSWORD"] = audit_pw
    env["LARCOMBE_BACKUP_ROLE_PASSWORD"] = backup_pw
    r = subprocess.run(
        ["sudo", "-u", "postgres",
         "--preserve-env=LARCOMBE_APP_ROLE_PASSWORD,LARCOMBE_AUDIT_ROLE_PASSWORD,LARCOMBE_BACKUP_ROLE_PASSWORD",
         "psql", "-d", db, "-v", "ON_ERROR_STOP=1", "-q", "-v", "dbname=" + db,
         "-f", str(pathlib.Path(install) / "app" / "scripts" / "setup_app_role.sql")],
        env=env, text=True, capture_output=True,
    )
    if r.returncode != 0:
        print(r.stdout[-1000:], file=sys.stderr)
        print(r.stderr[-1500:], file=sys.stderr)
        raise SystemExit(r.returncode)
    print("roles and grants applied via setup_app_role.sql")
    raise SystemExit(0)

raise SystemExit("unknown DB helper mode")
PY
}

setup_database_fresh() {
    if (( DRY_RUN )); then
        plan "check that PostgreSQL roles larcombe/larcombe_app/larcombe_audit/larcombe_backup and database '$DB_NAME' do not already exist (refuse on shared/existing clusters unless --upgrade); would create owner role larcombe and database '$DB_NAME' owned by larcombe; runtime/audit/backup roles and grants are applied via scripts/setup_app_role.sql after migrations create the tables"
        return 0
    fi
    if ! db_python precheck-fresh; then
        die "PostgreSQL already has a Larcombe role or database '$DB_NAME'; refusing fresh install. Use --upgrade for an existing Larcombe install, choose another DB_NAME, or clean up the partial objects manually."
    fi
    ensure_backup_dir
    printf 'version=%s\ninstalled_at=%s\ninstall_dir=%s\ndb_name=%s\ndomain=%s\n' \
        "0.1.0-internal" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$INSTALL_DIR" "$DB_NAME" "$DOMAIN" \
        > "$INSTALL_DIR/.larcombe-install"
    chmod 0600 "$INSTALL_DIR/.larcombe-install"
    db_python ensure-db
}

setup_database_upgrade() {
    if (( DRY_RUN )); then
        plan "reuse existing database '$DB_NAME'; ensure owner role/database exist if a previous install was partial; run migrations, then re-apply scripts/setup_app_role.sql with existing env-file credentials, audit init and keys init"
        return 0
    fi
    [ -f "$INSTALL_DIR/.larcombe-install" ] || {
        printf 'version=%s\ninstalled_at=%s\ninstall_dir=%s\ndb_name=%s\ndomain=%s\n' \
            "0.1.0-internal" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$INSTALL_DIR" "$DB_NAME" "$DOMAIN" \
            > "$INSTALL_DIR/.larcombe-install"
        chmod 0600 "$INSTALL_DIR/.larcombe-install"
    }
    db_python ensure-db
}

run_migrations() {
    if (( DRY_RUN )); then
        plan "run alembic upgrade head as larcombe (owner URL from operator-owner.env); expect 0006_g7_encryption"
        return 0
    fi
    log "running database migrations as owner"
    run_app_cmd larcombe-backup "$INSTALL_DIR/env/operator-owner.env" "$INSTALL_DIR/app" \
        "$INSTALL_DIR/venv/bin/alembic" -c alembic.ini upgrade head
    local current
    current="$(run_app_cmd larcombe-backup "$INSTALL_DIR/env/operator-owner.env" "$INSTALL_DIR/app" \
        "$INSTALL_DIR/venv/bin/alembic" -c alembic.ini current 2>/dev/null | head -n1 | awk '{print $1}')"
    [ "$current" = "0006_g7_encryption" ] || die "alembic current is '$current', expected 0006_g7_encryption"
    log "migrations at 0006_g7_encryption"
}

apply_roles() {
    # setup_app_role.sql grants on concrete tables, so it must run after the
    # migrations have created them. Migrations are role-guarded and are safe
    # before the runtime/audit/backup roles exist.
    if (( DRY_RUN )); then
        plan "run scripts/setup_app_role.sql as postgres superuser with the env-file role passwords: create/refresh larcombe_app, larcombe_audit (no pg_read_all_data) and larcombe_backup (pg_read_all_data) and apply least-privilege grants"
        return 0
    fi
    db_python setup-roles
}

run_audit_init() {
    if (( DRY_RUN )); then
        plan "run larcombe audit init --all via larcombe_audit URL and audit key ring; verify chains"
        return 0
    fi
    log "initializing audit chain"
    run_app_cmd larcombe-backup "$INSTALL_DIR/env/operator-audit.env" "$INSTALL_DIR/app" \
        "$INSTALL_DIR/venv/bin/larcombe" audit init --all
    run_app_cmd larcombe-backup "$INSTALL_DIR/env/operator-audit.env" "$INSTALL_DIR/app" \
        "$INSTALL_DIR/venv/bin/larcombe" audit verify --all --json >/dev/null
    log "audit chain verified"
}

bootstrap_owner() {
    if (( UPGRADE && ! FORCE_BOOTSTRAP )); then
        plan "upgrade: preserve existing users/owner; no new invite is issued (use --bootstrap only to recover a partial fresh install with no enrolled owner)"
        return 0
    fi
    if (( DRY_RUN )); then
        if (( UPGRADE )); then
            plan "upgrade with explicit --bootstrap: would run larcombe admin bootstrap for tenant '$ADMIN_TENANT_SLUG' and owner '$ADMIN_EMAIL' and print the one-time invite URL once (no secrets printed; fails if the owner already has passkey/TOTP)"
        else
            plan "would create first tenant '$ADMIN_TENANT_SLUG' and owner '$ADMIN_EMAIL' via larcombe admin bootstrap and print the one-time invite URL once (no secrets printed)"
        fi
        return 0
    fi
    local out
    if ! out="$(run_app_cmd larcombe-backup "$INSTALL_DIR/env/operator-owner.env" "$INSTALL_DIR/app" \
        "$INSTALL_DIR/venv/bin/larcombe" admin bootstrap --tenant "$ADMIN_TENANT_SLUG" \
        --email "$ADMIN_EMAIL" --role owner --display-name "$ADMIN_DISPLAY_NAME")"; then
        die "larcombe admin bootstrap failed; no invite was issued. If the owner already has passkey/TOTP, use normal --upgrade (no new invite is needed); otherwise check the error above and the tenant/email/slug."
    fi
    case "$out" in
        *"/invite/"*) INVITE_URL="$out"; BOOTSTRAP_RAN=1 ;;
        *) die "admin bootstrap did not return an invite URL" ;;
    esac
    if (( UPGRADE )); then
        log "explicit --bootstrap: tenant/owner bootstrap completed and one-time invite issued"
    else
        log "first tenant/owner created"
    fi
}

run_keys_init() {
    if (( DRY_RUN )); then
        plan "run larcombe keys init --all with the owner URL (provision tenant DEK)"
        return 0
    fi
    log "provisioning tenant DEKs"
    run_app_cmd larcombe-backup "$INSTALL_DIR/env/operator-owner.env" "$INSTALL_DIR/app" \
        "$INSTALL_DIR/venv/bin/larcombe" keys init --all
}

# ---------------------------------------------------------------------------
# Backup keyring/config
# ---------------------------------------------------------------------------
generate_backup_key() {
    # Generates a passphrase-protected backup key; private key/passphrase stay
    # root-only in CUSTODY_DIR, host keyring is public-only.
    if (( DRY_RUN )); then
        plan "generate RSA-4096 GPG backup keypair (passphrase-protected): public-only keyring at $INSTALL_DIR/gpg-backup, private key+passphrase in root-only $CUSTODY_DIR; fingerprint printed, secrets never printed"
        return 0
    fi
    need_cmd gpg
    local fpr tmpdir passfile pub asc
    # Custody is root-only 0700 on a dedicated root-disk path. If it already
    # exists, fail closed when ownership or mode are wrong; never chmod/chown
    # a pre-existing directory implicitly.
    validate_custody_dir_if_exists
    if [ ! -e "$CUSTODY_DIR" ] && [ ! -L "$CUSTODY_DIR" ]; then
        install -d -m 0700 -o root -g root "$CUSTODY_DIR"
    fi
    passfile="$CUSTODY_DIR/larcombe-backup-passphrase"
    if [ ! -s "$passfile" ]; then
        ( umask 077; openssl rand -base64 32 > "$passfile" )
        chmod 0600 "$passfile"
    fi
    tmpdir="$(mktemp -d /root/larcombe-gpg-keygen.XXXXXX)"
    chmod 0700 "$tmpdir"
    GNUPGHOME="$tmpdir" gpg --batch --pinentry-mode loopback --passphrase-file "$passfile" \
        --quick-generate-key "Larcombe Backup <larcombe-backup@${DOMAIN}>" rsa4096 sign never >/dev/null 2>&1 \
        || { rm -rf "$tmpdir"; die "GPG backup key generation failed"; }
    fpr="$(GNUPGHOME="$tmpdir" gpg --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
    [ -n "$fpr" ] || { rm -rf "$tmpdir"; die "could not read generated GPG fingerprint"; }
    GNUPGHOME="$tmpdir" gpg --batch --pinentry-mode loopback --passphrase-file "$passfile" \
        --quick-add-key "$fpr" rsa4096 encr never >/dev/null 2>&1 \
        || { rm -rf "$tmpdir"; die "GPG encryption subkey generation failed"; }
    pub="$tmpdir/public.asc"; asc="$tmpdir/private.asc"
    GNUPGHOME="$tmpdir" gpg --batch --armor --export "$fpr" > "$pub"
    GNUPGHOME="$tmpdir" gpg --batch --pinentry-mode loopback --passphrase-file "$passfile" \
        --armor --export-secret-keys "$fpr" > "$asc" 2>/dev/null \
        || { rm -rf "$tmpdir"; die "GPG private key export failed"; }
    chmod 0600 "$asc"
    mv -f "$asc" "$CUSTODY_DIR/larcombe-backup-private.asc"
    chmod 0600 "$CUSTODY_DIR/larcombe-backup-private.asc"
    cp -f "$pub" "$CUSTODY_DIR/larcombe-backup-public.asc"
    chmod 0600 "$CUSTODY_DIR/larcombe-backup-public.asc"
    install -d -m 0700 -o larcombe-backup -g larcombe-backup "$INSTALL_DIR/gpg-backup"
    # Import as root (the keygen temp dir is root-only), then hand the
    # public-only keyring to the backup account.
    GNUPGHOME="$INSTALL_DIR/gpg-backup" gpg --batch --import "$pub" >/dev/null 2>&1 \
        || { rm -rf "$tmpdir"; die "importing backup public key failed"; }
    chown -R larcombe-backup:larcombe-backup "$INSTALL_DIR/gpg-backup"
    rm -rf "$tmpdir"
    GPG_FINGERPRINT="$fpr"
    log "generated backup GPG key; fingerprint=$GPG_FINGERPRINT (private key/passphrase in root-only $CUSTODY_DIR; move to offline custody)"
}

validate_custody_dir_if_exists() {
    # Existing custody is never chmod/chown-ed implicitly: it must already be
    # a real root-owned 0700 directory, matching create-time requirements.
    if [ -e "$CUSTODY_DIR" ] || [ -L "$CUSTODY_DIR" ]; then
        [ -d "$CUSTODY_DIR" ] && [ ! -L "$CUSTODY_DIR" ] \
            || die "CUSTODY_DIR must be a real directory (not a symlink): $CUSTODY_DIR"
        [ "$(stat -c '%u' "$CUSTODY_DIR")" = "0" ] \
            || die "existing CUSTODY_DIR must be owned by root: $CUSTODY_DIR"
        [ "$(stat -c '%a' "$CUSTODY_DIR")" = "700" ] \
            || die "existing CUSTODY_DIR must be mode 0700 (found $(stat -c '%a' "$CUSTODY_DIR")): $CUSTODY_DIR"
    fi
}

ensure_backup_config() {
    (( NO_BACKUP )) && return 0
    local envdir="$INSTALL_DIR/env"
    local keyring="$INSTALL_DIR/gpg-backup"
    local backup_env="$envdir/backup.env"
    if [ -f "$backup_env" ]; then
        load_existing_backup_fingerprint
    fi
    if (( DRY_RUN )); then
        plan "ensure GPG backup keyring/fingerprint, 0600 backup.env (libpq/PGPASSFILE, audit URL for keyless anchor, local destination, retention 14, BACKUP_TIME_UTC=$BACKUP_TIME_UTC), restore-work dir; no audit/private key in backup job"
        if (( UPGRADE && ENABLE_BACKUP )); then
            plan "explicit --enable-backup: would generate a new backup GPG key/config if none exists (never rotates an existing valid key)"
        elif (( UPGRADE )) && [ ! -f "$backup_env" ] \
            && ! { [ -d "$keyring" ] && find "$keyring" -mindepth 1 -maxdepth 1 2>/dev/null | grep -q .; }; then
            warn "upgrade: no backup.env/keyring found; the real run requires --enable-backup (or ENABLE_BACKUP=true) to generate a new backup key/config, or --no-backup"
        fi
        return 0
    fi
    ensure_backup_dirs
    validate_custody_dir_if_exists
    if [ -n "$GPG_FINGERPRINT" ]; then
        run_as larcombe-backup env GNUPGHOME="$keyring" gpg --batch --with-colons --list-keys "$GPG_FINGERPRINT" 2>/dev/null \
            | grep -q '^pub:' \
            || die "backup public key $GPG_FINGERPRINT is missing from $keyring; restore the public keyring, or remove backup.env and re-run --upgrade --enable-backup to generate a new key (old encrypted backups need the old key), or use --no-backup"
    fi
    if [ -z "$GPG_FINGERPRINT" ]; then
        if [ -d "$keyring" ] && run_as larcombe-backup env GNUPGHOME="$keyring" gpg --batch --with-colons --list-keys 2>/dev/null | grep -q '^pub:'; then
            GPG_FINGERPRINT="$(run_as larcombe-backup env GNUPGHOME="$keyring" gpg --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
        else
            if (( UPGRADE )); then
                if (( ENABLE_BACKUP )); then
                    log "explicit --enable-backup: no existing backup key/config; generating a new backup key"
                else
                    die "backup keyring/fingerprint is missing on --upgrade; restore the GPG public keyring/backup.env, or pass --enable-backup to explicitly generate a new backup key/config (a new key cannot decrypt old backups), or re-run with --no-backup"
                fi
            else
                :
            fi
            generate_backup_key
        fi
    fi
    [ -n "$GPG_FINGERPRINT" ] || die "backup GPG fingerprint is empty"
    if [ ! -f "$backup_env" ]; then
        local audit_url tmp
        audit_url="$(env_get "$envdir/operator-audit.env" LARCOMBE_ADMIN_DATABASE_URL)"
        [ -n "$audit_url" ] || die "operator-audit.env has no audit URL for backup anchor capture"
        tmp="$(mktemp "${envdir}/.backup.env.XXXXXX")"; chmod 0600 "$tmp"
        cat > "$tmp" <<EOF
# Larcombe backup job environment (0600, larcombe-backup). No audit/private keys.
BACKUP_LOCAL_DIR=$INSTALL_DIR/backups
BACKUP_WORK_DIR=$INSTALL_DIR/backups/.work
RESTORE_WORK_DIR=$INSTALL_DIR/restore-work
PGHOST=127.0.0.1
PGPORT=5432
PGUSER=larcombe_backup
PGDATABASE=$DB_NAME
PGPASSFILE=$envdir/backup.pgpass
BACKUP_TIME_UTC=$BACKUP_TIME_UTC
BACKUP_RETENTION_COUNT=14
BACKUP_TYPE=full
BACKUP_ENCRYPTION=gpg
BACKUP_GPG_FINGERPRINT=$GPG_FINGERPRINT
GNUPGHOME=$keyring
BACKUP_MIN_FREE_MB=100
BACKUP_DESTINATION_TYPE=local
LARCOMBE_ADMIN_DATABASE_URL=$audit_url
LARCOMBE_BIN=$INSTALL_DIR/venv/bin/larcombe
EOF
        chown larcombe-backup:larcombe-backup "$tmp"; mv -f "$tmp" "$backup_env"
    fi
    run_as larcombe-backup env GNUPGHOME="$keyring" gpg --batch --with-colons --list-secret-keys 2>/dev/null | grep -q '^sec:' \
        && warn "backup keyring $keyring contains a secret key; it should be public-only"
    log "backup configuration ready (fingerprint $GPG_FINGERPRINT)"
}

# ---------------------------------------------------------------------------
# systemd units
# ---------------------------------------------------------------------------
render_unit_file() {
    # $1 = repo unit path, $2 = output path (stdout if omitted)
    local src="$1" out="${2:-}"
    [ -f "$src" ] || die "unit template missing: $src"
    local rw_override=""
    if [ "$(basename "$src")" = "larcombe-backup.service" ]; then
        # ProtectSystem=strict means the backup unit may write only the
        # configured backup/work directories. Preserve custom values from an
        # existing backup.env on upgrade instead of hard-coding INSTALL_DIR/backups.
        resolve_backup_dirs
        rw_override="$BACKUP_LOCAL_DIR_EFFECTIVE $BACKUP_WORK_DIR_EFFECTIVE"
    fi
    if [ -n "$out" ]; then
        if [ -n "$rw_override" ]; then
            sed -e "s#/opt/larcombe#$INSTALL_DIR#g" \
                -e "s#--port 8000#--port $APP_PORT#g" \
                -e "s#^ReadWritePaths=.*#ReadWritePaths=$rw_override#" "$src" > "$out"
        else
            sed -e "s#/opt/larcombe#$INSTALL_DIR#g" \
                -e "s#--port 8000#--port $APP_PORT#g" "$src" > "$out"
        fi
    else
        if [ -n "$rw_override" ]; then
            sed -e "s#/opt/larcombe#$INSTALL_DIR#g" \
                -e "s#--port 8000#--port $APP_PORT#g" \
                -e "s#^ReadWritePaths=.*#ReadWritePaths=$rw_override#" "$src"
        else
            sed -e "s#/opt/larcombe#$INSTALL_DIR#g" \
                -e "s#--port 8000#--port $APP_PORT#g" "$src"
        fi
    fi
}

install_unit_atomic() {
    local src="$1" name="$2" dest="$SERVICE_UNITS_DIR/$name"
    backup_existing "$dest" "systemd/$name"
    if (( DRY_RUN )); then
        plan "install systemd unit $dest (adapted to $INSTALL_DIR and port $APP_PORT)"
        return 0
    fi
    local tmp
    tmp="$(mktemp "/etc/systemd/system/.${name}.XXXXXX")"
    chmod 0644 "$tmp"
    render_unit_file "$src" "$tmp"
    mv -f "$tmp" "$dest"
}

install_units() {
    if (( DRY_RUN )); then
        if (( ! NO_BACKUP )); then
            resolve_backup_dirs
            plan "back up existing Larcombe units if present; install/adapt $SERVICE_UNITS_DIR/larcombe-web.service, larcombe-dispatch.service/.timer and larcombe-backup.service/.timer (backup ReadWritePaths=$BACKUP_LOCAL_DIR_EFFECTIVE $BACKUP_WORK_DIR_EFFECTIVE); systemctl daemon-reload; enable/start web + dispatch timer, backup timer; run first backup service"
        else
            plan "back up existing Larcombe units if present; install/adapt $SERVICE_UNITS_DIR/larcombe-web.service, larcombe-dispatch.service/.timer (backup units skipped by --no-backup); systemctl daemon-reload; enable/start web + dispatch timer"
        fi
        return 0
    fi
    local d="$SRC_DIR/deploy"
    install_unit_atomic "$d/larcombe-web.service" "larcombe-web.service"
    install_unit_atomic "$d/larcombe-dispatch.service" "larcombe-dispatch.service"
    install_unit_atomic "$d/larcombe-dispatch.timer" "larcombe-dispatch.timer"
    if (( ! NO_BACKUP )); then
        install_unit_atomic "$d/larcombe-backup.service" "larcombe-backup.service"
        install_unit_atomic "$d/larcombe-backup.timer" "larcombe-backup.timer"
        local dropin_dir="$SERVICE_UNITS_DIR/larcombe-backup.timer.d"
        local dropin="$dropin_dir/10-time.conf"
        if [ "$BACKUP_TIME_UTC" != "02:15" ]; then
            ensure_backup_dir
            backup_existing "$dropin" "systemd/larcombe-backup.timer.d/10-time.conf"
            install -d -m 0755 "$dropin_dir"
            local tmp
            tmp="$(mktemp "/etc/systemd/system/.larcombe-backup-timer.XXXXXX")"
            cat > "$tmp" <<EOF
[Timer]
OnCalendar=
OnCalendar=*-*-* ${BACKUP_TIME_UTC}:00 UTC
EOF
            chmod 0644 "$tmp"; mv -f "$tmp" "$dropin"
        elif [ -e "$dropin" ]; then
            ensure_backup_dir
            backup_existing "$dropin" "systemd/larcombe-backup.timer.d/10-time.conf"
            rm -f "$dropin"
        fi
    fi
    systemctl daemon-reload
    log "systemd units installed and daemon-reload done"
}

start_services() {
    if (( DRY_RUN )); then
        plan "enable/start larcombe-web.service and larcombe-dispatch.timer; if backup enabled enable larcombe-backup.timer and run the first larcombe-backup.service backup"
        return 0
    fi
    systemctl enable larcombe-web.service >/dev/null
    systemctl enable larcombe-dispatch.timer >/dev/null
    if (( UPGRADE )) && systemctl is-active --quiet larcombe-web.service; then
        systemctl restart larcombe-web.service
    else
        systemctl start larcombe-web.service
    fi
    sleep 1
    systemctl is-active --quiet larcombe-web.service \
        || die "larcombe-web.service failed to start (check: journalctl -u larcombe-web)"
    if (( UPGRADE )) && systemctl is-active --quiet larcombe-dispatch.timer; then
        systemctl restart larcombe-dispatch.timer
    else
        systemctl start larcombe-dispatch.timer
    fi
    systemctl is-active --quiet larcombe-dispatch.timer \
        || die "larcombe-dispatch.timer failed to start"
    log "larcombe-web and larcombe-dispatch.timer active"
    if (( ! NO_BACKUP )); then
        systemctl enable larcombe-backup.timer >/dev/null
        if (( UPGRADE )) && systemctl is-active --quiet larcombe-backup.timer; then
            systemctl restart larcombe-backup.timer
        else
            systemctl start larcombe-backup.timer
        fi
        systemctl is-active --quiet larcombe-backup.timer \
            || die "larcombe-backup.timer failed to start"
        log "running first encrypted backup (larcombe-backup.service)"
        systemctl start larcombe-backup.service || true
        if [ "$(systemctl show larcombe-backup.service -p Result --value 2>/dev/null)" != "success" ]; then
            warn "first backup service did not succeed; check: journalctl -u larcombe-backup"
            BACKUP_FAILED=1
        else
            log "first encrypted backup completed"
        fi
    fi
}

stop_upgrade_services() {
    # Stop old writers for the migration/role/audit window on upgrade. Fresh
    # installs have not started services yet. start_services restarts them.
    (( UPGRADE )) || return 0
    if (( DRY_RUN )); then
        plan "stop larcombe-web, larcombe-dispatch.timer (plus any running dispatch service) and (when backups enabled) larcombe-backup.timer/service for the migration window; start/restart them after migrations/roles/audit/keys"
        return 0
    fi
    log "stopping old writers for the migration window"
    if systemctl is-active --quiet larcombe-dispatch.timer; then
        systemctl stop larcombe-dispatch.timer
    fi
    systemctl stop larcombe-dispatch.service 2>/dev/null || true
    if systemctl is-active --quiet larcombe-web.service; then
        systemctl stop larcombe-web.service
    fi
    if (( ! NO_BACKUP )); then
        if systemctl is-active --quiet larcombe-backup.timer; then
            systemctl stop larcombe-backup.timer
        fi
        systemctl stop larcombe-backup.service 2>/dev/null || true
    fi
}

# ---------------------------------------------------------------------------
# nginx
# ---------------------------------------------------------------------------
render_nginx_snippet() {
    # Emits the Larcombe-only snippet for ROOT_PATH/APP_PORT/SCHEME and CIDRs.
    ROOT_PATH="$ROOT_PATH" APP_PORT="$APP_PORT" SCHEME="$SCHEME" \
    ADMIN_CIDRS="$ADMIN_CIDRS_NORM" WORKER_CIDRS="$WORKER_CIDRS_NORM" \
    python3 - "$SRC_DIR/deploy/nginx/larcombe-staging.conf.example" <<'PY'
import os, sys
text = open(sys.argv[1], encoding="utf-8").read()
root = os.environ["ROOT_PATH"]
port = os.environ["APP_PORT"]
scheme = os.environ["SCHEME"]
admin = [x.strip() for x in os.environ.get("ADMIN_CIDRS", "").split(",") if x.strip()]
worker = [x.strip() for x in os.environ.get("WORKER_CIDRS", "").split(",") if x.strip()]
# The maintenance URL/alias are installer-managed fixed paths under /var/www,
# not the public ROOT_PATH prefix. Protect them from the global /larcombe ->
# ROOT_PATH substitution so a custom root still points at the file that
# nginx_install actually creates and backs up.
text = text.replace("/larcombe-maintenance.html", "@@LARCOMBE_MAINT_URL@@")
text = text.replace("<WEBROOT>/larcombe/maintenance.html", "@@LARCOMBE_MAINT_FILE@@")
text = text.replace("/larcombe", root)
text = text.replace("larcombe-staging.conf", "larcombe.conf")
text = text.replace("<WEBROOT>", "/var/www")
text = text.replace("@@LARCOMBE_MAINT_URL@@", "/larcombe-maintenance.html")
text = text.replace("@@LARCOMBE_MAINT_FILE@@", "/var/www/larcombe/maintenance.html")
text = text.replace("127.0.0.1:8000", f"127.0.0.1:{port}")
text = text.replace("X-Forwarded-Proto https;", f"X-Forwarded-Proto {scheme};")
text = text.replace("return 301 https://$host" + root + "/;", f"return 301 {scheme}://$host{root}/;")
admin_block = "    # allow <ADMIN_IPV4_OR_CIDR>;\n    # allow <ADMIN_IPV6_OR_CIDR>;"
worker_block = "    # allow <WORKER_EGRESS_IPV4_OR_CIDR>;\n    # allow <WORKER_EGRESS_IPV6_OR_CIDR>;"
admin_lines = "".join(f"    allow {cidr};\n" for cidr in admin).rstrip("\n")
worker_lines = "".join(f"    allow {cidr};\n" for cidr in worker).rstrip("\n")
text = text.replace(admin_block, admin_lines)
text = text.replace(worker_block, worker_lines)
for marker in ("<ADMIN_", "<WORKER_", "<WEBROOT>", "<ADMIN_IPV4_OR_CIDR>", "<WORKER_EGRESS_IPV4_OR_CIDR>"):
    if marker in text:
        print(f"unreplaced nginx placeholder {marker}", file=sys.stderr)
        raise SystemExit(1)
print(text, end="")
PY
}

render_nginx_site() {
    # Emits the Larcombe site config (TLS: 80 redirect + 443; no-TLS: 80 only).
    if (( NO_TLS )); then
        cat <<EOF
# Managed by Larcombe scripts/install.sh (HTTP-only mode).
# For a public domain, terminate TLS at an external proxy or obtain a
# certificate and re-run install.sh --upgrade with --tls-cert/--tls-key.
# This file is standalone; it does not modify nginx.conf or other sites.
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    include /etc/nginx/snippets/larcombe.conf;
}
EOF
    else
        cat <<EOF
# Managed by Larcombe scripts/install.sh (TLS).
# Certificate paths are host-local; configure renewal (e.g. certbot) and
# reload nginx after renewal. This standalone site does not modify nginx.conf
# or other sites. If the host is behind Cloudflare/CDN, configure real-IP
# handling in the host's nginx configuration (not in the public snippet).
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    return 301 https://\$host\$request_uri;
}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $DOMAIN;
    ssl_certificate "$TLS_CERT";
    ssl_certificate_key "$TLS_KEY";
    ssl_protocols TLSv1.2 TLSv1.3;
    include /etc/nginx/snippets/larcombe.conf;
}
EOF
    fi
}

nginx_conflicts() {
    local domain_re files f
    [ -d /etc/nginx ] || return 0
    domain_re="(^|[^A-Za-z0-9.-])${DOMAIN}([^A-Za-z0-9.-]|\$)"
    files="$(grep -RIlE --exclude-dir=backups --exclude='*.bak*' "$domain_re" \
        /etc/nginx/nginx.conf /etc/nginx/sites-available /etc/nginx/sites-enabled \
        /etc/nginx/conf.d /etc/nginx/snippets 2>/dev/null || true)"
    local conflict=0
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        case "$f" in
            /etc/nginx/sites-available/larcombe.conf|/etc/nginx/sites-enabled/larcombe.conf|/etc/nginx/conf.d/larcombe-site.conf|/etc/nginx/snippets/larcombe.conf|/etc/nginx/conf.d/larcombe-limits.conf)
                continue ;;
        esac
        warn "existing nginx configuration references $DOMAIN: $f"
        conflict=1
    done <<<"$files"
    if (( conflict )); then
        die "refusing to add a second nginx server for $DOMAIN; integrate the Larcombe locations manually (see docs/runbook.md) or use a different hostname"
    fi
}

nginx_install() {
    if (( NO_NGINX )); then
        plan "skip nginx installation/configuration (--no-nginx); configure your own reverse proxy to $INSTALL_DIR/venv/bin/uvicorn on 127.0.0.1:$APP_PORT with the generated Larcombe snippet/rules"
        return 0
    fi
    local snippet="/etc/nginx/snippets/larcombe.conf"
    local limits="/etc/nginx/conf.d/larcombe-limits.conf"
    local site_avail="/etc/nginx/sites-available/larcombe.conf"
    local site_enabled="/etc/nginx/sites-enabled/larcombe.conf"
    local site_confd="/etc/nginx/conf.d/larcombe-site.conf"
    local use_sites=0
    if [ -f /etc/nginx/nginx.conf ] && grep -Eq 'include[[:space:]]+.*sites-enabled' /etc/nginx/nginx.conf; then
        use_sites=1
    fi
    if (( DRY_RUN )); then
        if (( use_sites )); then
            plan "back up existing Larcombe nginx files; write $snippet, $limits, $site_avail (+ $site_enabled symlink) and /var/www/larcombe/maintenance.html; run nginx -t; reload (or start) nginx"
        else
            plan "back up existing Larcombe nginx files; write $snippet, $limits, $site_confd and /var/www/larcombe/maintenance.html; run nginx -t; reload (or start) nginx"
        fi
        return 0
    fi
    need_cmd nginx
    nginx -t >/dev/null 2>&1 || die "existing nginx configuration is invalid; fix it before running the Larcombe installer"
    nginx_conflicts
    ensure_backup_dir
    backup_existing "$snippet" "nginx/snippets/larcombe.conf"
    backup_existing "$limits" "nginx/conf.d/larcombe-limits.conf"
    backup_existing "$site_avail" "nginx/sites-available/larcombe.conf"
    backup_existing "$site_confd" "nginx/conf.d/larcombe-site.conf"
    backup_existing "$site_enabled" "nginx/sites-enabled/larcombe.conf"
    local maintenance="/var/www/larcombe/maintenance.html"
    backup_existing "$maintenance" "www/larcombe/maintenance.html"

    # Track which files existed BEFORE any write (including the maintenance
    # page, symlink and site) so a failed nginx -t, reload or start can restore
    # the previous state, including deleting files that did not exist before.
    local -a rollback_paths=("$snippet" "$limits" "$site_avail" "$site_confd" "$site_enabled" "$maintenance")
    local -a rollback_rel=(
        "nginx/snippets/larcombe.conf"
        "nginx/conf.d/larcombe-limits.conf"
        "nginx/sites-available/larcombe.conf"
        "nginx/conf.d/larcombe-site.conf"
        "nginx/sites-enabled/larcombe.conf"
        "www/larcombe/maintenance.html"
    )
    local -a existed=()
    local p idx
    for idx in "${!rollback_paths[@]}"; do
        p="${rollback_paths[$idx]}"
        if [ -e "$p" ] || [ -L "$p" ]; then existed[$idx]=1; else existed[$idx]=0; fi
    done

    rollback_nginx_files() {
        # Nested helper sees the caller's local rollback arrays/existed/BACKUP_DIR.
        local i path rel
        for i in "${!rollback_paths[@]}"; do
            path="${rollback_paths[$i]}"; rel="${rollback_rel[$i]}"
            if [ "${existed[$i]}" = "1" ]; then
                if [ -e "$BACKUP_DIR/$rel" ] || [ -L "$BACKUP_DIR/$rel" ]; then
                    cp -a "$BACKUP_DIR/$rel" "$path"
                fi
            else
                rm -f "$path"
            fi
        done
        nginx -t >/dev/null 2>&1 || true
        if systemctl is-active --quiet nginx; then
            systemctl reload nginx >/dev/null 2>&1 || true
        fi
    }

    install -d -m 0755 -o root -g root /var/www/larcombe
    local tmp
    tmp="$(mktemp)"; chmod 0644 "$tmp"
    cat > "$tmp" <<'EOF'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Larcombe is temporarily unavailable</title></head>
<body><h1>Larcombe is temporarily unavailable</h1><p>Please try again shortly.</p></body></html>
EOF
    install -m 0644 -o root -g root "$tmp" "$maintenance"
    rm -f "$tmp"

    tmp="$(mktemp)"; render_nginx_snippet > "$tmp"; install -m 0644 -o root -g root "$tmp" "$snippet"; rm -f "$tmp"
    tmp="$(mktemp)"; cp "$SRC_DIR/deploy/nginx/larcombe-limits.conf.example" "$tmp"; install -m 0644 -o root -g root "$tmp" "$limits"; rm -f "$tmp"
    tmp="$(mktemp)"; render_nginx_site > "$tmp"
    install -d -m 0755 -o root -g root /etc/nginx/snippets /etc/nginx/conf.d
    if (( use_sites )); then
        install -d -m 0755 -o root -g root /etc/nginx/sites-available /etc/nginx/sites-enabled
        install -m 0644 -o root -g root "$tmp" "$site_avail"
        ln -sfn "$site_avail" "$site_enabled"
    else
        install -m 0644 -o root -g root "$tmp" "$site_confd"
    fi
    rm -f "$tmp"
    if ! nginx -t; then
        warn "nginx -t failed; restoring previous Larcombe nginx files"
        rollback_nginx_files
        die "nginx configuration test failed; previous Larcombe nginx files restored (backup: $BACKUP_DIR)"
    fi
    if systemctl is-active --quiet nginx; then
        if ! systemctl reload nginx; then
            warn "nginx reload failed; restoring previous Larcombe nginx files"
            rollback_nginx_files
            die "nginx reload failed; previous Larcombe nginx files restored (backup: $BACKUP_DIR)"
        fi
    else
        if ! systemctl enable --now nginx; then
            warn "nginx start failed; restoring previous Larcombe nginx files"
            rollback_nginx_files
            die "nginx start failed; previous Larcombe nginx files restored (backup: $BACKUP_DIR)"
        fi
    fi
    if ! systemctl is-active --quiet nginx; then
        warn "nginx is not active after reload/start; restoring previous Larcombe nginx files"
        rollback_nginx_files
        die "nginx failed to reload/start; previous Larcombe nginx files restored (backup: $BACKUP_DIR)"
    fi
    log "nginx Larcombe site installed and reloaded (domain $DOMAIN, root $ROOT_PATH, app port $APP_PORT, scheme $SCHEME)"
}

# ---------------------------------------------------------------------------
# Doctor and final report
# ---------------------------------------------------------------------------
run_doctor_report() {
    if (( DRY_RUN )); then
        plan "run larcombe doctor --json non-strict with operator-audit.env and print the summary (expected warnings: backup not decrypt-tested without restore keyring; TLS expiry <45 days; --no-tls/DNS may fail http; --no-backup shows backup/timer missing)"
        return 0
    fi
    local out rc=0 errfile
    if [ -n "$INSTALL_TMPDIR" ]; then
        errfile="$INSTALL_TMPDIR/doctor.err"
    else
        errfile="$(mktemp /tmp/larcombe-doctor.XXXXXX)"
    fi
    : > "$errfile"
    chmod 0600 "$errfile"
    out="$(run_app_cmd larcombe-backup "$INSTALL_DIR/env/operator-audit.env" "$INSTALL_DIR/app" \
        "$INSTALL_DIR/venv/bin/larcombe" doctor --json 2>"$errfile")" || rc=$?
    if [ -n "$out" ]; then
        DOCTOR_JSON="$out" python3 - <<'PY'
import json, os
try:
    d = json.loads(os.environ["DOCTOR_JSON"])
except Exception:
    print("doctor report could not be parsed; raw output omitted")
    raise SystemExit(0)
print(f"doctor: ok={d.get('ok')} failures={d.get('failures')} warnings={d.get('warnings')}")
for c in d.get("checks", []):
    print(f"  [{c.get('status')}] {c.get('name')}: {c.get('detail')}")
PY
    else
        warn "doctor produced no JSON report; inspect $errfile"
    fi
    if [ -s "$errfile" ]; then
        sed -n '1,5p' "$errfile" >&2 || true
    fi
    rm -f "$errfile"
    return 0
}

print_next_steps() {
    local mode="fresh install"
    (( UPGRADE )) && mode="upgrade"
    cat <<EOF

================================================================================
Larcombe installer complete ($mode)
================================================================================
Install dir:        $INSTALL_DIR
Public URL:         $ORIGIN$ROOT_PATH/
App listener:       127.0.0.1:$APP_PORT (loopback only)
Database:           $DB_NAME (owner role larcombe; runtime larcombe_app)
Admin allowlist:    $ADMIN_ALLOWED_IPS
Worker allowlist:   ${WORKER_CIDRS_NORM:-<none>}
TLS mode:           $([ "$NO_TLS" = 1 ] && echo "HTTP-only site (origin $ORIGIN; see TLS next step)" || echo "TLS cert $TLS_CERT")
Nginx:              $([ "$NO_NGINX" = 1 ] && echo "skipped (--no-nginx; configure your reverse proxy)" || echo "Larcombe site/snippet/limits installed")
Backup:             $([ "$NO_BACKUP" = 1 ] && echo "skipped (--no-backup)" || echo "GPG backup enabled; timer active; keyring $INSTALL_DIR/gpg-backup")
EOF
    if (( ! NO_BACKUP )); then
        cat <<EOF
Backup GPG fingerprint: $GPG_FINGERPRINT
Backup custody dir:     $CUSTODY_DIR (root-only; move private key+passphrase offline)
Backup env:             $INSTALL_DIR/env/backup.env (no audit/private keys)
EOF
    fi
    cat <<EOF
Operator env files:     $INSTALL_DIR/env/operator-owner.env (owner/keys/migrations)
                        $INSTALL_DIR/env/operator-audit.env (audit/doctor)
Backups of replaced files (if any): ${BACKUP_DIR:-<none>}
EOF
    if [ -n "$INVITE_URL" ]; then
        cat <<EOF

ONE-TIME OWNER INVITE URL (copy it now; it is shown once and is not stored in any env file):
$INVITE_URL
EOF
    elif (( UPGRADE )); then
        echo "Existing users/owner were preserved; no new invite was issued."
    fi
    cat <<EOF

Next steps:
1. DNS: point $DOMAIN at this host (A/AAAA) before relying on the public URL.
2. TLS: if this was an HTTP-only/--no-tls install, obtain a certificate with
   your preferred certbot method (DNS-01 is safest on shared hosts; standalone
   requires port 80 free) and re-run:
     sudo bash scripts/install.sh --upgrade --config <your-config> \\
       --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem
   Ensure certificate renewal reloads nginx. If an external TLS terminator
   fronts this host, keep origin HTTPS and forward to this nginx HTTP port.
3. Firewall/CDN: open only 80/443 at the host firewall as required; do not
   expose the app port ($APP_PORT), PostgreSQL (5432) or backup ports. Set
   real-IP handling in nginx if a CDN proxies the host.
4. Admin/worker access: update ADMIN_CIDRS/WORKER_CIDRS in your config and
   re-run --upgrade if your addresses change. Keep admin CIDRs narrow.
5. First sign-in: open the invite URL, create a passkey + TOTP, save recovery
   codes offline. Then configure worker tokens, Sender App, policies and lists
   in the portal (see docs/tenant-guide.md).
6. Key custody: move the root-only backup private key and passphrase off the
   host into separate offline custody; never place them in the backup job or
   repository. Keep master/blind/audit keys backed up separately.
7. Backups/restore: verify a restore drill (docs/runbook.md §8). For strict
   doctor backup decrypt-testing, create a separate operator restore keyring
   from custody (not the daily backup keyring). Configure a remote off-host
   backup destination before production if required.
8. Run doctor again after DNS/TLS/cert renewal and review warnings:
     sudo -u larcombe-backup bash -c 'set -a; . $INSTALL_DIR/env/operator-audit.env; set +a; $INSTALL_DIR/venv/bin/larcombe doctor --json'
   Non-strict doctor is expected to warn when no restore keyring is configured
   (backup not decrypt-tested), when the certificate has <45 days left, or
   when DNS/TLS is not live yet. With --no-backup, doctor reports the missing
   backup/timer; with --no-nginx, configure/verify your reverse proxy manually.
9. Read docs/install.md, docs/runbook.md and docs/deployment-notes.md for
   TLS/certbot, firewall, backup/restore, upgrades, rollback and security.

Rollback/uninstall (manual, review before running):
- For a failed upgrade, stop larcombe-web and the timers, then restore the
  previous files from ${BACKUP_DIR:-/var/backups/larcombe-install/<timestamp>}
  (and re-run nginx -t / systemctl daemon-reload). Database migrations are
  forward-only; restore the verified pre-upgrade encrypted backup with matching
  code/keys if needed (docs/runbook.md §12).
- To remove the service: stop/disable larcombe-web, larcombe-dispatch.timer,
  larcombe-backup.timer (and backup.service); remove only the Larcombe nginx
  site/snippet/limits files if you installed them and reload nginx; drop the
  database/roles only if you intentionally accept data loss; remove
  $INSTALL_DIR only after securing keys, custody files and backups. Never
  delete keys or backups without custody/retention sign-off.
EOF
    if (( ! NO_NGINX && NO_TLS )); then
        cat <<EOF
NOTE: this install is HTTP-only; a public-domain portal is not usable over
plain HTTP (the app origin is $ORIGIN). Complete the TLS step above (or put a
TLS terminator in front) before inviting users.
EOF
    fi
    if (( ! NO_BACKUP )); then
        cat <<EOF
NOTE: backup private key/passphrase custody, restore drill and off-host copies
are next steps; the daily backup keyring contains the public key only. Do not
claim production readiness from installation alone.
EOF
    fi
    cat <<EOF

Honest limit: this installer's dry-run/static paths have been tested by the
project; a full install must be run and verified on a fresh Ubuntu 24.04 host
(including TLS, DNS, login, first send in a test setup and restore drill)
before production use.
EOF
}

# ---------------------------------------------------------------------------
# Dry-run plan
# ---------------------------------------------------------------------------
dry_run_plan() {
    cat <<EOF
[dry-run] Larcombe self-hosted installer plan (no changes will be made)
[dry-run] source: $SRC_DIR
[dry-run] install dir: $INSTALL_DIR
[dry-run] domain/origin: $DOMAIN -> $ORIGIN$ROOT_PATH/
[dry-run] app listener: 127.0.0.1:$APP_PORT
[dry-run] database: $DB_NAME
[dry-run] admin allowlist: $ADMIN_ALLOWED_IPS
[dry-run] worker allowlist: ${WORKER_CIDRS_NORM:-<none>}
[dry-run] TLS: $([ "$NO_TLS" = 1 ] && echo "disabled (HTTP-only site; origin $ORIGIN)" || echo "cert=$TLS_CERT key=$TLS_KEY")
[dry-run] nginx: $([ "$NO_NGINX" = 1 ] && echo "skipped" || echo "Larcombe-only site/snippet/limits; backup existing Larcombe files; nginx -t; reload/start")
[dry-run] backup: $([ "$NO_BACKUP" = 1 ] && echo "skipped" || echo "GPG backup enabled (time $BACKUP_TIME_UTC UTC), public-only keyring, root-only custody; backup timers")
[dry-run] mode: $([ "$UPGRADE" = 1 ] && echo "upgrade (preserve existing secrets/DB/keys)" || echo "fresh install (refuse if existing install detected)")
[dry-run] first owner: tenant=$ADMIN_TENANT_SLUG email=${ADMIN_EMAIL:-<existing/none>} display=$ADMIN_DISPLAY_NAME; one-time invite URL printed once (not generated in dry-run)
EOF
    check_prerequisites
    ensure_users
    ensure_dirs
    ensure_uv
    copy_application
    if (( ! UPGRADE )); then
        generate_and_write_envs_fresh
        setup_database_fresh
    else
        update_operator_environments
        setup_database_upgrade
    fi
    stop_upgrade_services
    run_migrations
    apply_roles
    run_audit_init
    bootstrap_owner
    run_keys_init
    ensure_backup_config
    install_units
    start_services
    nginx_install
    run_doctor_report
    cat <<EOF
[dry-run] no files, users, roles, databases, services or nginx config were changed.
[dry-run] A full install must be tested on a fresh Ubuntu 24.04 host before production use; see docs/install.md.
EOF
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    local orig_args=("$@")
    local i
    # First pass: config path, install dir, mode flags (needed before prefilling
    # upgrade defaults and loading config).
    for ((i=0; i<${#orig_args[@]}; i++)); do
        case "${orig_args[$i]}" in
            --config)
                [ $((i+1)) -lt ${#orig_args[@]} ] || die "--config requires a file"
                CONFIG_FILE="${orig_args[$((i+1))]}"; i=$((i+1)) ;;
            --config=*) CONFIG_FILE="${orig_args[$i]#*=}" ;;
            --install-dir)
                [ $((i+1)) -lt ${#orig_args[@]} ] || die "--install-dir requires a directory"
                INSTALL_DIR="${orig_args[$((i+1))]}"; i=$((i+1)) ;;
            --install-dir=*) INSTALL_DIR="${orig_args[$i]#*=}" ;;
            --upgrade) UPGRADE=1 ;;
            --dry-run) DRY_RUN=1 ;;
            --non-interactive) NON_INTERACTIVE=1 ;;
            -h|--help) usage; exit 0 ;;
        esac
    done
    if (( UPGRADE )); then
        load_existing_defaults
    fi
    [ -n "$CONFIG_FILE" ] && load_config_file "$CONFIG_FILE"
    parse_cli ${orig_args[@]+"${orig_args[@]}"}
    if (( UPGRADE )); then
        [ "$INSTALL_DIR" = "$LOADED_INSTALL_DIR" ] \
            || die "--upgrade must use the existing INSTALL_DIR ($LOADED_INSTALL_DIR); pass --install-dir on the command line (not only in the config file)"
        if [ -n "$EXISTING_DB_NAME" ] && [ "$DB_NAME" != "$EXISTING_DB_NAME" ]; then
            die "--upgrade cannot rename the database (existing: $EXISTING_DB_NAME, requested: $DB_NAME)"
        fi
    fi
    prompt_for_missing
    validate_source
    validate_config
    check_os_and_root
    check_existing_install
    if (( DRY_RUN )); then
        dry_run_plan
        return 0
    fi
    INSTALL_TMPDIR="$(mktemp -d /tmp/larcombe-install.XXXXXX)"
    chmod 0700 "$INSTALL_TMPDIR"
    trap cleanup_install_tmp EXIT
    log "starting Larcombe $([ "$UPGRADE" = 1 ] && echo "upgrade" || echo "install") into $INSTALL_DIR"
    check_prerequisites
    ensure_users
    ensure_dirs
    ensure_uv
    ensure_backup_dir
    if (( UPGRADE )); then
        backup_existing "$INSTALL_DIR/env/app.env" "env/app.env"
        backup_existing "$INSTALL_DIR/env/operator-owner.env" "env/operator-owner.env"
        backup_existing "$INSTALL_DIR/env/operator-audit.env" "env/operator-audit.env"
        backup_existing "$INSTALL_DIR/env/backup.env" "env/backup.env"
        backup_existing "$INSTALL_DIR/env/backup.pgpass" "env/backup.pgpass"
    fi
    copy_application
    if (( UPGRADE )); then
        update_operator_environments
        setup_database_upgrade
        stop_upgrade_services
    else
        generate_and_write_envs_fresh
        setup_database_fresh
    fi
    run_migrations
    apply_roles
    run_audit_init
    bootstrap_owner
    run_keys_init
    ensure_backup_config
    install_units
    nginx_install
    start_services
    run_doctor_report
    print_next_steps
    if (( BACKUP_FAILED )); then
        warn "first backup failed; review doctor/backup journal before relying on backups"
        return 1
    fi
    return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
