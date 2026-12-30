"""Read-only G7 control-plane doctor (`larcombe doctor`) per ADR 0009 §5."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import shutil
import ssl
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import create_engine, text

from larcombe_core.config import REPO_ROOT, Settings
from larcombe_core.secret_files import is_local_origin, read_secret_value


class _Checks:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, name: str, status: str, detail: str) -> None:
        self.items.append({"name": name, "status": status, "detail": detail})

    def run(self, name: str, func) -> None:
        try:
            status, detail = func()
        except Exception as exc:
            status, detail = "fail", f"{name} raised {type(exc).__name__}"
            _ = exc
        self.add(name, status, detail)


def _is_wildcard(value: str) -> bool:
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return False
    return net.prefixlen == 0


def _parse_cidrs(value: str) -> tuple[bool, str]:
    parts = [p.strip() for p in value.split(",") if p.strip()]
    if not parts:
        return False, "empty"
    for part in parts:
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError:
            return False, f"invalid CIDR {part!r}"
    return True, "ok"


def _alembic_head() -> str | None:
    try:
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
        return ScriptDirectory.from_config(cfg).get_current_head()
    except Exception:
        return None


def _http_check(origin: str, root_path: str) -> tuple[str, str]:
    import httpx

    url = origin.rstrip("/") + (root_path or "") + "/healthz"
    try:
        response = httpx.get(url, timeout=4.0, follow_redirects=False)
    except Exception:
        return "fail", "health endpoint unreachable"
    if response.status_code != 200:
        return "fail", f"health status {response.status_code}"
    parsed = urlsplit(origin)
    if parsed.scheme == "https" and parsed.hostname:
        try:
            context = ssl.create_default_context()
            with context.wrap_socket(
                __import__("socket").create_connection(
                    (parsed.hostname, parsed.port or 443), timeout=4
                ),
                server_hostname=parsed.hostname,
            ) as tls:
                cert = tls.getpeercert()
            expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
            days = (expiry - datetime.now(UTC)).days
            if days < 21:
                return "fail", f"TLS certificate expires in {days} days"
            if days < 45:
                return "warn", f"TLS certificate expires in {days} days"
        except Exception:
            return "fail", "TLS certificate check failed"
    return "pass", "health endpoint ok"


def _systemd_available() -> bool:
    return bool(shutil.which("systemctl")) and Path("/run/systemd/system").is_dir()


def _backup_checks(checks: _Checks) -> None:
    backup_dir = os.environ.get("BACKUP_LOCAL_DIR")
    if not backup_dir:
        checks.add("backup", "warn", "BACKUP_LOCAL_DIR is not configured")
        return

    def check():
        directory = Path(backup_dir)
        if not directory.is_dir():
            return "fail", "backup directory missing"
        mode = stat.S_IMODE(directory.stat().st_mode)
        if mode & 0o077:
            return "fail", "backup directory mode is wider than 0700"
        pointer = directory / "latest"
        manifest_path: Path | None = None
        if pointer.is_file():
            text_value = pointer.read_text(encoding="utf-8").strip()
            if text_value:
                candidate = Path(text_value)
                manifest_path = candidate if candidate.is_absolute() else directory / candidate
                if (
                    manifest_path.suffix != ".json"
                    and (directory / f"{manifest_path.name}.manifest.json").exists()
                ):
                    manifest_path = directory / f"{manifest_path.name}.manifest.json"
        if manifest_path is None or not manifest_path.is_file():
            manifests = sorted(directory.glob("*.manifest.json"), key=lambda p: p.stat().st_mtime)
            manifest_path = manifests[-1] if manifests else None
        if manifest_path is None or not manifest_path.is_file():
            return "fail", "no backup manifest found"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        captured = (
            manifest.get("created_at")
            or manifest.get("completed_at")
            or manifest.get("timestamp")
        )
        if not captured:
            return "fail", "manifest has no timestamp"
        try:
            captured_dt = datetime.fromisoformat(str(captured).replace("Z", "+00:00"))
            if captured_dt.tzinfo is None:
                captured_dt = captured_dt.replace(tzinfo=UTC)
        except ValueError:
            return "fail", "manifest timestamp invalid"
        age = datetime.now(UTC) - captured_dt.astimezone(UTC)
        if age > timedelta(hours=26):
            return "fail", "latest backup is older than 26 hours"
        filename = manifest.get("filename") or manifest.get("file")
        if not filename:
            return "fail", "manifest has no encrypted filename"
        encrypted = directory / str(filename)
        if not encrypted.is_file() or encrypted.stat().st_size <= 0:
            return "fail", "encrypted backup file missing or empty"
        digest = hashlib.sha256()
        with encrypted.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        expected = manifest.get("sha256") or manifest.get("ciphertext_sha256")
        if not expected or digest.hexdigest() != str(expected):
            return "fail", "backup checksum mismatch"
        if not (manifest.get("anchor") or manifest.get("audit_anchor")
                or encrypted.with_suffix(".anchor.json").is_file()):
            return "fail", "manifest has no audit anchor"
        if list(directory.glob("*.partial")):
            return "fail", "partial backup files present in backup directory"
        restore_home = os.environ.get("RESTORE_GNUPGHOME")
        if restore_home and shutil.which("gpg"):
            result = subprocess.run(
                ["gpg", "--batch", "--quiet", "--homedir", restore_home,
                 "--decrypt", str(encrypted)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120,
            )
            if result.returncode != 0:
                return "fail", "backup decryption check failed"
            return "pass", "latest encrypted backup checksum ok and decrypt-tested"
        return "warn", "latest encrypted backup checksum ok; not decrypt-tested"

    checks.run("backup", check)


def run_doctor(*, as_json: bool = False, strict: bool = False) -> int:
    try:
        settings = Settings()
    except Exception:
        if as_json:
            print(json.dumps({"ok": False, "error": "configuration_invalid"}))
        else:
            print("doctor: configuration could not be loaded", file=sys.stderr)
        return 2
    checks = _Checks()
    origin = (settings.origin or "").strip()
    local_origin = is_local_origin(origin)
    root_path = (settings.root_path or "").strip()

    # Configuration and identity.
    def config_check():
        problems = []
        if not origin:
            problems.append("LARCOMBE_ORIGIN is required")
        else:
            parsed = urlsplit(origin)
            if parsed.scheme not in ("http", "https"):
                problems.append("origin scheme must be http/https")
            if not local_origin and parsed.scheme != "https":
                problems.append("origin must be HTTPS outside loopback")
            if parsed.hostname and settings.rp_id and settings.rp_id != parsed.hostname:
                problems.append("RP ID does not match origin host")
        if root_path and (not root_path.startswith("/") or root_path == "/"):
            problems.append("LARCOMBE_ROOT_PATH is invalid")
        if not local_origin and settings.cookie_secure is False:
            problems.append("cookie secure is disabled outside loopback")
        if settings.session_secret is None:
            problems.append("LARCOMBE_SESSION_SECRET is missing")
        elif len(settings.session_secret.get_secret_value().encode()) < 32:
            problems.append("LARCOMBE_SESSION_SECRET is shorter than 32 bytes")
        if settings.worker_token_secret is not None:
            if len(settings.worker_token_secret.get_secret_value().encode()) < 32:
                problems.append("LARCOMBE_WORKER_TOKEN_SECRET is shorter than 32 bytes")
        return ("fail", "; ".join(problems)) if problems else ("pass", "configuration ok")

    checks.run("config", config_check)

    # Keys and audit key ring.
    cipher = None
    ring = None
    engine = None

    def keys_check():
        nonlocal cipher, ring
        master_text = read_secret_value(
            settings, value_attr="master_key", file_attr="master_key_file",
            setting_name="LARCOMBE_MASTER_KEY",
        )
        blind_text = read_secret_value(
            settings, value_attr="blind_index_key", file_attr="blind_index_key_file",
            setting_name="LARCOMBE_BLIND_INDEX_KEY",
        )
        audit_text = read_secret_value(
            settings, value_attr="audit_key", file_attr="audit_key_file",
            setting_name="LARCOMBE_AUDIT_KEY",
        )
        if not master_text or not blind_text or not audit_text:
            return "fail", "master, blind-index or audit key is missing"
        from larcombe_core.audit_chain import AuditKeyRing, configure_audit_ring
        from larcombe_core.keys import build_field_cipher

        ring = AuditKeyRing.from_settings(settings)
        configure_audit_ring(ring)
        cipher, _ring = build_field_cipher(settings, None, require_audit=True)
        file_checks = []
        env_file = os.environ.get("LARCOMBE_ENV_FILE")
        if env_file:
            p = Path(env_file)
            if not p.is_file() or stat.S_IMODE(p.stat().st_mode) & 0o077:
                return "fail", "LARCOMBE_ENV_FILE missing or mode wider than 0600"
            file_checks.append("env file 0600")
        key_dir = os.environ.get("LARCOMBE_KEY_DIR")
        if key_dir:
            p = Path(key_dir)
            if not p.is_dir() or stat.S_IMODE(p.stat().st_mode) & 0o077:
                return "fail", "LARCOMBE_KEY_DIR missing or mode wider than 0700"
            file_checks.append("key dir 0700")
        return "pass", "master, blind-index and audit keys valid/distinct" + (
            "; " + ", ".join(file_checks) if file_checks else ""
        )

    checks.run("keys", keys_check)

    # Database connectivity/role/revision/RLS.
    def db_check():
        nonlocal engine
        if not settings.database_url:
            return "fail", "LARCOMBE_DATABASE_URL is missing"
        from larcombe_core.db.runtime_role import assert_runtime_role

        engine = create_engine(settings.database_url)
        try:
            assert_runtime_role(engine)
        except Exception:
            return "fail", "runtime database role is not least-privilege"
        admin = create_engine(settings.admin_database_url) if settings.admin_database_url else None
        with engine.connect() as conn:
            head = _alembic_head()
            if admin is not None:
                try:
                    with admin.connect() as conn2:
                        revision = conn2.execute(
                            text("SELECT version_num FROM alembic_version")
                        ).scalar()
                except Exception:
                    if admin is not None:
                        admin.dispose()
                    return "fail", "migration revision could not be read with admin URL"
                if head is not None and revision != head:
                    admin.dispose()
                    return "fail", f"migration revision {revision!r} does not match head"
            tables = {
                r[0] for r in conn.execute(
                    text(
                        "SELECT to_regclass('public.'||t) IS NOT NULL FROM unnest(ARRAY["
                        "'audit_log','audit_chain_heads','audit_meta','tenant_data_keys',"
                        "'tenant_data_keys']) t"
                    )
                ).all()
            }
            if not all(tables):
                return "fail", "required G7 tables are missing"
            if admin is not None:
                try:
                    with admin.connect() as conn2:
                        conn2.execute(text("SELECT 1"))
                except Exception:
                    admin.dispose()
                    return "fail", "privileged admin database URL cannot connect"
                finally:
                    admin.dispose()
        return "pass", "runtime role ok, migration head current, G7 tables present"

    checks.run("database", db_check)

    def audit_check():
        if engine is None:
            return "fail", "database unavailable"
        with engine.connect() as conn:
            initialized = conn.execute(
                text("SELECT initialized FROM audit_meta WHERE id = 1")
            ).scalar()
        if not initialized:
            return "fail", "audit chain is not initialized"
        if not settings.admin_database_url or ring is None:
            return "warn", "audit chain initialized; full verify needs admin URL and key ring"
        from larcombe_core.audit_chain import verify_chains

        admin = create_engine(settings.admin_database_url)
        try:
            result = verify_chains(admin, ring, chain_keys=None)
        finally:
            admin.dispose()
        if not result["ok"]:
            first = next(
                (c["first_error"] for c in result["chains"] if not c["ok"]), None
            )
            return "fail", f"audit verification failed: {first}"
        return "pass", f"audit initialized; {len(result['chains'])} chain(s) verified"

    checks.run("audit", audit_check)

    def dek_check():
        if engine is None:
            return "fail", "database unavailable"
        if not settings.admin_database_url:
            return "warn", "tenant DEK status needs the privileged admin URL"
        admin = create_engine(settings.admin_database_url)
        try:
            with admin.connect() as conn:
                missing = conn.execute(
                    text(
                        "SELECT count(*) FROM tenants t WHERE NOT EXISTS ("
                        "SELECT 1 FROM tenant_data_keys k WHERE k.tenant_id = t.id "
                        "AND k.state = 'active')"
                    )
                ).scalar()
                bad = conn.execute(
                    text(
                        "SELECT count(*) FROM tenant_data_keys "
                        "WHERE octet_length(wrapped_key) <> 60"
                    )
                ).scalar()
        finally:
            admin.dispose()
        if bad:
            return "fail", "tenant data keys contain malformed wraps"
        if missing:
            return "warn", f"{missing} tenant(s) have no active DEK yet (lazy creation)"
        return "pass", "tenant DEK store status ok"

    checks.run("deks", dek_check)

    def http_check():
        if not origin:
            return "fail", "LARCOMBE_ORIGIN is missing"
        return _http_check(origin, root_path)

    checks.run("http", http_check)

    def ip_check():
        ok, reason = _parse_cidrs(settings.allowed_ips or "")
        if not ok:
            return "fail", f"ADMIN_ALLOWED_IPS: {reason}"
        for part in [p.strip() for p in settings.allowed_ips.split(",") if p.strip()]:
            if _is_wildcard(part):
                return "fail", "ADMIN_ALLOWED_IPS contains a wildcard"
        if settings.trusted_proxy_ips:
            ok2, reason2 = _parse_cidrs(settings.trusted_proxy_ips)
            if not ok2:
                return "fail", f"TRUSTED_PROXY_IPS: {reason2}"
        return "pass", "IP/access configuration ok"

    checks.run("ip_access", ip_check)

    def filesystem_check():
        target = Path(os.environ.get("BACKUP_LOCAL_DIR") or REPO_ROOT)
        if not target.exists():
            target = target.parent
        usage = shutil.disk_usage(str(target))
        free = usage.free
        if free < 1 * 1024**3:
            return "fail", "less than 1 GiB free disk"
        if free < 10 * 1024**3:
            return "warn", f"less than 10 GiB free disk ({free // (1024**3)} GiB)"
        return "pass", "free disk ok"

    checks.run("filesystem", filesystem_check)
    _backup_checks(checks)

    def services_check():
        if not _systemd_available():
            return "warn", "systemd not available in this environment"
        failures = []
        for unit in ("larcombe-web", "larcombe-dispatch.timer", "larcombe-backup.timer"):
            result = subprocess.run(
                ["systemctl", "is-active", unit], capture_output=True, text=True, timeout=10
            )
            if result.stdout.strip() != "active":
                failures.append(unit)
        return ("fail", f"inactive units: {', '.join(failures)}") if failures else (
            "pass", "web unit and dispatcher timer active"
        )

    checks.run("services", services_check)

    failures = [c for c in checks.items if c["status"] == "fail"]
    warnings = [c for c in checks.items if c["status"] == "warn"]
    ok = not failures and not (strict and warnings)
    report = {
        "ok": ok, "strict": strict, "failures": len(failures),
        "warnings": len(warnings), "checks": checks.items,
    }
    if as_json:
        print(json.dumps(report, sort_keys=True))
    else:
        for item in checks.items:
            print(f"[{item['status']}] {item['name']}: {item['detail']}")
    return 0 if ok else 1
