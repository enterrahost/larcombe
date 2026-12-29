"""Startup validation of portal/auth settings into an immutable RuntimeConfig."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

from larcombe_core.auth.ip import IPNetwork, parse_networks
from larcombe_core.config import DEFAULT_WEB_DIR, Settings

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_CUSTOM_CSS_BYTES = 256 * 1024


@dataclass(frozen=True)
class RuntimeConfig:
    """Validated, resolved configuration used by the app and auth routes."""

    origin: str
    origin_host: str
    rp_id: str
    root_path: str
    cookie_secure: bool
    cookie_path: str
    web_dir: Path
    custom_css_path: Path | None
    allowed_networks: tuple[IPNetwork, ...]
    trusted_proxy_networks: tuple[IPNetwork, ...]
    session_secret: bytes
    idle: timedelta
    absolute: timedelta
    step_up: timedelta
    invite_ttl: timedelta
    login_window: timedelta
    lockout: timedelta
    login_max_failures: int
    ip_max_failures: int


def validate_custom_css(path: Path) -> bool:
    """Return whether a custom.css file satisfies the ADR 0002 safety rules."""
    try:
        raw = path.read_bytes()
    except OSError:
        return False
    if len(raw) > MAX_CUSTOM_CSS_BYTES:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    lowered = text.lower()
    if any(token in lowered for token in ("@import", "javascript:", "expression(", "<")):
        return False
    if re.search(r"url\(\s*['\"]?\s*(https?:)?//", lowered):
        return False
    return True


def custom_css_version(path: Path) -> str:
    """Return a short sha256 prefix used as the stylesheet ETag/version."""
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def _normalise_root_path(value: str) -> str:
    raw = (value or "").strip()
    if not raw or raw == "/":
        return ""
    if not raw.startswith("/"):
        raw = "/" + raw
    raw = raw.rstrip("/")
    if "//" in raw or "?" in raw or "#" in raw:
        raise ValueError("LARCOMBE_ROOT_PATH must be a plain path prefix such as /larcombe")
    return raw


def load_runtime_config(settings: Settings) -> RuntimeConfig:
    """Validate settings at startup; raise ValueError with a clear message on failure."""
    origin = (settings.origin or "").strip()
    if not origin:
        raise ValueError("LARCOMBE_ORIGIN is required")
    parsed = urlsplit(origin)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("LARCOMBE_ORIGIN must be scheme://host[:port]")
    if parsed.path not in ("",) or parsed.query or parsed.fragment or origin.endswith("/"):
        raise ValueError("LARCOMBE_ORIGIN must not contain a path, query or trailing slash")
    if parsed.scheme == "http" and parsed.hostname not in LOOPBACK_HOSTS:
        raise ValueError("an http LARCOMBE_ORIGIN is only allowed on a loopback host")
    rp_id = (settings.rp_id or "").strip()
    if not rp_id:
        raise ValueError("LARCOMBE_RP_ID is required")
    if rp_id != parsed.hostname:
        raise ValueError("LARCOMBE_RP_ID must equal the LARCOMBE_ORIGIN hostname")
    if settings.session_secret is None:
        raise ValueError("LARCOMBE_SESSION_SECRET is required")
    secret_text = settings.session_secret.get_secret_value()
    if len(secret_text.encode("utf-8")) < 32:
        raise ValueError("LARCOMBE_SESSION_SECRET must be at least 32 bytes")
    root_path = _normalise_root_path(settings.root_path)
    allowed = parse_networks(settings.allowed_ips)
    if not allowed:
        raise ValueError("ADMIN_ALLOWED_IPS must list at least one IP/CIDR")
    trusted = parse_networks(settings.trusted_proxy_ips)
    web_dir = (settings.web_dir or DEFAULT_WEB_DIR).resolve()
    for required in (
        web_dir / "templates",
        web_dir / "static" / "css" / "style.css",
        web_dir / "static" / "js" / "auth.js",
    ):
        if not required.exists():
            raise ValueError(f"web directory is incomplete: missing {required}")
    custom_css: Path | None = None
    if settings.custom_css_path is not None:
        candidate = Path(settings.custom_css_path).resolve()
        if validate_custom_css(candidate):
            custom_css = candidate
    cookie_secure = (
        settings.cookie_secure if settings.cookie_secure is not None else parsed.scheme == "https"
    )
    return RuntimeConfig(
        origin=origin,
        origin_host=parsed.hostname,
        rp_id=rp_id,
        root_path=root_path,
        cookie_secure=cookie_secure,
        cookie_path=root_path or "/",
        web_dir=web_dir,
        custom_css_path=custom_css,
        allowed_networks=allowed,
        trusted_proxy_networks=trusted,
        session_secret=secret_text.encode("utf-8"),
        idle=timedelta(minutes=settings.session_idle_minutes),
        absolute=timedelta(hours=settings.session_absolute_hours),
        step_up=timedelta(minutes=settings.step_up_minutes),
        invite_ttl=timedelta(hours=settings.invite_ttl_hours),
        login_window=timedelta(minutes=settings.login_window_minutes),
        lockout=timedelta(minutes=settings.lockout_minutes),
        login_max_failures=settings.login_max_failures,
        ip_max_failures=settings.ip_max_failures,
    )
