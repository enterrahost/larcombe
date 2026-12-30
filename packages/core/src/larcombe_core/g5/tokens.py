"""Worker bearer token format, HMAC hashing, scopes and parsing (ADR 0007 §7)."""

from __future__ import annotations

import base64
import os

from larcombe_core.auth.security import hmac_sha256_hex

SCOPES = ("outbox:read", "delivery:write", "replies:write")
DEFAULT_SCOPES = ("outbox:read", "delivery:write")


def new_worker_token() -> str:
    raw = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    return f"lcw_{raw}"


def worker_token_secret(settings, runtime_cfg) -> bytes:
    dedicated = getattr(settings, "worker_token_secret", None)
    if dedicated is not None:
        value = (
            dedicated.get_secret_value()
            if hasattr(dedicated, "get_secret_value")
            else dedicated
        )
        if value:
            return str(value).encode("utf-8")
    return bytes(runtime_cfg.session_secret)


def hash_worker_token(secret: bytes, raw_token: str) -> str:
    return hmac_sha256_hex(secret, f"larcombe-worker-token:{raw_token}")


def token_hint(token_hash: str) -> str:
    return token_hash[:8]


def normalise_scopes(scopes: object) -> list[str]:
    if isinstance(scopes, str):
        scopes = [scopes]
    if not isinstance(scopes, (list, tuple, set)):
        raise ValueError("scopes must be a list")
    selected: list[str] = []
    for scope in scopes:
        if not isinstance(scope, str) or scope not in SCOPES:
            raise ValueError("unknown scope")
        if scope not in selected:
            selected.append(scope)
    if not selected:
        raise ValueError("at least one scope is required")
    return [scope for scope in SCOPES if scope in selected]


def parse_bearer(header: str | None) -> str | None:
    """Strictly parse ``Authorization: Bearer <raw>``; return raw token or None."""
    if not isinstance(header, str):
        return None
    parts = header.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    raw = parts[1]
    if any(ch.isspace() for ch in raw):
        return None
    if len(raw) > 200:
        return None
    return raw
