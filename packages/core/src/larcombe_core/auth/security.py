"""Token hashing, CSRF derivation and Origin / Fetch-Metadata checks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

SESSION_COOKIE = "larcombe_session"
CSRF_COOKIE = "larcombe_csrf"


def hmac_sha256_hex(secret: bytes, value: str) -> str:
    """Return the lowercase hex HMAC-SHA256 of a string."""
    return hmac.new(secret, value.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_session_token(secret: bytes, raw_token: str) -> str:
    """Return the stored hash of a session or invite token."""
    return hmac_sha256_hex(secret, raw_token)


def derive_csrf_token(secret: bytes, token_hash: str) -> str:
    """Derive the CSRF token bound to an authenticated session token hash."""
    digest = hmac.new(
        secret, f"larcombe-csrf:{token_hash}".encode(), hashlib.sha256
    ).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def new_session_token() -> str:
    """Return a 256-bit random session/invite token (URL-safe)."""
    return secrets.token_urlsafe(32)


def new_csrf_token() -> str:
    """Return a random 32-byte CSRF token for anonymous pages."""
    return secrets.token_urlsafe(32)


def tokens_match(left: str | None, right: str | None) -> bool:
    """Constant-time comparison of two tokens (None or empty never matches)."""
    if not left or not right:
        return False
    return hmac.compare_digest(left, right)


def origin_allowed(origin: str | None, fetch_site: str | None, expected_origin: str) -> bool:
    """Check Origin and Sec-Fetch-Site for an unsafe request.

    A present Origin must equal the configured origin exactly. When Origin is
    absent, a present Sec-Fetch-Site must be same-origin or none. When both are
    absent the caller's CSRF token check still applies.
    """
    if origin is not None:
        return hmac.compare_digest(origin, expected_origin)
    if fetch_site is not None:
        return fetch_site.strip().lower() in ("same-origin", "none")
    return True
