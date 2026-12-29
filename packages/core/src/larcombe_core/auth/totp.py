"""RFC 6238 TOTP helpers: explicit candidate-step checks and replay support."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime

import pyotp

STEP_SECONDS = 30


def generate_secret() -> str:
    """Return a 160-bit base32 TOTP secret (32 characters)."""
    return pyotp.random_base32(length=32)


def hotp(secret: str, counter: int, *, digits: int = 6) -> str:
    """Return the HOTP code for an explicit counter (SHA-1)."""
    return pyotp.hotp.HOTP(secret, digits=digits, digest=hashlib.sha1).generate_otp(counter)


def verify_totp(
    secret: str,
    code: str,
    *,
    now: datetime,
    window: int = 1,
    digits: int = 6,
) -> int | None:
    """Return the matched time step within ±window, or None.

    Each candidate step is compared in constant time. The caller enforces
    single use by requiring the matched step to be newer than any recorded
    ``last_used_step``.
    """
    if not isinstance(code, str):
        return None
    candidate = code.strip()
    if len(candidate) != digits or not candidate.isdigit():
        return None
    counter = int(now.timestamp()) // STEP_SECONDS
    matched: int | None = None
    for step in range(counter - window, counter + window + 1):
        if hmac.compare_digest(hotp(secret, step, digits=digits), candidate):
            matched = step
            break
    return matched


def provisioning_uri(secret: str, *, email: str, issuer: str = "Larcombe") -> str:
    """Return the otpauth:// provisioning URI for an authenticator app."""
    return pyotp.TOTP(secret, digits=6, digest=hashlib.sha1).provisioning_uri(
        name=email, issuer_name=issuer
    )
