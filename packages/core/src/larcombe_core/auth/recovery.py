"""Single-use recovery codes: unambiguous base32 text, Argon2id hashes at rest."""

from __future__ import annotations

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

_hasher = PasswordHasher()


def generate_codes(count: int = 10, length: int = 10) -> list[str]:
    """Return ``count`` unambiguous codes, each split into two groups of five."""
    codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(length))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def hash_code(code: str) -> str:
    """Return the Argon2id hash of a recovery code."""
    return _hasher.hash(code.strip().upper())


def verify_code(code: str, code_hash: str) -> bool:
    """Return whether a submitted code matches a stored Argon2id hash."""
    try:
        return _hasher.verify(code_hash, code.strip().upper())
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
