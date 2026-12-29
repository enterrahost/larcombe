"""Small shared helpers for the authentication routes."""

from __future__ import annotations


def mask_email(email: str) -> str:
    """Mask an email for display: first character, *** and the domain only."""
    local, at, domain = email.partition("@")
    if not at or not local:
        return "***"
    return f"{local[0]}***@{domain}"
