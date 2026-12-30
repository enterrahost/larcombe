"""Validation helpers for email addresses and headers.

The Sender App must never allow CR/LF injection into the message it builds
from control-plane fields or local configuration.
"""

from __future__ import annotations

import re
from email.utils import parseaddr

_ADDR_SPEC_RE = re.compile(r"^[^@\s,;<>\"()\[\]\\]+@[^@\s,;<>\"()\[\]\\]+$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,76}$")

RESERVED_HEADERS = frozenset(
    {
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "content-type",
        "content-transfer-encoding",
        "content-disposition",
        "return-path",
        "sender",
    }
)


def has_control_chars(text: str) -> bool:
    """Return whether ``text`` contains any ASCII control character."""
    return any(ord(char) < 32 or ord(char) == 127 for char in text)


def validate_address_header(value: object, field: str, *, allow_display_name: bool) -> str:
    """Validate an address header value and return the bare addr-spec.

    Raises ``ValueError`` with an operator-safe message on control
    characters, multiple addresses or a malformed address.
    """
    text = str(value).strip()
    if not text:
        raise ValueError(f"{field} is empty")
    if has_control_chars(text):
        raise ValueError(f"{field} contains control characters")
    if "," in text or ";" in text:
        raise ValueError(f"{field} must contain a single address")
    if allow_display_name:
        _display, address = parseaddr(text)
        if not address or not _ADDR_SPEC_RE.match(address):
            raise ValueError(f"{field} is not a valid address")
        return address
    if not _ADDR_SPEC_RE.match(text):
        raise ValueError(f"{field} must be a bare email address")
    return text


def validate_header_value(value: object, field: str, *, allow_empty: bool = False) -> str:
    """Validate a free-text header value (Subject, X-Msg-Ref, ...)."""
    text = str(value)
    if not allow_empty and not text:
        raise ValueError(f"{field} is empty")
    if has_control_chars(text):
        raise ValueError(f"{field} contains control characters")
    return text


def validate_header_name(name: object) -> str:
    """Validate an extension header name; reject reserved message headers."""
    text = str(name)
    if not _HEADER_NAME_RE.match(text):
        raise ValueError("header name is not valid")
    if text.lower() in RESERVED_HEADERS:
        raise ValueError(f"header {text!r} is reserved")
    return text
