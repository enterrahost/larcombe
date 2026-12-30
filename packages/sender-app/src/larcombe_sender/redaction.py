"""Redaction helpers for Sender App logs, journal errors and doctor output.

Error text from an SMTP server can contain recipient addresses or echo
credentials. Everything persisted or printed is passed through
``sanitize_error`` first so no body, recipient or secret leaves the process.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# Any whitespace-delimited token containing "@" is treated as an address,
# including local domains such as "user@localhost", bracketed addresses and
# malformed tokens. The journal rejects "@" in error text, so the sanitized
# output must never contain one; a residual "@" is replaced defensively below.
_AT_TOKEN_RE = re.compile(r"\S*@\S*")
_CREDENTIAL_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|authorization|bearer|api[_-]?key)\b"
    r"\s*[:=]?\s*\S+"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_SPACE_RE = re.compile(r"\s+")

MAX_ERROR_LENGTH = 500


def redact_secrets(text: object, secrets: Iterable[str] = ()) -> str:
    """Replace every known secret value in ``text`` with a placeholder."""
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[redacted]")
    return out


def sanitize_error(
    value: object,
    secrets: Iterable[str] = (),
    *,
    max_length: int = MAX_ERROR_LENGTH,
) -> str:
    """Return a single-line, PII/credential-free error string.

    Removes CR/LF/control characters, known secret values, any token
    containing ``@`` (dotted addresses, ``user@localhost``, malformed tokens),
    credential-looking assignments and any residual ``@``; collapses
    whitespace and truncates to ``max_length`` characters. The result never
    contains an ``@``.
    """
    text = redact_secrets(value, secrets)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL_RE.sub(" ", text)
    text = _AT_TOKEN_RE.sub("[redacted-email]", text)
    text = text.replace("@", "[redacted-at]")
    text = _CREDENTIAL_RE.sub(lambda match: f"{match.group(1)}=[redacted]", text)
    text = _SPACE_RE.sub(" ", text).strip()
    if max_length > 3 and len(text) > max_length:
        text = text[: max_length - 3].rstrip() + "..."
    return text
