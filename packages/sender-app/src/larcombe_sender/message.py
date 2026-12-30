"""Outbox payload parsing and plain-text message construction.

The control-plane lease response is treated as untrusted input: every field
is validated before an email is built, and header-injection attempts are
refused rather than sanitised silently.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import format_datetime, parsedate_to_datetime

from .config import SenderConfig
from .errors import ProtocolError
from .headers import (
    validate_address_header,
    validate_header_name,
    validate_header_value,
)


@dataclass(frozen=True)
class OutboxMessage:
    """One leased message as returned by ``GET /api/v1/outbox/next``."""

    id: str
    to: str
    subject: str
    body: str
    letter_body: str
    headers: dict[str, str]
    next_available_at: datetime | None
    attempt: int
    idempotency_key: str
    lease_expires_at: datetime | None


@dataclass(frozen=True)
class BuiltMessage:
    """A ready-to-send RFC 5322 message plus its SMTP envelope."""

    message: EmailMessage
    envelope_from: str
    envelope_to: str
    message_id: str


def _parse_utc(value: object, field: str) -> datetime | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ProtocolError(f"outbox field {field} must be an ISO-8601 string")
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProtocolError(f"outbox field {field} is not a valid timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def parse_outbox_message(payload: object) -> OutboxMessage:
    """Validate the outbox response and return an ``OutboxMessage``.

    Raises ``ProtocolError`` (never echoing sensitive field values) if the
    payload is malformed, missing a required field or contains CR/LF injection.
    """
    if not isinstance(payload, dict):
        raise ProtocolError("outbox response must be a JSON object")
    required = (
        "id",
        "to",
        "subject",
        "body",
        "letter_body",
        "headers",
        "attempt",
        "idempotency_key",
    )
    missing = [key for key in required if key not in payload]
    if missing:
        raise ProtocolError(f"outbox response missing field(s): {', '.join(missing)}")
    message_id = payload["id"]
    if not isinstance(message_id, str) or not message_id:
        raise ProtocolError("outbox field id must be a non-empty string")
    try:
        uuid.UUID(message_id)
    except (ValueError, AttributeError) as exc:
        raise ProtocolError("outbox field id must be a UUID") from exc
    raw_to = payload["to"]
    raw_subject = payload["subject"]
    if not isinstance(raw_to, str) or not isinstance(raw_subject, str):
        raise ProtocolError("outbox fields to/subject must be strings")
    try:
        to_address = validate_address_header(raw_to, "to", allow_display_name=False)
        subject = validate_header_value(raw_subject, "subject", allow_empty=True)
    except ValueError as exc:
        raise ProtocolError(f"outbox {exc}") from exc
    body = payload["body"]
    letter_body = payload["letter_body"]
    if not isinstance(body, str) or not isinstance(letter_body, str):
        raise ProtocolError("outbox fields body/letter_body must be strings")
    if not letter_body:
        raise ProtocolError("outbox letter_body is empty")
    raw_headers = payload["headers"]
    if not isinstance(raw_headers, dict):
        raise ProtocolError("outbox headers must be an object")
    headers: dict[str, str] = {}
    for name, value in raw_headers.items():
        try:
            validated_name = validate_header_name(name)
            validated_value = validate_header_value(value, f"header {name}")
        except ValueError as exc:
            raise ProtocolError(f"outbox {exc}") from exc
        if validated_name.lower() in {existing.lower() for existing in headers}:
            raise ProtocolError("outbox headers contain a duplicate name")
        headers[validated_name] = validated_value
    if not any(name.lower() == "x-msg-ref" for name in headers):
        raise ProtocolError("outbox headers must include X-Msg-Ref")
    attempt = payload["attempt"]
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise ProtocolError("outbox field attempt must be a positive integer")
    idem = payload["idempotency_key"]
    if not isinstance(idem, str) or not idem or len(idem) > 200:
        raise ProtocolError("outbox field idempotency_key is invalid")
    if any(ord(char) < 32 or ord(char) == 127 for char in idem):
        raise ProtocolError("outbox field idempotency_key contains control characters")
    next_available_at = _parse_utc(payload.get("next_available_at"), "next_available_at")
    lease_expires_at = _parse_utc(payload.get("lease_expires_at"), "lease_expires_at")
    return OutboxMessage(
        id=message_id,
        to=to_address,
        subject=subject,
        body=body,
        letter_body=letter_body,
        headers=headers,
        next_available_at=next_available_at,
        attempt=attempt,
        idempotency_key=idem,
        lease_expires_at=lease_expires_at,
    )


def generate_message_id(from_address: str) -> str:
    """Return a fresh RFC 5322 Message-ID for one send attempt."""
    domain = from_address.rsplit("@", 1)[-1].strip().lower() if "@" in from_address else ""
    if not domain or any(ord(char) <= 32 or ord(char) == 127 for char in domain):
        domain = "localhost"
    return f"<{uuid.uuid4().hex}@{domain}>"


def build_message(
    sender: SenderConfig,
    outbox: OutboxMessage,
    *,
    now: datetime,
    message_id: str | None = None,
) -> BuiltMessage:
    """Build a plain-text UTF-8 ``EmailMessage`` from the outbox lease.

    Headers: From, To, optional Reply-To, Subject, Date, Message-ID and the
    control plane's extension headers (exactly, including X-Msg-Ref). The body
    is the canonical ``letter_body`` with no footer injection, link rewriting
    or HTML alternative.
    """
    if message_id is None:
        message_id = generate_message_id(sender.from_address)
    try:
        validate_header_value(message_id, "Message-ID")
    except ValueError as exc:
        raise ProtocolError(f"invalid message id: {exc}") from exc
    timestamp = now.astimezone(UTC) if now.tzinfo else now.replace(tzinfo=UTC)
    message = EmailMessage(policy=SMTP_POLICY)
    message["From"] = sender.from_header
    message["To"] = outbox.to
    if sender.reply_to:
        message["Reply-To"] = sender.reply_to
    message["Subject"] = outbox.subject
    message["Date"] = format_datetime(timestamp.astimezone(UTC), usegmt=True)
    message["Message-ID"] = message_id
    for name, value in outbox.headers.items():
        try:
            name = validate_header_name(name)
            value = validate_header_value(value, f"header {name}")
        except ValueError as exc:
            raise ProtocolError(f"invalid message header: {exc}") from exc
        message[name] = value
    message.set_content(outbox.letter_body, subtype="plain", charset="utf-8")
    return BuiltMessage(
        message=message,
        envelope_from=sender.from_address,
        envelope_to=outbox.to,
        message_id=message_id,
    )


def parse_retry_after(value: str | None) -> float | None:
    """Parse a Retry-After header (delta-seconds or HTTP-date) into seconds."""
    if not value:
        return None
    text = value.strip()
    try:
        seconds = float(text)
    except ValueError:
        try:
            when = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - datetime.now(UTC)).total_seconds()
    if seconds < 0:
        return 0.0
    return min(seconds, 86400.0)
