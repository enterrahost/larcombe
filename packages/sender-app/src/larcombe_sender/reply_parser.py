"""Parse inbound IMAP messages and build the ``POST /api/v1/replies`` payload.

The Sender App never classifies intent or stores reply content locally. It
extracts only allowlisted headers and a plain-text excerpt, then enforces the
server's field and request-body caps (ADR 0008 §5, §9): from <= 320 chars,
subject <= 2,000, text <= 32,000 characters, allowlisted headers <= 2,000 each
and <= 8 KiB combined, provider id <= 512, and the whole JSON body <= 64 KiB.
Anything cut is flagged with ``truncated=true``.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html import unescape
from html.parser import HTMLParser

from .config import SenderAppConfig
from .headers import has_control_chars, validate_address_header

MAX_FROM_CHARS = 320
MAX_SUBJECT_CHARS = 2000
MAX_TEXT_CHARS = 32000
MAX_HEADER_VALUE_CHARS = 2000
MAX_HEADERS_TOTAL_BYTES = 8192
MAX_PROVIDER_ID_CHARS = 512
MAX_REPLY_BODY_BYTES = 65536

ALLOWED_HEADER_NAMES = (
    "Auto-Submitted",
    "In-Reply-To",
    "References",
    "Message-ID",
    "X-Autoreply",
    "Precedence",
    "X-Msg-Ref",
)


@dataclass(frozen=True)
class ParsedReply:
    """Fields extracted from one inbound message; no local intent decision."""

    message_ref: str | None
    from_address: str | None
    subject: str
    text: str
    headers: dict[str, str]
    raw_message_id: str | None
    own_outbound: bool
    truncated: bool


def _clean_header_value(value: object) -> str:
    text = str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = "".join(char if ord(char) >= 32 and ord(char) != 127 else " " for char in text)
    return " ".join(text.split())


def _get_header(message: object, name: str) -> str | None:
    try:
        value = message.get(name)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - a broken header must not fail the poll
        return None
    if value is None:
        return None
    cleaned = _clean_header_value(value)
    return cleaned or None


def _normalize_message_ref(raw_ref: str | None) -> str | None:
    """Return a canonical UUID string, or None for absent/invalid X-Msg-Ref."""
    if not raw_ref:
        return None
    candidate = raw_ref.strip().strip("<>").strip()
    if not candidate:
        return None
    try:
        return str(uuid.UUID(candidate))
    except (ValueError, AttributeError, TypeError):
        return None


def _decode_part(part: object) -> str:
    """Decode a MIME text part with charset fallback (UTF-8 then latin-1)."""
    try:
        payload = part.get_payload(decode=True)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - tolerate malformed encoding
        payload = None
    if payload is None:
        raw = part.get_payload()  # type: ignore[attr-defined]
        return raw if isinstance(raw, str) else ""
    charset = None
    try:
        charset = part.get_content_charset()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        charset = None
    candidates: list[str] = []
    if charset:
        candidates.append(charset)
    candidates.extend(["utf-8", "latin-1"])
    for encoding in candidates:
        try:
            return payload.decode(encoding)
        except (LookupError, UnicodeDecodeError, TypeError):
            continue
    return payload.decode("utf-8", errors="replace")


class _HTMLTextExtractor(HTMLParser):
    """Deterministic HTML -> text: strips tags/scripts, keeps block breaks."""

    _BLOCK_TAGS = frozenset(
        {
            "br",
            "p",
            "div",
            "li",
            "tr",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "blockquote",
            "pre",
            "section",
            "article",
            "header",
            "footer",
        }
    )
    _SKIP_TAGS = frozenset({"script", "style", "head"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        if lowered in self._SKIP_TAGS:
            self._skip_depth += 1
        elif lowered in self._BLOCK_TAGS:
            self.parts.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in self._BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
        elif lowered in self._BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    """Strip HTML tags/scripts and decode entities into plain text."""
    try:
        parser = _HTMLTextExtractor()
        parser.feed(html)
        parser.close()
        text = "".join(parser.parts)
    except Exception:  # noqa: BLE001 - fall back to a conservative tag strip
        text = unescape(re.sub(r"<[^>]+>", " ", html))
    text = text.replace("\xa0", " ").replace("\r\n", "\n").replace("\r", "\n")
    lines = [" ".join(line.split()) for line in text.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def extract_body_text(message: object) -> str:
    """Prefer text/plain parts; if only HTML is present, strip it to text.

    Attachments (``Content-Disposition: attachment``) are skipped; quoted
    history is retained (core removes quoted own text before classification).
    """
    plain_parts: list[str] = []
    html_parts: list[str] = []
    try:
        walker = list(message.walk())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - malformed MIME: try the top-level object
        walker = [message]
    for part in walker:
        try:
            if part.is_multipart():  # type: ignore[attr-defined]
                continue
            if part.get_content_disposition() == "attachment":  # type: ignore[attr-defined]
                continue
            content_type = part.get_content_type()  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 - skip unreadable part
            continue
        if content_type == "text/plain":
            plain_parts.append(_decode_part(part))
        elif content_type == "text/html":
            html_parts.append(_decode_part(part))
    plain_text = "\n".join(plain_parts)
    if plain_text.strip():
        return plain_text
    if html_parts:
        return html_to_text("\n".join(html_parts))
    return plain_text


def parse_reply_message(
    raw: bytes, *, config: SenderAppConfig, raw_truncated: bool = False
) -> ParsedReply:
    """Parse raw RFC 822 bytes into a ``ParsedReply``.

    Raises on a completely unparseable message; the poller parks those for
    operator attention and advances the cursor.
    """
    message = BytesParser(policy=policy.default).parsebytes(raw)
    raw_from = _get_header(message, "From")
    from_address: str | None = None
    if raw_from:
        try:
            _display, address = parseaddr(raw_from)
            address = address.strip().lower()
            if address:
                from_address = validate_address_header(
                    address, "from", allow_display_name=False
                ).lower()
        except ValueError:
            from_address = None
    own_addresses = {config.sender.from_address.lower()}
    if config.sender.reply_to:
        own_addresses.add(config.sender.reply_to.lower())
    if "@" in config.imap.username:
        own_addresses.add(config.imap.username.strip().lower())
    own_addresses.update(address.lower() for address in config.imap.own_addresses)
    own_outbound = bool(from_address and from_address in own_addresses)

    raw_message_id = _get_header(message, "Message-ID")
    headers: dict[str, str] = {}
    for name in ALLOWED_HEADER_NAMES:
        value = _get_header(message, name)
        if value is not None:
            headers[name] = value
    subject = _get_header(message, "Subject") or ""
    return ParsedReply(
        message_ref=_normalize_message_ref(_get_header(message, "X-Msg-Ref")),
        from_address=from_address,
        subject=subject,
        text=extract_body_text(message),
        headers=headers,
        raw_message_id=raw_message_id,
        own_outbound=own_outbound,
        truncated=raw_truncated,
    )


def synthetic_provider_message_id(account_hash: str, uidvalidity: int, uid: int) -> str:
    """Return the deterministic synthetic provider id for a missing Message-ID."""
    return f"imap:{account_hash[:16]}:{uidvalidity}:{uid}"


def reply_idempotency_key(account_hash: str, provider_message_id: str) -> str:
    """Return the stable per-message idempotency key."""
    material = f"larcombe-reply:{account_hash}:{provider_message_id}"
    return "reply:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def serialize_reply_payload(payload: dict[str, object]) -> bytes:
    """Serialize the reply payload exactly as it is sent (compact UTF-8 JSON)."""
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )


def _body_size(payload: dict[str, object]) -> int:
    return len(serialize_reply_payload(payload))


def build_reply_payload(
    parsed: ParsedReply,
    *,
    account_hash: str,
    uidvalidity: int,
    uid: int,
    max_body_bytes: int = MAX_REPLY_BODY_BYTES,
) -> tuple[dict[str, object], bool]:
    """Build the exact ``POST /api/v1/replies`` payload within all caps.

    Returns ``(payload, truncated)``. Text/subject/headers are truncated as
    needed; the final compact UTF-8 JSON body is guaranteed to be at most
    ``max_body_bytes`` bytes. Caller must ensure ``parsed.from_address`` is set.
    """
    if not parsed.from_address:
        raise ValueError("reply has no usable From address")
    raw_message_id = parsed.raw_message_id
    if (
        raw_message_id
        and len(raw_message_id) <= MAX_PROVIDER_ID_CHARS
        and not has_control_chars(raw_message_id)
    ):
        provider_message_id = raw_message_id
    else:
        provider_message_id = synthetic_provider_message_id(account_hash, uidvalidity, uid)
    idempotency_key = reply_idempotency_key(account_hash, provider_message_id)

    truncated = parsed.truncated
    subject = parsed.subject
    if len(subject) > MAX_SUBJECT_CHARS:
        subject = subject[:MAX_SUBJECT_CHARS]
        truncated = True
    headers: dict[str, str] = {}
    used_header_bytes = 0
    for name in ALLOWED_HEADER_NAMES:
        value = parsed.headers.get(name)
        if value is None:
            continue
        if has_control_chars(value):
            value = "".join(char if ord(char) >= 32 and ord(char) != 127 else " " for char in value)
        if len(value) > MAX_HEADER_VALUE_CHARS:
            value = value[:MAX_HEADER_VALUE_CHARS]
            truncated = True
        entry_bytes = len(name.encode("utf-8")) + len(value.encode("utf-8"))
        if used_header_bytes + entry_bytes > MAX_HEADERS_TOTAL_BYTES:
            truncated = True
            continue
        headers[name] = value
        used_header_bytes += entry_bytes
    text = parsed.text
    if len(text) > MAX_TEXT_CHARS:
        text = text[:MAX_TEXT_CHARS]
        truncated = True

    def assemble(
        text_value: str, subject_value: str, headers_value: dict[str, str]
    ) -> dict[str, object]:
        return {
            "message_ref": parsed.message_ref,
            "from": parsed.from_address,
            "subject": subject_value,
            "text": text_value,
            "headers": dict(headers_value),
            "provider_message_id": provider_message_id,
            "idempotency_key": idempotency_key,
            "truncated": bool(truncated),
        }

    payload = assemble(text, subject, headers)
    if _body_size(payload) > max_body_bytes:
        low, high, best = 0, len(text), 0
        while low <= high:
            middle = (low + high) // 2
            if _body_size(assemble(text[:middle], subject, headers)) <= max_body_bytes:
                best = middle
                low = middle + 1
            else:
                high = middle - 1
        if best < len(text):
            text = text[:best]
            truncated = True
            payload = assemble(text, subject, headers)
    while headers and _body_size(payload) > max_body_bytes:
        headers.popitem()
        truncated = True
        payload = assemble(text, subject, headers)
    if _body_size(payload) > max_body_bytes:
        low, high, best = 0, len(subject), 0
        while low <= high:
            middle = (low + high) // 2
            if _body_size(assemble(text, subject[:middle], headers)) <= max_body_bytes:
                best = middle
                low = middle + 1
            else:
                high = middle - 1
        subject = subject[:best]
        truncated = True
        payload = assemble(text, subject, headers)
    if _body_size(payload) > max_body_bytes:
        subject = ""
        text = ""
        headers.clear()
        truncated = True
        payload = assemble(text, subject, headers)
    return payload, truncated
