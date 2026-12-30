"""Stdlib ``imaplib`` IMAP connection adapter and read-only doctor probe.

Only the read paths needed for reply polling are exposed: connect/login,
readonly SELECT (EXAMINE) unless ``mark_seen`` is explicitly enabled, read
UIDVALIDITY, UID SEARCH, metadata/body FETCH using ``BODY.PEEK``, optional
``\\Seen`` on one UID after a 2xx reply report, NOOP and LOGOUT. There is no
EXPUNGE, no other STORE flags, no CREATE/DELETE/APPEND/COPY, and no message
modification in the doctor probe.
"""

from __future__ import annotations

import imaplib
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .config import ImapConfig
from .redaction import sanitize_error

ImapFactory = Callable[..., Any]


class ImapError(Exception):
    """Safe IMAP protocol/connection error (no server text or secrets)."""


@dataclass(frozen=True)
class MessageMeta:
    """Metadata fetched before deciding whether/how to download a message."""

    uid: int
    size: int | None
    flags: frozenset[str]


@dataclass(frozen=True)
class ImapStep:
    """One redacted doctor probe step."""

    name: str
    ok: bool
    detail: str = ""


def _quote_mailbox(mailbox: str) -> str:
    escaped = mailbox.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _flatten(data: object) -> bytes:
    chunks: list[bytes] = []

    def visit(item: object) -> None:
        if isinstance(item, bytes):
            chunks.append(item)
        elif isinstance(item, bytearray):
            chunks.append(bytes(item))
        elif isinstance(item, str):
            chunks.append(item.encode("utf-8", errors="replace"))
        elif isinstance(item, (list, tuple)):
            for entry in item:
                visit(entry)

    visit(data)
    return b" ".join(chunks)


def _parse_uids(typ: str, data: object) -> list[int]:
    if typ != "OK":
        raise ImapError("UID SEARCH failed")
    text = _flatten(data).decode("ascii", errors="ignore")
    uids: list[int] = []
    for token in text.split():
        if token.isdigit():
            uids.append(int(token))
    return sorted(set(uids))


def _extract_literal(data: object) -> bytes | None:
    """Return the message literal from an imaplib FETCH response."""
    found: list[bytes] = []
    if isinstance(data, (list, tuple)):
        for entry in data:
            if isinstance(entry, (list, tuple)) and len(entry) >= 2:
                literal = entry[1]
                if isinstance(literal, bytes):
                    found.append(literal)
                elif isinstance(literal, bytearray):
                    found.append(bytes(literal))
            elif isinstance(entry, bytes) and b"BODY[" in entry.upper():
                # No tuple literal (e.g. a fake server returning inline data).
                match = re.search(rb"\{(\d+)\}\r?\n", entry)
                if match:
                    found.append(entry[match.end() :])
    if not found:
        return None
    return found[0]


class StdlibImapConnection:
    """Thin wrapper over ``imaplib`` with a test-injectable module."""

    def __init__(
        self,
        config: ImapConfig,
        *,
        timeout: float = 30.0,
        imap_module: Any = imaplib,
    ) -> None:
        self._config = config
        self._timeout = timeout
        self._imap = imap_module
        self._conn: Any = None

    def _require_connection(self) -> Any:
        if self._conn is None:
            raise ImapError("IMAP connection is not open")
        return self._conn

    def connect(self) -> None:
        """Connect, verifying TLS; STARTTLS is mandatory for ``starttls``."""
        context = ssl.create_default_context()
        transport = self._config.transport
        if transport == "implicit_tls":
            self._conn = self._imap.IMAP4_SSL(
                self._config.host,
                self._config.port,
                ssl_context=context,
                timeout=self._timeout,
            )
        else:
            self._conn = self._imap.IMAP4(
                self._config.host, self._config.port, timeout=self._timeout
            )
            if transport == "starttls":
                self._conn.starttls(ssl_context=context)

    def login(self, username: str, password: str) -> None:
        conn = self._require_connection()
        typ, data = conn.login(username, password)
        if typ != "OK":
            raise ImapError("LOGIN failed")

    def select(self, mailbox: str, readonly: bool = True) -> int:
        """SELECT/EXAMINE the mailbox and return its UIDVALIDITY."""
        conn = self._require_connection()
        typ, data = conn.select(_quote_mailbox(mailbox), readonly=readonly)
        if typ != "OK":
            raise ImapError("SELECT failed")
        return self._uidvalidity(conn)

    def _uidvalidity(self, conn: Any) -> int:
        try:
            _typ, data = conn.response("UIDVALIDITY")
        except Exception as exc:  # noqa: BLE001 - normalized to safe error
            raise ImapError("UIDVALIDITY unavailable") from exc
        if not data:
            raise ImapError("UIDVALIDITY unavailable")
        for item in data if isinstance(data, (list, tuple)) else [data]:
            text = item.decode("ascii", errors="ignore") if isinstance(item, bytes) else str(item)
            match = re.search(r"\d+", text)
            if match:
                return int(match.group())
        raise ImapError("UIDVALIDITY unavailable")

    def highest_uid(self) -> int:
        """Return the highest UID currently in the selected mailbox (0 if empty)."""
        conn = self._require_connection()
        typ, data = conn.uid("SEARCH", None, "ALL")
        uids = _parse_uids(typ, data)
        return max(uids) if uids else 0

    def search_uids(self, start_uid: int) -> list[int]:
        """Return UIDs in the ``start_uid:*`` set (caller filters > last_uid)."""
        conn = self._require_connection()
        typ, data = conn.uid("SEARCH", None, "UID", f"{start_uid}:*")
        return _parse_uids(typ, data)

    def fetch_meta(self, uid: int) -> MessageMeta:
        """Fetch RFC822.SIZE and FLAGS without downloading or marking the body."""
        conn = self._require_connection()
        typ, data = conn.uid("FETCH", str(uid), "(UID RFC822.SIZE FLAGS)")
        if typ != "OK":
            raise ImapError("FETCH metadata failed")
        text = _flatten(data)
        size_match = re.search(rb"RFC822\.SIZE\s+(\d+)", text, re.IGNORECASE)
        size = int(size_match.group(1)) if size_match else None
        flags_match = re.search(rb"FLAGS\s*\(([^)]*)\)", text, re.IGNORECASE)
        flags: set[str] = set()
        if flags_match:
            for flag in flags_match.group(1).decode("ascii", errors="ignore").split():
                flags.add(flag.lower())
        return MessageMeta(uid=uid, size=size, flags=frozenset(flags))

    def fetch_raw(self, uid: int, max_bytes: int, oversized: bool) -> bytes:
        """Fetch with BODY.PEEK[] (bounded partial when the message is oversized)."""
        conn = self._require_connection()
        if oversized:
            query = f"(UID BODY.PEEK[]<0.{max_bytes}>)"
        else:
            query = "(UID BODY.PEEK[])"
        typ, data = conn.uid("FETCH", str(uid), query)
        if typ != "OK":
            raise ImapError("FETCH body failed")
        literal = _extract_literal(data)
        if literal is None:
            raise ImapError("FETCH body returned no literal")
        return literal

    def mark_seen(self, uid: int) -> None:
        """Set only ``\\Seen`` on one UID (used only after a 2xx reply report)."""
        conn = self._require_connection()
        typ, data = conn.uid("STORE", str(uid), "+FLAGS.SILENT", "(\\Seen)")
        if typ != "OK":
            raise ImapError("STORE \\Seen failed")

    def noop(self) -> None:
        conn = self._require_connection()
        typ, data = conn.noop()
        if typ != "OK":
            raise ImapError("NOOP failed")

    def logout(self) -> None:
        """Best-effort LOGOUT."""
        if self._conn is not None:
            self._conn.logout()


def default_imap_factory(config: ImapConfig, timeout: float = 30.0) -> StdlibImapConnection:
    """Return the default stdlib IMAP connection for ``config``."""
    return StdlibImapConnection(config, timeout=timeout)


def check_imap(
    config: ImapConfig,
    *,
    password: str | None = None,
    imap_factory: ImapFactory | None = None,
) -> list[ImapStep]:
    """Run the read-only doctor IMAP probe: connect/login/SELECT/NOOP/LOGOUT.

    Never searches, fetches message content, changes flags or stores anything.
    """
    factory = imap_factory or default_imap_factory
    secrets = (password,) if password else ()
    steps: list[ImapStep] = []
    try:
        conn = factory(config, timeout=30.0)
    except Exception as exc:  # noqa: BLE001 - report, never crash doctor
        steps.append(
            ImapStep("imap.connect", False, sanitize_error(exc, secrets) or "connection failed")
        )
        return steps
    try:
        conn.connect()
    except Exception as exc:  # noqa: BLE001
        steps.append(
            ImapStep("imap.connect", False, sanitize_error(exc, secrets) or "connection failed")
        )
        return steps
    steps.append(
        ImapStep(
            "imap.connect",
            True,
            f"connected to {config.host}:{config.port} ({config.transport})",
        )
    )
    failed = False
    active = "imap.login"
    try:
        conn.login(config.username, password or "")
        steps.append(ImapStep("imap.login", True, "authentication accepted"))
        active = "imap.select"
        conn.select(config.mailbox, readonly=True)
        steps.append(ImapStep("imap.select", True, "mailbox selected read-only"))
        active = "imap.noop"
        conn.noop()
        steps.append(ImapStep("imap.noop", True, "NOOP accepted"))
    except Exception as exc:  # noqa: BLE001 - report, never crash doctor
        steps.append(ImapStep(active, False, sanitize_error(exc, secrets) or "probe failed"))
        failed = True
    finally:
        try:
            conn.logout()
            steps.append(ImapStep("imap.logout", True, "LOGOUT completed"))
        except Exception as exc:  # noqa: BLE001
            if not failed:
                steps.append(
                    ImapStep("imap.logout", False, sanitize_error(exc, secrets) or "LOGOUT failed")
                )
    return steps
