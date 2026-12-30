"""Durable 0600 journal of pending delivery reports.

The journal is an at-least-once *report* mechanism, not a message store: it
never contains body, subject, recipient or credentials. Entries are written
atomically (temp file + fsync + rename) so a crash before SMTP or before the
report is retained. A ``sending`` entry found at replay time means the
process died mid-send: it is converted to an ambiguous failure and reported,
never resent.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import uuid
from dataclasses import dataclass, replace
from pathlib import Path

from .config import check_state_dir_permissions, ensure_state_dir

logger = logging.getLogger("larcombe_sender.journal")

STATUSES = ("sending", "sent", "failed")
JOURNAL_KEYS = frozenset(
    {
        "message_id",
        "attempt",
        "idempotency_key",
        "status",
        "definitive",
        "provider_message_id",
        "error_code",
        "error",
        "created_at",
    }
)
_OPTIONAL_KEYS = (
    "definitive",
    "provider_message_id",
    "error_code",
    "error",
)


class JournalError(Exception):
    """Raised for an unreadable/invalid journal path (operator-safe message)."""


@dataclass(frozen=True)
class JournalEntry:
    """One pending or in-flight delivery report."""

    message_id: str
    attempt: int
    idempotency_key: str
    status: str
    definitive: bool | None
    provider_message_id: str | None
    error_code: str | None
    error: str | None
    created_at: str
    path: Path | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "message_id": self.message_id,
            "attempt": self.attempt,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "created_at": self.created_at,
        }
        for key in _OPTIONAL_KEYS:
            data[key] = getattr(self, key)
        return data

    def payload(self) -> dict[str, object]:
        """Return the POST /api/v1/delivery payload for this entry."""
        status = "failed" if self.status == "sending" else self.status
        payload: dict[str, object] = {
            "message_id": self.message_id,
            "status": status,
            "idempotency_key": self.idempotency_key,
        }
        if status == "sent":
            payload["definitive"] = True
        else:
            payload["definitive"] = bool(self.definitive)
        if self.provider_message_id:
            payload["provider_message_id"] = self.provider_message_id
        if self.error_code:
            payload["error_code"] = self.error_code
        if self.error:
            payload["error"] = self.error
        return payload


def _validate_entry(data: object, path: Path) -> JournalEntry:
    if not isinstance(data, dict):
        raise JournalError("journal entry is not an object")
    unknown = sorted(set(data) - JOURNAL_KEYS)
    if unknown:
        raise JournalError("journal entry has unexpected keys")
    required = ("message_id", "attempt", "idempotency_key", "status", "created_at")
    missing = [key for key in required if key not in data]
    if missing:
        raise JournalError("journal entry is missing required keys")
    message_id = data["message_id"]
    idem = data["idempotency_key"]
    created = data["created_at"]
    attempt = data["attempt"]
    status = data["status"]
    if not isinstance(message_id, str) or not message_id:
        raise JournalError("journal message_id is invalid")
    if not isinstance(idem, str) or not idem:
        raise JournalError("journal idempotency_key is invalid")
    if not isinstance(created, str) or not created:
        raise JournalError("journal created_at is invalid")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise JournalError("journal attempt is invalid")
    if status not in STATUSES:
        raise JournalError("journal status is invalid")
    definitive = data.get("definitive")
    if definitive is not None and not isinstance(definitive, bool):
        raise JournalError("journal definitive is invalid")
    provider_message_id = data.get("provider_message_id")
    error_code = data.get("error_code")
    error = data.get("error")
    for value in (provider_message_id, error_code, error):
        if value is not None and not isinstance(value, str):
            raise JournalError("journal text field is invalid")
    # The journal must never hold recipient data: no '@' in message ids, keys,
    # timestamps or error text. provider_message_id is the worker-generated
    # Message-ID (``<uuid@from-domain>``), so it alone may contain '@'.
    for value in (message_id, idem, created, error_code or "", error or ""):
        if "@" in value or "\x00" in value:
            raise JournalError("journal entry contains a forbidden value")
    if provider_message_id is not None and (
        "\x00" in provider_message_id or "\r" in provider_message_id or "\n" in provider_message_id
    ):
        raise JournalError("journal entry contains a forbidden value")
    return JournalEntry(
        message_id=message_id,
        attempt=attempt,
        idempotency_key=idem,
        status=status,
        definitive=definitive,
        provider_message_id=provider_message_id,
        error_code=error_code,
        error=error,
        created_at=created,
        path=path,
    )


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write(path: Path, entry: JournalEntry, *, mode: int = 0o600) -> None:
    directory = path.parent
    temp_path = directory / f".tmp-{uuid.uuid4().hex}"
    data = json.dumps(entry.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
    fd = os.open(str(temp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        _fsync_dir(directory)
    except BaseException:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise


class Journal:
    """File-based pending-report journal under ``state_dir``."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.reports_dir = self.state_dir / "reports"
        self.attention_dir = self.state_dir / "attention"

    def ensure_dirs(self) -> None:
        """Create/validate state_dir (0700) and the report directories."""
        ensure_state_dir(self.state_dir)
        for directory in (self.reports_dir, self.attention_dir):
            if not directory.exists():
                try:
                    directory.mkdir(mode=0o700)
                except OSError as exc:
                    raise JournalError(f"cannot create journal directory: {directory}") from exc
                try:
                    os.chmod(directory, 0o700)
                except OSError as exc:
                    raise JournalError(f"cannot set journal permissions: {directory}") from exc
            check_state_dir_permissions(directory)

    def write_new(self, entry: JournalEntry) -> JournalEntry:
        """Persist a new entry atomically and return it with its path."""
        self.ensure_dirs()
        path = self.reports_dir / f"{uuid.uuid4().hex}.json"
        stored = replace(entry, path=path)
        _atomic_write(path, stored)
        return stored

    def persist(self, entry: JournalEntry) -> JournalEntry:
        """Atomically rewrite an existing entry in place."""
        if entry.path is None:
            raise JournalError("journal entry has no path")
        _atomic_write(entry.path, entry)
        return entry

    def _quarantine(self, source: Path, *, prefix: str = "corrupt") -> Path:
        self.attention_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = self.attention_dir / f"{prefix}-{source.stem}-{uuid.uuid4().hex[:8]}.json"
        try:
            os.replace(source, target)
            os.chmod(target, 0o600)
            _fsync_dir(self.attention_dir)
            _fsync_dir(self.reports_dir)
        except OSError as exc:
            raise JournalError("cannot quarantine a bad journal entry") from exc
        return target

    def list_entries(self) -> list[JournalEntry]:
        """Return valid pending entries sorted by created_at; quarantine bad files."""
        if not self.reports_dir.exists():
            return []
        entries: list[JournalEntry] = []
        for path in sorted(self.reports_dir.glob("*.json")):
            try:
                raw = path.read_bytes()
                data = json.loads(raw.decode("utf-8"))
                entry = _validate_entry(data, path)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, JournalError) as exc:
                logger.warning("journal: quarantined unreadable entry (%s)", type(exc).__name__)
                try:
                    self._quarantine(path)
                except JournalError:
                    logger.warning("journal: quarantine failed; entry left in place")
                continue
            entries.append(entry)
        entries.sort(key=lambda item: (item.created_at, item.path.name if item.path else ""))
        return entries

    def convert_orphan_sending(self, entry: JournalEntry) -> JournalEntry:
        """Turn an interrupted ``sending`` entry into an ambiguous failure."""
        if entry.status != "sending":
            return entry
        converted = replace(
            entry,
            status="failed",
            definitive=False,
            error_code="worker_interrupted",
            error="sender restarted before the delivery outcome was known",
        )
        return self.persist(converted)

    def retire(self, entry: JournalEntry) -> None:
        """Remove a successfully reported entry."""
        if entry.path is None:
            return
        try:
            entry.path.unlink()
        except FileNotFoundError:
            return
        _fsync_dir(self.reports_dir)

    def move_to_attention(self, entry: JournalEntry) -> Path:
        """Move an entry needing operator attention out of the retry queue."""
        if entry.path is None:
            raise JournalError("journal entry has no path")
        self.attention_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = self.attention_dir / f"{entry.path.stem}.json"
        _atomic_write(target, replace(entry, path=target))
        try:
            entry.path.unlink()
        except FileNotFoundError:
            pass
        _fsync_dir(self.reports_dir)
        return target


def state_dir_is_secure(state_dir: Path) -> tuple[bool, str]:
    """Return whether ``state_dir`` exists with safe permissions and is writable."""
    try:
        info = state_dir.stat()
    except OSError:
        return False, "does not exist (run creates it with mode 0700)"
    if not stat.S_ISDIR(info.st_mode):
        return False, "not a directory"
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o077:
        return False, f"must not be group/world accessible (mode {mode:04o})"
    if not os.access(state_dir, os.W_OK | os.X_OK):
        return False, "not writable"
    return True, f"mode {mode:04o}, writable"
