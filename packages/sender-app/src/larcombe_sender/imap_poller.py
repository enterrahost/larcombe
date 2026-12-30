"""IMAP reply poller, UID state persistence and reply reporting.

State lives in ``state_dir/imap/<account_hash>.json`` (0600) and holds only
version/account_hash/mailbox/uidvalidity/last_uid/updated_at — never body,
From, subject, Message-ID or secrets. The cursor advances only after the
control plane accepts the reply (2xx); crash-after-accept simply refetches the
same UID and re-POSTs the same idempotency key. Permanent reply failures park
a content-free JSON record in ``state_dir/imap_attention/`` and advance.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from .client import ControlPlaneClient
from .config import ImapConfig, SenderAppConfig, check_state_dir_permissions, ensure_state_dir
from .imap_connection import ImapFactory, default_imap_factory
from .reply_parser import (
    MAX_FROM_CHARS,
    build_reply_payload,
    parse_reply_message,
    synthetic_provider_message_id,
)

logger = logging.getLogger("larcombe_sender.imap")

STATE_VERSION = 1
STATE_KEYS = frozenset(
    {"version", "account_hash", "mailbox", "uidvalidity", "last_uid", "updated_at"}
)
ATTENTION_KEYS = ("account_hash", "mailbox", "uidvalidity", "uid", "error_code", "status")


class ImapStateError(Exception):
    """Operator-safe local IMAP state error."""


def imap_account_hash(imap: ImapConfig) -> str:
    """Stable, PII-free account hash over host/port/username/mailbox/transport."""
    material = "larcombe-imap-account:" + "|".join(
        [
            imap.host.strip().lower(),
            str(imap.port),
            imap.username.strip().lower(),
            imap.mailbox,
            imap.transport,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ImapState:
    """Persisted UID cursor for one account/mailbox (no content or PII)."""

    version: int
    account_hash: str
    mailbox: str
    uidvalidity: int
    last_uid: int
    updated_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "account_hash": self.account_hash,
            "mailbox": self.mailbox,
            "uidvalidity": self.uidvalidity,
            "last_uid": self.last_uid,
            "updated_at": self.updated_at,
        }


def _validate_state(data: object, *, account_hash: str, mailbox: str) -> ImapState:
    if not isinstance(data, dict):
        raise ImapStateError("state is not an object")
    if set(data) != STATE_KEYS:
        raise ImapStateError("state keys are invalid")
    version = data["version"]
    state_hash = data["account_hash"]
    state_mailbox = data["mailbox"]
    uidvalidity = data["uidvalidity"]
    last_uid = data["last_uid"]
    updated_at = data["updated_at"]
    if isinstance(version, bool) or not isinstance(version, int) or version != STATE_VERSION:
        raise ImapStateError("state version is invalid")
    if not isinstance(state_hash, str) or state_hash != account_hash:
        raise ImapStateError("state account does not match")
    if not isinstance(state_mailbox, str) or state_mailbox != mailbox:
        raise ImapStateError("state mailbox does not match")
    for value in (uidvalidity, last_uid):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ImapStateError("state cursor is invalid")
    if not isinstance(updated_at, str) or not updated_at:
        raise ImapStateError("state timestamp is invalid")
    return ImapState(
        version=version,
        account_hash=state_hash,
        mailbox=state_mailbox,
        uidvalidity=uidvalidity,
        last_uid=last_uid,
        updated_at=updated_at,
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


def _atomic_write_json(path: Path, data: dict[str, object]) -> None:
    directory = path.parent
    temp_path = directory / f".tmp-{uuid.uuid4().hex}"
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    fd = os.open(str(temp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(raw)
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


class ImapStateStore:
    """0600 UID state files and content-free attention records."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.imap_dir = self.state_dir / "imap"
        self.attention_dir = self.state_dir / "imap_attention"

    def ensure_dirs(self) -> None:
        ensure_state_dir(self.state_dir)
        for directory in (self.imap_dir, self.attention_dir):
            if not directory.exists():
                try:
                    directory.mkdir(mode=0o700)
                except OSError as exc:
                    raise ImapStateError("cannot create IMAP state directory") from exc
                try:
                    os.chmod(directory, 0o700)
                except OSError as exc:
                    raise ImapStateError("cannot set IMAP state permissions") from exc
            check_state_dir_permissions(directory)

    def state_path(self, account_hash: str) -> Path:
        return self.imap_dir / f"{account_hash}.json"

    def load(self, account_hash: str, mailbox: str) -> ImapState | None:
        """Load state; quarantine corrupt/unreadable files and treat as first run."""
        path = self.state_path(account_hash)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_bytes().decode("utf-8"))
            return _validate_state(data, account_hash=account_hash, mailbox=mailbox)
        except Exception as exc:  # noqa: BLE001 - any bad state is quarantined
            logger.warning("imap: quarantining unreadable state (%s)", type(exc).__name__)
            try:
                self._quarantine(path)
            except Exception:  # noqa: BLE001
                logger.warning("imap: state quarantine failed")
            return None

    def save(self, state: ImapState) -> None:
        self.ensure_dirs()
        _atomic_write_json(self.state_path(state.account_hash), state.to_dict())

    def advance(
        self,
        *,
        account_hash: str,
        mailbox: str,
        uidvalidity: int,
        uid: int,
        now: datetime,
    ) -> ImapState:
        """Persist a new cursor after a 2xx reply report (or a safe skip)."""
        state = self.load(account_hash, mailbox)
        if state is not None and state.uidvalidity == uidvalidity:
            last_uid = max(state.last_uid, uid)
        else:
            last_uid = uid
        updated = ImapState(
            version=STATE_VERSION,
            account_hash=account_hash,
            mailbox=mailbox,
            uidvalidity=uidvalidity,
            last_uid=last_uid,
            updated_at=now.astimezone(UTC).isoformat(),
        )
        self.save(updated)
        return updated

    def park(
        self,
        *,
        account_hash: str,
        mailbox: str,
        uidvalidity: int,
        uid: int,
        error_code: str,
        status: int | None,
    ) -> Path:
        """Write a content-free attention record for a permanently failed reply."""
        self.ensure_dirs()
        record = {
            "account_hash": account_hash,
            "mailbox": mailbox,
            "uidvalidity": uidvalidity,
            "uid": uid,
            "error_code": error_code,
            "status": status,
        }
        target = (
            self.attention_dir
            / f"{account_hash[:16]}-{uidvalidity}-{uid}-{uuid.uuid4().hex[:8]}.json"
        )
        _atomic_write_json(target, record)
        return target

    def _quarantine(self, source: Path) -> Path:
        self.ensure_dirs()
        target = (
            self.attention_dir / f"corrupt-state-{source.stem[:16]}-{uuid.uuid4().hex[:8]}.json"
        )
        os.replace(source, target)
        os.chmod(target, 0o600)
        _fsync_dir(self.attention_dir)
        _fsync_dir(self.imap_dir)
        return target


@dataclass(frozen=True)
class PendingReply:
    """A parsed reply whose POST did not yet reach a 2xx (held in memory only)."""

    account_hash: str
    mailbox: str
    uidvalidity: int
    uid: int
    payload: dict[str, object]


@dataclass(frozen=True)
class PollResult:
    """Outcome of one IMAP poll or pending-reply retry."""

    kind: str  # disabled|baseline|empty|done|transient|auth|error
    processed: int = 0
    pending: PendingReply | None = None
    retry_after: float | None = None
    error_code: str | None = None


class ImapPoller:
    """One-shot IMAP poller and reply reporter for a single account."""

    def __init__(
        self,
        config: SenderAppConfig,
        *,
        client: ControlPlaneClient,
        password: str,
        imap_factory: ImapFactory | None = None,
        now: Any = None,
        store: ImapStateStore | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.config = config
        self._imap = config.imap
        self._client = client
        self._password = password
        self._factory = imap_factory or default_imap_factory
        self._now = now or (lambda: datetime.now(UTC))
        self._store = store or ImapStateStore(config.worker.state_dir)
        self._timeout = timeout
        self._account_hash = imap_account_hash(config.imap)

    # -- helpers -------------------------------------------------------------

    def _timestamp(self) -> str:
        return self._now().astimezone(UTC).isoformat()

    def _advance(self, uidvalidity: int, uid: int) -> None:
        self._store.advance(
            account_hash=self._account_hash,
            mailbox=self._imap.mailbox,
            uidvalidity=uidvalidity,
            uid=uid,
            now=self._now(),
        )

    def _park(self, uidvalidity: int, uid: int, error_code: str, status: int | None) -> None:
        try:
            self._store.park(
                account_hash=self._account_hash,
                mailbox=self._imap.mailbox,
                uidvalidity=uidvalidity,
                uid=uid,
                error_code=error_code,
                status=status,
            )
            logger.warning(
                "imap: parked uid=%s account=%s error_code=%s status=%s",
                uid,
                self._account_hash[:16],
                error_code,
                status,
            )
        except Exception as exc:  # noqa: BLE001 - never include content/secrets
            logger.warning("imap: could not park uid=%s (%s)", uid, type(exc).__name__)

    def _mark_seen_best_effort(self, uid: int) -> None:
        """Optional \\Seen after 2xx when the connection is no longer open."""
        if not self._imap.mark_seen:
            return
        conn = self._factory(self._imap, timeout=self._timeout)
        try:
            conn.connect()
            conn.login(self._imap.username, self._password)
            conn.select(self._imap.mailbox, readonly=False)
            conn.mark_seen(uid)
        except Exception as exc:  # noqa: BLE001 - cosmetic only, never block the report
            logger.warning("imap: mark_seen failed uid=%s (%s)", uid, type(exc).__name__)
        finally:
            try:
                conn.logout()
            except Exception:  # noqa: BLE001
                pass

    # -- public API ----------------------------------------------------------

    def poll_once(self) -> PollResult:
        """Connect, read new messages past the cursor, post and advance safely."""
        if not self._imap.enabled:
            return PollResult("disabled")
        conn = self._factory(self._imap, timeout=self._timeout)
        try:
            self._store.ensure_dirs()
            conn.connect()
            conn.login(self._imap.username, self._password)
            uidvalidity = conn.select(self._imap.mailbox, readonly=not self._imap.mark_seen)
            state = self._store.load(self._account_hash, self._imap.mailbox)
            if state is None or state.uidvalidity != uidvalidity:
                highest = conn.highest_uid()
                self._store.save(
                    ImapState(
                        version=STATE_VERSION,
                        account_hash=self._account_hash,
                        mailbox=self._imap.mailbox,
                        uidvalidity=uidvalidity,
                        last_uid=highest,
                        updated_at=self._timestamp(),
                    )
                )
                logger.info(
                    "imap: baseline account=%s uidvalidity=%s last_uid=%s",
                    self._account_hash[:16],
                    uidvalidity,
                    highest,
                )
                return PollResult("baseline")
            last_uid = state.last_uid
            candidates = sorted({uid for uid in conn.search_uids(last_uid + 1) if uid > last_uid})
            uids = candidates[: self._imap.max_messages_per_poll]
            if not uids:
                return PollResult("empty")
            processed = 0
            for uid in uids:
                meta = conn.fetch_meta(uid)
                flags = {flag.lower() for flag in meta.flags}
                if "\\sent" in flags or "\\draft" in flags:
                    self._advance(uidvalidity, uid)
                    processed += 1
                    continue
                # Treat an unknown RFC822.SIZE conservatively as oversized so the
                # fetch stays bounded and the result is marked truncated.
                oversized = meta.size is None or meta.size > self._imap.max_message_bytes
                raw = conn.fetch_raw(
                    uid, max_bytes=self._imap.max_message_bytes, oversized=oversized
                )
                try:
                    parsed = parse_reply_message(raw, config=self.config, raw_truncated=oversized)
                except Exception as exc:  # noqa: BLE001 - one broken message is parked
                    logger.warning("imap: parse failed uid=%s (%s)", uid, type(exc).__name__)
                    self._park(uidvalidity, uid, "parse_failed", None)
                    self._advance(uidvalidity, uid)
                    processed += 1
                    continue
                if parsed.own_outbound:
                    self._advance(uidvalidity, uid)
                    processed += 1
                    continue
                if not parsed.from_address:
                    self._park(uidvalidity, uid, "invalid_from", None)
                    self._advance(uidvalidity, uid)
                    processed += 1
                    continue
                if len(parsed.from_address) > MAX_FROM_CHARS:
                    self._park(uidvalidity, uid, "invalid_from", None)
                    self._advance(uidvalidity, uid)
                    processed += 1
                    continue
                try:
                    payload, truncated = build_reply_payload(
                        parsed,
                        account_hash=self._account_hash,
                        uidvalidity=uidvalidity,
                        uid=uid,
                    )
                except Exception as exc:  # noqa: BLE001 - payload problem is permanent
                    logger.warning(
                        "imap: payload build failed uid=%s (%s)", uid, type(exc).__name__
                    )
                    self._park(uidvalidity, uid, "payload_failed", None)
                    self._advance(uidvalidity, uid)
                    processed += 1
                    continue
                pending = PendingReply(
                    account_hash=self._account_hash,
                    mailbox=self._imap.mailbox,
                    uidvalidity=uidvalidity,
                    uid=uid,
                    payload=payload,
                )
                try:
                    response = self._client.post_reply(payload)
                except (httpx.HTTPError, OSError) as exc:
                    logger.warning(
                        "imap: reply report network error uid=%s (%s)", uid, type(exc).__name__
                    )
                    return PollResult("transient", processed=processed, pending=pending)
                status = response.status_code
                if 200 <= status < 300:
                    if self._imap.mark_seen:
                        try:
                            conn.mark_seen(uid)
                        except Exception as exc:  # noqa: BLE001 - cosmetic flag only
                            logger.warning(
                                "imap: mark_seen failed uid=%s (%s)", uid, type(exc).__name__
                            )
                    self._advance(uidvalidity, uid)
                    processed += 1
                    logger.info(
                        "imap: reply reported uid=%s status=%s truncated=%s",
                        uid,
                        status,
                        str(truncated).lower(),
                    )
                    continue
                if status in (401, 403):
                    logger.warning(
                        "imap: reply report refused uid=%s (HTTP %s %s); cursor kept",
                        uid,
                        status,
                        response.error_code or "",
                    )
                    return PollResult("auth", processed=processed, pending=pending)
                if status == 429 or 500 <= status < 600:
                    logger.warning("imap: reply report transient uid=%s (HTTP %s)", uid, status)
                    return PollResult(
                        "transient",
                        processed=processed,
                        pending=pending,
                        retry_after=response.retry_after,
                    )
                error_code = response.error_code or f"http_{status}"
                self._park(uidvalidity, uid, error_code, status)
                self._advance(uidvalidity, uid)
                processed += 1
                continue
            return PollResult("done", processed=processed)
        except Exception as exc:  # noqa: BLE001 - IMAP failure must not stop delivery
            logger.warning("imap: poll failed (%s)", type(exc).__name__)
            return PollResult("error", error_code=type(exc).__name__)
        finally:
            try:
                conn.logout()
            except Exception:  # noqa: BLE001
                pass

    def retry_pending(self, pending: PendingReply) -> PollResult:
        """Retry a pending reply POST in-process without reconnecting to IMAP."""
        try:
            response = self._client.post_reply(pending.payload)
        except (httpx.HTTPError, OSError) as exc:
            logger.warning(
                "imap: pending reply network error uid=%s (%s)",
                pending.uid,
                type(exc).__name__,
            )
            return PollResult("transient", pending=pending)
        status = response.status_code
        if 200 <= status < 300:
            try:
                self._store.advance(
                    account_hash=pending.account_hash,
                    mailbox=pending.mailbox,
                    uidvalidity=pending.uidvalidity,
                    uid=pending.uid,
                    now=self._now(),
                )
            except Exception as exc:  # noqa: BLE001 - keep pending until cursor persists
                logger.warning(
                    "imap: cursor persist failed uid=%s (%s)", pending.uid, type(exc).__name__
                )
                return PollResult("transient", pending=pending)
            if self._imap.mark_seen:
                self._mark_seen_best_effort(pending.uid)
            logger.info("imap: pending reply reported uid=%s status=%s", pending.uid, status)
            return PollResult("done", processed=1)
        if status in (401, 403):
            logger.warning(
                "imap: pending reply refused uid=%s (HTTP %s %s); cursor kept",
                pending.uid,
                status,
                response.error_code or "",
            )
            return PollResult("auth", pending=pending)
        if status == 429 or 500 <= status < 600:
            logger.warning("imap: pending reply transient uid=%s (HTTP %s)", pending.uid, status)
            return PollResult("transient", pending=pending, retry_after=response.retry_after)
        error_code = response.error_code or f"http_{status}"
        self._park(pending.uidvalidity, pending.uid, error_code, status)
        try:
            self._store.advance(
                account_hash=pending.account_hash,
                mailbox=pending.mailbox,
                uidvalidity=pending.uidvalidity,
                uid=pending.uid,
                now=self._now(),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "imap: cursor persist failed after parking uid=%s (%s)",
                pending.uid,
                type(exc).__name__,
            )
            return PollResult("transient", pending=pending)
        return PollResult("done", processed=1)


def synthetic_provider_id_for(account_hash: str, uidvalidity: int, uid: int) -> str:
    """Expose the synthetic provider id formula for tests/diagnostics."""
    return synthetic_provider_message_id(account_hash, uidvalidity, uid)
