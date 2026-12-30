"""Single-threaded Sender App loop: replay journal, replies, lease, send, report.

Cycle order (ADR 0008 §9.3): replay delivery reports, retry a pending reply
report, poll IMAP when due, then fetch/send/report one outbox message. A
pending transient reply report blocks new outbox leases. IMAP connection or
login failures back off without stopping SMTP delivery. Nothing here retries
an SMTP send; delivery reports are retried with the same idempotency key, and
``next_available_at`` is honoured *after* sending, before the next fetch.
"""

from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from .client import ControlPlaneClient
from .config import SenderAppConfig
from .errors import ConfigError, ProtocolError
from .imap_connection import ImapFactory
from .imap_poller import ImapPoller, PendingReply, PollResult
from .journal import Journal, JournalEntry
from .message import OutboxMessage, build_message, parse_outbox_message
from .redaction import sanitize_error
from .smtp_transport import SendResult, SmtpFactory, send_via_smtp

logger = logging.getLogger("larcombe_sender.loop")

Clock = Callable[[], datetime]
Sleeper = Callable[[float], None]


def utc_now() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


def compute_backoff(
    attempt: int,
    *,
    base: float = 1.0,
    cap: float = 300.0,
    rng: random.Random | None = None,
) -> float:
    """Return equal-jitter exponential backoff in ``[raw/2, raw]``, capped."""
    generator = rng or random.Random()
    raw = min(cap, base * (2 ** max(0, attempt)))
    return raw / 2.0 + generator.uniform(0.0, raw / 2.0)


@dataclass(frozen=True)
class CycleResult:
    """Outcome of one loop cycle and the delay before the next one."""

    exit_code: int
    action: str
    sleep_seconds: float | None = None


@dataclass(frozen=True)
class ReportOutcome:
    """How one POST /api/v1/delivery attempt ended."""

    kind: str  # "retired" | "transient" | "attention" | "auth"
    retry_after: float | None = None


class SenderLoop:
    """Sequential fetch -> journal -> SMTP -> report loop."""

    def __init__(
        self,
        config: SenderAppConfig,
        *,
        token: str,
        client: ControlPlaneClient,
        smtp_password: str | None = None,
        smtp_factory: SmtpFactory | None = None,
        imap_password: str | None = None,
        imap_factory: ImapFactory | None = None,
        journal: Journal | None = None,
        now: Clock = utc_now,
        sleep: Sleeper = time.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config
        self.client = client
        self._smtp_password = smtp_password
        self._smtp_factory = smtp_factory
        self.journal = journal or Journal(config.worker.state_dir)
        self._now = now
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._secrets = tuple(value for value in (token, smtp_password, imap_password) if value)
        self._failures = 0
        self._imap_poller: ImapPoller | None = None
        self._pending_reply: PendingReply | None = None
        self._next_imap_poll_at: datetime | None = None
        self._imap_failures = 0
        self._reply_failures = 0
        if config.imap.enabled:
            if not imap_password:
                raise ConfigError("IMAP is enabled but no IMAP password was supplied")
            self._imap_poller = ImapPoller(
                config,
                client=client,
                password=imap_password,
                imap_factory=imap_factory,
                now=now,
            )

    # -- public entry points -------------------------------------------------

    def run_once(self) -> int:
        """Run at most one replay/fetch/send/report cycle and return an exit code."""
        try:
            self.journal.ensure_dirs()
        except Exception as exc:  # noqa: BLE001 - safe failure
            logger.error("sender: state directory unusable (%s)", type(exc).__name__)
            return 2
        return self.run_cycle().exit_code

    def run_forever(self) -> int:
        """Run cycles until interrupted, sleeping between every cycle."""
        try:
            self.journal.ensure_dirs()
        except Exception as exc:  # noqa: BLE001 - safe failure
            logger.error("sender: state directory unusable (%s)", type(exc).__name__)
            return 2
        while True:
            try:
                result = self.run_cycle()
            except Exception as exc:  # noqa: BLE001 - keep the daemon alive, never busy-loop
                logger.error("sender: unexpected cycle failure (%s)", type(exc).__name__)
                result = self._transient("unexpected_error", None)
            if result.exit_code == 0:
                self._failures = 0
            delay = result.sleep_seconds
            if delay is None:
                delay = self.config.worker.poll_seconds
            if delay < 0:
                delay = 0.0
            if (
                result.exit_code == 0
                and self._imap_poller is not None
                and self._next_imap_poll_at is not None
            ):
                wait = (self._next_imap_poll_at - self._now()).total_seconds()
                if wait < 0:
                    wait = 0.0
                delay = min(delay, wait)
            logger.debug("sender: cycle action=%s sleep=%.1fs", result.action, delay)
            self._sleep(delay)

    # -- cycle internals -----------------------------------------------------

    def run_cycle(self) -> CycleResult:
        """One replay pass followed, if unblocked, by one fetch/send/report."""
        replay_block = self._replay_pending()
        if replay_block is not None:
            return replay_block

        reply_block = self._retry_pending_reply()
        if reply_block is not None:
            return reply_block
        imap_block = self._maybe_poll_imap()
        if imap_block is not None:
            return imap_block

        try:
            response = self.client.get_next()
        except (httpx.HTTPError, OSError) as exc:
            logger.warning("outbox: network error (%s)", type(exc).__name__)
            return self._transient("network_error", None)

        status = response.status_code
        if status == 204:
            delay = max(
                self.config.worker.poll_seconds,
                response.retry_after if response.retry_after is not None else 0.0,
            )
            return CycleResult(0, "idle", delay)
        if status in (401, 403):
            logger.warning(
                "outbox: control plane refused the worker (HTTP %s %s); check token/allowlist",
                status,
                response.error_code or "",
            )
            return CycleResult(3, "auth", self.config.worker.max_backoff_seconds)
        if status == 429:
            logger.warning("outbox: rate limited (HTTP 429)")
            return self._transient("rate_limited", response.retry_after)
        if 500 <= status < 600:
            logger.warning("outbox: control plane transient error (HTTP %s)", status)
            return self._transient("server_error", response.retry_after)
        if status != 200 or not isinstance(response.data, dict):
            logger.warning(
                "outbox: unexpected response (HTTP %s %s)", status, response.error_code or ""
            )
            return CycleResult(2, "protocol_error", self.config.worker.poll_seconds)

        try:
            outbox = parse_outbox_message(response.data)
        except ProtocolError as exc:
            logger.warning(
                "outbox: invalid lease response (%s)", sanitize_error(exc, self._secrets)
            )
            return CycleResult(2, "protocol_error", self.config.worker.poll_seconds)

        try:
            built = build_message(self.config.sender, outbox, now=self._now())
        except (ProtocolError, ValueError) as exc:
            logger.warning("outbox: cannot build message (%s)", sanitize_error(exc, self._secrets))
            return CycleResult(2, "protocol_error", self.config.worker.poll_seconds)

        entry = JournalEntry(
            message_id=outbox.id,
            attempt=outbox.attempt,
            idempotency_key=outbox.idempotency_key,
            status="sending",
            definitive=None,
            provider_message_id=None,
            error_code=None,
            error=None,
            created_at=self._now().astimezone(UTC).isoformat(),
        )
        try:
            entry = self.journal.write_new(entry)
        except Exception as exc:  # noqa: BLE001 - never send without a journal entry
            logger.error(
                "journal: cannot persist before SMTP (%s); not sending", type(exc).__name__
            )
            return CycleResult(2, "journal_error", self.config.worker.poll_seconds)

        logger.info("smtp: sending message_id=%s attempt=%s", outbox.id, outbox.attempt)
        try:
            result = send_via_smtp(
                self.config.provider,
                built.message,
                message_id=built.message_id,
                password=self._smtp_password,
                smtp_factory=self._smtp_factory,
            )
        except Exception as exc:  # noqa: BLE001 - fail safe: outcome unknown, never resend
            result = SendResult(
                status="failed",
                definitive=False,
                error_code="ambiguous_send_error",
                error=sanitize_error(exc, self._secrets) or "ambiguous send error",
            )
        logger.info(
            "smtp: outcome message_id=%s attempt=%s status=%s definitive=%s",
            outbox.id,
            outbox.attempt,
            result.status,
            str(result.definitive).lower(),
        )
        updated = replace(
            entry,
            status=result.status,
            definitive=result.definitive,
            provider_message_id=result.provider_message_id,
            error_code=result.error_code,
            error=sanitize_error(result.error, self._secrets) if result.error else None,
        )
        try:
            updated = self.journal.persist(updated)
        except Exception as exc:  # noqa: BLE001 - keep the sending entry; replay will be ambiguous
            logger.error("journal: cannot persist outcome (%s)", type(exc).__name__)
            return CycleResult(2, "journal_error", self.config.worker.poll_seconds)

        outcome = self._report_entry(updated)
        if outcome.kind == "retired":
            wait = self._post_send_wait(outbox)
            return CycleResult(0, "sent", wait)
        if outcome.kind == "attention":
            return CycleResult(2, "attention", self.config.worker.max_backoff_seconds)
        if outcome.kind == "auth":
            return CycleResult(3, "auth", self.config.worker.max_backoff_seconds)
        return self._transient("report_pending", outcome.retry_after)

    def _replay_pending(self) -> CycleResult | None:
        """Report pending journal entries; return a blocking result or None."""
        try:
            entries = self.journal.list_entries()
        except Exception as exc:  # noqa: BLE001 - unreadable directory blocks safely
            logger.error("journal: cannot list entries (%s)", type(exc).__name__)
            return CycleResult(2, "journal_error", self.config.worker.poll_seconds)
        if not entries:
            return None
        for entry in entries:
            if entry.status == "sending":
                try:
                    entry = self.journal.convert_orphan_sending(entry)
                except Exception as exc:  # noqa: BLE001
                    logger.error(
                        "journal: cannot convert interrupted entry (%s)", type(exc).__name__
                    )
                    return CycleResult(2, "journal_error", self.config.worker.poll_seconds)
                logger.warning(
                    "journal: interrupted send message_id=%s attempt=%s reported as ambiguous",
                    entry.message_id,
                    entry.attempt,
                )
            outcome = self._report_entry(entry)
            if outcome.kind == "retired":
                continue
            if outcome.kind == "attention":
                return CycleResult(2, "attention", self.config.worker.max_backoff_seconds)
            if outcome.kind == "auth":
                return CycleResult(3, "auth", self.config.worker.max_backoff_seconds)
            return self._transient("report_pending", outcome.retry_after)
        return None

    def _report_entry(self, entry: JournalEntry) -> ReportOutcome:
        """POST one delivery report and act on the response."""
        payload = entry.payload()
        try:
            response = self.client.post_delivery(payload)
        except (httpx.HTTPError, OSError) as exc:
            logger.warning(
                "delivery: network error message_id=%s (%s)", entry.message_id, type(exc).__name__
            )
            return ReportOutcome("transient")
        status = response.status_code
        if 200 <= status < 300:
            try:
                self.journal.retire(entry)
            except Exception as exc:  # noqa: BLE001 - at worst the report is replayed idempotently
                logger.warning(
                    "journal: could not retire entry message_id=%s (%s)",
                    entry.message_id,
                    type(exc).__name__,
                )
            logger.info(
                "delivery: reported message_id=%s attempt=%s status=%s",
                entry.message_id,
                entry.attempt,
                payload["status"],
            )
            return ReportOutcome("retired")
        if status in (401, 403):
            logger.warning(
                "delivery: control plane refused the worker (HTTP %s %s); check token/allowlist",
                status,
                response.error_code or "",
            )
            return ReportOutcome("auth")
        if status == 429:
            logger.warning("delivery: rate limited (HTTP 429)")
            return ReportOutcome("transient", retry_after=response.retry_after)
        if 500 <= status < 600:
            logger.warning(
                "delivery: control plane transient error (HTTP %s) message_id=%s",
                status,
                entry.message_id,
            )
            return ReportOutcome("transient", retry_after=response.retry_after)
        # 409 (conflict/mismatch/state), 404, other 4xx and stray redirects:
        # retrying cannot fix these. Park the entry for an operator and stop.
        try:
            target = self.journal.move_to_attention(entry)
            logger.warning(
                "delivery: report for message_id=%s needs operator attention "
                "(HTTP %s %s); moved to %s and not retried",
                entry.message_id,
                status,
                response.error_code or "unexpected_status",
                target.name,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "delivery: report for message_id=%s rejected "
                "(HTTP %s %s) and could not be parked (%s)",
                entry.message_id,
                status,
                response.error_code or "unexpected_status",
                type(exc).__name__,
            )
        return ReportOutcome("attention")

    # -- IMAP reply polling --------------------------------------------------

    def _imap_error_backoff(self, retry_after: float | None) -> float:
        delay = compute_backoff(
            self._imap_failures,
            base=1.0,
            cap=self.config.imap.max_backoff_seconds,
            rng=self._rng,
        )
        if retry_after is not None:
            delay = max(delay, retry_after)
        self._imap_failures += 1
        return delay

    def _reply_backoff(self, retry_after: float | None) -> float:
        delay = compute_backoff(
            self._reply_failures,
            base=1.0,
            cap=self.config.imap.max_backoff_seconds,
            rng=self._rng,
        )
        if retry_after is not None:
            delay = max(delay, retry_after)
        self._reply_failures += 1
        return delay

    def _retry_pending_reply(self) -> CycleResult | None:
        """Retry an un-reported reply; it blocks new outbox leases until accepted."""
        pending = self._pending_reply
        if pending is None or self._imap_poller is None:
            return None
        result = self._imap_poller.retry_pending(pending)
        if result.kind == "done":
            self._pending_reply = None
            self._reply_failures = 0
            self._next_imap_poll_at = self._now()
            return None
        if result.kind == "auth":
            delay = self._reply_backoff(None)
            return CycleResult(3, "reply_auth", delay)
        delay = self._reply_backoff(result.retry_after)
        return CycleResult(1, "reply_pending", delay)

    def _maybe_poll_imap(self) -> CycleResult | None:
        """Poll IMAP when due. IMAP errors back off but never block outbox work."""
        if self._imap_poller is None:
            return None
        now = self._now()
        if self._next_imap_poll_at is not None and now < self._next_imap_poll_at:
            return None
        result: PollResult = self._imap_poller.poll_once()
        if result.kind in ("disabled", "baseline", "empty", "done"):
            self._imap_failures = 0
            self._next_imap_poll_at = now + timedelta(seconds=self.config.imap.poll_seconds)
            return None
        if result.kind == "error":
            logger.warning(
                "imap: poll failed (%s); continuing with outbox", result.error_code or "error"
            )
            delay = self._imap_error_backoff(None)
            self._next_imap_poll_at = now + timedelta(seconds=delay)
            return None
        if result.kind == "auth":
            self._pending_reply = result.pending
            self._next_imap_poll_at = None
            delay = self._reply_backoff(None)
            return CycleResult(3, "reply_auth", delay)
        # A transient reply report is kept in memory and blocks outbox leases.
        self._pending_reply = result.pending
        self._next_imap_poll_at = None
        delay = self._reply_backoff(result.retry_after)
        return CycleResult(1, "reply_pending", delay)

    def _post_send_wait(self, outbox: OutboxMessage) -> float:
        """Sleep at least poll_seconds and until ``next_available_at`` if future."""
        poll = self.config.worker.poll_seconds
        if outbox.next_available_at is None:
            return poll
        wait = (outbox.next_available_at - self._now()).total_seconds()
        if wait <= 0:
            return poll
        return max(poll, min(wait, 86400.0))

    def _transient(self, action: str, retry_after: float | None) -> CycleResult:
        delay = compute_backoff(
            self._failures,
            base=1.0,
            cap=self.config.worker.max_backoff_seconds,
            rng=self._rng,
        )
        if retry_after is not None:
            delay = max(delay, retry_after)
        self._failures += 1
        return CycleResult(1, action, delay)


def safe_payload_keys(payload: dict[str, Any]) -> tuple[str, ...]:
    """Return sorted payload keys (used by tests/log-adjacent diagnostics)."""
    return tuple(sorted(payload))
