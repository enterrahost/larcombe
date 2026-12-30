"""G5/G6 integration tests for the Sender App using loopback aiosmtpd capture.

No real network or real email: the SMTP server binds 127.0.0.1 on an
ephemeral port, IMAP is an injected fake connection, and the control plane is
an in-memory ``httpx.MockTransport``. G5 covers the SMTP send/ambiguity paths;
G6 covers IMAP reply polling, reply POST wire shape, pending-reply blocking,
restart dedupe and IMAP failure isolation.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import smtplib
import socket
import ssl
import uuid
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from pathlib import Path

import httpx
import pytest
from aiosmtpd.controller import Controller

from larcombe_sender.client import ControlPlaneClient
from larcombe_sender.config import load_config
from larcombe_sender.doctor import run_doctor
from larcombe_sender.imap_connection import MessageMeta
from larcombe_sender.imap_poller import ImapState, ImapStateStore, imap_account_hash
from larcombe_sender.journal import Journal, JournalEntry
from larcombe_sender.loop import SenderLoop

pytestmark = pytest.mark.gate_g5


@pytest.fixture(autouse=True)
def migrated_database() -> None:
    """Override the integration conftest's DB reset: these tests need no database.

    Without this no-op override, the autouse session fixture in
    ``tests/integration/conftest.py`` would drop and re-migrate
    ``larcombe_test`` merely to run aiosmtpd tests that never touch Postgres.
    """
    return None


NOW = datetime(2026, 12, 30, 10, 0, 0, tzinfo=UTC)
TOKEN = "integration-worker-token"
SMTP_PASSWORD = "integration-smtp-password"
IMAP_PASSWORD = "integration-imap-password"


class CaptureHandler:
    """aiosmtpd handler that records accepted messages without sending them."""

    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []

    async def handle_DATA(self, server, session, envelope) -> str:
        self.messages.append(
            {
                "mail_from": envelope.mail_from,
                "rcpt_tos": list(envelope.rcpt_tos),
                "content": envelope.content,
            }
        )
        return "250 Message accepted for delivery"


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def smtp_capture():
    """Start a local aiosmtpd capture server on 127.0.0.1 and stop it afterwards."""
    handler = CaptureHandler()
    port = _free_loopback_port()
    controller = Controller(handler, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        yield controller, handler, port
    finally:
        controller.stop()


def write_integration_config(
    tmp_path: Path,
    port: int,
    *,
    username: str | None = None,
    password_env: str | None = None,
    smtp_host: str = "127.0.0.1",
    transport: str = "none",
    imap_enabled: bool = False,
    imap_host: str = "",
    imap_username: str = "",
    imap_poll_seconds: int | None = None,
    imap_max_message_bytes: int | None = None,
) -> Path:
    state = tmp_path / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state, 0o700)
    provider_lines = [
        "[provider]",
        'type = "smtp"',
        f'host = "{smtp_host}"',
        f"port = {port}",
        f'transport = "{transport}"',
    ]
    if username is not None:
        provider_lines.append(f'username = "{username}"')
    if password_env is not None:
        provider_lines.append(f'password_env = "{password_env}"')
    text = (
        "\n".join(
            [
                "[control_plane]",
                'url = "http://127.0.0.1:8000/larcombe"',
                "timeout_seconds = 5",
                "verify_tls = true",
                "",
                "[sender]",
                'from = "Acme <hello@acme.example>"',
                'reply_to = "hello@acme.example"',
                "",
                *provider_lines,
                "",
                "[worker]",
                'token_env = "TEST_WORKER_TOKEN"',
                "poll_seconds = 15",
                "max_backoff_seconds = 300",
                f'state_dir = "{state}"',
                "",
                "[imap]",
                f"enabled = {'true' if imap_enabled else 'false'}",
                f'host = "{imap_host}"',
                "port = 993",
                'transport = "implicit_tls"',
                f'username = "{imap_username}"',
                'password_env = "TEST_IMAP_PASSWORD"',
            ]
        )
        + "\n"
    )
    extra_imap: list[str] = []
    if imap_poll_seconds is not None:
        extra_imap.append(f"poll_seconds = {imap_poll_seconds}")
    if imap_max_message_bytes is not None:
        extra_imap.append(f"max_message_bytes = {imap_max_message_bytes}")
    if extra_imap:
        text = text.replace(
            'password_env = "TEST_IMAP_PASSWORD"\n',
            'password_env = "TEST_IMAP_PASSWORD"\n' + "\n".join(extra_imap) + "\n",
            1,
        )
    path = tmp_path / "sender.toml"
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def outbox_payload(**overrides: object) -> dict[str, object]:
    message_id = str(uuid.uuid4())
    payload: dict[str, object] = {
        "id": message_id,
        "to": "recipient@acme.example",
        "subject": "A short hello from Acme",
        "body": (
            "Hello there,\n"
            "We are reaching out once about our service.\n"
            "Reply STOP to opt out.\n"
            "Acme Ltd, 1 Example Street, Example Town"
        ),
        "letter_body": (
            "Hello there,\n"
            "We are reaching out once about our service.\n"
            "Reply STOP to opt out.\n"
            "Acme Ltd, 1 Example Street, Example Town"
        ),
        "headers": {"X-Msg-Ref": message_id},
        "next_available_at": (NOW + timedelta(seconds=36)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attempt": 1,
        "idempotency_key": f"lease:{uuid.uuid4()}",
        "lease_expires_at": (NOW + timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    payload.update(overrides)
    return payload


class ControlPlaneStub:
    """In-memory worker API: queued GET responses and recorded delivery POSTs."""

    def __init__(
        self,
        *,
        gets: list[httpx.Response] | None = None,
        deliveries: list[httpx.Response] | None = None,
        replies: list[httpx.Response] | None = None,
    ) -> None:
        self.gets = list(gets or [])
        self.deliveries = list(deliveries or [])
        self.replies = list(replies or [])
        self.get_count = 0
        self.delivery_payloads: list[dict[str, object]] = []
        self.reply_payloads: list[dict[str, object]] = []
        self.reply_raw_bodies: list[bytes] = []
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if request.method == "GET" and path.endswith("/api/v1/outbox/next"):
            self.get_count += 1
            if self.gets:
                return self.gets.pop(0)
            return httpx.Response(204)
        if request.method == "POST" and path.endswith("/api/v1/delivery"):
            payload = json.loads(request.content.decode("utf-8"))
            self.delivery_payloads.append(payload)
            if self.deliveries:
                return self.deliveries.pop(0)
            return httpx.Response(200, json={"ok": True})
        if request.method == "POST" and path.endswith("/api/v1/replies"):
            self.reply_raw_bodies.append(request.content)
            payload = json.loads(request.content.decode("utf-8"))
            self.reply_payloads.append(payload)
            if self.replies:
                return self.replies.pop(0)
            return httpx.Response(201, json={"ok": True, "idempotent": False})
        return httpx.Response(404, json={"error": "not_found"})


def build_loop(
    config_path: Path,
    stub: ControlPlaneStub,
    *,
    smtp_factory=None,
    smtp_password: str | None = None,
    imap_password: str | None = None,
    imap_factory=None,
    now_fn=None,
) -> SenderLoop:
    config = load_config(config_path)
    client = ControlPlaneClient(
        config.control_plane.url,
        TOKEN,
        timeout_seconds=config.control_plane.timeout_seconds,
        verify_tls=config.control_plane.verify_tls,
        transport=httpx.MockTransport(stub.handler),
    )
    return SenderLoop(
        config,
        token=TOKEN,
        client=client,
        smtp_password=smtp_password,
        smtp_factory=smtp_factory,
        imap_password=imap_password,
        imap_factory=imap_factory,
        now=now_fn or (lambda: NOW),
        sleep=lambda _seconds: None,
        rng=random.Random(5),
    )


def whoami_transport(
    *, allowed: bool = True, scopes: list[str] | None = None
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "tenant_id": "tenant-1",
                "token_id": "token-1",
                "token_name": "sender-integration",
                "scopes": scopes
                if scopes is not None
                else ["outbox:read", "delivery:write", "replies:write"],
                "client_ip": "127.0.0.1",
                "allowed": allowed,
                "allowlist_count": 1 if allowed else 0,
                "rate_limit_per_minute": 60,
            },
        )

    return httpx.MockTransport(handler)


# ---------------------------------------------------------------------------
# Real loopback aiosmtpd
# ---------------------------------------------------------------------------


def test_aiosmtpd_capture_accepted_send_reports_sent(tmp_path: Path, smtp_capture) -> None:
    _controller, handler, port = smtp_capture
    config_path = write_integration_config(tmp_path, port)
    payload = outbox_payload()
    stub = ControlPlaneStub(gets=[httpx.Response(200, json=payload)])
    loop = build_loop(config_path, stub)

    assert loop.run_once() == 0

    assert len(handler.messages) == 1
    captured = handler.messages[0]
    assert captured["mail_from"] == "hello@acme.example"
    assert captured["rcpt_tos"] == ["recipient@acme.example"]
    parsed = BytesParser(policy=policy.default).parsebytes(captured["content"])  # type: ignore[arg-type]
    assert parsed["From"] == "Acme <hello@acme.example>"
    assert parsed["To"] == "recipient@acme.example"
    assert parsed["Reply-To"] == "hello@acme.example"
    assert parsed["Subject"] == "A short hello from Acme"
    assert parsed["Date"] == "Wed, 30 Dec 2026 10:00:00 +0000"
    assert parsed["Message-ID"].startswith("<") and parsed["Message-ID"].endswith("@acme.example>")
    assert parsed["X-Msg-Ref"] == payload["id"]
    assert parsed.get_content_type() == "text/plain"
    assert parsed.get_content_charset() == "utf-8"
    body = parsed.get_content()
    assert "Reply STOP to opt out." in body
    assert "Acme Ltd, 1 Example Street, Example Town" in body
    raw = parsed.as_string().lower()
    assert "text/html" not in raw and "multipart" not in raw

    assert len(stub.delivery_payloads) == 1
    report = stub.delivery_payloads[0]
    assert report["message_id"] == payload["id"]
    assert report["status"] == "sent"
    assert report["definitive"] is True
    assert report["provider_message_id"] == parsed["Message-ID"]
    assert report["idempotency_key"] == payload["idempotency_key"]
    journal_files = list((tmp_path / "state" / "reports").glob("*.json"))
    assert journal_files == []
    # Every HTTP request carried the bearer token; no provider secret was sent.
    assert stub.requests
    for request in stub.requests:
        assert request.headers.get("authorization") == f"Bearer {TOKEN}"
    assert "smtp" not in json.dumps(stub.delivery_payloads).lower()


def test_aiosmtpd_doctor_quits_without_sending_mail(tmp_path: Path, smtp_capture) -> None:
    _controller, handler, port = smtp_capture
    config_path = write_integration_config(tmp_path, port)
    report = run_doctor(
        config_path,
        env={"TEST_WORKER_TOKEN": TOKEN},
        http_transport=whoami_transport(),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 0, output
    assert handler.messages == []
    names = [check.name for check in report.checks]
    assert "smtp.connect" in names and "smtp.ehlo" in names
    assert "smtp.noop" in names and "smtp.quit" in names
    assert "smtp.login" not in names
    assert TOKEN not in output
    assert "[ok] imap:" in output


def test_aiosmtpd_orphan_sending_entry_is_never_resent(tmp_path: Path, smtp_capture) -> None:
    _controller, handler, port = smtp_capture
    config_path = write_integration_config(tmp_path, port)
    config = load_config(config_path)
    journal = Journal(config.worker.state_dir)
    journal.ensure_dirs()
    message_id = str(uuid.uuid4())
    stored = journal.write_new(
        JournalEntry(
            message_id=message_id,
            attempt=1,
            idempotency_key=f"lease:{uuid.uuid4()}",
            status="sending",
            definitive=None,
            provider_message_id=None,
            error_code=None,
            error=None,
            created_at=NOW.isoformat(),
        )
    )
    stub = ControlPlaneStub()
    loop = build_loop(config_path, stub)

    assert loop.run_once() == 0

    assert handler.messages == []  # an interrupted entry is never resent
    assert stub.delivery_payloads == [
        {
            "message_id": message_id,
            "status": "failed",
            "definitive": False,
            "error_code": "worker_interrupted",
            "error": "sender restarted before the delivery outcome was known",
            "idempotency_key": stored.idempotency_key,
        }
    ]
    assert list((config.worker.state_dir / "reports").glob("*.json")) == []
    assert stub.get_count == 1


# ---------------------------------------------------------------------------
# Fake provider: accepts DATA then raises (lost acceptance reply)
# ---------------------------------------------------------------------------


class AcceptThenRaiseSMTP:
    """Provider stand-in that records the accepted message then drops the reply."""

    def __init__(self) -> None:
        self.calls: list[object] = []
        self.accepted: list[bytes] = []
        self.transport_seen: str | None = None

    def ehlo(self):
        self.calls.append("ehlo")
        return (250, b"ok")

    def has_extn(self, name: str) -> bool:
        return True

    def starttls(self, context: ssl.SSLContext | None = None):
        self.calls.append("starttls")
        return (220, b"ready")

    def login(self, username: str, password: str):
        self.calls.append("login")
        return (235, b"ok")

    def mail(self, sender: str):
        self.calls.append(("mail", sender))
        return (250, b"ok")

    def rcpt(self, to: str):
        self.calls.append(("rcpt", to))
        return (250, b"ok")

    def data(self, payload: bytes):
        self.calls.append("data")
        self.accepted.append(payload)
        # The provider accepted DATA (we keep the message) but the 250 reply is
        # lost, so the client cannot know whether it was sent.
        raise smtplib.SMTPServerDisconnected("connection lost after accepting DATA")

    def quit(self):
        self.calls.append("quit")


def test_fake_provider_accept_then_raise_is_ambiguous_and_never_resent(tmp_path: Path) -> None:
    config_path = write_integration_config(
        tmp_path,
        587,
        username="apikey",
        password_env="TEST_SMTP_PASSWORD",
        smtp_host="smtp.example.test",
        transport="starttls",
    )
    fake = AcceptThenRaiseSMTP()
    seen_transport: list[str] = []

    def factory(host: str, port: int, timeout: float, transport: str, context: ssl.SSLContext):
        seen_transport.append(transport)
        return fake

    payload = outbox_payload()
    stub = ControlPlaneStub(gets=[httpx.Response(200, json=payload)])
    loop = build_loop(config_path, stub, smtp_factory=factory, smtp_password=SMTP_PASSWORD)
    assert loop.run_once() == 0

    assert seen_transport == ["starttls"]
    assert fake.calls.count("data") == 1
    assert len(fake.accepted) == 1
    assert ("mail", "hello@acme.example") in fake.calls
    assert ("rcpt", "recipient@acme.example") in fake.calls
    assert stub.delivery_payloads == [
        {
            "message_id": payload["id"],
            "status": "failed",
            "definitive": False,
            "provider_message_id": BytesParser(policy=policy.default).parsebytes(fake.accepted[0])[
                "Message-ID"
            ],
            "error_code": "disconnect_after_data",
            "error": "connection lost after accepting DATA",
            "idempotency_key": payload["idempotency_key"],
        }
    ]
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []

    # Server now has no work (possibly_sent is never re-leased): no resend.
    stub.gets.clear()
    assert loop.run_once() == 0
    assert fake.calls.count("data") == 1
    assert len(fake.accepted) == 1
    assert len(stub.delivery_payloads) == 1


# ---------------------------------------------------------------------------
# G6: IMAP reply polling and reporting (fake connection + MockTransport)
# ---------------------------------------------------------------------------


class FakeImap:
    """Minimal in-memory IMAP connection for the reply poller/doctor."""

    def __init__(
        self,
        *,
        uidvalidity: int = 100,
        highest: int = 0,
        search_result: list[int] | None = None,
        messages: dict[int, bytes] | None = None,
        sizes: dict[int, int] | None = None,
        connect_error: BaseException | None = None,
    ) -> None:
        self.uidvalidity = uidvalidity
        self.highest = highest
        self.search_result = list(search_result or [])
        self.messages = dict(messages or {})
        self.sizes = dict(sizes or {})
        self.connect_error = connect_error
        self.calls: list[object] = []
        self.marked_seen: list[int] = []

    def connect(self) -> None:
        self.calls.append("connect")
        if self.connect_error is not None:
            raise self.connect_error

    def login(self, username: str, password: str) -> None:
        self.calls.append(("login", username))

    def select(self, mailbox: str, readonly: bool = True) -> int:
        self.calls.append(("select", mailbox, readonly))
        return self.uidvalidity

    def highest_uid(self) -> int:
        self.calls.append("highest_uid")
        return self.highest

    def search_uids(self, start_uid: int) -> list[int]:
        self.calls.append(("search", start_uid))
        return list(self.search_result)

    def fetch_meta(self, uid: int) -> MessageMeta:
        self.calls.append(("fetch_meta", uid))
        raw = self.messages.get(uid, b"")
        return MessageMeta(uid=uid, size=self.sizes.get(uid, len(raw)), flags=frozenset())

    def fetch_raw(self, uid: int, max_bytes: int, oversized: bool) -> bytes:
        self.calls.append(("fetch_raw", uid, max_bytes, oversized))
        raw = self.messages.get(uid, b"")
        return raw[:max_bytes] if oversized else raw

    def mark_seen(self, uid: int) -> None:
        self.calls.append(("mark_seen", uid))
        self.marked_seen.append(uid)

    def noop(self) -> None:
        self.calls.append("noop")

    def logout(self) -> None:
        self.calls.append("logout")


def imap_factory(fake: object):
    def factory(config, timeout: float = 30.0):
        return fake

    return factory


def reply_raw(
    *,
    from_h: str = "Bob Example <bob@customer.test>",
    subject: str = "Re: hello",
    message_id: str | None = "<reply-1@example.test>",
    body: str = "Yes please, send more information.\n> quoted original reply",
) -> bytes:
    headers: list[str] = []
    if from_h:
        headers.append(f"From: {from_h}")
    headers.append("To: inbox@acme.example")
    headers.append(f"Subject: {subject}")
    if message_id is not None:
        headers.append(f"Message-ID: {message_id}")
    headers.extend(
        [
            "In-Reply-To: <orig@acme.example>",
            "MIME-Version: 1.0",
            'Content-Type: text/plain; charset="utf-8"',
            "Content-Transfer-Encoding: 8bit",
        ]
    )
    return ("\r\n".join(headers) + "\r\n\r\n" + body).encode("utf-8")


def _imap_state(config):
    store = ImapStateStore(config.worker.state_dir)
    return store.load(imap_account_hash(config.imap), "INBOX")


def test_imap_reply_end_to_end_with_mock_transport(tmp_path: Path) -> None:
    holder = {"now": NOW}
    config_path = write_integration_config(
        tmp_path,
        2525,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        imap_poll_seconds=60,
    )
    config = load_config(config_path)
    fake = FakeImap(uidvalidity=100, highest=5, search_result=[])
    stub = ControlPlaneStub()
    loop = build_loop(
        config_path,
        stub,
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory(fake),
        now_fn=lambda: holder["now"],
    )

    assert loop.run_once() == 0  # first run baselines to highest UID (5), no backlog
    assert stub.reply_payloads == []
    assert stub.get_count == 1
    assert _imap_state(config).last_uid == 5

    fake.search_result = [5, 6]  # n:* returns the old highest (5) too
    fake.messages[6] = reply_raw(
        message_id="<reply-6@example.test>",
        body="Yes please, tell me more.\n> quoted original reply",
    )
    holder["now"] = NOW + timedelta(seconds=61)
    assert loop.run_once() == 0

    assert len(stub.reply_payloads) == 1
    assert len(stub.reply_raw_bodies) == 1
    raw_body = stub.reply_raw_bodies[0]
    assert len(raw_body) <= 65536
    payload = stub.reply_payloads[0]
    assert json.loads(raw_body.decode("utf-8")) == payload
    assert payload["from"] == "bob@customer.test"
    assert payload["subject"] == "Re: hello"
    assert payload["message_ref"] is None
    assert payload["provider_message_id"] == "<reply-6@example.test>"
    assert payload["headers"]["In-Reply-To"] == "<orig@acme.example>"
    assert payload["headers"]["Message-ID"] == "<reply-6@example.test>"
    assert "Yes please, tell me more." in payload["text"]
    assert "> quoted original reply" in payload["text"]
    assert payload["truncated"] is False
    account_hash = imap_account_hash(config.imap)
    expected_key = (
        "reply:"
        + hashlib.sha256(
            f"larcombe-reply:{account_hash}:<reply-6@example.test>".encode()
        ).hexdigest()
    )
    assert payload["idempotency_key"] == expected_key

    reply_requests = [
        request for request in stub.requests if request.url.path.endswith("/api/v1/replies")
    ]
    assert len(reply_requests) == 1
    assert reply_requests[0].method == "POST"
    assert reply_requests[0].url.path == "/larcombe/api/v1/replies"
    assert reply_requests[0].headers.get("authorization") == f"Bearer {TOKEN}"
    assert reply_requests[0].headers.get("content-type", "").startswith("application/json")
    assert _imap_state(config).last_uid == 6
    assert ("select", "INBOX", True) in fake.calls
    assert "logout" in fake.calls


def test_pending_reply_blocks_outbox_and_restart_dedupes_same_key(tmp_path: Path) -> None:
    holder = {"now": NOW}
    config_path = write_integration_config(
        tmp_path,
        2525,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        imap_poll_seconds=60,
    )
    config = load_config(config_path)
    fake = FakeImap(uidvalidity=100, highest=10, search_result=[])
    stub = ControlPlaneStub(replies=[httpx.Response(500, json={"error": "server_error"})])
    loop = build_loop(
        config_path,
        stub,
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory(fake),
        now_fn=lambda: holder["now"],
    )
    assert loop.run_once() == 0  # baseline; outbox GET 204
    assert stub.get_count == 1

    fake.search_result = [10, 11]
    fake.messages[11] = reply_raw(message_id="<reply-11@example.test>")
    holder["now"] = NOW + timedelta(seconds=61)
    assert loop.run_once() == 1  # reply report 500 -> pending
    assert stub.get_count == 1  # pending reply blocks any new outbox lease
    assert len(stub.reply_payloads) == 1
    assert stub.delivery_payloads == []
    assert _imap_state(config).last_uid == 10  # cursor not advanced
    first_payload = stub.reply_payloads[0]

    # Restart in a new loop: cursor was not advanced, so UID 11 is refetched
    # and re-POSTed with the identical payload/idempotency key.
    fake2 = FakeImap(
        uidvalidity=100,
        highest=11,
        search_result=[10, 11],
        messages={11: reply_raw(message_id="<reply-11@example.test>")},
    )
    stub2 = ControlPlaneStub(replies=[httpx.Response(200, json={"ok": True, "idempotent": True})])
    loop2 = build_loop(
        config_path,
        stub2,
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory(fake2),
        now_fn=lambda: holder["now"],
    )
    assert loop2.run_once() == 0
    assert len(stub2.reply_payloads) == 1
    assert stub2.reply_payloads[0] == first_payload
    assert _imap_state(config).last_uid == 11
    assert stub2.get_count == 1  # report confirmed before outbox polling


def test_imap_failure_does_not_stop_smtp_delivery(tmp_path: Path, smtp_capture) -> None:
    _controller, handler, port = smtp_capture
    config_path = write_integration_config(
        tmp_path,
        port,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    fake = FakeImap(connect_error=ConnectionRefusedError("imap down"))
    payload = outbox_payload()
    stub = ControlPlaneStub(gets=[httpx.Response(200, json=payload)])
    loop = build_loop(
        config_path,
        stub,
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory(fake),
    )
    assert loop.run_once() == 0
    assert len(handler.messages) == 1
    assert handler.messages[0]["rcpt_tos"] == ["recipient@acme.example"]
    assert stub.delivery_payloads[0]["status"] == "sent"
    assert stub.delivery_payloads[0]["message_id"] == payload["id"]
    assert stub.reply_payloads == []
    assert fake.calls[0] == "connect"


def test_imap_large_reply_is_truncated_and_within_64kib_wire_cap(tmp_path: Path) -> None:
    config_path = write_integration_config(
        tmp_path,
        2525,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        imap_max_message_bytes=65536,
    )
    config = load_config(config_path)
    store = ImapStateStore(config.worker.state_dir)
    store.ensure_dirs()
    store.save(
        ImapState(
            version=1,
            account_hash=imap_account_hash(config.imap),
            mailbox="INBOX",
            uidvalidity=100,
            last_uid=10,
            updated_at=NOW.isoformat(),
        )
    )
    huge = reply_raw(message_id="<huge@example.test>", body='"' * 100000 + "\n> quoted")
    fake = FakeImap(
        uidvalidity=100,
        search_result=[11],
        messages={11: huge},
        sizes={11: len(huge)},
    )
    stub = ControlPlaneStub()
    loop = build_loop(
        config_path,
        stub,
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory(fake),
    )
    assert loop.run_once() == 0
    assert len(stub.reply_payloads) == 1
    assert len(stub.reply_raw_bodies[0]) <= 65536
    payload = stub.reply_payloads[0]
    assert payload["truncated"] is True
    assert len(payload["text"]) <= 32000
    assert ("fetch_raw", 11, 65536, True) in fake.calls
    assert _imap_state(config).last_uid == 11


class _DoctorSmtp:
    """SMTP fake for doctor: probes only, never MAIL/RCPT/DATA."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def ehlo(self):
        self.calls.append("ehlo")
        return (250, b"ok")

    def has_extn(self, name: str) -> bool:
        return True

    def starttls(self, context=None):
        self.calls.append("starttls")
        return (220, b"ready")

    def login(self, username: str, password: str):
        self.calls.append("login")
        return (235, b"ok")

    def noop(self):
        self.calls.append("noop")
        return (250, b"ok")

    def quit(self):
        self.calls.append("quit")
        return (221, b"bye")

    def mail(self, sender: str):
        raise AssertionError("doctor must not send MAIL")

    def rcpt(self, to: str):
        raise AssertionError("doctor must not send RCPT")

    def data(self, payload: bytes):
        raise AssertionError("doctor must not send DATA")


def test_doctor_with_imap_enabled_uses_readonly_probes(tmp_path: Path) -> None:
    config_path = write_integration_config(
        tmp_path,
        2525,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    fake_imap = FakeImap(uidvalidity=100, highest=0)
    fake_smtp = _DoctorSmtp()
    report = run_doctor(
        config_path,
        env={"TEST_WORKER_TOKEN": TOKEN, "TEST_IMAP_PASSWORD": IMAP_PASSWORD},
        http_transport=whoami_transport(scopes=["outbox:read", "delivery:write", "replies:write"]),
        smtp_factory=lambda *_args, **_kwargs: fake_smtp,
        imap_factory=imap_factory(fake_imap),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 0, output
    assert TOKEN not in output and IMAP_PASSWORD not in output
    assert "replies:write" in output
    assert ("select", "INBOX", True) in fake_imap.calls
    assert "connect" in fake_imap.calls and "noop" in fake_imap.calls
    assert "logout" in fake_imap.calls
    forbidden = {call[0] for call in fake_imap.calls if isinstance(call, tuple)}
    assert forbidden.isdisjoint({"search", "fetch_meta", "fetch_raw", "mark_seen"})
    assert "highest_uid" not in fake_imap.calls
    assert "data" not in fake_smtp.calls and "mail" not in fake_smtp.calls
