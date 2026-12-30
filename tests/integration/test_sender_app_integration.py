"""G5 integration tests for the Sender App using a loopback aiosmtpd capture.

No real network or real email: the SMTP server binds 127.0.0.1 on an
ephemeral port and the control plane is an in-memory ``httpx.MockTransport``.
The fake "accept then raise" provider proves that an ambiguous send is
reported once as ``failed`` + ``definitive=false`` and never resent.
"""

from __future__ import annotations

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
                "enabled = false",
                'host = ""',
                "port = 993",
                'transport = "implicit_tls"',
                'username = ""',
                'password_env = "TEST_IMAP_PASSWORD"',
            ]
        )
        + "\n"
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
    ) -> None:
        self.gets = list(gets or [])
        self.deliveries = list(deliveries or [])
        self.get_count = 0
        self.delivery_payloads: list[dict[str, object]] = []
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
        return httpx.Response(404, json={"error": "not_found"})


def build_loop(
    config_path: Path,
    stub: ControlPlaneStub,
    *,
    smtp_factory=None,
    smtp_password: str | None = None,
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
        now=lambda: NOW,
        sleep=lambda _seconds: None,
        rng=random.Random(5),
    )


def whoami_transport(*, allowed: bool = True) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "tenant_id": "tenant-1",
                "token_id": "token-1",
                "token_name": "sender-integration",
                "scopes": ["outbox:read", "delivery:write"],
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
