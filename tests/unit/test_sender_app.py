"""G5 unit tests for the tenant Sender App (``larcombe_sender``).

No network, no real email: SMTP and the control plane are fakes; clock,
sleeper and RNG are injected so no test sleeps. Covers TOML config and
permission/TLS rules, env-only secrets and redaction, message construction
and header-injection rejection, the SMTP outcome classification matrix,
the 0600 journal and orphan-``sending`` handling, backoff, the loop's
fetch/send/report behaviour, doctor checks and the CLI exit codes.
"""

from __future__ import annotations

import json
import os
import random
import smtplib
import ssl
import uuid
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from pathlib import Path

import httpx
import pytest

from larcombe_sender import cli
from larcombe_sender.client import HttpResponse
from larcombe_sender.config import (
    ConfigError,
    SenderAppConfig,
    load_config,
    resolve_env_secret,
)
from larcombe_sender.doctor import run_doctor
from larcombe_sender.errors import ProtocolError
from larcombe_sender.journal import Journal, JournalEntry, state_dir_is_secure
from larcombe_sender.loop import SenderLoop, compute_backoff
from larcombe_sender.message import build_message, generate_message_id, parse_outbox_message
from larcombe_sender.redaction import sanitize_error
from larcombe_sender.smtp_transport import check_smtp, send_via_smtp

pytestmark = pytest.mark.gate_g5

NOW = datetime(2026, 12, 30, 10, 0, 0, tzinfo=UTC)
TOKEN = "worker-secret-token-value"
SMTP_PASSWORD = "smtp-secret-password-value"
ENV = {"TEST_WORKER_TOKEN": TOKEN, "TEST_SMTP_PASSWORD": SMTP_PASSWORD}


def config_text(
    tmp_path: Path,
    *,
    cp_url: str = "https://control.example.test/larcombe",
    cp_timeout: float = 15,
    verify_tls: bool = True,
    sender_from: str = "Acme <hello@acme.example>",
    reply_to: str | None = "hello@acme.example",
    provider_type: str = "smtp",
    smtp_host: str = "smtp.example.test",
    smtp_port: int | None = 587,
    transport: str = "starttls",
    username: str | None = "apikey",
    password_env: str | None = "TEST_SMTP_PASSWORD",
    token_env: str = "TEST_WORKER_TOKEN",
    poll_seconds: float | None = 15,
    max_backoff_seconds: float | None = 300,
    state_dir: Path | None = None,
    imap_enabled: bool = False,
    include_imap: bool = True,
) -> str:
    directory = state_dir or (tmp_path / "state")
    lines = [
        "[control_plane]",
        f'url = "{cp_url}"',
        f"timeout_seconds = {cp_timeout}",
        f"verify_tls = {'true' if verify_tls else 'false'}",
        "",
        "[sender]",
        f'from = "{sender_from}"',
    ]
    if reply_to is not None:
        lines.append(f'reply_to = "{reply_to}"')
    lines += ["", "[provider]", f'type = "{provider_type}"', f'host = "{smtp_host}"']
    if smtp_port is not None:
        lines.append(f"port = {smtp_port}")
    lines.append(f'transport = "{transport}"')
    if username is not None:
        lines.append(f'username = "{username}"')
    if password_env is not None:
        lines.append(f'password_env = "{password_env}"')
    lines += ["", "[worker]", f'token_env = "{token_env}"']
    if poll_seconds is not None:
        lines.append(f"poll_seconds = {poll_seconds}")
    if max_backoff_seconds is not None:
        lines.append(f"max_backoff_seconds = {max_backoff_seconds}")
    lines.append(f'state_dir = "{directory}"')
    if include_imap:
        lines += [
            "",
            "[imap]",
            f"enabled = {'true' if imap_enabled else 'false'}",
            'host = ""',
            "port = 993",
            'transport = "implicit_tls"',
            'username = ""',
            'password_env = "TEST_IMAP_PASSWORD"',
        ]
    return "\n".join(lines) + "\n"


def write_config(tmp_path: Path, *, mode: int = 0o600, **overrides: object) -> Path:
    path = tmp_path / "sender.toml"
    path.write_text(config_text(tmp_path, **overrides), encoding="utf-8")  # type: ignore[arg-type]
    os.chmod(path, mode)
    return path


def outbox_payload(**overrides: object) -> dict[str, object]:
    message_id = str(uuid.uuid4())
    payload: dict[str, object] = {
        "id": message_id,
        "to": "recipient@acme.example",
        "subject": "A short hello",
        "body": "Hello there.\nReply STOP to opt out.",
        "letter_body": "Hello there.\nReply STOP to opt out.",
        "headers": {"X-Msg-Ref": message_id},
        "next_available_at": (NOW + timedelta(seconds=36)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attempt": 1,
        "idempotency_key": f"lease:{uuid.uuid4()}",
        "lease_expires_at": (NOW + timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    payload.update(overrides)
    return payload


class FakeSMTP:
    """Small stand-in for smtplib.SMTP/SMTP_SSL that records every call."""

    def __init__(
        self,
        *,
        ehlo_result: tuple[int, bytes] = (250, b"ok"),
        has_starttls: bool = True,
        starttls_error: BaseException | None = None,
        login_error: BaseException | None = None,
        mail_result: tuple[int, bytes] = (250, b"ok"),
        mail_error: BaseException | None = None,
        rcpt_result: tuple[int, bytes] = (250, b"ok"),
        rcpt_error: BaseException | None = None,
        data_error: BaseException | None = None,
        noop_error: BaseException | None = None,
        on_data: object | None = None,
    ) -> None:
        self.calls: list[object] = []
        self.data_payloads: list[bytes] = []
        self._ehlo_result = ehlo_result
        self._has_starttls = has_starttls
        self._starttls_error = starttls_error
        self._login_error = login_error
        self._mail_result = mail_result
        self._mail_error = mail_error
        self._rcpt_result = rcpt_result
        self._rcpt_error = rcpt_error
        self._data_error = data_error
        self._noop_error = noop_error
        self._on_data = on_data
        self.starttls_context: ssl.SSLContext | None = None

    def ehlo(self) -> tuple[int, bytes]:
        self.calls.append("ehlo")
        return self._ehlo_result

    def has_extn(self, name: str) -> bool:
        self.calls.append(f"has_extn:{name}")
        return self._has_starttls

    def starttls(self, context: ssl.SSLContext | None = None) -> tuple[int, bytes]:
        self.calls.append("starttls")
        self.starttls_context = context
        if self._starttls_error is not None:
            raise self._starttls_error
        return (220, b"ready")

    def login(self, username: str, password: str) -> tuple[int, bytes]:
        self.calls.append("login")
        if self._login_error is not None:
            raise self._login_error
        return (235, b"ok")

    def mail(self, sender: str) -> tuple[int, bytes]:
        self.calls.append(("mail", sender))
        if self._mail_error is not None:
            raise self._mail_error
        return self._mail_result

    def rcpt(self, to: str) -> tuple[int, bytes]:
        self.calls.append(("rcpt", to))
        if self._rcpt_error is not None:
            raise self._rcpt_error
        return self._rcpt_result

    def data(self, payload: bytes) -> tuple[int, bytes]:
        self.calls.append("data")
        self.data_payloads.append(payload)
        if self._on_data is not None:
            self._on_data(payload)  # type: ignore[operator]
        if self._data_error is not None:
            raise self._data_error
        return (250, b"queued")

    def noop(self) -> tuple[int, bytes]:
        self.calls.append("noop")
        if self._noop_error is not None:
            raise self._noop_error
        return (250, b"ok")

    def quit(self) -> tuple[int, bytes]:
        self.calls.append("quit")
        return (221, b"bye")


def factory_for(fake: object, records: list[dict[str, object]] | None = None):
    def factory(host: str, port: int, timeout: float, transport: str, tls_context: ssl.SSLContext):
        if records is not None:
            records.append(
                {
                    "host": host,
                    "port": port,
                    "timeout": timeout,
                    "transport": transport,
                    "tls_context": tls_context,
                }
            )
        if isinstance(fake, BaseException):
            raise fake
        return fake

    return factory


class FakeCP:
    """Control plane stand-in returning queued responses and recording payloads."""

    def __init__(
        self,
        *,
        gets: list[HttpResponse] | None = None,
        deliveries: list[HttpResponse] | None = None,
    ):
        self._gets = list(gets or [])
        self._deliveries = list(deliveries or [])
        self.get_count = 0
        self.delivery_payloads: list[dict[str, object]] = []

    def get_next(self) -> HttpResponse:
        self.get_count += 1
        return self._gets.pop(0) if self._gets else HttpResponse(204)

    def post_delivery(self, payload: dict[str, object]) -> HttpResponse:
        self.delivery_payloads.append(payload)
        return self._deliveries.pop(0) if self._deliveries else HttpResponse(200, {"ok": True})


def make_loop(
    tmp_path: Path,
    cp: object,
    *,
    smtp_factory: object | None = None,
    now: datetime = NOW,
    rng: random.Random | None = None,
    **config_overrides: object,
) -> SenderLoop:
    path = write_config(tmp_path, **config_overrides)
    config = load_config(path)
    return SenderLoop(
        config,
        token=TOKEN,
        client=cp,  # type: ignore[arg-type]
        smtp_password=SMTP_PASSWORD,
        smtp_factory=smtp_factory,  # type: ignore[arg-type]
        now=lambda: now,
        sleep=lambda _seconds: None,
        rng=rng or random.Random(11),
    )


# ---------------------------------------------------------------------------
# Configuration, permissions, env secrets and redaction
# ---------------------------------------------------------------------------


def test_config_loads_and_applies_defaults(tmp_path: Path) -> None:
    path = write_config(tmp_path, smtp_port=None, poll_seconds=None, max_backoff_seconds=None)
    config = load_config(path)
    assert isinstance(config, SenderAppConfig)
    assert config.control_plane.url == "https://control.example.test/larcombe"
    assert config.control_plane.verify_tls is True
    assert config.sender.from_header == "Acme <hello@acme.example>"
    assert config.sender.from_address == "hello@acme.example"
    assert config.sender.reply_to == "hello@acme.example"
    assert config.provider.type == "smtp"
    assert config.provider.transport == "starttls"
    assert config.provider.port == 587
    assert config.provider.password_env == "TEST_SMTP_PASSWORD"
    assert config.worker.poll_seconds == 15.0
    assert config.worker.max_backoff_seconds == 300.0
    assert config.imap.enabled is False
    assert config.required_env_names() == ("TEST_WORKER_TOKEN", "TEST_SMTP_PASSWORD")


def test_config_rejects_group_or_world_readable_file(tmp_path: Path) -> None:
    for mode in (0o640, 0o644, 0o604, 0o660):
        path = write_config(tmp_path, mode=mode)
        with pytest.raises(ConfigError, match="group/world"):
            load_config(path)


def test_config_rejects_unknown_section_and_unknown_key(tmp_path: Path) -> None:
    path = write_config(tmp_path)
    text = path.read_text() + "\n[extra]\nx = 1\n"
    path.write_text(text)
    os.chmod(path, 0o600)
    with pytest.raises(ConfigError, match="unknown section"):
        load_config(path)

    path = write_config(tmp_path)
    path.write_text(
        path.read_text().replace("timeout_seconds = 15", "timeout_seconds = 15\nbogus = 1")
    )
    os.chmod(path, 0o600)
    with pytest.raises(ConfigError, match="unknown key"):
        load_config(path)


def test_config_refuses_http_and_unverified_tls_outside_loopback(tmp_path: Path) -> None:
    path = write_config(tmp_path, cp_url="http://control.example.test/larcombe")
    with pytest.raises(ConfigError, match="https"):
        load_config(path)

    path = write_config(tmp_path, verify_tls=False)
    with pytest.raises(ConfigError, match="verify_tls=false"):
        load_config(path)

    # Loopback may use http/verify_tls=false for local tests.
    loopback = write_config(tmp_path, cp_url="http://127.0.0.1:8000", verify_tls=False)
    config = load_config(loopback)
    assert config.control_plane.url == "http://127.0.0.1:8000"
    assert config.control_plane.verify_tls is False


def test_config_refuses_plaintext_smtp_outside_loopback(tmp_path: Path) -> None:
    path = write_config(tmp_path, transport="none", smtp_host="smtp.example.test")
    with pytest.raises(ConfigError, match="only for a loopback host"):
        load_config(path)

    loopback = write_config(tmp_path, transport="none", smtp_host="127.0.0.1", smtp_port=2525)
    config = load_config(loopback)
    assert config.provider.transport == "none"
    assert config.provider.host == "127.0.0.1"


def test_config_requires_imap_disabled_at_g5(tmp_path: Path) -> None:
    path = write_config(tmp_path, imap_enabled=True)
    with pytest.raises(ConfigError, match="imap"):
        load_config(path)


def test_config_validates_env_names_and_credentials(tmp_path: Path) -> None:
    path = write_config(tmp_path, token_env="not a valid name")
    with pytest.raises(ConfigError, match="environment variable name"):
        load_config(path)

    path = write_config(tmp_path, password_env=None)
    with pytest.raises(ConfigError, match="password_env"):
        load_config(path)

    # No username means no password env is required.
    path = write_config(tmp_path, username=None, password_env=None)
    config = load_config(path)
    assert config.provider.username is None
    assert config.required_env_names() == ("TEST_WORKER_TOKEN",)


def test_config_rejects_header_injection_in_sender_identity(tmp_path: Path) -> None:
    path = write_config(tmp_path, sender_from="Acme <hello@acme.example>\\nBcc: evil@example.test")
    with pytest.raises(ConfigError):
        load_config(path)


def test_config_summary_and_repr_never_contain_secret_values(tmp_path: Path) -> None:
    path = write_config(tmp_path)
    config = load_config(path)
    summary = config.redacted_summary()
    representation = repr(config)
    for secret in (TOKEN, SMTP_PASSWORD):
        assert secret not in summary
        assert secret not in representation
    assert "TEST_WORKER_TOKEN" in summary
    assert "TEST_SMTP_PASSWORD" in summary


def test_resolve_env_secret_reports_name_not_value() -> None:
    assert resolve_env_secret("TEST_WORKER_TOKEN", ENV, purpose="worker token") == TOKEN
    with pytest.raises(ConfigError) as excinfo:
        resolve_env_secret("MISSING_TOKEN_NAME", ENV, purpose="worker token")
    message = str(excinfo.value)
    assert "MISSING_TOKEN_NAME" in message
    assert TOKEN not in message


def test_sanitize_error_redacts_email_secret_and_control_chars() -> None:
    raw = (
        "550 5.1.1 <bob@example.test> rejected; password=hunter2\r\n"
        "Authorization: Bearer abc123secret token abc123secret"
    )
    cleaned = sanitize_error(raw, ("hunter2", "abc123secret"))
    assert "@" not in cleaned
    assert "hunter2" not in cleaned
    assert "abc123secret" not in cleaned
    assert "\n" not in cleaned and "\r" not in cleaned
    assert len(cleaned) <= 500
    long_cleaned = sanitize_error("x" * 700)
    assert len(long_cleaned) <= 500


def test_sanitize_error_redacts_any_at_token_without_dotted_domain() -> None:
    for raw in (
        "550 5.1.1 user@localhost: mailbox unavailable",
        "relay said user@localhost is unknown",
        "bad address <@localhost>",
        "banner @ relay",
        "weird a@b@c token",
    ):
        assert "@" not in sanitize_error(raw), raw
    cleaned = sanitize_error("550 5.1.1 user@localhost: mailbox unavailable")
    assert "[redacted-email]" in cleaned
    assert "user@localhost" not in cleaned
    assert "user" not in cleaned and "localhost" not in cleaned


# ---------------------------------------------------------------------------
# Outbox parsing and message construction
# ---------------------------------------------------------------------------


def test_parse_outbox_message_accepts_valid_payload() -> None:
    payload = outbox_payload()
    parsed = parse_outbox_message(payload)
    assert parsed.id == payload["id"]
    assert parsed.to == "recipient@acme.example"
    assert parsed.letter_body == payload["letter_body"]
    assert parsed.headers == {"X-Msg-Ref": payload["id"]}
    assert parsed.attempt == 1
    assert parsed.idempotency_key == payload["idempotency_key"]
    assert parsed.next_available_at == NOW + timedelta(seconds=36)
    assert parsed.lease_expires_at == NOW + timedelta(seconds=120)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.pop("letter_body"),
        lambda p: p.update({"headers": {}}),
        lambda p: p.update({"headers": {"X-Other": "x"}}),
        lambda p: p.update({"subject": "hi\nBcc: evil@example.test"}),
        lambda p: p.update({"to": "a@acme.example, b@acme.example"}),
        lambda p: p.update({"to": "a@acme.example\nBcc: evil@example.test"}),
        lambda p: p.update({"to": "Victim <a@acme.example>"}),
        lambda p: p.update({"headers": {"X-Msg-Ref": "x\r\nBcc: evil@example.test"}}),
        lambda p: p.update({"headers": {"From": "evil@example.test"}}),
        lambda p: p.update({"attempt": 0}),
        lambda p: p.update({"id": "not-a-uuid"}),
        lambda p: p.update({"letter_body": ""}),
        lambda p: p.update({"next_available_at": "not-a-date"}),
    ],
)
def test_parse_outbox_message_rejects_malformed_or_injected_payload(mutate) -> None:
    payload = outbox_payload()
    mutate(payload)
    with pytest.raises(ProtocolError):
        parse_outbox_message(payload)


def test_build_message_headers_plain_text_and_exact_body(tmp_path: Path) -> None:
    payload = outbox_payload()
    config = load_config(write_config(tmp_path))
    outbox = parse_outbox_message(payload)
    built = build_message(config.sender, outbox, now=NOW)
    raw = built.message.as_bytes()
    parsed = BytesParser(policy=policy.default).parsebytes(raw)
    assert parsed["From"] == "Acme <hello@acme.example>"
    assert parsed["To"] == "recipient@acme.example"
    assert parsed["Reply-To"] == "hello@acme.example"
    assert parsed["Subject"] == "A short hello"
    assert parsed["Date"] == "Wed, 30 Dec 2026 10:00:00 +0000"
    assert parsed["Message-ID"] == built.message_id
    assert parsed["X-Msg-Ref"] == payload["id"]
    assert parsed.get_content_type() == "text/plain"
    assert parsed.get_content_charset() == "utf-8"
    assert "text/html" not in raw.decode("utf-8", errors="replace").lower()
    assert "multipart" not in raw.decode("utf-8", errors="replace").lower()
    assert parsed.get_content().replace("\r\n", "\n").rstrip("\n") == payload["letter_body"].rstrip(
        "\n"
    )
    assert built.envelope_from == "hello@acme.example"
    assert built.envelope_to == "recipient@acme.example"
    assert built.message_id.startswith("<") and built.message_id.endswith("@acme.example>")


def test_build_message_rejects_injected_or_reserved_fields(tmp_path: Path) -> None:
    config = load_config(write_config(tmp_path))
    base = parse_outbox_message(outbox_payload())
    from dataclasses import replace

    with pytest.raises((ProtocolError, ValueError)):
        build_message(
            config.sender, replace(base, subject="hello\nBcc: evil@example.test"), now=NOW
        )
    with pytest.raises((ProtocolError, ValueError)):
        build_message(
            config.sender,
            replace(base, headers={"X-Msg-Ref": "ok", "From": "evil@example.test"}),
            now=NOW,
        )
    with pytest.raises((ProtocolError, ValueError)):
        build_message(
            config.sender,
            replace(base, headers={"X-Msg-Ref": "ok\r\nBcc: evil@example.test"}),
            now=NOW,
        )


def test_generate_message_id_uses_from_domain_and_is_unique() -> None:
    first = generate_message_id("hello@acme.example")
    second = generate_message_id("hello@acme.example")
    assert first.startswith("<") and first.endswith("@acme.example>")
    assert first != second


# ---------------------------------------------------------------------------
# SMTP classification matrix
# ---------------------------------------------------------------------------


def _provider_config(tmp_path: Path, **overrides: object):
    return load_config(write_config(tmp_path, **overrides)).provider


def _sender_and_outbox(tmp_path: Path):
    config = load_config(write_config(tmp_path))
    outbox = parse_outbox_message(outbox_payload())
    built = build_message(config.sender, outbox, now=NOW)
    return config, built


def test_send_accepted_reports_sent_with_message_id_and_never_sendmail(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    fake = FakeSMTP()
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake),
    )
    assert result.status == "sent"
    assert result.definitive is True
    assert result.provider_message_id == built.message_id
    assert ("mail", "hello@acme.example") in fake.calls
    assert ("rcpt", "recipient@acme.example") in fake.calls
    assert "data" in fake.calls
    assert "sendmail" not in fake.calls
    # STARTTLS is negotiated before authentication, with a verifying context.
    assert fake.calls.index("starttls") < fake.calls.index("login") < fake.calls.index("data")
    assert fake.starttls_context is not None
    assert fake.starttls_context.verify_mode == ssl.CERT_REQUIRED


def test_send_connect_failure_is_definite_and_redacted(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(ConnectionRefusedError(f"refused password={SMTP_PASSWORD}")),
    )
    assert result.status == "failed"
    assert result.definitive is True
    assert result.error_code == "smtp_connect_failed"
    assert SMTP_PASSWORD not in (result.error or "")


def test_send_starttls_unavailable_is_definite_refusal(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    fake = FakeSMTP(has_starttls=False)
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake),
    )
    assert result.status == "failed" and result.definitive is True
    assert result.error_code == "smtp_starttls_failed"
    assert "data" not in fake.calls and "mail" not in str(fake.calls)


def test_send_auth_failure_is_definite_before_mail(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    fake = FakeSMTP(
        login_error=smtplib.SMTPAuthenticationError(
            535, f"auth failed for bob@example.test with {SMTP_PASSWORD}".encode()
        )
    )
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake),
    )
    assert result.status == "failed" and result.definitive is True
    assert result.error_code == "smtp_auth_failed"
    assert not any(isinstance(call, tuple) and call[0] in ("mail", "rcpt") for call in fake.calls)
    assert "data" not in fake.calls
    assert SMTP_PASSWORD not in (result.error or "")
    assert "bob@example.test" not in (result.error or "")


def test_send_rcpt_refusal_is_definite_before_data(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    fake = FakeSMTP(
        rcpt_error=smtplib.SMTPRecipientsRefused({"recipient@acme.example": (550, b"no")})
    )
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake),
    )
    assert result.status == "failed" and result.definitive is True
    assert result.error_code == "smtp_recipient_rejected"
    assert "data" not in fake.calls
    assert "recipient@acme.example" not in (result.error or "")


def test_send_explicit_data_rejection_is_definite(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    fake = FakeSMTP(data_error=smtplib.SMTPDataError(550, b"rejected by policy"))
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake),
    )
    assert result.status == "failed" and result.definitive is True
    assert result.error_code == "smtp_5xx"
    assert fake.calls.count("data") == 1


def test_send_timeout_during_data_is_ambiguous(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    fake = FakeSMTP(data_error=TimeoutError("timed out waiting for 250 for bob@example.test"))
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake),
    )
    assert result.status == "failed"
    assert result.definitive is False
    assert result.error_code == "timeout_after_data"
    assert fake.calls.count("data") == 1
    assert "bob@example.test" not in (result.error or "")


def test_send_disconnect_during_data_is_ambiguous(tmp_path: Path) -> None:
    config, built = _sender_and_outbox(tmp_path)
    fake = FakeSMTP(data_error=smtplib.SMTPServerDisconnected("connection reset"))
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake),
    )
    assert result.status == "failed" and result.definitive is False
    assert result.error_code == "disconnect_after_data"
    assert fake.calls.count("data") == 1


def test_send_transport_selection_records_implicit_tls_and_none(tmp_path: Path) -> None:
    records: list[dict[str, object]] = []
    config = load_config(write_config(tmp_path, transport="implicit_tls", smtp_port=465))
    outbox = parse_outbox_message(outbox_payload())
    built = build_message(config.sender, outbox, now=NOW)
    result = send_via_smtp(
        config.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(FakeSMTP(), records),
    )
    assert result.status == "sent"
    assert records[-1]["transport"] == "implicit_tls"
    assert records[-1]["port"] == 465
    assert isinstance(records[-1]["tls_context"], ssl.SSLContext)

    # transport=none is only allowed on loopback and never negotiates STARTTLS.
    records.clear()
    local = load_config(
        write_config(tmp_path, transport="none", smtp_host="127.0.0.1", smtp_port=2525)
    )
    fake = FakeSMTP()
    result = send_via_smtp(
        local.provider,
        built.message,
        message_id=built.message_id,
        password=SMTP_PASSWORD,
        smtp_factory=factory_for(fake, records),
    )
    assert result.status == "sent"
    assert records[-1]["transport"] == "none"
    assert "starttls" not in fake.calls


# ---------------------------------------------------------------------------
# Journal
# ---------------------------------------------------------------------------


def _entry(**overrides: object) -> JournalEntry:
    values: dict[str, object] = {
        "message_id": str(uuid.uuid4()),
        "attempt": 1,
        "idempotency_key": f"lease:{uuid.uuid4()}",
        "status": "sending",
        "definitive": None,
        "provider_message_id": None,
        "error_code": None,
        "error": None,
        "created_at": NOW.isoformat(),
    }
    values.update(overrides)
    return JournalEntry(**values)  # type: ignore[arg-type]


def test_journal_is_0600_and_never_stores_body_or_recipient(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = Journal(state)
    journal.ensure_dirs()
    assert (state.stat().st_mode & 0o777) == 0o700
    stored = journal.write_new(_entry())
    assert stored.path is not None
    assert (stored.path.stat().st_mode & 0o777) == 0o600
    raw = stored.path.read_text()
    data = json.loads(raw)
    assert set(data) == {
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
    for forbidden in ("recipient", "body", "subject", "password", "token", "@"):
        assert forbidden not in raw
    entries = journal.list_entries()
    assert len(entries) == 1 and entries[0].message_id == stored.message_id


def test_journal_round_trip_of_error_with_localhost_address(tmp_path: Path) -> None:
    cleaned = sanitize_error("550 5.1.1 user@localhost: mailbox unavailable", ("pw-secret",))
    assert "@" not in cleaned
    assert "user@localhost" not in cleaned
    state = tmp_path / "state"
    journal = Journal(state)
    journal.ensure_dirs()
    stored = journal.write_new(
        _entry(status="failed", definitive=True, error_code="smtp_5xx", error=cleaned)
    )
    entries = journal.list_entries()
    assert len(entries) == 1
    assert entries[0].message_id == stored.message_id
    assert entries[0].status == "failed" and entries[0].definitive is True
    assert entries[0].error == cleaned
    assert "@" not in (entries[0].error or "")
    assert list((state / "reports").glob("*.json")) == [entries[0].path]
    assert list((state / "attention").glob("*.json")) == []


def test_journal_orphan_sending_converts_to_ambiguous_never_resent(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "state")
    journal.ensure_dirs()
    stored = journal.write_new(_entry())
    entries = journal.list_entries()
    assert entries[0].status == "sending"
    converted = journal.convert_orphan_sending(entries[0])
    assert converted.status == "failed"
    assert converted.definitive is False
    assert converted.error_code == "worker_interrupted"
    reloaded = journal.list_entries()[0]
    assert reloaded.status == "failed" and reloaded.definitive is False
    payload = reloaded.payload()
    assert payload["status"] == "failed"
    assert payload["definitive"] is False
    assert payload["idempotency_key"] == stored.idempotency_key
    assert payload["message_id"] == stored.message_id


def test_journal_quarantines_bad_or_pii_entries(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = Journal(state)
    journal.ensure_dirs()
    good = journal.write_new(_entry())
    bad = state / "reports" / "bad.json"
    bad.write_text(
        json.dumps(
            {
                "message_id": "m",
                "attempt": 1,
                "idempotency_key": "k",
                "status": "sent",
                "created_at": "now",
                "recipient": "a@b.example",
            }
        )
    )
    os.chmod(bad, 0o600)
    pii = state / "reports" / "pii.json"
    pii.write_text(
        json.dumps(
            {
                "message_id": "m",
                "attempt": 1,
                "idempotency_key": "k",
                "status": "sent",
                "created_at": "now",
                "error": "bob@example.test",
            }
        )
    )
    os.chmod(pii, 0o600)
    entries = journal.list_entries()
    assert [entry.message_id for entry in entries] == [good.message_id]
    assert not bad.exists() and not pii.exists()
    attention = list((state / "attention").glob("*.json"))
    assert len(attention) == 2
    assert state_dir_is_secure(state)[0] is True


def test_journal_retire_and_attention_paths(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = Journal(state)
    journal.ensure_dirs()
    first = journal.write_new(_entry())
    journal.retire(first)
    assert journal.list_entries() == []
    second = journal.write_new(_entry())
    target = journal.move_to_attention(second)
    assert target.exists() and not second.path.exists()
    assert journal.list_entries() == []
    assert len(list((state / "attention").glob("*.json"))) == 1


def test_journal_refuses_insecure_state_dir(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    os.chmod(state, 0o755)
    journal = Journal(state)
    with pytest.raises(ConfigError):
        journal.ensure_dirs()
    ok, _detail = state_dir_is_secure(state)
    assert ok is False


# ---------------------------------------------------------------------------
# Backoff
# ---------------------------------------------------------------------------


def test_compute_backoff_equal_jitter_bounds_and_cap() -> None:
    rng = random.Random(7)
    values = [compute_backoff(attempt, base=1.0, cap=300.0, rng=rng) for attempt in range(8)]
    for attempt, value in enumerate(values):
        raw = min(300.0, 2**attempt)
        assert raw / 2 <= value <= raw
    capped = [compute_backoff(20, base=1.0, cap=5.0, rng=random.Random(3)) for _ in range(20)]
    assert all(2.5 <= value <= 5.0 for value in capped)
    # Same seed -> same sequence (tests never depend on real randomness).
    a = [compute_backoff(i, rng=random.Random(42)) for i in range(4)]
    b = [compute_backoff(i, rng=random.Random(42)) for i in range(4)]
    assert a == b


def test_transient_backoff_honours_retry_after(tmp_path: Path) -> None:
    loop = make_loop(tmp_path, FakeCP())
    first = loop._transient("network_error", None)
    assert first.exit_code == 1
    assert 0.5 <= first.sleep_seconds <= 1.0
    second = loop._transient("network_error", 42.0)
    assert second.sleep_seconds >= 42.0


# ---------------------------------------------------------------------------
# Loop: fetch -> journal -> SMTP -> report
# ---------------------------------------------------------------------------


def test_run_cycle_204_sleeps_poll_or_retry_after(tmp_path: Path) -> None:
    loop = make_loop(tmp_path, FakeCP())
    result = loop.run_cycle()
    assert result.exit_code == 0
    assert result.action == "idle"
    assert result.sleep_seconds == 15.0

    loop = make_loop(tmp_path, FakeCP(gets=[HttpResponse(204, retry_after=25.0)]))
    result = loop.run_cycle()
    assert result.sleep_seconds == 25.0

    loop = make_loop(tmp_path, FakeCP(gets=[HttpResponse(204, retry_after=3.0)]))
    assert loop.run_cycle().sleep_seconds == 15.0


def test_run_once_sends_captures_journal_before_smtp_and_reports(tmp_path: Path) -> None:
    state = tmp_path / "state"
    observed: dict[str, object] = {}

    def on_data(_payload: bytes) -> None:
        files = sorted((state / "reports").glob("*.json"))
        observed["count"] = len(files)
        observed["entry"] = json.loads(files[0].read_text())
        observed["raw"] = files[0].read_text()

    fake_smtp = FakeSMTP(on_data=on_data)
    payload = outbox_payload()
    cp = FakeCP(gets=[HttpResponse(200, payload)])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    result = loop.run_cycle()

    assert result.exit_code == 0
    assert result.action == "sent"
    assert result.sleep_seconds == 36.0  # next_available_at is now + 36 s
    assert observed["count"] == 1
    entry = observed["entry"]
    assert entry["status"] == "sending"
    assert entry["message_id"] == payload["id"]
    assert entry["idempotency_key"] == payload["idempotency_key"]
    assert "recipient@acme.example" not in observed["raw"]
    assert "Hello there" not in observed["raw"]

    sent_message = BytesParser(policy=policy.default).parsebytes(fake_smtp.data_payloads[0])
    message_id = sent_message["Message-ID"]
    assert message_id.startswith("<") and message_id.endswith("@acme.example>")
    assert cp.delivery_payloads == [
        {
            "message_id": payload["id"],
            "status": "sent",
            "definitive": True,
            "provider_message_id": message_id,
            "idempotency_key": payload["idempotency_key"],
        }
    ]
    assert list((state / "reports").glob("*.json")) == []
    assert not any(
        key in json.dumps(cp.delivery_payloads).lower()
        for key in ("subject", "body", "recipient", "password")
    )


def test_ambiguous_timeout_reported_once_and_never_resent(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP(data_error=TimeoutError("timed out after DATA"))
    payload = outbox_payload()
    cp = FakeCP(
        gets=[HttpResponse(200, payload)],
        deliveries=[HttpResponse(200, {"ok": True})],
    )
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    result = loop.run_cycle()
    assert result.exit_code == 0
    assert fake_smtp.calls.count("data") == 1
    assert len(cp.delivery_payloads) == 1
    report = cp.delivery_payloads[0]
    assert report["message_id"] == payload["id"]
    assert report["status"] == "failed"
    assert report["definitive"] is False
    assert report["error_code"] == "timeout_after_data"
    assert report["idempotency_key"] == payload["idempotency_key"]
    assert "@" not in str(report.get("error", ""))

    # The server now returns 204 (possibly_sent is never re-leased): no second send.
    result = loop.run_cycle()
    assert result.exit_code == 0
    assert fake_smtp.calls.count("data") == 1
    assert len(cp.delivery_payloads) == 1


def test_disconnect_during_data_reports_ambiguous_and_never_resends(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP(data_error=smtplib.SMTPServerDisconnected("lost connection"))
    payload = outbox_payload()
    cp = FakeCP(gets=[HttpResponse(200, payload)])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    assert loop.run_cycle().exit_code == 0
    report = cp.delivery_payloads[0]
    assert report["status"] == "failed" and report["definitive"] is False
    assert report["error_code"] == "disconnect_after_data"
    loop.run_cycle()
    assert fake_smtp.calls.count("data") == 1


def test_definite_failure_reports_definitive_true(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP(data_error=smtplib.SMTPDataError(550, b"rejected"))
    payload = outbox_payload()
    cp = FakeCP(gets=[HttpResponse(200, payload)])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    assert loop.run_cycle().exit_code == 0
    report = cp.delivery_payloads[0]
    assert report["status"] == "failed"
    assert report["definitive"] is True
    assert report["error_code"] == "smtp_5xx"
    assert fake_smtp.calls.count("data") == 1


def test_loop_reports_localhost_provider_error_without_losing_the_journal(
    tmp_path: Path,
) -> None:
    fake_smtp = FakeSMTP(
        data_error=smtplib.SMTPDataError(550, b"user@localhost is not a valid recipient")
    )
    payload = outbox_payload()
    cp = FakeCP(gets=[HttpResponse(200, payload)])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    assert loop.run_cycle().exit_code == 0
    assert len(cp.delivery_payloads) == 1
    report = cp.delivery_payloads[0]
    assert report["status"] == "failed" and report["definitive"] is True
    assert "@" not in str(report.get("error", ""))
    assert "user@localhost" not in str(report.get("error", ""))
    assert "[redacted-email]" in str(report.get("error", ""))
    # The entry was accepted by list_entries (not quarantined), reported and retired.
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []
    assert list((tmp_path / "state" / "attention").glob("*.json")) == []


def test_pending_report_blocks_new_fetch_and_retries_same_key(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP()
    payload = outbox_payload()
    cp = FakeCP(
        gets=[HttpResponse(200, payload)],
        deliveries=[
            HttpResponse(500, {"error": "server_error"}),
            HttpResponse(500, {"error": "server_error"}),
            HttpResponse(200, {"ok": True}),
        ],
    )
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    first = loop.run_cycle()
    assert first.exit_code == 1
    assert cp.get_count == 1
    assert fake_smtp.calls.count("data") == 1
    assert len(list((tmp_path / "state" / "reports").glob("*.json"))) == 1
    saved = cp.delivery_payloads[0]

    second = loop.run_cycle()
    assert second.exit_code == 1
    assert cp.get_count == 1  # no new fetch while a report is pending
    assert fake_smtp.calls.count("data") == 1
    assert cp.delivery_payloads[1] == saved

    third = loop.run_cycle()
    assert third.exit_code == 0
    assert cp.get_count == 2  # replay retired, then the next 204 poll
    assert fake_smtp.calls.count("data") == 1
    assert cp.delivery_payloads[2] == saved
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []


def test_report_409_moves_entry_to_attention_and_stops_retrying(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP()
    payload = outbox_payload()
    cp = FakeCP(
        gets=[HttpResponse(200, payload)],
        deliveries=[HttpResponse(409, {"error": "idempotency_conflict"})],
    )
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    result = loop.run_cycle()
    assert result.exit_code == 2
    assert fake_smtp.calls.count("data") == 1
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []
    attention = list((tmp_path / "state" / "attention").glob("*.json"))
    assert len(attention) == 1
    assert json.loads(attention[0].read_text())["status"] == "sent"

    # The parked entry is not replayed; the next cycle may fetch again (204).
    result = loop.run_cycle()
    assert result.exit_code == 0
    assert cp.get_count == 2
    assert len(cp.delivery_payloads) == 1
    assert fake_smtp.calls.count("data") == 1


def test_report_401_keeps_pending_then_retires_without_resend(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP()
    payload = outbox_payload()
    cp = FakeCP(
        gets=[HttpResponse(200, payload)],
        deliveries=[
            HttpResponse(401, {"error": "worker_auth_required"}),
            HttpResponse(200, {"ok": True}),
        ],
    )
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    first = loop.run_cycle()
    assert first.exit_code == 3
    assert cp.get_count == 1
    assert fake_smtp.calls.count("data") == 1
    assert len(list((tmp_path / "state" / "reports").glob("*.json"))) == 1
    saved = cp.delivery_payloads[0]

    second = loop.run_cycle()
    assert second.exit_code == 0
    assert cp.get_count == 2
    assert fake_smtp.calls.count("data") == 1
    assert cp.delivery_payloads[1] == saved
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []


@pytest.mark.parametrize("status", [401, 403])
def test_outbox_auth_refusal_returns_exit_3_without_sending(tmp_path: Path, status: int) -> None:
    fake_smtp = FakeSMTP()
    cp = FakeCP(gets=[HttpResponse(status, {"error": "worker_auth_required"})])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    result = loop.run_cycle()
    assert result.exit_code == 3
    assert "data" not in fake_smtp.calls
    assert fake_smtp.calls == []


def test_orphan_sending_at_startup_is_reported_ambiguous_and_never_sent(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "state")
    journal.ensure_dirs()
    stored = journal.write_new(_entry())
    fake_smtp = FakeSMTP()
    cp = FakeCP()
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    result = loop.run_cycle()
    assert result.exit_code == 0
    assert fake_smtp.calls == []  # never sends
    assert cp.delivery_payloads == [
        {
            "message_id": stored.message_id,
            "status": "failed",
            "definitive": False,
            "error_code": "worker_interrupted",
            "error": "sender restarted before the delivery outcome was known",
            "idempotency_key": stored.idempotency_key,
        }
    ]
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []
    assert cp.get_count == 1  # replay retired, then normal poll


def test_malformed_lease_and_header_injection_do_not_send_or_journal(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP()
    bad = outbox_payload()
    bad.pop("letter_body")
    cp = FakeCP(gets=[HttpResponse(200, bad)])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    assert loop.run_cycle().exit_code == 2
    assert fake_smtp.calls == []
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []
    assert cp.delivery_payloads == []

    injected = outbox_payload(subject="hello\nBcc: evil@example.test")
    cp = FakeCP(gets=[HttpResponse(200, injected)])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    assert loop.run_cycle().exit_code == 2
    assert fake_smtp.calls == []
    assert list((tmp_path / "state" / "reports").glob("*.json")) == []
    assert cp.delivery_payloads == []


def test_network_errors_backoff_without_busy_loop(tmp_path: Path) -> None:
    class RaisingCP:
        def __init__(self) -> None:
            self.get_count = 0

        def get_next(self) -> HttpResponse:
            self.get_count += 1
            raise httpx.ConnectError("unreachable")

        def post_delivery(self, payload: dict[str, object]) -> HttpResponse:
            raise AssertionError("must not report without a lease")

    cp = RaisingCP()
    loop = make_loop(tmp_path, cp, rng=random.Random(5))
    first = loop.run_cycle()
    second = loop.run_cycle()
    assert first.exit_code == 1 and second.exit_code == 1
    assert 0.5 <= first.sleep_seconds <= 1.0
    assert 1.0 <= second.sleep_seconds <= 2.0
    assert cp.get_count == 2


def test_run_forever_sleeps_between_cycles_and_can_be_interrupted(tmp_path: Path) -> None:
    class StopLoop(Exception):
        pass

    sleeps: list[float] = []

    def sleeper(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) >= 2:
            raise StopLoop

    config = load_config(write_config(tmp_path))
    cp = FakeCP(gets=[HttpResponse(204), HttpResponse(204, retry_after=25.0)])
    loop = SenderLoop(
        config,
        token=TOKEN,
        client=cp,  # type: ignore[arg-type]
        smtp_password=SMTP_PASSWORD,
        now=lambda: NOW,
        sleep=sleeper,
        rng=random.Random(2),
    )
    with pytest.raises(StopLoop):
        loop.run_forever()
    assert sleeps == [15.0, 25.0]
    assert cp.get_count == 2


def test_next_available_at_in_the_past_falls_back_to_poll(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP()
    payload = outbox_payload(
        next_available_at=(NOW - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    cp = FakeCP(gets=[HttpResponse(200, payload)])
    loop = make_loop(tmp_path, cp, smtp_factory=factory_for(fake_smtp))
    result = loop.run_cycle()
    assert result.exit_code == 0
    assert result.sleep_seconds == 15.0


# ---------------------------------------------------------------------------
# Doctor and CLI
# ---------------------------------------------------------------------------


def _whoami_transport(
    status: int = 200,
    body: dict[str, object] | None = None,
    seen: list[httpx.Request] | None = None,
):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        if body is None and status == 200:
            payload = {
                "tenant_id": "tenant-1",
                "token_id": "token-1",
                "token_name": "sender-1",
                "scopes": ["outbox:read", "delivery:write"],
                "client_ip": "203.0.113.9",
                "allowed": True,
                "allowlist_count": 1,
                "rate_limit_per_minute": 60,
            }
        else:
            payload = body if body is not None else {"error": "worker_auth_required"}
        return httpx.Response(status, json=payload)

    return httpx.MockTransport(handler)


def _doctor_setup(tmp_path: Path, **overrides: object):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    os.chmod(state, 0o700)
    return write_config(tmp_path, state_dir=state, **overrides)


def test_doctor_passes_and_redacts_secrets_without_sending_mail(tmp_path: Path) -> None:
    path = _doctor_setup(tmp_path)
    fake = FakeSMTP()
    seen: list[httpx.Request] = []
    report = run_doctor(
        path,
        env=ENV,
        http_transport=_whoami_transport(seen=seen),
        smtp_factory=factory_for(fake),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 0, output
    assert TOKEN not in output and SMTP_PASSWORD not in output
    assert "[ok] env.TEST_WORKER_TOKEN: present" in output
    assert "[ok] env.TEST_SMTP_PASSWORD: present" in output
    assert "[ok] imap:" in output and "inactive" in output
    assert "[ok] control_plane:" in output and "allowed=true" in output
    assert seen and seen[0].headers.get("authorization") == f"Bearer {TOKEN}"
    assert seen[0].method == "POST" and seen[0].url.path.endswith("/api/v1/whoami")
    # Doctor probes: EHLO, STARTTLS, login, NOOP, QUIT - never MAIL/RCPT/DATA.
    assert "ehlo" in fake.calls and "starttls" in fake.calls and "login" in fake.calls
    assert "noop" in fake.calls and "quit" in fake.calls
    assert not any(isinstance(call, tuple) and call[0] in ("mail", "rcpt") for call in fake.calls)
    assert "data" not in fake.calls


def test_doctor_fails_on_insecure_config_without_network(tmp_path: Path) -> None:
    path = write_config(tmp_path, mode=0o644)

    def forbidden(*_args: object, **_kwargs: object):
        raise AssertionError("must not run checks after config failure")

    report = run_doctor(path, env=ENV, http_transport=forbidden, smtp_factory=forbidden)
    assert report.exit_code != 0
    assert report.checks[0].name == "config" and report.checks[0].ok is False
    assert "group/world" in report.checks[0].detail


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (
            200,
            {"client_ip": "203.0.113.9", "allowed": False, "allowlist_count": 0},
            "allowed=false",
        ),
        (401, {"error": "worker_auth_required"}, "401"),
        (403, {"error": "tenant_inactive"}, "403"),
    ],
)
def test_doctor_fails_when_whoami_denies(
    tmp_path: Path, status: int, body: dict[str, object], expected: str
) -> None:
    path = _doctor_setup(tmp_path)
    report = run_doctor(
        path,
        env=ENV,
        http_transport=_whoami_transport(status=status, body=body),
        smtp_factory=factory_for(FakeSMTP()),
    )
    assert report.exit_code == 1
    control = [check for check in report.checks if check.name == "control_plane"]
    assert control and control[0].ok is False and expected in control[0].detail


def test_doctor_fails_when_whoami_unreachable(tmp_path: Path) -> None:
    path = _doctor_setup(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unreachable", request=request)

    report = run_doctor(
        path,
        env=ENV,
        http_transport=httpx.MockTransport(handler),
        smtp_factory=factory_for(FakeSMTP()),
    )
    assert report.exit_code == 1
    control = [check for check in report.checks if check.name == "control_plane"]
    assert control and control[0].ok is False and "unreachable" in control[0].detail


def test_doctor_smtp_auth_failure_is_redacted(tmp_path: Path) -> None:
    path = _doctor_setup(tmp_path)
    fake = FakeSMTP(
        login_error=smtplib.SMTPAuthenticationError(
            535, f"535 {SMTP_PASSWORD} rejected for bob@example.test".encode()
        )
    )
    report = run_doctor(
        path,
        env=ENV,
        http_transport=_whoami_transport(),
        smtp_factory=factory_for(fake),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 1
    assert "[FAIL] smtp.login:" in output
    assert SMTP_PASSWORD not in output
    assert TOKEN not in output
    assert "bob@example.test" not in output


def test_doctor_reports_missing_env_and_state_dir(tmp_path: Path) -> None:
    path = _doctor_setup(tmp_path)
    report = run_doctor(
        path,
        env={},
        http_transport=_whoami_transport(),
        smtp_factory=factory_for(FakeSMTP()),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 1
    assert "[FAIL] env.TEST_WORKER_TOKEN:" in output
    assert "[FAIL] control_plane:" in output and "skipped" in output
    assert "[FAIL] smtp.connect:" in output and "skipped" in output

    # Existing state directory with insecure mode fails the state_dir check.
    os.chmod(tmp_path / "state", 0o755)
    report = run_doctor(
        path,
        env=ENV,
        http_transport=_whoami_transport(),
        smtp_factory=factory_for(FakeSMTP()),
    )
    assert report.exit_code == 1
    state_checks = [check for check in report.checks if check.name == "state_dir"]
    assert state_checks and state_checks[0].ok is False


def test_doctor_reports_missing_state_dir(tmp_path: Path) -> None:
    path = write_config(tmp_path, state_dir=tmp_path / "does-not-exist")
    report = run_doctor(
        path,
        env=ENV,
        http_transport=_whoami_transport(),
        smtp_factory=factory_for(FakeSMTP()),
    )
    assert report.exit_code == 1
    state_checks = [check for check in report.checks if check.name == "state_dir"]
    assert state_checks and state_checks[0].ok is False
    assert "does not exist" in state_checks[0].detail


def test_check_smtp_never_sends_mail(tmp_path: Path) -> None:
    provider = _provider_config(tmp_path)
    fake = FakeSMTP()
    steps = check_smtp(provider, password=SMTP_PASSWORD, smtp_factory=factory_for(fake))
    assert all(step.ok for step in steps), steps
    assert [step.name for step in steps] == [
        "smtp.connect",
        "smtp.ehlo",
        "smtp.starttls",
        "smtp.login",
        "smtp.noop",
        "smtp.quit",
    ]
    assert not any(isinstance(call, tuple) and call[0] in ("mail", "rcpt") for call in fake.calls)
    assert "data" not in fake.calls


def test_cli_doctor_invalid_config_returns_nonzero_and_redacted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(tmp_path, mode=0o644)
    code = cli.main(["doctor", "--config", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert "[FAIL] config:" in captured.out
    assert TOKEN not in captured.out and SMTP_PASSWORD not in captured.out


def test_cli_run_missing_secret_returns_2_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(tmp_path)
    monkeypatch.delenv("TEST_WORKER_TOKEN", raising=False)
    monkeypatch.delenv("TEST_SMTP_PASSWORD", raising=False)
    code = cli.main(["run", "--once", "--config", str(path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "TEST_WORKER_TOKEN" in captured.err
    assert TOKEN not in captured.err and SMTP_PASSWORD not in captured.err


def test_cli_parser_supports_run_once_and_doctor() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["run", "--once", "--config", "/tmp/x.toml"])
    assert args.command == "run" and args.once is True and args.sub_config == "/tmp/x.toml"
    args = parser.parse_args(["doctor", "--config", "/tmp/y.toml"])
    assert args.command == "doctor" and args.sub_config == "/tmp/y.toml"
