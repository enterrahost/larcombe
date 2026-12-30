"""G5/G6 unit tests for the tenant Sender App (``larcombe_sender``).

No network, no real email: SMTP, IMAP and the control plane are fakes; clock,
sleeper and RNG are injected so no test sleeps. Covers TOML config and
permission/TLS rules, env-only secrets and redaction, message construction,
the SMTP outcome classification matrix, the 0600 journal, backoff, the loop,
doctor checks and CLI exit codes. G6 adds IMAP state/UID polling, reply
parsing/caps, reply reporting outcomes and loop scheduling.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import smtplib
import ssl
import uuid
from datetime import UTC, datetime, timedelta
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path

import httpx
import pytest

from larcombe_sender import cli
from larcombe_sender.client import HttpResponse
from larcombe_sender.config import (
    ConfigError,
    ImapConfig,
    SenderAppConfig,
    load_config,
    resolve_env_secret,
)
from larcombe_sender.doctor import run_doctor
from larcombe_sender.errors import ProtocolError
from larcombe_sender.imap_connection import MessageMeta, StdlibImapConnection
from larcombe_sender.imap_poller import (
    ImapPoller,
    ImapState,
    ImapStateStore,
    imap_account_hash,
)
from larcombe_sender.journal import Journal, JournalEntry, state_dir_is_secure
from larcombe_sender.loop import SenderLoop, compute_backoff
from larcombe_sender.message import build_message, generate_message_id, parse_outbox_message
from larcombe_sender.redaction import sanitize_error
from larcombe_sender.reply_parser import (
    ALLOWED_HEADER_NAMES,
    MAX_REPLY_BODY_BYTES,
    MAX_TEXT_CHARS,
    ParsedReply,
    build_reply_payload,
    html_to_text,
    parse_reply_message,
    reply_idempotency_key,
    serialize_reply_payload,
    synthetic_provider_message_id,
)
from larcombe_sender.smtp_transport import check_smtp, send_via_smtp

pytestmark = pytest.mark.gate_g5

NOW = datetime(2026, 12, 30, 10, 0, 0, tzinfo=UTC)
TOKEN = "worker-secret-token-value"
SMTP_PASSWORD = "smtp-secret-password-value"
IMAP_PASSWORD = "imap-secret-password-value"
ENV = {"TEST_WORKER_TOKEN": TOKEN, "TEST_SMTP_PASSWORD": SMTP_PASSWORD}
IMAP_ENV = {**ENV, "TEST_IMAP_PASSWORD": IMAP_PASSWORD}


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
    imap_host: str = "",
    imap_port: int | None = None,
    imap_transport: str = "implicit_tls",
    imap_username: str = "",
    imap_password_env: str = "TEST_IMAP_PASSWORD",
    imap_mailbox: str | None = None,
    imap_poll_seconds: float | None = None,
    imap_max_backoff_seconds: float | None = None,
    imap_max_messages_per_poll: int | None = None,
    imap_max_message_bytes: int | None = None,
    imap_mark_seen: bool | None = None,
    own_addresses: list[str] | None = None,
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
            f'host = "{imap_host}"',
        ]
        if imap_port is not None:
            lines.append(f"port = {imap_port}")
        lines += [
            f'transport = "{imap_transport}"',
            f'username = "{imap_username}"',
            f'password_env = "{imap_password_env}"',
        ]
        if imap_mailbox is not None:
            lines.append(f'mailbox = "{imap_mailbox}"')
        if imap_poll_seconds is not None:
            lines.append(f"poll_seconds = {imap_poll_seconds}")
        if imap_max_backoff_seconds is not None:
            lines.append(f"max_backoff_seconds = {imap_max_backoff_seconds}")
        if imap_max_messages_per_poll is not None:
            lines.append(f"max_messages_per_poll = {imap_max_messages_per_poll}")
        if imap_max_message_bytes is not None:
            lines.append(f"max_message_bytes = {imap_max_message_bytes}")
        if imap_mark_seen is not None:
            lines.append(f"mark_seen = {'true' if imap_mark_seen else 'false'}")
        if own_addresses is not None:
            rendered = ", ".join(f'"{address}"' for address in own_addresses)
            lines.append(f"own_addresses = [{rendered}]")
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
        replies: list[HttpResponse | BaseException] | None = None,
    ):
        self._gets = list(gets or [])
        self._deliveries = list(deliveries or [])
        self._replies = list(replies or [])
        self.get_count = 0
        self.delivery_payloads: list[dict[str, object]] = []
        self.reply_payloads: list[dict[str, object]] = []

    def get_next(self) -> HttpResponse:
        self.get_count += 1
        return self._gets.pop(0) if self._gets else HttpResponse(204)

    def post_delivery(self, payload: dict[str, object]) -> HttpResponse:
        self.delivery_payloads.append(payload)
        return self._deliveries.pop(0) if self._deliveries else HttpResponse(200, {"ok": True})

    def post_reply(self, payload: dict[str, object]) -> HttpResponse:
        self.reply_payloads.append(payload)
        if self._replies:
            response = self._replies.pop(0)
            if isinstance(response, BaseException):
                raise response
            if (
                response.error_code is None
                and isinstance(response.data, dict)
                and isinstance(response.data.get("error"), str)
            ):
                return HttpResponse(
                    response.status_code,
                    response.data,
                    response.retry_after,
                    response.data["error"],
                )
            return response
        return HttpResponse(201, {"ok": True, "idempotent": False})


def make_loop(
    tmp_path: Path,
    cp: object,
    *,
    smtp_factory: object | None = None,
    imap_password: str | None = None,
    imap_factory: object | None = None,
    now: object = NOW,
    rng: random.Random | None = None,
    **config_overrides: object,
) -> SenderLoop:
    path = write_config(tmp_path, **config_overrides)
    config = load_config(path)
    clock = now if callable(now) else (lambda: now)
    return SenderLoop(
        config,
        token=TOKEN,
        client=cp,  # type: ignore[arg-type]
        smtp_password=SMTP_PASSWORD,
        smtp_factory=smtp_factory,  # type: ignore[arg-type]
        imap_password=imap_password,
        imap_factory=imap_factory,  # type: ignore[arg-type]
        now=clock,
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


def test_config_activates_imap_with_defaults(tmp_path: Path) -> None:
    path = write_config(
        tmp_path,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    config = load_config(path)
    assert config.imap.enabled is True
    assert config.imap.host == "imap.example.test"
    assert config.imap.port == 993
    assert config.imap.transport == "implicit_tls"
    assert config.imap.username == "inbox@acme.example"
    assert config.imap.password_env == "TEST_IMAP_PASSWORD"
    assert config.imap.mailbox == "INBOX"
    assert config.imap.poll_seconds == 60.0
    assert config.imap.max_backoff_seconds == 300.0
    assert config.imap.max_messages_per_poll == 20
    assert config.imap.max_message_bytes == 131072
    assert config.imap.mark_seen is False
    assert config.imap.own_addresses == ()
    assert "TEST_IMAP_PASSWORD" in config.required_env_names()
    assert IMAP_PASSWORD not in config.redacted_summary()


def test_config_imap_validation_required_fields_ranges_and_unknown_keys(tmp_path: Path) -> None:
    # Enabled requires host, username and password_env.
    required_base: dict[str, object] = {
        "imap_enabled": True,
        "imap_host": "imap.example.test",
        "imap_username": "inbox@acme.example",
    }
    for override in (
        {"imap_host": ""},
        {"imap_username": ""},
        {"imap_password_env": ""},
    ):
        path = write_config(tmp_path, **{**required_base, **override})
        with pytest.raises(ConfigError, match="imap"):
            load_config(path)

    # Range caps.
    bad_ranges: list[dict[str, object]] = [
        {"imap_poll_seconds": 4},
        {"imap_poll_seconds": 3601},
        {"imap_max_backoff_seconds": 0},
        {"imap_max_backoff_seconds": 3601},
        {"imap_max_messages_per_poll": 0},
        {"imap_max_messages_per_poll": 101},
        {"imap_max_message_bytes": 65535},
        {"imap_max_message_bytes": 1048577},
    ]
    for bad in bad_ranges:
        path = write_config(
            tmp_path,
            imap_enabled=True,
            imap_host="imap.example.test",
            imap_username="inbox@acme.example",
            **bad,
        )
        with pytest.raises(ConfigError):
            load_config(path)

    # Plaintext transport none only on loopback.
    path = write_config(
        tmp_path,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        imap_transport="none",
    )
    with pytest.raises(ConfigError, match="loopback"):
        load_config(path)

    # own_addresses: bare emails, <=20, duplicates collapsed, lower-cased.
    path = write_config(
        tmp_path,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        own_addresses=["Inbox@Acme.Example", "sender@acme.example"],
    )
    config = load_config(path)
    assert config.imap.own_addresses == ("inbox@acme.example", "sender@acme.example")
    path = write_config(
        tmp_path,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        own_addresses=[f"user{i}@acme.example" for i in range(21)],
    )
    with pytest.raises(ConfigError, match="at most 20"):
        load_config(path)
    path = write_config(
        tmp_path,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        own_addresses=["Display <user@acme.example>"],
    )
    with pytest.raises(ConfigError):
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


# ---------------------------------------------------------------------------
# G6: IMAP poller, reply parsing, state and doctor
# ---------------------------------------------------------------------------


class FakeImapConnection:
    """In-memory IMAP connection implementing the poller/doctor interface."""

    def __init__(
        self,
        *,
        uidvalidity: int = 100,
        highest: int = 0,
        search_result: list[int] | None = None,
        messages: dict[int, bytes] | None = None,
        flags: dict[int, set[str]] | None = None,
        sizes: dict[int, int] | None = None,
        connect_error: BaseException | None = None,
        login_error: BaseException | None = None,
        select_error: BaseException | None = None,
        search_error: BaseException | None = None,
        fetch_error: BaseException | None = None,
        mark_seen_error: BaseException | None = None,
        noop_error: BaseException | None = None,
    ) -> None:
        self.uidvalidity = uidvalidity
        self.highest = highest
        self.search_result = list(search_result or [])
        self.messages = dict(messages or {})
        self.flags = {uid: set(flags or set()) for uid, flags in (flags or {}).items()}
        self.sizes = dict(sizes or {})
        self.connect_error = connect_error
        self.login_error = login_error
        self.select_error = select_error
        self.search_error = search_error
        self.fetch_error = fetch_error
        self.mark_seen_error = mark_seen_error
        self.noop_error = noop_error
        self.calls: list[object] = []
        self.marked_seen: list[int] = []
        self.select_readonly: bool | None = None
        self.search_start: int | None = None
        self.raw_oversized: dict[int, bool] = {}

    def connect(self) -> None:
        self.calls.append("connect")
        if self.connect_error is not None:
            raise self.connect_error

    def login(self, username: str, password: str) -> None:
        self.calls.append(("login", username))
        if self.login_error is not None:
            raise self.login_error

    def select(self, mailbox: str, readonly: bool = True) -> int:
        self.calls.append(("select", mailbox, readonly))
        self.select_readonly = readonly
        if self.select_error is not None:
            raise self.select_error
        return self.uidvalidity

    def highest_uid(self) -> int:
        self.calls.append("highest_uid")
        return self.highest

    def search_uids(self, start_uid: int) -> list[int]:
        self.calls.append(("search", start_uid))
        self.search_start = start_uid
        if self.search_error is not None:
            raise self.search_error
        return list(self.search_result)

    def fetch_meta(self, uid: int) -> MessageMeta:
        self.calls.append(("fetch_meta", uid))
        if self.fetch_error is not None:
            raise self.fetch_error
        raw = self.messages.get(uid, b"")
        size = self.sizes.get(uid, len(raw))
        return MessageMeta(uid=uid, size=size, flags=frozenset(self.flags.get(uid, set())))

    def fetch_raw(self, uid: int, max_bytes: int, oversized: bool) -> bytes:
        self.calls.append(("fetch_raw", uid, max_bytes, oversized))
        self.raw_oversized[uid] = oversized
        if self.fetch_error is not None:
            raise self.fetch_error
        raw = self.messages.get(uid, b"")
        return raw[:max_bytes] if oversized else raw

    def mark_seen(self, uid: int) -> None:
        self.calls.append(("mark_seen", uid))
        if self.mark_seen_error is not None:
            raise self.mark_seen_error
        self.marked_seen.append(uid)

    def noop(self) -> None:
        self.calls.append("noop")
        if self.noop_error is not None:
            raise self.noop_error

    def logout(self) -> None:
        self.calls.append("logout")


def imap_factory_for(fake: object, records: list[object] | None = None):
    def factory(config: ImapConfig, timeout: float = 30.0):
        if records is not None:
            records.append(
                {
                    "host": config.host,
                    "port": config.port,
                    "transport": config.transport,
                    "timeout": timeout,
                }
            )
        if isinstance(fake, BaseException):
            raise fake
        return fake

    return factory


def imap_config(tmp_path: Path, **overrides: object) -> SenderAppConfig:
    values: dict[str, object] = {
        "imap_enabled": True,
        "imap_host": "imap.example.test",
        "imap_username": "inbox@acme.example",
    }
    values.update(overrides)
    return load_config(write_config(tmp_path, **values))


def make_imap_poller(
    tmp_path: Path,
    cp: object,
    fake: object,
    *,
    config: SenderAppConfig | None = None,
    now: datetime = NOW,
    **overrides: object,
) -> tuple[ImapPoller, SenderAppConfig]:
    if config is None:
        config = imap_config(tmp_path, **overrides)
    poller = ImapPoller(
        config,
        client=cp,  # type: ignore[arg-type]
        password=IMAP_PASSWORD,
        imap_factory=imap_factory_for(fake),
        now=lambda: now,
    )
    return poller, config


def seed_imap_state(config: SenderAppConfig, *, uidvalidity: int = 100, last_uid: int = 10) -> None:
    store = ImapStateStore(config.worker.state_dir)
    store.ensure_dirs()
    store.save(
        ImapState(
            version=1,
            account_hash=imap_account_hash(config.imap),
            mailbox=config.imap.mailbox,
            uidvalidity=uidvalidity,
            last_uid=last_uid,
            updated_at=NOW.isoformat(),
        )
    )


def reply_raw(
    *,
    from_h: str | None = "Bob Example <Bob@Example.COM>",
    subject: str = "Re: hello",
    message_id: str | None = "<reply-1@example.test>",
    in_reply_to: str | None = "<orig@acme.example>",
    references: str | None = None,
    auto_submitted: str | None = None,
    x_autoreply: str | None = None,
    precedence: str | None = None,
    x_msg_ref: str | None = None,
    reply_to: str | None = None,
    body: str = "Yes please, send more information.\n> quoted original\n> Reply STOP to opt out.",
) -> bytes:
    headers: list[str] = []
    if from_h is not None:
        headers.append(f"From: {from_h}")
    headers.append("To: inbox@acme.example")
    headers.append(f"Subject: {subject}")
    if message_id is not None:
        headers.append(f"Message-ID: {message_id}")
    if in_reply_to is not None:
        headers.append(f"In-Reply-To: {in_reply_to}")
    if references is not None:
        headers.append(f"References: {references}")
    if auto_submitted is not None:
        headers.append(f"Auto-Submitted: {auto_submitted}")
    if x_autoreply is not None:
        headers.append(f"X-Autoreply: {x_autoreply}")
    if precedence is not None:
        headers.append(f"Precedence: {precedence}")
    if x_msg_ref is not None:
        headers.append(f"X-Msg-Ref: {x_msg_ref}")
    if reply_to is not None:
        headers.append(f"Reply-To: {reply_to}")
    headers.append("MIME-Version: 1.0")
    headers.append('Content-Type: text/plain; charset="utf-8"')
    headers.append("Content-Transfer-Encoding: 8bit")
    return ("\r\n".join(headers) + "\r\n\r\n" + body).encode("utf-8")


# -- parser and payload builder ---------------------------------------------


def test_parse_reply_message_extracts_allowlisted_headers_and_payload(tmp_path: Path) -> None:
    config = imap_config(tmp_path)
    msg_ref = str(uuid.uuid4())
    raw = reply_raw(
        subject="Re: =?UTF-8?Q?Caf=C3=A9?=",
        references="<orig@acme.example> <reply-1@example.test>",
        auto_submitted="auto-replied",
        x_autoreply="yes",
        precedence="bulk",
        x_msg_ref=msg_ref,
        reply_to="alias@customer.test",
    )
    parsed = parse_reply_message(raw, config=config)
    assert parsed.from_address == "bob@example.com"
    assert parsed.own_outbound is False
    assert parsed.subject == "Re: Café"
    assert parsed.message_ref == msg_ref
    assert parsed.raw_message_id == "<reply-1@example.test>"
    assert list(parsed.headers) == [
        "Auto-Submitted",
        "In-Reply-To",
        "References",
        "Message-ID",
        "X-Autoreply",
        "Precedence",
        "X-Msg-Ref",
    ]
    assert "Reply-To" not in parsed.headers
    assert parsed.headers["Auto-Submitted"] == "auto-replied"
    assert parsed.headers["X-Autoreply"] == "yes"
    assert parsed.headers["Precedence"] == "bulk"
    assert "Yes please" in parsed.text
    assert "> quoted original" in parsed.text
    assert "Reply STOP to opt out." in parsed.text
    assert parsed.truncated is False

    account_hash = imap_account_hash(config.imap)
    payload, truncated = build_reply_payload(
        parsed, account_hash=account_hash, uidvalidity=7, uid=42
    )
    assert truncated is False
    assert set(payload) == {
        "message_ref",
        "from",
        "subject",
        "text",
        "headers",
        "provider_message_id",
        "idempotency_key",
        "truncated",
    }
    assert payload["message_ref"] == msg_ref
    assert payload["from"] == "bob@example.com"
    assert payload["subject"] == "Re: Café"
    assert payload["headers"] == parsed.headers
    assert payload["provider_message_id"] == "<reply-1@example.test>"
    expected_key = (
        "reply:"
        + hashlib.sha256(
            f"larcombe-reply:{account_hash}:<reply-1@example.test>".encode()
        ).hexdigest()
    )
    assert payload["idempotency_key"] == expected_key
    assert payload["idempotency_key"] == reply_idempotency_key(
        account_hash, "<reply-1@example.test>"
    )
    assert payload["truncated"] is False
    body = serialize_reply_payload(payload)
    assert len(body) <= MAX_REPLY_BODY_BYTES
    assert json.loads(body.decode("utf-8")) == payload


def test_parse_reply_transports_auto_reply_headers_and_never_skips_them(tmp_path: Path) -> None:
    config = imap_config(tmp_path)
    for auto_value in ("no", "auto-replied", "auto-generated", "auto-notified"):
        parsed = parse_reply_message(
            reply_raw(
                auto_submitted=auto_value,
                x_autoreply="yes",
                precedence="bulk",
                body="Out of office until Monday",
            ),
            config=config,
        )
        assert parsed.own_outbound is False  # auto-replies are never skipped
        assert parsed.headers["Auto-Submitted"] == auto_value
        assert parsed.headers["X-Autoreply"] == "yes"
        assert parsed.headers["Precedence"] == "bulk"
        assert "Out of office" in parsed.text


def test_parse_reply_detects_own_outbound_addresses(tmp_path: Path) -> None:
    config = imap_config(tmp_path, own_addresses=["Extra@Acme.Example", "inbox@acme.example"])
    for own in (
        "hello@acme.example",  # sender.from / reply_to
        "inbox@acme.example",  # polled username / own_addresses
        "extra@acme.example",  # own_addresses, lower-cased
    ):
        parsed = parse_reply_message(reply_raw(from_h=f"Me <{own}>"), config=config)
        assert parsed.own_outbound is True, own
    parsed = parse_reply_message(reply_raw(from_h="Customer <bob@customer.test>"), config=config)
    assert parsed.own_outbound is False


def test_parse_reply_invalid_or_missing_ref_and_from(tmp_path: Path) -> None:
    config = imap_config(tmp_path)
    parsed = parse_reply_message(reply_raw(x_msg_ref="not-a-uuid"), config=config)
    assert parsed.message_ref is None
    parsed = parse_reply_message(reply_raw(x_msg_ref=str(uuid.uuid4()).upper()), config=config)
    assert parsed.message_ref is not None
    assert parsed.message_ref == parsed.message_ref.lower()
    parsed = parse_reply_message(reply_raw(from_h=None), config=config)
    assert parsed.from_address is None
    parsed = parse_reply_message(reply_raw(from_h="not-an-email"), config=config)
    assert parsed.from_address is None


def test_parse_reply_prefers_plain_skips_attachments_and_html_fallback(tmp_path: Path) -> None:
    config = imap_config(tmp_path)
    alternative = EmailMessage()
    alternative["From"] = "Bob <bob@customer.test>"
    alternative["To"] = "inbox@acme.example"
    alternative["Subject"] = "Re: compare"
    alternative["Message-ID"] = "<alt-1@example.test>"
    alternative.set_content("Plain answer: yes please.\n> quoted history", subtype="plain")
    alternative.add_alternative("<html><body><p>HTML PLACEHOLDER</p></body></html>", subtype="html")
    alternative.add_attachment("ATTACHMENT STOP", subtype="plain", filename="quoted.txt")
    parsed = parse_reply_message(alternative.as_bytes(), config=config)
    assert "Plain answer: yes please." in parsed.text
    assert "> quoted history" in parsed.text
    assert "HTML PLACEHOLDER" not in parsed.text
    assert "ATTACHMENT STOP" not in parsed.text

    html_only = EmailMessage()
    html_only["From"] = "Bob <bob@customer.test>"
    html_only["Subject"] = "Re: html"
    html_only["Message-ID"] = "<html-1@example.test>"
    html_only.set_content(
        "<html><head><style>p{color:red}</style><script>alert(1)</script></head>"
        "<body><p>Yes&nbsp;please &amp; thanks</p><blockquote>quoted history</blockquote>"
        "</body></html>",
        subtype="html",
    )
    parsed = parse_reply_message(html_only.as_bytes(), config=config)
    assert "Yes please & thanks" in parsed.text
    assert "quoted history" in parsed.text
    assert "alert" not in parsed.text
    assert "color:red" not in parsed.text
    assert "<p>" not in parsed.text
    assert html_to_text("<b>One</b><br>Two &amp; three") == "One\nTwo & three"

    attachment_only = EmailMessage()
    attachment_only["From"] = "Bob <bob@customer.test>"
    attachment_only["Subject"] = "Re: pdf"
    attachment_only["Message-ID"] = "<pdf-1@example.test>"
    attachment_only.set_content(b"%PDF-1.4", maintype="application", subtype="pdf")
    parsed = parse_reply_message(attachment_only.as_bytes(), config=config)
    assert parsed.text == ""
    assert parsed.from_address == "bob@customer.test"


def test_parse_reply_charset_fallbacks(tmp_path: Path) -> None:
    config = imap_config(tmp_path)
    latin1 = (
        b"From: bob@customer.test\r\nSubject: Re: charset\r\n"
        b"Message-ID: <latin@example.test>\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: text/plain; charset="iso-8859-1"\r\n'
        b"Content-Transfer-Encoding: 8bit\r\n\r\nCaf\xe9 yes please\r\n"
    )
    parsed = parse_reply_message(latin1, config=config)
    assert "Café yes please" in parsed.text

    unknown_charset = (
        b"From: bob@customer.test\r\nSubject: Re: charset\r\n"
        b"Message-ID: <unknown@example.test>\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: text/plain; charset="x-unknown-charset"\r\n'
        b"Content-Transfer-Encoding: 8bit\r\n\r\nYes, send more \xe2\x9c\x93\r\n"
    )
    parsed = parse_reply_message(unknown_charset, config=config)
    assert "send more" in parsed.text
    assert "✓" in parsed.text


def test_parse_reply_missing_or_overlong_message_id_uses_synthetic(tmp_path: Path) -> None:
    config = imap_config(tmp_path)
    account_hash = imap_account_hash(config.imap)
    parsed = parse_reply_message(reply_raw(message_id=None), config=config)
    payload, _ = build_reply_payload(parsed, account_hash=account_hash, uidvalidity=5, uid=9)
    synthetic = synthetic_provider_message_id(account_hash, 5, 9)
    assert synthetic == f"imap:{account_hash[:16]}:5:9"
    assert payload["provider_message_id"] == synthetic
    assert payload["idempotency_key"] == reply_idempotency_key(account_hash, synthetic)

    parsed = parse_reply_message(
        reply_raw(message_id="<" + "x" * 600 + "@example.test>"), config=config
    )
    payload, _ = build_reply_payload(parsed, account_hash=account_hash, uidvalidity=5, uid=10)
    assert payload["provider_message_id"] == synthetic_provider_message_id(account_hash, 5, 10)
    assert len(payload["provider_message_id"]) <= 512


def test_reply_payload_caps_truncation_and_64kib_body(tmp_path: Path) -> None:
    account_hash = "a" * 64
    base = ParsedReply(
        message_ref=None,
        from_address="bob@customer.test",
        subject="S" * 3000,
        text="T" * 40000,
        headers={
            "Auto-Submitted": "a" * 3000,
            "In-Reply-To": "b" * 3000,
            "References": "c" * 3000,
            "Message-ID": "d" * 3000,
            "X-Autoreply": "e" * 3000,
            "Precedence": "f" * 3000,
            "X-Msg-Ref": "g" * 3000,
        },
        raw_message_id="<reply@example.test>",
        own_outbound=False,
        truncated=False,
    )
    payload, truncated = build_reply_payload(base, account_hash=account_hash, uidvalidity=1, uid=2)
    assert truncated is True
    assert payload["truncated"] is True
    assert len(payload["subject"]) <= 2000
    assert len(payload["text"]) <= MAX_TEXT_CHARS
    headers = payload["headers"]
    assert isinstance(headers, dict)
    assert all(len(value) <= 2000 for value in headers.values())
    assert all(name in ALLOWED_HEADER_NAMES for name in headers)
    assert (
        sum(len(name.encode()) + len(value.encode("utf-8")) for name, value in headers.items())
        <= 8192
    )
    body = serialize_reply_payload(payload)
    assert len(body) <= 65536
    assert len(payload["idempotency_key"]) <= 200
    assert payload["message_ref"] is None

    # Escape-heavy text must still fit the 64 KiB JSON body (quotes -> \"), and
    # text cap is characters, not bytes.
    escaped = ParsedReply(
        message_ref=None,
        from_address="bob@customer.test",
        subject="Re: huge",
        text='"' * 40000 + "\nquoted history",
        headers={"Message-ID": "<huge@example.test>"},
        raw_message_id="<huge@example.test>",
        own_outbound=False,
        truncated=False,
    )
    payload, truncated = build_reply_payload(
        escaped, account_hash=account_hash, uidvalidity=1, uid=3
    )
    body = serialize_reply_payload(payload)
    assert len(body) <= 65536
    assert len(str(payload["text"])) <= MAX_TEXT_CHARS
    assert truncated is True and payload["truncated"] is True
    assert json.loads(body.decode("utf-8")) == payload

    # Under-cap payload stays untruncated; raw_truncated propagates.
    small = ParsedReply(
        message_ref=None,
        from_address="bob@customer.test",
        subject="Re: small",
        text="hello",
        headers={"Message-ID": "<small@example.test>"},
        raw_message_id="<small@example.test>",
        own_outbound=False,
        truncated=False,
    )
    payload, truncated = build_reply_payload(small, account_hash=account_hash, uidvalidity=1, uid=4)
    assert truncated is False and payload["truncated"] is False
    capped = ParsedReply(**{**small.__dict__, "truncated": True})
    payload, truncated = build_reply_payload(
        capped, account_hash=account_hash, uidvalidity=1, uid=5
    )
    assert truncated is True and payload["truncated"] is True


def test_serialize_reply_payload_is_compact_utf8() -> None:
    payload = {"from": "bob@example.test", "text": "Café ✓", "truncated": False}
    raw = serialize_reply_payload(payload)
    assert raw == b'{"from":"bob@example.test","text":"Caf\xc3\xa9 \xe2\x9c\x93","truncated":false}'
    assert json.loads(raw.decode("utf-8")) == payload


# -- IMAP state store --------------------------------------------------------


class _FakeUnderlyingImap:
    def __init__(self) -> None:
        self.calls: list[object] = []

    def starttls(self, ssl_context=None):
        self.calls.append(("starttls", ssl_context))
        return ("OK", [b"ok"])

    def login(self, username, password):
        self.calls.append(("login", username))
        return ("OK", [b"ok"])

    def select(self, mailbox, readonly=False):
        self.calls.append(("select", mailbox, readonly))
        return ("OK", [b"1"])

    def response(self, name):
        self.calls.append(("response", name))
        return ("UIDVALIDITY", [b"77"])

    def uid(self, command, *args):
        self.calls.append(("uid", command) + args)
        if command == "SEARCH":
            if args == (None, "ALL"):
                return ("OK", [b"5 9 12"])
            if args == (None, "UID", "10:*"):
                return ("OK", [b"5 12"])
        if command == "FETCH":
            query = args[1]
            if "RFC822.SIZE" in query:
                return ("OK", [(b"12 (UID 12 RFC822.SIZE 100 FLAGS (\\Seen \\Answered))", b"")])
            if "BODY.PEEK[]<0." in query:
                return ("OK", [(b"12 (UID 12 BODY[]<0> {3}", b"abc")])
            if "BODY.PEEK[]" in query:
                return ("OK", [(b"12 (UID 12 BODY[] {5}", b"hello")])
        if command == "STORE":
            return ("OK", [b"12 (FLAGS (\\Seen))"])
        raise AssertionError(f"unexpected UID command {command} {args}")

    def noop(self):
        self.calls.append(("noop",))
        return ("OK", [b"ok"])

    def logout(self):
        self.calls.append(("logout",))
        return ("BYE", [b"bye"])


class _FakeImaplibModule:
    def __init__(self, underlying: _FakeUnderlyingImap) -> None:
        self.underlying = underlying
        self.constructed: list[object] = []

    def IMAP4(self, host, port, timeout=None):
        self.constructed.append(("IMAP4", host, port, timeout))
        return self.underlying

    def IMAP4_SSL(self, host, port, ssl_context=None, timeout=None):
        self.constructed.append(("IMAP4_SSL", host, port, ssl_context, timeout))
        return self.underlying


def test_imap_account_hash_is_stable_pii_free_and_input_sensitive() -> None:
    base = ImapConfig(
        enabled=True,
        host="imap.example.test",
        port=993,
        transport="implicit_tls",
        username="Inbox@Acme.Example",
        password_env="TEST_IMAP_PASSWORD",
        mailbox="INBOX",
    )
    account_hash = imap_account_hash(base)
    assert len(account_hash) == 64
    assert "@" not in account_hash and "acme" not in account_hash
    assert imap_account_hash(base) == account_hash
    assert imap_account_hash(base).lower() == account_hash
    variants = [
        {**base.__dict__, "host": "imap2.example.test"},
        {**base.__dict__, "port": 143},
        {**base.__dict__, "transport": "starttls"},
        {**base.__dict__, "username": "other@acme.example"},
        {**base.__dict__, "mailbox": "Archive"},
    ]
    for variant in variants:
        assert imap_account_hash(ImapConfig(**variant)) != account_hash


def test_imap_state_store_roundtrip_permissions_and_content(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = ImapStateStore(state)
    store.ensure_dirs()
    account_hash = "b" * 64
    initial = ImapState(
        version=1,
        account_hash=account_hash,
        mailbox="INBOX",
        uidvalidity=77,
        last_uid=12,
        updated_at=NOW.isoformat(),
    )
    store.save(initial)
    path = store.state_path(account_hash)
    assert path.name == f"{account_hash}.json"
    assert (path.stat().st_mode & 0o777) == 0o600
    assert (store.imap_dir.stat().st_mode & 0o777) == 0o700
    assert (store.attention_dir.stat().st_mode & 0o777) == 0o700
    data = json.loads(path.read_text())
    assert set(data) == {
        "version",
        "account_hash",
        "mailbox",
        "uidvalidity",
        "last_uid",
        "updated_at",
    }
    for forbidden in ("body", "from", "subject", "Message-ID", "token", "@"):
        assert forbidden not in path.read_text()
    assert store.load(account_hash, "INBOX") == initial
    advanced = store.advance(
        account_hash=account_hash,
        mailbox="INBOX",
        uidvalidity=77,
        uid=15,
        now=NOW + timedelta(seconds=5),
    )
    assert advanced.last_uid == 15
    assert (path.stat().st_mode & 0o777) == 0o600
    assert store.load(account_hash, "INBOX").last_uid == 15


def test_imap_state_corrupt_or_mismatched_is_quarantined(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = ImapStateStore(state)
    store.ensure_dirs()
    account_hash = "c" * 64
    path = store.state_path(account_hash)
    path.write_text("{not valid json")
    os.chmod(path, 0o600)
    assert store.load(account_hash, "INBOX") is None
    assert not path.exists()
    quarantined = list(store.attention_dir.glob("corrupt-state-*.json"))
    assert len(quarantined) == 1
    assert (quarantined[0].stat().st_mode & 0o777) == 0o600

    # Valid JSON but with unexpected key -> quarantined and treated as first run.
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "account_hash": account_hash,
                "mailbox": "INBOX",
                "uidvalidity": 1,
                "last_uid": 2,
                "updated_at": NOW.isoformat(),
                "recipient": "bob@example.test",
            }
        )
    )
    os.chmod(path, 0o600)
    assert store.load(account_hash, "INBOX") is None
    assert not path.exists()
    assert len(list(store.attention_dir.glob("corrupt-state-*.json"))) == 2

    # Wrong account hash -> quarantined.
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "account_hash": "d" * 64,
                "mailbox": "INBOX",
                "uidvalidity": 1,
                "last_uid": 2,
                "updated_at": NOW.isoformat(),
            }
        )
    )
    os.chmod(path, 0o600)
    assert store.load(account_hash, "INBOX") is None
    assert not path.exists()
    assert len(list(store.attention_dir.glob("corrupt-state-*.json"))) == 3


def test_imap_attention_record_contains_no_content(tmp_path: Path) -> None:
    store = ImapStateStore(tmp_path / "state")
    store.ensure_dirs()
    target = store.park(
        account_hash="e" * 64,
        mailbox="INBOX",
        uidvalidity=77,
        uid=12,
        error_code="idempotency_conflict",
        status=409,
    )
    assert (target.stat().st_mode & 0o777) == 0o600
    raw = target.read_text()
    data = json.loads(raw)
    assert set(data) == {
        "account_hash",
        "mailbox",
        "uidvalidity",
        "uid",
        "error_code",
        "status",
    }
    assert data["uid"] == 12 and data["status"] == 409
    assert data["error_code"] == "idempotency_conflict"
    for forbidden in ("body", "from", "subject", "Message-ID", "@"):
        assert forbidden not in raw


# -- stdlib imaplib adapter --------------------------------------------------


def _imap_config_for_adapter(*, transport: str = "implicit_tls", port: int = 993) -> ImapConfig:
    return ImapConfig(
        enabled=True,
        host="imap.example.test",
        port=port,
        transport=transport,
        username="inbox@acme.example",
        password_env="TEST_IMAP_PASSWORD",
        mailbox="INBOX",
    )


def test_stdlib_imap_adapter_uses_readonly_select_body_peek_and_no_mutation() -> None:
    underlying = _FakeUnderlyingImap()
    module = _FakeImaplibModule(underlying)
    connection = StdlibImapConnection(_imap_config_for_adapter(), timeout=5.0, imap_module=module)
    connection.connect()
    plain_connect = module.constructed[0]
    assert plain_connect[0] == "IMAP4_SSL"
    assert plain_connect[1:3] == ("imap.example.test", 993)
    assert isinstance(plain_connect[3], ssl.SSLContext)
    assert plain_connect[3].verify_mode == ssl.CERT_REQUIRED
    assert plain_connect[4] == 5.0
    connection.login("inbox@acme.example", IMAP_PASSWORD)
    assert connection.select("INBOX", readonly=True) == 77
    assert connection.highest_uid() == 12
    assert connection.search_uids(10) == [5, 12]
    meta = connection.fetch_meta(12)
    assert meta.size == 100
    assert meta.flags == frozenset({"\\seen", "\\answered"})
    assert connection.fetch_raw(12, max_bytes=131072, oversized=False) == b"hello"
    connection.noop()
    connection.logout()

    assert ("select", '"INBOX"', True) in underlying.calls
    assert ("response", "UIDVALIDITY") in underlying.calls
    assert ("uid", "SEARCH", None, "ALL") in underlying.calls
    assert ("uid", "SEARCH", None, "UID", "10:*") in underlying.calls
    assert ("uid", "FETCH", "12", "(UID RFC822.SIZE FLAGS)") in underlying.calls
    assert ("uid", "FETCH", "12", "(UID BODY.PEEK[])") in underlying.calls
    commands = [call for call in underlying.calls if isinstance(call, tuple) and call[0] == "uid"]
    assert not any(command[1] in ("EXPUNGE", "STORE", "COPY", "APPEND") for command in commands)
    assert not any(
        command[1] == "FETCH" and "BODY[]" in command[2] and "PEEK" not in command[2]
        for command in commands
    )


def test_stdlib_imap_adapter_starttls_partial_fetch_and_mark_seen() -> None:
    underlying = _FakeUnderlyingImap()
    module = _FakeImaplibModule(underlying)
    connection = StdlibImapConnection(
        _imap_config_for_adapter(transport="starttls", port=143), imap_module=module
    )
    connection.connect()
    assert module.constructed[0][0] == "IMAP4"
    assert module.constructed[0][1:3] == ("imap.example.test", 143)
    starttls_calls = [call for call in underlying.calls if call[0] == "starttls"]
    assert len(starttls_calls) == 1
    assert isinstance(starttls_calls[0][1], ssl.SSLContext)
    assert starttls_calls[0][1].verify_mode == ssl.CERT_REQUIRED

    connection.login("inbox@acme.example", IMAP_PASSWORD)
    assert connection.select("INBOX", readonly=False) == 77
    assert ("select", '"INBOX"', False) in underlying.calls
    assert connection.fetch_raw(12, max_bytes=65536, oversized=True) == b"abc"
    assert ("uid", "FETCH", "12", "(UID BODY.PEEK[]<0.65536>)") in underlying.calls
    connection.mark_seen(12)
    assert ("uid", "STORE", "12", "+FLAGS.SILENT", "(\\Seen)") in underlying.calls


def test_stdlib_imap_adapter_normalizes_errors() -> None:
    class FailingUnderlying(_FakeUnderlyingImap):
        def select(self, mailbox, readonly=False):
            return ("NO", [b"mailbox does not exist"])

    connection = StdlibImapConnection(
        _imap_config_for_adapter(),
        imap_module=_FakeImaplibModule(FailingUnderlying()),
    )
    connection.connect()
    with pytest.raises(Exception, match="SELECT failed"):
        connection.select("INBOX", readonly=True)


# -- doctor IMAP -------------------------------------------------------------


def _imap_doctor_setup(tmp_path: Path, **overrides: object):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    os.chmod(state, 0o700)
    return write_config(
        tmp_path,
        state_dir=state,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        **overrides,
    )


def test_doctor_imap_enabled_passes_and_never_fetches_or_mutates(tmp_path: Path) -> None:
    path = _imap_doctor_setup(tmp_path)
    fake_imap = FakeImapConnection()
    seen: list[httpx.Request] = []
    report = run_doctor(
        path,
        env=IMAP_ENV,
        http_transport=_whoami_transport(seen=seen),
        smtp_factory=factory_for(FakeSMTP()),
        imap_factory=imap_factory_for(fake_imap),
    )
    # Default whoami transport lacks replies:write, so the scope check must fail
    # with an actionable hint (G5 tokens need add/rotate).
    output = "\n".join(report.lines())
    assert report.exit_code == 1
    assert "[FAIL] control_plane.replies_scope:" in output and "replies:write" in output

    # With replies:write present, every check passes.
    def whoami_with_scope(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "tenant_id": "tenant-1",
                "token_id": "token-1",
                "token_name": "sender-1",
                "scopes": ["outbox:read", "delivery:write", "replies:write"],
                "client_ip": "203.0.113.9",
                "allowed": True,
                "allowlist_count": 1,
                "rate_limit_per_minute": 60,
            },
        )

    report = run_doctor(
        path,
        env=IMAP_ENV,
        http_transport=httpx.MockTransport(whoami_with_scope),
        smtp_factory=factory_for(FakeSMTP()),
        imap_factory=imap_factory_for(fake_imap),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 0, output
    assert TOKEN not in output and SMTP_PASSWORD not in output and IMAP_PASSWORD not in output
    assert "[ok] env.TEST_IMAP_PASSWORD: present" in output
    assert "[ok] control_plane.replies_scope:" in output
    assert "[ok] imap.connect:" in output and "[ok] imap.login:" in output
    assert "[ok] imap.select:" in output and "[ok] imap.noop:" in output
    assert "[ok] imap.logout:" in output
    assert ("select", "INBOX", True) in fake_imap.calls
    assert (
        "connect" in fake_imap.calls and "noop" in fake_imap.calls and "logout" in fake_imap.calls
    )
    forbidden = {call[0] for call in fake_imap.calls if isinstance(call, tuple)}
    assert forbidden.isdisjoint({"fetch_meta", "fetch_raw", "search", "mark_seen", "highest_uid"})
    assert "highest_uid" not in fake_imap.calls


def test_doctor_imap_login_failure_is_redacted(tmp_path: Path) -> None:
    path = _imap_doctor_setup(tmp_path)
    fake_imap = FakeImapConnection(
        login_error=RuntimeError(
            f"LOGIN failed for inbox@acme.example with password={IMAP_PASSWORD}"
        )
    )
    report = run_doctor(
        path,
        env=IMAP_ENV,
        http_transport=_whoami_transport(),
        smtp_factory=factory_for(FakeSMTP()),
        imap_factory=imap_factory_for(fake_imap),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 1
    assert "[FAIL] imap.login:" in output
    assert IMAP_PASSWORD not in output
    assert "inbox@acme.example" not in output
    assert "logout" in fake_imap.calls


def test_doctor_imap_connect_failure_makes_no_further_calls(tmp_path: Path) -> None:
    path = _imap_doctor_setup(tmp_path)
    fake_imap = FakeImapConnection(connect_error=ConnectionRefusedError("refused"))
    report = run_doctor(
        path,
        env=IMAP_ENV,
        http_transport=_whoami_transport(),
        smtp_factory=factory_for(FakeSMTP()),
        imap_factory=imap_factory_for(fake_imap),
    )
    output = "\n".join(report.lines())
    assert report.exit_code == 1
    assert "[FAIL] imap.connect:" in output
    assert fake_imap.calls == ["connect"]


def test_doctor_imap_disabled_does_not_connect(tmp_path: Path) -> None:
    path = _doctor_setup(tmp_path)

    def forbidden_factory(*_args: object, **_kwargs: object):
        raise AssertionError("IMAP factory must not be called when disabled")

    report = run_doctor(
        path,
        env=ENV,
        http_transport=_whoami_transport(),
        smtp_factory=factory_for(FakeSMTP()),
        imap_factory=forbidden_factory,
    )
    assert report.exit_code == 0
    assert "[ok] imap: inactive" in "\n".join(report.lines())


# -- poller ------------------------------------------------------------------


def test_imap_poller_baselines_first_run_then_rebaselines_on_uidvalidity(tmp_path: Path) -> None:
    cp = FakeCP()
    fake = FakeImapConnection(uidvalidity=100, highest=42, search_result=[1, 2, 42])
    poller, config = make_imap_poller(tmp_path, cp, fake)
    result = poller.poll_once()
    assert result.kind == "baseline"
    assert cp.reply_payloads == []
    state = ImapStateStore(config.worker.state_dir).load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.uidvalidity == 100 and state.last_uid == 42
    assert ("select", "INBOX", True) in fake.calls
    assert "highest_uid" in fake.calls
    assert "logout" in fake.calls
    assert not any(
        isinstance(call, tuple) and call[0] in ("fetch_meta", "fetch_raw", "mark_seen")
        for call in fake.calls
    )
    assert not any(isinstance(call, tuple) and call[0] == "search" for call in fake.calls)

    # UIDVALIDITY changed -> re-baseline to new highest UID, no historical flood.
    fake2 = FakeImapConnection(uidvalidity=101, highest=50, search_result=[40, 50])
    fake2.messages[50] = reply_raw(message_id="<old@example.test>")
    poller2, _ = make_imap_poller(tmp_path, cp, fake2, config=config)
    result = poller2.poll_once()
    assert result.kind == "baseline"
    assert cp.reply_payloads == []
    state = ImapStateStore(config.worker.state_dir).load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.uidvalidity == 101 and state.last_uid == 50


def test_imap_poller_posts_new_uids_filters_n_star_and_advances(tmp_path: Path) -> None:
    cp = FakeCP()
    fake = FakeImapConnection(
        uidvalidity=100,
        highest=12,
        search_result=[10, 11, 12],  # n:* also returns the last UID (10)
        messages={
            11: reply_raw(message_id="<11@example.test>", x_msg_ref=str(uuid.uuid4())),
            12: reply_raw(
                from_h="Alice <alice@customer.test>",
                message_id="<12@example.test>",
                auto_submitted="auto-replied",
                body="Out of office",
            ),
        },
        sizes={11: 400, 12: 350},
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "done" and result.processed == 2
    assert len(cp.reply_payloads) == 2
    assert cp.reply_payloads[0]["provider_message_id"] == "<11@example.test>"
    assert cp.reply_payloads[1]["provider_message_id"] == "<12@example.test>"
    assert cp.reply_payloads[1]["headers"]["Auto-Submitted"] == "auto-replied"
    state = ImapStateStore(config.worker.state_dir).load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 12
    assert ("search", 11) in fake.calls
    assert not any(call == ("fetch_meta", 10) for call in fake.calls)
    assert ("fetch_raw", 11, 131072, False) in fake.calls
    assert fake.select_readonly is True
    assert fake.marked_seen == []
    assert "logout" in fake.calls


def test_imap_poller_max_messages_per_poll_and_cursor_continuation(tmp_path: Path) -> None:
    cp = FakeCP()
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11, 12, 13],
        messages={
            11: reply_raw(message_id="<11@example.test>"),
            12: reply_raw(message_id="<12@example.test>"),
            13: reply_raw(message_id="<13@example.test>"),
        },
    )
    poller, config = make_imap_poller(tmp_path, cp, fake, imap_max_messages_per_poll=2)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    first = poller.poll_once()
    assert first.kind == "done" and first.processed == 2
    state = ImapStateStore(config.worker.state_dir).load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 12
    second = poller.poll_once()
    assert second.kind == "done" and second.processed == 1
    state = ImapStateStore(config.worker.state_dir).load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 13
    assert [p["provider_message_id"] for p in cp.reply_payloads] == [
        "<11@example.test>",
        "<12@example.test>",
        "<13@example.test>",
    ]


def test_imap_poller_skips_own_outbound_but_never_auto_replies(tmp_path: Path) -> None:
    cp = FakeCP()
    messages = {
        11: reply_raw(from_h="Acme <hello@acme.example>", message_id="<11@x>"),
        12: reply_raw(from_h="Acme <hello@acme.example>", message_id="<12@x>"),
        13: reply_raw(from_h="Acme <hello@acme.example>", message_id="<13@x>"),
        14: reply_raw(from_h="inbox@acme.example", message_id="<14@x>"),
        15: reply_raw(
            from_h="bob@customer.test",
            message_id="<15@x>",
            auto_submitted="auto-replied",
            body="Out of office until Monday",
        ),
        16: reply_raw(from_h="carol@customer.test", message_id="<16@x>"),
    }
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11, 12, 13, 14, 15, 16],
        messages=messages,
        flags={11: {"\\Sent"}, 12: {"\\Draft"}},
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "done" and result.processed == 6
    assert [p["provider_message_id"] for p in cp.reply_payloads] == ["<15@x>", "<16@x>"]
    assert cp.reply_payloads[0]["headers"]["Auto-Submitted"] == "auto-replied"
    assert "Out of office" in str(cp.reply_payloads[0]["text"])
    # \Sent/\Draft are skipped before fetching the body.
    assert not any(
        call[0] == "fetch_raw" and call[1] in (11, 12)
        for call in fake.calls
        if isinstance(call, tuple)
    )
    state = ImapStateStore(config.worker.state_dir).load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 16


def test_imap_poller_oversized_uses_partial_fetch_and_truncated_true(tmp_path: Path) -> None:
    cp = FakeCP()
    huge = reply_raw(message_id="<huge@example.test>", body="x" * 100000)
    assert len(huge) > 65536
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: huge},
        sizes={11: len(huge)},
    )
    poller, config = make_imap_poller(tmp_path, cp, fake, imap_max_message_bytes=65536)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "done" and result.processed == 1
    assert ("fetch_raw", 11, 65536, True) in fake.calls
    payload = cp.reply_payloads[0]
    assert payload["provider_message_id"] == "<huge@example.test>"
    assert payload["truncated"] is True
    assert len(payload["text"]) <= MAX_TEXT_CHARS
    assert len(serialize_reply_payload(payload)) <= MAX_REPLY_BODY_BYTES
    state = ImapStateStore(config.worker.state_dir).load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 11


def test_imap_poller_crash_after_2xx_before_persist_reposts_same_key(tmp_path: Path) -> None:
    cp = FakeCP(replies=[HttpResponse(201, {"ok": True, "idempotent": False})])
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    original_save = poller._store.save
    calls = {"count": 0}

    def flaky_save(state: ImapState) -> None:
        calls["count"] += 1
        if calls["count"] == 1:
            raise OSError("disk full")
        original_save(state)

    poller._store.save = flaky_save  # type: ignore[method-assign]
    result = poller.poll_once()
    assert result.kind == "error"
    assert len(cp.reply_payloads) == 1
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 10  # cursor NOT advanced

    # Restart: refetch the same UID and re-POST the identical payload/key.
    cp2 = FakeCP(replies=[HttpResponse(200, {"ok": True, "idempotent": True})])
    fake2 = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    poller2, _ = make_imap_poller(tmp_path, cp2, fake2, config=config)
    result2 = poller2.poll_once()
    assert result2.kind == "done" and result2.processed == 1
    assert cp2.reply_payloads[0] == cp.reply_payloads[0]
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 11


@pytest.mark.parametrize("status", [401, 403])
def test_imap_poller_auth_refusal_keeps_cursor_and_retry_succeeds(
    tmp_path: Path, status: int
) -> None:
    cp = FakeCP(
        replies=[
            HttpResponse(
                status, {"error": "insufficient_scope" if status == 403 else "worker_auth_required"}
            ),
            HttpResponse(201, {"ok": True, "idempotent": False}),
        ]
    )
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "auth" and result.pending is not None
    assert result.pending.payload == cp.reply_payloads[0]
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 10
    assert "logout" in fake.calls
    retry = poller.retry_pending(result.pending)
    assert retry.kind == "done"
    assert cp.reply_payloads[1] == cp.reply_payloads[0]
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 11


@pytest.mark.parametrize("status", [429, 500, 503])
def test_imap_poller_transient_refusal_keeps_cursor_and_retry_succeeds(
    tmp_path: Path, status: int
) -> None:
    cp = FakeCP(
        replies=[
            HttpResponse(
                status,
                {"error": "rate_limited" if status == 429 else "server_error"},
                retry_after=7.5,
            ),
            HttpResponse(201, {"ok": True, "idempotent": False}),
        ]
    )
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "transient" and result.pending is not None
    assert result.retry_after == 7.5
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 10
    retry = poller.retry_pending(result.pending)
    assert retry.kind == "done"
    assert cp.reply_payloads[1] == cp.reply_payloads[0]
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 11


def test_imap_poller_network_error_keeps_cursor_and_retries_same_payload(tmp_path: Path) -> None:
    cp = FakeCP(replies=[httpx.ConnectError("unreachable"), HttpResponse(201, {"ok": True})])
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "transient" and result.pending is not None
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 10
    assert poller.retry_pending(result.pending).kind == "done"
    assert cp.reply_payloads[1] == cp.reply_payloads[0]
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 11


def test_imap_poller_permanent_4xx_parks_content_free_attention_and_advances(
    tmp_path: Path,
) -> None:
    cp = FakeCP(
        replies=[
            HttpResponse(409, {"error": "idempotency_conflict"}),
            HttpResponse(422, {"error": "validation_error"}),
            HttpResponse(201, {"ok": True, "idempotent": False}),
        ]
    )
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11, 12, 13],
        messages={
            11: reply_raw(message_id="<11@example.test>", body="SECRETBODY yes please"),
            12: reply_raw(message_id="<12@example.test>", body="SECRETBODY no"),
            13: reply_raw(message_id="<13@example.test>", body="SECRETBODY yes"),
        },
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "done" and result.processed == 3
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 13
    assert [p["provider_message_id"] for p in cp.reply_payloads] == [
        "<11@example.test>",
        "<12@example.test>",
        "<13@example.test>",
    ]
    attention = sorted(store.attention_dir.glob("*.json"))
    assert len(attention) == 2
    records = []
    for path in attention:
        raw = path.read_text()
        assert "@" not in raw and "SECRETBODY" not in raw
        assert (path.stat().st_mode & 0o777) == 0o600
        records.append(json.loads(raw))
    assert {record["uid"] for record in records} == {11, 12}
    assert {record["error_code"] for record in records} == {
        "idempotency_conflict",
        "validation_error",
    }
    assert {record["status"] for record in records} == {409, 422}
    assert all(
        set(record) == {"account_hash", "mailbox", "uidvalidity", "uid", "error_code", "status"}
        for record in records
    )


def test_imap_poller_invalid_from_and_parse_failure_park_and_advance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import larcombe_sender.imap_poller as poller_module

    original_parse = poller_module.parse_reply_message

    def flaky_parse(raw: bytes, **kwargs: object):
        if b"BOOM" in raw:
            raise RuntimeError("parse exploded for bob@example.test")
        return original_parse(raw, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(poller_module, "parse_reply_message", flaky_parse)
    cp = FakeCP()
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11, 12],
        messages={
            11: reply_raw(from_h=None, message_id="<11@example.test>"),
            12: reply_raw(message_id="<12@example.test>", body="BOOM yes please"),
        },
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "done" and result.processed == 2
    assert cp.reply_payloads == []
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 12
    attention = sorted(store.attention_dir.glob("*.json"))
    assert len(attention) == 2
    records = [json.loads(path.read_text()) for path in attention]
    assert {record["uid"] for record in records} == {11, 12}
    assert {record["error_code"] for record in records} == {"invalid_from", "parse_failed"}
    for path in attention:
        raw = path.read_text()
        assert "@" not in raw and "BOOM" not in raw and "SECRETBODY" not in raw
        assert (path.stat().st_mode & 0o777) == 0o600


def test_imap_poller_mark_seen_only_after_2xx_and_only_seen_flag(tmp_path: Path) -> None:
    cp = FakeCP(
        replies=[
            HttpResponse(201, {"ok": True}),
            HttpResponse(500, {"error": "server_error"}),
            HttpResponse(201, {"ok": True}),
        ]
    )
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11, 12],
        messages={
            11: reply_raw(message_id="<11@example.test>"),
            12: reply_raw(message_id="<12@example.test>"),
        },
    )
    poller, config = make_imap_poller(tmp_path, cp, fake, imap_mark_seen=True)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "transient" and result.pending is not None
    assert fake.select_readonly is False
    assert fake.marked_seen == [11]  # marked after the first 2xx only
    assert ("mark_seen", 12) not in fake.calls
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 11

    retry = poller.retry_pending(result.pending)
    assert retry.kind == "done"
    assert fake.marked_seen == [11, 12]  # best-effort reconnect marks \Seen only
    assert fake.calls.count(("select", "INBOX", False)) >= 2
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 12


def test_imap_poller_corrupt_state_is_quarantined_then_baselines(tmp_path: Path) -> None:
    cp = FakeCP()
    fake = FakeImapConnection(uidvalidity=100, highest=30, search_result=[30])
    poller, config = make_imap_poller(tmp_path, cp, fake)
    store = ImapStateStore(config.worker.state_dir)
    store.ensure_dirs()
    path = store.state_path(imap_account_hash(config.imap))
    path.write_text("{broken")
    os.chmod(path, 0o600)
    result = poller.poll_once()
    assert result.kind == "baseline"
    assert cp.reply_payloads == []
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 30
    assert len(list(store.attention_dir.glob("corrupt-state-*.json"))) == 1


def test_imap_poller_imap_failure_returns_error_without_advancing(tmp_path: Path) -> None:
    cp = FakeCP()
    fake = FakeImapConnection(
        uidvalidity=100, search_result=[11], fetch_error=ConnectionError("imap dropped")
    )
    fake.messages[11] = reply_raw(message_id="<11@example.test>")
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "error"
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 10
    assert cp.reply_payloads == []
    assert "logout" in fake.calls


# -- loop integration with IMAP ----------------------------------------------


def test_loop_pending_reply_blocks_outbox_until_retried(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP()
    fake_imap = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    cp = FakeCP(
        gets=[HttpResponse(204)],
        replies=[
            HttpResponse(500, {"error": "server_error"}),
            HttpResponse(201, {"ok": True, "idempotent": False}),
        ],
    )
    seed_imap_state(imap_config(tmp_path), uidvalidity=100, last_uid=10)
    loop = make_loop(
        tmp_path,
        cp,
        smtp_factory=factory_for(fake_smtp),
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory_for(fake_imap),
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    first = loop.run_cycle()
    assert first.exit_code == 1 and first.action == "reply_pending"
    assert cp.get_count == 0  # no outbox lease while a known reply is un-reported
    assert len(cp.reply_payloads) == 1
    state = ImapStateStore(tmp_path / "state").load(
        imap_account_hash(imap_config(tmp_path).imap), "INBOX"
    )
    assert state is not None and state.last_uid == 10

    second = loop.run_cycle()
    assert second.exit_code == 0
    assert cp.get_count == 1  # replay retired first, then the outbox was polled
    assert len(cp.reply_payloads) == 2
    assert cp.reply_payloads[1] == cp.reply_payloads[0]
    state = ImapStateStore(tmp_path / "state").load(
        imap_account_hash(imap_config(tmp_path).imap), "INBOX"
    )
    assert state is not None and state.last_uid == 11
    assert fake_smtp.calls == []


def test_loop_reply_auth_refusal_blocks_outbox_then_recovers(tmp_path: Path) -> None:
    fake_imap = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    cp = FakeCP(
        gets=[HttpResponse(204)],
        replies=[
            HttpResponse(403, {"error": "insufficient_scope"}),
            HttpResponse(201, {"ok": True, "idempotent": False}),
        ],
    )
    seed_imap_state(imap_config(tmp_path), uidvalidity=100, last_uid=10)
    loop = make_loop(
        tmp_path,
        cp,
        smtp_factory=factory_for(FakeSMTP()),
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory_for(fake_imap),
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    first = loop.run_cycle()
    assert first.exit_code == 3 and first.action == "reply_auth"
    assert cp.get_count == 0
    assert len(cp.reply_payloads) == 1
    second = loop.run_cycle()
    assert second.exit_code == 0
    assert cp.get_count == 1
    assert cp.reply_payloads[1] == cp.reply_payloads[0]
    state = ImapStateStore(tmp_path / "state").load(
        imap_account_hash(imap_config(tmp_path).imap), "INBOX"
    )
    assert state is not None and state.last_uid == 11


def test_imap_failure_does_not_stop_smtp_delivery(tmp_path: Path) -> None:
    fake_smtp = FakeSMTP()
    fake_imap = FakeImapConnection(connect_error=ConnectionRefusedError("imap down"))
    payload = outbox_payload()
    cp = FakeCP(gets=[HttpResponse(200, payload)])
    loop = make_loop(
        tmp_path,
        cp,
        smtp_factory=factory_for(fake_smtp),
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory_for(fake_imap),
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    result = loop.run_cycle()
    assert result.exit_code == 0 and result.action == "sent"
    assert fake_smtp.calls.count("data") == 1
    assert len(cp.delivery_payloads) == 1
    assert cp.delivery_payloads[0]["status"] == "sent"
    assert fake_imap.calls[0] == "connect"
    assert fake_imap.calls.count("connect") == 1
    state_path = ImapStateStore(tmp_path / "state").state_path(
        imap_account_hash(imap_config(tmp_path).imap)
    )
    assert not state_path.exists()  # never got as far as a baseline

    # Immediate second cycle: IMAP is in backoff, so it is not retried yet.
    second = loop.run_cycle()
    assert second.exit_code == 0
    assert fake_imap.calls.count("connect") == 1
    assert cp.get_count == 2


def test_loop_imap_baseline_then_outbox_poll(tmp_path: Path) -> None:
    fake_imap = FakeImapConnection(uidvalidity=100, highest=5, search_result=[5])
    cp = FakeCP(gets=[HttpResponse(204)])
    loop = make_loop(
        tmp_path,
        cp,
        smtp_factory=factory_for(FakeSMTP()),
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory_for(fake_imap),
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    result = loop.run_cycle()
    assert result.exit_code == 0 and result.action == "idle"
    assert cp.get_count == 1
    assert cp.reply_payloads == []
    state = ImapStateStore(tmp_path / "state").load(
        imap_account_hash(imap_config(tmp_path).imap), "INBOX"
    )
    assert state is not None and state.last_uid == 5


def test_loop_imap_poll_waits_for_poll_seconds_and_catches_up(tmp_path: Path) -> None:
    holder = {"now": NOW}
    fake_imap = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: reply_raw(message_id="<11@example.test>")},
    )
    cp = FakeCP()
    seed_imap_state(imap_config(tmp_path, imap_poll_seconds=60), uidvalidity=100, last_uid=10)
    loop = make_loop(
        tmp_path,
        cp,
        smtp_factory=factory_for(FakeSMTP()),
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory_for(fake_imap),
        now=lambda: holder["now"],
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        imap_poll_seconds=60,
    )
    assert loop.run_cycle().exit_code == 0
    assert len(cp.reply_payloads) == 1  # uid 11 reported on the first poll

    fake_imap.search_result = [11, 12]
    fake_imap.messages[12] = reply_raw(message_id="<12@example.test>")
    holder["now"] = NOW + timedelta(seconds=30)
    assert loop.run_cycle().exit_code == 0
    assert len(cp.reply_payloads) == 1  # not due yet (poll_seconds=60)

    holder["now"] = NOW + timedelta(seconds=60)
    assert loop.run_cycle().exit_code == 0
    assert [p["provider_message_id"] for p in cp.reply_payloads] == [
        "<11@example.test>",
        "<12@example.test>",
    ]
    state = ImapStateStore(tmp_path / "state").load(
        imap_account_hash(imap_config(tmp_path).imap), "INBOX"
    )
    assert state is not None and state.last_uid == 12


def test_cli_run_missing_imap_password_returns_2_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(
        tmp_path,
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
    )
    monkeypatch.setenv("TEST_WORKER_TOKEN", TOKEN)
    monkeypatch.setenv("TEST_SMTP_PASSWORD", SMTP_PASSWORD)
    monkeypatch.delenv("TEST_IMAP_PASSWORD", raising=False)
    code = cli.main(["run", "--once", "--config", str(path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "TEST_IMAP_PASSWORD" in captured.err
    assert TOKEN not in captured.err and SMTP_PASSWORD not in captured.err


def test_imap_poller_overlong_from_and_unknown_size_are_handled_safely(tmp_path: Path) -> None:
    cp = FakeCP()
    long_from = "a" * 400 + "@customer.test"
    raw = reply_raw(from_h=long_from, message_id="<long@example.test>")
    fake = FakeImapConnection(
        uidvalidity=100,
        search_result=[11],
        messages={11: raw},
        sizes={11: None},  # RFC822.SIZE missing -> conservative bounded partial fetch
    )
    poller, config = make_imap_poller(tmp_path, cp, fake)
    seed_imap_state(config, uidvalidity=100, last_uid=10)
    result = poller.poll_once()
    assert result.kind == "done" and result.processed == 1
    assert cp.reply_payloads == []
    assert ("fetch_raw", 11, 131072, True) in fake.calls
    store = ImapStateStore(config.worker.state_dir)
    state = store.load(imap_account_hash(config.imap), "INBOX")
    assert state is not None and state.last_uid == 11
    attention = list(store.attention_dir.glob("*.json"))
    assert len(attention) == 1
    record = json.loads(attention[0].read_text())
    assert record["error_code"] == "invalid_from"
    assert "customer.test" not in attention[0].read_text()


def test_run_forever_wakes_for_imap_poll_before_outbox_sleep(tmp_path: Path) -> None:
    class StopLoop(Exception):
        pass

    sleeps: list[float] = []

    def sleeper(seconds: float) -> None:
        sleeps.append(seconds)
        raise StopLoop

    fake_imap = FakeImapConnection(uidvalidity=100, highest=5, search_result=[5])
    cp = FakeCP()
    loop = make_loop(
        tmp_path,
        cp,
        smtp_factory=factory_for(FakeSMTP()),
        imap_password=IMAP_PASSWORD,
        imap_factory=imap_factory_for(fake_imap),
        imap_enabled=True,
        imap_host="imap.example.test",
        imap_username="inbox@acme.example",
        imap_poll_seconds=5,
    )
    loop._sleep = sleeper  # type: ignore[method-assign]
    with pytest.raises(StopLoop):
        loop.run_forever()
    # Outbox poll is 15 s, but the IMAP poll is due in 5 s, so the loop wakes earlier.
    assert sleeps == [5.0]
    assert cp.get_count == 1
