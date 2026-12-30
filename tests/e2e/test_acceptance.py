"""G8 acceptance scenarios A-E (deterministic, two tenants).

Scenario A and B drive the real portal app, worker API, dispatcher lease,
SenderLoop/sender IMAP poller and a loopback aiosmtpd capture against the
non-owner runtime role. Scenario C races two worker clients for one lease and
replays a delivery report. Scenario D is in the companion browser/HTTP test.
Scenario E verifies audit rows, mutation guards, hash chains and delete
persistence. The encrypted backup/restore drill is covered by
``tests/integration/test_backup_restore.py`` and the full suite.
"""

from __future__ import annotations

import base64
import email
import email.policy
import os
import random
import re
import socket
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pyotp
import pytest
from aiosmtpd.controller import Controller
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
from g3_helpers import enrol, post_json  # noqa: E402

from larcombe_core.app import create_app  # noqa: E402
from larcombe_core.audit_chain import (  # noqa: E402
    AuditKeyRing,
    chain_key_for,
    configure_audit_ring,
    role_is_privileged,
    verify_chains,
)
from larcombe_core.auth.bootstrap import bootstrap  # noqa: E402
from larcombe_core.config import Settings  # noqa: E402
from larcombe_core.crypto import FieldCipher  # noqa: E402
from larcombe_core.db.models import (  # noqa: E402
    Contact,
    DeliveryEvent,
    LedgerConsent,
    LedgerMark,
    LedgerNeverMail,
    LedgerOneShot,
    LedgerSendHold,
    List,
    Message,
    ReplyEvent,
)
from larcombe_core.db.repository import tenant_repository  # noqa: E402
from larcombe_core.db.tenant import bind_tenant  # noqa: E402
from larcombe_sender.client import ControlPlaneClient  # noqa: E402
from larcombe_sender.config import load_config  # noqa: E402
from larcombe_sender.imap_poller import ImapPoller  # noqa: E402
from larcombe_sender.loop import SenderLoop  # noqa: E402

pytestmark = pytest.mark.gate_g8

ROOT = Path(__file__).resolve().parents[2]

CAN_CONFIG = {
    "postal_address": "1 Test Road, Cape Town, 8001",
    "opt_out_line": "Reply STOP to opt out.",
}
POPIA_CONFIG = {
    "legal_name": "Acme (Pty) Ltd",
    "postal_address": "1 Test Road, Cape Town, 8001",
    "opt_out_line": "Reply STOP to opt out.",
}
CAN_TEMPLATE = {
    "subject": "News for {{first_name}}",
    "body": "Hello {{first_name}},\n\nHere is news about {{company}}.",
}
POPIA_TEMPLATE = {
    "subject": "A question for {{company}}",
    "body": (
        "Hello {{first_name}},\n\n"
        "Acme (Pty) Ltd writes to ask whether you would be open to receiving "
        "information about the work we do. We are a small firm that helps local "
        "businesses with their records.\n\n"
        "If you are happy to hear more, please reply and let me know. If not, that is fine."
    ),
}

TOKEN_RE = re.compile(r"/u/(v1\.[A-Za-z0-9_-]+)")
DASHBOARD_PATTERN = re.compile(r"/$")


class _RealClock:
    @property
    def now(self) -> datetime:
        return datetime.now(UTC)

    def advance(self, seconds: int) -> None:
        return None


def _app_settings(live_app) -> Settings:
    return Settings(
        database_url=live_app.app_database_url,
        admin_database_url=live_app.admin_database_url,
        origin=live_app.origin,
        rp_id="localhost",
        root_path="",
        web_dir=live_app.web_dir,
        session_secret=live_app.session_secret,
        master_key=live_app.master_key,
        blind_index_key=live_app.blind_index_key,
        key_id="e2e-key-1",
        key_version=1,
        audit_key=live_app.env["LARCOMBE_AUDIT_KEY"],
        allowed_ips="127.0.0.1/32,::1/128",
        trusted_proxy_ips="",
        cookie_secure=False,
    )


def _cipher(live_app) -> FieldCipher:
    return FieldCipher(
        master_key=base64.b64decode(live_app.master_key),
        blind_index_key=base64.b64decode(live_app.blind_index_key),
        key_id="e2e-key-1",
        key_version=1,
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class CaptureHandler:
    def __init__(self) -> None:
        self.messages: list[bytes] = []

    async def handle_DATA(self, server, session, envelope) -> str:
        self.messages.append(envelope.content)
        return "250 Message accepted for delivery"


def _parse_mail(raw: bytes):
    return email.message_from_bytes(raw, policy=email.policy.default)


def _extract_token(raw: bytes) -> str | None:
    parsed = _parse_mail(raw)
    body = parsed.get_content()
    if not isinstance(body, str):
        return None
    match = TOKEN_RE.search(body)
    return match.group(1) if match else None


def _update_tenant(engine, tenant_id: str, legal_name: str) -> None:
    with engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        conn.execute(
            text(
                "UPDATE tenants SET legal_name = :legal, "
                "sending_domains = ARRAY['acme.example']::text[] "
                "WHERE id = CAST(:tid AS uuid)"
            ),
            {"legal": legal_name, "tid": tenant_id},
        )


def _contact_id(engine, tenant_id: str, cipher: FieldCipher, address: str) -> str:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        row = session.scalar(
            repo.select(Contact, Contact.email_hash == cipher.email_hash(address))
        )
        assert row is not None, address
        return str(row.id)


def _company_key(
    engine, tenant_id: str, cipher: FieldCipher, address: str
) -> str:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        row = session.scalar(
            repo.select(Contact, Contact.email_hash == cipher.email_hash(address))
        )
        assert row is not None, address
        return row.company_key


def _message_ids(engine, tenant_id: str, campaign_id: str) -> list[str]:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        rows = session.scalars(
            select(Message).where(Message.campaign_id == uuid.UUID(campaign_id))
        ).all()
        return [str(row.id) for row in rows]


def _message_for_contact(
    engine, tenant_id: str, campaign_id: str, contact_id: str
) -> str:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        row = session.scalar(
            select(Message).where(
                Message.campaign_id == uuid.UUID(campaign_id),
                Message.contact_id == uuid.UUID(contact_id),
            )
        )
        assert row is not None
        return str(row.id)


def _post(client, url: str, payload: dict | None = None):
    return post_json(client, url, payload or {})


def _create_policy(client, name: str, module_id: str, config: dict) -> str:
    response = _post(
        client,
        "/policies",
        {"name": name, "module_id": module_id, "config": config},
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _create_list(client, name: str, policy_id: str) -> str:
    response = _post(client, "/lists", {"name": name, "policy_id": policy_id})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _create_contact(
    client,
    address: str,
    first_name: str,
    company: str,
) -> str:
    response = _post(
        client,
        "/contacts",
        {"email": address, "first_name": first_name, "company": company},
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _add_member(client, list_id: str, contact_id: str) -> None:
    response = _post(client, f"/lists/{list_id}/members", {"contact_id": contact_id})
    assert response.status_code in (200, 201), response.text


def _create_campaign(client, name: str, list_id: str, template: dict) -> str:
    response = _post(
        client,
        "/campaigns",
        {"name": name, "list_id": list_id, **template},
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _activate(client, campaign_id: str) -> dict:
    response = _post(client, f"/campaigns/{campaign_id}/activate")
    assert response.status_code == 200, response.text
    return response.json()


def _approve(client, campaign_id: str, message_ids: list[str]) -> dict:
    response = _post(
        client,
        f"/campaigns/{campaign_id}/approve",
        {"message_ids": message_ids},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _create_worker_access(client, name: str) -> str:
    response = _post(
        client,
        "/settings/workers/tokens",
        {"name": name, "scopes": ["outbox:read", "delivery:write", "replies:write"]},
    )
    assert response.status_code == 201, response.text
    token = response.json()["token"]
    allow = _post(
        client,
        "/settings/workers/allowlist",
        {"cidr": "127.0.0.1/32", "note": "G8 loopback"},
    )
    assert allow.status_code == 201, allow.text
    return token


def _audit_rows(engine, tenant_id: str) -> list[tuple[str, str]]:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        rows = session.execute(
            text(
                "SELECT action, COALESCE(after_json::text, '') FROM audit_log "
                "WHERE tenant_id = CAST(:tid AS uuid) ORDER BY id"
            ),
            {"tid": tenant_id},
        ).all()
        return [(row[0], row[1]) for row in rows]


def _actions(engine, tenant_id: str) -> set[str]:
    return {action for action, _ in _audit_rows(engine, tenant_id)}


def _audit_has(engine, tenant_id: str, action: str, needle: str) -> bool:
    return any(
        a == action and needle in after
        for a, after in _audit_rows(engine, tenant_id)
    )


def _ledger_counts(engine, tenant_id: str) -> dict[str, int]:
    tables = {
        "never_mail": LedgerNeverMail,
        "consent": LedgerConsent,
        "hold": LedgerSendHold,
        "one_shot": LedgerOneShot,
        "marks": LedgerMark,
    }
    out: dict[str, int] = {}
    tid = uuid.UUID(tenant_id)
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        for name, model in tables.items():
            out[name] = len(
                session.scalars(select(model).where(model.tenant_id == tid)).all()
            )
    return out


def _write_sender_config(
    path: Path,
    *,
    origin: str,
    smtp_port: int,
    state_dir: Path,
    imap_enabled: bool = False,
) -> Path:
    state_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state_dir, 0o700)
    imap_lines = [
        "[imap]",
        f"enabled = {'true' if imap_enabled else 'false'}",
        'host = "imap.g8.test"',
        "port = 993",
        'transport = "implicit_tls"',
        'username = "inbox@acme.example"',
        'password_env = "G8_IMAP_PASSWORD"',
        "poll_seconds = 60",
        "mark_seen = false",
    ]
    path.write_text(
        "\n".join(
            [
                "[control_plane]",
                f'url = "{origin}"',
                "timeout_seconds = 10",
                "verify_tls = true",
                "",
                "[sender]",
                'from = "Acme G8 <hello@acme.example>"',
                'reply_to = "hello@acme.example"',
                "",
                "[provider]",
                'type = "smtp"',
                'host = "127.0.0.1"',
                f"port = {smtp_port}",
                'transport = "none"',
                "",
                "[worker]",
                'token_env = "LARCOMBE_WORKER_TOKEN"',
                "poll_seconds = 15",
                "max_backoff_seconds = 300",
                f'state_dir = "{state_dir}"',
                "",
                *imap_lines,
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o600)
    return path


def _sender_loop(live_app, config_path: Path, token: str) -> SenderLoop:
    config = load_config(config_path)
    client = ControlPlaneClient(
        config.control_plane.url,
        token,
        timeout_seconds=config.control_plane.timeout_seconds,
        verify_tls=config.control_plane.verify_tls,
    )
    return SenderLoop(
        config,
        token=token,
        client=client,
        smtp_password=None,
        now=lambda: datetime.now(UTC),
        sleep=lambda _seconds: None,
        rng=random.Random(3),
    )


def _backdate_pacing(engine, tenant_id: str) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "SELECT set_config('larcombe.tenant_id', :tid, true)"
            ),
            {"tid": tenant_id},
        )
        conn.execute(
            text(
                "UPDATE messages SET dispatched_at = dispatched_at - interval '2 hours' "
                "WHERE tenant_id = CAST(:tid AS uuid) AND dispatched_at IS NOT NULL"
            ),
            {"tid": tenant_id},
        )


def _drive_sends(
    loop: SenderLoop,
    handler: CaptureHandler,
    engine,
    tenant_id: str,
    expected: int,
) -> None:
    before = len(handler.messages)
    for _ in range(expected):
        assert loop.run_once() == 0
        _backdate_pacing(engine, tenant_id)
    assert loop.run_once() == 0
    assert len(handler.messages) == before + expected


class FakeImapConnection:
    """Minimal in-memory IMAP connection used as the fake reply source."""

    def __init__(self, *, uidvalidity: int = 100, highest: int = 0) -> None:
        self.uidvalidity = uidvalidity
        self.highest = highest
        self.search_result: list[int] = []
        self.messages: dict[int, bytes] = {}
        self.calls: list[object] = []

    def connect(self) -> None:
        self.calls.append("connect")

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

    def fetch_meta(self, uid: int):
        from larcombe_sender.imap_connection import MessageMeta

        raw = self.messages.get(uid, b"")
        return MessageMeta(uid=uid, size=len(raw), flags=frozenset())

    def fetch_raw(self, uid: int, max_bytes: int, oversized: bool) -> bytes:
        raw = self.messages.get(uid, b"")
        return raw[:max_bytes] if oversized else raw

    def mark_seen(self, uid: int) -> None:
        self.calls.append(("mark_seen", uid))

    def noop(self) -> None:
        self.calls.append("noop")

    def logout(self) -> None:
        self.calls.append("logout")


def _reply_raw(
    *,
    from_address: str,
    subject: str,
    body: str,
    message_ref: str,
    message_id: str,
    auto_submitted: bool = False,
) -> bytes:
    headers = [
        f"From: {from_address}",
        "To: inbox@acme.example",
        f"Subject: {subject}",
        f"Message-ID: <{message_id}>",
        f"X-Msg-Ref: {message_ref}",
    ]
    if auto_submitted:
        headers.append("Auto-Submitted: auto-replied")
    headers.extend(
        [
            "MIME-Version: 1.0",
            'Content-Type: text/plain; charset="utf-8"',
            "Content-Transfer-Encoding: 8bit",
        ]
    )
    return ("\r\n".join(headers) + "\r\n\r\n" + body).encode("utf-8")


class ReplySource:
    """Fake IMAP source wired to the real sender IMAP poller and worker API."""

    def __init__(self, live_app, token: str, config_path: Path) -> None:
        self.config = load_config(config_path)
        self.fake = FakeImapConnection(uidvalidity=100, highest=0)
        client = ControlPlaneClient(
            self.config.control_plane.url,
            token,
            timeout_seconds=self.config.control_plane.timeout_seconds,
            verify_tls=self.config.control_plane.verify_tls,
        )
        self.poller = ImapPoller(
            self.config,
            client=client,
            password="g8-imap-password",
            imap_factory=lambda _config, timeout=30.0: self.fake,
            now=lambda: datetime.now(UTC),
        )
        baseline = self.poller.poll_once()
        assert baseline.kind == "baseline"
        self.uid = 0

    def reply(
        self,
        *,
        message_ref: str,
        from_address: str,
        subject: str,
        body: str,
        provider_id: str,
        auto_submitted: bool = False,
    ) -> None:
        self.uid += 1
        self.fake.highest = self.uid
        self.fake.search_result = [self.uid]
        self.fake.messages[self.uid] = _reply_raw(
            from_address=from_address,
            subject=subject,
            body=body,
            message_ref=message_ref,
            message_id=provider_id,
            auto_submitted=auto_submitted,
        )
        result = self.poller.poll_once()
        assert result.kind == "done", result


def _reply_intent(engine, tenant_id: str, reply_id: str) -> str:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(ReplyEvent, uuid.UUID(reply_id))
        assert row is not None
        return row.intent


def _latest_reply(engine, tenant_id: str) -> ReplyEvent:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        return session.scalars(
            select(ReplyEvent)
            .where(ReplyEvent.tenant_id == uuid.UUID(tenant_id))
            .order_by(ReplyEvent.received_at.desc())
            .limit(1)
        ).one()


def _holds(engine, tenant_id: str) -> list[LedgerSendHold]:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        return list(
            session.scalars(
                select(LedgerSendHold).where(
                    LedgerSendHold.tenant_id == uuid.UUID(tenant_id)
                )
            ).all()
        )


def _never_mail(engine, tenant_id: str) -> list[LedgerNeverMail]:
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        return list(
            session.scalars(
                select(LedgerNeverMail).where(
                    LedgerNeverMail.tenant_id == uuid.UUID(tenant_id)
                )
            ).all()
        )


@pytest.fixture(autouse=True)
def _clean_acceptance(live_app):
    engine = create_engine(live_app.admin_database_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                    "RESTART IDENTITY CASCADE"
                )
            )
        yield
        with engine.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                    "RESTART IDENTITY CASCADE"
                )
            )
    finally:
        engine.dispose()


def test_acceptance_a_can_spam_b_popia_c_concurrency_and_e_audit(
    live_app, monkeypatch, tmp_path
) -> None:
    owner = create_engine(live_app.admin_database_url)
    cipher = _cipher(live_app)
    settings = _app_settings(live_app)
    clock = _RealClock()
    slug = uuid.uuid4().hex[:8]

    info1 = enrol(
        settings, monkeypatch, clock,
        tenant_slug=f"g8-can-{slug}", email=f"owner-can-{slug}@example.test",
    )
    info2 = enrol(
        settings, monkeypatch, clock,
        tenant_slug=f"g8-popia-{slug}", email=f"owner-popia-{slug}@example.test",
    )
    client1, tenant1 = info1["client"], info1["tenant_id"]
    client2, tenant2 = info2["client"], info2["tenant_id"]
    _update_tenant(owner, tenant1, "Acme G8 LLC")
    _update_tenant(owner, tenant2, "Acme (Pty) Ltd")

    handler = CaptureHandler()
    port = _free_port()
    controller = Controller(handler, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        # ------------------------------------------------------------ Scenario A
        token1 = _create_worker_access(client1, "G8 CAN sender")
        policy1 = _create_policy(client1, "CAN-SPAM G8", "can-spam", CAN_CONFIG)
        list1 = _create_list(client1, "CAN prospects", policy1)
        contact1 = {
            "alice": _create_contact(client1, "alice@alpha.test", "Alice", "Alpha Co"),
            "bob": _create_contact(client1, "bob@beta.test", "Bob", "Beta Co"),
            "carol": _create_contact(client1, "carol@gamma.test", "Carol", "Gamma Co"),
        }
        for contact_id in contact1.values():
            _add_member(client1, list1, contact_id)
        campaign1 = _create_campaign(client1, "CAN campaign", list1, CAN_TEMPLATE)
        _activate(client1, campaign1)
        messages1 = {
            name: _message_for_contact(owner, tenant1, campaign1, cid)
            for name, cid in contact1.items()
        }
        approval1 = _approve(client1, campaign1, list(messages1.values()))
        assert approval1["approved"] == 3 and approval1["held"] == 0

        can_config = _write_sender_config(
            tmp_path / "can-sender.toml",
            origin=live_app.origin,
            smtp_port=port,
            state_dir=tmp_path / "can-state",
        )
        can_loop = _sender_loop(live_app, can_config, token1)
        _drive_sends(can_loop, handler, owner, tenant1, expected=3)
        assert len(handler.messages) == 3

        captured_by_ref: dict[str, bytes] = {}
        recipients: list[str] = []
        for raw in handler.messages:
            parsed = _parse_mail(raw)
            ref = str(parsed["X-Msg-Ref"])
            captured_by_ref[ref] = raw
            recipients.append(str(parsed["To"]))
        assert sorted(recipients) == [
            "alice@alpha.test", "bob@beta.test", "carol@gamma.test",
        ]
        assert set(captured_by_ref) == set(messages1.values())
        for message_id, raw in captured_by_ref.items():
            parsed = _parse_mail(raw)
            body = parsed.get_content()
            assert parsed.get_content_type() == "text/plain"
            assert "multipart" not in raw.decode("utf-8", "ignore").lower()
            assert "Acme G8 LLC" in body
            assert "1 Test Road, Cape Town, 8001" in body
            assert "Reply STOP to opt out." in body
            assert "{{" not in body
            assert "Hello " in body
            assert "Here is news about " in body
            assert parsed["X-Msg-Ref"] == message_id
        with Session(owner) as session:
            bind_tenant(session, tenant1)
            rows = {str(row.id): row for row in session.scalars(select(Message)).all()}
            assert set(rows) == set(messages1.values())
            assert all(row.state == "sent" and row.sent_at is not None for row in rows.values())
            assert len(session.scalars(select(DeliveryEvent)).all()) == 3

        # No plaintext in the database for known recipients, bodies or subjects.
        with owner.connect() as conn:
            conn.execute(
                text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                {"tid": tenant1},
            )
            blob = b""
            for table in ("contacts", "messages", "reply_events", "audit_log"):
                for row in conn.execute(text(f"SELECT * FROM {table}")).all():
                    blob += repr(tuple(row)).encode("utf-8", "ignore")
            for needle in (
                "alice@alpha.test", "bob@beta.test", "carol@gamma.test",
                "Here is news about", "Reply STOP to opt out", "Alpha Co",
            ):
                assert needle.encode() not in blob, needle

        actions1 = _actions(owner, tenant1)
        assert {
            "tenant.created", "policy.create", "list.create", "contact.create",
            "campaign.created", "campaign.activated", "message.approved",
            "message.dispatched", "message.sent",
        } <= actions1

        # Reply "unsubscribe" from alice through the fake IMAP source.
        reply_source1 = ReplySource(
            live_app,
            token1,
            _write_sender_config(
                tmp_path / "can-imap.toml",
                origin=live_app.origin,
                smtp_port=port,
                state_dir=tmp_path / "can-imap-state",
                imap_enabled=True,
            ),
        )
        reply_source1.reply(
            message_ref=messages1["alice"],
            from_address="alice@alpha.test",
            subject="Re: News for Alice",
            body="unsubscribe",
            provider_id="g8-can-unsubscribe-1@alpha.test",
        )
        latest1 = _latest_reply(owner, tenant1)
        assert latest1.intent == "opt_out" and latest1.processed_at is not None
        never1 = _never_mail(owner, tenant1)
        assert {(row.recipient_scope, row.reason) for row in never1} >= {
            ("email", "opt_out"), ("company", "opt_out"),
        }

        list1b = _create_list(client1, "CAN re-add", policy1)
        _add_member(client1, list1b, contact1["alice"])
        campaign1b = _create_campaign(client1, "CAN re-add campaign", list1b, CAN_TEMPLATE)
        _activate(client1, campaign1b)
        alice_readd = _message_for_contact(owner, tenant1, campaign1b, contact1["alice"])
        approval1b = _approve(client1, campaign1b, [alice_readd])
        item = next(i for i in approval1b["items"] if i["message_id"] == alice_readd)
        assert item["outcome"] == "held"
        assert item["reason_code"] == "never_mail"
        assert _audit_has(owner, tenant1, "message.approval_refused", "never_mail")
        with httpx.Client(base_url=live_app.origin, timeout=10) as api:
            no_more = api.get(
                "/api/v1/outbox/next",
                headers={"Authorization": f"Bearer {token1}"},
            )
            assert no_more.status_code == 204
        assert len(handler.messages) == 3

        # ------------------------------------------------------------ Scenario B
        token2 = _create_worker_access(client2, "G8 POPIA sender")
        policy2 = _create_policy(client2, "POPIA G8", "popia", POPIA_CONFIG)
        disposable_list = _create_list(client2, "POPIA disposable", policy2)
        list2 = _create_list(client2, "POPIA prospects", policy2)
        contact2 = {
            "a": _create_contact(client2, "a@acme.test", "A", "Acme Co"),
            "b": _create_contact(client2, "b@acme.test", "B", "Acme Co"),
            "c": _create_contact(client2, "c@other.test", "C", "Other Co"),
            "z": _create_contact(client2, "z@delete.test", "Z", "Delete Co"),
        }
        # a's sticky mark originates from the disposable list so its future
        # source_list_id becomes NULL when that list is deleted.
        _add_member(client2, disposable_list, contact2["a"])
        _add_member(client2, disposable_list, contact2["z"])
        for name in ("a", "b", "c"):
            _add_member(client2, list2, contact2[name])

        campaign2 = _create_campaign(client2, "POPIA consent", list2, POPIA_TEMPLATE)
        _activate(client2, campaign2)
        messages2 = {
            name: _message_for_contact(owner, tenant2, campaign2, cid)
            for name, cid in contact2.items() if name in ("a", "b", "c")
        }
        approval2 = _approve(client2, campaign2, list(messages2.values()))
        outcomes2 = {i["message_id"]: i for i in approval2["items"]}
        assert outcomes2[messages2["a"]]["outcome"] == "approved"
        assert outcomes2[messages2["c"]]["outcome"] == "approved"
        assert outcomes2[messages2["b"]]["outcome"] == "held"
        assert outcomes2[messages2["b"]]["reason_code"] == "one_shot_used"

        popia_config = _write_sender_config(
            tmp_path / "popia-sender.toml",
            origin=live_app.origin,
            smtp_port=port,
            state_dir=tmp_path / "popia-state",
        )
        popia_loop = _sender_loop(live_app, popia_config, token2)
        _drive_sends(popia_loop, handler, owner, tenant2, expected=2)
        assert len(handler.messages) == 5
        popia_sent = {
            str(_parse_mail(raw)["X-Msg-Ref"]): raw
            for raw in handler.messages[3:]
        }
        assert set(popia_sent) == {messages2["a"], messages2["c"]}
        for message_id, raw in popia_sent.items():
            parsed = _parse_mail(raw)
            body = parsed.get_content()
            assert parsed.get_content_type() == "text/plain"
            assert parsed["X-Msg-Ref"] == message_id
            assert "Acme (Pty) Ltd" in body
            assert "1 Test Road, Cape Town, 8001" in body
            assert "Reply STOP to opt out." in body
            assert "http" not in body and "/u/" not in body
            assert "Unsubscribe:" not in body
            assert "price" not in body.lower() and "offer" not in body.lower()
            assert "{{" not in body

        with Session(owner) as session:
            bind_tenant(session, tenant2)
            holds = {str(row.message_id): row for row in session.scalars(
                select(LedgerSendHold)
            ).all()}
            assert holds[messages2["a"]].state == "held"
            assert holds[messages2["c"]].state == "held"
            one_shots = list(session.scalars(select(LedgerOneShot)).all())
            assert len(one_shots) == 2
            assert all(row.state == "consumed" for row in one_shots)
            row_b = session.get(Message, uuid.UUID(messages2["b"]))
            assert row_b.state == "held"

        # A second campaign for b cannot be approved or fetched.
        retry_list = _create_list(client2, "POPIA b retry", policy2)
        _add_member(client2, retry_list, contact2["b"])
        retry_campaign = _create_campaign(
            client2, "POPIA b retry campaign", retry_list, POPIA_TEMPLATE
        )
        _activate(client2, retry_campaign)
        b_retry = _message_for_contact(owner, tenant2, retry_campaign, contact2["b"])
        retry_approval = _approve(client2, retry_campaign, [b_retry])
        retry_item = next(i for i in retry_approval["items"] if i["message_id"] == b_retry)
        assert retry_item["outcome"] == "held"
        assert retry_item["reason_code"] in ("one_shot_used", "send_hold_active")
        with httpx.Client(base_url=live_app.origin, timeout=10) as api:
            assert api.get(
                "/api/v1/outbox/next",
                headers={"Authorization": f"Bearer {token2}"},
            ).status_code == 204
        assert len(handler.messages) == 5

        # OOO reply for a: no auto-reply, hold stays, no consent or follow-up.
        reply_source2 = ReplySource(
            live_app,
            token2,
            _write_sender_config(
                tmp_path / "popia-imap.toml",
                origin=live_app.origin,
                smtp_port=port,
                state_dir=tmp_path / "popia-imap-state",
                imap_enabled=True,
            ),
        )
        reply_source2.reply(
            message_ref=messages2["a"],
            from_address="a@acme.test",
            subject="Re: A question for Acme Co",
            body="Out of office: I am away until Monday.",
            provider_id="g8-popia-ooo-1@acme.test",
            auto_submitted=True,
        )
        with Session(owner) as session:
            bind_tenant(session, tenant2)
            assert session.scalars(select(LedgerConsent)).all() == []
            assert session.scalars(
                select(Message).where(Message.origin == "follow_up")
            ).all() == []
            hold_a = session.scalar(
                select(LedgerSendHold).where(LedgerSendHold.message_id == uuid.UUID(messages2["a"]))
            )
            assert hold_a is not None and hold_a.state == "held"
            assert reply_source2 is not None
        assert len(handler.messages) == 5

        # Late positive reply lifts the hold, grants exact consent, drafts follow-up.
        reply_source2.reply(
            message_ref=messages2["a"],
            from_address="a@acme.test",
            subject="Re: A question for Acme Co",
            body="Yes, I would be happy to hear more.",
            provider_id="g8-popia-positive-1@acme.test",
        )
        with Session(owner) as session:
            bind_tenant(session, tenant2)
            positive = session.scalars(
                select(ReplyEvent).where(
                    ReplyEvent.provider_message_id
                    == "<g8-popia-positive-1@acme.test>"
                )
            ).one()
            assert positive.intent == "positive"
            assert positive.reply_matches_recipient is True
            assert positive.evidence_ref
            consent = list(session.scalars(select(LedgerConsent)).all())
            assert len(consent) == 1
            assert consent[0].email_hash == cipher.email_hash("a@acme.test")
            assert consent[0].reply_event_id == positive.id
            hold_a = session.scalar(
                select(LedgerSendHold).where(LedgerSendHold.message_id == uuid.UUID(messages2["a"]))
            )
            assert hold_a is not None and hold_a.state == "lifted"
            follow = session.scalars(
                select(Message).where(Message.origin == "follow_up")
            ).one()
            assert follow.state == "draft" and follow.approved_by is None
            follow_id = str(follow.id)

        # Operator approves the follow-up; it is sent with an unsubscribe link.
        approve_follow = _post(client2, f"/messages/{follow_id}/approve", {})
        assert approve_follow.status_code == 200, approve_follow.text
        _drive_sends(popia_loop, handler, owner, tenant2, expected=1)
        assert len(handler.messages) == 6
        follow_raw = handler.messages[-1]
        follow_mail = _parse_mail(follow_raw)
        assert str(follow_mail["X-Msg-Ref"]) == follow_id
        assert "Reply STOP to opt out." in follow_mail.get_content()
        follow_token = _extract_token(follow_raw)
        assert follow_token is not None

        # Negative then opt-out replies from c: both permanent, no further send.
        reply_source2.reply(
            message_ref=messages2["c"],
            from_address="c@other.test",
            subject="Re: A question for Other Co",
            body="No thanks, not interested.",
            provider_id="g8-popia-negative-1@other.test",
        )
        reply_source2.reply(
            message_ref=messages2["c"],
            from_address="c@other.test",
            subject="Re: A question for Other Co",
            body="STOP",
            provider_id="g8-popia-stop-1@other.test",
        )
        c_rows = [
            row for row in _never_mail(owner, tenant2)
            if row.recipient_scope == "email"
            and row.recipient_key == f"e:{cipher.email_hash('c@other.test')}"
        ]
        assert {row.reason for row in c_rows} >= {"negative_reply", "opt_out"}

        # Re-importing c into a new POPIA list is blocked by permanent suppression.
        c_list = _create_list(client2, "POPIA c reimport", policy2)
        _add_member(client2, c_list, contact2["c"])
        c_campaign = _create_campaign(client2, "POPIA c reimport campaign", c_list, POPIA_TEMPLATE)
        _activate(client2, c_campaign)
        c_msg = _message_for_contact(owner, tenant2, c_campaign, contact2["c"])
        c_approval = _approve(client2, c_campaign, [c_msg])
        c_item = next(i for i in c_approval["items"] if i["message_id"] == c_msg)
        assert c_item["outcome"] == "held"
        assert c_item["reason_code"] == "never_mail"
        with httpx.Client(base_url=live_app.origin, timeout=10) as api:
            assert api.get(
                "/api/v1/outbox/next",
                headers={"Authorization": f"Bearer {token2}"},
            ).status_code == 204
        assert len(handler.messages) == 6

        # Delete a contact and the disposable POPIA list; ledgers/audit remain.
        ledger_before_delete = _ledger_counts(owner, tenant2)
        audit_before_delete = len(_audit_rows(owner, tenant2))
        delete_contact = _post(client2, f"/contacts/{contact2['z']}/delete", {})
        assert delete_contact.status_code == 200, delete_contact.text
        delete_list = _post(client2, f"/lists/{disposable_list}/delete", {})
        assert delete_list.status_code == 200, delete_list.text
        with Session(owner) as session:
            bind_tenant(session, tenant2)
            assert session.get(Contact, uuid.UUID(contact2["z"])) is None
            assert session.get(List, uuid.UUID(disposable_list)) is None
            a_email_mark = session.scalar(
                select(LedgerMark).where(
                    LedgerMark.recipient_key == f"e:{cipher.email_hash('a@acme.test')}",
                    LedgerMark.mark == "popia",
                )
            )
            assert a_email_mark is not None and a_email_mark.source_list_id is None
            z_mark = session.scalar(
                select(LedgerMark).where(
                    LedgerMark.recipient_key == f"e:{cipher.email_hash('z@delete.test')}",
                    LedgerMark.mark == "popia",
                )
            )
            assert z_mark is not None and z_mark.source_list_id is None
        assert _ledger_counts(owner, tenant2) == ledger_before_delete
        assert len(_audit_rows(owner, tenant2)) > audit_before_delete
        assert {"contact.delete", "list.delete"} <= _actions(owner, tenant2)

        # Re-import a into a CAN-SPAM list in tenant 2: sticky POPIA mark blocks.
        policy_can2 = _create_policy(
            client2, "CAN-SPAM in tenant 2", "can-spam", CAN_CONFIG
        )
        can_list2 = _create_list(client2, "CAN list tenant 2", policy_can2)
        _add_member(client2, can_list2, contact2["a"])
        can_campaign2 = _create_campaign(
            client2, "CAN reimport campaign", can_list2, CAN_TEMPLATE
        )
        _activate(client2, can_campaign2)
        a_can_msg = _message_for_contact(owner, tenant2, can_campaign2, contact2["a"])
        a_can_approval = _approve(client2, can_campaign2, [a_can_msg])
        a_can_item = next(
            i for i in a_can_approval["items"] if i["message_id"] == a_can_msg
        )
        assert a_can_item["outcome"] == "held"
        assert a_can_item["reason_code"] == "sticky_mark_mismatch"
        assert _audit_has(owner, tenant2, "message.approval_refused", "sticky_mark_mismatch")
        with httpx.Client(base_url=live_app.origin, timeout=10) as api:
            assert api.get(
                "/api/v1/outbox/next",
                headers={"Authorization": f"Bearer {token2}"},
            ).status_code == 204
        assert len(handler.messages) == 6

        # Public unsubscribe: tenant 2 GET no change, POST permanent opt-out.
        tenant2_before = _ledger_counts(owner, tenant2)
        public = httpx.Client(base_url=live_app.origin, timeout=10, follow_redirects=False)
        try:
            page = public.get(f"/u/{follow_token}")
            assert page.status_code == 200, page.text
            assert "a***@acme.test" in page.text and "a@acme.test" not in page.text
            assert _ledger_counts(owner, tenant2) == tenant2_before
            done = public.post(f"/u/{follow_token}")
            assert done.status_code == 200, done.text
            after_tenant2 = _never_mail(owner, tenant2)
            a_email_key = f"e:{cipher.email_hash('a@acme.test')}"
            a_company_key = _company_key(owner, tenant2, cipher, "a@acme.test")
            a_never = [
                row for row in after_tenant2
                if row.recipient_key in (a_email_key, a_company_key)
            ]
            assert {(row.recipient_scope, row.reason) for row in a_never} >= {
                ("email", "opt_out"), ("company", "opt_out"),
            }

            # Tenant 1's public token cannot alter tenant 2's ledgers.
            tenant2_snapshot = _ledger_counts(owner, tenant2)
            tenant1_token = _extract_token(captured_by_ref[messages1["bob"]])
            assert tenant1_token is not None
            assert public.get(f"/u/{tenant1_token}").status_code == 200
            assert public.post(f"/u/{tenant1_token}").status_code == 200
            assert _ledger_counts(owner, tenant2) == tenant2_snapshot
            bob_email_key = f"e:{cipher.email_hash('bob@beta.test')}"
            bob_company_key = _company_key(owner, tenant1, cipher, "bob@beta.test")
            bob_never = [
                row for row in _never_mail(owner, tenant1)
                if row.recipient_key in (bob_email_key, bob_company_key)
            ]
            assert {(row.recipient_scope, row.reason) for row in bob_never} >= {
                ("email", "opt_out"), ("company", "opt_out"),
            }
        finally:
            public.close()

        # ------------------------------------------------------------ Scenario C
        contact_d = _create_contact(client2, "d@newco.test", "D", "NewCo")
        c_list2 = _create_list(client2, "POPIA concurrency", policy2)
        _add_member(client2, c_list2, contact_d)
        c_campaign2 = _create_campaign(
            client2, "POPIA concurrency campaign", c_list2, POPIA_TEMPLATE
        )
        _activate(client2, c_campaign2)
        d_msg = _message_for_contact(owner, tenant2, c_campaign2, contact_d)
        d_approval = _approve(client2, c_campaign2, [d_msg])
        d_item = next(i for i in d_approval["items"] if i["message_id"] == d_msg)
        assert d_item["outcome"] == "approved"

        barrier = threading.Barrier(2)
        headers = {"Authorization": f"Bearer {token2}"}

        def fetch_once() -> httpx.Response:
            with httpx.Client(base_url=live_app.origin, timeout=10) as api:
                barrier.wait(timeout=10)
                return api.get("/api/v1/outbox/next", headers=headers)

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(lambda _: fetch_once(), range(2)))
        codes = sorted(response.status_code for response in responses)
        assert codes == [200, 204], [(r.status_code, r.text) for r in responses]
        lease = next(response.json() for response in responses if response.status_code == 200)
        assert lease["id"] == d_msg

        ambiguous_payload = {
            "message_id": d_msg,
            "status": "failed",
            "definitive": False,
            "error_code": "timeout_after_data",
            "error": "timeout for d@newco.test",
            "idempotency_key": lease["idempotency_key"],
        }
        with httpx.Client(base_url=live_app.origin, timeout=10) as api:
            ambiguous = api.post("/api/v1/delivery", json=ambiguous_payload, headers=headers)
            assert ambiguous.status_code == 200, ambiguous.text
            assert ambiguous.json()["state"] == "possibly_sent"
            assert api.get("/api/v1/outbox/next", headers=headers).status_code == 204
            replay = api.post("/api/v1/delivery", json=ambiguous_payload, headers=headers)
            assert replay.status_code == 200, replay.text
            assert replay.json()["idempotent"] is True
        with Session(owner) as session:
            bind_tenant(session, tenant2)
            row = session.get(Message, uuid.UUID(d_msg))
            assert row.state == "possibly_sent"
            assert row.error and "d@newco.test" not in row.error
            events = list(
                session.scalars(
                    select(DeliveryEvent).where(
                        DeliveryEvent.message_id == uuid.UUID(d_msg)
                    )
                ).all()
            )
            assert len(events) == 1
            assert events[0].status == "failed" and events[0].definitive is False
            assert "d@newco.test" not in str(events[0].raw_json)
            claim = session.scalar(
                select(LedgerOneShot).where(
                    LedgerOneShot.message_id == uuid.UUID(d_msg)
                )
            )
            assert claim is not None
            assert claim.state == "consumed" and claim.consumed_outcome == "possibly_sent"
            hold_d = session.scalar(
                select(LedgerSendHold).where(LedgerSendHold.message_id == uuid.UUID(d_msg))
            )
            assert hold_d is not None and hold_d.state == "held"
        review = client2.get("/review")
        assert review.status_code == 200
        assert d_msg in review.text and "d@newco.test" in review.text
        assert len(handler.messages) == 6

        # ------------------------------------------------------------ Scenario E
        actions2 = _actions(owner, tenant2)
        assert {
            "tenant.created", "policy.create", "list.create", "contact.create",
            "campaign.created", "campaign.activated", "message.approved",
            "message.dispatched", "message.sent", "message.possibly_sent",
            "reply.received", "reply.matched", "unsubscribe.applied",
            "message.approval_refused", "contact.delete", "list.delete",
        } <= actions2

        # Audit rows are append-only at the database level.
        with Session(owner) as session:
            bind_tenant(session, tenant1)
            row_id = session.execute(
                text("SELECT id FROM audit_log WHERE tenant_id = CAST(:t AS uuid) LIMIT 1"),
                {"t": tenant1},
            ).scalar_one()
        for statement in (
            "UPDATE audit_log SET action = 'tampered' WHERE id = :id",
            "DELETE FROM audit_log WHERE id = :id",
        ):
            with pytest.raises(SQLAlchemyError):
                with owner.begin() as conn:
                    conn.execute(
                        text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                        {"tid": tenant1},
                    )
                    conn.execute(text(statement), {"id": row_id})

        # Hash chain verifies for both tenants (bound, RLS-safe owner path).
        ring = AuditKeyRing.from_settings(settings)
        configure_audit_ring(ring)
        for tenant in (tenant1, tenant2):
            result = verify_chains(
                owner,
                ring,
                chain_keys=[chain_key_for(tenant)],
                bound_tenant=tenant,
            )
            assert result["ok"] is True, result
            assert result["chains"][0]["rows_checked"] > 0
    finally:
        controller.stop()
        info1["app"].state.engine.dispose()
        info2["app"].state.engine.dispose()
        owner.dispose()


def _wait_ready(page) -> None:
    page.wait_for_load_state("load")
    page.wait_for_function("() => document.readyState === 'complete'")
    page.wait_for_function(
        "() => performance.getEntriesByType('resource').some("
        "r => r.name.endsWith('/static/js/auth.js') && r.responseEnd > 0)"
    )


def _login_headers(client: httpx.Client) -> dict[str, str]:
    token = client.cookies.get("larcombe_csrf")
    assert token
    return {"X-CSRF-Token": token}


def test_acceptance_d_auth_ip_allowlist_and_public_exposure(live_app) -> None:
    settings = _app_settings(live_app)
    suffix = uuid.uuid4().hex[:10]
    email = f"g8-d-{suffix}@example.test"
    tenant_slug = f"g8-d-{suffix}"
    result = bootstrap(
        tenant_slug=tenant_slug,
        email=email,
        display_name="G8 D Owner",
        settings=settings,
    )
    invite_url = result["invite_url"]
    tenant_id = result["tenant_id"]
    user_id = result["user_id"]
    owner = create_engine(live_app.admin_database_url)

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the environment
        pytest.fail(f"Playwright is not installed. ({exc})")

    auth_js = re.compile(r"/auth/totp/setup(?:\?.*)?$")
    recovery_re = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
    login_re = re.compile(r"/login(?:\?.*)?$")
    token = ""
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            cdp = context.new_cdp_session(page)
            cdp.send("WebAuthn.enable")
            cdp.send(
                "WebAuthn.addVirtualAuthenticator",
                {
                    "options": {
                        "protocol": "ctap2",
                        "transport": "internal",
                        "hasResidentKey": True,
                        "hasUserVerification": True,
                        "isUserVerified": True,
                        "automaticPresenceSimulation": True,
                    }
                },
            )
            try:
                # Passkey enrolment + TOTP confirmation.
                page.goto(invite_url, wait_until="load")
                _wait_ready(page)
                page.locator('[data-lc-action="passkey-register"]').click()
                page.wait_for_url(auth_js, timeout=20000)
                _wait_ready(page)
                page.locator("[data-lc-totp-start]").click()
                page.wait_for_function(
                    "() => { const n = document.querySelector('[data-lc-totp-secret]');"
                    " return !!n && n.textContent.trim().length > 0; }"
                )
                _wait_ready(page)
                secret = page.locator("[data-lc-totp-secret]").inner_text().strip()
                page.fill("#totp-setup-code", pyotp.TOTP(secret).now())
                page.locator(
                    '[data-lc-form="totp-confirm"] button[type="submit"]'
                ).click()
                page.wait_for_url(recovery_re, timeout=20000)
                items = page.locator("[data-lc-recovery-codes] li")
                items.first.wait_for(state="visible")
                recovery_codes = [item.strip() for item in items.all_inner_texts()]
                assert len(recovery_codes) == 10 and all(recovery_codes)

                # Logout, then sign in with the passkey.
                def sign_out() -> None:
                    page.locator('header [data-lc-component="logout"] button').click()
                    page.wait_for_url(login_re, timeout=20000)

                sign_out()
                page.fill("#login-email", email)
                page.locator('[data-lc-action="passkey-login"]').click()
                page.wait_for_url(DASHBOARD_PATTERN, timeout=20000)
                assert page.url == f"{live_app.origin}/"
                assert page.locator("h1").inner_text().strip() == "Dashboard"

                cookies = {
                    cookie["name"]: cookie["value"] for cookie in context.cookies()
                }
                api = httpx.Client(
                    base_url=live_app.origin,
                    cookies=cookies,
                    follow_redirects=False,
                    timeout=10,
                )
                try:
                    csrf = _login_headers(api)
                    # Expire elevation in the database, then prove step-up is
                    # required before a sensitive worker-token action.
                    with owner.begin() as conn:
                        conn.execute(
                            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                            {"tid": tenant_id},
                        )
                        conn.execute(
                            text(
                                "UPDATE sessions SET elevated_until = "
                                "now() - interval '1 minute' "
                                "WHERE user_id = CAST(:uid AS uuid)"
                            ),
                            {"uid": user_id},
                        )
                    blocked = api.post(
                        "/settings/workers/tokens",
                        json={"name": "G8 D worker", "scopes": ["outbox:read"]},
                        headers=csrf,
                    )
                    assert blocked.status_code == 403, blocked.text
                    assert blocked.json()["error"] == "step_up_required"
                    stepped = api.post(
                        "/auth/step-up",
                        json={"method": "recovery", "code": recovery_codes[1]},
                        headers=csrf,
                    )
                    assert stepped.status_code == 200, stepped.text
                    created = api.post(
                        "/settings/workers/tokens",
                        json={
                            "name": "G8 D worker",
                            "scopes": ["outbox:read", "delivery:write"],
                        },
                        headers=csrf,
                    )
                    assert created.status_code == 201, created.text
                    token = created.json()["token"]
                    allow = api.post(
                        "/settings/workers/allowlist",
                        json={"cidr": "127.0.0.1/32", "note": "G8 loopback"},
                        headers=csrf,
                    )
                    assert allow.status_code == 201, allow.text
                finally:
                    api.close()

                # TOTP fallback login.
                totp_client = httpx.Client(
                    base_url=live_app.origin, follow_redirects=False, timeout=10
                )
                try:
                    totp_client.get("/login")
                    next_step = int(time.time()) // 30 + 1
                    totp_login = totp_client.post(
                        "/auth/totp/login",
                        json={
                            "email": email,
                            "code": pyotp.TOTP(secret).at(next_step * 30),
                        },
                        headers=_login_headers(totp_client),
                    )
                    assert totp_login.status_code == 200, totp_login.text
                finally:
                    totp_client.close()

                # Recovery code login once; the same code is then refused.
                recovery_client = httpx.Client(
                    base_url=live_app.origin, follow_redirects=False, timeout=10
                )
                try:
                    recovery_client.get("/login")
                    first = recovery_client.post(
                        "/auth/recovery/login",
                        json={"email": email, "code": recovery_codes[0]},
                        headers=_login_headers(recovery_client),
                    )
                    assert first.status_code == 200, first.text
                    reuse_client = httpx.Client(
                        base_url=live_app.origin, follow_redirects=False, timeout=10
                    )
                    try:
                        reuse_client.get("/login")
                        reused = reuse_client.post(
                            "/auth/recovery/login",
                            json={"email": email, "code": recovery_codes[0]},
                            headers=_login_headers(reuse_client),
                        )
                        assert reused.status_code in (400, 401), reused.text
                    finally:
                        reuse_client.close()
                finally:
                    recovery_client.close()

                # Lockout after repeated bad TOTP attempts; a valid code is
                # refused with login_locked while locked.
                lock_client = httpx.Client(
                    base_url=live_app.origin, follow_redirects=False, timeout=10
                )
                try:
                    lock_client.get("/login")
                    headers = _login_headers(lock_client)
                    locked = False
                    for _ in range(8):
                        bad = lock_client.post(
                            "/auth/totp/login",
                            json={"email": email, "code": "000000"},
                            headers=headers,
                        )
                        if bad.status_code == 429:
                            locked = True
                            break
                        assert bad.status_code == 401, bad.text
                    assert locked, "expected the account to lock"
                    code = pyotp.TOTP(secret).at(
                        (int(time.time()) // 30 + 1) * 30
                    )
                    valid_while_locked = lock_client.post(
                        "/auth/totp/login",
                        json={"email": email, "code": code},
                        headers=headers,
                    )
                    assert valid_while_locked.status_code == 429
                    assert valid_while_locked.json()["error"] == "login_locked"
                finally:
                    lock_client.close()
                page.close()
                context.close()
            finally:
                browser.close()

        # Portal/API exposure from a non-allowlisted source address. The
        # runtime role and real app are reused in-process so the peer IP can be
        # chosen without changing the host network.
        app_under_test = create_app(settings)
        blocked = TestClient(
            app_under_test,
            base_url=live_app.origin,
            client=("203.0.113.10", 50000),
            follow_redirects=False,
        )
        try:
            blocked_headers = {"Accept": "application/json"}
            for path in ("/login", "/account/sessions", "/lists", "/settings/workers"):
                response = blocked.get(path, headers=blocked_headers)
                assert response.status_code == 403, (path, response.status_code)
                assert response.json()["error"] == "ip_denied"
            assert blocked.get(
                "/api/v1/outbox/next",
                headers={"Authorization": f"Bearer {token}"},
            ).status_code == 403
            assert blocked.get("/api/v1/outbox/next").status_code == 401
            assert blocked.post(
                "/api/v1/replies",
                headers={"Authorization": f"Bearer {token}"},
                json={},
            ).status_code == 403

            # /u/ is the public path: an invalid token reaches its generic 404
            # (not an IP 403) and carries the public headers.
            public = blocked.get("/u/not-a-real-token")
            assert public.status_code == 404
            assert public.headers["content-security-policy"].startswith(
                "default-src 'none'"
            )
            assert public.headers["referrer-policy"] == "no-referrer"
            assert public.headers["cache-control"] == "no-store"
            assert public.headers["x-robots-tag"] == "noindex, nofollow"

            # Portal/API responses carry baseline security headers.
            health = blocked.get("/healthz")
            assert health.status_code == 200
            assert health.headers["content-security-policy"]
            assert health.headers["x-content-type-options"] == "nosniff"
            assert health.headers["x-frame-options"] == "DENY"
            assert health.headers["referrer-policy"] == "same-origin"
            assert "camera=()" in health.headers["permissions-policy"]
        finally:
            blocked.close()
            app_under_test.state.engine.dispose()

        # Auth, lockout, worker-IP and worker-token actions are audited.
        actions = _actions(owner, tenant_id)
        assert {
            "tenant.created", "auth.passkey_registered", "auth.totp_confirmed",
            "auth.login_succeeded", "auth.step_up", "auth.recovery_used",
            "worker_token.created", "worker_allowlist.added", "worker.ip_denied",
        } <= actions, sorted(actions)
        if role_is_privileged(owner):
            with owner.connect() as conn:
                global_actions = {
                    row[0]
                    for row in conn.execute(
                        text("SELECT action FROM audit_log WHERE tenant_id IS NULL")
                    ).all()
                }
            assert {"auth.login_failed", "auth.lockout"} <= global_actions
    finally:
        owner.dispose()
