"""G5 end-to-end flow: control plane + real outbox lease + real Sender App + aiosmtpd."""

from __future__ import annotations

import base64
import email
import email.policy
import os
import random
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from aiosmtpd.controller import Controller
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from larcombe_core import clock
from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.models import DeliveryEvent, Message
from larcombe_core.db.models_g5 import WorkerIpAllowlist, WorkerToken
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g5.campaigns import activate_campaign, approve_message
from larcombe_core.g5.tokens import hash_worker_token, new_worker_token, token_hint
from larcombe_core.services.identity import create_tenant
from larcombe_sender.client import ControlPlaneClient
from larcombe_sender.config import load_config
from larcombe_sender.loop import SenderLoop

pytestmark = pytest.mark.gate_g5


@pytest.fixture(autouse=True)
def _cleanup_flow_tables(live_app):
    yield
    cleanup = create_engine(live_app.admin_database_url)
    try:
        with cleanup.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                    "RESTART IDENTITY CASCADE"
                )
            )
    finally:
        cleanup.dispose()

CAN_CONFIG = {"postal_address": "1 Test Road, Cape Town, 8001",
              "opt_out_line": "Reply STOP to opt out."}
POPIA_CONFIG = {"legal_name": "Acme G5 (Pty) Ltd",
                "postal_address": "1 Test Road, Cape Town, 8001",
                "opt_out_line": "Reply STOP to opt out."}
CAN_TEMPLATE = {"subject": "News for {{first_name}}",
                "body": "Hello {{first_name}},\n\nHere is news about {{company}}."}
POPIA_TEMPLATE = {
    "subject": "A question for {{company}}",
    "body": (
        "Hello {{first_name}},\n\n"
        "Acme G5 (Pty) Ltd writes to ask whether you would be open to receiving "
        "information about the work we do. We are a small firm that helps local "
        "businesses with their records.\n\n"
        "If you are happy to hear more, please reply and let me know. If not, that is fine."
    ),
}


class CaptureHandler:
    def __init__(self) -> None:
        self.messages: list[bytes] = []

    async def handle_DATA(self, server, session, envelope) -> str:
        self.messages.append(envelope.content)
        return "250 Message accepted for delivery"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _cipher(live_app) -> FieldCipher:
    return FieldCipher(
        master_key=base64.b64decode(live_app.master_key),
        blind_index_key=base64.b64decode(live_app.blind_index_key),
        key_id="e2e-key-1", key_version=1,
    )


def _seed(live_app, *, kind: str, emails: list[str]) -> dict:
    cipher = _cipher(live_app)
    engine = create_engine(live_app.admin_database_url)
    try:
        with Session(engine) as session:
            tenant = create_tenant(
                session, slug=f"g5-flow-{uuid.uuid4().hex[:10]}", display_name="G5 Flow",
                legal_name="Acme G5 (Pty) Ltd", sending_domains=["acme.example"],
            )
            session.flush()
            repo = tenant_repository(session, tenant.id, cipher=cipher)
            config = POPIA_CONFIG if kind == "popia" else CAN_CONFIG
            template = POPIA_TEMPLATE if kind == "popia" else CAN_TEMPLATE
            policy = repo.add_policy(
                name=f"{kind} e2e", module_id=kind, module_version="0.1.0",
                module_contract_version="1",
                strictness=50 if kind == "popia" else 10,
                sticky_mark="popia" if kind == "popia" else None, config=config,
            )
            list_row = repo.add_list("G5 prospects", policy_id=policy.id)
            contacts = []
            for index, address in enumerate(emails):
                contact = repo.add_contact(
                    email=address, first_name="Alice" if index == 0 else "Bob",
                    company="Alpha Co" if index == 0 else "Same Company",
                )
                repo.add_list_member(list_row.id, contact.id)
                contacts.append((address, contact))
            campaign = repo.add_campaign(
                list_id=list_row.id, policy_id=policy.id, name=f"{kind} campaign",
                message_kind="consent_request" if kind == "popia" else "sequence",
                template_json=template,
            )
            session.commit()
            activate_campaign(
                repo, cipher, tenant=tenant, campaign=campaign, now=clock.now(),
                actor_id=None,
            )
            engine_obj = ComplianceEngine(repo, cipher)
            actor = str(uuid.uuid4())
            messages = {}
            for address, contact in contacts:
                row = session.scalar(
                    select(Message).where(
                        Message.campaign_id == campaign.id, Message.contact_id == contact.id
                    )
                )
                result = approve_message(
                    repo, engine_obj, cipher, message_id=row.id, actor_id=actor,
                    now=clock.now(),
                )
                messages[address] = (str(row.id), result.approved, result.reason_code)
            raw = new_worker_token()
            secret = live_app.session_secret.encode("utf-8")
            token_hash = hash_worker_token(secret, raw)
            session.add(
                WorkerToken(
                    tenant_id=tenant.id, name="E2E sender", token_hash=token_hash,
                    token_hint=token_hint(token_hash),
                    scopes=["outbox:read", "delivery:write"], created_by=None,
                )
            )
            session.add(
                WorkerIpAllowlist(
                    tenant_id=tenant.id, cidr="127.0.0.1/32", note="loopback"
                )
            )
            session.commit()
            return {
                "tenant_id": str(tenant.id), "token": raw,
                "messages": messages, "campaign_id": str(campaign.id),
            }
    finally:
        engine.dispose()


def _write_config(tmp_path: Path, origin: str, smtp_port: int) -> Path:
    state = tmp_path / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state, 0o700)
    path = tmp_path / "config.toml"
    path.write_text(
        "\n".join(
            [
                "[control_plane]", f'url = "{origin}"', "timeout_seconds = 10",
                "verify_tls = true", "", "[sender]",
                'from = "Acme G5 <hello@acme.example>"', 'reply_to = "hello@acme.example"',
                "", "[provider]", 'type = "smtp"', 'host = "127.0.0.1"',
                f"port = {smtp_port}", 'transport = "none"', "", "[worker]",
                'token_env = "LARCOMBE_WORKER_TOKEN"', "poll_seconds = 15",
                "max_backoff_seconds = 300", f'state_dir = "{state}"', "", "[imap]",
                "enabled = false", 'host = ""', "port = 993", 'transport = "implicit_tls"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o600)
    return path


def test_can_spam_full_flow_through_real_sender_and_aiosmtpd(live_app, tmp_path: Path) -> None:
    handler = CaptureHandler()
    port = _free_port()
    controller = Controller(handler, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        seeded = _seed(live_app, kind="can-spam", emails=["alice@alpha.test"])
        assert seeded["messages"]["alice@alpha.test"][1] is True
        config = load_config(_write_config(tmp_path, live_app.origin, port))
        token = seeded["token"]
        client = ControlPlaneClient(
            config.control_plane.url, token,
            timeout_seconds=config.control_plane.timeout_seconds,
            verify_tls=config.control_plane.verify_tls,
        )
        loop = SenderLoop(
            config, token=token, client=client, smtp_password=None,
            now=lambda: datetime.now(UTC), sleep=lambda _seconds: None,
            rng=random.Random(3),
        )
        result = loop.run_once()
        assert result is not None
        message_id = seeded["messages"]["alice@alpha.test"][0]
        engine_db = create_engine(live_app.admin_database_url)
        try:
            with Session(engine_db) as session:
                bind_tenant(session, uuid.UUID(seeded["tenant_id"]))
                row = session.get(Message, uuid.UUID(message_id))
                assert row.state == "sent" and row.sent_at is not None
                assert b"Alice" not in bytes(row.subject_enc)
                assert b"Reply STOP" not in bytes(row.body_enc)
                assert session.scalars(select(DeliveryEvent)).all()
        finally:
            engine_db.dispose()
        assert len(handler.messages) == 1
        captured = email.message_from_bytes(handler.messages[0], policy=email.policy.default)
        assert captured["To"] == "alice@alpha.test"
        assert captured["Subject"] == "News for Alice"
        assert str(captured["X-Msg-Ref"]) == message_id
        assert captured.get_content_type() == "text/plain"
        body = captured.get_content()
        assert "Hello Alice" in body
        assert "News about Alpha Co" not in body and "Here is news about Alpha Co." in body
        assert "Reply STOP to opt out." in body
        assert "1 Test Road, Cape Town, 8001" in body
        assert "Acme G5 (Pty) Ltd" in body
        assert "multipart" not in handler.messages[0].decode("utf-8", "ignore").lower()
    finally:
        controller.stop()


def test_concurrent_outbox_next_one_winner_and_ambiguous_no_resend(live_app) -> None:
    seeded = _seed(live_app, kind="can-spam", emails=["race@alpha.test"])
    token = seeded["token"]
    message_id = seeded["messages"]["race@alpha.test"][0]
    headers = {"Authorization": f"Bearer {token}"}
    barrier = threading.Barrier(2)

    def fetch():
        with httpx.Client(base_url=live_app.origin, timeout=10, follow_redirects=False) as c:
            barrier.wait(timeout=10)
            return c.get("/api/v1/outbox/next", headers=headers)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: fetch(), range(2)))
    codes = sorted(r.status_code for r in responses)
    assert codes == [200, 204], [(r.status_code, r.text) for r in responses]
    lease = next(r.json() for r in responses if r.status_code == 200)
    assert lease["id"] == message_id
    # Fake provider accepted then timed out: ambiguous failed report.
    with httpx.Client(base_url=live_app.origin, timeout=10, follow_redirects=False) as c:
        ambiguous = c.post(
            "/api/v1/delivery",
            json={
                "message_id": message_id, "status": "failed", "definitive": False,
                "error_code": "timeout_after_data", "error": "timeout for alice@alpha.test",
                "idempotency_key": lease["idempotency_key"],
            },
            headers=headers,
        )
        assert ambiguous.status_code == 200, ambiguous.text
        assert ambiguous.json()["state"] == "possibly_sent"
        again = c.get("/api/v1/outbox/next", headers=headers)
        assert again.status_code == 204
        replay = c.post(
            "/api/v1/delivery",
            json={
                "message_id": message_id, "status": "failed", "definitive": False,
                "error_code": "timeout_after_data", "error": "timeout for alice@alpha.test",
                "idempotency_key": lease["idempotency_key"],
            },
            headers=headers,
        )
        assert replay.status_code == 200 and replay.json()["idempotent"] is True
    engine_db = create_engine(live_app.admin_database_url)
    try:
        with Session(engine_db) as session:
            bind_tenant(session, uuid.UUID(seeded["tenant_id"]))
            row = session.get(Message, uuid.UUID(message_id))
            assert row.state == "possibly_sent"
            assert row.error and "alice@alpha.test" not in row.error
            event = session.scalar(
                select(DeliveryEvent).where(DeliveryEvent.message_id == row.id)
            )
            assert event.status == "failed" and event.definitive is False
            assert "alice@alpha.test" not in str(event.raw_json)
    finally:
        engine_db.dispose()


def test_popia_second_message_same_contact_company_cannot_be_approved_or_fetched(
    live_app,
) -> None:
    seeded = _seed(live_app, kind="popia", emails=["alice@alpha.test", "bob@alpha.test"])
    first_id, first_ok, _ = seeded["messages"]["alice@alpha.test"]
    second_id, second_ok, second_reason = seeded["messages"]["bob@alpha.test"]
    assert first_ok is True
    assert second_ok is False and second_reason == "one_shot_used"
    headers = {"Authorization": f"Bearer {seeded['token']}"}
    with httpx.Client(base_url=live_app.origin, timeout=10, follow_redirects=False) as c:
        lease = c.get("/api/v1/outbox/next", headers=headers)
        assert lease.status_code == 200, lease.text
        assert lease.json()["id"] == first_id
        second = c.get("/api/v1/outbox/next", headers=headers)
        assert second.status_code == 204
    engine_db = create_engine(live_app.admin_database_url)
    try:
        with Session(engine_db) as session:
            bind_tenant(session, uuid.UUID(seeded["tenant_id"]))
            first = session.get(Message, uuid.UUID(first_id))
            second = session.get(Message, uuid.UUID(second_id))
            assert first.state == "dispatched"
            assert second.state == "held"
    finally:
        engine_db.dispose()
    assert seeded["tenant_id"]
