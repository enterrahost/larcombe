"""G6 POPIA end-to-end flow over the real app, worker route and public page."""

from __future__ import annotations

import base64
import os
import sys
import uuid
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
from g3_helpers import enrol, post_json
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_core.compliance.loader import get_loaded_module
from larcombe_core.config import Settings
from larcombe_core.db.models import (
    CompliancePolicy,
    Contact,
    LedgerNeverMail,
    Message,
    ReplyEvent,
)
from larcombe_core.db.models_g5 import WorkerIpAllowlist, WorkerToken
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g5.tokens import hash_worker_token, new_worker_token, worker_token_secret
from larcombe_core.g6.unsubscribe import issue_unsubscribe_token

pytestmark = pytest.mark.gate_g6

ROOT = Path(__file__).resolve().parents[2]


def _test_url(env: str) -> str:
    url = os.environ.get(env)
    if not url or not url.rsplit("/", 1)[-1].split("?", 1)[0].endswith("_test"):
        raise RuntimeError(f"{env} must name a *_test database")
    return url


@pytest.fixture(scope="session")
def test_db_url() -> str:
    return _test_url("TEST_DATABASE_URL")


@pytest.fixture(scope="session")
def app_db_url() -> str:
    return _test_url("TEST_APP_DATABASE_URL")


@pytest.fixture(scope="session", autouse=True)
def migrated_database(test_db_url: str) -> None:
    admin_engine = create_engine(test_db_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS larcombe CASCADE"))
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    admin_engine.dispose()
    cfg = AlembicConfig(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", test_db_url)
    alembic_command.upgrade(cfg, "head")
    yield


@pytest.fixture(scope="session")
def owner_engine(test_db_url: str):
    engine = create_engine(test_db_url)
    yield engine
    engine.dispose()


@pytest.fixture
def fixed_clock(monkeypatch):
    from datetime import UTC, datetime, timedelta

    holder = {"now": datetime(2026, 12, 29, 12, 0, tzinfo=UTC)}
    monkeypatch.setattr("larcombe_core.clock.now", lambda: holder["now"])

    class Clock:
        @property
        def now(self):
            return holder["now"]

        def advance(self, seconds: int) -> None:
            holder["now"] = holder["now"] + timedelta(seconds=seconds)

    return Clock()


@pytest.fixture
def g3_real_settings(app_db_url, test_db_url):
    return Settings(
        database_url=app_db_url, admin_database_url=test_db_url,
        origin="http://localhost:8000", rp_id="localhost", root_path="",
        web_dir=ROOT / "web", session_secret="s" * 48,
        master_key=base64.b64encode(b"0" * 32).decode(),
        blind_index_key=base64.b64encode(b"1" * 32).decode(),
        key_id="test-key", key_version=1,
        allowed_ips="127.0.0.1/32,::1/128", trusted_proxy_ips="",
        cookie_secure=False,
    )

POPIA_CONFIG = {
    "legal_name": "Acme (Pty) Ltd", "postal_address": "1 Test Street",
    "opt_out_line": "Reply STOP to opt out",
}
POPIA_TEMPLATE = {
    "subject": "A question for {{company}}",
    "body": (
        "Hello {{first_name}},\n\nAcme (Pty) Ltd writes to ask whether you would be "
        "open to receiving information about the work we do. We are a small firm that "
        "helps local businesses with their records.\n\n"
        "If you are happy to hear more, please reply and let me know."
    ),
}


@pytest.fixture(autouse=True)
def _clean(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
            "RESTART IDENTITY CASCADE"
        ))
    yield


def _post(client, url, payload=None):
    return post_json(client, url, payload or {})


def _worker_token(app, owner_engine, tenant_id):
    raw = new_worker_token()
    secret = worker_token_secret(app.state.settings, app.state.cfg)
    token_hash = hash_worker_token(secret, raw)
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        session.add(WorkerToken(
            tenant_id=uuid.UUID(tenant_id), name="Sender", token_hash=token_hash,
            token_hint=token_hash[:8], scopes=["replies:write"], created_by=None,
        ))
        session.add(WorkerIpAllowlist(
            tenant_id=uuid.UUID(tenant_id), cidr="127.0.0.1/32",
            note="test", created_by=None,
        ))
        session.commit()
    return raw


def _send_worker(app, raw, message_id, text_value, provider, key):
    worker = TestClient(app, base_url="http://localhost:8000",
                        client=("127.0.0.1", 50000), follow_redirects=False)
    return worker.post("/api/v1/replies", json={
        "message_ref": message_id, "from": "ann@acme.example",
        "subject": "Re: A question for Acme", "text": text_value, "headers": {},
        "provider_message_id": provider, "idempotency_key": key,
    }, headers={"Authorization": f"Bearer {raw}"})


def test_popia_ooo_positive_negative_and_unsubscribe_flow(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = _post(client, "/policies", {
        "name": "POPIA", "module_id": "popia", "config": POPIA_CONFIG,
    })
    assert policy.status_code == 201, policy.text
    list_resp = _post(client, "/lists", {
        "name": "POPIA list", "policy_id": policy.json()["id"],
    })
    contact = _post(client, "/contacts", {
        "email": "ann@acme.example", "first_name": "Ann", "company": "Acme",
    })
    assert contact.status_code == 201, contact.text
    _post(client, f"/lists/{list_resp.json()['id']}/members",
          {"contact_id": contact.json()["id"]})
    campaign = _post(client, "/campaigns", {
        "name": "POPIA campaign", "list_id": list_resp.json()["id"], **POPIA_TEMPLATE,
    })
    assert campaign.status_code == 201, campaign.text
    activated = _post(client, f"/campaigns/{campaign.json()['id']}/activate")
    assert activated.status_code == 200, activated.text
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant_id)
        repo = tenant_repository(session, tenant_id, cipher=app.state.cipher)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign.json()["id"])
        ).limit(1))
        assert msg is not None
        msg.state = "sent"
        msg.provider_message_id = "prov-1"
        session.commit()
        message_id = str(msg.id)
        contact_row = session.get(Contact, msg.contact_id)
        policy_row = session.get(CompliancePolicy, msg.policy_id)
        loaded = get_loaded_module(policy_row.module_id, version=policy_row.module_version)
        assert loaded is not None
        url = issue_unsubscribe_token(
            repo, app.state.cipher, policy=policy_row, contact=contact_row,
            message_id=msg.id, metadata=loaded.metadata, message_kind="follow_up",
            now=fixed_clock.now, settings=app.state.settings,
            base_url="http://localhost:8000",
        )
        repo.session.commit()
        token = url.rsplit("/u/", 1)[1]
    raw = _worker_token(app, owner_engine, tenant_id)

    # OOO classification: sequence/hold unchanged, no follow-up draft.
    ooo = _send_worker(app, raw, message_id,
                       "Out of office: I am away until Monday.", "ooo-1", "key:ooo")
    assert ooo.status_code == 201, ooo.text
    assert ooo.json()["state"] in ("sent", "replied")
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all() == []

    # Late positive reply -> matched, replied, exact/company follow-up draft.
    positive = _send_worker(app, raw, message_id,
                            "Yes, I would be happy to hear more.", "pos-1", "key:pos")
    assert positive.status_code == 201, positive.text
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        msg = session.get(Message, uuid.UUID(message_id))
        assert msg is not None and msg.state == "replied"
        follow = session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all()
        assert len(follow) == 1 and follow[0].state == "draft"
        reply = session.get(ReplyEvent, uuid.UUID(positive.json()["reply_id"]))
        assert reply is not None and reply.intent == "positive"
        assert reply.reply_matches_recipient is True

    # Public unsubscribe: GET no state, POST permanent email+company opt-out.
    anon = TestClient(app, base_url="http://localhost:8000",
                      client=("127.0.0.1", 50000), follow_redirects=False)
    page = anon.get(f"/u/{token}")
    assert page.status_code == 200, page.text
    assert "a***@acme.example" in page.text and "ann@acme.example" not in page.text
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalars(select(LedgerNeverMail)).all() == []
    done = anon.post(f"/u/{token}")
    assert done.status_code == 200, done.text
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        rows = session.scalars(select(LedgerNeverMail)).all()
        assert {r.recipient_scope for r in rows} == {"email", "company"}
