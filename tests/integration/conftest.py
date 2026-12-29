"""Fixtures for G1 integration tests on the migrated ``larcombe_test`` database.

The session fixture resets the public and ``larcombe`` schemas and runs the
full migration from an empty schema, so every integration run proves
empty-database -> head. Only databases whose name ends in ``_test`` are
accepted. RLS is exercised through the non-owner ``larcombe_app`` role using
``TEST_APP_DATABASE_URL``.
"""

from __future__ import annotations

import base64
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from larcombe_core.app import create_app
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.repository import tenant_repository
from larcombe_core.services.identity import create_tenant

ROOT = Path(__file__).resolve().parents[2]


def _require_test_url(env_name: str) -> str:
    """Return a database URL from the environment, refusing non-test databases."""
    url = os.environ.get(env_name)
    if not url:
        raise RuntimeError(
            f"{env_name} is not set; G1 integration tests need the larcombe_test database"
        )
    db_name = url.rsplit("/", 1)[-1].split("?", 1)[0]
    if not db_name.endswith("_test"):
        raise RuntimeError(f"{env_name} must name a *_test database, refusing {db_name!r}")
    return url


def _alembic_config(url: str) -> AlembicConfig:
    cfg = AlembicConfig(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


@pytest.fixture(scope="session")
def test_db_url() -> str:
    """Owner-role URL for ``larcombe_test``."""
    return _require_test_url("TEST_DATABASE_URL")


@pytest.fixture(scope="session")
def app_db_url() -> str:
    """Runtime-role (``larcombe_app``) URL for ``larcombe_test``."""
    return _require_test_url("TEST_APP_DATABASE_URL")


@pytest.fixture(scope="session", autouse=True)
def migrated_database(test_db_url: str) -> None:
    """Reset the test schema and migrate from empty to head once per session."""
    admin_engine = create_engine(test_db_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS larcombe CASCADE"))
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    admin_engine.dispose()
    alembic_command.upgrade(_alembic_config(test_db_url), "head")
    yield


@pytest.fixture(scope="session")
def owner_engine(test_db_url: str) -> Engine:
    """Engine connected as the table-owner migration role."""
    engine = create_engine(test_db_url)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def app_engine(app_db_url: str) -> Engine:
    """Engine connected as the non-owner ``larcombe_app`` runtime role."""
    engine = create_engine(app_db_url)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def cipher() -> FieldCipher:
    """Deterministic test-only cipher with distinct encryption and index keys."""
    return FieldCipher(
        master_key=b"0" * 32,
        blind_index_key=b"1" * 32,
        key_id="test-key",
        key_version=1,
    )


@pytest.fixture
def make_tenant(owner_engine: Engine):
    """Return a factory creating a tenant with a unique slug and returning its id."""

    def _make(**overrides: object) -> uuid.UUID:
        values: dict[str, object] = {
            "slug": f"tenant-{uuid.uuid4().hex[:12]}",
            "display_name": "Test Tenant",
            "legal_name": "Test Tenant (Pty) Ltd",
            "sending_domains": ["acme.example"],
        }
        values.update(overrides)
        with Session(owner_engine) as session:
            tenant = create_tenant(session, **values)  # type: ignore[arg-type]
            session.commit()
            return tenant.id

    return _make


@dataclass(frozen=True)
class World:
    """Ids of one message-ready tenant flow (policy, list, contact, campaign, message)."""

    tenant_id: uuid.UUID
    policy_id: uuid.UUID
    list_id: uuid.UUID
    contact_id: uuid.UUID
    campaign_id: uuid.UUID
    message_id: uuid.UUID
    email: str
    email_hash: str


@pytest.fixture
def make_world(owner_engine: Engine, cipher: FieldCipher):
    """Return a factory creating a policy/list/contact/campaign/message chain."""

    def _make(
        tenant_id: uuid.UUID,
        *,
        email: str = "a@acme.example",
        module_id: str = "popia",
        strictness: int = 50,
        message_kind: str = "consent_request",
        sticky_mark: str | None = None,
    ) -> World:
        with Session(owner_engine) as session:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            policy = repo.add_policy(
                name=f"policy-{uuid.uuid4().hex[:8]}",
                module_id=module_id,
                strictness=strictness,
                sticky_mark=sticky_mark,
            )
            contact = repo.add_contact(
                email=email, first_name="First", last_name="Last", company="Example Co"
            )
            list_row = repo.add_list("list")
            repo.add_list_member(list_row.id, contact.id)
            campaign = repo.add_campaign(
                list_id=list_row.id,
                policy_id=policy.id,
                name="campaign",
                message_kind=message_kind,
            )
            message = repo.add_message(
                campaign_id=campaign.id,
                contact_id=contact.id,
                policy_id=policy.id,
                message_kind=message_kind,
                subject="Subject line",
                body="Body text",
                sending_domain="acme.example",
            )
            if sticky_mark is not None:
                repo.attach_policy(list_row.id, policy.id)
            session.commit()
            return World(
                tenant_id=tenant_id,
                policy_id=policy.id,
                list_id=list_row.id,
                contact_id=contact.id,
                campaign_id=campaign.id,
                message_id=message.id,
                email=email,
                email_hash=cipher.email_hash(email),
            )

    return _make


@pytest.fixture
def rls_world(owner_engine: Engine, cipher: FieldCipher, make_tenant):
    """Seed at least one row in every RLS-enforced table for one tenant."""
    tenant_a = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_a, cipher=cipher)
        policy = repo.add_policy(
            name="popia", module_id="popia", strictness=50, sticky_mark="popia"
        )
        contact = repo.add_contact(email="a@acme.example", company="Acme")
        contact2 = repo.add_contact(email="second@acme.example", company="Acme")
        list_row = repo.add_list("list")
        repo.add_list_member(list_row.id, contact.id)
        campaign = repo.add_campaign(
            list_id=list_row.id,
            policy_id=policy.id,
            name="camp",
            message_kind="consent_request",
        )
        message = repo.add_message(
            campaign_id=campaign.id,
            contact_id=contact.id,
            policy_id=policy.id,
            message_kind="consent_request",
            subject="s",
            body="b",
        )
        repo.attach_policy(list_row.id, policy.id)
        repo.add_company_alias(domain="alias.example", canonical_company_key="c:alias")
        repo.put_setting("theme", {"x": 1})
        claim_id = repo.claim_one_shot(
            message_id=message.id,
            email="a@acme.example",
            channel="email",
            policy_id=policy.id,
        )
        assert claim_id is not None
        hold_id = repo.consume_one_shot(
            claim_id,
            outcome="provider_accepted",
            hold={
                "email": "a@acme.example",
                "message_id": message.id,
                "channel": "email",
                "policy_id": policy.id,
            },
        )
        reply = repo.add_reply_event(
            message_id=message.id,
            body="yes",
            intent="positive",
            from_email="a@acme.example",
            evidence_ref="ev-rls",
        )
        session.flush()
        result = repo.lift_hold_for_reply(
            message_id=message.id,
            reply_email="a@acme.example",
            reply_event_id=reply.id,
            intent="positive",
            evidence_ref="ev-rls",
            consent_scope="goods",
        )
        assert result.lifted_hold_id == hold_id
        unused_reply = repo.add_reply_event(
            message_id=message.id,
            body="another yes",
            intent="positive",
            from_email="a@acme.example",
            evidence_ref="ev-rls-2",
        )
        repo.record_suppression(email="optout@acme.example", reason="opt_out")
        repo.add_delivery_event(
            message_id=message.id,
            status="sent",
            idempotency_key=f"rls-{uuid.uuid4().hex}",
        )
        session.commit()
        return {
            "tenant_id": tenant_a,
            "policy_id": policy.id,
            "contact_id": contact.id,
            "contact2_id": contact2.id,
            "list_id": list_row.id,
            "campaign_id": campaign.id,
            "message_id": message.id,
            "one_shot_id": claim_id,
            "reply_event_id": reply.id,
            "unused_reply_event_id": unused_reply.id,
        }


_MINIMAL_TEMPLATES = {
    "base.html": (
        "{% block content %}{% endblock %}|{{ csrf_token }}|"
        "{{ root_path }}|{{ custom_css_url or '' }}"
    ),
    "error.html": "ERROR {{ status_code }} {{ message }}|{{ csrf_token }}",
    "auth/login.html": (
        "LOGIN|{{ csrf_token }}|{{ error or '' }}|{{ email or '' }}|{{ tenant_slug or '' }}"
        "|{{ custom_css_url or '' }}"
    ),
    "auth/invite.html": (
        "INVITE|{{ csrf_token }}|{{ invite_token }}|{{ tenant_name }}|{{ masked_email }}"
    ),
    "auth/totp_setup.html": (
        "TOTP|{{ csrf_token }}|{{ secret }}|{{ otpauth_uri }}|{{ qr_svg_url }}"
    ),
    "auth/recovery_codes.html": "RECOVERY|{{ csrf_token }}|{{ recovery_codes }}",
    "auth/step_up.html": "STEPUP|{{ csrf_token }}|{{ next_url or '' }}",
    "account/sessions.html": (
        "SESSIONS|{{ csrf_token }}|{{ sessions|length }}|"
        "{% for s in sessions %}{{ s.id }}:{{ 'current' if s.current else '' }};{% endfor %}"
    ),
}


@pytest.fixture(scope="session")
def g2_web_dir(tmp_path_factory):
    """A minimal complete web directory so app startups do not depend on frontend files."""
    root = tmp_path_factory.mktemp("larcombe-web")
    templates = root / "templates"
    (templates / "auth").mkdir(parents=True)
    (templates / "account").mkdir(parents=True)
    for name, content in _MINIMAL_TEMPLATES.items():
        (templates / name).write_text(content, encoding="utf-8")
    (root / "static" / "css").mkdir(parents=True)
    (root / "static" / "js").mkdir(parents=True)
    (root / "static" / "css" / "style.css").write_text("body{}", encoding="utf-8")
    (root / "static" / "js" / "auth.js").write_text("// auth", encoding="utf-8")
    return root


@pytest.fixture
def g2_settings(g2_web_dir, test_db_url, app_db_url):
    """Validated app settings using the runtime role on larcombe_test."""
    return Settings(
        database_url=app_db_url,
        admin_database_url=test_db_url,
        origin="http://localhost:8000",
        rp_id="localhost",
        root_path="",
        web_dir=g2_web_dir,
        session_secret="s" * 48,
        master_key=base64.b64encode(b"0" * 32).decode(),
        blind_index_key=base64.b64encode(b"1" * 32).decode(),
        key_id="test-key",
        key_version=1,
        allowed_ips="127.0.0.1/32,::1/128",
        trusted_proxy_ips="",
        cookie_secure=False,
    )


@pytest.fixture
def g2_app(g2_settings):
    app = create_app(g2_settings)
    yield app
    app.state.engine.dispose()


@pytest.fixture
def g2_client(g2_app):
    client = TestClient(
        g2_app,
        base_url="http://localhost:8000",
        client=("127.0.0.1", 50000),
        follow_redirects=False,
    )
    yield client
    client.close()


@pytest.fixture
def fixed_clock(monkeypatch):
    """Patch the injectable clock; tests advance ``holder["now"]`` instead of sleeping."""
    holder = {"now": datetime(2026, 12, 29, 12, 0, tzinfo=UTC)}
    monkeypatch.setattr("larcombe_core.clock.now", lambda: holder["now"])

    class Clock:
        @property
        def now(self) -> datetime:
            return holder["now"]

        def advance(self, seconds: int) -> None:
            holder["now"] = holder["now"] + timedelta(seconds=seconds)

    return Clock()
