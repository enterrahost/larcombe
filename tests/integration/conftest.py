"""Fixtures for G1 integration tests on the migrated ``larcombe_test`` database.

The session fixture resets the public and ``larcombe`` schemas and runs the
full migration from an empty schema, so every integration run proves
empty-database -> head. Only databases whose name ends in ``_test`` are
accepted. RLS is exercised through the non-owner ``larcombe_app`` role using
``TEST_APP_DATABASE_URL``.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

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
