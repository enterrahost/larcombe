"""G1 audit checks: atomic insert, PII-free snapshots, append-only and RLS."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.db.models import AuditLog
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g1


def test_audit_insert_shares_the_transaction_with_the_change(
    owner_engine, cipher, make_tenant
) -> None:
    """Rolling back the change removes its audit row; committing stores both."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        contact = repo.add_contact(email="rolled-back@acme.example")
        audit_id = write_audit(
            session,
            tenant_id=tenant,
            actor_type="user",
            actor_id="user-1",
            action="contact.create",
            target_type="contact",
            target_id=str(contact.id),
            after={"email_hash": contact.email_hash},
        )
        session.rollback()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        assert session.get(AuditLog, audit_id) is None
        assert (
            session.execute(
                text("SELECT count(*) FROM contacts WHERE tenant_id = :t"), {"t": tenant}
            ).scalar()
            == 0
        )
        session.rollback()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        contact = repo.add_contact(email="committed@acme.example")
        audit_id = write_audit(
            session,
            tenant_id=tenant,
            actor_type="user",
            actor_id="user-1",
            action="contact.create",
            target_type="contact",
            target_id=str(contact.id),
            before={"state": None},
            after={"email_hash": contact.email_hash, "company_key": contact.company_key},
        )
        session.commit()
        committed_hash = contact.email_hash
        committed_key = contact.company_key
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        row = session.get(AuditLog, audit_id)
        assert row is not None
        assert row.tenant_id == tenant
        assert row.actor_type == "user"
        assert row.action == "contact.create"
        assert row.after_json["email_hash"] == committed_hash
        assert row.after_json["company_key"] == committed_key
        assert "committed@acme.example" not in str(row.before_json) + str(row.after_json)


def test_snapshots_reject_pii_and_unknown_keys(owner_engine, make_tenant) -> None:
    """The audit helper refuses email-shaped values and keys outside its allowlist."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        with pytest.raises(ValueError):
            write_audit(
                session, tenant_id=tenant, actor_type="system", action="x",
                after={"email": "person@example.test"},
            )
        with pytest.raises(ValueError):
            write_audit(
                session, tenant_id=tenant, actor_type="system", action="x",
                after={"target_id": "person@example.test"},
            )
        with pytest.raises(ValueError):
            write_audit(
                session, tenant_id=tenant, actor_type="system", action="x",
                after={"subject": "hello"},
            )
        with pytest.raises(ValueError):
            write_audit(
                session, tenant_id=tenant, actor_type="system", action="x",
                before={"body": "secret body"},
            )
        with pytest.raises(ValueError):
            write_audit(session, tenant_id=tenant, actor_type="root", action="x")
        with pytest.raises(ValueError):
            write_audit(session, tenant_id=None, actor_type="user", action="x")
        session.rollback()


def test_audit_is_append_only_for_owner_and_app_role(
    owner_engine, app_engine, cipher, make_tenant
) -> None:
    """UPDATE and DELETE are refused by the trigger and by larcombe_app's grants."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        audit_id = write_audit(session, tenant_id=tenant, actor_type="system", action="system.test")
        session.commit()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        for sql in (
            "UPDATE audit_log SET action = 'tampered' WHERE id = :id",
            "DELETE FROM audit_log WHERE id = :id",
        ):
            with pytest.raises(DBAPIError):
                with session.begin_nested():
                    session.execute(text(sql), {"id": audit_id})
        session.rollback()
    with Session(app_engine) as session:
        bind_tenant(session, tenant)
        for sql in (
            "UPDATE audit_log SET action = 'tampered' WHERE id = :id",
            "DELETE FROM audit_log WHERE id = :id",
        ):
            with pytest.raises(DBAPIError):
                session.execute(text(sql), {"id": audit_id})
            session.rollback()


def test_app_role_can_insert_tenant_and_global_audit_rows(
    app_engine, owner_engine, cipher, make_tenant
) -> None:
    """larcombe_app writes tenant rows and system global rows; global rows stay hidden."""
    tenant = make_tenant()
    with Session(app_engine) as session:
        bind_tenant(session, tenant)
        tenant_audit_id = write_audit(
            session,
            tenant_id=tenant,
            actor_type="user",
            actor_id="user-2",
            action="contact.delete",
            target_type="contact",
            target_id="c-9",
            after={"deleted": True},
        )
        global_id = write_audit(
            session,
            actor_type="anonymous",
            action="auth.login_failed",
            after={"email_hash": "a" * 64},
        )
        session.commit()
    with Session(app_engine) as session:
        bind_tenant(session, tenant)
        assert session.get(AuditLog, tenant_audit_id) is not None
        assert session.get(AuditLog, global_id) is None
        session.rollback()
    with Session(app_engine) as session:
        bind_tenant(session, tenant)
        visible = set(session.execute(text("SELECT id FROM audit_log")).scalars().all())
        assert tenant_audit_id in visible
        assert global_id not in visible
        session.rollback()


def test_global_audit_row_requires_system_or_anonymous_in_database(owner_engine) -> None:
    """The database CHECK and RLS policy reject a global row with actor_type user."""
    with owner_engine.connect() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(
                text(
                    "INSERT INTO audit_log (tenant_id, actor_type, action) "
                    "VALUES (NULL, 'user', 'forged')"
                )
            )
        conn.rollback()


def test_policy_attach_writes_audit_row_without_plaintext(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Attaching a policy audits the change with safe fields only."""
    tenant = make_tenant()
    make_world(tenant, email="auditpolicy@acme.example", sticky_mark="popia")
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        rows = session.execute(
            text(
                "SELECT action, before_json, after_json FROM audit_log "
                "WHERE tenant_id = :t AND action = 'list.policy_attach'"
            ),
            {"t": tenant},
        ).all()
        assert rows
        for row in rows:
            assert "auditpolicy@acme.example" not in str(row.before_json) + str(row.after_json)
        assert any(row.after_json.get("strictness") == 50 for row in rows)
        assert any(row.after_json.get("mark") == "popia" for row in rows)
        session.rollback()
