"""G7 security matrix: cross-tenant RLS/grants and self-contained public /u/ surface."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from larcombe_core.app import create_app
from larcombe_core.audit import write_audit
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g7


@pytest.fixture(autouse=True)
def _clean_g7(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE audit_log, audit_chain_heads, tenants, users, "
            "login_attempts, auth_challenges RESTART IDENTITY CASCADE"
        ))
        conn.execute(text("UPDATE audit_meta SET initialized = true"))
    yield


def test_cross_tenant_direct_sql_repo_and_audit_are_isolated(
    owner_engine, app_engine, cipher, make_tenant, g2_app
) -> None:
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_b)
        repo = tenant_repository(session, tenant_b, cipher=cipher)
        contact = repo.add_contact(email="tenant-b@acme.example", first_name="B")
        repo.add_list("B list", policy_id=None)
        write_audit(
            session, tenant_id=tenant_b, actor_type="user", actor_id="user-b",
            action="tenant_b.secret", after={"count": 1},
        )
        session.commit()
        contact_id = contact.id
    # Create a DEK row for tenant B through the runtime cipher.
    try:
        g2_app.state.cipher.encrypt(
            "b", tenant_id=tenant_b, table="contacts", column="email_enc",
            row_id=contact_id,
        )
    except Exception:
        pass
    with app_engine.connect() as conn:
        conn.execute(text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                     {"tid": str(tenant_a)})
        for table in ("contacts", "lists"):
            assert conn.execute(text(
                f"SELECT count(*) FROM {table} WHERE tenant_id = :tid"
            ), {"tid": str(tenant_b)}).scalar() == 0
        assert conn.execute(text(
            "UPDATE contacts SET first_name_enc = first_name_enc WHERE tenant_id = :tid"
        ), {"tid": str(tenant_b)}).rowcount == 0
        assert conn.execute(text(
            "DELETE FROM contacts WHERE tenant_id = :tid"
        ), {"tid": str(tenant_b)}).rowcount == 0
        assert conn.execute(text(
            "SELECT count(*) FROM audit_log WHERE tenant_id = :tid"
        ), {"tid": str(tenant_b)}).scalar() == 0
        assert conn.execute(text(
            "SELECT count(*) FROM tenant_data_keys WHERE tenant_id = :tid"
        ), {"tid": str(tenant_b)}).scalar() == 0
        conn.rollback()
    # app role cannot update/delete audit rows at all (grant refuses).
    with pytest.raises(DBAPIError):
        with app_engine.begin() as conn:
            conn.execute(text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                         {"tid": str(tenant_b)})
            conn.execute(text("DELETE FROM audit_log WHERE tenant_id = :tid"),
                         {"tid": str(tenant_b)})
    # Repository calls with tenant A cannot see tenant B's rows.
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_a)
        repo_a = tenant_repository(session, tenant_a, cipher=cipher)
        from larcombe_core.db.models import Contact
        assert repo_a.get(Contact, contact_id) is None
        assert repo_a.delete(Contact, contact_id) == 0
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_b)
        from larcombe_core.db.models import Contact
        assert session.get(Contact, contact_id) is not None


def test_public_unsubscribe_is_self_contained_without_static(
    g3_real_settings,
) -> None:
    app = create_app(g3_real_settings)
    try:
        client = TestClient(
            app, base_url="http://localhost:8000", client=("127.0.0.1", 50000),
            follow_redirects=False,
        )
        page = client.get("/u/v1.invalid-token")
        assert page.status_code == 404
        assert "/static/" not in page.text
        assert "/u/v1.invalid-token/theme.css" in page.text
        assert "script" not in page.text.lower()
        css = client.get("/u/v1.invalid-token/theme.css")
        assert css.status_code == 200
        assert css.headers["content-type"].startswith("text/css")
        for selector in (
            "[data-lc-component='card']", "[data-lc-component='eyebrow']",
            "[data-lc-component='muted']", "[data-lc-component='hint']",
            "[data-lc-component='skip-link']",
        ):
            assert selector in css.text
        assert "/static/" not in css.text and "url(" not in css.text
        assert "default-src 'none'" in page.headers["content-security-policy"]
        assert "style-src 'self'" in page.headers["content-security-policy"]
    finally:
        app.state.engine.dispose()
