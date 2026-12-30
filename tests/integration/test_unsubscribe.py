"""G6 public unsubscribe: opaque tokens, GET no state, POST permanent opt-out."""

from __future__ import annotations

import json
import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from g3_helpers import enrol, post_json, step_up
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_core.db.models import (
    CompliancePolicy,
    Contact,
    LedgerNeverMail,
    Message,
)
from larcombe_core.db.models_g6 import UnsubscribeToken
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g6.unsubscribe import issue_unsubscribe_token

pytestmark = pytest.mark.gate_g6

POPIA_CONFIG = {
    "legal_name": "Acme (Pty) Ltd", "postal_address": "1 Test Street",
    "opt_out_line": "Reply STOP to opt out",
}
POPIA_TEMPLATE = {
    "subject": "A question for {{company}}",
    "body": (
        "Hello {{first_name}},\n\nAcme (Pty) Ltd writes to ask whether you would be "
        "open to receiving information about the work we do.\n\n"
        "If you are happy to hear more, please reply and let me know."
    ),
}


@pytest.fixture(autouse=True)
def _clean(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges, "
            "unsubscribe_tokens, public_rate_limits "
            "RESTART IDENTITY CASCADE"
        ))
    yield


def _seed(g2_settings, monkeypatch, fixed_clock):
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(client, "/policies", {
        "name": "POPIA", "module_id": "popia", "config": POPIA_CONFIG,
    })
    list_resp = post_json(client, "/lists", {
        "name": "List", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "ann@acme.example", "first_name": "Ann", "company": "Acme",
    })
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "Campaign", "list_id": list_resp.json()["id"], **POPIA_TEMPLATE,
    })
    post_json(client, f"/campaigns/{campaign.json()['id']}/activate")
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant_id)
        repo = tenant_repository(session, tenant_id, cipher=app.state.cipher)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign.json()["id"])
        ).limit(1))
        contact_row = session.get(Contact, msg.contact_id) if msg else None
        assert msg is not None
        policy_row = session.get(CompliancePolicy, msg.policy_id)
        from larcombe_core.compliance.loader import get_loaded_module

        loaded = get_loaded_module(
            policy_row.module_id, version=policy_row.module_version
        )
        raw_url = issue_unsubscribe_token(
            repo, app.state.cipher, policy=policy_row, contact=contact_row,  # type: ignore[arg-type]
            message_id=msg.id, metadata=loaded.metadata, message_kind="follow_up",
            now=fixed_clock.now, settings=app.state.settings,
            base_url="http://localhost:8000",
        )
        repo.session.commit()
        return {"client": client, "tenant_id": tenant_id, "app": app,
                "url": raw_url, "token": raw_url.rsplit("/u/", 1)[1],
                "message_id": str(msg.id), "secret": info["secret"]}


def test_public_unsubscribe_get_headers_and_post_opt_out(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    anon = ctx["app"]
    from fastapi.testclient import TestClient
    client = TestClient(anon, base_url="http://localhost:8000",
                        client=("127.0.0.1", 50000), follow_redirects=False)
    url = f"/u/{ctx['token']}"
    got = client.get(url)
    assert got.status_code == 200, got.text
    assert "ann@acme.example" not in got.text
    assert "a***@acme.example" in got.text
    assert got.headers["referrer-policy"] == "no-referrer"
    assert got.headers["cache-control"] == "no-store"
    assert got.headers["x-robots-tag"] == "noindex, nofollow"
    assert "script-src" in got.headers["content-security-policy"]
    assert "default-src 'none'" in got.headers["content-security-policy"]
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        # GET did not mutate.
        assert session.scalars(select(LedgerNeverMail)).all() == []
    assert client.get(f"{url}/theme.css").status_code == 200
    assert client.get("/u/v1.tampered").status_code in (404, 429)
    posted = client.post(url)
    assert posted.status_code == 200, posted.text
    assert "unsubscribed" in posted.text.lower() or "unsubscribe request" in posted.text.lower()
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        rows = session.scalars(select(LedgerNeverMail)).all()
        assert {r.recipient_scope for r in rows} == {"email", "company"}
        token = session.scalar(select(UnsubscribeToken))
        assert token is not None and token.applied_at is not None
        assert "ann@acme.example" not in str(token.token_hash)
        expected_ref = f"unsubscribe:{token.token_hash[:8]}"
        assert {r.evidence_ref for r in rows} == {expected_ref}
        from larcombe_core.db.models import AuditLog

        applied = session.scalars(select(AuditLog).where(
            AuditLog.action == "unsubscribe.applied"
        )).all()
        assert applied and applied[0].after_json["evidence_ref"] == expected_ref
        assert str(token.id) not in expected_ref and ctx["token"] not in expected_ref
    # Repeat POST is idempotent (no duplicate rows, still 200).
    again = client.post(url)
    assert again.status_code == 200, again.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert len(session.scalars(select(LedgerNeverMail)).all()) == 2


def test_token_not_stored_raw_and_invalid_page_has_no_tenant_data(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    from fastapi.testclient import TestClient
    client = TestClient(ctx["app"], base_url="http://localhost:8000",
                        client=("127.0.0.1", 50000))
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        token = session.scalar(select(UnsubscribeToken))
        assert token is not None
        assert ctx["token"] not in str(token.token_hash)
        assert token.expires_at is not None  # POPIA token expiry
    invalid = client.get("/u/v1.not-a-real-token")
    assert invalid.status_code == 404
    assert "Acme" not in invalid.text


def _anon(app, ip="127.0.0.1"):
    from fastapi.testclient import TestClient

    return TestClient(app, base_url="http://localhost:8000",
                      client=(ip, 50000), follow_redirects=False)


def test_expired_revoked_and_malformed_tokens_are_generic(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    client = _anon(ctx["app"])
    # Expired POPIA token: generic invalid page, no tenant data.
    fixed_clock.advance(366 * 24 * 3600)
    expired = client.get(f"/u/{ctx['token']}")
    assert expired.status_code == 404
    assert "Acme" not in expired.text and "ann@acme.example" not in expired.text
    client.close()
    # Revoked token (fresh seed): generic invalid.
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges, "
            "unsubscribe_tokens, public_rate_limits RESTART IDENTITY CASCADE"
        ))
    fixed_clock.advance(-366 * 24 * 3600)
    ctx2 = _seed(g3_real_settings, monkeypatch, fixed_clock)
    with owner_engine.begin() as conn:
        conn.execute(text(
            "UPDATE unsubscribe_tokens SET revoked_at = now(), "
            "revoked_reason = 'test_revoked' WHERE tenant_id = :tid"
        ), {"tid": uuid.UUID(ctx2["tenant_id"])})
    client2 = _anon(ctx2["app"], "127.0.0.2")
    revoked = client2.get(f"/u/{ctx2['token']}")
    assert revoked.status_code == 404
    assert "Acme" not in revoked.text
    for bad in ("v1.not-a-token", "v1." + "a" * 300, "not-a-token", "v1.AAAA"):
        resp = client2.get(f"/u/{bad}")
        assert resp.status_code in (404, 414), bad
        assert "Acme" not in resp.text and "ann@acme.example" not in resp.text
    client2.close()


def test_can_spam_unsubscribe_token_is_non_expiring(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(client, "/policies", {
        "name": "CAN", "module_id": "can-spam",
        "config": {"postal_address": "1 Test Street",
                   "opt_out_line": "Reply STOP to opt out"},
    })
    list_resp = post_json(client, "/lists", {
        "name": "List", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "can@acme.example", "first_name": "Can", "company": "Acme",
    })
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "CAN", "list_id": list_resp.json()["id"],
        "subject": "News for {{first_name}}",
        "body": "Hello {{first_name}}, here is news about {{company}}.",
    })
    assert campaign.status_code == 201, campaign.text
    activated = post_json(client, f"/campaigns/{campaign.json()['id']}/activate")
    assert activated.status_code == 200, activated.text
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant_id)
        repo = tenant_repository(session, tenant_id, cipher=app.state.cipher)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign.json()["id"])
        ).limit(1))
        assert msg is not None
        contact_row = session.get(Contact, msg.contact_id)
        policy_row = session.get(CompliancePolicy, msg.policy_id)
        from larcombe_core.compliance.loader import get_loaded_module

        loaded = get_loaded_module(policy_row.module_id, version=policy_row.module_version)
        assert loaded is not None
        raw_url = issue_unsubscribe_token(
            repo, app.state.cipher, policy=policy_row, contact=contact_row,
            message_id=msg.id, metadata=loaded.metadata, message_kind="sequence",
            now=fixed_clock.now, settings=app.state.settings,
            base_url="http://localhost:8000",
        )
        repo.session.commit()
        token_raw = raw_url.rsplit("/u/", 1)[1]
        record = session.scalar(select(UnsubscribeToken).where(
            UnsubscribeToken.tenant_id == uuid.UUID(tenant_id)
        ))
        assert record is not None and record.expires_at is None
    fixed_clock.advance(10 * 366 * 24 * 3600)
    public = _anon(app, "127.0.0.3")
    page = public.get(f"/u/{token_raw}")
    assert page.status_code == 200, page.text
    posted = public.post(f"/u/{token_raw}")
    assert posted.status_code == 200
    public.close()


def test_rate_limit_before_lookup_get_and_post(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    settings = g3_real_settings.model_copy(update={"unsubscribe_rate_limit": 1})
    info = enrol(settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(client, "/policies", {
        "name": "POPIA", "module_id": "popia", "config": POPIA_CONFIG,
    })
    list_resp = post_json(client, "/lists", {
        "name": "List", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "rate@acme.example", "first_name": "Rate", "company": "Acme",
    })
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "Rate", "list_id": list_resp.json()["id"], **POPIA_TEMPLATE,
    })
    post_json(client, f"/campaigns/{campaign.json()['id']}/activate")
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant_id)
        repo = tenant_repository(session, tenant_id, cipher=app.state.cipher)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign.json()["id"])
        ).limit(1))
        contact_row = session.get(Contact, msg.contact_id)
        policy_row = session.get(CompliancePolicy, msg.policy_id)
        from larcombe_core.compliance.loader import get_loaded_module

        loaded = get_loaded_module(policy_row.module_id, version=policy_row.module_version)
        url = issue_unsubscribe_token(
            repo, app.state.cipher, policy=policy_row, contact=contact_row,
            message_id=msg.id, metadata=loaded.metadata, message_kind="follow_up",
            now=fixed_clock.now, settings=app.state.settings,
            base_url="http://localhost:8000",
        )
        repo.session.commit()
        token = url.rsplit("/u/", 1)[1]
    # GET: first request consumes the only slot; the second is 429 even for a
    # valid token, with Retry-After and no tenant data.
    get_client = _anon(app, "127.0.0.10")
    assert get_client.get(f"/u/{token}").status_code == 200
    limited = get_client.get(f"/u/{token}")
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) >= 1
    assert "Acme" not in limited.text and "rate@acme.example" not in limited.text
    get_client.close()
    # Fresh bucket for POST: first POST succeeds, second is 429.
    post_client = _anon(app, "127.0.0.11")
    first = post_client.post(f"/u/{token}")
    assert first.status_code == 200, first.text
    second = post_client.post(f"/u/{token}")
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1
    assert "Acme" not in second.text
    post_client.close()
    # A fresh bucket with an invalid token still gets generic 429 after the
    # first lookup attempt, proving the limiter runs before token lookup.
    before = _anon(app, "127.0.0.12")
    assert before.get("/u/v1.invalid").status_code == 404
    after = before.get(f"/u/{token}")
    assert after.status_code == 429 and "Acme" not in after.text
    before.close()


def test_direct_ledger_fallback_after_message_contact_and_policy_gone(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    with owner_engine.begin() as conn:
        conn.execute(text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                     {"tid": ctx["tenant_id"]})
        tid = uuid.UUID(ctx["tenant_id"])
        conn.execute(text("DELETE FROM messages WHERE tenant_id = :tid"), {"tid": tid})
        conn.execute(text("DELETE FROM list_memberships WHERE tenant_id = :tid"), {"tid": tid})
        conn.execute(text("DELETE FROM contacts WHERE tenant_id = :tid"), {"tid": tid})
        conn.execute(text(
            "UPDATE compliance_policies SET disabled_at = now(), "
            "module_version = '9.9.9' WHERE tenant_id = :tid"
        ), {"tid": tid})
    public = _anon(ctx["app"], "127.0.0.13")
    resp = public.post(f"/u/{ctx['token']}")
    assert resp.status_code == 200, resp.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        rows = session.scalars(select(LedgerNeverMail)).all()
        assert {r.recipient_scope for r in rows} == {"email", "company"}
        token = session.scalar(select(UnsubscribeToken))
        assert token is not None and token.applied_at is not None
        assert token.message_id is not None
    # Replay keeps rows idempotent even though the linked records are gone.
    assert public.post(f"/u/{ctx['token']}").status_code == 200
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert len(session.scalars(select(LedgerNeverMail)).all()) == 2
    public.close()


def test_suspended_tenant_unsubscribe_and_audit_has_no_pii(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    with owner_engine.begin() as conn:
        conn.execute(text(
            "UPDATE tenants SET status = 'suspended' WHERE id = :tid"
        ), {"tid": uuid.UUID(ctx["tenant_id"])})
    public = _anon(ctx["app"], "127.0.0.14")
    resp = public.post(f"/u/{ctx['token']}")
    assert resp.status_code == 200, resp.text
    public.close()
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        rows = session.scalars(select(LedgerNeverMail)).all()
        assert {r.recipient_scope for r in rows} == {"email", "company"}
        from larcombe_core.db.models import AuditLog

        audits = session.scalars(select(AuditLog)).all()
        applied = [a for a in audits if a.action == "unsubscribe.applied"]
        assert applied
        blob = json.dumps([a.after_json for a in audits], default=str)
        assert ctx["token"] not in blob
        assert "ann@acme.example" not in blob


def test_token_only_affects_own_tenant(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    first = _seed(g3_real_settings, monkeypatch, fixed_clock)
    second = _seed(g3_real_settings, monkeypatch, fixed_clock)
    assert first["tenant_id"] != second["tenant_id"]
    public = _anon(first["app"], "127.0.0.15")
    resp = public.post(f"/u/{first['token']}")
    assert resp.status_code == 200, resp.text
    public.close()
    with Session(owner_engine) as session:
        bind_tenant(session, first["tenant_id"])
        first_tid = uuid.UUID(first["tenant_id"])
        first_rows = session.scalars(select(LedgerNeverMail).where(
            LedgerNeverMail.tenant_id == first_tid
        )).all()
        assert len(first_rows) == 2
        assert {str(r.tenant_id) for r in first_rows} == {first["tenant_id"]}
        token = session.scalar(select(UnsubscribeToken).where(
            UnsubscribeToken.tenant_id == uuid.UUID(first["tenant_id"])
        ))
        assert token is not None and str(token.tenant_id) == first["tenant_id"]
    with Session(owner_engine) as session:
        bind_tenant(session, second["tenant_id"])
        assert session.scalars(select(LedgerNeverMail).where(
            LedgerNeverMail.tenant_id == uuid.UUID(second["tenant_id"])
        )).all() == []


def test_portal_activation_uses_configured_origin_for_unsubscribe_url(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(client, "/policies", {
        "name": "CAN", "module_id": "can-spam",
        "config": {"postal_address": "1 Test Street",
                   "opt_out_line": "Reply STOP to opt out"},
    })
    list_resp = post_json(client, "/lists", {
        "name": "Origin list", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "origin@acme.example", "first_name": "Origin", "company": "Acme",
    })
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "Origin campaign", "list_id": list_resp.json()["id"],
        "subject": "News for {{first_name}}",
        "body": "Hello {{first_name}}, news about {{company}}.",
    })
    assert campaign.status_code == 201, campaign.text
    activated = post_json(client, f"/campaigns/{campaign.json()['id']}/activate")
    assert activated.status_code == 200, activated.text
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant_id)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign.json()["id"])
        ).limit(1))
        assert msg is not None
        body = app.state.cipher.decrypt(
            msg.body_enc, tenant_id=tenant_id, table="messages",
            column="body_enc", row_id=msg.id,
        )
        subject = app.state.cipher.decrypt(
            msg.subject_enc, tenant_id=tenant_id, table="messages",
            column="subject_enc", row_id=msg.id,
        )
        match = re.search(r"https?://[^\s]+/u/(v1\.[A-Za-z0-9_-]+)", body)
        assert match is not None
        assert match.group(0).startswith("http://localhost:8000/u/")
        assert "https://localhost" not in body
        assert "/u/v1." not in subject
        token = match.group(1)
    public = _anon(app, "127.0.0.30")
    page = public.get(f"/u/{token}")
    assert page.status_code == 200, page.text
    assert "o***@acme.example" in page.text
    public.close()
    client.close()
    app.state.engine.dispose()


def test_deleted_message_only_still_records_permanent_rows(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    with owner_engine.begin() as conn:
        conn.execute(text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                     {"tid": ctx["tenant_id"]})
        conn.execute(text("DELETE FROM messages WHERE tenant_id = :tid"),
                     {"tid": uuid.UUID(ctx["tenant_id"])})
    public = _anon(ctx["app"], "127.0.0.31")
    resp = public.post(f"/u/{ctx['token']}")
    assert resp.status_code == 200, resp.text
    public.close()
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        rows = session.scalars(select(LedgerNeverMail).where(
            LedgerNeverMail.tenant_id == uuid.UUID(ctx["tenant_id"])
        )).all()
        assert {r.recipient_scope for r in rows} == {"email", "company"}
        assert all(r.message_id is None for r in rows)
        token = session.scalar(select(UnsubscribeToken))
        assert token is not None and token.applied_at is not None
        assert {r.evidence_ref for r in rows} == {
            f"unsubscribe:{token.token_hash[:8]}"
        }
    ctx["app"].state.engine.dispose()


def test_concurrent_unsubscribe_posts_both_200_without_duplicates(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    barrier = threading.Barrier(2)

    def post_once(_index: int):
        c = _anon(ctx["app"], "127.0.0.32")
        try:
            barrier.wait(timeout=10)
            response = c.post(f"/u/{ctx['token']}")
            return response.status_code, response.text
        finally:
            c.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(post_once, range(2)))
    assert [status for status, _text in results] == [200, 200], results
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        rows = session.scalars(select(LedgerNeverMail)).all()
        assert len(rows) == 2
        token = session.scalar(select(UnsubscribeToken))
        assert token is not None and token.applied_at is not None
    ctx["app"].state.engine.dispose()


def test_unsubscribe_branding_rejects_at_and_control_chars_422(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _seed(g3_real_settings, monkeypatch, fixed_clock)
    client = ctx["client"]
    fixed_clock.advance(601)
    step_up(client, ctx["secret"], fixed_clock)
    for payload in (
        {"display_name": "Acme @ HQ"},
        {"intro_text": "Contact us at a@b.example"},
        {"logo_url": "/logo@2x.png"},
        {"display_name": "Acme\nHQ"},
        {"intro_text": "Line1\nLine2"},
        {"logo_url": "/logo\n.png"},
    ):
        response = post_json(client, "/settings/unsubscribe", payload)
        assert response.status_code == 422, (payload, response.text)
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        from larcombe_core.db.models import Setting

        row = session.get(Setting, (uuid.UUID(ctx["tenant_id"]), "unsubscribe_page"))
        assert row is None
    client.close()
    ctx["app"].state.engine.dispose()
