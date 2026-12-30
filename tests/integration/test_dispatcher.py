"""G5 integration: migration 0003, approval, outbox/pacing, delivery and worker auth."""

from __future__ import annotations

import json
import uuid

import pytest
from fastapi.testclient import TestClient
from g3_helpers import enrol, post_form, post_json
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session

from larcombe_core.db.models import (
    AuditLog,
    ComplianceEvent,
    DeliveryEvent,
    Message,
)
from larcombe_core.db.models_g5 import WorkerIpAllowlist, WorkerToken
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g5.dispatch import dispatch_once
from larcombe_core.g5.tokens import hash_worker_token, new_worker_token, worker_token_secret

pytestmark = pytest.mark.gate_g5

CAN_CONFIG = {"postal_address": "1 Test Street", "opt_out_line": "Reply STOP to opt out"}
POPIA_CONFIG = {
    "legal_name": "Acme (Pty) Ltd", "postal_address": "1 Test Street",
    "opt_out_line": "Reply STOP to opt out",
}
POPIA_TEMPLATE = {
    "subject": "A question for {{company}}",
    "body": (
        "Hello {{first_name}},\n\n"
        "Acme (Pty) Ltd writes to ask whether you would be open to receiving information "
        "about the work we do. We are a small firm that helps local businesses with "
        "their records.\n\n"
        "If you are happy to hear more, please reply and let me know. If not, that is fine."
    ),
}
CAN_TEMPLATE = {
    "subject": "News for {{first_name}}",
    "body": "Hello {{first_name}},\n\nHere is news about {{company}} and our work.",
}


@pytest.fixture(autouse=True)
def _clean_g5_tables(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                "RESTART IDENTITY CASCADE"
            )
        )
    yield


def _add_allowlist(owner_engine, tenant_id, cidr="127.0.0.1/32"):
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=None)
        session.add(
            WorkerIpAllowlist(
                tenant_id=repo.tenant_id, cidr=cidr, note="test", created_by=None
            )
        )
        session.commit()


def _add_token(app, owner_engine, tenant_id, scopes=("outbox:read", "delivery:write")):
    raw = new_worker_token()
    secret = worker_token_secret(app.state.settings, app.state.cfg)
    token_hash = hash_worker_token(secret, raw)
    with Session(owner_engine) as session:
        row = WorkerToken(
            tenant_id=uuid.UUID(str(tenant_id)), name="Sender", token_hash=token_hash,
            token_hint=token_hash[:8], scopes=list(scopes), created_by=None,
        )
        session.add(row)
        session.commit()
        return raw, str(row.id)


def _worker_client(app):
    return TestClient(
        app, base_url="http://localhost:8000", client=("127.0.0.1", 50000),
        follow_redirects=False,
    )


def _auth(raw):
    return {"Authorization": f"Bearer {raw}"}


def _create_campaign_setup(client, monkeypatch, kind="can-spam"):
    config = POPIA_CONFIG if kind == "popia" else CAN_CONFIG
    template = POPIA_TEMPLATE if kind == "popia" else CAN_TEMPLATE
    policy = post_json(
        client, "/policies", {"name": f"{kind} policy", "module_id": kind, "config": config}
    )
    assert policy.status_code == 201, policy.text
    policy_id = policy.json()["id"]
    list_resp = post_json(client, "/lists", {"name": f"{kind} list", "policy_id": policy_id})
    assert list_resp.status_code == 201, list_resp.text
    list_id = list_resp.json()["id"]
    contact = post_json(
        client, "/contacts", {"email": "ann@acme.example", "first_name": "Ann", "company": "Acme"}
    )
    assert contact.status_code == 201, contact.text
    contact_id = contact.json()["id"]
    member = post_json(client, f"/lists/{list_id}/members", {"contact_id": contact_id})
    assert member.status_code == 200, member.text
    campaign = post_json(
        client, "/campaigns",
        {"name": f"{kind} campaign", "list_id": list_id, **template},
    )
    assert campaign.status_code == 201, campaign.text
    return policy_id, list_id, contact_id, campaign.json()["id"]


def _messages_for(owner_engine, tenant_id, campaign_id):
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return list(
            session.scalars(
                select(Message).where(Message.campaign_id == uuid.UUID(campaign_id))
                .order_by(Message.scheduled_at, Message.id)
            ).all()
        )


def _set_scheduled(owner_engine, tenant_id, message_id, when):
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(Message, uuid.UUID(message_id))
        row.scheduled_at = when
        session.commit()


def test_migration_0003_tables_columns_indexes_and_grants(owner_engine) -> None:
    inspector = inspect(owner_engine)
    assert "worker_tokens" in inspector.get_table_names()
    assert "worker_ip_allowlist" in inspector.get_table_names()
    message_cols = {col["name"] for col in inspector.get_columns("messages")}
    assert {"approved_by", "approved_at", "attempt_count"} <= message_cols
    token_cols = {col["name"] for col in inspector.get_columns("worker_tokens")}
    assert {"token_hash", "token_hint", "scopes", "rotated_from", "rate_window_count"} <= token_cols
    with owner_engine.connect() as conn:
        rls = conn.execute(
            text(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relname = 'worker_ip_allowlist'"
            )
        ).one()
        assert tuple(rls) == (True, True)
        grants = conn.execute(
            text(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE table_name = 'worker_tokens' AND grantee = 'larcombe_app'"
            )
        ).scalars().all()
        assert "DELETE" not in grants and {"SELECT", "INSERT", "UPDATE"} <= set(grants)
        grants_ip = conn.execute(
            text(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE table_name = 'worker_ip_allowlist' AND grantee = 'larcombe_app'"
            )
        ).scalars().all()
        assert "UPDATE" not in grants_ip and "DELETE" in grants_ip


def test_can_spam_campaign_approve_lease_delivery_full_flow(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy_id, list_id, contact_id, campaign_id = _create_campaign_setup(
        client, monkeypatch, "can-spam"
    )
    # Activation materializes drafts and never auto-approves (R8).
    activated = post_json(client, f"/campaigns/{campaign_id}/activate")
    assert activated.status_code == 200, activated.text
    assert activated.json()["materialized"] == 1
    messages = _messages_for(owner_engine, tenant_id, campaign_id)
    assert len(messages) == 1 and messages[0].state == "draft"
    message_id = str(messages[0].id)
    assert messages[0].approved_by is None and messages[0].attempt_count == 0

    approved = post_json(
        client, f"/campaigns/{campaign_id}/approve", {"message_ids": [message_id]}
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["approved"] == 1
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(Message, uuid.UUID(message_id))
        assert row.state == "approved" and str(row.approved_by) == info["user_id"]
        assert row.attempt_count == 0 and row.approved_at is not None
        # Ciphertext at rest before any send.
        assert b"Ann" not in bytes(row.subject_enc) and b"Test Street" not in bytes(row.body_enc)

    _add_allowlist(owner_engine, tenant_id)
    raw, _token_id = _add_token(app, owner_engine, tenant_id)
    worker = _worker_client(app)
    lease = worker.get("/api/v1/outbox/next", headers=_auth(raw))
    assert lease.status_code == 200, lease.text
    payload = lease.json()
    assert payload["id"] == message_id and payload["to"] == "ann@acme.example"
    assert payload["subject"] == "News for Ann"
    assert "Hello Ann" in payload["body"] and "Reply STOP to opt out" in payload["body"]
    assert "1 Test Street" in payload["body"] and payload["body"] == payload["letter_body"]
    assert payload["headers"] == {"X-Msg-Ref": message_id}
    assert payload["attempt"] == 1 and payload["idempotency_key"].startswith("lease:")
    assert payload["next_available_at"] and payload["lease_expires_at"]
    assert lease.headers["cache-control"] == "no-store"
    lease_key = payload["idempotency_key"]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(Message, uuid.UUID(message_id))
        assert row.state == "dispatched" and row.attempt_count == 1
        assert row.idempotency_key == lease_key
        assert b"Hello Ann" not in bytes(row.body_enc)  # still ciphertext at rest
    delivery = worker.post(
        "/api/v1/delivery",
        json={
            "message_id": message_id, "status": "sent", "provider_message_id": "<m1@acme>",
            "idempotency_key": lease_key,
        },
        headers=_auth(raw),
    )
    assert delivery.status_code == 200, delivery.text
    assert delivery.json()["state"] == "sent" and delivery.json()["attempts"] == 1
    assert delivery.json()["idempotent"] is False
    replay = worker.post(
        "/api/v1/delivery",
        json={
            "message_id": message_id, "status": "sent", "provider_message_id": "<m1@acme>",
            "idempotency_key": lease_key,
        },
        headers=_auth(raw),
    )
    assert replay.status_code == 200 and replay.json()["idempotent"] is True
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(Message, uuid.UUID(message_id))
        assert row.state == "sent" and row.sent_at is not None
        events = session.scalars(
            select(DeliveryEvent).where(DeliveryEvent.message_id == row.id)
        ).all()
        assert len(events) == 1 and events[0].status == "sent"
        audits = session.scalars(select(AuditLog.action)).all()
        assert {"message.approved", "message.dispatched", "message.sent"} <= set(audits)
        compliance = session.scalars(
            select(ComplianceEvent.event_type).where(ComplianceEvent.message_id == row.id)
        ).all()
        assert any(ev.startswith("event.message_sent") for ev in compliance)
        # No plaintext email/subject/body or raw token in audit snapshots.
        for audit in session.scalars(select(AuditLog)).all():
            dumped = json.dumps([audit.before_json, audit.after_json])
            assert "ann@acme.example" not in dumped and "Hello Ann" not in dumped
            assert raw not in dumped and "1 Test Street" not in dumped
    worker.close()
    client.close()
    app.state.engine.dispose()


def test_popia_campaign_approval_claim_hold_and_second_message_blocked(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    _policy, list_id, contact_id, campaign_id = _create_campaign_setup(
        client, monkeypatch, "popia"
    )
    # Second contact in the same company is materialized too.
    second = post_json(
        client, "/contacts", {"email": "bob@acme.example", "first_name": "Bob"}
    )
    assert second.status_code == 201
    assert post_json(
        client, f"/lists/{list_id}/members", {"contact_id": second.json()["id"]}
    ).status_code == 200
    assert post_json(client, f"/campaigns/{campaign_id}/activate").status_code == 200
    messages = _messages_for(owner_engine, tenant_id, campaign_id)
    assert len(messages) == 2
    ids = [str(m.id) for m in messages]
    batch = post_json(
        client, f"/campaigns/{campaign_id}/approve", {"message_ids": ids}
    )
    assert batch.status_code == 200, batch.text
    result = batch.json()
    assert result["approved"] == 1 and result["refused"] + result["held"] == 1
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        from larcombe_core.db.models import LedgerOneShot
        claims = session.scalars(select(LedgerOneShot)).all()
        assert len(claims) == 1 and claims[0].state == "claimed"
        states = sorted(m.state for m in session.scalars(select(Message)).all())
        assert states.count("approved") == 1
    # The held second message is never leased; the approved one is.
    _add_allowlist(owner_engine, tenant_id)
    raw, _tid = _add_token(app, owner_engine, tenant_id)
    worker = _worker_client(app)
    lease = worker.get("/api/v1/outbox/next", headers=_auth(raw))
    assert lease.status_code == 200, lease.text
    payload = lease.json()
    assert payload["id"] in ids
    sent = worker.post(
        "/api/v1/delivery",
        json={
            "message_id": payload["id"], "status": "sent",
            "idempotency_key": payload["idempotency_key"],
        },
        headers=_auth(raw),
    )
    assert sent.status_code == 200, sent.text
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        from larcombe_core.db.models import LedgerSendHold
        claim = session.scalars(select(LedgerOneShot)).one()
        assert claim.state == "consumed" and claim.consumed_outcome == "provider_accepted"
        holds = session.scalars(select(LedgerSendHold)).all()
        assert len(holds) == 1 and holds[0].state == "held"
        assert holds[0].email_hash == cipher.email_hash(payload["to"])
    worker.close()
    client.close()
    app.state.engine.dispose()


def test_guard_failure_holds_without_claim_and_batch_selection(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    policy = post_json(
        client, "/policies", {"name": "POPIA", "module_id": "popia", "config": POPIA_CONFIG}
    )
    policy_id = policy.json()["id"]
    list_resp = post_json(client, "/lists", {"name": "L", "policy_id": policy_id})
    list_id = list_resp.json()["id"]
    contact = post_json(client, "/contacts", {"email": "guard@acme.example", "first_name": "G"})
    post_json(client, f"/lists/{list_id}/members", {"contact_id": contact.json()["id"]})
    bad = post_json(
        client, "/campaigns",
        {"name": "Bad copy", "list_id": list_id, "subject": "Special offer",
         "body": "Buy now at https://example.test/offer for $99 discount."},
    )
    assert bad.status_code == 201, bad.text
    campaign_id = bad.json()["id"]
    post_json(client, f"/campaigns/{campaign_id}/activate")
    mid = str(_messages_for(owner_engine, tenant_id, campaign_id)[0].id)
    refused = post_json(client, f"/messages/{mid}/approve")
    assert refused.status_code == 409, refused.text
    assert refused.json()["approved"] is False and refused.json()["state"] == "held"
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        from larcombe_core.db.models import LedgerOneShot
        row = session.get(Message, uuid.UUID(mid))
        assert row.state == "held"
        assert session.scalars(select(LedgerOneShot)).all() == []
        assert "message.approval_refused" in set(session.scalars(select(AuditLog.action)).all())
    # Viewer cannot approve; missing step-up and CSRF are refused.
    with Session(owner_engine) as session:
        from larcombe_core.db.models import Membership
        mrow = session.scalar(
            select(Membership).where(Membership.user_id == uuid.UUID(info["user_id"]))
        )
        original_role = mrow.role
        mrow.role = "viewer"
        session.commit()
    denied = post_json(client, f"/messages/{mid}/approve")
    assert denied.status_code == 403 and denied.json()["error"] == "forbidden"
    with Session(owner_engine) as session:
        mrow = session.scalar(
            select(Membership).where(Membership.user_id == uuid.UUID(info["user_id"]))
        )
        mrow.role = original_role
        session.commit()
    fixed_clock.advance(601)
    step = post_json(client, f"/messages/{mid}/approve")
    assert step.status_code == 403 and step.json()["error"] == "step_up_required"
    client.close()
    info["app"].state.engine.dispose()


def test_worker_auth_matrix_ratelimit_and_whoami(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    worker = _worker_client(app)
    # Missing/invalid token -> 401 generic, no-store; whoami not IP-gated.
    assert worker.get("/api/v1/outbox/next").status_code == 401
    assert worker.get("/api/v1/outbox/next", headers=_auth("lcw_bogus")).status_code == 401
    raw, _tid = _add_token(app, owner_engine, tenant_id)
    who = worker.post("/api/v1/whoami", headers=_auth(raw))
    assert who.status_code == 200, who.text
    body = who.json()
    assert body["tenant_id"] == tenant_id and body["allowed"] is False
    assert body["allowlist_count"] == 0 and body["client_ip"] == "127.0.0.1"
    assert body["rate_limit_per_minute"] == 60
    assert "ann@acme.example" not in who.text
    assert who.headers["cache-control"] == "no-store" and "set-cookie" not in who.headers
    # Empty allowlist blocks outbox, but whoami still works.
    assert worker.get("/api/v1/outbox/next", headers=_auth(raw)).status_code == 403
    _add_allowlist(owner_engine, tenant_id)
    assert worker.get("/api/v1/outbox/next", headers=_auth(raw)).status_code == 204
    assert worker.post("/api/v1/whoami", headers=_auth(raw)).json()["allowed"] is True
    # Portal session cookie cannot authenticate the worker API; token cannot read portal.
    cookie_headers = {"Cookie": client.cookies.get("larcombe_session", "")}
    assert worker.get("/api/v1/outbox/next", headers=cookie_headers).status_code == 401
    anon = _worker_client(app)
    portal = anon.get("/campaigns", headers=_auth(raw))
    assert portal.status_code in (302, 303, 401)
    anon.close()
    # Insufficient scope.
    narrow, _ = _add_token(app, owner_engine, tenant_id, scopes=("replies:write",))
    scope = worker.get("/api/v1/outbox/next", headers=_auth(narrow))
    assert scope.status_code == 403 and scope.json()["error"] == "insufficient_scope"
    # JSON-only and size caps and error envelope.
    non_json = worker.post(
        "/api/v1/delivery", data="x",
        headers={**_auth(raw), "Content-Type": "text/plain"},
    )
    assert non_json.status_code == 415 and non_json.json()["error"] == "json_required"
    oversized = worker.post(
        "/api/v1/delivery", content=b"{" + b" " * (64 * 1024 + 10) + b"}",
        headers={**_auth(raw), "Content-Type": "application/json"},
    )
    assert oversized.status_code == 413
    malformed = worker.post(
        "/api/v1/delivery", content=b"{bad",
        headers={**_auth(raw), "Content-Type": "application/json"},
    )
    assert malformed.status_code == 400
    cross = worker.post(
        "/api/v1/delivery",
        json={"message_id": str(uuid.uuid4()), "status": "sent", "idempotency_key": "lease:x"},
        headers=_auth(raw),
    )
    assert cross.status_code == 404
    # Rate limit (truncate count in a fresh app with limit 2 via Settings copy).
    limited_settings = g2_settings.model_copy(update={"worker_rate_limit_per_minute": 2})
    from larcombe_core.app import create_app
    limited_app = create_app(limited_settings)
    limited_worker = _worker_client(limited_app)
    limited_raw, _ = _add_token(limited_app, owner_engine, tenant_id)
    assert limited_worker.post(
        "/api/v1/whoami", headers=_auth(limited_raw)
    ).status_code == 200
    assert limited_worker.post(
        "/api/v1/whoami", headers=_auth(limited_raw)
    ).status_code == 200
    over = limited_worker.post("/api/v1/whoami", headers=_auth(limited_raw))
    assert over.status_code == 429 and over.json()["error"] == "rate_limited"
    assert "retry-after" in over.headers
    limited_worker.close()
    limited_app.state.engine.dispose()
    worker.close()
    client.close()
    app.state.engine.dispose()


def test_ambiguous_late_sent_retry_exhaustion_and_reaper(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(
        client, "/policies", {"name": "CAN", "module_id": "can-spam", "config": CAN_CONFIG}
    )
    list_resp = post_json(client, "/lists", {"name": "L", "policy_id": policy.json()["id"]})
    list_id = list_resp.json()["id"]
    for i in range(4):
        c = post_json(
            client, "/contacts",
            {"email": f"p{i}@acme.example", "first_name": f"P{i}"},
        )
        post_json(client, f"/lists/{list_id}/members", {"contact_id": c.json()["id"]})
    campaign = post_json(
        client, "/campaigns",
        {"name": "Retry", "list_id": list_id, **CAN_TEMPLATE},
    )
    campaign_id = campaign.json()["id"]
    post_json(client, f"/campaigns/{campaign_id}/activate")
    messages = _messages_for(owner_engine, tenant_id, campaign_id)
    ids = [str(m.id) for m in messages]
    approved = post_json(
        client, f"/campaigns/{campaign_id}/approve", {"message_ids": ids}
    )
    assert approved.json()["approved"] == 4, approved.text
    from datetime import timedelta
    future = fixed_clock.now + timedelta(seconds=5_000_000)
    for later_id in ids[1:]:
        _set_scheduled(owner_engine, tenant_id, later_id, future)
    _add_allowlist(owner_engine, tenant_id)
    raw, _tid = _add_token(app, owner_engine, tenant_id)
    worker = _worker_client(app)

    def lease():
        r = worker.get("/api/v1/outbox/next", headers=_auth(raw))
        assert r.status_code == 200, r.status_code
        return r.json()

    def report(payload, *, status, definitive=None, key=None):
        body = {
            "message_id": payload["id"], "status": status,
            "idempotency_key": key or payload["idempotency_key"],
        }
        if definitive is not None:
            body["definitive"] = definitive
        return worker.post("/api/v1/delivery", json=body, headers=_auth(raw))

    # (a) Definitive failures retry with backoff until attempts exhausted.
    first = lease()
    r = report(first, status="failed", definitive=True)
    assert r.status_code == 200 and r.json()["state"] == "approved"
    assert r.json()["attempts"] == 1
    fixed_clock.advance(300)
    second = lease()
    assert second["id"] == first["id"] and second["attempt"] == 2
    r2 = report(second, status="failed", definitive=True)
    assert r2.json()["state"] == "approved" and r2.json()["attempts"] == 2
    fixed_clock.advance(600)
    third = lease()
    assert third["id"] == first["id"] and third["attempt"] == 3
    r3 = report(third, status="failed", definitive=True)
    assert r3.json()["state"] == "failed" and r3.json()["attempts"] == 3

    # (b) Ambiguous outcome -> possibly_sent, never retried; late sent confirms it.
    fixed_clock.advance(3600)
    _set_scheduled(owner_engine, tenant_id, ids[1], fixed_clock.now)
    amb = lease()
    assert amb["id"] == ids[1]
    out = report(amb, status="failed", definitive=False)
    assert out.status_code == 200 and out.json()["state"] == "possibly_sent"
    fixed_clock.advance(100000)
    # The ambiguous report already recorded this attempt's key; a contradictory
    # late sent with the same key is refused and the message stays possibly_sent.
    late = report(amb, status="sent", key=amb["idempotency_key"])
    assert late.status_code == 409 and late.json()["error"] == "idempotency_conflict"
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.get(Message, uuid.UUID(amb["id"])).state == "possibly_sent"

    # (c) Lease expiry reaper -> possibly_sent; never re-leased; late sent accepted.
    fixed_clock.advance(3600)
    _set_scheduled(owner_engine, tenant_id, ids[2], fixed_clock.now)
    exp = lease()
    assert exp["id"] == ids[2]
    exp_id = exp["id"]
    fixed_clock.advance(g2_settings.lease_seconds + 1)
    counts = dispatch_once(owner_engine, g2_settings, app.state.cipher, fixed_clock.now)
    assert counts["reaped"] >= 1
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(Message, uuid.UUID(exp_id))
        assert row.state == "possibly_sent" and row.error == "lease_expired"
        assert "message.possibly_sent" in set(session.scalars(select(AuditLog.action)).all())
    after_reap = worker.get("/api/v1/outbox/next", headers=_auth(raw))
    assert after_reap.status_code == 204 or after_reap.json()["id"] != exp_id
    late_sent = report(exp, status="sent")
    assert late_sent.status_code == 200 and late_sent.json()["state"] == "sent"

    assert worker.get("/api/v1/outbox/next", headers=_auth(raw)).status_code == 204
    worker.close()
    client.close()
    app.state.engine.dispose()


def test_token_allowlist_pacing_portal_and_audit(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    created = post_json(
        client, "/settings/workers/tokens",
        {"name": "Sender A", "scopes": ["outbox:read", "delivery:write"]},
    )
    assert created.status_code == 201, created.text
    raw = created.json()["token"]
    assert raw.startswith("lcw_") and len(created.json()["token_hint"]) == 8
    token_id = created.json()["id"]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        hash_rows = session.scalars(select(WorkerToken.token_hash)).all()
        assert len(hash_rows) == 1 and hash_rows[0] != raw
        assert raw not in json.dumps(
            [row.after_json for row in session.scalars(select(AuditLog)).all()]
        )
    rotated = post_json(client, f"/settings/workers/tokens/{token_id}/rotate")
    assert rotated.status_code == 201 and rotated.json()["token"] != raw
    new_id = rotated.json()["id"]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        old = session.get(WorkerToken, uuid.UUID(token_id))
        assert old.revoked_at is not None and old.revoked_reason == "rotated"
        new = session.get(WorkerToken, uuid.UUID(new_id))
        assert new.rotated_from == old.id
    revoke = post_json(client, f"/settings/workers/tokens/{new_id}/revoke")
    assert revoke.status_code == 200
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.get(WorkerToken, uuid.UUID(new_id)).revoked_at is not None
    added = post_json(
        client, "/settings/workers/allowlist",
        {"cidr": "127.0.0.1", "note": "ops@example.test"},
    )
    assert added.status_code == 201, added.text
    entry_id = added.json()["id"]
    assert added.json()["cidr"] == "127.0.0.1/32"
    bad_cidr = post_json(client, "/settings/workers/allowlist", {"cidr": "not-a-cidr"})
    assert bad_cidr.status_code == 422
    bad_note = post_json(
        client, "/settings/workers/allowlist",
        {"cidr": "10.0.0.0/8", "note": "bad\nnote"},
    )
    assert bad_note.status_code == 422
    removed = post_json(client, f"/settings/workers/allowlist/{entry_id}/remove")
    assert removed.status_code == 200
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        added_audit = session.scalar(
            select(AuditLog).where(
                AuditLog.tenant_id == tenant_id,
                AuditLog.action == "worker_allowlist.added",
            )
        )
        assert added_audit is not None
        assert "@" not in json.dumps(added_audit.after_json)
        assert "note" not in added_audit.after_json
    pacing = post_json(
        client, "/settings/guardrails",
        {"per_hour": 50, "daily_cap": 25, "timezone": "Africa/Johannesburg"},
    )
    assert pacing.status_code == 200, pacing.text
    with Session(owner_engine) as session:
        from larcombe_core.db.models import Setting
        bind_tenant(session, tenant_id)
        setting = session.scalar(
            select(Setting).where(Setting.tenant_id == tenant_id, Setting.key == "pacing")
        )
        assert setting.value_json == {
            "per_hour": 50, "daily_cap": 25, "timezone": "Africa/Johannesburg"
        }
        actions = set(session.scalars(select(AuditLog.action)).all())
        assert {
            "worker_token.created", "worker_token.rotated", "worker_token.revoked",
            "worker_allowlist.added", "worker_allowlist.removed", "pacing.updated",
        } <= actions
    # Viewer read-only for mutations.
    with Session(owner_engine) as session:
        from larcombe_core.db.models import Membership
        mrow = session.scalar(
            select(Membership).where(Membership.user_id == uuid.UUID(info["user_id"]))
        )
        mrow.role = "viewer"
        session.commit()
    viewer = post_json(
        client, "/settings/guardrails",
        {"per_hour": 20, "daily_cap": 10, "timezone": "UTC"},
    )
    assert viewer.status_code == 403 and viewer.json()["error"] == "forbidden"
    client.close()
    app.state.engine.dispose()


def test_dispatch_gate_pacing_lease_and_daily_cap(
    owner_engine, cipher, make_tenant, fixed_clock
) -> None:
    from datetime import timedelta

    from larcombe_core.g5.pacing import PacingConfig, dispatch_gate

    tenant_id = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        policy = repo.add_policy(
            name="CAN", module_id="can-spam", module_version="0.1.0",
            strictness=10, sticky_mark=None, config=CAN_CONFIG,
        )
        list_row = repo.add_list("L", policy_id=policy.id)
        contact = repo.add_contact(email="a@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = repo.add_campaign(
            list_id=list_row.id, policy_id=policy.id, name="C", message_kind="sequence"
        )
        message = repo.add_message(
            campaign_id=campaign.id, contact_id=contact.id, policy_id=policy.id,
            message_kind="sequence", subject="s", body="b",
        )
        session.commit()
        mid = message.id
        now = fixed_clock.now
        cfg = PacingConfig(per_hour=100, daily_cap=200, timezone="UTC")
        assert dispatch_gate(repo, now, cfg).allowed is True
        repo.update(
            Message, mid, state="dispatched", dispatched_at=now,
            lease_expires_at=now + timedelta(seconds=120),
        )
        session.commit()
        blocked = dispatch_gate(repo, now, cfg)
        assert blocked.allowed is False and blocked.reason == "lease_active"
        assert blocked.retry_after == 120
        repo.update(Message, mid, state="sent", lease_expires_at=None)
        session.commit()
        for per_hour, spacing in ((100, 36), (50, 72), (20, 180)):
            gate = dispatch_gate(
                repo, now + timedelta(seconds=spacing - 1),
                PacingConfig(per_hour=per_hour, daily_cap=200, timezone="UTC"),
            )
            assert gate.allowed is False and gate.reason == "pacing"
            assert gate.retry_after == 1
            assert dispatch_gate(
                repo, now + timedelta(seconds=spacing),
                PacingConfig(per_hour=per_hour, daily_cap=200, timezone="UTC"),
            ).allowed is True
        # Daily cap uses tenant-local calendar day; same tenant-local day blocks.
        repo.update(Message, mid, dispatched_at=now)
        session.commit()
        cap_cfg = PacingConfig(per_hour=100, daily_cap=1, timezone="UTC")
        cap = dispatch_gate(repo, now + timedelta(seconds=100), cap_cfg)
        assert cap.allowed is False and cap.reason == "daily_cap"
        # Next UTC day resets the cap.
        next_day = now + timedelta(days=1)
        assert dispatch_gate(repo, next_day, cap_cfg).allowed is True
        # 23:00 UTC is already the next local day in Africa/Johannesburg (UTC+2).
        from datetime import UTC, datetime

        late = datetime(2026, 12, 29, 23, 0, tzinfo=UTC)
        repo.update(Message, mid, dispatched_at=late)
        session.commit()
        jhb = PacingConfig(per_hour=100, daily_cap=1, timezone="Africa/Johannesburg")
        utc = PacingConfig(per_hour=100, daily_cap=1, timezone="UTC")
        check_at = datetime(2026, 12, 30, 0, 30, tzinfo=UTC)
        assert dispatch_gate(repo, check_at, jhb).reason == "daily_cap"
        assert dispatch_gate(repo, check_at, utc).allowed is True


def test_real_template_campaign_create_detail_preview_and_workers(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, app = info["client"], info["app"]
    policy = post_json(
        client, "/policies", {"name": "CAN", "module_id": "can-spam", "config": CAN_CONFIG}
    )
    list_resp = post_json(
        client, "/lists", {"name": "HTML list", "policy_id": policy.json()["id"]}
    )
    list_id = list_resp.json()["id"]
    contact = post_json(
        client, "/contacts", {"email": "html@acme.example", "first_name": "Html"}
    )
    post_json(client, f"/lists/{list_id}/members", {"contact_id": contact.json()["id"]})
    curly = post_json(
        client, "/contacts", {"email": "curly@acme.example", "first_name": "{{x}}"}
    )
    assert curly.status_code == 201, curly.text
    post_json(client, f"/lists/{list_id}/members", {"contact_id": curly.json()["id"]})
    assert client.get("/campaigns").status_code == 200
    new_page = client.get("/campaigns/new")
    assert new_page.status_code == 200 and list_id in new_page.text
    created = post_form(
        client, "/campaigns",
        {
            "name": "HTML campaign", "list_id": list_id,
            "subject": "Hello {{first_name}}", "body": "News for {{company}}.",
            "next": "/campaigns/new",
        },
    )
    assert created.status_code == 303, created.text
    campaign_url = created.headers["location"]
    campaign_id = campaign_url.split("?", 1)[0].rstrip("/").split("/")[-1]
    detail = client.get(campaign_url)
    assert detail.status_code == 200, detail.text
    assert "HTML campaign" in detail.text
    assert "The list's current policy differs from this campaign's policy." not in detail.text
    preview = client.get(f"/campaigns/{campaign_id}/preview")
    assert preview.status_code == 200, preview.text
    assert "Hello Html" in preview.text and "Reply STOP to opt out" in preview.text
    # A contact name containing literal braces must not break activation/rendering.
    activated = post_json(client, f"/campaigns/{campaign_id}/activate")
    assert activated.status_code == 200, activated.text
    assert activated.json()["materialized"] == 2
    assert client.get(campaign_url).status_code == 200
    # Campaign index must render with materialized messages for owner and viewer,
    # including per-state counts.
    index_owner = client.get("/campaigns")
    assert index_owner.status_code == 200, index_owner.text
    assert "HTML campaign" in index_owner.text and "Draft" in index_owner.text
    with Session(owner_engine) as session:
        from larcombe_core.db.models import Membership
        mrow = session.scalar(
            select(Membership).where(Membership.user_id == uuid.UUID(info["user_id"]))
        )
        original_role = mrow.role
        mrow.role = "viewer"
        session.commit()
    index_viewer = client.get("/campaigns")
    assert index_viewer.status_code == 200, index_viewer.text
    assert "HTML campaign" in index_viewer.text and "Draft" in index_viewer.text
    with Session(owner_engine) as session:
        mrow = session.scalar(
            select(Membership).where(Membership.user_id == uuid.UUID(info["user_id"]))
        )
        mrow.role = original_role
        session.commit()
    assert client.get(f"/messages/{uuid.uuid4()}").status_code == 404
    assert client.get("/review").status_code == 200
    workers = client.get("/settings/workers")
    assert workers.status_code == 200
    guardrails = client.get("/settings/guardrails")
    assert guardrails.status_code == 200
    # A later list policy change is surfaced as a warning while the campaign keeps
    # its pinned policy.
    popia = post_json(
        client, "/policies", {"name": "POPIA", "module_id": "popia", "config": POPIA_CONFIG}
    )
    assert popia.status_code == 201, popia.text
    changed = post_json(
        client, f"/lists/{list_id}/policy", {"policy_id": popia.json()["id"]}
    )
    assert changed.status_code == 200, changed.text
    warned = client.get(campaign_url)
    assert warned.status_code == 200
    assert "The list's current policy differs from this campaign's policy." in warned.text
    client.close()
    app.state.engine.dispose()


def test_concurrent_outbox_next_returns_one_lease(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    _policy, _list_id, _contact_id, campaign_id = _create_campaign_setup(
        client, monkeypatch, "can-spam"
    )
    assert post_json(client, f"/campaigns/{campaign_id}/activate").status_code == 200
    mid = str(_messages_for(owner_engine, tenant_id, campaign_id)[0].id)
    assert post_json(
        client, f"/campaigns/{campaign_id}/approve", {"message_ids": [mid]}
    ).json()["approved"] == 1
    _add_allowlist(owner_engine, tenant_id)
    raw, _tid = _add_token(app, owner_engine, tenant_id)
    barrier = threading.Barrier(2)

    def fetch():
        worker = _worker_client(app)
        try:
            barrier.wait(timeout=10)
            return worker.get("/api/v1/outbox/next", headers=_auth(raw))
        finally:
            worker.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: fetch(), range(2)))
    codes = sorted(r.status_code for r in responses)
    assert codes == [200, 204], [r.text for r in responses]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(Message, uuid.UUID(mid))
        assert row.state == "dispatched" and row.attempt_count == 1
        assert row.idempotency_key.startswith("lease:")
        assert len(session.scalars(select(DeliveryEvent)).all()) == 0
    client.close()
    app.state.engine.dispose()


def test_activation_race_materializes_once_and_second_is_invalid_state(
    owner_engine, cipher, make_tenant, fixed_clock
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from larcombe_core.db.models import Campaign, Tenant
    from larcombe_core.g5.campaigns import G5Error, activate_campaign

    tenant_id = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        policy = repo.add_policy(
            name="CAN", module_id="can-spam", module_version="0.1.0",
            module_contract_version="1", strictness=10, sticky_mark=None,
            config=CAN_CONFIG,
        )
        list_row = repo.add_list("Race list", policy_id=policy.id)
        contact = repo.add_contact(email="race-activate@acme.example", first_name="Race")
        repo.add_list_member(list_row.id, contact.id)
        campaign = repo.add_campaign(
            list_id=list_row.id, policy_id=policy.id, name="Race",
            message_kind="sequence", template_json=CAN_TEMPLATE,
        )
        session.commit()
        campaign_id = campaign.id
    barrier = threading.Barrier(2)

    def activate(_index):
        session = Session(owner_engine)
        try:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            tenant = session.get(Tenant, tenant_id)
            campaign = repo.get(Campaign, campaign_id)
            barrier.wait(timeout=10)
            try:
                return ("ok", activate_campaign(
                    repo, cipher, tenant=tenant, campaign=campaign,
                    now=fixed_clock.now, actor_id=None,
                ))
            except G5Error as exc:
                return ("error", exc.status_code, exc.code)
        finally:
            session.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(activate, range(2)))
    ok = [o for o in outcomes if o[0] == "ok"]
    errors = [o for o in outcomes if o[0] == "error"]
    assert len(ok) == 1 and ok[0][1]["materialized"] == 1
    assert len(errors) == 1 and errors[0][1:] == (409, "invalid_state")
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        rows = session.scalars(
            select(Message).where(Message.campaign_id == campaign_id)
        ).all()
        assert len(rows) == 1 and rows[0].state == "draft"


def test_delivery_replay_healing_and_old_evidence_does_not_release_new_claim(
    owner_engine, cipher, make_tenant, fixed_clock, g2_settings
) -> None:
    from larcombe_core.compliance.engine import ComplianceEngine
    from larcombe_core.g5.delivery import handle_delivery

    tenant_id = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        policy = repo.add_policy(
            name="POPIA", module_id="popia", module_version="0.1.0",
            module_contract_version="1", strictness=50, sticky_mark="popia",
            config=POPIA_CONFIG,
        )
        list_row = repo.add_list("Replay list", policy_id=policy.id)
        campaign = repo.add_campaign(
            list_id=list_row.id, policy_id=policy.id, name="Replay",
            message_kind="consent_request", template_json=POPIA_TEMPLATE,
        )

        def scenario(email: str, *, state: str, current_key: str, event_key: str):
            contact = repo.add_contact(email=email, first_name="Replay")
            repo.add_list_member(list_row.id, contact.id)
            message = repo.add_message(
                campaign_id=campaign.id, contact_id=contact.id, policy_id=policy.id,
                message_kind="consent_request", subject="s", body="b",
            )
            session.flush()
            claim_id = repo.claim_one_shot(
                message_id=message.id, email=email, channel="email",
                policy_id=policy.id, sending_domain="acme.example",
            )
            assert claim_id is not None
            repo.update(
                Message, message.id, state=state, idempotency_key=current_key
            )
            repo.add_delivery_event(
                message_id=message.id, status="failed", definitive=True,
                idempotency_key=event_key,
            )
            session.commit()
            return message.id

        possibly_id = scenario(
            "ok-possible@one.example", state="possibly_sent",
            current_key="lease:possible", event_key="lease:possible",
        )
        failed_id = scenario(
            "ok-failed@two.example", state="failed",
            current_key="lease:failed", event_key="lease:failed",
        )
        approved_id = scenario(
            "old-evidence@three.example", state="approved",
            current_key="lease:new-retry", event_key="lease:old-attempt",
        )
        engine = ComplianceEngine(repo, cipher)
        for mid, key in (
            (possibly_id, "lease:possible"),
            (failed_id, "lease:failed"),
            (approved_id, "lease:old-attempt"),
        ):
            result = handle_delivery(
                repo, engine,
                payload={
                    "message_id": str(mid), "status": "failed", "definitive": True,
                    "idempotency_key": key,
                },
                settings=g2_settings, now=fixed_clock.now, worker_token_id=None,
                actor_id=None,
            )
            assert result["idempotent"] is True
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            from larcombe_core.db.models import LedgerOneShot
            states = {
                row.message_id: row.state
                for row in check.scalars(select(LedgerOneShot)).all()
            }
            assert states[possibly_id] == "released"  # repaired on replay
            assert states[failed_id] == "released"  # repaired on replay
            assert states[approved_id] == "claimed"  # old evidence ignored while approved


def test_cli_dispatch_refuses_owner_role(monkeypatch, test_db_url, capsys) -> None:
    from larcombe_core.cli import main

    monkeypatch.setenv("LARCOMBE_DATABASE_URL", test_db_url)
    monkeypatch.delenv("LARCOMBE_ADMIN_DATABASE_URL", raising=False)
    assert main(["dispatch", "--once"]) == 1
    assert "runtime database role" in capsys.readouterr().err


def test_hold_helper_never_overwrites_dispatched_and_preflight_audits_once(
    owner_engine, cipher, make_tenant, fixed_clock
) -> None:
    from datetime import timedelta

    from larcombe_core.g5.dispatch import _hold_approved_message

    tenant_id = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        policy = repo.add_policy(
            name="CAN", module_id="can-spam", module_version="0.1.0",
            strictness=10, sticky_mark=None, config=CAN_CONFIG,
        )
        list_row = repo.add_list("L", policy_id=policy.id)
        contact = repo.add_contact(email="hold@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = repo.add_campaign(
            list_id=list_row.id, policy_id=policy.id, name="C", message_kind="sequence"
        )
        now = fixed_clock.now
        dispatched = repo.add_message(
            campaign_id=campaign.id, contact_id=contact.id, policy_id=policy.id,
            message_kind="sequence", subject="s", body="b",
        )
        approved = repo.add_message(
            campaign_id=campaign.id, contact_id=contact.id, policy_id=policy.id,
            message_kind="sequence", subject="s", body="b",
        )
        repo.update(
            Message, dispatched.id, state="dispatched", dispatched_at=now,
            lease_expires_at=now + timedelta(seconds=120),
        )
        repo.update(Message, approved.id, state="approved")
        session.commit()
        d_id, a_id = dispatched.id, approved.id
        # A stale approved-row hold must not overwrite a message already dispatched.
        stale = repo.get(Message, d_id)
        assert _hold_approved_message(
            repo, stale, "list_membership_removed", now,
            actor_type="system", actor_id=None,
        ) is False
        session.commit()
        assert repo.get(Message, d_id).state == "dispatched"
        assert repo.get(Message, d_id).error is None
        assert repo.session.scalar(
            select(AuditLog.id).where(
                AuditLog.tenant_id == tenant_id,
                AuditLog.action == "message.held",
                AuditLog.target_id == str(d_id),
            )
        ) is None
        fresh = repo.get(Message, a_id)
        assert _hold_approved_message(
            repo, fresh, "list_membership_removed", now,
            actor_type="system", actor_id=None,
        ) is True
        row = repo.get(Message, a_id)
        assert row.state == "held" and row.error == "list_membership_removed"
        audits = repo.session.scalars(
            select(AuditLog).where(
                AuditLog.tenant_id == tenant_id,
                AuditLog.action == "message.held",
                AuditLog.target_id == str(a_id),
            )
        ).all()
        assert len(audits) == 1


def test_concurrent_same_key_delivery_is_idempotent(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    _policy, _list_id, _contact_id, campaign_id = _create_campaign_setup(
        client, monkeypatch, "can-spam"
    )
    assert post_json(client, f"/campaigns/{campaign_id}/activate").status_code == 200
    mid = str(_messages_for(owner_engine, tenant_id, campaign_id)[0].id)
    assert post_json(
        client, f"/campaigns/{campaign_id}/approve", {"message_ids": [mid]}
    ).json()["approved"] == 1
    _add_allowlist(owner_engine, tenant_id)
    raw, _tid = _add_token(app, owner_engine, tenant_id)
    setup_worker = _worker_client(app)
    lease = setup_worker.get("/api/v1/outbox/next", headers=_auth(raw))
    setup_worker.close()
    assert lease.status_code == 200, lease.text
    key = lease.json()["idempotency_key"]
    body = {
        "message_id": mid, "status": "sent", "provider_message_id": "<same@acme>",
        "idempotency_key": key,
    }
    barrier = threading.Barrier(2)

    def post_delivery():
        worker = _worker_client(app)
        try:
            barrier.wait(timeout=10)
            return worker.post("/api/v1/delivery", json=body, headers=_auth(raw))
        finally:
            worker.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: post_delivery(), range(2)))
    assert [r.status_code for r in responses] == [200, 200], [r.text for r in responses]
    assert sorted(r.json()["idempotent"] for r in responses) == [False, True]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.get(Message, uuid.UUID(mid))
        assert row.state == "sent"
        events = session.scalars(
            select(DeliveryEvent).where(DeliveryEvent.message_id == row.id)
        ).all()
        assert len(events) == 1
    client.close()
    app.state.engine.dispose()


def test_worker_rate_limit_concurrent_fixed_window(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from larcombe_core.app import create_app

    info = enrol(g2_settings, monkeypatch, fixed_clock)
    tenant_id = info["tenant_id"]
    limited = create_app(g2_settings.model_copy(update={"worker_rate_limit_per_minute": 3}))
    raw, _tid = _add_token(limited, owner_engine, tenant_id)
    barrier = threading.Barrier(6)

    def whoami(_index):
        worker = _worker_client(limited)
        try:
            barrier.wait(timeout=10)
            return worker.post("/api/v1/whoami", headers=_auth(raw))
        finally:
            worker.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        responses = list(pool.map(whoami, range(6)))
    statuses = sorted(r.status_code for r in responses)
    assert statuses == [200, 200, 200, 429, 429, 429], [r.text for r in responses]
    assert all("retry-after" in r.headers for r in responses if r.status_code == 429)
    limited.state.engine.dispose()
    info["client"].close()
    info["app"].state.engine.dispose()


def test_worker_token_trigger_immutability_one_way_revocation_and_no_delete(
    owner_engine, app_engine, make_tenant
) -> None:
    from datetime import UTC, datetime

    from sqlalchemy.exc import DBAPIError

    tenant_id = make_tenant()
    with Session(owner_engine) as session:
        token = WorkerToken(
            tenant_id=tenant_id, name="Guarded", token_hash=uuid.uuid4().hex,
            token_hint="abcdef12", scopes=["outbox:read"], created_by=None,
        )
        session.add(token)
        session.commit()
        token_id = token.id
    statements = [
        "UPDATE worker_tokens SET name = 'changed' WHERE id = :id",
        "UPDATE worker_tokens SET token_hash = 'changed' WHERE id = :id",
        "UPDATE worker_tokens SET scopes = ARRAY['delivery:write']::text[] WHERE id = :id",
        "DELETE FROM worker_tokens WHERE id = :id",
    ]
    for statement in statements:
        with Session(owner_engine) as session:
            with pytest.raises(DBAPIError):
                session.execute(text(statement), {"id": token_id})
                session.commit()
            session.rollback()
    now = datetime(2026, 12, 30, 10, 0, tzinfo=UTC)
    with Session(owner_engine) as session:
        row = session.get(WorkerToken, token_id)
        row.revoked_at = now
        row.revoked_reason = "rotated"
        row.last_used_at = now
        row.rate_window_count = 2
        session.commit()
    for statement in (
        "UPDATE worker_tokens SET revoked_at = NULL WHERE id = :id",
        "UPDATE worker_tokens SET revoked_reason = 'admin' WHERE id = :id",
    ):
        with Session(owner_engine) as session:
            with pytest.raises(DBAPIError):
                session.execute(text(statement), {"id": token_id})
                session.commit()
            session.rollback()
    with app_engine.begin() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(text("DELETE FROM worker_tokens WHERE id = :id"), {"id": token_id})
    with Session(owner_engine) as session:
        row = session.get(WorkerToken, token_id)
        assert row.revoked_reason == "rotated" and row.last_used_at is not None
