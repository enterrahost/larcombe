"""G6 replies: worker route, matching, classification, engine and follow-up drafts."""

from __future__ import annotations

import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from g3_helpers import enrol, post_json, step_up
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.db.models import (
    AuditLog,
    Campaign,
    CompanyAlias,
    Contact,
    LedgerConsent,
    LedgerNeverMail,
    LedgerSendHold,
    ListMembership,
    Membership,
    Message,
    ReplyEvent,
    Setting,
)
from larcombe_core.db.models_g5 import WorkerIpAllowlist, WorkerToken
from larcombe_core.db.models_g6 import UnsubscribeToken
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g5.campaigns import approve_message
from larcombe_core.g5.dispatch import lease_next
from larcombe_core.g5.tokens import hash_worker_token, new_worker_token, worker_token_secret

pytestmark = pytest.mark.gate_g6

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


@pytest.fixture(autouse=True)
def _clean(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
            "RESTART IDENTITY CASCADE"
        ))
    yield


def _add_token(app, owner_engine, tenant_id, scopes=("replies:write",)):
    raw = new_worker_token()
    secret = worker_token_secret(app.state.settings, app.state.cfg)
    token_hash = hash_worker_token(secret, raw)
    with Session(owner_engine) as session:
        from larcombe_core.db.tenant import bind_tenant
        bind_tenant(session, tenant_id)
        row = WorkerToken(
            tenant_id=uuid.UUID(str(tenant_id)), name="Sender", token_hash=token_hash,
            token_hint=token_hash[:8], scopes=list(scopes), created_by=None,
        )
        session.add(row)
        session.commit()
        tid = str(row.id)
        if session.scalar(select(WorkerIpAllowlist).where(
            WorkerIpAllowlist.tenant_id == uuid.UUID(str(tenant_id)),
            WorkerIpAllowlist.cidr == "127.0.0.1/32",
        )) is None:
            session.add(WorkerIpAllowlist(
                tenant_id=uuid.UUID(str(tenant_id)), cidr="127.0.0.1/32",
                note="test", created_by=None,
            ))
        session.commit()
    return raw, tid


def _worker(app):
    return TestClient(app, base_url="http://localhost:8000",
                       client=("127.0.0.1", 50000), follow_redirects=False)


def _auth(raw):
    return {"Authorization": f"Bearer {raw}"}


def _setup(g2_settings, monkeypatch, fixed_clock):
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(client, "/policies", {
        "name": "POPIA", "module_id": "popia", "config": POPIA_CONFIG,
    })
    assert policy.status_code == 201, policy.text
    list_resp = post_json(client, "/lists", {
        "name": "POPIA list", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "ann@acme.example", "first_name": "Ann", "company": "Acme",
    })
    assert contact.status_code == 201, contact.text
    assert post_json(client, f"/lists/{list_resp.json()['id']}/members",
                     {"contact_id": contact.json()["id"]}).status_code == 200
    campaign = post_json(client, "/campaigns", {
        "name": "POPIA campaign", "list_id": list_resp.json()["id"], **POPIA_TEMPLATE,
    })
    assert campaign.status_code == 201, campaign.text
    campaign_id = campaign.json()["id"]
    activated = post_json(client, f"/campaigns/{campaign_id}/activate")
    assert activated.status_code == 200, activated.text
    with Session(app.state.engine) as session:
        from larcombe_core.db.tenant import bind_tenant
        bind_tenant(session, tenant_id)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign_id)
        ).limit(1))
        assert msg is not None
        msg.state = "sent"
        msg.provider_message_id = "prov-1"
        msg.idempotency_key = "lease:test"
        session.commit()
        msg_id = str(msg.id)
        contact_id = str(msg.contact_id)
    raw, token_id = _add_token(app, app.state.engine, tenant_id)
    return {"client": client, "tenant_id": tenant_id, "app": app, "message_id": msg_id,
            "contact_id": contact_id, "raw": raw, "token_id": token_id,
            "g2_settings": g2_settings, "secret": info["secret"],
            "user_id": info["user_id"], "policy_id": policy.json()["id"],
            "list_id": list_resp.json()["id"], "campaign_id": campaign_id}


def _payload(message_id, text_value="Yes, thank you. I would be happy to hear more.",
             key="reply:one", provider="msg-1", msg_ref=True, from_addr="ann@acme.example"):
    return {
        "message_ref": message_id if msg_ref else None,
        "from": from_addr, "subject": "Re: A question for Acme",
        "text": text_value, "headers": {},
        "provider_message_id": provider, "idempotency_key": key,
    }


def test_worker_replies_positive_creates_follow_up_and_idempotent(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g2_settings, monkeypatch, fixed_clock)
    worker = _worker(ctx["app"])
    api = "/api/v1/replies"
    assert worker.post(api, json=_payload(ctx["message_id"])).status_code == 401
    raw = ctx["raw"]
    first = worker.post(api, json=_payload(ctx["message_id"]),
                        headers=_auth(raw))
    assert first.status_code == 201, first.text
    body = first.json()
    assert body["idempotent"] is False
    assert body["ok"] is True
    reply_id = body["reply_id"]
    assert body["quarantined"] is False
    assert body["state"] == "replied"
    with Session(owner_engine) as session:
        from larcombe_core.db.tenant import bind_tenant
        bind_tenant(session, ctx["tenant_id"])
        reply = session.get(ReplyEvent, uuid.UUID(reply_id))
        assert reply is not None and reply.processed_at is not None
        assert reply.reply_matches_recipient is True
        assert reply.intent == "positive"
        msg = session.get(Message, uuid.UUID(ctx["message_id"]))
        assert msg is not None and msg.state == "replied"
        follow = session.scalars(select(Message).where(
            Message.follow_up_reply_event_id == reply.id
        )).all()
        assert len(follow) == 1 and follow[0].state == "draft"
        # Raw DB text must not contain the plaintext reply/email.
        raw_db = session.execute(text(
            "SELECT body_enc, from_email_enc, subject_enc FROM reply_events WHERE id = :i"
        ), {"i": reply.id}).one()
        assert isinstance(raw_db[0], (bytes, bytearray, memoryview))
        assert b"happy to hear more" not in bytes(raw_db[0])
        assert b"ann@acme.example" not in bytes(raw_db[1])
        assert b"A question for Acme" not in bytes(raw_db[2])
        audits = session.scalars(select(AuditLog)).all()
        blob = json.dumps([a.after_json for a in audits], default=str)
        assert "ann@acme.example" not in blob
        assert "happy to hear more" not in blob
    # Same key replay: 200 idempotent, no duplicate rows.
    replay = worker.post(api, json=_payload(ctx["message_id"]), headers=_auth(raw))
    assert replay.status_code == 200, replay.text
    assert replay.json()["idempotent"] is True
    with Session(owner_engine) as session:
        from larcombe_core.db.tenant import bind_tenant
        bind_tenant(session, ctx["tenant_id"])
        assert len(session.scalars(select(ReplyEvent)).all()) == 1
    # Same provider with different key replays existing.
    replay_provider = worker.post(
        api, json=_payload(ctx["message_id"], key="reply:other", msg_ref=False),
        headers=_auth(raw),
    )
    assert replay_provider.status_code == 200, replay_provider.text
    assert replay_provider.json()["idempotent"] is True
    # Contradictory same key -> 409 conflict.
    conflict = worker.post(api, json=_payload(
        ctx["message_id"], key="reply:one", provider="other-provider", msg_ref=False,
    ), headers=_auth(raw))
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["error"] == "idempotency_conflict"


def test_worker_replies_auth_scope_caps_and_unmatched_quarantine(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g2_settings, monkeypatch, fixed_clock)
    worker = _worker(ctx["app"])
    # Token without replies:write scope.
    narrow, _ = _add_token(ctx["app"], owner_engine, ctx["tenant_id"], scopes=("outbox:read",))
    scope = worker.post("/api/v1/replies", json=_payload(ctx["message_id"]),
                        headers=_auth(narrow))
    assert scope.status_code == 403 and scope.json()["error"] == "insufficient_scope"
    raw = ctx["raw"]
    non_json = worker.post("/api/v1/replies", data="x",
                           headers={**_auth(raw), "Content-Type": "text/plain"})
    assert non_json.status_code == 415
    oversized = worker.post(
        "/api/v1/replies", content=b"{" + b" " * (64 * 1024 + 5) + b"}",
        headers={**_auth(raw), "Content-Type": "application/json"},
    )
    assert oversized.status_code == 413
    bad = worker.post("/api/v1/replies", json={"from": "x"}, headers=_auth(raw))
    assert bad.status_code == 422
    malformed = worker.post(
        "/api/v1/replies", content=b"{not json",
        headers={**_auth(raw), "Content-Type": "application/json"},
    )
    assert malformed.status_code == 400
    unmatched_payload = _payload(
        None, msg_ref=False, provider="no-match", key="reply:unmatched",
    )
    unmatched_payload["subject"] = "Re: something completely unrelated"
    unmatched = worker.post(
        "/api/v1/replies", json=unmatched_payload,
        headers=_auth(raw),
    )
    assert unmatched.status_code == 201, unmatched.text
    data = unmatched.json()
    assert data["message_id"] is None and data["quarantined"] is True


def test_reply_negative_stops_sequence_without_follow_up(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g2_settings, monkeypatch, fixed_clock)
    worker = _worker(ctx["app"])
    resp = worker.post("/api/v1/replies", json=_payload(
        ctx["message_id"], text_value="No thanks, not interested.",
        key="reply:neg", provider="neg-1",
    ), headers=_auth(ctx["raw"]))
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["quarantined"] is False
    with Session(owner_engine) as session:
        from larcombe_core.db.tenant import bind_tenant
        bind_tenant(session, ctx["tenant_id"])
        assert session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all() == []
        reply = session.get(ReplyEvent, uuid.UUID(body["reply_id"]))
        assert reply is not None and reply.intent == "negative"
        assert reply.reply_matches_recipient is True


def _send(ctx, *, text_value="Yes, thank you. I would be happy to hear more.",
          key="reply:one", provider="msg-1", message_ref=None, headers=None,
          subject="Re: A question for Acme", from_addr="ann@acme.example"):
    payload = {
        "message_ref": (
            ctx["message_id"] if message_ref is None
            else None if message_ref is False else message_ref
        ),
        "from": from_addr, "subject": subject, "text": text_value,
        "headers": headers or {}, "provider_message_id": provider,
        "idempotency_key": key,
    }
    return _worker(ctx["app"]).post("/api/v1/replies", json=payload,
                                    headers=_auth(ctx["raw"]))


def _follow_up_message(owner_engine, tenant_id, reply_id):
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return session.scalar(select(Message).where(
            Message.follow_up_reply_event_id == uuid.UUID(str(reply_id))
        ))


def test_follow_up_edit_route_csrf_step_up_roles_and_states(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    positive = _send(ctx, key="reply:edit", provider="edit-1")
    assert positive.status_code == 201, positive.text
    follow_up = _follow_up_message(owner_engine, ctx["tenant_id"],
                                   positive.json()["reply_id"])
    assert follow_up is not None
    fid = str(follow_up.id)
    client = ctx["client"]
    # Missing CSRF token/header is refused.
    no_csrf = client.post(f"/follow-ups/{fid}/edit", json={
        "subject": "Edited follow-up", "body": "Hello {{first_name}},\nMore information.",
    })
    assert no_csrf.status_code == 403, no_csrf.text
    # Enrolment elevates briefly; let that initial elevation expire so the
    # missing step-up is genuinely refused.
    fixed_clock.advance(601)
    # Missing step-up is refused with the standard error.
    no_step = post_json(client, f"/follow-ups/{fid}/edit", {
        "subject": "Edited follow-up", "body": "Hello {{first_name}},\nMore information.",
    })
    assert no_step.status_code == 403
    assert no_step.json()["error"] == "step_up_required"
    step_up(client, ctx["secret"], fixed_clock)
    # Explicit follow-up creation is idempotent: the automatic draft already
    # exists, so the operator action creates no second campaign/message.
    replay_create = post_json(
        client, f"/replies/{positive.json()['reply_id']}/follow-up", {}
    )
    assert replay_create.status_code == 303, replay_create.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert len(session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all()) == 1
    # Owner edits a draft; it is re-rendered and re-guarded but never approved.
    edited = post_json(client, f"/follow-ups/{fid}/edit", {
        "subject": "Edited follow-up",
        "body": "Hello {{first_name}},\n\nWould you like more information?",
    })
    assert edited.status_code == 303, edited.text
    assert "/follow-ups" in edited.headers["location"]
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        row = session.get(Message, uuid.UUID(fid))
        assert row is not None
        assert row.state in ("draft", "held", "pending_review")
        assert row.approved_by is None and row.approved_at is None
        assert row.draft_template_json["subject"] == "Edited follow-up"
        actions = set(session.scalars(select(AuditLog.action)).all())
        assert "follow_up.edited" in actions
    # Viewer is read-only: after elevation the role check still refuses.
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        membership = session.scalar(select(Membership).where(
            Membership.user_id == uuid.UUID(ctx["user_id"])
        ))
        original_role = membership.role
        membership.role = "viewer"
        session.commit()
    viewer = post_json(client, f"/follow-ups/{fid}/edit", {
        "subject": "Viewer edit", "body": "Hello {{first_name}}.",
    })
    assert viewer.status_code == 403, viewer.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        membership = session.scalar(select(Membership).where(
            Membership.user_id == uuid.UUID(ctx["user_id"])
        ))
        membership.role = original_role
        session.commit()
    # Operator (non-owner) may edit a managed follow-up draft as well.
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        membership = session.scalar(select(Membership).where(
            Membership.user_id == uuid.UUID(ctx["user_id"])
        ))
        membership.role = "operator"
        session.commit()
    operator_edit = post_json(client, f"/follow-ups/{fid}/edit", {
        "subject": "Operator edit",
        "body": "Hello {{first_name}},\n\nWould you like more information?",
    })
    assert operator_edit.status_code == 303, operator_edit.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        membership = session.scalar(select(Membership).where(
            Membership.user_id == uuid.UUID(ctx["user_id"])
        ))
        membership.role = original_role
        session.commit()
    # Held and pending_review follow-ups are explicitly editable drafts.
    for start_state in ("held", "pending_review"):
        with Session(owner_engine) as session:
            bind_tenant(session, ctx["tenant_id"])
            row = session.get(Message, uuid.UUID(fid))
            row.state = start_state
            session.commit()
        allowed = post_json(client, f"/follow-ups/{fid}/edit", {
            "subject": f"Edit from {start_state}",
            "body": "Hello {{first_name}},\n\nWould you like more information?",
        })
        assert allowed.status_code == 303, allowed.text
    # Approved/terminal states are refused (409) and never overwritten.
    for locked_state in ("approved", "dispatched", "sent", "replied"):
        with Session(owner_engine) as session:
            bind_tenant(session, ctx["tenant_id"])
            row = session.get(Message, uuid.UUID(fid))
            row.state = locked_state
            session.commit()
        refused = post_json(client, f"/follow-ups/{fid}/edit", {
            "subject": "Locked edit", "body": "Hello {{first_name}}.",
        })
        assert refused.status_code in (409, 422), (locked_state, refused.text)
        with Session(owner_engine) as session:
            bind_tenant(session, ctx["tenant_id"])
            row = session.get(Message, uuid.UUID(fid))
            assert row.state == locked_state
            assert row.draft_template_json["subject"] != "Locked edit"
    client.close()
    ctx["app"].state.engine.dispose()


def test_follow_up_template_settings_placeholder_invalid_and_reset(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    first = _send(ctx, key="reply:t1", provider="t1")
    assert first.status_code == 201, first.text
    follow_up = _follow_up_message(owner_engine, ctx["tenant_id"], first.json()["reply_id"])
    assert follow_up is not None
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        campaign = session.get(Campaign, follow_up.campaign_id)
        assert campaign is not None
        assert campaign.origin == "follow_up"
        assert campaign.follow_up_template_source == "placeholder"
        assert follow_up.draft_template_json == {
            "subject": "Following up",
            "body": follow_up.draft_template_json["body"],
        }
        created_audit = session.scalars(
            select(AuditLog).where(AuditLog.action == "follow_up.created")
        ).all()
        assert any(a.after_json.get("reply_event_id") for a in created_audit)
    client = ctx["client"]
    # Settings mutations require step-up.
    fixed_clock.advance(601)
    no_step = post_json(client, "/settings/follow-ups", {
        "subject": "Tenant follow-up", "body": "Hello {{first_name}}, more details.",
    })
    assert no_step.status_code == 403 and no_step.json()["error"] == "step_up_required"
    step_up(client, ctx["secret"], fixed_clock)
    # Invalid merge variable is refused and does not overwrite the placeholder.
    invalid = post_json(client, "/settings/follow-ups", {
        "subject": "Tenant follow-up", "body": "Hello {{not_a_variable}}.",
    })
    assert invalid.status_code == 422, invalid.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert session.get(Setting, (uuid.UUID(ctx["tenant_id"]), "follow_up_template")) is None
    # Valid tenant template stores; reset removes it.
    valid = post_json(client, "/settings/follow-ups", {
        "subject": "Tenant follow-up",
        "body": "Hello {{first_name}},\n\nWould you like more information?",
    })
    assert valid.status_code == 303, valid.text
    assert "notice=follow_up_template_updated" in valid.headers["location"]
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        row = session.get(Setting, (uuid.UUID(ctx["tenant_id"]), "follow_up_template"))
        assert row is not None and row.value_json["subject"] == "Tenant follow-up"
    reset = post_json(client, "/settings/follow-ups", {"reset": "1"})
    assert reset.status_code == 303, reset.text
    assert "notice=follow_up_template_reset" in reset.headers["location"]
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert session.get(Setting, (uuid.UUID(ctx["tenant_id"]), "follow_up_template")) is None
    # A second positive reply with a tenant template uses source 'tenant'.
    post_json(client, "/settings/follow-ups", {
        "subject": "Tenant follow-up",
        "body": "Hello {{first_name}},\n\nWould you like more information?",
    })
    second = _send(ctx, key="reply:t2", provider="t2")
    assert second.status_code == 201, second.text
    follow_up2 = _follow_up_message(owner_engine, ctx["tenant_id"], second.json()["reply_id"])
    assert follow_up2 is not None
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        campaign2 = session.get(Campaign, follow_up2.campaign_id)
        assert campaign2 is not None
        assert campaign2.follow_up_template_source == "tenant"
    client.close()
    ctx["app"].state.engine.dispose()


def test_alias_reply_no_auto_contact_or_draft_and_skip_audit(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        contact = session.get(Contact, uuid.UUID(ctx["contact_id"]))
        assert contact is not None
        session.add(CompanyAlias(
            tenant_id=uuid.UUID(ctx["tenant_id"]), domain="acme.example",
            canonical_company_key=contact.company_key, note="test",
            created_by=None,
        ))
        session.add(CompanyAlias(
            tenant_id=uuid.UUID(ctx["tenant_id"]), domain="alias.example",
            canonical_company_key=contact.company_key, note="test",
            created_by=None,
        ))
        session.commit()
        contact_count = len(session.scalars(select(Contact)).all())
        member_count = len(session.scalars(select(ListMembership)).all())
    resp = _send(ctx, key="reply:alias", provider="alias-1",
                 from_addr="ann@alias.example")
    assert resp.status_code == 201, resp.text
    body = resp.json()
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        reply = session.get(ReplyEvent, uuid.UUID(body["reply_id"]))
        assert reply is not None and reply.reply_matches_recipient is True
        assert reply.processed_at is not None
        assert reply.from_email_hash is not None
        assert session.scalars(select(LedgerConsent)).all() != []
        assert session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all() == []
        assert len(session.scalars(select(Contact)).all()) == contact_count
        assert len(session.scalars(select(ListMembership)).all()) == member_count
        skips = session.scalars(select(AuditLog).where(
            AuditLog.action == "follow_up.skipped"
        )).all()
        assert any(
            s.after_json.get("reason_code") == "reply_contact_missing" for s in skips
        )
    ctx["app"].state.engine.dispose()


def test_matching_headers_subject_possibly_sent_and_failed_quarantine(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    worker = None
    # In-Reply-To and References match provider_message_id without subject help.
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    in_reply = _send(ctx, key="reply:irt", provider="irt-1", message_ref=False,
                     headers={"In-Reply-To": "<prov-1>"},
                     subject="Re: completely different")
    assert in_reply.status_code == 201, in_reply.text
    assert in_reply.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        r = session.get(ReplyEvent, uuid.UUID(in_reply.json()["reply_id"]))
        assert r is not None and str(r.message_id) == ctx["message_id"]
    references = _send(ctx, key="reply:ref", provider="ref-1", message_ref=False,
                       headers={"References": "<unknown@x> <prov-1>"},
                       subject="Re: another unrelated")
    assert references.status_code == 201, references.text
    assert references.json()["state"] == "replied"
    worker = _worker(ctx["app"])
    # Subject fallback: exact contact + normalised subject, bounded recent 50.
    ctx2 = _setup(g3_real_settings, monkeypatch, fixed_clock)
    subject = _send(ctx2, key="reply:sub", provider="sub-1", message_ref=False,
                    headers={}, subject="Fwd: RE: A question for Acme")
    assert subject.status_code == 201, subject.text
    assert subject.json()["state"] == "replied"
    # possibly_sent is replyable and processed normally.
    ctx3 = _setup(g3_real_settings, monkeypatch, fixed_clock)
    with Session(owner_engine) as session:
        bind_tenant(session, ctx3["tenant_id"])
        msg = session.get(Message, uuid.UUID(ctx3["message_id"]))
        msg.state = "possibly_sent"
        session.commit()
    possible = _send(ctx3, key="reply:possible", provider="poss-1")
    assert possible.status_code == 201, possible.text
    assert possible.json()["state"] == "replied"
    # failed is non-replyable: quarantined as a 2xx success, no engine effects.
    ctx4 = _setup(g3_real_settings, monkeypatch, fixed_clock)
    with Session(owner_engine) as session:
        bind_tenant(session, ctx4["tenant_id"])
        msg = session.get(Message, uuid.UUID(ctx4["message_id"]))
        msg.state = "failed"
        session.commit()
    failed = _send(ctx4, key="reply:failed", provider="fail-1")
    assert failed.status_code == 201, failed.text
    assert failed.json()["quarantined"] is True
    assert failed.json()["message_id"] is None and failed.json()["state"] is None
    with Session(owner_engine) as session:
        bind_tenant(session, ctx4["tenant_id"])
        msg = session.get(Message, uuid.UUID(ctx4["message_id"]))
        assert msg.state == "failed"
        reply = session.get(ReplyEvent, uuid.UUID(failed.json()["reply_id"]))
        assert reply is not None and reply.message_id is None
        assert reply.reply_matches_recipient is None
        ctx4_tid = uuid.UUID(ctx4["tenant_id"])
        assert session.scalars(select(LedgerConsent).where(
            LedgerConsent.tenant_id == ctx4_tid
        )).all() == []
        assert session.scalars(select(Message).where(
            Message.tenant_id == ctx4_tid,
            Message.origin == "follow_up",
        )).all() == []
    if worker is not None:
        worker.close()
    for c in (ctx, ctx2, ctx3, ctx4):
        c["app"].state.engine.dispose()


def test_non_matching_positive_stops_sequences_but_no_replied_or_consent(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    # Same contact's approved message in a second campaign is stopped.
    second = post_json(ctx["client"], "/campaigns", {
        "name": "Second POPIA campaign", "list_id": ctx["list_id"], **POPIA_TEMPLATE,
    })
    assert second.status_code == 201, second.text
    assert post_json(ctx["client"], f"/campaigns/{second.json()['id']}/activate").status_code == 200
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        second_msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(second.json()["id"])
        ).limit(1))
        second_msg.state = "approved"
        session.commit()
        second_id = second_msg.id
    # A positive reply from a non-recipient address does not set replied/lift/
    # consent, but stops the answered contact's approved messages.
    content = _send(ctx, key="reply:nonmatch", provider="nonmatch-1",
                    from_addr="outsider@other.example")
    assert content.status_code == 201, content.text
    assert content.json()["state"] == "sent"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        original = session.get(Message, uuid.UUID(ctx["message_id"]))
        assert original is not None and original.state == "sent"
        stopped = session.get(Message, second_id)
        assert stopped is not None and stopped.state == "held"
        assert stopped.error == "reply_stopped"
        reply = session.get(ReplyEvent, uuid.UUID(content.json()["reply_id"]))
        assert reply is not None and reply.reply_matches_recipient is False
        assert session.scalars(select(LedgerConsent)).all() == []
        assert session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all() == []
    ctx["app"].state.engine.dispose()


def test_matched_reply_stops_other_approved_campaign_messages(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    second = post_json(ctx["client"], "/campaigns", {
        "name": "Second POPIA campaign", "list_id": ctx["list_id"], **POPIA_TEMPLATE,
    })
    assert second.status_code == 201, second.text
    assert post_json(ctx["client"], f"/campaigns/{second.json()['id']}/activate").status_code == 200
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        second_msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(second.json()["id"])
        ).limit(1))
        second_msg.state = "approved"
        session.commit()
        second_id = second_msg.id
    resp = _send(ctx, key="reply:matched-stop", provider="matched-stop-1")
    assert resp.status_code == 201, resp.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        original = session.get(Message, uuid.UUID(ctx["message_id"]))
        assert original is not None and original.state == "replied"
        stopped = session.get(Message, second_id)
        assert stopped is not None and stopped.state == "held"
        assert stopped.error == "reply_stopped"
        assert len(session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all()) == 1
    ctx["app"].state.engine.dispose()


def test_later_negative_reply_blocks_follow_up_approval_and_lease(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    positive = _send(ctx, key="reply:pos-before-neg", provider="pos-neg-1")
    assert positive.status_code == 201, positive.text
    follow_up = _follow_up_message(owner_engine, ctx["tenant_id"],
                                   positive.json()["reply_id"])
    assert follow_up is not None
    fid = str(follow_up.id)
    negative = _send(ctx, key="reply:neg-after-pos", provider="neg-after-pos-1",
                     text_value="No thanks, not interested.", message_ref=ctx["message_id"])
    assert negative.status_code == 201, negative.text
    assert negative.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        never = session.scalars(select(LedgerNeverMail)).all()
        assert never and any(r.reason == "negative_reply" for r in never)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=fid,
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is False
        assert outcome.state == "held"
        assert outcome.reason_code not in (None, "approved")
        lease, _retry = lease_next(
            repo, engine, ctx["app"].state.cipher, token_id=ctx["token_id"],
            now=fixed_clock.now, settings=ctx["app"].state.settings,
        )
        assert lease is None
    # A later positive after permanent never-mail cannot lift/consent/create a
    # second follow-up draft.
    late_positive = _send(
        ctx, key="reply:pos-after-neg", provider="pos-after-neg-1",
        text_value="Actually yes, please send details.", message_ref=ctx["message_id"],
    )
    assert late_positive.status_code == 201, late_positive.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert len(session.scalars(select(LedgerConsent)).all()) == 1
        assert len(session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all()) == 1
        assert any(r.reason == "negative_reply" for r in session.scalars(
            select(LedgerNeverMail)
        ).all())
    ctx["app"].state.engine.dispose()


def test_later_opt_out_also_blocks_follow_up_approval(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    positive = _send(ctx, key="reply:pos-before-opt", provider="pos-opt-1")
    assert positive.status_code == 201, positive.text
    follow_up = _follow_up_message(owner_engine, ctx["tenant_id"],
                                   positive.json()["reply_id"])
    assert follow_up is not None
    opt_out = _send(ctx, key="reply:opt-after-pos", provider="opt-after-pos-1",
                    text_value="STOP", message_ref=ctx["message_id"])
    assert opt_out.status_code == 201, opt_out.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert any(r.reason == "opt_out" for r in session.scalars(
            select(LedgerNeverMail)
        ).all())
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=str(follow_up.id),
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is False and outcome.state == "held"
    ctx["app"].state.engine.dispose()


def test_popia_send_hold_ooo_then_late_positive_lifts_consent_and_draft(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    # Approve, lease and deliver the consent request so POPIA sets send hold.
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        msg = session.get(Message, uuid.UUID(ctx["message_id"]))
        msg.state = "draft"
        msg.provider_message_id = None
        msg.idempotency_key = None
        msg.attempt_count = 0
        session.commit()
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=ctx["message_id"],
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is True, outcome
    raw, _token_id = _add_token(
        ctx["app"], ctx["app"].state.engine, ctx["tenant_id"],
        scopes=("outbox:read", "delivery:write"),
    )
    worker = _worker(ctx["app"])
    lease = worker.get("/api/v1/outbox/next", headers=_auth(raw))
    assert lease.status_code == 200, lease.text
    payload = lease.json()
    delivered = worker.post("/api/v1/delivery", json={
        "message_id": payload["id"], "status": "sent",
        "idempotency_key": payload["idempotency_key"],
    }, headers=_auth(raw))
    assert delivered.status_code == 200, delivered.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        holds = session.scalars(select(LedgerSendHold)).all()
        assert len(holds) == 1 and holds[0].state == "held"
    # Long delay, then OOO: no consent, hold stays, no draft.
    fixed_clock.advance(30 * 24 * 3600)
    ooo = _send(ctx, text_value="Out of office until next month.",
                key="reply:late-ooo", provider="late-ooo-1",
                message_ref=payload["id"],
                subject="Re: A question for Acme")
    assert ooo.status_code == 201, ooo.text
    assert ooo.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert session.scalars(select(LedgerConsent)).all() == []
        assert session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all() == []
        holds = session.scalars(select(LedgerSendHold)).all()
        assert holds and holds[0].state == "held"
    # A genuine late positive lifts the hold, grants exact-email consent and
    # creates the follow-up draft; no automatic approval/send happens.
    fixed_clock.advance(10 * 24 * 3600)
    positive = _send(ctx, text_value="Yes, please send me more information.",
                     key="reply:late-pos", provider="late-pos-1",
                     message_ref=payload["id"],
                     subject="Re: A question for Acme")
    assert positive.status_code == 201, positive.text
    assert positive.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        holds = session.scalars(select(LedgerSendHold)).all()
        assert holds and holds[0].state != "held"
        consent = session.scalars(select(LedgerConsent)).all()
        assert len(consent) == 1
        follow = session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all()
        assert len(follow) == 1 and follow[0].state == "draft"
        assert follow[0].approved_by is None
    worker.close()
    ctx["app"].state.engine.dispose()


def test_reply_crash_after_insert_is_healed_on_same_key_replay(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g2_settings, monkeypatch, fixed_clock)
    import larcombe_core.g6.replies as replies_module

    original = replies_module._process_reply
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated crash before processing")
        return original(*args, **kwargs)

    monkeypatch.setattr(replies_module, "_process_reply", flaky)
    worker = TestClient(
        ctx["app"], base_url="http://localhost:8000",
        client=("127.0.0.1", 50000), follow_redirects=False,
        raise_server_exceptions=False,
    )
    payload = _payload(ctx["message_id"], key="reply:crash", provider="crash-1")
    first = worker.post("/api/v1/replies", json=payload, headers=_auth(ctx["raw"]))
    assert first.status_code == 500, first.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        rows = session.scalars(select(ReplyEvent)).all()
        assert len(rows) == 1 and rows[0].processed_at is None
        msg = session.get(Message, uuid.UUID(ctx["message_id"]))
        assert msg is not None and msg.state == "sent"
    replay = worker.post("/api/v1/replies", json=payload, headers=_auth(ctx["raw"]))
    assert replay.status_code == 200, replay.text
    assert replay.json()["idempotent"] is True
    assert replay.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        rows = session.scalars(select(ReplyEvent)).all()
        assert len(rows) == 1 and rows[0].processed_at is not None
        assert rows[0].reply_matches_recipient is True
        msg = session.get(Message, uuid.UUID(ctx["message_id"]))
        assert msg is not None and msg.state == "replied"
        follow = session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all()
        assert len(follow) == 1 and follow[0].state == "draft"
    worker.close()
    ctx["app"].state.engine.dispose()


def test_bare_no_is_negative_permanent_never_mail_and_bare_stop_is_opt_out(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    no_ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    no_reply = _send(no_ctx, text_value="NO", key="reply:bare-no",
                     provider="bare-no-1")
    assert no_reply.status_code == 201, no_reply.text
    with Session(owner_engine) as session:
        bind_tenant(session, no_ctx["tenant_id"])
        reply = session.get(ReplyEvent, uuid.UUID(no_reply.json()["reply_id"]))
        assert reply is not None
        assert reply.intent == "negative"
        assert reply.classification_json["matched_rule"] == "negative_bare"
        no_tid = uuid.UUID(no_ctx["tenant_id"])
        never = session.scalars(select(LedgerNeverMail).where(
            LedgerNeverMail.tenant_id == no_tid
        )).all()
        assert never and any(r.reason == "negative_reply" for r in never)
        assert session.scalars(select(Message).where(
            Message.tenant_id == no_tid,
            Message.origin == "follow_up",
        )).all() == []
    stop_ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    stop_reply = _send(stop_ctx, text_value="STOP", key="reply:bare-stop",
                       provider="bare-stop-1")
    assert stop_reply.status_code == 201, stop_reply.text
    with Session(owner_engine) as session:
        bind_tenant(session, stop_ctx["tenant_id"])
        reply = session.get(ReplyEvent, uuid.UUID(stop_reply.json()["reply_id"]))
        assert reply is not None
        assert reply.intent == "opt_out"
        assert reply.classification_json["matched_rule"] == "opt_out_bare"
        stop_tid = uuid.UUID(stop_ctx["tenant_id"])
        never = session.scalars(select(LedgerNeverMail).where(
            LedgerNeverMail.tenant_id == stop_tid
        )).all()
        assert never and any(r.reason == "opt_out" for r in never)
        assert session.scalars(select(Message).where(
            Message.tenant_id == stop_tid,
            Message.origin == "follow_up",
        )).all() == []
    for ctx in (no_ctx, stop_ctx):
        ctx["app"].state.engine.dispose()


def test_matching_real_angle_bracket_message_ids_and_matched_by_labels(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    provider_id = f"<{uuid.uuid4()}@mail.acme.example>"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        msg = session.get(Message, uuid.UUID(ctx["message_id"]))
        msg.provider_message_id = provider_id
        session.commit()
    # In-Reply-To carries the real G5/Sender Message-ID with angle brackets;
    # stored provider_message_id also includes angle brackets.
    in_reply = _send(
        ctx, key="reply:angle-irt", provider="angle-irt-1", message_ref=False,
        headers={"In-Reply-To": provider_id},
        subject="Re: completely unrelated subject",
    )
    assert in_reply.status_code == 201, in_reply.text
    assert in_reply.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        reply = session.get(ReplyEvent, uuid.UUID(in_reply.json()["reply_id"]))
        assert reply is not None and str(reply.message_id) == ctx["message_id"]
        audit = session.scalar(
            select(AuditLog)
            .where(
                AuditLog.action == "reply.matched",
                AuditLog.target_id == str(reply.id),
            )
            .order_by(AuditLog.created_at.desc())
            .limit(1)
        )
        assert audit.after_json["matched_by"] == "in_reply_to"
    # References uses the same bracketed Message-ID later in the chain and
    # reports the references label (not the loop's leftover name).
    references = _send(
        ctx, key="reply:angle-ref", provider="angle-ref-1", message_ref=False,
        headers={"References": f"<bogus@elsewhere.example> {provider_id}"},
        subject="Re: another unrelated subject",
    )
    assert references.status_code == 201, references.text
    assert references.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        reply = session.get(ReplyEvent, uuid.UUID(references.json()["reply_id"]))
        assert reply is not None and str(reply.message_id) == ctx["message_id"]
        audit = session.scalar(
            select(AuditLog)
            .where(
                AuditLog.action == "reply.matched",
                AuditLog.target_id == str(reply.id),
            )
            .order_by(AuditLog.created_at.desc())
            .limit(1)
        )
        assert audit.after_json["matched_by"] == "references"
    ctx["app"].state.engine.dispose()


def test_popia_follow_up_url_uses_configured_origin_and_expiry_setting(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    settings = g3_real_settings.model_copy(update={"unsubscribe_expiry_days": 7})
    ctx = _setup(settings, monkeypatch, fixed_clock)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        repo.put_setting("follow_up_template", {
            "subject": "More information",
            "body": "Hello {{first_name}},\n\nDetails.\n\n{{unsubscribe_url}}",
        })
        session.commit()
    reply = _send(ctx, key="reply:expiry-url", provider="expiry-url-1")
    assert reply.status_code == 201, reply.text
    follow_up = _follow_up_message(
        owner_engine, ctx["tenant_id"], reply.json()["reply_id"]
    )
    assert follow_up is not None
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        body = ctx["app"].state.cipher.decrypt(
            follow_up.body_enc, tenant_id=ctx["tenant_id"], table="messages",
            column="body_enc", row_id=follow_up.id,
        )
        assert "http://localhost:8000/u/v1." in body
        assert "https://localhost" not in body
        token = session.scalar(select(UnsubscribeToken).where(
            UnsubscribeToken.tenant_id == uuid.UUID(ctx["tenant_id"])
        ))
        assert token is not None
        assert token.expires_at == fixed_clock.now + timedelta(days=7)
    ctx["app"].state.engine.dispose()


def test_follow_up_creation_unique_race_returns_existing_without_orphan_token(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, monkeypatch, fixed_clock)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        repo.put_setting("follow_up_template", {
            "subject": "More information",
            "body": "Hello {{first_name}},\n\n{{unsubscribe_url}}",
        })
        session.commit()
    first = _send(ctx, key="reply:race-seed", provider="race-seed-1")
    assert first.status_code == 201, first.text
    reply_id = first.json()["reply_id"]
    original = _follow_up_message(owner_engine, ctx["tenant_id"], reply_id)
    assert original is not None
    old_campaign_id = original.campaign_id
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        count_before = len(session.scalars(select(UnsubscribeToken)).all())
        assert count_before == 1
        # Remove the auto-created draft so two callers race to recreate it.
        session.execute(text("DELETE FROM messages WHERE id = :mid"), {"mid": original.id})
        session.execute(text("DELETE FROM campaigns WHERE id = :cid"), {"cid": old_campaign_id})
        session.commit()
    import larcombe_core.g6.replies as replies_module

    barrier = threading.Barrier(2)

    def create(_index):
        with Session(ctx["app"].state.engine) as session:
            bind_tenant(session, ctx["tenant_id"])
            repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
            engine = ComplianceEngine(repo, ctx["app"].state.cipher)
            reply = repo.get(ReplyEvent, uuid.UUID(reply_id))
            message = repo.get(Message, uuid.UUID(ctx["message_id"]))
            assert reply is not None and message is not None
            barrier.wait(timeout=10)
            campaign_id = replies_module._ensure_follow_up(
                repo, engine, ctx["app"].state.cipher, reply, message,
                now=fixed_clock.now, base_url="http://localhost:8000",
                settings=ctx["app"].state.settings,
                actor_type="user", actor_id=ctx["user_id"],
            )
            session.commit()
            return campaign_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(create, range(2)))
    assert results[0] is not None and results[0] == results[1], results
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        tid = uuid.UUID(ctx["tenant_id"])
        campaigns = session.scalars(select(Campaign).where(
            Campaign.tenant_id == tid,
            Campaign.origin == "follow_up",
        )).all()
        messages = session.scalars(select(Message).where(
            Message.tenant_id == tid,
            Message.origin == "follow_up",
        )).all()
        tokens = session.scalars(select(UnsubscribeToken).where(
            UnsubscribeToken.tenant_id == tid
        )).all()
        assert len(campaigns) == 1 and len(messages) == 1
        assert len(tokens) == count_before + 1  # loser left no orphan token
    ctx["app"].state.engine.dispose()


CAN_CONFIG = {"postal_address": "1 Test Street", "opt_out_line": "Reply STOP to opt out"}
CAN_TEMPLATE = {
    "subject": "News for {{first_name}}",
    "body": "Hello {{first_name}},\n\nHere is news about {{company}} and our work.",
}


def _setup_can_spam(g3_real_settings, monkeypatch, fixed_clock):
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(client, "/policies", {
        "name": "CAN", "module_id": "can-spam", "config": CAN_CONFIG,
    })
    list_resp = post_json(client, "/lists", {
        "name": "CAN list", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "ann@acme.example", "first_name": "Can", "company": "Acme",
    })
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "CAN campaign", "list_id": list_resp.json()["id"], **CAN_TEMPLATE,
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
        msg.state = "sent"
        msg.provider_message_id = "can-prov-1"
        msg.idempotency_key = "lease:can"
        session.commit()
        msg_id = str(msg.id)
        contact_id = str(msg.contact_id)
    raw, token_id = _add_token(app, app.state.engine, tenant_id)
    return {
        "client": client, "tenant_id": tenant_id, "app": app,
        "message_id": msg_id, "contact_id": contact_id, "raw": raw,
        "token_id": token_id, "secret": info["secret"], "user_id": info["user_id"],
        "policy_id": policy.json()["id"], "list_id": list_resp.json()["id"],
        "campaign_id": campaign.json()["id"],
    }


def test_can_spam_reply_matrix_never_mail_readd_and_no_followups(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup_can_spam(g3_real_settings, monkeypatch, fixed_clock)
    # auto_reply: replied/stop only; no consent, never-mail or follow-up.
    auto = _send(ctx, text_value="Out of office: away until Monday.",
                 key="can:auto", provider="can-auto", subject="Re: News for Can")
    assert auto.status_code == 201, auto.text
    assert auto.json()["state"] == "replied"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert session.scalars(select(LedgerNeverMail)).all() == []
        assert session.scalars(select(LedgerConsent)).all() == []
        assert session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all() == []
    # unknown and positive also create no follow-up and no permanent block.
    unknown = _send(ctx, text_value="Thanks, received.", key="can:unknown",
                    provider="can-unknown", subject="Re: News for Can")
    assert unknown.status_code == 201, unknown.text
    positive = _send(ctx, text_value="Yes please send more.", key="can:pos",
                     provider="can-pos", subject="Re: News for Can")
    assert positive.status_code == 201, positive.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        assert session.scalars(select(LedgerNeverMail)).all() == []
        assert session.scalars(select(Message).where(
            Message.origin == "follow_up"
        )).all() == []
    # negative and opt-out replies append permanent never-mail.
    negative = _send(ctx, text_value="No thanks, not interested.",
                     key="can:neg", provider="can-neg", subject="Re: News for Can")
    assert negative.status_code == 201, negative.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        reasons = {r.reason for r in session.scalars(select(LedgerNeverMail)).all()}
        assert "negative_reply" in reasons
    opt_out = _send(ctx, text_value="STOP", key="can:opt", provider="can-opt",
                    subject="Re: News for Can")
    assert opt_out.status_code == 201, opt_out.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        reasons = {r.reason for r in session.scalars(select(LedgerNeverMail)).all()}
        assert "opt_out" in reasons or "negative_reply" in reasons
    # Re-adding the same address to a new list/campaign is blocked by the ledger.
    new_list = post_json(ctx["client"], "/lists", {
        "name": "Re-add list", "policy_id": ctx["policy_id"],
    })
    assert new_list.status_code == 201, new_list.text
    added = post_json(ctx["client"], f"/lists/{new_list.json()['id']}/members", {
        "contact_id": ctx["contact_id"],
    })
    assert added.status_code == 200, added.text
    new_campaign = post_json(ctx["client"], "/campaigns", {
        "name": "Re-add campaign", "list_id": new_list.json()["id"], **CAN_TEMPLATE,
    })
    assert new_campaign.status_code == 201, new_campaign.text
    activated = post_json(
        ctx["client"], f"/campaigns/{new_campaign.json()['id']}/activate"
    )
    assert activated.status_code == 200, activated.text
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        new_msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(new_campaign.json()["id"])
        ).limit(1))
        assert new_msg is not None
        new_mid = str(new_msg.id)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=new_mid,
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is False and outcome.state == "held"
        lease, _retry = lease_next(
            repo, engine, ctx["app"].state.cipher, token_id=None,
            now=fixed_clock.now, settings=ctx["app"].state.settings,
        )
        assert lease is None
    ctx["app"].state.engine.dispose()


def test_can_spam_unsubscribe_link_materialized_and_preview_issues_no_token(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup_can_spam(g3_real_settings, monkeypatch, fixed_clock)
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        tokens = session.scalars(select(__import__(
            "larcombe_core.db.models_g6", fromlist=["UnsubscribeToken"]
        ).UnsubscribeToken)).all()
        assert len(tokens) == 1
        msg = session.get(Message, uuid.UUID(ctx["message_id"]))
        body = ctx["app"].state.cipher.decrypt(
            msg.body_enc, tenant_id=ctx["tenant_id"], table="messages",
            column="body_enc", row_id=msg.id,
        )
        assert "Unsubscribe: http://localhost:8000/u/v1." in body
        assert "/u/v1." in body
        assert msg.unsubscribe_link_rendered is True
    # Preview renders the complete letter with a placeholder URL and issues no
    # unsubscribe token.
    draft_campaign = post_json(ctx["client"], "/campaigns", {
        "name": "Preview campaign", "list_id": ctx["list_id"], **CAN_TEMPLATE,
    })
    assert draft_campaign.status_code == 201, draft_campaign.text
    before = 0
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        from larcombe_core.db.models_g6 import UnsubscribeToken
        before = len(session.scalars(select(UnsubscribeToken)).all())
    preview = ctx["client"].get(
        f"/campaigns/{draft_campaign.json()['id']}/preview"
    )
    assert preview.status_code == 200, preview.text
    assert "preview.invalid/u/preview" in preview.text or "Unsubscribe:" in preview.text
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        from larcombe_core.db.models_g6 import UnsubscribeToken
        assert len(session.scalars(select(UnsubscribeToken)).all()) == before
    ctx["app"].state.engine.dispose()


def test_pre_g6_can_spam_message_without_rendered_link_is_held(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup_can_spam(g3_real_settings, monkeypatch, fixed_clock)
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        msg = session.get(Message, uuid.UUID(ctx["message_id"]))
        msg.state = "draft"
        msg.unsubscribe_link_rendered = False
        session.commit()
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=ctx["message_id"],
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is False and outcome.state == "held"
        assert outcome.reason_code == "missing_unsubscribe_url"
    row = _message_row(owner_engine, ctx["tenant_id"], ctx["message_id"])
    assert row is not None and row.state == "held"
    assert row.error == "missing_unsubscribe_url"
    ctx["app"].state.engine.dispose()


def _message_row(owner_engine, tenant_id, message_id):
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return session.get(Message, uuid.UUID(message_id))


def test_popia_consent_request_rejects_unsubscribe_variable_and_has_no_url(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    policy = post_json(client, "/policies", {
        "name": "POPIA", "module_id": "popia", "config": POPIA_CONFIG,
    })
    list_resp = post_json(client, "/lists", {
        "name": "POPIA list", "policy_id": policy.json()["id"],
    })
    rejected = post_json(client, "/campaigns", {
        "name": "Bad POPIA", "list_id": list_resp.json()["id"],
        "subject": "A question for {{company}}",
        "body": "Hello {{first_name}},\n\n{{unsubscribe_url}}\n\nPlease reply.",
    })
    assert rejected.status_code == 422, rejected.text
    assert rejected.json()["error"] == "unsubscribe_url_not_allowed"
    contact = post_json(client, "/contacts", {
        "email": "can@acme.example", "first_name": "Can", "company": "Acme",
    })
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "POPIA", "list_id": list_resp.json()["id"], **POPIA_TEMPLATE,
    })
    assert campaign.status_code == 201, campaign.text
    assert post_json(client, f"/campaigns/{campaign.json()['id']}/activate").status_code == 200
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign.json()["id"])
        ).limit(1))
        body = app.state.cipher.decrypt(
            msg.body_enc, tenant_id=tenant_id, table="messages",
            column="body_enc", row_id=msg.id,
        )
        assert "/u/v1." not in body and "http://" not in body and "https://" not in body
        assert msg.unsubscribe_link_rendered is False
        from larcombe_core.db.models_g6 import UnsubscribeToken
        assert session.scalars(select(UnsubscribeToken)).all() == []
    client.close()
    app.state.engine.dispose()
