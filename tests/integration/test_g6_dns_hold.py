"""G6 DNS warn/hold approval, preflight and outbox matrix (ADR 0008 §10)."""

from __future__ import annotations

import uuid

import pytest
from g3_helpers import enrol, post_json, step_up
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.db.models import AuditLog, Message, Setting, Tenant
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g5.campaigns import approve_message
from larcombe_core.g5.dispatch import dispatch_once, lease_next
from larcombe_core.g6 import dns_settings

pytestmark = pytest.mark.gate_g6

CAN_CONFIG = {"postal_address": "1 Test Street", "opt_out_line": "Reply STOP to opt out"}
CAN_TEMPLATE = {
    "subject": "News for {{first_name}}",
    "body": "Hello {{first_name}},\n\nHere is news about {{company}} and our work.",
}
BLOCKING = {
    "spf": {"status": "not_found", "summary": "SPF record not found",
            "records": [], "warnings": ["spf_missing"]},
    "dkim": {"status": "not_found", "summary": "DKIM record not found",
             "records": [], "warnings": ["dkim_missing"]},
    "dmarc": {"status": "not_found", "summary": "DMARC record not found",
              "records": [], "warnings": ["dmarc_missing"]},
    "warnings": ["spf_missing", "dkim_missing", "dmarc_missing"],
    "errors": [],
}
COMPLETE = {
    "spf": {"status": "found", "summary": "SPF record found", "records": [], "warnings": []},
    "dkim": {"status": "found", "summary": "DKIM record found", "records": [], "warnings": []},
    "dmarc": {"status": "found", "summary": "DMARC record found", "records": [], "warnings": []},
    "warnings": [], "errors": [],
}


@pytest.fixture(autouse=True)
def _clean(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
            "RESTART IDENTITY CASCADE"
        ))
    yield


def _setup(g3_real_settings, owner_engine, monkeypatch, fixed_clock):
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id, app = info["client"], info["tenant_id"], info["app"]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        tenant = session.get(Tenant, uuid.UUID(tenant_id))
        tenant.sending_domains = ["acme.example"]
        session.commit()
    policy = post_json(client, "/policies", {
        "name": "CAN", "module_id": "can-spam", "config": CAN_CONFIG,
    })
    list_resp = post_json(client, "/lists", {
        "name": "List", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "dns@acme.example", "first_name": "Dns", "company": "Acme",
    })
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "DNS campaign", "list_id": list_resp.json()["id"], **CAN_TEMPLATE,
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
        return {"client": client, "tenant_id": tenant_id, "app": app,
                "message_id": str(msg.id), "secret": info["secret"],
                "contact_id": str(msg.contact_id), "user_id": info["user_id"]}



def _save_dns(app, tenant_id, mode):
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant_id)
        repo = tenant_repository(session, tenant_id, cipher=app.state.cipher)
        tenant = session.get(Tenant, uuid.UUID(tenant_id))
        dns_settings.save_dns_settings(
            repo, tenant, domain="acme.example", selector="sel1", mode=mode,
            actor_id=None,
        )


def _message(owner_engine, tenant_id, message_id):
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return session.get(Message, uuid.UUID(message_id))


def test_dns_settings_validation_audit_and_portal_dns(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, owner_engine, monkeypatch, fixed_clock)
    client = ctx["client"]
    # Let the initial enrolment elevation expire so step-up is genuinely tested.
    fixed_clock.advance(601)
    no_step = post_json(client, "/settings/dns", {
        "domain": "acme.example", "selector": "sel1", "mode": "hold",
    })
    assert no_step.status_code == 403 and no_step.json()["error"] == "step_up_required"
    step_up(client, ctx["secret"], fixed_clock)
    bad_domain = post_json(client, "/settings/dns", {
        "domain": "evil.example", "selector": "sel1", "mode": "hold",
    })
    assert bad_domain.status_code == 422
    bad_selector = post_json(client, "/settings/dns", {
        "domain": "acme.example", "selector": "bad selector!", "mode": "hold",
    })
    assert bad_selector.status_code == 422
    bad_mode = post_json(client, "/settings/dns", {
        "domain": "acme.example", "selector": "sel1", "mode": "broken",
    })
    assert bad_mode.status_code == 422
    ok = post_json(client, "/settings/dns", {
        "domain": "acme.example", "selector": "sel1", "mode": "hold",
    })
    assert ok.status_code == 303, ok.text
    assert "notice=dns_updated" in ok.headers["location"]
    # Unsafe `next` values (scheme-relative, backslash, controls, absolute URL)
    # are rejected in favour of the internal fallback.
    for bad_next in (
        "//evil.example/path", "/settings\\evil", "/settings/dns\r\nX-Bad: 1",
        "https://evil.example/",
    ):
        redirected = post_json(client, "/settings/dns", {
            "domain": "acme.example", "selector": "sel1", "mode": "hold",
            "next": bad_next,
        })
        assert redirected.status_code == 303, redirected.text
        assert redirected.headers["location"] == "/settings/dns?notice=dns_updated", (
            bad_next, redirected.headers["location"]
        )
    safe_next = post_json(client, "/settings/dns", {
        "domain": "acme.example", "selector": "sel1", "mode": "hold",
        "next": "/settings/dns?tab=ok",
    })
    assert safe_next.status_code == 303
    assert safe_next.headers["location"] == "/settings/dns?tab=ok"
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        row = session.get(Setting, (uuid.UUID(ctx["tenant_id"]), "dns"))
        assert row is not None and row.value_json == {
            "domain": "acme.example", "selector": "sel1", "mode": "hold",
        }
        audit = session.scalars(select(AuditLog).where(
            AuditLog.action == "dns.settings_updated"
        )).all()
        assert audit
        assert "acme.example" in str(audit[0].after_json)
    # Portal check=1 uses the injected resolver and never claims compliance.
    class _Answer:
        def __init__(self, text):
            self.text = text
            self.ttl = 300

        def to_text(self):
            return self.text

    class _Resolver:
        def resolve(self, name, rdtype, **kwargs):
            import dns.resolver

            if name == "acme.example" and rdtype == "TXT":
                return [_Answer("v=spf1 -all")]
            if "domainkey" in name:
                return [_Answer("v=DKIM1; k=rsa; p=abc")]
            if name == "acme.example" or name == "_dmarc.acme.example":
                return [_Answer("v=DMARC1; p=reject")]
            raise dns.resolver.NXDOMAIN()

    ctx["app"].state.dns_resolver = _Resolver()
    page = client.get("/settings/dns?check=1")
    assert page.status_code == 200
    text_body = page.text.lower()
    assert "acme.example" in text_body
    assert "compliant" not in text_body
    client.close()
    ctx["app"].state.engine.dispose()


def test_warn_mode_allows_approval_preflight_and_outbox(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, owner_engine, monkeypatch, fixed_clock)
    _save_dns(ctx["app"], ctx["tenant_id"], "warn")
    monkeypatch.setattr(dns_settings, "check_dns", lambda *a, **k: BLOCKING)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=ctx["message_id"],
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is True, outcome
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        payload, _retry = lease_next(
            repo, engine, ctx["app"].state.cipher, token_id=None,
            now=fixed_clock.now, settings=ctx["app"].state.settings,
        )
        assert payload is not None and payload["id"] == ctx["message_id"]
    ctx["app"].state.engine.dispose()


def test_hold_mode_blocks_approval_preflight_and_outbox(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, owner_engine, monkeypatch, fixed_clock)
    _save_dns(ctx["app"], ctx["tenant_id"], "hold")
    monkeypatch.setattr(dns_settings, "check_dns", lambda *a, **k: BLOCKING)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=ctx["message_id"],
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is False and outcome.state == "held"
        assert outcome.reason_code == "dns_not_configured"
    row = _message(owner_engine, ctx["tenant_id"], ctx["message_id"])
    assert row is not None and row.state == "held" and row.error == "dns_not_configured"
    # Preflight holds an already-approved message when DNS becomes incomplete.
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        m = session.get(Message, uuid.UUID(ctx["message_id"]))
        m.state = "approved"
        m.error = None
        session.commit()
    counts = dispatch_once(
        ctx["app"].state.engine, ctx["app"].state.settings,
        ctx["app"].state.cipher, fixed_clock.now,
    )
    assert counts["preflighted"] >= 1
    row = _message(owner_engine, ctx["tenant_id"], ctx["message_id"])
    assert row is not None and row.state == "held" and row.error == "dns_not_configured"
    # Outbox lease also refuses to hand out a held/incomplete DNS message.
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        m = session.get(Message, uuid.UUID(ctx["message_id"]))
        m.state = "approved"
        m.error = None
        session.commit()
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        payload, _retry = lease_next(
            repo, engine, ctx["app"].state.cipher, token_id=None,
            now=fixed_clock.now, settings=ctx["app"].state.settings,
        )
        assert payload is None
    row = _message(owner_engine, ctx["tenant_id"], ctx["message_id"])
    assert row is not None and row.state == "held" and row.error == "dns_not_configured"
    ctx["app"].state.engine.dispose()


def test_hold_mode_resolver_error_and_complete_records(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, owner_engine, monkeypatch, fixed_clock)
    _save_dns(ctx["app"], ctx["tenant_id"], "hold")
    monkeypatch.setattr(
        dns_settings, "check_dns",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("resolver down")),
    )
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=ctx["message_id"],
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is False and outcome.state == "held"
        assert outcome.reason_code == "dns_unavailable"
    # Complete records allow approval and leasing in hold mode.
    with Session(owner_engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        m = session.get(Message, uuid.UUID(ctx["message_id"]))
        m.state = "draft"
        m.error = None
        session.commit()
    monkeypatch.setattr(dns_settings, "check_dns", lambda *a, **k: COMPLETE)
    # A softfail warning is blocking in hold mode as well.
    softfail = {
        "spf": {"status": "found", "summary": "SPF record found",
                "records": [], "warnings": ["spf_soft"]},
        "dkim": {"status": "found", "summary": "DKIM record found",
                 "records": [], "warnings": []},
        "dmarc": {"status": "found", "summary": "DMARC record found",
                  "records": [], "warnings": []},
        "warnings": ["spf_soft"], "errors": [],
    }
    monkeypatch.setattr(dns_settings, "check_dns", lambda *a, **k: softfail)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        from larcombe_core.db.models import Tenant

        tenant = session.get(Tenant, uuid.UUID(ctx["tenant_id"]))
        assert dns_settings.dns_hold_for_tenant(repo, tenant) == "dns_not_configured"
    monkeypatch.setattr(dns_settings, "check_dns", lambda *a, **k: COMPLETE)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=ctx["message_id"],
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is True
        payload, _retry = lease_next(
            repo, engine, ctx["app"].state.cipher, token_id=None,
            now=fixed_clock.now, settings=ctx["app"].state.settings,
        )
        assert payload is not None and payload["id"] == ctx["message_id"]
    ctx["app"].state.engine.dispose()


def test_hold_mode_missing_dns_settings_blocks(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    ctx = _setup(g3_real_settings, owner_engine, monkeypatch, fixed_clock)
    _save_dns(ctx["app"], ctx["tenant_id"], "hold")
    # Clear the selector while keeping hold mode => not configured.
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        row = session.get(Setting, (uuid.UUID(ctx["tenant_id"]), "dns"))
        row.value_json = {"domain": "acme.example", "selector": "", "mode": "hold"}
        session.commit()
    monkeypatch.setattr(dns_settings, "check_dns", lambda *a, **k: COMPLETE)
    with Session(ctx["app"].state.engine) as session:
        bind_tenant(session, ctx["tenant_id"])
        repo = tenant_repository(session, ctx["tenant_id"], cipher=ctx["app"].state.cipher)
        engine = ComplianceEngine(repo, ctx["app"].state.cipher)
        outcome = approve_message(
            repo, engine, ctx["app"].state.cipher, message_id=ctx["message_id"],
            actor_id=ctx["user_id"], now=fixed_clock.now,
        )
        assert outcome.approved is False and outcome.state == "held"
        assert outcome.reason_code == "dns_not_configured"
    ctx["app"].state.engine.dispose()
