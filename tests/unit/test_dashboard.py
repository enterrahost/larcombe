"""Dashboard aggregation, DNS setup-health scoring, and home/guide routes."""

from __future__ import annotations

import base64
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from larcombe_core import clock as clock_module
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.dashboard import (
    FAILURE_CATEGORIES,
    SUPPRESSION_REASONS,
    build_dashboard,
    dns_health_scores,
)
from larcombe_core.db.models import (
    Campaign,
    DeliveryEvent,
    Message,
    ReplyEvent,
    Tenant,
)
from larcombe_core.db.repository import tenant_repository
from larcombe_core.g6 import dns_check
from larcombe_core.services.identity import create_tenant

pytestmark = pytest.mark.gate_g8

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
from g3_helpers import enrol  # noqa: E402

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
CUTOFF = NOW - timedelta(days=30)


def _require_test_url(env_name: str) -> str:
    url = os.environ.get(env_name)
    if not url:
        raise RuntimeError(f"{env_name} is required for dashboard DB tests")
    if not url.rsplit("/", 1)[-1].split("?", 1)[0].endswith("_test"):
        raise RuntimeError(f"{env_name} must name a *_test database")
    return url


@pytest.fixture(scope="session")
def dashboard_db():
    owner_url = _require_test_url("TEST_DATABASE_URL")
    app_url = _require_test_url("TEST_APP_DATABASE_URL")
    engine = create_engine(owner_url, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            conn.execute(text("DROP SCHEMA IF EXISTS larcombe CASCADE"))
            conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
            conn.execute(text("CREATE SCHEMA public"))
        cfg = AlembicConfig(str(ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(ROOT / "migrations"))
        cfg.set_main_option("sqlalchemy.url", owner_url)
        alembic_command.upgrade(cfg, "head")
    finally:
        engine.dispose()
    return {"owner_url": owner_url, "app_url": app_url}


@pytest.fixture(scope="session")
def owner_engine(dashboard_db):
    engine = create_engine(dashboard_db["owner_url"])
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def app_engine(dashboard_db):
    engine = create_engine(dashboard_db["app_url"])
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def cipher():
    return FieldCipher(
        master_key=base64.b64decode(base64.b64encode(b"0" * 32)),
        blind_index_key=base64.b64decode(base64.b64encode(b"1" * 32)),
        key_id="test-key",
        key_version=1,
    )


@pytest.fixture(scope="session")
def settings(dashboard_db):
    return Settings(
        database_url=dashboard_db["app_url"],
        admin_database_url=dashboard_db["owner_url"],
        origin="http://localhost:8000",
        rp_id="localhost",
        root_path="",
        web_dir=ROOT / "web",
        session_secret="s" * 48,
        master_key=base64.b64encode(b"0" * 32).decode(),
        blind_index_key=base64.b64encode(b"1" * 32).decode(),
        key_id="test-key",
        key_version=1,
        allowed_ips="127.0.0.1/32,::1/128",
        trusted_proxy_ips="",
        cookie_secure=False,
    )


@pytest.fixture(autouse=True)
def _clean(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE audit_log, audit_chain_heads, tenants, users, "
            "login_attempts, auth_challenges RESTART IDENTITY CASCADE"
        ))
        conn.execute(text("UPDATE audit_meta SET initialized = true"))
    yield
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE audit_log, audit_chain_heads, tenants, users, "
            "login_attempts, auth_challenges RESTART IDENTITY CASCADE"
        ))
        conn.execute(text("UPDATE audit_meta SET initialized = true"))


def _make_tenant(owner_engine, slug: str, *, domains: list[str] | None = None) -> str:
    with Session(owner_engine) as session:
        tenant = create_tenant(
            session,
            slug=slug,
            display_name=slug,
            legal_name=f"{slug} legal",
            sending_domains=domains or ["acme.example"],
        )
        session.commit()
        return str(tenant.id)


def _seed_base(repo, cipher):
    policy = repo.add_policy(
        name="CAN-SPAM", module_id="can-spam", strictness=10, sticky_mark=None,
        config={"postal_address": "1 Test Road", "opt_out_line": "Reply STOP"},
    )
    list_row = repo.add_list("Prospects", policy_id=policy.id)
    contact = repo.add_contact(
        email="alice@acme.example", first_name="Alice", company="Acme Co",
    )
    repo.add_list_member(list_row.id, contact.id)
    campaign = repo.add_campaign(
        list_id=list_row.id, policy_id=policy.id, name="Campaign",
        message_kind="sequence", template_json={"subject": "Hi", "body": "Hello"},
    )
    return policy, list_row, contact, campaign


def _add_message(repo, campaign, contact, policy, *, state: str, **values) -> Message:
    message = repo.add_message(
        campaign_id=campaign.id,
        contact_id=contact.id,
        policy_id=policy.id,
        message_kind="sequence",
        subject="Hi",
        body="Hello",
    )
    repo.update(Message, message.id, state=state, **values)
    repo.session.flush()
    return message


def _add_event(repo, message, code, *, reported_at, key_suffix="1"):
    event = DeliveryEvent(
        id=uuid.uuid4(),
        tenant_id=repo.tenant_id,
        message_id=message.id,
        status="failed",
        definitive=True,
        idempotency_key=f"evt-{message.id}-{key_suffix}",
        raw_json={} if code is None else {"error_code": code},
        reported_at=reported_at,
    )
    return repo.add(event)


def _reply(repo, message, intent, received_at, *, quarantined=False):
    reply_id = uuid.uuid4()
    key_id, key_version = repo.cipher.key_metadata(repo.tenant_id)
    reply = ReplyEvent(
        id=reply_id,
        tenant_id=repo.tenant_id,
        message_id=None if quarantined else message.id,
        from_email_hash=repo.cipher.email_hash("x@example.test"),
        intent=intent,
        body_enc=None,
        key_id=key_id,
        key_version=key_version,
        evidence_ref=f"reply:{reply_id}",
        idempotency_key=f"reply-{reply_id}",
        provider_message_id=f"<{reply_id}@example.test>",
        received_at=received_at,
    )
    return repo.add(reply)


def _dns_resolver(domain: str, *, spf="v=spf1 -all",
                  dkim="v=DKIM1; k=rsa; p=" + "A" * 40,
                  dmarc="v=DMARC1; p=reject"):
    class Answer:
        def __init__(self, value):
            self.value = value
            self.ttl = 300

        def to_text(self):
            return self.value

    class Resolver:
        def resolve(self, name, rdtype, **kwargs):
            import dns.resolver

            if name == domain and rdtype == "TXT" and spf is not None:
                return [Answer(spf)]
            if name == f"sel._domainkey.{domain}" and rdtype == "TXT" and dkim is not None:
                return [Answer(dkim)]
            if name == f"_dmarc.{domain}" and rdtype == "TXT" and dmarc is not None:
                return [Answer(dmarc)]
            raise dns.resolver.NXDOMAIN()

    return Resolver()


def test_dns_health_scores_matrix_and_default_resolver_bounds(monkeypatch) -> None:
    perfect = {
        "spf": {"status": "found", "warnings": []},
        "dkim": {"status": "found", "warnings": []},
        "dmarc": {"status": "found", "warnings": []},
        "errors": [],
    }
    assert dns_health_scores(perfect) == {
        "spf": {"score": 100, "status": "ok"},
        "dkim": {"score": 100, "status": "ok"},
        "dmarc": {"score": 100, "status": "ok"},
        "overall": {"score": 100, "status": "ok"},
    }

    def result(
        spf_warnings=(), dkim_warnings=(), dmarc_warnings=(), errors=(),
        spf_status="found", dkim_status="found", dmarc_status="found",
    ):
        return {
            "spf": {"status": spf_status,
                    "warnings": list(spf_warnings)},
            "dkim": {"status": dkim_status,
                     "warnings": list(dkim_warnings)},
            "dmarc": {"status": dmarc_status,
                      "warnings": list(dmarc_warnings)},
            "errors": list(errors),
        }

    assert dns_health_scores(result(spf_warnings=["spf_permissive"]))["spf"] == {
        "score": 25, "status": "warn",
    }
    for warning in ("spf_soft", "spf_no_all", "spf_lookup_limit"):
        assert dns_health_scores(result(spf_warnings=[warning]))["spf"]["score"] == 70
    for warning in ("spf_missing", "spf_malformed", "spf_multiple"):
        status = "not_found" if warning == "spf_missing" else (
            "error" if warning == "spf_malformed" else "found"
        )
        assert dns_health_scores(
            result(spf_warnings=[warning], spf_status=status)
        )["spf"] == {
            "score": 0, "status": "fail",
        }
    for warning in ("dkim_missing", "dkim_malformed", "dkim_multiple", "dkim_revoked"):
        assert dns_health_scores(result(dkim_warnings=[warning]))["dkim"]["score"] == 0
    assert dns_health_scores(result(dmarc_warnings=["dmarc_policy_none"]))["dmarc"] == {
        "score": 65, "status": "warn",
    }
    for warning in ("dmarc_missing", "dmarc_malformed", "dmarc_multiple"):
        assert dns_health_scores(result(dmarc_warnings=[warning]))["dmarc"]["score"] == 0
    no_warning_flags = {
        "spf": {"status": "found", "warnings": []},
        "dkim": {"status": "found", "warnings": []},
        "dmarc": {"status": "found", "warnings": ["dmarc_pct_partial"]},
        "errors": [],
    }
    assert dns_health_scores(no_warning_flags)["dmarc"] == {"score": 80, "status": "warn"}
    none_partial = {
        "spf": {"status": "found", "warnings": []},
        "dkim": {"status": "found", "warnings": []},
        "dmarc": {"status": "found", "warnings": ["dmarc_policy_none", "dmarc_pct_partial"]},
        "errors": [],
    }
    assert dns_health_scores(none_partial)["dmarc"] == {"score": 45, "status": "warn"}
    unresolved = {
        "spf": {"status": "found", "warnings": []},
        "dkim": {"status": "found", "warnings": []},
        "dmarc": {"status": "found", "warnings": []},
        "errors": ["dns_unresolved"],
    }
    assert dns_health_scores(unresolved) == {
        "spf": {"score": 0, "status": "fail"},
        "dkim": {"score": 0, "status": "fail"},
        "dmarc": {"score": 0, "status": "fail"},
        "overall": {"score": 0, "status": "fail"},
    }
    assert dns_health_scores(result(spf_warnings=["spf_permissive"]))["overall"] == {
        "score": 75, "status": "warn",
    }
    assert dns_health_scores(result(dkim_warnings=["dkim_missing"]))["overall"] == {
        "score": 67, "status": "fail",
    }
    assert dns_health_scores(None)["overall"] == {"score": 0, "status": "fail"}

    class Resolver:
        timeout = None
        lifetime = None

    made = {}

    def factory():
        instance = Resolver()
        made["resolver"] = instance
        return instance

    monkeypatch.setattr(dns_check, "_RESOLVER_OVERRIDE", None)
    monkeypatch.setattr(dns_check.dns.resolver, "Resolver", factory)
    resolver = dns_check._default_resolver()
    assert resolver is made["resolver"]
    assert resolver.timeout == 1.5 and resolver.lifetime == 2.5


def test_build_dashboard_exact_counts_and_tenant_isolation(
    owner_engine, cipher, settings
) -> None:
    tenant_a = _make_tenant(owner_engine, "dash-a")
    tenant_b = _make_tenant(owner_engine, "dash-b")
    domain_a = f"dash-{uuid.uuid4().hex[:8]}.example"
    with Session(owner_engine) as session:
        tenant_obj = session.get(Tenant, uuid.UUID(tenant_a))
        tenant_obj.sending_domains = [domain_a]
        session.commit()

    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_a, cipher=cipher)
        policy1, list1, contact1, campaign1 = _seed_base(repo, cipher)
        policy2 = repo.add_policy(
            name="POPIA", module_id="popia", strictness=50, sticky_mark="popia",
            config={"legal_name": "Acme", "postal_address": "1 Road",
                    "opt_out_line": "Reply STOP"},
        )
        policy_disabled = repo.add_policy(
            name="Disabled", module_id="can-spam", strictness=10, sticky_mark=None,
            config={"postal_address": "1 Road", "opt_out_line": "Reply STOP"},
        )
        repo.update(
            type(policy_disabled), policy_disabled.id,
            disabled_at=NOW - timedelta(days=1),
        )
        list2 = repo.add_list("Second list", policy_id=policy2.id)
        # Audience contacts: alice/bob same company, carol free-mail, dave other,
        # eve alias-class company, frank/henry active.
        bob = repo.add_contact(email="bob@acme.example", first_name="Bob", company="Acme Co")
        carol = repo.add_contact(email="carol@gmail.com", first_name="Carol", company="Gmail")
        dave = repo.add_contact(email="dave@other.example", first_name="Dave", company="Other")
        eve = repo.add_contact(email="eve@alias.example", first_name="Eve", company="Alias Co")
        frank = repo.add_contact(email="frank@active.example", first_name="Frank", company="Active")
        henry = repo.add_contact(email="henry@active.example", first_name="Henry", company="Active")
        repo.add_list_member(list2.id, bob.id)
        for contact in (carol, dave, eve, frank, henry):
            repo.add_list_member(list1.id, contact.id)
        repo.add_company_alias(domain="alias.example", canonical_company_key="c:acme-group")

        # Permanent suppressions: opt_out alice (email+company), negative carol,
        # hard_bounce dave, complaint via eve's alias-class canonical key, and
        # manual/legal/imported rows with no contact.
        repo.record_suppression(email="alice@acme.example", reason="opt_out")
        repo.record_suppression(email="carol@gmail.com", reason="negative_reply")
        repo.record_suppression(email="dave@other.example", reason="hard_bounce")
        repo.add_never_mail(
            recipient_scope="company", recipient_key="c:acme-group", reason="complaint"
        )
        for address, reason in (
            ("manual@x.test", "manual_suppression"),
            ("imported@x.test", "imported_suppression"),
        ):
            repo.add_never_mail(
                recipient_scope="email",
                recipient_key=f"e:{cipher.email_hash(address)}",
                reason=reason,
            )
        repo.add_never_mail(
            recipient_scope="company", recipient_key="d:held.example", reason="legal_hold"
        )

        # Campaign statuses.
        statuses = ("active", "paused", "archived")
        for status in statuses:
            campaign = repo.add_campaign(
                list_id=list1.id, policy_id=policy1.id, name=f"Campaign {status}",
                message_kind="sequence", template_json={"subject": "Hi", "body": "Hello"},
            )
            repo.update(Campaign, campaign.id, status=status)
        # The seeded campaign is draft; total is 4.

        # Messages: one of each state plus cutoff checks.
        _add_message(repo, campaign1, frank, policy1, state="draft")
        _add_message(repo, campaign1, frank, policy1, state="approved")
        _add_message(repo, campaign1, frank, policy1, state="dispatched")
        sent = _add_message(
            repo, campaign1, frank, policy1, state="sent", sent_at=CUTOFF
        )
        replied = _add_message(
            repo, campaign1, frank, policy1, state="replied",
            sent_at=CUTOFF - timedelta(seconds=1),
        )
        _add_message(repo, campaign1, frank, policy1, state="possibly_sent")
        _add_message(repo, campaign1, frank, policy1, state="held")
        _add_message(repo, campaign1, frank, policy1, state="pending_review")
        failed = _add_message(
            repo, campaign1, frank, policy1, state="failed", updated_at=CUTOFF
        )
        _add_event(repo, failed, "smtp_recipient_rejected", reported_at=NOW)

        # Replies: 3 positive (one quarantined, one old), 1 each of the rest.
        _reply(repo, sent, "positive", NOW - timedelta(days=1))
        _reply(repo, replied, "positive", NOW - timedelta(days=31))
        _reply(repo, sent, "positive", NOW - timedelta(days=2), quarantined=True)
        _reply(repo, replied, "negative", NOW - timedelta(days=1))
        _reply(repo, replied, "opt_out", NOW - timedelta(days=1))
        _reply(repo, replied, "auto_reply", NOW - timedelta(days=40))
        _reply(repo, replied, "unknown", NOW - timedelta(days=1))

        repo.put_setting(
            "dns", {"domain": domain_a, "selector": "sel", "mode": "warn"}
        )
        session.commit()
        tenant_obj = session.get(Tenant, uuid.UUID(tenant_a))

        dashboard = build_dashboard(
            repo,
            tenant_obj,
            now=NOW,
            settings=settings,
            dns_resolver=_dns_resolver(domain_a),
        )
        assert set(dashboard) == {
            "audience", "suppression", "campaigns", "messages", "replies",
            "delivery_failures", "pacing", "dns",
        }
        assert dashboard["audience"] == {
            "lists": 2,
            "list_memberships": 7,
            "contacts": 7,
            "contacts_active": 2,
            "contacts_suppressed": 5,
            "policies": 2,
        }
        assert dashboard["suppression"] == {
            "unique_recipients": 8,
            "email_addresses": 5,
            "companies": 3,
            "rules": 8,
            "opt_outs": 1,
            "by_reason": {
                "opt_out": 2,
                "negative_reply": 1,
                "hard_bounce": 1,
                "complaint": 1,
                "manual_suppression": 1,
                "legal_hold": 1,
                "imported_suppression": 1,
            },
        }
        assert set(dashboard["suppression"]["by_reason"]) == set(SUPPRESSION_REASONS)
        assert dashboard["campaigns"] == {
            "active": 1, "draft": 1, "paused": 1, "archived": 1, "total": 4,
        }
        assert dashboard["messages"] == {
            "draft": 1,
            "approved": 1,
            "dispatched": 1,
            "sent": 1,
            "replied": 1,
            "possibly_sent": 1,
            "held": 1,
            "pending_review": 1,
            "failed": 1,
            "sent_30d": 1,
            "failed_30d": 1,
            "delivery_rate_30d": 0.5,
        }
        assert dashboard["replies"] == {
            "total": 7,
            "positive": 3,
            "negative": 1,
            "opt_out": 1,
            "auto_reply": 1,
            "unknown": 1,
            "positive_30d": 2,
            "quarantined": 1,
        }
        assert dashboard["delivery_failures"] == {
            "total": 1,
            "categories": {
                "recipient_rejected": 1,
                "sender_rejected": 0,
                "data_rejected": 0,
                "temporary": 0,
                "connection_auth": 0,
                "other": 0,
            },
        }
        assert set(dashboard["delivery_failures"]["categories"]) == set(FAILURE_CATEGORIES)
        assert dashboard["pacing"] == {
            "per_hour": 20, "daily_cap": 200, "timezone": "UTC",
        }
        dns = dashboard["dns"]
        assert dns["configured"] is True
        assert dns["domain"] == domain_a and dns["selector"] == "sel"
        assert dns["error"] is None
        assert dns["result"] is not None
        assert dns["scores"] == {
            "spf": {"score": 100, "status": "ok"},
            "dkim": {"score": 100, "status": "ok"},
            "dmarc": {"score": 100, "status": "ok"},
            "overall": {"score": 100, "status": "ok"},
        }

    # Tenant B has its own rows and must not change tenant A's dashboard.
    with Session(owner_engine) as session:
        repo_b = tenant_repository(session, tenant_b, cipher=cipher)
        _seed_base(repo_b, cipher)
        repo_b.record_suppression(email="alice@acme.example", reason="complaint")
        repo_b.put_setting(
            "dns", {"domain": "tenant-b.example", "selector": "b", "mode": "warn"}
        )
        session.commit()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_a, cipher=cipher)
        tenant_obj = session.get(Tenant, uuid.UUID(tenant_a))
        again = build_dashboard(
            repo, tenant_obj, now=NOW, settings=settings,
            dns_resolver=_dns_resolver(domain_a),
        )
        for key in (
            "audience", "suppression", "campaigns", "messages", "replies",
            "delivery_failures", "pacing",
        ):
            assert again[key] == dashboard[key]
        assert again["dns"]["scores"] == dashboard["dns"]["scores"]
    with Session(owner_engine) as session:
        repo_b = tenant_repository(session, tenant_b, cipher=cipher)
        tenant_b_obj = session.get(Tenant, uuid.UUID(tenant_b))
        other = build_dashboard(
            repo_b, tenant_b_obj, now=NOW, settings=settings,
            dns_resolver=_dns_resolver("tenant-b.example", spf="v=spf1 ~all"),
        )
        assert other["audience"]["lists"] == 1
        assert other["audience"]["contacts"] == 1
        assert other["audience"]["contacts_suppressed"] == 1
        assert other["suppression"]["rules"] == 1
        assert other["suppression"]["by_reason"]["complaint"] == 1
        assert other["dns"]["scores"]["spf"] == {"score": 70, "status": "warn"}


def test_delivery_failure_categories_latest_event_and_temporary_4xx(
    owner_engine, cipher, settings
) -> None:
    tenant = _make_tenant(owner_engine, "dash-failures")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        policy, _list, contact, campaign = _seed_base(repo, cipher)

        def failed_message():
            return _add_message(
                repo, campaign, contact, policy, state="failed",
                updated_at=NOW,
            )

        def event(message, code, *, reported_at, suffix):
            _add_event(repo, message, code, reported_at=reported_at, key_suffix=suffix)

        m1 = failed_message()
        event(m1, "smtp_recipient_rejected", reported_at=NOW - timedelta(hours=2), suffix="a")
        m2 = failed_message()
        event(m2, "smtp_sender_rejected", reported_at=NOW - timedelta(hours=2), suffix="a")
        m3a = failed_message()
        event(m3a, "smtp_data_rejected", reported_at=NOW - timedelta(hours=2), suffix="a")
        m3b = failed_message()
        event(m3b, "smtp_5xx", reported_at=NOW - timedelta(hours=2), suffix="a")
        m4 = failed_message()
        event(m4, "smtp_4xx", reported_at=NOW - timedelta(hours=2), suffix="a")
        m5 = failed_message()
        event(m5, "smtp_tls_failed", reported_at=NOW - timedelta(hours=2), suffix="a")
        m6 = failed_message()
        event(m6, "smtp_recipient_rejected", reported_at=NOW - timedelta(hours=3), suffix="old")
        event(m6, "smtp_4xx", reported_at=NOW - timedelta(hours=1), suffix="new")
        failed_message()  # no delivery event -> other
        m8 = failed_message()
        event(m8, None, reported_at=NOW - timedelta(hours=2), suffix="none")
        m9 = failed_message()
        event(m9, "smtp_unknown_new_code", reported_at=NOW - timedelta(hours=2), suffix="a")

        session.commit()
        dashboard = build_dashboard(repo, session.get(Tenant, uuid.UUID(tenant)),
                                    now=NOW, settings=settings)
        assert dashboard["messages"]["failed"] == 10
        assert dashboard["messages"]["failed_30d"] == 10
        assert dashboard["delivery_failures"] == {
            "total": 10,
            "categories": {
                "recipient_rejected": 1,
                "sender_rejected": 1,
                "data_rejected": 2,
                "temporary": 2,
                "connection_auth": 1,
                "other": 3,
            },
        }
        assert dashboard["delivery_failures"]["categories"]["data_rejected"] == 2
        assert dashboard["delivery_failures"]["categories"]["temporary"] == 2


def test_dns_unconfigured_error_and_empty_30d(owner_engine, cipher, settings,
                                             monkeypatch) -> None:
    tenant = _make_tenant(owner_engine, "dash-dns")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        tenant_obj = session.get(Tenant, uuid.UUID(tenant))
        session.commit()
        empty = build_dashboard(repo, tenant_obj, now=NOW, settings=settings)
        assert empty["messages"]["delivery_rate_30d"] is None
        assert empty["dns"] == {
            "configured": False,
            "domain": "acme.example",
            "selector": "",
            "result": None,
            "scores": None,
            "error": None,
        }
        assert set(empty["suppression"]["by_reason"]) == set(SUPPRESSION_REASONS)
        assert all(value == 0 for value in empty["suppression"]["by_reason"].values())

        repo.put_setting(
            "dns", {"domain": "acme.example", "selector": "sel", "mode": "warn"}
        )
        session.commit()
        import larcombe_core.dashboard as dashboard_module

        monkeypatch.setattr(
            dashboard_module, "check_dns",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("resolver exploded")),
        )
        failed = build_dashboard(repo, tenant_obj, now=NOW, settings=settings)
        assert failed["dns"]["configured"] is True
        assert failed["dns"]["result"] is None
        assert failed["dns"]["scores"] is None
        assert failed["dns"]["error"] == "resolver exploded"


def test_home_renders_dashboard_and_guide_route(
    owner_engine, cipher, settings, monkeypatch
) -> None:
    class Clock:
        def __init__(self):
            self.value = NOW

        @property
        def now(self):
            return self.value

        def advance(self, seconds):
            self.value = self.value + timedelta(seconds=seconds)

    fixed_clock = Clock()
    monkeypatch.setattr(clock_module, "now", lambda: fixed_clock.now)
    info = enrol(
        settings, monkeypatch, fixed_clock,
        tenant_slug="dash-route", email="dash-owner@example.test",
    )
    client, app, tenant_id = info["client"], info["app"], info["tenant_id"]
    try:
        with Session(owner_engine) as session:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            policy, list_row, contact, campaign = _seed_base(repo, cipher)
            _add_message(
                repo, campaign, contact, policy, state="sent", sent_at=NOW,
            )
            repo.add_reply_event(
                message_id=None,
                intent="positive",
                from_email="quarantine@example.test",
                body="unmatched",
                idempotency_key="route-quarantine",
                provider_message_id="<route-quarantine@example.test>",
            )
            session.commit()

        home = client.get("/")
        assert home.status_code == 200, home.text
        assert "Dashboard" in home.text or "dashboard" in home.text.lower()
        guide = client.get("/guide")
        assert guide.status_code == 200, guide.text
        assert "Guide" in guide.text or "guide" in guide.text.lower()

        anonymous = TestClient(
            app, base_url="http://localhost:8000",
            client=("127.0.0.1", 50000), follow_redirects=False,
        )
        try:
            home_anon = anonymous.get("/")
            assert home_anon.status_code == 303
            assert home_anon.headers["location"] == "/login"
            guide_anon = anonymous.get("/guide")
            assert guide_anon.status_code == 303
            assert guide_anon.headers["location"] == "/login"
        finally:
            anonymous.close()
    finally:
        client.close()
        app.state.engine.dispose()
