"""G4 integration: compliance contract, loader, engine, CLI and admin surfaces."""

from __future__ import annotations

import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from g3_helpers import enrol, post_json
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_contracts import (
    CONTRACT_VERSION,
    CORE_CAPABILITIES,
    Decision,
    Effect,
    Explanation,
    GuardResult,
    Source,
)
from larcombe_core import g3
from larcombe_core.cli import main
from larcombe_core.compliance import loader
from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.compliance.loader import LoadedModule
from larcombe_core.compliance.upgrade import upgrade_policy
from larcombe_core.db.models import (
    AuditLog,
    ComplianceEvent,
    CompliancePolicy,
    Contact,
    DeliveryEvent,
    LedgerConsent,
    LedgerMark,
    LedgerNeverMail,
    LedgerOneShot,
    LedgerSendHold,
    List,
    ListMembership,
    Message,
)
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g4

POPIA_CONFIG = {
    "legal_name": "Acme (Pty) Ltd",
    "postal_address": "1 Test Street",
    "opt_out_line": "Reply STOP to opt out",
}
CAN_CONFIG = {
    "postal_address": "1 Test Street",
    "opt_out_line": "Reply STOP to opt out",
}
POPIA_SCOPE = "goods/services described in the approved consent request"
NEUTRAL_SUBJECT = "A question for Acme"
NEUTRAL_BODY = (
    "Hello,\n\n"
    "Acme (Pty) Ltd writes to ask whether you would be open to receiving information "
    "about the work we do. We are a small firm that helps local businesses with "
    "their records.\n\n"
    "If you are happy to hear more, please reply and let me know. If not, that is fine.\n\n"
    "Reply STOP to opt out.\n"
    "Acme (Pty) Ltd\n"
    "1 Test Street"
)
SALES_BODY = (
    "Hello,\n\n"
    "Acme (Pty) Ltd has a special offer: $99 discount and a free trial. "
    "Book a meeting today or visit https://example.test/offer to buy now.\n\n"
    "Reply STOP to opt out.\nAcme (Pty) Ltd\n1 Test Street"
)
STUB_SOURCE = Source(
    id="EX-1",
    title="Example official source",
    url="https://example.test/official",
    publisher="Example Regulator",
    official=True,
)


class StubModule:
    """Configurable pure-policy module object for engine failure-path tests."""

    def __init__(
        self,
        *,
        module_id: str = "example",
        version: str = "0.1.0",
        strictness: int = 50,
        sticky_mark: str | None = None,
        requires: frozenset[str] | None = None,
        assess=None,
        guard=None,
        on_event=None,
        explain=None,
    ) -> None:
        self.id = module_id
        self.version = version
        self.jurisdictions = ("US",)
        self.requires = requires or CORE_CAPABILITIES
        self.sources = (STUB_SOURCE,)
        self.SOURCES = self.sources
        self.policy_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": [],
            "properties": {"note": {"type": "string", "maxLength": 100}},
        }
        self.strictness = strictness
        self.sticky_mark = sticky_mark
        self.contract_version = CONTRACT_VERSION
        self.assess = assess or (lambda ctx: Decision(True, "ok"))
        self.content_guard = guard or (lambda ctx: GuardResult(True))
        self.on_event = on_event or (lambda event: ())
        self.explain = explain or (
            lambda code: Explanation("Stub static explanation.", ("EX-1",))
        )
        self.MODULE_METADATA = {
            "id": self.id,
            "version": self.version,
            "jurisdictions": self.jurisdictions,
            "requires": self.requires,
            "sources": self.sources,
            "SOURCES": self.SOURCES,
            "policy_schema": self.policy_schema,
            "strictness": self.strictness,
            "sticky_mark": self.sticky_mark,
            "contract_version": self.contract_version,
        }


class StubLoader:
    def __init__(self, *modules: StubModule) -> None:
        self.modules = list(modules)

    def get_loaded_module(self, module_id, *, version=None, entry_points=None):
        for module in self.modules:
            if module.id == module_id and (version is None or module.version == version):
                metadata = loader.build_module_metadata(module.MODULE_METADATA)
                return LoadedModule(
                    metadata=metadata,
                    module=module,
                    entry_point=module.id,
                    distribution=None,
                )
        return None


@pytest.fixture(autouse=True)
def _clean_g4_tables(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                "RESTART IDENTITY CASCADE"
            )
        )
    yield


def _session(owner_engine, tenant_id, cipher):
    session = Session(owner_engine)
    repo = tenant_repository(session, tenant_id, cipher=cipher)
    return session, repo


def _popia_policy(repo, *, name: str = "POPIA", module_id: str = "popia",
                  version: str = "0.1.0", config=None, strictness: int = 50,
                  sticky: str | None = "popia") -> CompliancePolicy:
    return repo.add_policy(
        name=name, module_id=module_id, module_version=version,
        module_contract_version="1", strictness=strictness, sticky_mark=sticky,
        config=dict(config if config is not None else POPIA_CONFIG),
    )


def _can_policy(repo, *, name: str = "CAN", version: str = "0.1.0"):
    return repo.add_policy(
        name=name, module_id="can-spam", module_version=version,
        module_contract_version="1", strictness=10, sticky_mark=None,
        config=dict(CAN_CONFIG),
    )


def _list(repo, policy: CompliancePolicy, name: str = "List") -> List:
    return repo.add_list(name, policy_id=policy.id)


def _contact(repo, email: str = "a@acme.example", *, first: str = "Ann"):
    return repo.add_contact(email=email, first_name=first, last_name="Tester",
                            company="Acme")


def _campaign(repo, list_row, policy, kind: str, name: str = "campaign"):
    return repo.add_campaign(
        list_id=list_row.id, policy_id=policy.id, name=name,
        message_kind=kind, template_json={"step": 1},
    )


def _message(repo, campaign, contact, policy, *, kind: str,
             subject: str = NEUTRAL_SUBJECT, body: str = NEUTRAL_BODY) -> Message:
    return repo.add_message(
        campaign_id=campaign.id, contact_id=contact.id, policy_id=policy.id,
        message_kind=kind, subject=subject, body=body, sending_domain="acme.example",
    )


def _reply(repo, message: Message, email: str, intent: str, *, evidence: str = "ev-1",
           body: str = "Yes"):
    return repo.add_reply_event(
        message_id=message.id, body=body, intent=intent, from_email=email,
        evidence_ref=evidence,
    )


def _audit_actions(owner_engine, tenant_id) -> list[str]:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return list(
            session.execute(
                select(AuditLog.action).where(AuditLog.tenant_id == tenant_id)
            ).scalars()
        )


def _events(owner_engine, tenant_id, event_type: str | None = None) -> list[ComplianceEvent]:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        stmt = select(ComplianceEvent).where(ComplianceEvent.tenant_id == tenant_id)
        if event_type is not None:
            stmt = stmt.where(ComplianceEvent.event_type == event_type)
        return list(session.scalars(stmt.order_by(ComplianceEvent.id)).all())


def _ledger(owner_engine, tenant_id, model):
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return list(session.scalars(select(model).where(model.tenant_id == tenant_id)).all())


# ---------------------------------------------------------------------------
# Acceptance clause 1: core with no modules creates tenant/list but no policy/send
# ---------------------------------------------------------------------------
def test_acceptance_1_no_modules_cannot_create_policy_or_send(
    g2_settings, owner_engine, cipher, make_tenant, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    monkeypatch.setattr(
        "larcombe_core.compliance.modules.available_modules", lambda: {}
    )
    monkeypatch.setattr(
        "larcombe_core.compliance.modules.get_module_metadata",
        lambda *args, **kwargs: None,
    )
    created_list = post_json(client, "/lists", {"name": "No modules list"})
    assert created_list.status_code == 201
    refused = post_json(
        client, "/policies",
        {"name": "No module", "module_id": "popia", "config": POPIA_CONFIG},
    )
    assert refused.status_code == 422
    assert refused.json()["error"] == "module_unavailable"
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(select(CompliancePolicy.id)) is None
    # A pre-existing pinned policy still cannot send without its module.
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo)
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader())
        outcome = engine.assess_message(message.id)
        assert outcome.allowed is False and outcome.state == "held"
        assert outcome.reason_code == "module_unavailable"
        assert outcome.source_ids == ()
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, message.id).state == "held"
    finally:
        session.close()
    client.close()
    info["app"].state.engine.dispose()


# ---------------------------------------------------------------------------
# Acceptance clauses 2, 6, 7: CAN-SPAM allowed; malformed/raise/unknown holds
# ---------------------------------------------------------------------------
def test_acceptance_2_can_spam_allows_sequence_and_malformed_holds(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _can_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo)
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "sequence")
        body = (
            "Hello Ann,\n\nWe have news about local records. "
            "Reply STOP to opt out.\nUnsubscribe: https://acme.example/u/test\n"
            "Acme\n1 Test Street"
        )
        message = _message(repo, campaign, contact, policy, kind="sequence", body=body)
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        outcome = engine.assess_message(message.id)
        assert outcome.allowed is True and outcome.state == "draft"
        assert outcome.reason_code == "sequence_allowed"
        assert outcome.module_id == "can-spam" and outcome.module_version == "0.1.0"
        assert outcome.source_ids
        guard = engine.guard_content(message.id)
        assert guard.ok is True and guard.state == "draft"
        events = _events(owner_engine, tenant_id)
        assert any(e.event_type == "assess" and e.module_version == "0.1.0" for e in events)
        assert any(e.event_type == "content_guard" and e.decision == "allowed" for e in events)

        # Malformed module response -> held, module_error event + audit, no fallback.
        bad_module = StubModule(
            module_id="example",
            version="0.1.0",
            sticky_mark=None,
            assess=lambda ctx: "not-a-decision",
        )
        bad_policy = _popia_policy(repo, name="Bad module policy", module_id="example",
                                   version="0.1.0", config={"note": "x"}, sticky=None)
        bad_list = _list(repo, bad_policy)
        bad_contact = _contact(repo, email="bad@other.example")
        repo.add_list_member(bad_list.id, bad_contact.id)
        bad_campaign = _campaign(repo, bad_list, bad_policy, "sequence")
        bad_message = _message(repo, bad_campaign, bad_contact, bad_policy, kind="sequence")
        session.commit()
        bad_engine = ComplianceEngine(repo, cipher, loader=StubLoader(bad_module))
        failed = bad_engine.assess_message(bad_message.id)
        assert failed.allowed is False and failed.state == "held"
        assert failed.reason_code == "module_error"
        assert failed.error == "invalid_decision"
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, bad_message.id).state == "held"
        assert any(e.event_type == "module_error" for e in _events(owner_engine, tenant_id))
        assert "compliance.module_error" in _audit_actions(owner_engine, tenant_id)

        # CAN-SPAM content guard failure holds and audits without claiming.
        bad_copy = _message(
            repo, campaign, contact, policy, kind="sequence",
            subject="Urgent update", body="No footer here. Buy now!",
        )
        session.commit()
        guarded = engine.guard_content(bad_copy.id)
        assert guarded.ok is False and guarded.state == "held"
        assert guarded.reasons
        assert guarded.source_ids
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, bad_copy.id).state == "held"
        assert "compliance.content_guard_failed" in _audit_actions(owner_engine, tenant_id)
    finally:
        session.close()


def test_acceptance_3_capability_removal_refuses_popia(
    owner_engine, cipher, make_tenant, monkeypatch
) -> None:
    assert len(CORE_CAPABILITIES) == 7
    reduced = CORE_CAPABILITIES - {"ledger.consent"}
    monkeypatch.setattr(loader, "CORE_CAPABILITIES", reduced)
    result = loader.discover_modules()
    assert "popia" not in result.modules
    assert "can-spam" in result.modules
    popia_diag = [d for d in result.diagnostics if d.entry_point == "popia"]
    assert popia_diag and "capability_missing: ledger.consent" in popia_diag[0].reason
    assert loader.get_loaded_module("popia") is None
    assert loader.get_module_metadata("popia") is None


def test_acceptance_6_and_7_exception_and_unknown_effect_hold(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()

    def _case(module: StubModule, email: str):
        session, repo = _session(owner_engine, tenant_id, cipher)
        try:
            policy = _popia_policy(repo, name=f"P-{email}", module_id="example",
                                   version="0.1.0", config={"note": "x"}, sticky=None)
            list_row = _list(repo, policy, name=f"L-{email}")
            contact = _contact(repo, email=email)
            repo.add_list_member(list_row.id, contact.id)
            campaign = _campaign(repo, list_row, policy, "consent_request")
            message = _message(repo, campaign, contact, policy, kind="consent_request")
            session.commit()
            engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))
            return engine.assess_message(message.id), message.id, policy.id
        finally:
            session.close()

    def _raise(ctx):
        raise RuntimeError("boom")

    raised, msg_id, _ = _case(StubModule(assess=_raise), "raise@example.test")
    assert raised.allowed is False and raised.state == "held"
    assert raised.reason_code == "module_error" and raised.error.startswith("exception:")
    with Session(owner_engine) as check:
        bind_tenant(check, tenant_id)
        assert check.get(Message, msg_id).state == "held"

    unknown = StubModule(
        assess=lambda ctx: Decision(
            True, "ok", (Effect("run_arbitrary_sql", {"sql": "drop table"}),)
        )
    )
    refused, msg2, _ = _case(unknown, "effect@example.test")
    assert refused.allowed is False and refused.state == "held"
    assert refused.reason_code == "module_error"
    assert refused.error and refused.error.startswith("unknown_effect:")
    with Session(owner_engine) as check:
        bind_tenant(check, tenant_id)
        assert check.get(Message, msg2).state == "held"
    assert "compliance.module_error" in _audit_actions(owner_engine, tenant_id)
    assert any(e.event_type == "module_error" for e in _events(owner_engine, tenant_id))


def test_missing_mandatory_claim_and_phase_invalid_effects_fail_closed(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    cases = [
        (
            StubModule(assess=lambda ctx: Decision(True, "ok")),  # no claim effect
            "missing_claim_one_shot",
        ),
        (
            StubModule(
                assess=lambda ctx: Decision(
                    True, "ok", (Effect("set_never_mail", {"reason": "opt_out"}),)
                )
            ),
            "phase_invalid:set_never_mail",
        ),
        (
            StubModule(
                assess=lambda ctx: Decision(
                    True, "ok", (Effect("claim_one_shot", {"channel": "sms"}),)
                )
            ),
            "invalid_effect_params",
        ),
        (
            StubModule(
                requires=CORE_CAPABILITIES - {"ledger.one_shot"},
                assess=lambda ctx: Decision(
                    True, "ok", (Effect("claim_one_shot", {"channel": "email"}),)
                ),
            ),
            "capability_missing:ledger.one_shot",
        ),
    ]
    for index, (module, expected_error) in enumerate(cases):
        session, repo = _session(owner_engine, tenant_id, cipher)
        try:
            email = f"case-{index}@acme.example"
            policy = _popia_policy(repo, name=f"Case {index}", module_id="example",
                                   version="0.1.0", config={"note": "x"}, sticky=None)
            list_row = _list(repo, policy, name=f"Case list {index}")
            contact = _contact(repo, email=email)
            repo.add_list_member(list_row.id, contact.id)
            campaign = _campaign(repo, list_row, policy, "consent_request")
            message = _message(repo, campaign, contact, policy, kind="consent_request")
            session.commit()
            outcome = ComplianceEngine(
                repo, cipher, loader=StubLoader(module)
            ).assess_message(message.id)
            assert outcome.allowed is False and outcome.state == "held"
            assert outcome.reason_code == "module_error"
            assert outcome.error == expected_error
            assert _ledger(owner_engine, tenant_id, LedgerOneShot) == []
        finally:
            session.close()


# ---------------------------------------------------------------------------
# POPIA one-shot lifecycle, guards, replies, consent
# ---------------------------------------------------------------------------
def test_popia_guard_assess_oneshot_events_and_consent(owner_engine, cipher, make_tenant) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="one@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher)

        # Guard does not claim; neutral copy passes.
        guard = engine.guard_content(message.id)
        assert guard.ok is True and guard.state == "draft"
        assert _ledger(owner_engine, tenant_id, LedgerOneShot) == []
        neutral_events = [
            e for e in _events(owner_engine, tenant_id, "content_guard")
            if e.message_id == message.id and e.decision == "allowed"
        ]
        assert neutral_events
        assert neutral_events[-1].reason_code == "content_guard_allowed"
        assert neutral_events[-1].explanation == "The content guard found no issues."
        # Sales copy fails with citations, holds the message, still no claim.
        sales = _message(
            repo, campaign, contact, policy, kind="consent_request",
            subject="Special offer", body=SALES_BODY,
        )
        session.commit()
        sales_guard = engine.guard_content(sales.id)
        assert sales_guard.ok is False and sales_guard.state == "held"
        assert {"link_not_allowed", "price_or_offer", "booking_cta"} <= set(
            sales_guard.reasons
        )
        assert sales_guard.source_ids
        assert _ledger(owner_engine, tenant_id, LedgerOneShot) == []
        assert "compliance.content_guard_failed" in _audit_actions(owner_engine, tenant_id)

        first = engine.assess_message(message.id)
        assert first.allowed is True and first.state == "draft"
        assert first.reason_code == "consent_request_allowed"
        assert first.module_id == "popia" and first.module_version == "0.1.0"
        assert first.effects == ("claim_one_shot",)
        claims = _ledger(owner_engine, tenant_id, LedgerOneShot)
        assert len(claims) == 1 and claims[0].state == "claimed"
        claim_id = claims[0].id
        # Re-assessment for the same message is idempotent and reuses the claim.
        again = engine.assess_message(message.id)
        assert again.allowed is True
        claims = _ledger(owner_engine, tenant_id, LedgerOneShot)
        assert len(claims) == 1 and claims[0].id == claim_id

        # Same company/alias class, different email -> core one_shot_used hold.
        same_company = _contact(repo, email="two@acme.example")
        repo.add_list_member(list_row.id, same_company.id)
        same_message = _message(repo, campaign, same_company, policy, kind="consent_request")
        # Different company is allowed its own claim.
        other_contact = _contact(repo, email="three@other.example")
        other_list = _list(repo, policy, name="Other list")
        repo.add_list_member(other_list.id, other_contact.id)
        other_message = _message(repo, campaign, other_contact, policy, kind="consent_request")
        session.commit()
        blocked = engine.assess_message(same_message.id)
        assert blocked.allowed is False and blocked.state == "held"
        assert blocked.reason_code == "one_shot_used"
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, same_message.id).state == "held"
        allowed_other = engine.assess_message(other_message.id)
        assert allowed_other.allowed is True
        assert len(_ledger(owner_engine, tenant_id, LedgerOneShot)) == 2

        # message_sent consumes the claim and creates the liftable hold; state unchanged.
        sent = engine.handle_event(
            "message_sent", message_id=message.id, delivery_outcome="provider_accepted"
        )
        assert sent.reply_matches_recipient is None
        assert "set_send_hold" in sent.effects
        claims = _ledger(owner_engine, tenant_id, LedgerOneShot)
        first_claim = next(c for c in claims if c.id == claim_id)
        assert first_claim.state == "consumed"
        assert first_claim.consumed_outcome == "provider_accepted"
        holds = _ledger(owner_engine, tenant_id, LedgerSendHold)
        assert len(holds) == 1 and holds[0].state == "held"
        assert holds[0].message_id == message.id and holds[0].one_shot_id == claim_id
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, message.id).state == "draft"
        # Replaying message_sent does not duplicate claims or holds.
        engine.handle_event(
            "message_sent", message_id=message.id, delivery_outcome="possibly_sent"
        )
        holds = _ledger(owner_engine, tenant_id, LedgerSendHold)
        assert len(holds) == 1
        assert len(_ledger(owner_engine, tenant_id, LedgerOneShot)) == 2

        # possibly_sent consumes the other company's claim and holds that exact email.
        sent2 = engine.handle_event(
            "message_sent", message_id=other_message.id, delivery_outcome="possibly_sent"
        )
        assert "set_send_hold" in sent2.effects
        claims = _ledger(owner_engine, tenant_id, LedgerOneShot)
        assert all(c.state == "consumed" for c in claims)
        assert len(_ledger(owner_engine, tenant_id, LedgerSendHold)) == 2

        # Definitive pre-acceptance failure releases a claimed one-shot and writes no hold.
        failed_contact = _contact(repo, email="failed@fourth.example")
        fourth_list = _list(repo, policy, name="Fourth")
        repo.add_list_member(fourth_list.id, failed_contact.id)
        failed_message = _message(repo, campaign, failed_contact, policy,
                                  kind="consent_request")
        session.commit()
        claimed = engine.assess_message(failed_message.id)
        assert claimed.allowed is True
        repo.add_delivery_event(
            message_id=failed_message.id,
            status="failed",
            definitive=True,
            idempotency_key="popia-definitive-failure",
        )
        session.commit()
        failed_outcome = engine.handle_event(
            "delivery_failed", message_id=failed_message.id
        )
        assert failed_outcome.reason_code is None
        released = [
            c for c in _ledger(owner_engine, tenant_id, LedgerOneShot)
            if c.message_id == failed_message.id
        ]
        assert len(released) == 1 and released[0].state == "released"
        assert all(
            h.message_id != failed_message.id
            for h in _ledger(owner_engine, tenant_id, LedgerSendHold)
        )
        assert any(
            e.message_id == failed_message.id
            for e in _ledger(owner_engine, tenant_id, DeliveryEvent)
        )
        # A released claim does not block a fresh consent request.
        fresh_message = _message(repo, campaign, failed_contact, policy,
                                 kind="consent_request")
        session.commit()
        fresh = engine.assess_message(fresh_message.id)
        assert fresh.allowed is True

        # Exact positive reply lifts the hold and grants exact-email consent for the scope.
        reply = _reply(repo, message, "one@acme.example", "positive")
        session.commit()
        reply_outcome = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=reply.id,
            replying_email="one@acme.example", intent="positive", evidence_ref="ev-1",
        )
        assert reply_outcome.reply_matches_recipient is True
        assert set(reply_outcome.effects) == {"lift_send_hold", "grant_consent"}
        holds = {h.message_id: h for h in _ledger(owner_engine, tenant_id, LedgerSendHold)}
        assert holds[message.id].state == "lifted"
        consents = _ledger(owner_engine, tenant_id, LedgerConsent)
        assert len(consents) == 1
        assert consents[0].email_hash == cipher.email_hash("one@acme.example")
        assert consents[0].scope == POPIA_SCOPE and consents[0].channel == "email"
        assert consents[0].reply_event_id == reply.id
        # Follow-up within scope is allowed and its normal content passes the guard.
        follow_campaign = _campaign(repo, list_row, policy, "follow_up", name="Follow")
        follow = _message(repo, follow_campaign, contact, policy, kind="follow_up",
                          subject="Following up", body=(
                              "Hello,\n\nAcme (Pty) Ltd is following up as agreed. "
                              "Reply STOP to opt out.\nAcme (Pty) Ltd"))
        session.commit()
        follow_outcome = engine.assess_message(follow.id)
        assert follow_outcome.allowed is True
        assert follow_outcome.reason_code == "follow_up_allowed"
        follow_guard = engine.guard_content(follow.id)
        assert follow_guard.ok is True

        # The second contact's hold is untouched; a positive reply lifts only that message's hold.
        assert holds[other_message.id].state == "held"
    finally:
        session.close()


def test_alias_and_non_matching_replies(owner_engine, cipher, make_tenant) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="alias.original@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        assert engine.assess_message(message.id).allowed is True
        engine.handle_event(
            "message_sent", message_id=message.id, delivery_outcome="provider_accepted"
        )
        repo.add_company_alias(domain="acme.example", canonical_company_key="c:acme")
        repo.add_company_alias(
            domain="alias.example", canonical_company_key="c:acme"
        )
        session.commit()
        alias_reply = _reply(repo, message, "person@alias.example", "positive")
        session.commit()
        outcome = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=alias_reply.id,
            replying_email="person@alias.example", intent="positive", evidence_ref="ev-1",
        )
        assert outcome.reply_matches_recipient is True
        assert set(outcome.effects) == {"lift_send_hold", "grant_consent"}
        hold = _ledger(owner_engine, tenant_id, LedgerSendHold)[0]
        assert hold.state == "lifted"  # original recipient's hold lifted
        consents = _ledger(owner_engine, tenant_id, LedgerConsent)
        assert len(consents) == 1
        assert consents[0].email_hash == cipher.email_hash("person@alias.example")
        assert consents[0].email_hash != cipher.email_hash("alias.original@acme.example")

        # A second contact with a hold gets a non-matching positive reply: quarantine.
        stranger_target = _contact(repo, email="target@second.example")
        second_list = _list(repo, policy, name="Second")
        repo.add_list_member(second_list.id, stranger_target.id)
        second_message = _message(repo, campaign, stranger_target, policy,
                                  kind="consent_request")
        session.commit()
        assert engine.assess_message(second_message.id).allowed is True
        engine.handle_event(
            "message_sent", message_id=second_message.id,
            delivery_outcome="possibly_sent",
        )
        stranger_reply = _reply(repo, second_message, "stranger@elsewhere.example", "positive")
        session.commit()
        quarantined = engine.handle_event(
            "replied", message_id=second_message.id, reply_event_id=stranger_reply.id,
            replying_email="stranger@elsewhere.example", intent="positive",
            evidence_ref="ev-1",
        )
        assert quarantined.quarantined is True
        assert quarantined.reply_matches_recipient is False
        assert quarantined.reason_code == "reply_quarantined"
        assert quarantined.effects == ()
        holds = {h.message_id: h for h in _ledger(owner_engine, tenant_id, LedgerSendHold)}
        assert holds[second_message.id].state == "held"
        consents = _ledger(owner_engine, tenant_id, LedgerConsent)
        assert len(consents) == 1
        assert "compliance.reply_quarantined" in _audit_actions(owner_engine, tenant_id)
        assert any(
            e.reason_code == "reply_quarantined"
            for e in _events(owner_engine, tenant_id, "event.replied")
        )

        # Non-matching negative/opt-out still writes the core opt-out baseline.
        stranger_neg = _reply(repo, second_message, "stranger@elsewhere.example",
                              "opt_out", evidence="ev-2", body="STOP")
        session.commit()
        negative = engine.handle_event(
            "replied", message_id=second_message.id, reply_event_id=stranger_neg.id,
            replying_email="stranger@elsewhere.example", intent="opt_out",
            evidence_ref="ev-2",
        )
        assert negative.quarantined is False
        never = _ledger(owner_engine, tenant_id, LedgerNeverMail)
        stranger_hash = cipher.email_hash("stranger@elsewhere.example")
        email_rows = [n for n in never if n.recipient_scope == "email"]
        assert any(n.recipient_key == f"e:{stranger_hash}" and n.reason == "opt_out"
                   for n in email_rows)
        assert all(n.recipient_key != f"e:{cipher.email_hash('target@second.example')}"
                   for n in never)
        assert holds[second_message.id].state == "held"
    finally:
        session.close()


def test_ooo_unknown_negative_and_late_positive_replies(
    owner_engine, cipher, make_tenant, fixed_clock
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="ooo@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        engine.assess_message(message.id)
        engine.handle_event("message_sent", message_id=message.id,
                            delivery_outcome="provider_accepted")
        ooo = _reply(repo, message, "ooo@acme.example", "auto_reply", body="Out of office")
        session.commit()
        out = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=ooo.id,
            replying_email="ooo@acme.example", intent="auto_reply", evidence_ref="ev-1",
        )
        assert out.quarantined is False and out.effects == ()
        assert _ledger(owner_engine, tenant_id, LedgerNeverMail) == []
        assert _ledger(owner_engine, tenant_id, LedgerConsent) == []
        hold = _ledger(owner_engine, tenant_id, LedgerSendHold)[0]
        assert hold.state == "held"
        # Late positive reply after a long period still lifts and consents.
        fixed_clock.advance(60 * 60 * 24 * 30)
        late = _reply(repo, message, "ooo@acme.example", "positive", body="Yes, tell me more")
        session.commit()
        late_out = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=late.id,
            replying_email="ooo@acme.example", intent="positive", evidence_ref="ev-1",
        )
        assert late_out.reply_matches_recipient is True
        assert set(late_out.effects) == {"lift_send_hold", "grant_consent"}
        assert _ledger(owner_engine, tenant_id, LedgerConsent)
        assert _ledger(owner_engine, tenant_id, LedgerSendHold)[0].state == "lifted"
        # Matched negative reply is permanent never-mail and leaves the hold held.
        neg_contact = _contact(repo, email="negative@neg.example")
        neg_list = _list(repo, policy, name="Negative list")
        repo.add_list_member(neg_list.id, neg_contact.id)
        neg_message = _message(repo, campaign, neg_contact, policy, kind="consent_request")
        session.commit()
        assert engine.assess_message(neg_message.id).allowed is True
        engine.handle_event("message_sent", message_id=neg_message.id,
                            delivery_outcome="provider_accepted")
        negative = _reply(repo, neg_message, "negative@neg.example", "negative",
                          body="No thanks")
        session.commit()
        neg_out = engine.handle_event(
            "replied", message_id=neg_message.id, reply_event_id=negative.id,
            replying_email="negative@neg.example", intent="negative",
            evidence_ref="ev-1",
        )
        assert "set_never_mail" in neg_out.effects
        never = _ledger(owner_engine, tenant_id, LedgerNeverMail)
        assert any(
            n.recipient_key == f"e:{cipher.email_hash('negative@neg.example')}"
            and n.reason == "negative_reply" for n in never
        )
        holds = {h.message_id: h for h in _ledger(owner_engine, tenant_id, LedgerSendHold)}
        assert holds[neg_message.id].state == "held"
    finally:
        session.close()


def test_permanent_opt_out_is_never_overridden_by_positive_reply(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="optout@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        engine.assess_message(message.id)
        engine.handle_event("message_sent", message_id=message.id,
                            delivery_outcome="provider_accepted")
        optout = _reply(repo, message, "optout@acme.example", "opt_out", body="STOP")
        session.commit()
        engine.handle_event(
            "replied", message_id=message.id, reply_event_id=optout.id,
            replying_email="optout@acme.example", intent="opt_out", evidence_ref="ev-1",
        )
        assert any(n.reason == "opt_out"
                   for n in _ledger(owner_engine, tenant_id, LedgerNeverMail))
        late = _reply(repo, message, "optout@acme.example", "positive", body="Actually yes")
        session.commit()
        outcome = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=late.id,
            replying_email="optout@acme.example", intent="positive", evidence_ref="ev-1",
        )
        assert outcome.effects == ()
        assert _ledger(owner_engine, tenant_id, LedgerConsent) == []
        assert _ledger(owner_engine, tenant_id, LedgerSendHold)[0].state == "held"
        # A later send is held by core precedence before the module.
        later = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        held = engine.assess_message(later.id)
        assert held.allowed is False and held.state == "held"
        assert held.reason_code == "never_mail"
        assert held.source_ids == ()
    finally:
        session.close()


def test_effect_blocked_by_permanent_suppression_is_rejected_and_audited(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        def on_event(event):
            if event.event_type == "message_sent":
                return (Effect("set_send_hold", {}),)
            if event.event_type == "replied" and event.intent == "positive":
                return (
                    Effect("lift_send_hold", {}),
                    Effect("grant_consent", {"scope": POPIA_SCOPE, "channel": "email"}),
                )
            return ()

        module = StubModule(
            assess=lambda ctx: Decision(
                True, "ok", (Effect("claim_one_shot", {"channel": "email"}),)
            ),
            on_event=on_event,
        )
        policy = _popia_policy(repo, module_id="example", version="0.1.0",
                               config={"note": "x"}, sticky=None)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="blocked@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))
        assert engine.assess_message(message.id).allowed is True
        engine.handle_event("message_sent", message_id=message.id,
                            delivery_outcome="provider_accepted")
        assert _ledger(owner_engine, tenant_id, LedgerSendHold)[0].state == "held"
        repo.record_suppression(email="blocked@acme.example", reason="opt_out")
        session.commit()
        reply = _reply(repo, message, "blocked@acme.example", "positive", body="Yes")
        session.commit()
        outcome = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=reply.id,
            replying_email="blocked@acme.example", intent="positive", evidence_ref="ev-1",
        )
        assert outcome.reason_code == "module_error"
        assert outcome.error == "effect_blocked_by_never_mail"
        assert _ledger(owner_engine, tenant_id, LedgerConsent) == []
        assert _ledger(owner_engine, tenant_id, LedgerSendHold)[0].state == "held"
        assert "compliance.module_error" in _audit_actions(owner_engine, tenant_id)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Acceptance clauses 4 & 5: sticky marks / cross-policy / delete semantics
# ---------------------------------------------------------------------------
def test_acceptance_4_and_5_marks_cross_policy_and_delete_semantics(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        popia = _popia_policy(repo)
        popia_list = _list(repo, popia, name="POPIA list")
        marked = _contact(repo, email="marked@acme.example")
        repo.add_list_member(popia_list.id, marked.id)
        session.commit()
        marks = _ledger(owner_engine, tenant_id, LedgerMark)
        assert marks and all(m.mark == "popia" for m in marks)
        # Moving the marked address to a CAN-SPAM list retains the mark, and a
        # CAN-SPAM send is held before the module with sticky_mark_mismatch.
        can = _can_policy(repo)
        can_list = _list(repo, can, name="CAN list")
        repo.add_list_member(can_list.id, marked.id)
        can_campaign = _campaign(repo, can_list, can, "sequence")
        can_message = _message(repo, can_campaign, marked, can, kind="sequence")
        session.commit()
        assert len(_ledger(owner_engine, tenant_id, LedgerMark)) == len(marks)
        engine = ComplianceEngine(repo, cipher)
        held = engine.assess_message(can_message.id)
        assert held.allowed is False and held.state == "held"
        assert held.reason_code == "sticky_mark_mismatch"
        assert held.source_ids == ()
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, can_message.id).state == "held"

        # Deletion semantics: lists and contacts without message/campaign history go;
        # marks, never-mail, consent, one-shot claims and audit remain.
        delete_contact = _contact(repo, email="keep-rows@acme.example")
        delete_list = _list(repo, popia, name="Deletable POPIA list")
        repo.add_list_member(delete_list.id, delete_contact.id)
        repo.record_suppression(email="keep-rows@acme.example", reason="opt_out")
        unmatched = repo.add_reply_event(
            message_id=None, body="yes", intent="positive",
            from_email="keep-rows@acme.example", evidence_ref="ev-consent",
        )
        repo.add_consent(
            email="keep-rows@acme.example", reply_event_id=unmatched.id,
            channel="email", scope=POPIA_SCOPE, wording_version="v1",
        )
        # One-shot claim for an unrelated message must also survive.
        other = _contact(repo, email="claim@elsewhere.example")
        other_list = _list(repo, popia, name="Claim list")
        repo.add_list_member(other_list.id, other.id)
        claim_campaign = _campaign(repo, other_list, popia, "consent_request")
        claim_message = _message(repo, claim_campaign, other, popia,
                                 kind="consent_request")
        session.commit()
        assert engine.assess_message(claim_message.id).allowed is True
        assert len(_ledger(owner_engine, tenant_id, LedgerOneShot)) == 1
        audit_count = len(_audit_actions(owner_engine, tenant_id))
        mark_count = len(_ledger(owner_engine, tenant_id, LedgerMark))
        never_count = len(_ledger(owner_engine, tenant_id, LedgerNeverMail))
        consent_count = len(_ledger(owner_engine, tenant_id, LedgerConsent))
        repo.delete(List, delete_list.id)
        repo.delete(Contact, delete_contact.id)
        session.commit()
        assert len(_ledger(owner_engine, tenant_id, LedgerOneShot)) == 1
        assert len(_ledger(owner_engine, tenant_id, LedgerMark)) == mark_count
        assert len(_ledger(owner_engine, tenant_id, LedgerNeverMail)) == never_count
        assert len(_ledger(owner_engine, tenant_id, LedgerConsent)) == consent_count
        assert len(_audit_actions(owner_engine, tenant_id)) == audit_count
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.scalar(select(ListMembership.list_id).where(
                ListMembership.list_id == delete_list.id
            )) is None
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Acceptance clause 8: version recording, mismatch holds, explicit upgrade
# ---------------------------------------------------------------------------
def test_acceptance_8_version_pinning_upgrade_and_mismatch(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    v1 = StubModule(version="1.0.0", strictness=10, sticky_mark=None)
    v2 = StubModule(version="1.1.0", strictness=20, sticky_mark=None)
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = repo.add_policy(
            name="Example", module_id="example", module_version="1.0.0",
            module_contract_version="1", strictness=10, sticky_mark=None,
            config={"note": "x"},
        )
        list_row = _list(repo, policy)
        contact = _contact(repo, email="version@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "sequence")
        message = _message(repo, campaign, contact, policy, kind="sequence")
        session.commit()
        engine_v1 = ComplianceEngine(repo, cipher, loader=StubLoader(v1))
        allowed = engine_v1.assess_message(message.id)
        assert allowed.allowed is True and allowed.module_version == "1.0.0"
        events = [e for e in _events(owner_engine, tenant_id, "assess") if e.module_id == "example"]
        assert events and events[-1].module_version == "1.0.0"
        assert events[-1].reason_code == "ok"
        assert events[-1].explanation == "Stub static explanation."
        assert events[-1].source_ids == ["EX-1"]

        # Installed module no longer matches the pinned version -> held, no rebind.
        engine_v2 = ComplianceEngine(repo, cipher, loader=StubLoader(v2))
        mismatch = engine_v2.assess_message(message.id)
        assert mismatch.allowed is False and mismatch.state == "held"
        assert mismatch.reason_code == "module_unavailable"

        # Explicit upgrade to the available version, audited with hashes.
        ep_v2 = type("EP", (), {
            "name": "example", "module": "fake_v2", "value": "fake_v2:get_module",
            "dist": None, "load": lambda self: (lambda: v2),
        })()
        upgraded = upgrade_policy(
            repo, policy.id, "1.1.0", entry_points=[ep_v2], actor_type="system"
        )
        assert upgraded.module_version == "1.1.0"
        assert upgraded.strictness == 20
        assert upgraded.sticky_mark is None
        assert upgraded.config_json == {"note": "x"}
        assert upgraded.module_id == "example"
        upgrades = [row for row in _events(owner_engine, tenant_id, "module_error")]
        assert upgrades == []
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            audit = check.scalars(
                select(AuditLog).where(
                    AuditLog.tenant_id == tenant_id,
                    AuditLog.action == "policy.module_upgrade",
                )
            ).all()
            assert len(audit) == 1
            assert audit[0].after_json["module_version"] == "1.1.0"
            assert audit[0].before_json["module_version"] == "1.0.0"
            assert audit[0].after_json["strictness"] == 20
            assert audit[0].after_json["config_hash"] == g3.config_hash({"note": "x"})
        after_upgrade = engine_v2.assess_message(message.id)
        assert after_upgrade.allowed is False and after_upgrade.state == "held"
        # Once the pre-send hold is cleared (operator action), reassessment uses 1.1.0.
        repo.update(Message, message.id, state="approved")
        session.commit()
        after_upgrade = engine_v2.assess_message(message.id)
        assert after_upgrade.allowed is True and after_upgrade.module_version == "1.1.0"

        # Refusals: downgrade, sticky-mark change and invalid config.
        v_low = StubModule(version="1.2.0", strictness=5, sticky_mark=None)
        v_sticky = StubModule(version="1.3.0", strictness=20, sticky_mark="popia")
        ep_low = type("EP", (), {
            "name": "example", "module": "low", "value": "low:get_module",
            "dist": None, "load": lambda self: (lambda: v_low),
        })()
        ep_sticky = type("EP", (), {
            "name": "example", "module": "sticky", "value": "sticky:get_module",
            "dist": None, "load": lambda self: (lambda: v_sticky),
        })()
        with pytest.raises(ValueError, match="strictness_downgrade_refused"):
            upgrade_policy(repo, policy.id, "1.2.0", entry_points=[ep_low])
        with pytest.raises(ValueError, match="sticky_mark_change_refused"):
            upgrade_policy(repo, policy.id, "1.3.0", entry_points=[ep_sticky])
        v_bad_schema = StubModule(version="1.4.0", strictness=20, sticky_mark=None)
        v_bad_schema.policy_schema = {
            "type": "object", "additionalProperties": False, "required": ["required_new"],
            "properties": {"required_new": {"type": "string"}},
        }
        v_bad_schema.MODULE_METADATA["policy_schema"] = v_bad_schema.policy_schema
        ep_bad = type("EP", (), {
            "name": "example", "module": "bad", "value": "bad:get_module",
            "dist": None, "load": lambda self: (lambda: v_bad_schema),
        })()
        with pytest.raises(ValueError, match="invalid_policy_config"):
            upgrade_policy(repo, policy.id, "1.4.0", entry_points=[ep_bad])
        policy.disabled_at = fixed_now()
        session.commit()
        with pytest.raises(ValueError, match="policy_disabled"):
            upgrade_policy(repo, policy.id, "1.1.0", entry_points=[ep_v2])
    finally:
        session.close()


def fixed_now():
    from larcombe_core.clock import now

    return now()


# ---------------------------------------------------------------------------
# Precedence checks before the module
# ---------------------------------------------------------------------------
def test_precedence_holds_never_call_module(owner_engine, cipher, make_tenant) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        calls: list[int] = []
        module = StubModule(
            assess=lambda ctx: (calls.append(1), Decision(True, "ok"))[1],
            guard=lambda ctx: (calls.append(1), GuardResult(True))[1],
        )
        policy = _popia_policy(repo, module_id="example", version="0.1.0",
                               config={"note": "x"}, sticky=None)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="precedence@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "sequence")
        message = _message(repo, campaign, contact, policy, kind="sequence")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))

        # Invalid message kind.
        invalid = _message(repo, campaign, contact, policy, kind="first")
        session.commit()
        out = engine.assess_message(invalid.id)
        assert out.reason_code == "invalid_message_kind" and out.state == "held"
        # Reply kind without persisted inbound evidence.
        reply_msg = _message(repo, campaign, contact, policy, kind="reply")
        session.commit()
        out = engine.assess_message(reply_msg.id)
        assert out.reason_code == "reply_evidence_required"
        # Permanent suppression.
        repo.record_suppression(email="precedence@acme.example", reason="opt_out")
        session.commit()
        out = engine.assess_message(message.id)
        assert out.reason_code == "never_mail" and out.state == "held"
        assert calls == []
        # Suspended tenant.
        repo.record_suppression(email="precedence@acme.example", reason="manual_suppression")
        tenant = session.get(__import__("larcombe_core.db.models", fromlist=["Tenant"]).Tenant,
                             tenant_id)
        tenant.status = "suspended"
        session.commit()
        out = engine.assess_message(message.id)
        assert out.reason_code == "tenant_inactive"
        assert calls == []
    finally:
        session.close()


def test_policy_disabled_and_hold_precedence(owner_engine, cipher, make_tenant) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="held@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        assert engine.assess_message(message.id).allowed is True
        engine.handle_event("message_sent", message_id=message.id,
                            delivery_outcome="provider_accepted")
        second = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        held = engine.assess_message(second.id)
        assert held.reason_code == "send_hold_active" and held.state == "held"
        policy.disabled_at = fixed_now()
        session.commit()
        disabled = engine.assess_message(second.id)
        assert disabled.reason_code == "policy_disabled"
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Post-send fail-safes (module errors after the event)
# ---------------------------------------------------------------------------
def test_post_send_fail_safes_keep_core_baselines(owner_engine, cipher, make_tenant) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        def ok_assess(ctx):
            return Decision(True, "ok", (Effect("claim_one_shot", {"channel": "email"}),))

        def raising_event(event):
            raise RuntimeError("module exploded on event")

        module = StubModule(assess=ok_assess, on_event=raising_event)
        policy = _popia_policy(repo, module_id="example", version="0.1.0",
                               config={"note": "x"}, sticky=None)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="failsafe@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))
        assert engine.assess_message(message.id).allowed is True

        # message_sent failure: claim still consumed, fail-safe hold created, audit.
        failed = engine.handle_event(
            "message_sent", message_id=message.id, delivery_outcome="provider_accepted"
        )
        assert failed.reason_code == "module_error"
        assert failed.error and failed.error.startswith("exception:")
        claim = _ledger(owner_engine, tenant_id, LedgerOneShot)[0]
        assert claim.state == "consumed"
        holds = _ledger(owner_engine, tenant_id, LedgerSendHold)
        assert len(holds) == 1 and holds[0].state == "held"
        assert holds[0].message_id == message.id and holds[0].one_shot_id == claim.id
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, message.id).state == "draft"  # not rewritten
        assert any(e.event_type == "module_error" for e in _events(owner_engine, tenant_id))
        assert "compliance.module_error" in _audit_actions(owner_engine, tenant_id)

        # Positive reply failure leaves the hold and grants no consent.
        reply = _reply(repo, message, "failsafe@acme.example", "positive")
        session.commit()
        positive = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=reply.id,
            replying_email="failsafe@acme.example", intent="positive", evidence_ref="ev-1",
        )
        assert positive.reason_code == "module_error"
        hold = _ledger(owner_engine, tenant_id, LedgerSendHold)[0]
        assert hold.state == "held"
        assert _ledger(owner_engine, tenant_id, LedgerConsent) == []

        # Opt-out reply failure still commits the core permanent suppression baseline.
        optout = _reply(repo, message, "failsafe@acme.example", "opt_out", body="STOP")
        session.commit()
        optout_out = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=optout.id,
            replying_email="failsafe@acme.example", intent="opt_out", evidence_ref="ev-1",
        )
        assert optout_out.reason_code == "module_error"
        never = _ledger(owner_engine, tenant_id, LedgerNeverMail)
        assert any(
            n.recipient_key == f"e:{cipher.email_hash('failsafe@acme.example')}"
            and n.reason == "opt_out" for n in never
        )

        # delivery_failed failure still releases the claimed one-shot.
        other = _contact(repo, email="faildelivery@different.example")
        other_list = _list(repo, policy, name="Other")
        repo.add_list_member(other_list.id, other.id)
        other_message = _message(repo, campaign, other, policy, kind="consent_request")
        session.commit()
        assert engine.assess_message(other_message.id).allowed is True
        repo.add_delivery_event(
            message_id=other_message.id,
            status="failed",
            definitive=True,
            idempotency_key="failsafe-definitive-failure",
        )
        session.commit()
        failed_delivery = engine.handle_event(
            "delivery_failed", message_id=other_message.id
        )
        assert failed_delivery.reason_code == "module_error"
        released = [
            c for c in _ledger(owner_engine, tenant_id, LedgerOneShot)
            if c.message_id == other_message.id
        ]
        assert len(released) == 1 and released[0].state == "released"
        assert all(h.message_id != other_message.id
                   for h in _ledger(owner_engine, tenant_id, LedgerSendHold))

        # Normal opt_out event with a failing module still writes permanent never-mail.
        opt_contact = _contact(repo, email="optout-event@acme.example")
        opt_list = _list(repo, policy, name="Opt-out list")
        repo.add_list_member(opt_list.id, opt_contact.id)
        opt_message = _message(repo, campaign, opt_contact, policy,
                               kind="consent_request")
        session.commit()
        opt_event = engine.handle_event("opt_out", message_id=opt_message.id)
        assert opt_event.reason_code == "module_error"
        never = _ledger(owner_engine, tenant_id, LedgerNeverMail)
        assert any(
            n.recipient_key == f"e:{cipher.email_hash('optout-event@acme.example')}"
            and n.reason == "opt_out" for n in never
        )
    finally:
        session.close()


def test_guard_module_failure_holds_with_audit(owner_engine, cipher, make_tenant) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        module = StubModule(guard=lambda ctx: (_ for _ in ()).throw(ValueError("bad guard")))
        policy = _popia_policy(repo, module_id="example", version="0.1.0",
                               config={"note": "x"}, sticky=None)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="guardfail@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "sequence")
        message = _message(repo, campaign, contact, policy, kind="sequence")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))
        outcome = engine.guard_content(message.id)
        assert outcome.ok is False and outcome.state == "held"
        assert outcome.reasons == ("module_error",)
        assert outcome.error and outcome.error.startswith("exception:")
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, message.id).state == "held"
        assert "compliance.module_error" in _audit_actions(owner_engine, tenant_id)
        assert "compliance.content_guard_failed" in _audit_actions(owner_engine, tenant_id)
        assert any(e.event_type == "module_error" for e in _events(owner_engine, tenant_id))
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Concurrent one-shot claims: one winner
# ---------------------------------------------------------------------------
def test_concurrent_consent_requests_yield_one_claim(owner_engine, cipher, make_tenant) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="race@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        messages = [
            _message(repo, campaign, contact, policy, kind="consent_request")
            for _ in range(2)
        ]
        session.commit()
        message_ids = [m.id for m in messages]
    finally:
        session.close()
    barrier = threading.Barrier(2)

    def run(message_id):
        s, r = _session(owner_engine, tenant_id, cipher)
        try:
            barrier.wait(timeout=10)
            engine = ComplianceEngine(r, cipher)
            return engine.assess_message(message_id)
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(run, message_ids))
    allowed = [o for o in outcomes if o.allowed]
    held = [o for o in outcomes if not o.allowed]
    assert len(allowed) == 1 and len(held) == 1
    assert held[0].reason_code == "one_shot_used"
    claims = _ledger(owner_engine, tenant_id, LedgerOneShot)
    assert len(claims) == 1 and claims[0].state == "claimed"
    with Session(owner_engine) as check:
        bind_tenant(check, tenant_id)
        states = [check.get(Message, mid).state for mid in message_ids]
        assert states.count("held") == 1 and states.count("draft") == 1


def test_hold_for_review_and_require_approval_semantics(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    cases = [
        ("allowed", Decision(True, "ok"), True, "draft", "ok", "allowed", ()),
        (
            "hold_default",
            Decision(True, "ok", (Effect("hold_for_review", {}),)),
            False, "held", "ok", "held", ("hold_for_review",),
        ),
        (
            "hold_reason",
            Decision(
                True, "ok",
                (Effect("hold_for_review", {"reason_code": "needs_human"}),),
            ),
            False, "held", "needs_human", "held", ("hold_for_review",),
        ),
        (
            "approval",
            Decision(True, "ok", (Effect("require_approval", {}),)),
            False, "pending_review", "ok", "held", ("require_approval",),
        ),
        (
            "denied",
            Decision(False, "denied_code"),
            False, "held", "denied_code", "denied", (),
        ),
        (
            "denied_approval",
            Decision(False, "denied_code", (Effect("require_approval", {}),)),
            False, "held", "denied_code", "denied", (),
        ),
    ]
    for index, (
        label, decision, expected_allowed, expected_state, expected_reason,
        expected_decision, expected_effects,
    ) in enumerate(cases):
        session, repo = _session(owner_engine, tenant_id, cipher)
        try:
            module = StubModule(assess=lambda ctx, d=decision: d)
            policy = _popia_policy(
                repo, name=f"Decision {index}", module_id="example",
                version="0.1.0", config={"note": "x"}, sticky=None,
            )
            list_row = _list(repo, policy, name=f"Decision list {index}")
            contact = _contact(repo, email=f"decision-{index}@acme.example")
            repo.add_list_member(list_row.id, contact.id)
            campaign = _campaign(repo, list_row, policy, "sequence")
            message = _message(repo, campaign, contact, policy, kind="sequence")
            session.commit()
            outcome = ComplianceEngine(
                repo, cipher, loader=StubLoader(module)
            ).assess_message(message.id)
            assert outcome.allowed is expected_allowed, (label, outcome)
            assert outcome.state == expected_state, (label, outcome)
            assert outcome.reason_code == expected_reason, (label, outcome)
            assert outcome.effects == expected_effects, (label, outcome)
            with Session(owner_engine) as check:
                bind_tenant(check, tenant_id)
                assert check.get(Message, message.id).state == expected_state
                events = [
                    e for e in _events(owner_engine, tenant_id, "assess")
                    if e.message_id == message.id
                ]
                assert events and events[-1].decision == expected_decision, label
                audit = check.scalars(
                    select(AuditLog).where(
                        AuditLog.tenant_id == tenant_id,
                        AuditLog.action == "compliance.assess",
                        AuditLog.target_id == str(message.id),
                    ).order_by(AuditLog.id.desc())
                ).first()
                assert audit is not None
                assert audit.after_json["decision"] == expected_decision, label
                assert audit.after_json["state"] == expected_state, label
        finally:
            session.close()


def test_module_unavailable_post_send_message_sent_creates_fail_safe_hold(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="postsend@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        second_contact = _contact(repo, email="postsend2@other.example")
        second_list = _list(repo, policy, name="Second")
        repo.add_list_member(second_list.id, second_contact.id)
        second = _message(repo, campaign, second_contact, policy, kind="consent_request")
        session.commit()
        real_engine = ComplianceEngine(repo, cipher)
        assert real_engine.assess_message(message.id).allowed is True
        assert real_engine.assess_message(second.id).allowed is True
        # Module disappears after the send: core consumes and creates fail-safe holds.
        engine = ComplianceEngine(repo, cipher, loader=StubLoader())
        outcome = engine.handle_event(
            "message_sent", message_id=message.id, delivery_outcome="provider_accepted"
        )
        assert outcome.reason_code == "module_unavailable"
        claim = next(
            c for c in _ledger(owner_engine, tenant_id, LedgerOneShot)
            if c.message_id == message.id
        )
        assert claim.state == "consumed"
        holds = {
            h.message_id: h for h in _ledger(owner_engine, tenant_id, LedgerSendHold)
        }
        assert holds[message.id].state == "held"
        assert holds[message.id].one_shot_id == claim.id
        assert any(e.event_type == "module_error" for e in _events(owner_engine, tenant_id))
        assert "compliance.module_error" in _audit_actions(owner_engine, tenant_id)
        # Policy disabled after the send: same baseline and fail-safe hold.
        policy.disabled_at = fixed_now()
        session.commit()
        disabled = real_engine.handle_event(
            "message_sent", message_id=second.id, delivery_outcome="possibly_sent"
        )
        assert disabled.reason_code == "policy_disabled"
        claim2 = next(
            c for c in _ledger(owner_engine, tenant_id, LedgerOneShot)
            if c.message_id == second.id
        )
        assert claim2.state == "consumed" and claim2.consumed_outcome == "possibly_sent"
        holds = {
            h.message_id: h for h in _ledger(owner_engine, tenant_id, LedgerSendHold)
        }
        assert holds[second.id].state == "held"
        assert holds[second.id].one_shot_id == claim2.id
    finally:
        session.close()


def test_delivery_failed_requires_persisted_definitive_evidence(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        module = StubModule(
            assess=lambda ctx: Decision(
                True, "ok", (Effect("claim_one_shot", {"channel": "email"}),)
            )
        )
        policy = _popia_policy(repo, module_id="example", version="0.1.0",
                               config={"note": "x"}, sticky=None)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="delivery@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))
        assert engine.assess_message(message.id).allowed is True

        def claim_state() -> str:
            return next(
                c for c in _ledger(owner_engine, tenant_id, LedgerOneShot)
                if c.message_id == message.id
            ).state

        # No persisted delivery evidence: the claim stays claimed; nothing manufactured.
        missing = engine.handle_event("delivery_failed", message_id=message.id)
        assert missing.reason_code is None and missing.effects == ()
        assert claim_state() == "claimed"
        assert _ledger(owner_engine, tenant_id, DeliveryEvent) == []
        # A non-definitive failure is not enough.
        repo.add_delivery_event(
            message_id=message.id, status="failed", definitive=False,
            idempotency_key="nondefinitive-failure",
        )
        session.commit()
        nondefinitive = engine.handle_event("delivery_failed", message_id=message.id)
        assert nondefinitive.reason_code is None
        assert claim_state() == "claimed"
        assert len(_ledger(owner_engine, tenant_id, DeliveryEvent)) == 1
        # A persisted definitive failure releases; no extra delivery row is invented.
        repo.add_delivery_event(
            message_id=message.id, status="failed", definitive=True,
            idempotency_key="definitive-failure",
        )
        session.commit()
        released = engine.handle_event("delivery_failed", message_id=message.id)
        assert released.reason_code is None
        assert claim_state() == "released"
        assert len(_ledger(owner_engine, tenant_id, DeliveryEvent)) == 2
        # Replay is idempotent: released stays released, still only two delivery rows.
        engine.handle_event("delivery_failed", message_id=message.id)
        assert claim_state() == "released"
        assert len(_ledger(owner_engine, tenant_id, DeliveryEvent)) == 2
        assert not any(
            e.event_type == "module_error" for e in _events(owner_engine, tenant_id)
        )
    finally:
        session.close()


def test_release_evidence_must_match_current_lease_key(
    owner_engine, cipher, make_tenant
) -> None:
    """Old attempt evidence cannot release a claim for a newer retry lease key."""
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="lease-key@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        assert engine.assess_message(message.id).allowed is True
        message = repo.get(Message, message.id)
        repo.update(Message, message.id, idempotency_key="lease:new-attempt")
        repo.add_delivery_event(
            message_id=message.id, status="failed", definitive=True,
            idempotency_key="lease:old-attempt",
        )
        session.commit()
        old = engine.handle_event("delivery_failed", message_id=message.id)
        assert old.reason_code is None
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            claim = check.scalars(select(LedgerOneShot)).one()
            assert claim.state == "claimed"
        repo.add_delivery_event(
            message_id=message.id, status="failed", definitive=True,
            idempotency_key="lease:new-attempt",
        )
        session.commit()
        engine.handle_event("delivery_failed", message_id=message.id)
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            claim = check.scalars(select(LedgerOneShot)).one()
            assert claim.state == "released"
    finally:
        session.close()


def test_alias_reply_with_suppressed_replying_address_is_refused(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        def on_event(event):
            if event.event_type == "message_sent":
                return (Effect("set_send_hold", {}),)
            if event.event_type == "replied" and event.intent == "positive":
                return (
                    Effect("lift_send_hold", {}),
                    Effect("grant_consent", {"scope": POPIA_SCOPE, "channel": "email"}),
                )
            return ()

        module = StubModule(
            assess=lambda ctx: Decision(
                True, "ok", (Effect("claim_one_shot", {"channel": "email"}),)
            ),
            on_event=on_event,
        )
        policy = _popia_policy(repo, module_id="example", version="0.1.0",
                               config={"note": "x"}, sticky=None)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="original@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))
        assert engine.assess_message(message.id).allowed is True
        engine.handle_event("message_sent", message_id=message.id,
                            delivery_outcome="provider_accepted")
        assert _ledger(owner_engine, tenant_id, LedgerSendHold)[0].state == "held"
        repo.add_company_alias(domain="acme.example", canonical_company_key="c:acme")
        repo.add_company_alias(domain="alias.example", canonical_company_key="c:acme")
        repo.record_suppression(
            email="person@alias.example", reason="opt_out", recipient_scope="email"
        )
        session.commit()
        assert engine.repo.has_permanent_suppression("person@alias.example") is True
        assert engine.repo.has_permanent_suppression("original@acme.example") is False
        reply = _reply(repo, message, "person@alias.example", "positive", body="Yes")
        session.commit()
        outcome = engine.handle_event(
            "replied", message_id=message.id, reply_event_id=reply.id,
            replying_email="person@alias.example", intent="positive", evidence_ref="ev-1",
        )
        assert outcome.reply_matches_recipient is True
        assert outcome.reason_code == "module_error"
        assert outcome.error == "effect_blocked_by_never_mail"
        assert _ledger(owner_engine, tenant_id, LedgerSendHold)[0].state == "held"
        assert _ledger(owner_engine, tenant_id, LedgerConsent) == []
        assert "compliance.module_error" in _audit_actions(owner_engine, tenant_id)
        assert any(e.event_type == "module_error" for e in _events(owner_engine, tenant_id))
    finally:
        session.close()


def test_explanation_with_email_like_text_fails_closed(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        module = StubModule(
            assess=lambda ctx: Decision(False, "bad_code"),
            guard=lambda ctx: GuardResult(False, ("bad_guard_code",)),
            explain=lambda code: Explanation(
                "Do not contact victim@example.test about this.", ("EX-1",)
            ),
        )
        policy = _popia_policy(repo, module_id="example", version="0.1.0",
                               config={"note": "x"}, sticky=None)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="piitest@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        campaign = _campaign(repo, list_row, policy, "sequence")
        message = _message(repo, campaign, contact, policy, kind="sequence")
        session.commit()
        engine = ComplianceEngine(repo, cipher, loader=StubLoader(module))
        outcome = engine.assess_message(message.id)
        assert outcome.allowed is False and outcome.state == "held"
        assert outcome.reason_code == "module_error"
        assert outcome.error == "explanation_contains_pii"
        guard = engine.guard_content(message.id)
        assert guard.ok is False and guard.state == "held"
        assert guard.reasons == ("module_error",)
        assert guard.error == "explanation_contains_pii"
        with Session(owner_engine) as check:
            bind_tenant(check, tenant_id)
            assert check.get(Message, message.id).state == "held"
            audit_rows = check.scalars(
                select(AuditLog).where(AuditLog.tenant_id == tenant_id)
            ).all()
            for row in audit_rows:
                dumped = json.dumps([row.before_json, row.after_json]) if (
                    row.before_json is not None or row.after_json is not None
                ) else ""
                assert "victim@example.test" not in dumped
                assert "@" not in dumped
        events = _events(owner_engine, tenant_id)
        assert all(
            "victim@example.test" not in (e.explanation or "") for e in events
        )
        assert any(e.event_type == "module_error" for e in events)
    finally:
        session.close()


def test_contact_added_to_list_delivered_and_opt_out_success(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="events@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        marks_before = len(_ledger(owner_engine, tenant_id, LedgerMark))
        added = engine.handle_event(
            "contact_added_to_list", list_id=list_row.id, contact_id=contact.id
        )
        assert added.reason_code is None and added.effects == ("set_sticky_mark",)
        assert len(_ledger(owner_engine, tenant_id, LedgerMark)) == marks_before
        assert any(
            e.event_type == "event.contact_added_to_list"
            for e in _events(owner_engine, tenant_id)
        )
        assert "compliance.event" in _audit_actions(owner_engine, tenant_id)

        campaign = _campaign(repo, list_row, policy, "consent_request")
        message = _message(repo, campaign, contact, policy, kind="consent_request")
        second_contact = _contact(repo, email="optout-normal@other.example")
        second_list = _list(repo, policy, name="Second")
        repo.add_list_member(second_list.id, second_contact.id)
        second = _message(repo, campaign, second_contact, policy, kind="consent_request")
        session.commit()
        delivered = engine.handle_event("delivered", message_id=message.id)
        assert delivered.reason_code is None and delivered.effects == ()
        assert any(e.event_type == "event.delivered" for e in _events(owner_engine, tenant_id))
        opt_out = engine.handle_event("opt_out", message_id=second.id)
        assert opt_out.reason_code is None
        assert opt_out.effects == ("set_never_mail",)
        never = _ledger(owner_engine, tenant_id, LedgerNeverMail)
        assert any(
            n.recipient_key == f"e:{cipher.email_hash('optout-normal@other.example')}"
            and n.reason == "opt_out" for n in never
        )
        assert any(
            e.event_type == "event.opt_out" and e.decision is None
            for e in _events(owner_engine, tenant_id)
        )
        assert not any(
            e.event_type == "module_error" for e in _events(owner_engine, tenant_id)
        )
    finally:
        session.close()


def test_message_sent_follow_up_and_reply_do_not_create_holds(
    owner_engine, cipher, make_tenant
) -> None:
    tenant_id = make_tenant()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        list_row = _list(repo, policy)
        contact = _contact(repo, email="followup@acme.example")
        repo.add_list_member(list_row.id, contact.id)
        follow_campaign = _campaign(repo, list_row, policy, "follow_up", name="Follow")
        follow = _message(repo, follow_campaign, contact, policy, kind="follow_up",
                          subject="Following up", body="Hello from Acme (Pty) Ltd")
        reply_campaign = _campaign(repo, list_row, policy, "reply", name="Reply")
        reply = _message(repo, reply_campaign, contact, policy, kind="reply",
                         subject="Your reply", body="Hello from Acme (Pty) Ltd")
        session.commit()
        engine = ComplianceEngine(repo, cipher)
        follow_out = engine.handle_event(
            "message_sent", message_id=follow.id, delivery_outcome="provider_accepted"
        )
        assert follow_out.reason_code is None and follow_out.effects == ()
        assert follow_out.error is None
        reply_out = engine.handle_event(
            "message_sent", message_id=reply.id, delivery_outcome="possibly_sent"
        )
        assert reply_out.reason_code is None and reply_out.effects == ()
        assert reply_out.error is None
        assert _ledger(owner_engine, tenant_id, LedgerSendHold) == []
        assert not any(
            e.event_type == "module_error" for e in _events(owner_engine, tenant_id)
        )
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Admin policy page (real templates): sources and recent decisions with citations
# ---------------------------------------------------------------------------
def test_admin_policy_page_shows_sources_and_recent_decisions(
    g3_real_settings, owner_engine, fixed_clock, monkeypatch, cipher
) -> None:
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    created = post_json(
        client, "/policies",
        {"name": "Admin POPIA", "module_id": "popia", "config": POPIA_CONFIG},
    )
    assert created.status_code == 201, created.text
    policy_id = created.json()["id"]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        event = ComplianceEvent(
            tenant_id=tenant_id,
            policy_id=uuid.UUID(policy_id),
            module_id="popia",
            module_version="0.1.0",
            message_id=None,
            event_type="assess",
            decision="allowed",
            reason_code="consent_request_allowed",
            explanation="One neutral consent request is permitted.",
            source_ids=["ZA-POPIA-ACT-S11", "ZA-POPIA-ACT"],
            effects_json={},
            actor_type="system",
        )
        session.add(event)
        session.commit()
    page = client.get(f"/policies/{policy_id}/edit")
    assert page.status_code == 200, page.text
    text_out = page.text
    assert "Compliance sources and decisions" in text_out
    assert "ZA-POPIA-ACT-S11" in text_out
    assert "ZA-POPIA-ACT" in text_out
    assert "https://justice.gov.za/legislation/acts/2013-004.pdf" in text_out
    assert "consent_request_allowed" in text_out
    assert "One neutral consent request is permitted." in text_out
    assert "0.1.0" in text_out
    assert "Here is the safer" not in text_out
    assert "admin" not in info["email"]
    # The second tenant cannot see this policy's events.
    other = enrol(g3_real_settings, monkeypatch, fixed_clock)
    other_client = other["client"]
    blocked = other_client.get(f"/policies/{policy_id}/edit")
    assert blocked.status_code == 404
    assert "One neutral consent request is permitted." not in blocked.text
    client.close()
    info["app"].state.engine.dispose()
    other_client.close()
    other["app"].state.engine.dispose()


# ---------------------------------------------------------------------------
# CLI policies show / explain / upgrade and module observation
# ---------------------------------------------------------------------------
def test_cli_policies_show_explain_and_upgrade(
    owner_engine, cipher, make_tenant, test_db_url, monkeypatch, capsys
) -> None:
    monkeypatch.setenv("LARCOMBE_ADMIN_DATABASE_URL", test_db_url)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("LARCOMBE_DATABASE_URL", raising=False)
    tenant_id = make_tenant(slug="cli-g4")
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        policy = _popia_policy(repo)
        _list(repo, policy)
        session.commit()
        policy_id = str(policy.id)
    finally:
        session.close()
    assert main(["policies", "show", policy_id, "--tenant", "cli-g4"]) == 0
    out = capsys.readouterr().out
    assert f"policy {policy_id}" in out
    assert "module: popia version 0.1.0 contract 1" in out
    assert "strictness: 50" in out
    assert "sticky_mark: popia" in out
    assert "list_count: 1" in out
    assert '"legal_name": "Acme (Pty) Ltd"' in out
    assert "source ZA-POPIA-ACT-S11" in out
    assert "https://justice.gov.za/legislation/acts/2013-004.pdf" in out
    assert "recent upgrades:" in out and "none" in out

    assert main(
        ["policies", "explain", policy_id, "consent_request_allowed", "--tenant", "cli-g4"]
    ) == 0
    out = capsys.readouterr().out
    assert "reason: consent_request_allowed" in out
    assert "explanation:" in out
    assert "citation source ZA-POPIA-ACT-S11" in out
    assert "https://justice.gov.za/legislation/acts/2013-004.pdf" in out
    assert main(
        ["policies", "explain", policy_id, "no_such_code", "--tenant", "cli-g4"]
    ) == 1
    assert "not explained" in capsys.readouterr().err

    # Upgrade via CLI using a test-only second version of the example module.
    v1 = StubModule(version="1.0.0", strictness=10, sticky_mark=None)
    v2 = StubModule(version="1.1.0", strictness=20, sticky_mark=None)
    ep_v1 = type("EP", (), {
        "name": "example", "module": "fake_v1", "value": "fake_v1:get_module",
        "dist": None, "load": lambda self: (lambda: v1),
    })()
    ep_v2 = type("EP", (), {
        "name": "example", "module": "fake_v2", "value": "fake_v2:get_module",
        "dist": None, "load": lambda self: (lambda: v2),
    })()
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        example = repo.add_policy(
            name="CLI example", module_id="example", module_version="1.0.0",
            module_contract_version="1", strictness=10, sticky_mark=None,
            config={"note": "x"},
        )
        session.commit()
        example_id = str(example.id)
        with pytest.raises(ValueError, match="module_unavailable"):
            upgrade_policy(repo, example_id, "1.1.0", entry_points=[ep_v1])
    finally:
        session.close()
    monkeypatch.setattr(loader, "_installed_entry_points", lambda: [ep_v2])
    assert main([
        "policies", "upgrade", example_id, "--to-version", "1.1.0",
        "--tenant", "cli-g4",
    ]) == 0
    out = capsys.readouterr().out
    assert f"policy {example_id} upgraded" in out and "1.1.0" in out
    session, repo = _session(owner_engine, tenant_id, cipher)
    try:
        session.expire_all()
        stored = repo.get(CompliancePolicy, uuid.UUID(example_id))
        assert stored.module_version == "1.1.0" and stored.strictness == 20
        assert repo.count(AuditLog, AuditLog.action == "policy.module_upgrade") == 1
    finally:
        session.close()
    # Show includes the recorded upgrade event.
    monkeypatch.setattr(loader, "_installed_entry_points", lambda: [ep_v2])
    assert main(["policies", "show", example_id, "--tenant", "cli-g4"]) == 0
    out = capsys.readouterr().out
    assert '"module_version": "1.0.0"' in out and '"module_version": "1.1.0"' in out


def test_module_observed_audit_is_idempotent_when_privileged(owner_engine) -> None:
    if not loader.can_read_global_audit(owner_engine):
        pytest.skip("admin connection cannot read global audit rows under RLS")
    first = loader.record_module_observations(owner_engine)
    assert set(first) == {"can-spam", "popia"}
    with Session(owner_engine) as session:
        rows = session.execute(
            text(
                "SELECT target_id, after_json FROM audit_log WHERE tenant_id IS NULL "
                "AND action = 'module.observed' ORDER BY id"
            )
        ).all()
        assert {row.target_id for row in rows} == {"can-spam", "popia"}
        for row in rows:
            data = row.after_json if isinstance(row.after_json, dict) else json.loads(
                row.after_json
            )
            assert set(data) == {
                "module_id", "module_version", "module_contract_version", "source_count"
            }
            assert data["module_version"] == "0.1.0"
            assert data["source_count"] in (3, 6)
    second = loader.record_module_observations(owner_engine)
    assert second == []
