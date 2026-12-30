"""CAN-SPAM module rule tests (ADR 0006 §5.1)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from larcombe_compliance_can_spam import MODULE_METADATA, SOURCES, get_module
from larcombe_compliance_can_spam.module import CanSpamModule
from larcombe_contracts import (
    CORE_CAPABILITIES,
    DraftContext,
    EventContext,
    LedgerSnapshot,
    SendContext,
)

pytestmark = pytest.mark.gate_g4

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
CONFIG = {
    "postal_address": "1 Test Street, Testville",
    "opt_out_line": "Not interested? Reply STOP and I will not email you again.",
}
SENDER = {"sender_name": "Alex", "postal_address": "1 Test Street, Testville"}
BODY = (
    "Hi Alex,\n\nHere is our monthly update and a link to our new guide: "
    "https://example.com/guide.\n\n"
    "1 Test Street, Testville\n"
    "Not interested? Reply STOP and I will not email you again."
)


def module() -> CanSpamModule:
    obj = get_module()
    assert isinstance(obj, CanSpamModule)
    return obj


def ledger(**overrides) -> LedgerSnapshot:
    values = {
        "never_mail": False,
        "active_send_hold": False,
        "one_shot_state": None,
        "has_prior_request": False,
        "has_consent": False,
        "consent_scope": None,
        "consent_channel": None,
        "consent_granted_at": None,
        "sticky_marks": frozenset(),
    }
    values.update(overrides)
    return LedgerSnapshot(**values)


def send_context(**overrides) -> SendContext:
    values = {
        "tenant_id": "tenant-1",
        "policy_id": "policy-1",
        "policy_module_id": "can-spam",
        "policy_module_version": "0.1.0",
        "policy_config": CONFIG,
        "message_id": "message-1",
        "message_kind": "sequence",
        "channel": "email",
        "sending_domain": "acme.example",
        "list_id": "list-1",
        "campaign_id": "campaign-1",
        "step": 1,
        "recipient_email": "a@acme.example",
        "recipient_company_key": "d:acme.example",
        "recipient_label": "Acme",
        "draft_subject": "Your monthly update",
        "draft_body": BODY,
        "sender_identity": SENDER,
        "inbound_reply_event_id": None,
        "inbound_reply_text": None,
        "ledger": ledger(),
        "capabilities": CORE_CAPABILITIES,
        "now": NOW,
    }
    values.update(overrides)
    return SendContext(**values)


def draft_context(**overrides) -> DraftContext:
    values = {
        "tenant_id": "tenant-1",
        "policy_id": "policy-1",
        "policy_module_id": "can-spam",
        "policy_module_version": "0.1.0",
        "policy_config": CONFIG,
        "message_id": "message-1",
        "message_kind": "sequence",
        "channel": "email",
        "subject": "Your monthly update",
        "body": BODY,
        "sender_identity": SENDER,
        "recipient_email": "a@acme.example",
        "recipient_company_key": "d:acme.example",
        "recipient_label": "Acme",
        "capabilities": CORE_CAPABILITIES,
        "now": NOW,
    }
    values.update(overrides)
    return DraftContext(**values)


def event_context(**overrides) -> EventContext:
    values = {
        "tenant_id": "tenant-1",
        "policy_id": "policy-1",
        "policy_module_id": "can-spam",
        "policy_module_version": "0.1.0",
        "policy_config": CONFIG,
        "event_type": "message_sent",
        "message_id": "message-1",
        "message_kind": "sequence",
        "recipient_email": "a@acme.example",
        "original_recipient_email": "a@acme.example",
        "replying_email": None,
        "replying_email_hash": None,
        "reply_matches_recipient": False,
        "recipient_company_key": "d:acme.example",
        "sending_domain": "acme.example",
        "channel": "email",
        "list_id": "list-1",
        "contact_id": "contact-1",
        "intent": None,
        "reply_text": None,
        "reply_event_id": None,
        "evidence_ref": None,
        "delivery_outcome": "provider_accepted",
        "ledger": ledger(),
        "capabilities": CORE_CAPABILITIES,
        "now": NOW,
    }
    values.update(overrides)
    return EventContext(**values)


def test_metadata_and_protocol_shape() -> None:
    mod = module()
    assert mod.id == "can-spam" and mod.version == "0.1.0"
    assert mod.jurisdictions == ("US",)
    assert mod.strictness == 10 and mod.sticky_mark is None
    assert mod.contract_version == "1"
    assert mod.unsubscribe_link == {
        "sequence": "required",
        "follow_up": "required",
        "reply": "required",
    }
    assert mod.unsubscribe_wording == "Unsubscribe: {url}"
    assert mod.requires == frozenset(
        {"ledger.never_mail", "content.guard", "audit.append"}
    )
    assert mod.sources == SOURCES == mod.SOURCES
    assert MODULE_METADATA["id"] == mod.id
    assert MODULE_METADATA["version"] == mod.version
    assert MODULE_METADATA["jurisdictions"] == mod.jurisdictions
    assert MODULE_METADATA["requires"] == mod.requires
    assert MODULE_METADATA["sources"] == mod.sources
    assert MODULE_METADATA["SOURCES"] == mod.SOURCES
    assert MODULE_METADATA["strictness"] == mod.strictness
    assert MODULE_METADATA["sticky_mark"] == mod.sticky_mark
    assert MODULE_METADATA["contract_version"] == mod.contract_version
    assert MODULE_METADATA["policy_schema"] == mod.policy_schema
    assert MODULE_METADATA["unsubscribe_link"] == mod.unsubscribe_link
    assert MODULE_METADATA["unsubscribe_wording"] == mod.unsubscribe_wording


@pytest.mark.parametrize(
    ("kind", "code"),
    [
        ("sequence", "sequence_allowed"),
        ("follow_up", "follow_up_allowed"),
        ("reply", "reply_allowed"),
    ],
)
def test_assess_allows_can_spam_kinds(kind, code) -> None:
    decision = module().assess(send_context(message_kind=kind))
    assert decision.allowed is True
    assert decision.reason_code == code
    assert decision.effects == ()


def test_assess_denies_consent_request_and_suppression() -> None:
    mod = module()
    denied = mod.assess(send_context(message_kind="consent_request"))
    assert denied.allowed is False and denied.reason_code == "kind_not_allowed"
    suppressed = mod.assess(send_context(ledger=ledger(never_mail=True)))
    assert suppressed.allowed is False and suppressed.reason_code == "permanent_suppression"
    held = mod.assess(send_context(ledger=ledger(active_send_hold=True)))
    assert held.allowed is False and held.reason_code == "send_hold_present"


def test_content_guard_requires_opt_out_and_postal_address() -> None:
    mod = module()
    assert mod.content_guard(draft_context()).ok is True

    missing_opt_out = mod.content_guard(
        draft_context(body=BODY.replace(CONFIG["opt_out_line"], ""))
    )
    assert missing_opt_out.ok is False
    assert "missing_opt_out_line" in missing_opt_out.reasons

    missing_postal = mod.content_guard(
        draft_context(body=BODY.replace(CONFIG["postal_address"], ""))
    )
    assert missing_postal.ok is False
    assert "missing_postal_address" in missing_postal.reasons

    deceptive = mod.content_guard(draft_context(subject="Re: your account"))
    assert deceptive.ok is False and "deceptive_subject" in deceptive.reasons
    forwarded = mod.content_guard(draft_context(subject="Fwd: your account"))
    assert forwarded.ok is False and "deceptive_subject" in forwarded.reasons

    # CAN-SPAM commercial content is not subject to POPIA's consent-request bans.
    normal_marketing = (
        "Hi Alex,\n\nOur price is $100. Features: analytics, reports, integrations. "
        "Book a call today at https://example.com/demo.\n\n"
        "1 Test Street, Testville\n"
        "Not interested? Reply STOP and I will not email you again."
    )
    result = mod.content_guard(draft_context(body=normal_marketing))
    assert result.ok is True, result.reasons


def test_truthful_promotional_subjects_are_not_deceptive() -> None:
    mod = module()
    for subject in (
        "Free guide to invoicing",
        "Special offer for existing customers",
        "Your invoice software discount",
    ):
        result = mod.content_guard(draft_context(subject=subject))
        assert result.ok is True, (subject, result.reasons)


def test_content_guard_reason_codes_explain() -> None:
    mod = module()
    for code in (
        "kind_not_allowed",
        "missing_opt_out_line",
        "missing_postal_address",
        "deceptive_subject",
        "missing_unsubscribe_url",
        "unsubscribe_recorded",
        "opt_out_recorded",
        "negative_reply_recorded",
    ):
        explanation = mod.explain(code)
        assert explanation.text
        assert set(explanation.source_ids) <= {source.id for source in mod.sources}


@pytest.mark.parametrize("kind", ["sequence", "follow_up", "reply"])
def test_content_guard_requires_unsubscribe_url_for_required_kinds(kind) -> None:
    mod = module()
    body = BODY.replace("https://example.com/guide", "our new guide")
    result = mod.content_guard(draft_context(message_kind=kind, body=body))
    assert result.ok is False
    assert "missing_unsubscribe_url" in result.reasons
    assert mod.explain("missing_unsubscribe_url").source_ids == (
        "US-CANSPAM-STATUTE",
        "US-CANSPAM-RULE",
        "US-FTC-GUIDE",
    )


def test_content_guard_required_url_is_mode_aware() -> None:
    mod = CanSpamModule()
    body = BODY.replace("https://example.com/guide", "our new guide")
    mod.unsubscribe_link = {
        "sequence": "allowed",
        "follow_up": "allowed",
        "reply": "allowed",
    }
    result = mod.content_guard(draft_context(body=body))
    assert result.ok is True, result.reasons


def test_required_mode_without_wording_still_requires_a_url() -> None:
    mod = CanSpamModule()
    mod.unsubscribe_wording = None
    no_url = mod.content_guard(
        draft_context(body=BODY.replace("https://example.com/guide", "our new guide"))
    )
    assert no_url.ok is False and "missing_unsubscribe_url" in no_url.reasons
    with_url = mod.content_guard(draft_context())
    assert with_url.ok is True, with_url.reasons


def test_on_event_matrix() -> None:
    mod = module()
    for event in (
        event_context(event_type="opt_out"),
        event_context(event_type="replied", intent="opt_out"),
    ):
        effects = mod.on_event(event)
        assert [e.type for e in effects] == ["set_never_mail"]
        assert dict(effects[0].params) == {"reason": "opt_out"}

    negative = mod.on_event(event_context(event_type="replied", intent="negative"))
    assert [e.type for e in negative] == ["set_never_mail"]
    assert dict(negative[0].params) == {"reason": "negative_reply"}

    for event in (
        event_context(event_type="replied", intent="positive"),
        event_context(event_type="replied", intent="auto_reply"),
        event_context(event_type="replied", intent="unknown"),
        event_context(event_type="message_sent"),
        event_context(event_type="delivered"),
        event_context(event_type="delivery_failed"),
        event_context(event_type="contact_added_to_list", message_id=None, message_kind=None),
    ):
        assert mod.on_event(event) == ()


def test_every_code_explains_to_declared_official_source() -> None:
    mod = module()
    source_ids = {source.id for source in mod.sources}
    assert mod.REASON_CODES
    for code in mod.REASON_CODES:
        explanation = mod.explain(code)
        assert explanation.text
        assert explanation.source_ids
        assert set(explanation.source_ids) <= source_ids
    with pytest.raises(KeyError):
        mod.explain("does_not_exist")


def test_source_entries_are_official_and_https() -> None:
    source_ids = {source.id for source in SOURCES}
    assert source_ids == {
        "US-CANSPAM-STATUTE",
        "US-CANSPAM-RULE",
        "US-FTC-GUIDE",
    }
    assert any(source.official for source in SOURCES)
    assert all(source.url.startswith("https://") for source in SOURCES)
    statute = next(source for source in SOURCES if source.id == "US-CANSPAM-STATUTE")
    assert "7701" in statute.provision and "7713" in statute.provision
    assert "7705" not in statute.title
