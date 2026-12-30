"""POPIA module rule tests (ADR 0006 §5.2)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from larcombe_compliance_popia import (
    DEFAULT_CONSENT_SCOPE,
    MODULE_METADATA,
    SOURCES,
    get_module,
)
from larcombe_compliance_popia.module import PopiaModule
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
    "legal_name": "Acme (Pty) Ltd",
    "postal_address": "1 Test Street",
    "opt_out_line": "Reply STOP to opt out.",
}
SENDER = {"legal_name": "Acme (Pty) Ltd", "postal_address": "1 Test Street"}
SUBJECT = "Permission to share more information"
NEUTRAL_BODY = (
    "Hi Alex,\n\n"
    "My name is Alex, from Acme (Pty) Ltd. We provide invoice software for small businesses.\n\n"
    "If you would like more information, please reply and let me know.\n\n"
    "Alex\nAcme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
)
SECOND_NEUTRAL_BODY = (
    "Hello Alex,\n\n"
    "I am Alex from Acme (Pty) Ltd. Our company provides invoice software.\n\n"
    "If you are interested, please reply and tell me.\n\n"
    "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
)
FALSE_POSITIVE_NEUTRAL_BODY = (
    "Hi Alex,\n\n"
    "My name is Alex, from Acme (Pty) Ltd. We provide invoice software and use "
    "a clean pixel layout. I am writing to you today to ask permission to share "
    "more information. I look forward to your review.\n\n"
    "If you are interested, please reply now and let me know.\n\n"
    "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
)


def module() -> PopiaModule:
    obj = get_module()
    assert isinstance(obj, PopiaModule)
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
        "policy_module_id": "popia",
        "policy_module_version": "0.1.0",
        "policy_config": CONFIG,
        "message_id": "message-1",
        "message_kind": "consent_request",
        "channel": "email",
        "sending_domain": "acme.example",
        "list_id": "list-1",
        "campaign_id": "campaign-1",
        "step": 1,
        "recipient_email": "a@acme.example",
        "recipient_company_key": "d:acme.example",
        "recipient_label": "Acme",
        "draft_subject": SUBJECT,
        "draft_body": NEUTRAL_BODY,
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
        "policy_module_id": "popia",
        "policy_module_version": "0.1.0",
        "policy_config": CONFIG,
        "message_id": "message-1",
        "message_kind": "consent_request",
        "channel": "email",
        "subject": SUBJECT,
        "body": NEUTRAL_BODY,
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
        "policy_module_id": "popia",
        "policy_module_version": "0.1.0",
        "policy_config": CONFIG,
        "event_type": "message_sent",
        "message_id": "message-1",
        "message_kind": "consent_request",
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


def assert_explainable(reasons) -> None:
    mod = module()
    source_ids = {source.id for source in SOURCES}
    for reason in reasons:
        explanation = mod.explain(reason)
        assert explanation.text
        assert explanation.source_ids
        assert set(explanation.source_ids) <= source_ids
        assert reason in mod.REASON_CODES


def test_metadata_and_protocol_shape() -> None:
    mod = module()
    assert mod.id == "popia" and mod.version == "0.1.0"
    assert mod.jurisdictions == ("ZA",)
    assert mod.strictness == 50 and mod.sticky_mark == "popia"
    assert mod.contract_version == "1"
    assert mod.unsubscribe_link == {
        "consent_request": "forbidden",
        "follow_up": "allowed",
        "reply": "allowed",
    }
    assert mod.unsubscribe_wording is None
    assert DEFAULT_CONSENT_SCOPE == "goods/services described in the approved consent request"
    assert mod.requires == frozenset(
        {
            "ledger.one_shot",
            "ledger.never_mail",
            "ledger.consent",
            "ledger.sticky_marking",
            "content.guard",
            "reply.intent",
            "audit.append",
        }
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


def test_assess_consent_request_allowed_claims_one_shot() -> None:
    decision = module().assess(send_context())
    assert decision.allowed is True
    assert decision.reason_code == "consent_request_allowed"
    assert [effect.type for effect in decision.effects] == ["claim_one_shot"]
    assert dict(decision.effects[0].params) == {"channel": "email"}
    assert_explainable([decision.reason_code])


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"has_prior_request": True, "one_shot_state": "claimed"}, "one_shot_used"),
        ({"has_prior_request": True, "one_shot_state": "consumed"}, "one_shot_used"),
        ({"one_shot_state": "consumed"}, "one_shot_used"),
        ({"never_mail": True}, "permanent_suppression"),
        ({"active_send_hold": True}, "send_hold_present"),
        (
            {
                "has_consent": True,
                "consent_channel": "email",
                "consent_scope": DEFAULT_CONSENT_SCOPE,
            },
            "already_consented",
        ),
    ],
)
def test_assess_consent_request_blocked(overrides, expected) -> None:
    decision = module().assess(send_context(ledger=ledger(**overrides)))
    assert decision.allowed is False
    assert decision.reason_code == expected
    assert decision.effects == ()
    assert_explainable([decision.reason_code])


def test_assess_released_claim_does_not_block_fresh_request() -> None:
    decision = module().assess(
        send_context(
            ledger=ledger(one_shot_state="released", has_prior_request=False)
        )
    )
    assert decision.allowed is True
    assert decision.reason_code == "consent_request_allowed"


def test_assess_follow_up_requires_exact_channel_scope_consent() -> None:
    mod = module()
    consent = ledger(
        has_consent=True,
        consent_channel="email",
        consent_scope=DEFAULT_CONSENT_SCOPE,
        consent_granted_at=NOW,
    )
    allowed = mod.assess(send_context(message_kind="follow_up", ledger=consent))
    assert allowed.allowed is True and allowed.reason_code == "follow_up_allowed"

    no_consent = mod.assess(
        send_context(message_kind="follow_up", ledger=ledger())
    )
    assert no_consent.allowed is False and no_consent.reason_code == "consent_required"

    wrong_channel = mod.assess(
        send_context(
            message_kind="follow_up",
            ledger=ledger(
                has_consent=True,
                consent_channel="sms",
                consent_scope=DEFAULT_CONSENT_SCOPE,
            ),
        )
    )
    assert wrong_channel.allowed is False
    assert wrong_channel.reason_code in {"consent_scope_mismatch", "consent_required"}
    assert_explainable([wrong_channel.reason_code])

    wrong_scope = mod.assess(
        send_context(
            message_kind="follow_up",
            ledger=ledger(
                has_consent=True,
                consent_channel="email",
                consent_scope="a different product",
            ),
        )
    )
    assert wrong_scope.allowed is False
    assert wrong_scope.reason_code == "consent_scope_mismatch"


def test_assess_kind_and_reply_matrix() -> None:
    mod = module()
    for kind in ("sequence", "first", "unknown"):
        decision = mod.assess(send_context(message_kind=kind))
        assert decision.allowed is False
        assert decision.reason_code == "kind_not_allowed"
        assert_explainable([decision.reason_code])

    no_evidence = mod.assess(send_context(message_kind="reply"))
    assert no_evidence.allowed is False
    assert no_evidence.reason_code == "reply_evidence_required"
    assert_explainable([no_evidence.reason_code])

    reply = mod.assess(
        send_context(message_kind="reply", inbound_reply_event_id="reply-1")
    )
    assert reply.allowed is True and reply.reason_code == "reply_allowed"
    assert reply.effects == ()


def test_content_guard_accepts_neutral_examples() -> None:
    mod = module()
    for body in (NEUTRAL_BODY, SECOND_NEUTRAL_BODY, FALSE_POSITIVE_NEUTRAL_BODY):
        result = mod.content_guard(draft_context(body=body))
        assert result.ok is True, result.reasons
        assert result.reasons == ()


def _mutated_body(replacement: str) -> str:
    return (
        "Hi Alex,\n\n"
        "My name is Alex, from Acme (Pty) Ltd. We provide invoice software.\n\n"
        + replacement
        + "\n\nAcme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
    )


@pytest.mark.parametrize(
    ("body", "subject", "config", "expected"),
    [
        (
            _mutated_body("Visit https://example.com for more."),
            SUBJECT,
            CONFIG,
            "link_not_allowed",
        ),
        (
            _mutated_body("Email mailto:info@example.com for more."),
            SUBJECT,
            CONFIG,
            "link_not_allowed",
        ),
        (_mutated_body("<b>More information</b>"), SUBJECT, CONFIG, "html_not_allowed"),
        (
            _mutated_body("We use a tracking pixel to see opens."),
            SUBJECT,
            CONFIG,
            "tracking_not_allowed",
        ),
        (_mutated_body("Our price is $100 with a discount."), SUBJECT, CONFIG, "price_or_offer"),
        (
            _mutated_body("We are offering a free consultation."),
            SUBJECT,
            CONFIG,
            "price_or_offer",
        ),
        (_mutated_body("Book a call with our sales team."), SUBJECT, CONFIG, "booking_cta"),
        (
            _mutated_body("Arrange a call with our team."),
            SUBJECT,
            CONFIG,
            "booking_cta",
        ),
        (
            _mutated_body("This is urgent and only available today."),
            SUBJECT,
            CONFIG,
            "urgency",
        ),
        (_mutated_body("Features:\n- Invoicing\n- Reports"), SUBJECT, CONFIG, "feature_list"),
        (
            _mutated_body("- Invoicing\n- Reports"),
            SUBJECT,
            CONFIG,
            "feature_list",
        ),
        (
            _mutated_body("1. Invoicing\n2. Reports"),
            SUBJECT,
            CONFIG,
            "feature_list",
        ),
        (
            _mutated_body("Trusted by 500 clients and award winning."),
            SUBJECT,
            CONFIG,
            "social_proof",
        ),
        (
            _mutated_body(
                "If you would like more information, please reply and let me know. "
                "Please reply and tell me if you want more."
            ),
            SUBJECT,
            CONFIG,
            "multiple_ctas",
        ),
        (
            _mutated_body("I will send you more information after this email."),
            SUBJECT,
            CONFIG,
            "presumptive_promise",
        ),
        (NEUTRAL_BODY, "Re: Permission to share more information", CONFIG, "deceptive_subject"),
        (
            "Hi {{first_name}},\n\nWe provide invoice software. Please reply if you want more.\n\n"
            "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out.",
            SUBJECT,
            CONFIG,
            "unresolved_placeholder",
        ),
    ],
)
def test_content_guard_rejects_forbidden_copy(body, subject, config, expected) -> None:
    mod = module()
    result = mod.content_guard(
        draft_context(body=body, subject=subject, policy_config=config)
    )
    assert result.ok is False
    assert expected in result.reasons, result.reasons
    assert_explainable(result.reasons)


def test_content_guard_missing_required_parts_and_limits() -> None:
    mod = module()
    no_identity = (
        "Hi Alex,\n\nOur company provides invoice software.\n\n"
        "If you would like more information, please reply and let me know.\n\n"
        "1 Test Street\nReply STOP to opt out."
    )
    result = mod.content_guard(draft_context(body=no_identity))
    assert result.ok is False and "missing_identity" in result.reasons
    assert_explainable(result.reasons)

    no_postal = (
        "Hi Alex,\n\nMy name is Alex, from Acme (Pty) Ltd. We provide invoice software.\n\n"
        "If you would like more information, please reply and let me know.\n\n"
        "Acme (Pty) Ltd\nReply STOP to opt out."
    )
    result = mod.content_guard(draft_context(body=no_postal))
    assert result.ok is False and "missing_postal_address" in result.reasons

    no_opt_out = (
        "Hi Alex,\n\nMy name is Alex, from Acme (Pty) Ltd. We provide invoice software.\n\n"
        "If you would like more information, please reply and let me know.\n\n"
        "Acme (Pty) Ltd\n1 Test Street"
    )
    result = mod.content_guard(draft_context(body=no_opt_out))
    assert result.ok is False and "missing_opt_out_line" in result.reasons

    no_invitation = (
        "Hi Alex,\n\nMy name is Alex, from Acme (Pty) Ltd. We provide invoice software.\n\n"
        "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
    )
    result = mod.content_guard(draft_context(body=no_invitation))
    assert result.ok is False and "missing_reply_invitation" in result.reasons

    no_reason = (
        "Hi Alex,\n\n"
        "If you would like more information, please reply and let me know.\n\n"
        "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
    )
    result = mod.content_guard(draft_context(body=no_reason))
    assert result.ok is False and "missing_reason_for_writing" in result.reasons
    assert_explainable(result.reasons)

    result = mod.content_guard(draft_context(subject=""))
    assert result.ok is False and "subject_required" in result.reasons

    result = mod.content_guard(draft_context(subject="x" * 201))
    assert result.ok is False and "subject_too_long" in result.reasons

    long_body = NEUTRAL_BODY + "\n\n" + ("additional words " * 120)
    result = mod.content_guard(draft_context(body=long_body))
    assert result.ok is False and "body_too_long" in result.reasons

    many_paragraphs = (
        "Hi Alex,\n\nOne short paragraph.\n\nTwo short paragraph.\n\nThree short paragraph.\n\n"
        "If you would like more information, please reply and let me know.\n\n"
        "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
    )
    result = mod.content_guard(draft_context(body=many_paragraphs))
    assert result.ok is False and "too_many_paragraphs" in result.reasons


def test_content_guard_paragraph_limit_with_legal_name_in_first_paragraph() -> None:
    body = (
        "Hi Alex,\n\n"
        "My name is Alex, from Acme (Pty) Ltd. We provide invoice software.\n\n"
        "Paragraph two.\n\n"
        "Paragraph three.\n\n"
        "Paragraph four.\n\n"
        "Paragraph five.\n\n"
        "If you would like more information, please reply and let me know.\n\n"
        "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
    )
    result = module().content_guard(draft_context(body=body))
    assert result.ok is False
    assert "too_many_paragraphs" in result.reasons
    assert_explainable(result.reasons)


def test_content_guard_limits_use_raw_rendered_text() -> None:
    mod = module()
    padded_body = NEUTRAL_BODY.replace(
        "We provide invoice software for small businesses.",
        "We" + (" " * 1400) + "provide invoice software for small businesses.",
    )
    assert len(padded_body) > 1500
    assert len(" ".join(padded_body.split())) <= 1500
    result = mod.content_guard(draft_context(body=padded_body))
    assert result.ok is False and "body_too_long" in result.reasons

    padded_subject = "Permission" + (" " * 300) + "to share more information"
    assert len(padded_subject) > 200
    assert len(" ".join(padded_subject.split())) <= 200
    result = mod.content_guard(draft_context(subject=padded_subject))
    assert result.ok is False and "subject_too_long" in result.reasons


def test_content_guard_numeric_date_is_not_a_feature_list() -> None:
    body = (
        "Hi Alex,\n\n"
        "My name is Alex, from Acme (Pty) Ltd. We provide invoice software. "
        "Our next release is planned for 29. December 2026.\n\n"
        "If you would like more information, please reply and let me know.\n\n"
        "Acme (Pty) Ltd\n1 Test Street\nReply STOP to opt out."
    )
    result = module().content_guard(draft_context(body=body))
    assert result.ok is True, result.reasons


def test_content_guard_opt_out_line_with_url_is_rejected() -> None:
    config = {
        **CONFIG,
        "opt_out_line": "Reply or visit https://example.com/stop",
    }
    body = NEUTRAL_BODY.replace("Reply STOP to opt out.", config["opt_out_line"])
    result = module().content_guard(draft_context(body=body, policy_config=config))
    assert result.ok is False
    assert "opt_out_line_has_url" in result.reasons
    assert_explainable(result.reasons)


def test_content_guard_forbids_unsubscribe_variable_in_consent_request() -> None:
    body = NEUTRAL_BODY.replace(
        "Reply STOP to opt out.",
        "Reply STOP to opt out.\n{{unsubscribe_url}}",
    )
    result = module().content_guard(draft_context(body=body))
    assert result.ok is False
    assert "link_not_allowed" in result.reasons
    assert "unresolved_placeholder" in result.reasons
    assert_explainable(result.reasons)

    subject_result = module().content_guard(
        draft_context(subject="Permission {{unsubscribe_url}}")
    )
    assert subject_result.ok is False
    assert "link_not_allowed" in subject_result.reasons


def test_follow_up_and_reply_allowed_mode_does_not_require_a_url() -> None:
    body = (
        "Hi Alex,\n\nHere is the information you asked for.\n\n"
        "Acme (Pty) Ltd\nReply STOP to opt out."
    )
    for kind in ("follow_up", "reply"):
        result = module().content_guard(draft_context(message_kind=kind, body=body))
        assert result.ok is True, (kind, result.reasons)


def test_follow_up_and_reply_allow_normal_content_but_need_identity_and_opt_out() -> None:
    mod = module()
    normal = (
        "Hi Alex,\n\nHere is the information you asked for: https://example.com. "
        "The price is $100 and you can book a call if you like.\n\n"
        "Acme (Pty) Ltd\nReply STOP to opt out."
    )
    for kind in ("follow_up", "reply"):
        result = mod.content_guard(
            draft_context(
                message_kind=kind,
                subject="Re: your enquiry" if kind == "reply" else "Your information",
                body=normal,
            )
        )
        assert result.ok is True, (kind, result.reasons)

    missing = mod.content_guard(
        draft_context(
            message_kind="follow_up",
            body="Hi Alex,\n\nHere is the information you asked for.",
        )
    )
    assert missing.ok is False
    assert "missing_identity" in missing.reasons
    assert "missing_opt_out_line" in missing.reasons


def test_on_event_matrix() -> None:
    mod = module()
    mark = mod.on_event(
        event_context(
            event_type="contact_added_to_list", message_id=None, message_kind=None
        )
    )
    assert [e.type for e in mark] == ["set_sticky_mark"]
    assert dict(mark[0].params) == {"mark": "popia"}

    for outcome in ("provider_accepted", "possibly_sent"):
        effects = mod.on_event(
            event_context(event_type="message_sent", delivery_outcome=outcome)
        )
        assert [e.type for e in effects] == ["set_send_hold"]
    for kind in ("follow_up", "reply"):
        effects = mod.on_event(
            event_context(
                event_type="message_sent",
                message_kind=kind,
                delivery_outcome="provider_accepted",
            )
        )
        assert effects == ()

    positive = mod.on_event(
        event_context(
            event_type="replied",
            intent="positive",
            reply_matches_recipient=True,
            replying_email="a@acme.example",
            reply_event_id="reply-1",
            evidence_ref="ev-1",
        )
    )
    assert [e.type for e in positive] == ["lift_send_hold", "grant_consent"]
    assert dict(positive[1].params) == {
        "scope": DEFAULT_CONSENT_SCOPE,
        "channel": "email",
    }

    assert (
        mod.on_event(
            event_context(
                event_type="replied",
                intent="positive",
                reply_matches_recipient=False,
                replying_email="other@acme.example",
            )
        )
        == ()
    )
    assert (
        mod.on_event(
            event_context(
                event_type="replied",
                intent="positive",
                reply_matches_recipient=True,
                ledger=ledger(never_mail=True),
            )
        )
        == ()
    )
    for intent, reason in (("negative", "negative_reply"), ("opt_out", "opt_out")):
        effect = mod.on_event(event_context(event_type="replied", intent=intent))
        assert len(effect) == 1 and effect[0].type == "set_never_mail"
        assert dict(effect[0].params) == {"reason": reason}
    assert [e.type for e in mod.on_event(event_context(event_type="opt_out"))] == [
        "set_never_mail"
    ]
    for intent in ("auto_reply", "unknown"):
        assert mod.on_event(event_context(event_type="replied", intent=intent)) == ()
    for event_type in ("delivered", "delivery_failed"):
        assert mod.on_event(event_context(event_type=event_type)) == ()


def test_every_code_explains_to_declared_official_source() -> None:
    mod = module()
    source_ids = {source.id for source in mod.sources}
    assert mod.REASON_CODES
    assert "outside_consent_scope" not in mod.REASON_CODES
    for code in mod.REASON_CODES:
        explanation = mod.explain(code)
        assert explanation.text
        assert explanation.source_ids
        assert set(explanation.source_ids) <= source_ids
    with pytest.raises(KeyError):
        mod.explain("does_not_exist")


def test_g6_recorded_codes_have_expected_sources() -> None:
    mod = module()
    expected = {
        "ZA-POPIA-S69",
        "ZA-POPIA-REG6",
        "ZA-POPIA-ACT-S11",
        "ZA-POPIA-DM-GUIDANCE",
    }
    for code in (
        "unsubscribe_recorded",
        "opt_out_recorded",
        "negative_reply_recorded",
    ):
        explanation = mod.explain(code)
        assert explanation.text
        assert set(explanation.source_ids) == expected
