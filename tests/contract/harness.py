"""Reusable contract conformance harness for compliance module authors.

Import these assertions and context builders from your own test suite. The
harness checks the frozen contract surface (ADR 0006 §1) without touching the
database; core engine behaviour is covered by ``tests/integration``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from larcombe_contracts import (
    CONTRACT_VERSION,
    CORE_CAPABILITIES,
    EFFECT_PHASES,
    EFFECT_TYPES,
    EVENT_TYPES,
    INTENTS,
    MESSAGE_KINDS,
    ComplianceModule,
    Decision,
    DraftContext,
    Effect,
    EventContext,
    Explanation,
    GuardResult,
    LedgerSnapshot,
    SendContext,
    Source,
)

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
FAKE_SOURCE = Source(
    id="HARNESS-1",
    title="Harness source",
    url="https://example.test/harness",
    publisher="Contract harness",
    official=True,
)


def make_ledger(**overrides: Any) -> LedgerSnapshot:
    values: dict[str, Any] = {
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


def make_send_context(**overrides: Any) -> SendContext:
    values: dict[str, Any] = {
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "policy_id": "00000000-0000-0000-0000-000000000002",
        "policy_module_id": "example",
        "policy_module_version": "1.0.0",
        "policy_config": {"opt_out_line": "Reply STOP"},
        "message_id": "00000000-0000-0000-0000-000000000003",
        "message_kind": "sequence",
        "channel": "email",
        "sending_domain": "example.test",
        "list_id": "00000000-0000-0000-0000-000000000004",
        "campaign_id": "00000000-0000-0000-0000-000000000005",
        "step": 1,
        "recipient_email": "recipient@example.test",
        "recipient_company_key": "d:example.test",
        "recipient_label": "Recipient",
        "draft_subject": "Hello",
        "draft_body": "A neutral message. Reply STOP to opt out.",
        "sender_identity": {"legal_name": "Example Co", "postal_address": "1 Street"},
        "inbound_reply_event_id": None,
        "inbound_reply_text": None,
        "ledger": make_ledger(),
        "capabilities": frozenset(CORE_CAPABILITIES),
        "now": NOW,
    }
    values.update(overrides)
    return SendContext(**values)


def make_draft_context(**overrides: Any) -> DraftContext:
    values: dict[str, Any] = {
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "policy_id": "00000000-0000-0000-0000-000000000002",
        "policy_module_id": "example",
        "policy_module_version": "1.0.0",
        "policy_config": {"opt_out_line": "Reply STOP"},
        "message_id": "00000000-0000-0000-0000-000000000003",
        "message_kind": "sequence",
        "channel": "email",
        "subject": "Hello",
        "body": "A neutral message. Reply STOP to opt out.",
        "sender_identity": {"legal_name": "Example Co", "postal_address": "1 Street"},
        "recipient_email": "recipient@example.test",
        "recipient_company_key": "d:example.test",
        "recipient_label": "Recipient",
        "capabilities": frozenset(CORE_CAPABILITIES),
        "now": NOW,
    }
    values.update(overrides)
    return DraftContext(**values)


def make_event_context(event_type: str, **overrides: Any) -> EventContext:
    values: dict[str, Any] = {
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "policy_id": "00000000-0000-0000-0000-000000000002",
        "policy_module_id": "example",
        "policy_module_version": "1.0.0",
        "policy_config": {"opt_out_line": "Reply STOP"},
        "event_type": event_type,
        "message_id": (
            None
            if event_type == "contact_added_to_list"
            else "00000000-0000-0000-0000-000000000003"
        ),
        "message_kind": None if event_type == "contact_added_to_list" else "sequence",
        "recipient_email": "recipient@example.test",
        "original_recipient_email": "recipient@example.test",
        "replying_email": (
            "recipient@example.test" if event_type == "replied" else None
        ),
        "replying_email_hash": "a" * 64 if event_type == "replied" else None,
        "reply_matches_recipient": event_type == "replied",
        "recipient_company_key": "d:example.test",
        "sending_domain": "example.test",
        "channel": "email",
        "list_id": (
            "00000000-0000-0000-0000-000000000004"
            if event_type == "contact_added_to_list"
            else None
        ),
        "contact_id": "00000000-0000-0000-0000-000000000006",
        "intent": (
            {"replied": "positive", "opt_out": None}.get(event_type)
        ),
        "reply_text": "Yes please" if event_type == "replied" else None,
        "reply_event_id": (
            "00000000-0000-0000-0000-000000000007"
            if event_type in ("replied", "opt_out")
            else None
        ),
        "evidence_ref": (
            "ev-1" if event_type in ("replied", "opt_out") else None
        ),
        "delivery_outcome": (
            "provider_accepted" if event_type == "message_sent" else None
        ),
        "ledger": make_ledger(),
        "capabilities": frozenset(CORE_CAPABILITIES),
        "now": NOW,
    }
    values.update(overrides)
    return EventContext(**values)


class FakeEntryPoint:
    """Synthetic entry point used by tests and module authors (not installed)."""

    def __init__(
        self,
        name: str,
        module: Any = None,
        *,
        dist_name: str | None = None,
        load_result: Any = None,
        fail: bool = False,
        module_name: str | None = None,
    ) -> None:
        self.name = name
        self.module = module_name or f"fake_contract_{name.replace('-', '_')}"
        self.value = f"{self.module}:get_module"
        self.dist = (
            type("Dist", (), {"name": dist_name})() if dist_name is not None else None
        )
        self._module = module
        self._load_result = load_result
        self._fail = fail

    def load(self) -> Any:
        if self._fail:
            raise ImportError("synthetic load failure")
        if self._load_result is not None:
            return self._load_result
        module = self._module
        return lambda: module


def _check_effect(
    effect: object,
    *,
    phase: str,
    metadata: Any,
    label: str,
) -> None:
    if not isinstance(effect, Effect):
        raise AssertionError(f"{label}: returned a non-Effect object")
    if effect.type not in EFFECT_TYPES:
        raise AssertionError(f"{label}: unknown effect type {effect.type!r}")
    if phase not in EFFECT_PHASES[effect.type]:
        raise AssertionError(f"{label}: effect {effect.type!r} is invalid for {phase}")
    capability = {
        "claim_one_shot": "ledger.one_shot",
        "set_send_hold": "ledger.never_mail",
        "lift_send_hold": "ledger.never_mail",
        "set_never_mail": "ledger.never_mail",
        "grant_consent": "ledger.consent",
        "set_sticky_mark": "ledger.sticky_marking",
    }.get(effect.type)
    if capability is not None and capability not in metadata.requires:
        raise AssertionError(
            f"{label}: effect {effect.type!r} requires undeclared capability {capability}"
        )


def _check_explanation(module: Any, metadata: Any, code: str, label: str) -> None:
    if not isinstance(code, str) or not code.strip():
        raise AssertionError(f"{label}: invalid reason code {code!r}")
    try:
        explanation = module.explain(code)
    except Exception as exc:
        raise AssertionError(f"{label}: explain({code!r}) raised {exc!r}") from None
    if not isinstance(explanation, Explanation):
        raise AssertionError(f"{label}: explain({code!r}) did not return Explanation")
    if not isinstance(explanation.text, str) or not explanation.text.strip():
        raise AssertionError(f"{label}: explain({code!r}) has empty text")
    if "@" in explanation.text:
        raise AssertionError(
            f"{label}: explain({code!r}) explanation contains email-like PII ('@')"
        )
    source_ids = explanation.source_ids
    if not isinstance(source_ids, (tuple, list)) or not source_ids:
        raise AssertionError(f"{label}: explain({code!r}) has no source ids")
    known = {source.id for source in module.sources}
    for source_id in source_ids:
        if isinstance(source_id, str) and "@" in source_id:
            raise AssertionError(
                f"{label}: explain({code!r}) source id contains email-like PII ('@')"
            )
        if not isinstance(source_id, str) or source_id not in known:
            raise AssertionError(
                f"{label}: explain({code!r}) cites unknown source {source_id!r}"
            )


def _check_source(source: object) -> None:
    if not isinstance(source, Source):
        raise AssertionError("sources must contain larcombe_contracts.Source objects")
    if not isinstance(source.id, str) or not source.id.strip():
        raise AssertionError("source id must be a non-empty string")
    if not isinstance(source.title, str) or not source.title.strip():
        raise AssertionError(f"source {source.id} title must be non-empty")
    if not isinstance(source.publisher, str) or not source.publisher.strip():
        raise AssertionError(f"source {source.id} publisher must be non-empty")
    if not isinstance(source.url, str) or not source.url.startswith("https://"):
        raise AssertionError(f"source {source.id} URL must be https")


def assert_module_conforms(
    module: Any, *, entry_name: str | None = None, reason_codes: Any = None
) -> None:
    """Assert a module satisfies the ADR 0006 contract conformance surface.

    Raises AssertionError with a clear message. Does not require the module to
    be installed; use ``FakeEntryPoint`` with ``larcombe_core.compliance.loader``
    to test discovery.
    """
    expected = entry_name or getattr(module, "id", None)
    if not isinstance(expected, str) or not expected:
        raise AssertionError("module id must be a non-empty string")
    if getattr(module, "id", None) != expected:
        raise AssertionError("module id must equal the entry point name")
    if not isinstance(getattr(module, "version", None), str) or not module.version:
        raise AssertionError("module version must be a non-empty string")
    if getattr(module, "contract_version", None) != CONTRACT_VERSION:
        raise AssertionError("module contract_version is unsupported")
    jurisdictions = getattr(module, "jurisdictions", None)
    if (
        not isinstance(jurisdictions, (tuple, list))
        or not jurisdictions
        or any(not isinstance(item, str) or not item for item in jurisdictions)
    ):
        raise AssertionError("jurisdictions must be a non-empty tuple of strings")
    requires = getattr(module, "requires", None)
    if not isinstance(requires, (set, frozenset, tuple)):
        raise AssertionError("requires must be a set/frozenset/tuple")
    if any(item not in CORE_CAPABILITIES for item in requires):
        raise AssertionError(
            f"requires undeclared core capability: {sorted(set(requires) - CORE_CAPABILITIES)}"
        )
    strictness = getattr(module, "strictness", None)
    if not isinstance(strictness, int) or isinstance(strictness, bool) or strictness < 0:
        raise AssertionError("strictness must be a non-negative integer")
    sticky_mark = getattr(module, "sticky_mark", None)
    if sticky_mark is not None and (not isinstance(sticky_mark, str) or not sticky_mark):
        raise AssertionError("sticky_mark must be None or a non-empty string")
    sources = getattr(module, "sources", None)
    so_sources = getattr(module, "SOURCES", None)
    if not isinstance(sources, (tuple, list)) or not sources:
        raise AssertionError("sources must be a non-empty tuple of Source objects")
    if tuple(sources) != tuple(so_sources or ()):
        raise AssertionError("SOURCES must equal sources")
    for source in sources:
        _check_source(source)
    if len({source.id for source in sources}) != len(sources):
        raise AssertionError("source ids must be unique")
    if not any(source.official for source in sources):
        raise AssertionError("at least one official source is required")
    policy_schema = getattr(module, "policy_schema", None)
    from larcombe_core.compliance.schema import validate_policy_schema

    try:
        validate_policy_schema(policy_schema)
    except ValueError as exc:
        raise AssertionError(f"unsupported policy_schema: {exc}") from None
    for method in ("assess", "content_guard", "on_event", "explain"):
        if not callable(getattr(module, method, None)):
            raise AssertionError(f"missing callable method {method}")
    raw = getattr(module, "MODULE_METADATA", None)
    if raw is not None:
        from larcombe_core.compliance.loader import build_module_metadata

        try:
            declared = build_module_metadata(raw)
        except ValueError as exc:
            raise AssertionError(f"invalid MODULE_METADATA: {exc}") from None
        if declared.id != module.id or declared.version != module.version:
            raise AssertionError("MODULE_METADATA id/version mismatch")
        if declared.requires != frozenset(requires):
            raise AssertionError("MODULE_METADATA requires mismatch")
        if declared.sources != tuple(sources):
            raise AssertionError("MODULE_METADATA sources mismatch")
    # assess for every canonical kind
    for kind in MESSAGE_KINDS:
        ctx = make_send_context(
            message_kind=kind,
            policy_module_id=module.id,
            policy_module_version=module.version,
            policy_config={"opt_out_line": "Reply STOP"},
            inbound_reply_event_id="ev-1" if kind == "reply" else None,
        )
        decision = module.assess(ctx)
        if not isinstance(decision, Decision):
            raise AssertionError(f"assess({kind}) did not return Decision")
        if not isinstance(decision.allowed, bool):
            raise AssertionError(f"assess({kind}).allowed must be bool")
        if not isinstance(decision.reason_code, str) or not decision.reason_code:
            raise AssertionError(f"assess({kind}) reason_code must be non-empty str")
        if not isinstance(decision.effects, tuple):
            raise AssertionError(f"assess({kind}).effects must be a tuple")
        _check_explanation(module, module, decision.reason_code, f"assess({kind})")
        for effect in decision.effects:
            _check_effect(effect, phase="assess", metadata=module, label=f"assess({kind})")
        if (
            decision.allowed
            and kind == "consent_request"
            and "ledger.one_shot" in requires
            and not any(effect.type == "claim_one_shot" for effect in decision.effects)
        ):
            raise AssertionError(
                "allowed consent_request on a one-shot module must request claim_one_shot"
            )
    for kind in MESSAGE_KINDS:
        ctx = make_draft_context(
            message_kind=kind,
            policy_module_id=module.id,
            policy_module_version=module.version,
        )
        result = module.content_guard(ctx)
        if not isinstance(result, GuardResult):
            raise AssertionError(f"content_guard({kind}) did not return GuardResult")
        if not isinstance(result.ok, bool):
            raise AssertionError(f"content_guard({kind}).ok must be bool")
        if not isinstance(result.reasons, tuple):
            raise AssertionError(f"content_guard({kind}).reasons must be a tuple")
        if not result.ok and not result.reasons:
            raise AssertionError(f"content_guard({kind}) failed without reasons")
        for reason in result.reasons:
            _check_explanation(module, module, reason, f"content_guard({kind})")
    for event_type in EVENT_TYPES:
        for intent in (INTENTS if event_type in ("replied",) else (None,)):
            ctx = make_event_context(
                event_type,
                intent=intent,
                policy_module_id=module.id,
                policy_module_version=module.version,
            )
            effects = module.on_event(ctx)
            if not isinstance(effects, (tuple, list)):
                raise AssertionError(f"on_event({event_type}) must return a sequence")
            for effect in effects:
                _check_effect(effect, phase="on_event", metadata=module, label=event_type)
    codes = getattr(module, "REASON_CODES", None)
    if codes is not None:
        for code in codes:
            _check_explanation(module, module, code, "reason_codes")
    if reason_codes is not None:
        for code in reason_codes:
            _check_explanation(module, module, code, "reason_codes")
    if not isinstance(module, ComplianceModule):
        raise AssertionError("module does not structurally satisfy ComplianceModule")


__all__ = [
    "FAKE_SOURCE",
    "NOW",
    "FakeEntryPoint",
    "assert_module_conforms",
    "make_draft_context",
    "make_event_context",
    "make_ledger",
    "make_send_context",
]
