"""Frozen Larcombe compliance module contract (ADR 0006, contract version 1).

This package is dependency-free (stdlib only) and is the only shared surface
between the control plane and compliance modules. Contexts and results are
frozen dataclasses; mapping fields are deep-frozen read-only copies and
capability/mark sets are ``frozenset`` values. Modules receive frozen
contexts and return decisions, guard results or effects; the core owns all
persistence, precedence, transactions, audit and policy pinning.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

__version__ = "0.1.0"
CONTRACT_VERSION = "1"

# Canonical stored/context message kinds (ADR 0006 §1.2). ``first`` is not a
# stored kind: the first message uses the campaign's kind.
MESSAGE_KINDS = ("consent_request", "sequence", "follow_up", "reply")

# Canonical event types (ADR 0006 §1.3).
EVENT_TYPES = (
    "contact_added_to_list",
    "message_sent",
    "delivered",
    "replied",
    "opt_out",
    "delivery_failed",
)

# Canonical reply intent values (ADR 0006 §1.3).
INTENTS = ("positive", "negative", "opt_out", "auto_reply", "unknown")

# Outcomes carried by ``message_sent`` (ADR 0006 §1.3).
DELIVERY_OUTCOMES = ("provider_accepted", "possibly_sent")

# The closed set of effect types core v1 executes (ADR 0006 §1.4).
EFFECT_TYPES = (
    "claim_one_shot",
    "set_send_hold",
    "lift_send_hold",
    "grant_consent",
    "set_never_mail",
    "set_sticky_mark",
    "hold_for_review",
    "require_approval",
)

# Capabilities offered by core v1 (ADR 0006 §1.5). ``pacing`` is deliberately
# absent at G4: a module requiring it refuses to load.
CORE_CAPABILITIES = frozenset(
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

# Permanent suppression reasons accepted by ``set_never_mail`` (ADR 0003).
SUPPRESSION_REASONS = (
    "opt_out",
    "negative_reply",
    "hard_bounce",
    "complaint",
    "manual_suppression",
    "legal_hold",
    "imported_suppression",
)

# Phase(s) in which each effect may be requested: "assess" for assess_message,
# "on_event" for handle_event (ADR 0006 §1.4). ``set_never_mail`` is allowed on
# the reply events (replied/opt_out); the engine enforces the event condition.
EFFECT_PHASES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "claim_one_shot": ("assess",),
        "set_send_hold": ("on_event",),
        "lift_send_hold": ("on_event",),
        "grant_consent": ("on_event",),
        "set_never_mail": ("on_event",),
        "set_sticky_mark": ("on_event",),
        "hold_for_review": ("assess",),
        "require_approval": ("assess",),
    }
)


def _freeze(value: Any) -> Any:
    """Return a deep read-only copy of mappings/sequences/sets for contexts."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    """Return a plain JSON-serializable copy of a frozen mapping/sequence."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_thaw(item) for item in value)
    return value


@dataclass(frozen=True, slots=True)
class Source:
    """One legal/regulator citation declared by a module."""

    id: str
    title: str
    url: str
    publisher: str
    provision: str = ""
    version_date: str = ""
    official: bool = True
    accessed_at: str = ""
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        """Return a plain mapping for CLI/UI rendering (no secrets)."""
        return {
            "id": self.id,
            "title": self.title,
            "url": self.url,
            "publisher": self.publisher,
            "provision": self.provision,
            "version_date": self.version_date,
            "official": self.official,
            "accessed_at": self.accessed_at,
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class Explanation:
    """Static, PII-free explanation text plus the cited source ids."""

    text: str
    source_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Effect:
    """A request for one core state change; ``type`` is in ``EFFECT_TYPES``."""

    type: str
    params: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "params", _freeze(self.params))


@dataclass(frozen=True, slots=True)
class Decision:
    """The result of ``assess``: allow/deny plus requested effects."""

    allowed: bool
    reason_code: str
    effects: tuple[Effect, ...] = ()


@dataclass(frozen=True, slots=True)
class GuardResult:
    """The result of ``content_guard``; ``ok=False`` holds the message."""

    ok: bool
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LedgerSnapshot:
    """The only ledger view a module receives (ADR 0006 §1.8)."""

    never_mail: bool
    active_send_hold: bool
    one_shot_state: str | None
    has_prior_request: bool
    has_consent: bool
    consent_scope: str | None
    consent_channel: str | None
    consent_granted_at: datetime | None
    sticky_marks: frozenset[str]

    def __post_init__(self) -> None:
        object.__setattr__(self, "sticky_marks", frozenset(self.sticky_marks))


@dataclass(frozen=True, slots=True)
class SendContext:
    """Frozen context passed to ``assess`` (ADR 0006 §1.8)."""

    tenant_id: str
    policy_id: str
    policy_module_id: str
    policy_module_version: str
    policy_config: Mapping[str, Any]
    message_id: str
    message_kind: str
    channel: str
    sending_domain: str
    list_id: str
    campaign_id: str
    step: int
    recipient_email: str
    recipient_company_key: str
    recipient_label: str
    draft_subject: str
    draft_body: str
    sender_identity: Mapping[str, Any]
    inbound_reply_event_id: str | None
    inbound_reply_text: str | None
    ledger: LedgerSnapshot
    capabilities: frozenset[str]
    now: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "policy_config", _freeze(self.policy_config))
        object.__setattr__(self, "sender_identity", _freeze(self.sender_identity))
        object.__setattr__(self, "capabilities", frozenset(self.capabilities))


@dataclass(frozen=True, slots=True)
class DraftContext:
    """Frozen context passed to ``content_guard`` (ADR 0006 §1.8)."""

    tenant_id: str
    policy_id: str
    policy_module_id: str
    policy_module_version: str
    policy_config: Mapping[str, Any]
    message_id: str
    message_kind: str
    channel: str
    subject: str
    body: str
    sender_identity: Mapping[str, Any]
    recipient_email: str
    recipient_company_key: str
    recipient_label: str
    capabilities: frozenset[str]
    now: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "policy_config", _freeze(self.policy_config))
        object.__setattr__(self, "sender_identity", _freeze(self.sender_identity))
        object.__setattr__(self, "capabilities", frozenset(self.capabilities))


@dataclass(frozen=True, slots=True)
class EventContext:
    """Frozen context passed to ``on_event`` (ADR 0006 §1.8)."""

    tenant_id: str
    policy_id: str
    policy_module_id: str
    policy_module_version: str
    policy_config: Mapping[str, Any]
    event_type: str
    message_id: str | None
    message_kind: str | None
    recipient_email: str
    original_recipient_email: str | None
    replying_email: str | None
    replying_email_hash: str | None
    reply_matches_recipient: bool
    recipient_company_key: str
    sending_domain: str | None
    channel: str
    list_id: str | None
    contact_id: str | None
    intent: str | None
    reply_text: str | None
    reply_event_id: str | None
    evidence_ref: str | None
    delivery_outcome: str | None
    ledger: LedgerSnapshot
    capabilities: frozenset[str]
    now: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "policy_config", _freeze(self.policy_config))
        object.__setattr__(self, "capabilities", frozenset(self.capabilities))


@dataclass(frozen=True, slots=True)
class ModuleMetadata:
    """Validated module attributes exposed by the core loader."""

    id: str
    version: str
    jurisdictions: tuple[str, ...]
    requires: frozenset[str]
    sources: tuple[Source, ...]
    policy_schema: Mapping[str, Any]
    strictness: int
    sticky_mark: str | None
    contract_version: str = CONTRACT_VERSION
    unsubscribe_link: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    unsubscribe_wording: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "jurisdictions", tuple(self.jurisdictions))
        object.__setattr__(self, "requires", frozenset(self.requires))
        object.__setattr__(self, "sources", tuple(self.sources))
        object.__setattr__(self, "policy_schema", _freeze(self.policy_schema))
        object.__setattr__(self, "unsubscribe_link", _freeze(self.unsubscribe_link))

    def as_dict(self) -> dict[str, Any]:
        """Return the JSON/CLI/UI-friendly module metadata shape."""
        return {
            "id": self.id,
            "version": self.version,
            "jurisdictions": list(self.jurisdictions),
            "requires": sorted(self.requires),
            "sources": [source.as_dict() for source in self.sources],
            "policy_schema": _thaw(self.policy_schema),
            "strictness": self.strictness,
            "sticky_mark": self.sticky_mark,
            "contract_version": self.contract_version,
            "unsubscribe_link": _thaw(self.unsubscribe_link),
            "unsubscribe_wording": self.unsubscribe_wording,
        }


@runtime_checkable
class ComplianceModule(Protocol):
    """Structural protocol every compliance module object implements."""

    id: str
    version: str
    jurisdictions: tuple[str, ...]
    requires: frozenset[str]
    sources: tuple[Source, ...]
    SOURCES: tuple[Source, ...]
    policy_schema: Mapping[str, Any]
    strictness: int
    sticky_mark: str | None
    contract_version: str

    def assess(self, ctx: SendContext) -> Decision: ...

    def content_guard(self, ctx: DraftContext) -> GuardResult: ...

    def on_event(self, event: EventContext) -> tuple[Effect, ...]: ...

    def explain(self, reason_code: str) -> Explanation: ...


__all__ = [
    "CORE_CAPABILITIES",
    "CONTRACT_VERSION",
    "DELIVERY_OUTCOMES",
    "EFFECT_PHASES",
    "EFFECT_TYPES",
    "EVENT_TYPES",
    "INTENTS",
    "MESSAGE_KINDS",
    "SUPPRESSION_REASONS",
    "ComplianceModule",
    "Decision",
    "DraftContext",
    "Effect",
    "EventContext",
    "Explanation",
    "GuardResult",
    "LedgerSnapshot",
    "ModuleMetadata",
    "SendContext",
    "Source",
]
