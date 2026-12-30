"""CAN-SPAM (United States) compliance module implementation."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from typing import Any

from larcombe_contracts import (
    Decision,
    DraftContext,
    Effect,
    EventContext,
    Explanation,
    GuardResult,
    SendContext,
)

from .metadata import MODULE_METADATA
from .sources import SOURCES

_ALLOWED_KINDS = frozenset({"sequence", "follow_up", "reply"})
_DECEPTIVE_PREFIX_RE = re.compile(r"^\s*(?:re|fwd|fw)\s*:", re.IGNORECASE)
_UNSUBSCRIBE_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)

_REASON_EXPLANATIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "sequence_allowed": (
        "A non-suppressed recipient may receive an ordinary sequence message under "
        "CAN-SPAM; opt-out and content requirements still apply.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "follow_up_allowed": (
        "A non-suppressed recipient may receive a follow-up under CAN-SPAM; opt-out "
        "and content requirements still apply.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "reply_allowed": (
        "An operator reply to an inbound message is permitted under CAN-SPAM.",
        ("US-CANSPAM-STATUTE", "US-FTC-GUIDE"),
    ),
    "kind_not_allowed": (
        "This message kind is not permitted under CAN-SPAM; consent_request is a "
        "POPIA-only message kind.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "missing_opt_out_line": (
        "The message must include the configured clear and conspicuous opt-out "
        "notice/mechanism.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "missing_postal_address": (
        "The message must include the configured valid physical postal address.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "deceptive_subject": (
        "The subject line must not mislead the recipient about the message's subject "
        "or origin, for example by imitating a reply or forwarded message.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "permanent_suppression": (
        "A permanent opt-out or suppression applies to this recipient or company; no "
        "send is allowed.",
        ("US-CANSPAM-STATUTE", "US-FTC-GUIDE"),
    ),
    "send_hold_present": (
        "An active compliance hold applies to this recipient; no send is allowed.",
        ("US-CANSPAM-STATUTE", "US-FTC-GUIDE"),
    ),
    "missing_unsubscribe_url": (
        "A CAN-SPAM message must include a working unsubscribe link; no unsubscribe "
        "URL was present in the rendered message.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "unsubscribe_recorded": (
        "The recipient used the unsubscribe mechanism; permanent never-mail has been "
        "recorded for this sender and address or company. Consent or a later positive "
        "reply cannot override it.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "opt_out_recorded": (
        "The recipient explicitly asked to stop receiving emails; permanent never-mail "
        "has been recorded. Consent or a later positive reply cannot override it.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
    "negative_reply_recorded": (
        "The recipient declined or said they were not interested; permanent never-mail "
        "has been recorded. A later positive reply cannot override it.",
        ("US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"),
    ),
}


def _norm(value: object) -> str:
    text = unicodedata.normalize("NFKC", "" if value is None else str(value))
    return " ".join(text.casefold().split())


def _get(mapping: Any, key: str, default: str = "") -> str:
    if isinstance(mapping, Mapping):
        value = mapping.get(key, default)
    else:
        value = getattr(mapping, key, default)
    return value if isinstance(value, str) else ""


def _deceptive_subject(subject: str) -> bool:
    return bool(_DECEPTIVE_PREFIX_RE.search(subject))


class CanSpamModule:
    """Pure-policy CAN-SPAM compliance module (ADR 0006 §5.1)."""

    id = "can-spam"
    version = "0.1.0"
    jurisdictions = ("US",)
    requires = MODULE_METADATA["requires"]
    sources = SOURCES
    SOURCES = SOURCES
    policy_schema = MODULE_METADATA["policy_schema"]
    strictness = 10
    sticky_mark = None
    contract_version = "1"
    unsubscribe_link = MODULE_METADATA["unsubscribe_link"]
    unsubscribe_wording = MODULE_METADATA["unsubscribe_wording"]
    REASON_CODES = frozenset(_REASON_EXPLANATIONS)

    def assess(self, ctx: SendContext) -> Decision:
        """Assess a CAN-SPAM send against suppression and message kind."""
        ledger = getattr(ctx, "ledger", None)
        if bool(getattr(ledger, "never_mail", False)):
            return Decision(False, "permanent_suppression")
        if bool(getattr(ledger, "active_send_hold", False)):
            return Decision(False, "send_hold_present")

        kind = getattr(ctx, "message_kind", None)
        if kind == "sequence":
            return Decision(True, "sequence_allowed")
        if kind == "follow_up":
            return Decision(True, "follow_up_allowed")
        if kind == "reply":
            return Decision(True, "reply_allowed")
        return Decision(False, "kind_not_allowed")

    def content_guard(self, ctx: DraftContext) -> GuardResult:
        """Require the configured opt-out and postal address; reject deceptive subjects."""
        kind = getattr(ctx, "message_kind", None)
        if kind not in _ALLOWED_KINDS:
            return GuardResult(False, ("kind_not_allowed",))

        subject = _norm(getattr(ctx, "subject", "") or "")
        body = _norm(getattr(ctx, "body", "") or "")
        config = getattr(ctx, "policy_config", {})
        opt_line = _norm(_get(config, "opt_out_line"))
        postal = _norm(_get(config, "postal_address"))
        reasons: list[str] = []
        supplied_modes = getattr(self, "unsubscribe_link", None)
        mode = (
            supplied_modes.get(kind, "forbidden")
            if isinstance(supplied_modes, Mapping)
            else "forbidden"
        )
        if mode == "required" and not _UNSUBSCRIBE_URL_RE.search(body):
            reasons.append("missing_unsubscribe_url")
        if not opt_line or opt_line not in body:
            reasons.append("missing_opt_out_line")
        if not postal or postal not in body:
            reasons.append("missing_postal_address")
        if kind != "reply" and _deceptive_subject(subject):
            reasons.append("deceptive_subject")
        return GuardResult(not reasons, tuple(reasons))

    def on_event(self, event: EventContext) -> tuple[Effect, ...]:
        """Return the CAN-SPAM effects for an event (ADR 0006 §5.1)."""
        event_type = getattr(event, "event_type", None)
        intent = getattr(event, "intent", None)
        if event_type == "opt_out" or (
            event_type == "replied" and intent == "opt_out"
        ):
            return (Effect("set_never_mail", {"reason": "opt_out"}),)
        if event_type == "replied" and intent == "negative":
            return (Effect("set_never_mail", {"reason": "negative_reply"}),)
        # Every reply stops the sequence in core. Auto-reply/OOO and unknown
        # intents do not create permanent suppression; no send hold exists here.
        return ()

    def explain(self, reason_code: str) -> Explanation:
        """Return static explanation text and source ids for a reason code."""
        if reason_code not in _REASON_EXPLANATIONS:
            raise KeyError(reason_code)
        text, source_ids = _REASON_EXPLANATIONS[reason_code]
        return Explanation(text=text, source_ids=source_ids)


_MODULE = CanSpamModule()


def get_module() -> CanSpamModule:
    """Return the CAN-SPAM compliance module object."""
    return _MODULE
