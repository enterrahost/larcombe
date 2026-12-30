"""POPIA (South Africa) compliance module implementation."""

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

from .metadata import DEFAULT_CONSENT_SCOPE, MODULE_METADATA
from .sources import SOURCES

_ALLOWED_KINDS = frozenset({"consent_request", "follow_up", "reply"})
_MAX_SUBJECT = 200
_MAX_BODY = 1500
_MAX_PARAGRAPHS = 3

_URL_RE = re.compile(
    r"https?://|www\.|mailto:|\[[^\]]+\]\([^)]+\)|<a\b|<img\b|<script\b"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|co|za|uk|au|nz|ca|de|fr|info|biz|me|app|dev|ai|xyz|online|site)\b",
    re.IGNORECASE,
)
_UNSUBSCRIBE_URL_VAR_RE = re.compile(r"\{\{\s*unsubscribe_url\s*\}\}", re.IGNORECASE)
_HTML_RE = re.compile(r"<[^>]+>")
_TRACKING_RE = re.compile(
    r"\b(?:tracking pixel|tracking link|tracking url|tracking parameter|"
    r"tracking code|email tracking|open pixel|web beacon|pixel tag|"
    r"1x1 pixel|utm_[a-z0-9_]+|read receipt|open rate|click tracking)\b",
    re.IGNORECASE,
)
_PRICE_RE = re.compile(
    r"\b(?:price|pricing|cost|costs|discount|discounts|offer|offers|offered|"
    r"offering|deal|deals|sale|free|free trial|free demo|for free|"
    r"free of charge|free access|trial|demo|"
    r"buy|purchase|quote|cheap|guarantee|no cost|risk[- ]free|limited time)\b"
    r"|[€£$]|\bR\s?\d",
    re.IGNORECASE,
)
_BOOKING_RE = re.compile(
    r"\b(?:book|booking|bookings|schedule|meeting|appointment|zoom|"
    r"calendar|click here|sign up|signup|register|get started|"
    r"call (?:us|me)|"
    r"arrange (?:a |an )?(?:call|meeting|appointment|chat|consultation))\b",
    re.IGNORECASE,
)
_URGENCY_RE = re.compile(
    r"\b(?:urgent|urgently|act now|hurry|asap|immediately|right away|"
    r"today only|only today|today's offer|offer ends today|ends today|"
    r"now or never|before it(?:'s| is) too late|"
    r"limited time|limited offer|limited spots?|limited availability|"
    r"last chance|expire|expires|expiring|deadline|don't miss|do not miss|"
    r"last day|final day|ends soon|closing soon|only \d+ (?:left|remaining)|"
    r"while supplies last|time[- ]sensitive)\b",
    re.IGNORECASE,
)
_FEATURE_RE = re.compile(
    r"\b(?:features|feature list|what(?:'s| is) included|capabilities|"
    r"integrations|our platform includes|product includes|includes:)\b",
    re.IGNORECASE,
)
_SOCIAL_RE = re.compile(
    r"\b(?:trusted by|testimonial|testimonials|case study|case studies|"
    r"as seen in|as seen on|success story|success stories|"
    r"(?:clients?|customers?)\s+(?:include|love|trust|say)|"
    r"award[- ]winning|awards? (?:won|winner)|won (?:an? )?award|"
    r"rated (?:excellent|five|5|top|best|#1|number one)|"
    r"(?:five|5)[- ]star|(?:featured|recognized|endorsed) (?:in|by))\b",
    re.IGNORECASE,
)
_CTA_RE = re.compile(
    r"\b(?:reply|let me know|get back to me|tell me|send me a message|contact me|"
    r"get in touch|write back|email me back|respond|book|booking|bookings|schedule|"
    r"meeting|call (?:us|me)|appointment|zoom|click here|sign up|signup|register|"
    r"get started|download|buy)\b",
    re.IGNORECASE,
)
_INVITATION_RE = re.compile(
    r"\b(?:reply|let me know|get back to me|tell me|send me a message|"
    r"contact me|get in touch|write back|email me back|respond)\b",
    re.IGNORECASE,
)
_PRESUMPTIVE_RE = re.compile(
    r"\b(?:i(?:'ll| will) send|i(?:'ll| will) share|i(?:'ll| will) follow up|"
    r"i(?:'ll| will) be in touch|you will receive|you'll receive)\b",
    re.IGNORECASE,
)
_CONDITIONAL_RE = re.compile(
    r"\b(?:if|would|reply|let me know|interested|ask)\b", re.IGNORECASE
)
_SUBJECT_PROMO_RE = re.compile(
    r"\b(?:free|offer|discount|urgent|last chance|act now|deal|guarantee|"
    r"risk[- ]free|limited time)\b",
    re.IGNORECASE,
)
_DECEPTIVE_PREFIX_RE = re.compile(r"^\s*(?:re|fwd|fw)\s*:", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{\{[^{}]*\}\}")
_MISLEADING_RE = re.compile(
    r"\b(?:guarantee|risk[- ]free|100%|best in class|world[- ]class|no risk|"
    r"proven results)\b",
    re.IGNORECASE,
)
_PURPOSE_RE = re.compile(
    r"\b(?:i(?:'m| am) (?:writing|reaching out|getting in touch|following up)|"
    r"i(?:'d| would) (?:like|love) to (?:ask|check|find out|introduce|share|see|"
    r"discuss|know|request|follow up)|"
    r"i wanted to (?:ask|check|find out|introduce|share|see|discuss|request|"
    r"follow up)|"
    r"we (?:wanted|(?:'d| would) (?:like|love)) to (?:ask|check|find out|"
    r"introduce|share|see|discuss|request|follow up)|"
    r"i work (?:at|for|with)|"
    r"we(?:'re| are) (?:a|an|reaching out|getting in touch|writing|following up)|"
    r"we(?:'d| would) like to (?:ask|check|find out|introduce|share|see|discuss|"
    r"request|follow up)|"
    r"we (?:provide|make|build|develop|create|supply|sell|offer|help|work|"
    r"speciali[sz]e)|"
    r"(?:our|my) (?:company|business|firm|team)\b[^.!?]{0,40}?"
    r"\b(?:provides|makes|builds|develops|creates|supplies|sells|offers|helps|"
    r"works|speciali[sz]es|is a|is an)|"
    r"(?:this|my) (?:email|message|note|letter) is (?:to|about)|"
    r"(?:the )?(?:purpose|reason) (?:of|for) (?:this|my) "
    r"(?:email|message|writing)|"
    r"(?:^|\s)(?:provides|makes|builds|develops|creates|supplies|sells|"
    r"speciali[sz]es))\b",
    re.IGNORECASE,
)

_REASON_EXPLANATIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "consent_request_allowed": (
        "One neutral consent request is permitted for this sending legal entity and company; "
        "it must request permission, not market.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-ACT-S11", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "follow_up_allowed": (
        "Exact-email consent for this channel and scope is recorded; a scope-limited "
        "follow-up is allowed.",
        ("ZA-POPIA-S69", "ZA-POPIA-ACT-S11", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "reply_allowed": (
        "An operator reply to a genuine inbound message from this recipient is permitted; "
        "it is not a new consent request.",
        (
            "ZA-POPIA-S69",
            "ZA-POPIA-REG6",
            "ZA-POPIA-DM-GUIDANCE",
            "ZA-POPIA-ACT-S11",
        ),
    ),
    "kind_not_allowed": (
        "This message kind is not permitted under POPIA mode; only a consent request, "
        "a consented follow-up, or an evidenced reply is allowed.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6"),
    ),
    "consent_required": (
        "A follow-up requires recorded consent for this exact email; no valid consent exists.",
        ("ZA-POPIA-S69", "ZA-POPIA-ACT-S11", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "consent_scope_mismatch": (
        "The recorded consent does not cover this channel or the goods/services in this message.",
        ("ZA-POPIA-S69", "ZA-POPIA-ACT-S11", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "one_shot_used": (
        "The single permitted approach for this legal entity and company has already "
        "been used; another consent request is refused.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "already_consented": (
        "This exact email already has recorded consent; a further consent request is refused.",
        ("ZA-POPIA-S69", "ZA-POPIA-ACT-S11"),
    ),
    "permanent_suppression": (
        "A permanent opt-out, refusal or suppression exists for this email or company; "
        "no message may be sent.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "send_hold_present": (
        "A consent request was sent to this exact email and no positive reply is recorded; "
        "the post-send hold forbids further mail.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "reply_evidence_required": (
        "A reply message requires inbound reply evidence from the recipient or a curated alias.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "link_not_allowed": (
        "Links, URLs, HTML, images or mailto links are not allowed in a POPIA consent "
        "request; ask the recipient to reply instead.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "opt_out_line_has_url": (
        "The configured opt-out line must be reply-only and must not contain a URL or link.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "missing_opt_out_line": (
        "The consent request must include the configured opt-out/stop line; opt-out is not "
        "consent.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "missing_postal_address": (
        "The consent request must include the sender's configured postal address.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-REG6-FORM4"),
    ),
    "missing_identity": (
        "The consent request must include the sender's configured legal name.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-REG6-FORM4", "ZA-POPIA-ACT"),
    ),
    "missing_reply_invitation": (
        "The consent request must invite the recipient to reply for more information.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-REG6-FORM4"),
    ),
    "missing_reason_for_writing": (
        "The consent request must include a brief, non-pitch reason for writing, such as "
        "what the sender does or why the sender is asking for permission.",
        (
            "ZA-POPIA-S69",
            "ZA-POPIA-REG6",
            "ZA-POPIA-REG6-FORM4",
            "ZA-POPIA-DM-GUIDANCE",
        ),
    ),
    "subject_required": (
        "The consent request must have a non-empty neutral subject.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "subject_too_long": (
        "The consent-request subject exceeds the permitted 200 characters.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "body_too_long": (
        "The consent-request body exceeds the permitted 1500 characters.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "too_many_paragraphs": (
        "The consent request exceeds three content paragraphs plus the footer.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "price_or_offer": (
        "Prices, offers, discounts, trials, demos or other promotional content are not "
        "allowed in a consent request; the message must request consent, not market.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-REG6-FORM4", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "booking_cta": (
        "Booking, meeting, call, sign-up or click CTAs are not allowed; the only permitted "
        "action is a reply asking for more information.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "urgency": (
        "Urgency, scarcity or pressure language is not allowed in a consent request.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "feature_list": (
        "Feature lists, bullet lists or multiple product claims are not allowed; one plain "
        "sentence about the sender's business is permitted.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "social_proof": (
        "Testimonials, social proof, case studies, awards or customer references are not "
        "allowed in a consent request.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "multiple_ctas": (
        "Exactly one clear invitation to reply for more information is allowed; multiple "
        "CTAs are refused.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "presumptive_promise": (
        "Do not promise to send more or assume consent; the message must ask permission "
        "and wait for a reply.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "deceptive_subject": (
        "The subject must not imitate a reply/forward or use promotional or urgent wording.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "unresolved_placeholder": (
        "Unresolved template variables must be rendered before the guard; a placeholder "
        "is not a valid identity or message.",
        ("ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "html_not_allowed": (
        "HTML markup is not allowed in a POPIA consent request.",
        ("ZA-POPIA-S69", "ZA-POPIA-REG6", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "tracking_not_allowed": (
        "Tracking pixels, tracking parameters or read-receipt content are not allowed.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "misleading_claim": (
        "The message contains a false or misleading promotional claim; content must remain "
        "truthful and within consent scope.",
        ("ZA-POPIA-S69", "ZA-POPIA-DM-GUIDANCE"),
    ),
    "unsubscribe_recorded": (
        "The recipient used the unsubscribe mechanism; permanent never-mail has been "
        "recorded for this sender and address or company. Consent or a later positive "
        "reply cannot override it.",
        (
            "ZA-POPIA-S69",
            "ZA-POPIA-REG6",
            "ZA-POPIA-ACT-S11",
            "ZA-POPIA-DM-GUIDANCE",
        ),
    ),
    "opt_out_recorded": (
        "The recipient explicitly asked to stop receiving emails; permanent never-mail "
        "has been recorded. Consent or a later positive reply cannot override it.",
        (
            "ZA-POPIA-S69",
            "ZA-POPIA-REG6",
            "ZA-POPIA-ACT-S11",
            "ZA-POPIA-DM-GUIDANCE",
        ),
    ),
    "negative_reply_recorded": (
        "The recipient declined or said they were not interested; permanent never-mail "
        "has been recorded. A later positive reply cannot override it.",
        (
            "ZA-POPIA-S69",
            "ZA-POPIA-REG6",
            "ZA-POPIA-ACT-S11",
            "ZA-POPIA-DM-GUIDANCE",
        ),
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


def _scrub(text: str, values: tuple[str, ...]) -> str:
    cleaned = text
    for value in values:
        if value:
            cleaned = re.sub(re.escape(value), " ", cleaned)
    return " ".join(cleaned.split())


def _sentences(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"(?<=[.!?])\s+", text) if part.strip()]


def _deceptive_subject(subject: str) -> bool:
    return bool(_DECEPTIVE_PREFIX_RE.search(subject) or _SUBJECT_PROMO_RE.search(subject))


def _has_link(text: str) -> bool:
    return bool(_URL_RE.search(text) or _HTML_RE.search(text))


def _split_footer_blocks(
    body: str, footer_values: tuple[str, ...]
) -> tuple[list[str], bool]:
    """Split body blocks and remove the trailing footer block, if present.

    The footer is detected from the bottom up: a block is a footer when it
    contains the sender's legal name, postal address or opt-out line. Looking
    from the bottom prevents a required legal name in an opening paragraph
    from being mistaken for the footer.
    """
    blocks = [block for block in re.split(r"\n\s*\n", body.strip()) if block.strip()]
    for index in range(len(blocks) - 1, -1, -1):
        normalized = _norm(blocks[index])
        if any(value and value in normalized for value in footer_values):
            return blocks[:index], True
    return blocks, False


def _paragraph_count(body: str, footer_values: tuple[str, ...]) -> int:
    content, has_footer = _split_footer_blocks(body, footer_values)
    if not content:
        return 1 if has_footer else 0
    return len(content)


def _has_list_lines(body: str, footer_values: tuple[str, ...]) -> bool:
    """Detect bullet or multi-item numbered lists in the content blocks."""
    content, _has_footer = _split_footer_blocks(body, footer_values)
    numbered = 0
    for block in content:
        for line in block.splitlines():
            stripped = line.strip()
            if re.match(r"^[-*•]\s+\S", stripped):
                return True
            if re.match(r"^\d+[.)]\s+\S", stripped):
                numbered += 1
                if numbered >= 2:
                    return True
    return False


class PopiaModule:
    """Pure-policy POPIA compliance module (ADR 0006 §5.2)."""

    id = "popia"
    version = "0.1.0"
    jurisdictions = ("ZA",)
    requires = MODULE_METADATA["requires"]
    sources = SOURCES
    SOURCES = SOURCES
    policy_schema = MODULE_METADATA["policy_schema"]
    strictness = 50
    sticky_mark = "popia"
    contract_version = "1"
    unsubscribe_link = MODULE_METADATA["unsubscribe_link"]
    unsubscribe_wording = MODULE_METADATA["unsubscribe_wording"]
    DEFAULT_CONSENT_SCOPE = DEFAULT_CONSENT_SCOPE
    REASON_CODES = frozenset(_REASON_EXPLANATIONS)

    def assess(self, ctx: SendContext) -> Decision:
        """Assess a POPIA send against the frozen ledger snapshot."""
        kind = getattr(ctx, "message_kind", None)
        if kind not in _ALLOWED_KINDS:
            return Decision(False, "kind_not_allowed")

        ledger = getattr(ctx, "ledger", None)
        never_mail = bool(getattr(ledger, "never_mail", False))
        active_hold = bool(getattr(ledger, "active_send_hold", False))
        if never_mail:
            return Decision(False, "permanent_suppression")
        if active_hold:
            return Decision(False, "send_hold_present")

        if kind == "consent_request":
            if bool(getattr(ledger, "has_consent", False)):
                return Decision(False, "already_consented")
            one_shot_state = getattr(ledger, "one_shot_state", None)
            if bool(getattr(ledger, "has_prior_request", False)) or one_shot_state in {
                "claimed",
                "consumed",
            }:
                return Decision(False, "one_shot_used")
            return Decision(
                True,
                "consent_request_allowed",
                (Effect("claim_one_shot", {"channel": "email"}),),
            )

        if kind == "follow_up":
            if not bool(getattr(ledger, "has_consent", False)):
                return Decision(False, "consent_required")
            if (
                getattr(ledger, "consent_channel", None) != "email"
                or getattr(ledger, "consent_scope", None) != DEFAULT_CONSENT_SCOPE
            ):
                return Decision(False, "consent_scope_mismatch")
            return Decision(True, "follow_up_allowed")

        # kind == "reply"
        if not getattr(ctx, "inbound_reply_event_id", None):
            return Decision(False, "reply_evidence_required")
        return Decision(True, "reply_allowed")

    def content_guard(self, ctx: DraftContext) -> GuardResult:
        """Deterministic copy checks for POPIA message kinds."""
        kind = getattr(ctx, "message_kind", None)
        if kind not in _ALLOWED_KINDS:
            return GuardResult(False, ("kind_not_allowed",))
        subject = str(getattr(ctx, "subject", "") or "")
        body = str(getattr(ctx, "body", "") or "")
        config = getattr(ctx, "policy_config", {})
        legal_name = _norm(_get(config, "legal_name"))
        postal = _norm(_get(config, "postal_address"))
        opt_line = _norm(_get(config, "opt_out_line"))
        reasons = (
            self._guard_consent_request(subject, body, legal_name, postal, opt_line)
            if kind == "consent_request"
            else self._guard_other(subject, body, legal_name, opt_line)
        )
        return GuardResult(not reasons, tuple(reasons))

    def _guard_other(
        self, subject: str, body: str, legal_name: str, opt_line: str
    ) -> list[str]:
        subject_norm = _norm(subject)
        body_norm = _norm(body)
        reasons: list[str] = []
        if not legal_name or legal_name not in body_norm:
            reasons.append("missing_identity")
        if not opt_line or opt_line not in body_norm:
            reasons.append("missing_opt_out_line")
        if _PLACEHOLDER_RE.search(subject_norm) or _PLACEHOLDER_RE.search(body_norm):
            reasons.append("unresolved_placeholder")
        if _MISLEADING_RE.search(body_norm) or _MISLEADING_RE.search(subject_norm):
            reasons.append("misleading_claim")
        return reasons

    def _guard_consent_request(
        self,
        subject: str,
        body: str,
        legal_name: str,
        postal: str,
        opt_line: str,
    ) -> list[str]:
        subject_norm = _norm(subject)
        body_norm = _norm(body)
        reasons: list[str] = []

        if not subject_norm:
            reasons.append("subject_required")
        elif len(subject) > _MAX_SUBJECT:
            reasons.append("subject_too_long")
        if len(body) > _MAX_BODY:
            reasons.append("body_too_long")
        footer_values = (legal_name, postal, opt_line)
        if _paragraph_count(body, footer_values) > _MAX_PARAGRAPHS:
            reasons.append("too_many_paragraphs")

        if not legal_name or legal_name not in body_norm:
            reasons.append("missing_identity")
        if not postal or postal not in body_norm:
            reasons.append("missing_postal_address")
        if not opt_line or opt_line not in body_norm:
            reasons.append("missing_opt_out_line")

        if _PLACEHOLDER_RE.search(subject_norm) or _PLACEHOLDER_RE.search(body_norm):
            reasons.append("unresolved_placeholder")

        scan_body = _scrub(body_norm, footer_values)
        scan_all = f"{_scrub(subject_norm, footer_values)} {scan_body}".strip()

        if opt_line and _has_link(opt_line):
            reasons.append("opt_out_line_has_url")
        if _UNSUBSCRIBE_URL_VAR_RE.search(subject_norm) or _UNSUBSCRIBE_URL_VAR_RE.search(
            body_norm
        ):
            reasons.append("link_not_allowed")
        if _HTML_RE.search(scan_all):
            reasons.append("html_not_allowed")
            reasons.append("link_not_allowed")
        elif _URL_RE.search(scan_all):
            reasons.append("link_not_allowed")
        if _TRACKING_RE.search(scan_all):
            reasons.append("tracking_not_allowed")

        # "feel free" is a normal courtesy, not a price/offer claim.
        commercial = re.sub(r"\bfeel free\b", " ", scan_all)
        if _PRICE_RE.search(commercial):
            reasons.append("price_or_offer")
        if _BOOKING_RE.search(commercial):
            reasons.append("booking_cta")
        if _URGENCY_RE.search(commercial):
            reasons.append("urgency")
        if _FEATURE_RE.search(scan_all) or _has_list_lines(body, footer_values):
            reasons.append("feature_list")
        if _SOCIAL_RE.search(commercial):
            reasons.append("social_proof")
        if _MISLEADING_RE.search(commercial):
            reasons.append("misleading_claim")

        sentences = _sentences(scan_body)
        cta_sentences = [sentence for sentence in sentences if _CTA_RE.search(sentence)]
        invitation_present = any(_INVITATION_RE.search(sentence) for sentence in sentences)
        booking_present = "booking_cta" in reasons
        if not invitation_present:
            reasons.append("missing_reply_invitation")
        if len(cta_sentences) > 1 or (booking_present and invitation_present):
            reasons.append("multiple_ctas")
        if not any(_PURPOSE_RE.search(sentence) for sentence in sentences):
            reasons.append("missing_reason_for_writing")

        for sentence in sentences:
            if _PRESUMPTIVE_RE.search(sentence) and not _CONDITIONAL_RE.search(sentence):
                reasons.append("presumptive_promise")
                break

        if _deceptive_subject(subject_norm):
            reasons.append("deceptive_subject")

        # De-duplicate while preserving deterministic order.
        return list(dict.fromkeys(reasons))

    def on_event(self, event: EventContext) -> tuple[Effect, ...]:
        """Return the POPIA effects for an event (ADR 0006 §5.2)."""
        event_type = getattr(event, "event_type", None)
        intent = getattr(event, "intent", None)
        ledger = getattr(event, "ledger", None)
        permanent = bool(getattr(ledger, "never_mail", False))

        if event_type == "contact_added_to_list":
            return (Effect("set_sticky_mark", {"mark": "popia"}),)

        if event_type == "message_sent":
            if getattr(event, "message_kind", None) == "consent_request":
                return (Effect("set_send_hold", {}),)
            return ()

        if event_type == "replied":
            if intent == "positive":
                if permanent or not bool(getattr(event, "reply_matches_recipient", False)):
                    return ()
                return (
                    Effect("lift_send_hold", {}),
                    Effect(
                        "grant_consent",
                        {"scope": DEFAULT_CONSENT_SCOPE, "channel": "email"},
                    ),
                )
            if intent == "negative":
                return (Effect("set_never_mail", {"reason": "negative_reply"}),)
            if intent == "opt_out":
                return (Effect("set_never_mail", {"reason": "opt_out"}),)
            return ()

        if event_type == "opt_out":
            return (Effect("set_never_mail", {"reason": "opt_out"}),)

        # delivered, delivery_failed, and any other pure event have no module effects.
        return ()

    def explain(self, reason_code: str) -> Explanation:
        """Return static explanation text and source ids for a reason code."""
        if reason_code not in _REASON_EXPLANATIONS:
            raise KeyError(reason_code)
        text, source_ids = _REASON_EXPLANATIONS[reason_code]
        return Explanation(text=text, source_ids=source_ids)


_MODULE = PopiaModule()


def get_module() -> PopiaModule:
    """Return the POPIA compliance module object."""
    return _MODULE
