"""ComplianceHost and engine: core-owned precedence, effects, ledgers and audit.

The engine is pure-policy's other half: modules receive frozen contexts and
return decisions/effects; this module validates responses, applies effects in
one transaction, enforces core precedence and fail-closed bootstraps, records
``compliance_events`` and tenant audit rows, and never trusts a tenant id from
a module or caller (the repository is already tenant-bound).
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from larcombe_contracts import (
    CONTRACT_VERSION,
    CORE_CAPABILITIES,
    DELIVERY_OUTCOMES,
    EFFECT_PHASES,
    EFFECT_TYPES,
    EVENT_TYPES,
    INTENTS,
    MESSAGE_KINDS,
    SUPPRESSION_REASONS,
    Decision,
    DraftContext,
    Effect,
    EventContext,
    Explanation,
    GuardResult,
    LedgerSnapshot,
    SendContext,
)
from larcombe_core import clock as clock_module
from larcombe_core.audit import write_audit
from larcombe_core.compliance import loader as loader_module
from larcombe_core.crypto import FieldCipher, normalise_email
from larcombe_core.db.models import (
    Campaign,
    CompliancePolicy,
    Contact,
    DeliveryEvent,
    LedgerConsent,
    LedgerMark,
    LedgerOneShot,
    List,
    Message,
    ReplyEvent,
    Tenant,
)
from larcombe_core.recipients import email_domain, is_corporate_domain, registrable_domain

CHANNEL = "email"
PRE_SEND_STATES = ("draft", "approved", "pending_review", "held")

CORE_EXPLANATIONS = {
    "tenant_inactive": "The sending tenant is not active.",
    "policy_disabled": "The policy is disabled.",
    "module_unavailable": "The compliance module pinned by the policy is not available.",
    "never_mail": "Permanent suppression applies to the recipient.",
    "send_hold_active": "An active send hold applies to the recipient.",
    "sticky_mark_mismatch": "A sticky compliance mark conflicts with the policy module.",
    "reply_evidence_required": "A reply message requires persisted inbound reply evidence.",
    "invalid_message_kind": "The message kind is not valid.",
    "one_shot_used": "A live one-shot claim exists for the recipient.",
    "module_error": "The compliance module failed; the message was held.",
    "reply_quarantined": "The reply sender did not match the recipient or a curated alias.",
    "invalid_guard_result": "The compliance module returned an invalid content-guard result.",
    "content_guard_allowed": "The content guard found no issues.",
}

_EFFECT_CAPABILITY = {
    "claim_one_shot": "ledger.one_shot",
    "set_send_hold": "ledger.never_mail",
    "lift_send_hold": "ledger.never_mail",
    "set_never_mail": "ledger.never_mail",
    "grant_consent": "ledger.consent",
    "set_sticky_mark": "ledger.sticky_marking",
}
_EFFECT_PARAM_KEYS = {
    "claim_one_shot": {"channel"},
    "set_send_hold": {"evidence_ref"},
    "lift_send_hold": set(),
    "grant_consent": {"scope", "channel", "wording_version"},
    "set_never_mail": {"reason", "scope"},
    "set_sticky_mark": {"mark"},
    "hold_for_review": {"reason_code"},
    "require_approval": {"reason_code"},
}


class _ModuleFailure(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class AssessmentOutcome:
    allowed: bool
    state: str
    reason_code: str
    explanation: str
    source_ids: tuple[str, ...]
    module_id: str | None
    module_version: str | None
    effects: tuple[str, ...] = ()
    error: str | None = None

    @property
    def held(self) -> bool:
        return self.state == "held"

    @property
    def message_state(self) -> str:
        return self.state


@dataclass(frozen=True)
class GuardOutcome:
    ok: bool
    state: str
    reasons: tuple[str, ...]
    explanation: str
    source_ids: tuple[str, ...]
    module_id: str | None
    module_version: str | None
    error: str | None = None

    @property
    def held(self) -> bool:
        return self.state == "held"

    @property
    def message_state(self) -> str:
        return self.state


@dataclass(frozen=True)
class EventOutcome:
    event_type: str
    effects: tuple[str, ...]
    reason_code: str | None
    explanation: str | None
    source_ids: tuple[str, ...]
    module_id: str | None
    module_version: str | None
    quarantined: bool = False
    reply_matches_recipient: bool | None = None
    error: str | None = None


@dataclass
class _MessageState:
    message: Message
    tenant: Tenant
    policy: CompliancePolicy | None
    campaign: Campaign
    contact: Contact
    recipient_email: str
    sending_domain: str


@dataclass
class _EventState:
    event_type: str
    tenant: Tenant
    policy: CompliancePolicy | None
    contact: Contact | None
    recipient_email: str
    original_recipient_email: str | None
    replying_email: str | None
    replying_email_hash: str | None
    reply_matches: bool
    intent: str | None
    reply_text: str | None
    reply_event: ReplyEvent | None
    reply_event_id: str | None
    evidence_ref: str | None
    delivery_outcome: str | None
    list_row: List | None
    contact_id: str | None
    message: Message | None
    campaign: Campaign | None
    sending_domain: str | None
    message_kind: str | None
    extra: dict[str, Any] = field(default_factory=dict)


def _uuid(value: object, *, what: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        raise ValueError(f"invalid {what}") from None


class ComplianceHost:
    """Core-side snapshot builders, effect executor and ledger lifecycle."""

    def __init__(
        self,
        repository: Any,
        cipher: FieldCipher | None = None,
        clock: Any | None = None,
        loader: Any | None = None,
    ) -> None:
        self.repo = repository
        self.session: Session = repository.session
        self.cipher: FieldCipher = cipher or repository.cipher
        self._clock = clock
        self.loader = loader if loader is not None else loader_module
        self.tenant_id = repository.tenant_id

    # ------------------------------------------------------------------ clock
    def _now(self) -> datetime:
        if self._clock is None:
            return clock_module.now()
        if hasattr(self._clock, "now"):
            value = self._clock.now
            return value() if callable(value) else value
        if callable(self._clock):
            return self._clock()
        raise TypeError("clock must provide now()")

    # ---------------------------------------------------------------- helpers
    def _resolve_loaded(self, module_id: str, version: str) -> Any | None:
        resolver = getattr(self.loader, "get_loaded_module", None)
        if resolver is None:
            return None
        try:
            return resolver(module_id, version=version)
        except Exception:
            return None

    def _tenant(self) -> Tenant:
        tenant = self.session.get(Tenant, self.tenant_id)
        if tenant is None:
            raise LookupError("tenant not found")
        return tenant

    def _contact_email(self, contact: Contact) -> str:
        value = self.cipher.decrypt(
            contact.email_enc,
            tenant_id=self.tenant_id,
            table="contacts",
            column="email_enc",
            row_id=contact.id,
        )
        return normalise_email(value)

    def _contact_label(self, contact: Contact, email: str) -> str:
        first = self._decrypt_contact_optional(contact, "first_name_enc")
        last = self._decrypt_contact_optional(contact, "last_name_enc")
        label = " ".join(part for part in (first, last) if part).strip()
        return label or email

    def _decrypt_contact_optional(self, contact: Contact, column: str) -> str | None:
        value = getattr(contact, column, None)
        if value is None:
            return None
        return self.cipher.decrypt(
            value,
            tenant_id=self.tenant_id,
            table="contacts",
            column=column,
            row_id=contact.id,
        )

    def _message_text(self, message: Message, column: str) -> str:
        value = getattr(message, column)
        if value is None:
            return ""
        return self.cipher.decrypt(
            value,
            tenant_id=self.tenant_id,
            table="messages",
            column=column,
            row_id=message.id,
        )

    def _sender_identity(
        self, tenant: Tenant, policy: CompliancePolicy | None
    ) -> dict[str, Any]:
        config = dict(policy.config_json or {}) if policy is not None else {}
        identity: dict[str, Any] = {
            "legal_name": config.get("legal_name") or tenant.legal_name or tenant.display_name,
            "postal_address": config.get("postal_address") or tenant.address or "",
            "sender_name": config.get("sender_name") or tenant.display_name,
        }
        registration = config.get("registration_number") or tenant.registration_number
        if registration:
            identity["registration_number"] = registration
        return identity

    def _snapshot(
        self, email: str, *, exclude_message_id: object = None
    ) -> LedgerSnapshot:
        normalised = normalise_email(email)
        aliases = self.repo._all_aliases()
        keys = self.repo._alias_class_keys(normalised, aliases)
        email_hash = self.cipher.email_hash(normalised)
        one_shot_query = select(LedgerOneShot).where(
            LedgerOneShot.tenant_id == self.tenant_id,
            LedgerOneShot.recipient_key.in_(keys),
        )
        if exclude_message_id is not None:
            one_shot_query = one_shot_query.where(
                LedgerOneShot.message_id != _uuid(exclude_message_id, what="message id")
            )
        one_shots = list(
            self.session.scalars(
                one_shot_query.order_by(
                    LedgerOneShot.updated_at.desc(), LedgerOneShot.id.desc()
                )
            ).all()
        )
        chosen = None
        for wanted in ("claimed", "consumed", "released"):
            chosen = next((row for row in one_shots if row.state == wanted), None)
            if chosen is not None:
                break
        has_prior = any(row.state in ("claimed", "consumed") for row in one_shots)
        consents = list(
            self.session.scalars(
                select(LedgerConsent)
                .where(
                    LedgerConsent.tenant_id == self.tenant_id,
                    LedgerConsent.email_hash == email_hash,
                )
                .order_by(LedgerConsent.granted_at.desc(), LedgerConsent.id.desc())
            ).all()
        )
        latest = consents[0] if consents else None
        marks = set()
        if keys:
            marks = set(
                self.session.scalars(
                    select(LedgerMark.mark).where(
                        LedgerMark.tenant_id == self.tenant_id,
                        LedgerMark.recipient_key.in_(keys),
                    )
                ).all()
            )
        return LedgerSnapshot(
            never_mail=self.repo.has_permanent_suppression(normalised),
            active_send_hold=self.repo.has_active_hold(normalised),
            one_shot_state=chosen.state if chosen is not None else None,
            has_prior_request=has_prior,
            has_consent=latest is not None,
            consent_scope=latest.scope if latest is not None else None,
            consent_channel=latest.channel if latest is not None else None,
            consent_granted_at=latest.granted_at if latest is not None else None,
            sticky_marks=frozenset(marks),
        )

    def _message_state(self, message_id: object) -> _MessageState:
        message = self.repo.get(Message, _uuid(message_id, what="message id"))
        if message is None:
            raise LookupError("message not found")
        campaign = self.repo.get(Campaign, message.campaign_id)
        contact = self.repo.get(Contact, message.contact_id)
        tenant = self._tenant()
        if campaign is None or contact is None:
            raise LookupError("message campaign or contact not found")
        policy = self.repo.get(CompliancePolicy, message.policy_id)
        email = self._contact_email(contact)
        sending_domain = message.sending_domain or (
            tenant.sending_domains[0] if tenant.sending_domains else ""
        )
        return _MessageState(
            message, tenant, policy, campaign, contact, email, sending_domain
        )

    def _inbound_reply_evidence(
        self, message: Message, campaign: Campaign, inbound_reply_event_id: object
    ) -> tuple[str | None, str | None, bool]:
        """Return (reply_event_id, reply_text, valid)."""
        event_id = inbound_reply_event_id
        if event_id is None and isinstance(campaign.template_json, Mapping):
            event_id = campaign.template_json.get("inbound_reply_event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            return None, None, False
        try:
            reply_event = self.repo.get(ReplyEvent, _uuid(event_id, what="reply event id"))
        except ValueError:
            return None, None, False
        if reply_event is None or not (reply_event.evidence_ref or "").strip():
            return None, None, False
        reply_text = None
        if reply_event.body_enc is not None:
            reply_text = self.cipher.decrypt(
                reply_event.body_enc,
                tenant_id=self.tenant_id,
                table="reply_events",
                column="body_enc",
                row_id=reply_event.id,
            )
        if isinstance(campaign.template_json, Mapping):
            fallback = campaign.template_json.get("inbound_reply_text")
            if reply_text is None and isinstance(fallback, str):
                reply_text = fallback
        return str(reply_event.id), reply_text, True

    # ------------------------------------------------------- context builders
    def _build_send_context(
        self,
        state: _MessageState,
        metadata: Any,
        snapshot: LedgerSnapshot,
        inbound_reply_event_id: object,
        inbound_reply_text: object,
        now: datetime,
    ) -> SendContext:
        message = state.message
        campaign = state.campaign
        step = 1
        if isinstance(campaign.template_json, Mapping):
            raw_step = campaign.template_json.get("step", 1)
            if isinstance(raw_step, int) and not isinstance(raw_step, bool) and raw_step >= 1:
                step = raw_step
        reply_event_id: str | None = None
        reply_text: str | None = None
        if message.message_kind == "reply":
            reply_event_id, derived_text, _valid = self._inbound_reply_evidence(
                message, campaign, inbound_reply_event_id
            )
            reply_text = (
                inbound_reply_text if isinstance(inbound_reply_text, str) else derived_text
            )
        sending_domain = state.sending_domain
        return SendContext(
            tenant_id=str(self.tenant_id),
            policy_id=str(state.policy.id) if state.policy is not None else "",
            policy_module_id=metadata.id,
            policy_module_version=metadata.version,
            policy_config=dict(state.policy.config_json or {}) if state.policy else {},
            message_id=str(message.id),
            message_kind=message.message_kind or "",
            channel=CHANNEL,
            sending_domain=sending_domain,
            list_id=str(campaign.list_id),
            campaign_id=str(campaign.id),
            step=step,
            recipient_email=state.recipient_email,
            recipient_company_key=state.contact.company_key,
            recipient_label=self._contact_label(state.contact, state.recipient_email),
            draft_subject=self._message_text(message, "subject_enc"),
            draft_body=self._message_text(message, "body_enc"),
            sender_identity=self._sender_identity(state.tenant, state.policy),
            inbound_reply_event_id=reply_event_id,
            inbound_reply_text=reply_text,
            ledger=snapshot,
            capabilities=frozenset(CORE_CAPABILITIES),
            now=now,
        )

    def _build_draft_context(
        self, state: _MessageState, metadata: Any, now: datetime
    ) -> DraftContext:
        message = state.message
        return DraftContext(
            tenant_id=str(self.tenant_id),
            policy_id=str(state.policy.id) if state.policy is not None else "",
            policy_module_id=metadata.id,
            policy_module_version=metadata.version,
            policy_config=dict(state.policy.config_json or {}) if state.policy else {},
            message_id=str(message.id),
            message_kind=message.message_kind or "",
            channel=CHANNEL,
            subject=self._message_text(message, "subject_enc"),
            body=self._message_text(message, "body_enc"),
            sender_identity=self._sender_identity(state.tenant, state.policy),
            recipient_email=state.recipient_email,
            recipient_company_key=state.contact.company_key,
            recipient_label=self._contact_label(state.contact, state.recipient_email),
            capabilities=frozenset(CORE_CAPABILITIES),
            now=now,
        )

    def send_context(
        self,
        message_id: object,
        *,
        inbound_reply_event_id: object = None,
        inbound_reply_text: object = None,
        now: datetime | None = None,
    ) -> SendContext:
        """Build a frozen SendContext for a persisted message (raises LookupError)."""
        state = self._message_state(message_id)
        if state.policy is None:
            raise LookupError("policy not found")
        loaded = self._resolve_loaded(state.policy.module_id, state.policy.module_version)
        if loaded is None:
            raise LookupError("module unavailable")
        qa = now or self._now()
        return self._build_send_context(
            state,
            loaded.metadata,
            self._snapshot(state.recipient_email, exclude_message_id=message_id),
            inbound_reply_event_id,
            inbound_reply_text,
            qa,
        )

    def draft_context(
        self, message_id: object, *, now: datetime | None = None
    ) -> DraftContext:
        """Build a frozen DraftContext for a persisted message (raises LookupError)."""
        state = self._message_state(message_id)
        if state.policy is None:
            raise LookupError("policy not found")
        loaded = self._resolve_loaded(state.policy.module_id, state.policy.module_version)
        if loaded is None:
            raise LookupError("module unavailable")
        return self._build_draft_context(state, loaded.metadata, now or self._now())

    # -------------------------------------------------------- event resolution
    def _reply_alias_match(self, original_email: str, replying_email: str) -> bool:
        original = normalise_email(original_email)
        reply = normalise_email(replying_email)
        if original == reply:
            return True
        aliases = self.repo._all_aliases()
        by_domain = {alias.domain: alias.canonical_company_key for alias in aliases}
        domain = email_domain(reply)
        has_alias = domain in by_domain
        if not has_alias and is_corporate_domain(domain):
            try:
                has_alias = registrable_domain(domain) in by_domain
            except ValueError:
                has_alias = False
        if not has_alias:
            return False
        original_keys = self.repo._alias_class_keys(original, aliases)
        reply_keys = self.repo._alias_class_keys(reply, aliases)
        return bool(original_keys & reply_keys)

    def _resolve_event(
        self,
        event_type: str,
        *,
        message_id: object,
        intent: object,
        reply_text: object,
        reply_event_id: object,
        evidence_ref: object,
        delivery_outcome: object,
        list_id: object,
        contact_id: object,
        replying_email: object,
    ) -> _EventState:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"unknown event type {event_type!r}")
        tenant = self._tenant()
        if event_type == "contact_added_to_list":
            if list_id is None or contact_id is None:
                raise ValueError("list_id and contact_id are required for contact_added_to_list")
            list_row = self.repo.get(List, _uuid(list_id, what="list id"))
            contact = self.repo.get(Contact, _uuid(contact_id, what="contact id"))
            if list_row is None or contact is None:
                raise LookupError("list or contact not found")
            policy = (
                self.repo.get(CompliancePolicy, list_row.policy_id)
                if list_row.policy_id is not None
                else None
            )
            email = self._contact_email(contact)
            sending_domain = tenant.sending_domains[0] if tenant.sending_domains else None
            return _EventState(
                event_type=event_type,
                tenant=tenant,
                policy=policy,
                contact=contact,
                recipient_email=email,
                original_recipient_email=email,
                replying_email=None,
                replying_email_hash=None,
                reply_matches=False,
                intent=None,
                reply_text=None,
                reply_event=None,
                reply_event_id=None,
                evidence_ref=None,
                delivery_outcome=None,
                list_row=list_row,
                contact_id=str(contact.id),
                message=None,
                campaign=None,
                sending_domain=sending_domain,
                message_kind=None,
            )
        if message_id is None:
            raise ValueError(f"message_id is required for {event_type}")
        message = self.repo.get(Message, _uuid(message_id, what="message id"))
        if message is None:
            raise LookupError("message not found")
        campaign = self.repo.get(Campaign, message.campaign_id)
        contact = self.repo.get(Contact, message.contact_id)
        if campaign is None or contact is None:
            raise LookupError("message campaign or contact not found")
        policy = self.repo.get(CompliancePolicy, message.policy_id)
        recipient_email = self._contact_email(contact)
        sending_domain = message.sending_domain or (
            tenant.sending_domains[0] if tenant.sending_domains else None
        )
        state = _EventState(
            event_type=event_type,
            tenant=tenant,
            policy=policy,
            contact=contact,
            recipient_email=recipient_email,
            original_recipient_email=recipient_email,
            replying_email=None,
            replying_email_hash=None,
            reply_matches=False,
            intent=None,
            reply_text=None,
            reply_event=None,
            reply_event_id=None,
            evidence_ref=None,
            delivery_outcome=None,
            list_row=None,
            contact_id=str(contact.id),
            message=message,
            campaign=campaign,
            sending_domain=sending_domain,
            message_kind=message.message_kind,
        )
        if event_type == "message_sent":
            if delivery_outcome not in DELIVERY_OUTCOMES:
                raise ValueError("message_sent requires provider_accepted or possibly_sent")
            state.delivery_outcome = delivery_outcome
            return state
        if event_type == "replied":
            if reply_event_id is None:
                raise ValueError("replied requires a persisted reply_event_id")
            reply_event = self.repo.get(
                ReplyEvent, _uuid(reply_event_id, what="reply event id")
            )
            if reply_event is None:
                raise LookupError("reply event not found")
            if reply_event.message_id is not None and str(reply_event.message_id) != str(
                message.id
            ):
                raise ValueError("reply event does not belong to the message")
            if not isinstance(replying_email, str) or not replying_email.strip():
                raise ValueError("replied requires replying_email")
            replying = normalise_email(replying_email)
            reply_hash = self.cipher.email_hash(replying)
            if reply_event.from_email_hash != reply_hash:
                raise ValueError("replying email does not match the persisted reply event")
            persisted_intent = reply_event.intent
            given_intent = intent if isinstance(intent, str) and intent else None
            if given_intent is not None and given_intent not in INTENTS:
                raise ValueError("invalid reply intent")
            if persisted_intent is not None and given_intent is not None and (
                persisted_intent != given_intent
            ):
                raise ValueError("intent does not match the persisted reply event")
            resolved_intent = persisted_intent or given_intent or "unknown"
            persisted_evidence = (reply_event.evidence_ref or "").strip()
            if evidence_ref is not None and str(evidence_ref) != persisted_evidence:
                raise ValueError("evidence_ref does not match the persisted reply event")
            reply_body = None
            if reply_event.body_enc is not None:
                reply_body = self.cipher.decrypt(
                    reply_event.body_enc,
                    tenant_id=self.tenant_id,
                    table="reply_events",
                    column="body_enc",
                    row_id=reply_event.id,
                )
            resolved_text = reply_text if isinstance(reply_text, str) else reply_body
            state.replying_email = replying
            state.replying_email_hash = reply_hash
            state.reply_matches = self._reply_alias_match(recipient_email, replying)
            state.intent = resolved_intent
            state.reply_text = resolved_text
            state.reply_event = reply_event
            state.reply_event_id = str(reply_event.id)
            state.evidence_ref = persisted_evidence or (
                str(evidence_ref) if isinstance(evidence_ref, str) else None
            )
            return state
        if event_type == "opt_out":
            reply_event = None
            if reply_event_id is not None:
                reply_event = self.repo.get(
                    ReplyEvent, _uuid(reply_event_id, what="reply event id")
                )
                if reply_event is None:
                    raise LookupError("reply event not found")
            state.reply_event = reply_event
            state.reply_event_id = str(reply_event.id) if reply_event is not None else None
            persisted_evidence = (
                (reply_event.evidence_ref or "").strip() if reply_event is not None else ""
            )
            state.evidence_ref = persisted_evidence or (
                str(evidence_ref) if isinstance(evidence_ref, str) else None
            )
            state.reply_text = reply_text if isinstance(reply_text, str) else None
            return state
        # delivered / delivery_failed
        if evidence_ref is not None and not isinstance(evidence_ref, str):
            raise ValueError("evidence_ref must be a string")
        state.evidence_ref = evidence_ref if isinstance(evidence_ref, str) else None
        return state

    def _build_event_context(
        self, state: _EventState, metadata: Any, now: datetime
    ) -> EventContext:
        policy = state.policy
        policy_id = str(policy.id) if policy is not None else ""
        config = dict(policy.config_json or {}) if policy is not None else {}
        recipient_email = state.recipient_email or ""
        snapshot = self._snapshot(state.original_recipient_email or recipient_email)
        return EventContext(
            tenant_id=str(self.tenant_id),
            policy_id=policy_id,
            policy_module_id=metadata.id,
            policy_module_version=metadata.version,
            policy_config=config,
            event_type=state.event_type,
            message_id=str(state.message.id) if state.message is not None else None,
            message_kind=state.message_kind,
            recipient_email=recipient_email,
            original_recipient_email=state.original_recipient_email,
            replying_email=state.replying_email,
            replying_email_hash=state.replying_email_hash,
            reply_matches_recipient=state.reply_matches,
            recipient_company_key=state.contact.company_key if state.contact else "",
            sending_domain=state.sending_domain,
            channel=CHANNEL,
            list_id=str(state.list_row.id) if state.list_row is not None else (
                str(state.campaign.list_id) if state.campaign is not None else None
            ),
            contact_id=state.contact_id,
            intent=state.intent,
            reply_text=state.reply_text,
            reply_event_id=state.reply_event_id,
            evidence_ref=state.evidence_ref,
            delivery_outcome=state.delivery_outcome,
            ledger=snapshot,
            capabilities=frozenset(CORE_CAPABILITIES),
            now=now,
        )

    def event_context(
        self,
        event_type: str,
        *,
        message_id: object = None,
        intent: object = None,
        reply_text: object = None,
        reply_event_id: object = None,
        evidence_ref: object = None,
        delivery_outcome: object = None,
        list_id: object = None,
        contact_id: object = None,
        replying_email: object = None,
        now: datetime | None = None,
    ) -> EventContext:
        """Build a frozen EventContext for a persisted event state (raises LookupError)."""
        state = self._resolve_event(
            event_type,
            message_id=message_id,
            intent=intent,
            reply_text=reply_text,
            reply_event_id=reply_event_id,
            evidence_ref=evidence_ref,
            delivery_outcome=delivery_outcome,
            list_id=list_id,
            contact_id=contact_id,
            replying_email=replying_email,
        )
        if state.policy is None:
            raise LookupError("policy not found")
        loaded = self._resolve_loaded(state.policy.module_id, state.policy.module_version)
        if loaded is None:
            raise LookupError("module unavailable")
        return self._build_event_context(state, loaded.metadata, now or self._now())

    # -------------------------------------------------------------- validation
    def _explain_validated(self, module: Any, metadata: Any, reason_code: object) -> Explanation:
        if not isinstance(reason_code, str) or not reason_code.strip():
            raise _ModuleFailure("invalid_reason_code")
        try:
            explanation = module.explain(reason_code)
        except Exception as exc:
            raise _ModuleFailure(f"explain_failed:{type(exc).__name__}") from None
        if not isinstance(explanation, Explanation):
            raise _ModuleFailure("invalid_explanation")
        if not isinstance(explanation.text, str) or not explanation.text.strip():
            raise _ModuleFailure("invalid_explanation")
        if "@" in explanation.text:
            raise _ModuleFailure("explanation_contains_pii")
        source_ids = explanation.source_ids
        if not isinstance(source_ids, (tuple, list)) or not source_ids:
            raise _ModuleFailure("missing_source_ids")
        if any(not isinstance(item, str) or not item for item in source_ids):
            raise _ModuleFailure("invalid_source_ids")
        if any("@" in item for item in source_ids):
            raise _ModuleFailure("explanation_contains_pii")
        known = {source.id for source in metadata.sources}
        if any(item not in known for item in source_ids):
            raise _ModuleFailure("unknown_source_id")
        return Explanation(text=explanation.text, source_ids=tuple(source_ids))

    def _validate_effects(
        self,
        raw_effects: object,
        *,
        phase: str,
        metadata: Any,
        event_type: str | None = None,
        intent: str | None = None,
        reply_matches: bool = False,
        reply_event: ReplyEvent | None = None,
        reply_sender_suppressed: bool = False,
        snapshot: LedgerSnapshot | None = None,
        has_claim: bool | None = None,
    ) -> tuple[Effect, ...]:
        if not isinstance(raw_effects, (tuple, list)):
            raise _ModuleFailure("invalid_effects")
        effects: list[Effect] = []
        for effect in raw_effects:
            if not isinstance(effect, Effect):
                raise _ModuleFailure("invalid_effect")
            self._validate_effect(
                effect,
                phase=phase,
                metadata=metadata,
                event_type=event_type,
                intent=intent,
                reply_matches=reply_matches,
                reply_event=reply_event,
                reply_sender_suppressed=reply_sender_suppressed,
                snapshot=snapshot,
                has_claim=has_claim,
            )
            effects.append(effect)
        return tuple(effects)

    def _validate_effect(
        self,
        effect: Effect,
        *,
        phase: str,
        metadata: Any,
        event_type: str | None,
        intent: str | None,
        reply_matches: bool,
        reply_event: ReplyEvent | None,
        reply_sender_suppressed: bool,
        snapshot: LedgerSnapshot | None,
        has_claim: bool | None,
    ) -> None:
        if effect.type not in EFFECT_TYPES:
            raise _ModuleFailure(f"unknown_effect:{effect.type}")
        if phase not in EFFECT_PHASES[effect.type]:
            raise _ModuleFailure(f"phase_invalid:{effect.type}")
        params = effect.params
        if not isinstance(params, Mapping):
            raise _ModuleFailure("invalid_effect_params")
        if set(params) - _EFFECT_PARAM_KEYS[effect.type]:
            raise _ModuleFailure("invalid_effect_params")
        for value in params.values():
            if isinstance(value, str) and "@" in value:
                raise _ModuleFailure("invalid_effect_params")
        capability = _EFFECT_CAPABILITY.get(effect.type)
        if capability is not None and capability not in metadata.requires:
            raise _ModuleFailure(f"capability_missing:{capability}")
        if effect.type == "claim_one_shot":
            channel = params.get("channel", CHANNEL)
            if channel != CHANNEL:
                raise _ModuleFailure("invalid_effect_params")
        elif effect.type == "set_send_hold":
            if "evidence_ref" in params and (
                not isinstance(params["evidence_ref"], str) or not params["evidence_ref"]
            ):
                raise _ModuleFailure("invalid_effect_params")
        elif effect.type == "lift_send_hold":
            if params:
                raise _ModuleFailure("invalid_effect_params")
        elif effect.type == "grant_consent":
            if not isinstance(params.get("scope"), str) or not params["scope"].strip():
                raise _ModuleFailure("invalid_effect_params")
            if params.get("channel") != CHANNEL:
                raise _ModuleFailure("invalid_effect_params")
            if "wording_version" in params and not isinstance(
                params["wording_version"], str
            ):
                raise _ModuleFailure("invalid_effect_params")
        elif effect.type == "set_never_mail":
            if params.get("reason") not in SUPPRESSION_REASONS:
                raise _ModuleFailure("invalid_effect_params")
            if "scope" in params and params["scope"] not in ("email", "company"):
                raise _ModuleFailure("invalid_effect_params")
        elif effect.type == "set_sticky_mark":
            if metadata.sticky_mark is None:
                raise _ModuleFailure("invalid_effect_params")
            if "mark" in params and params["mark"] != metadata.sticky_mark:
                raise _ModuleFailure("invalid_effect_params")
        elif effect.type in ("hold_for_review", "require_approval"):
            if "reason_code" in params and (
                not isinstance(params["reason_code"], str) or not params["reason_code"]
            ):
                raise _ModuleFailure("invalid_effect_params")
        if phase == "assess":
            return
        if event_type == "message_sent":
            if effect.type != "set_send_hold":
                raise _ModuleFailure("phase_invalid")
            if has_claim is False:
                raise _ModuleFailure("set_send_hold_without_claim")
        elif event_type in ("replied", "opt_out"):
            if effect.type == "set_send_hold":
                raise _ModuleFailure("phase_invalid")
            if effect.type in ("lift_send_hold", "grant_consent"):
                if event_type != "replied" or intent != "positive" or not reply_matches:
                    raise _ModuleFailure("phase_invalid")
                if reply_event is None or (reply_event.intent or "unknown") != "positive":
                    raise _ModuleFailure("reply_evidence_required")
                if not (reply_event.evidence_ref or "").strip():
                    raise _ModuleFailure("reply_evidence_required")
                if (snapshot is not None and snapshot.never_mail) or reply_sender_suppressed:
                    raise _ModuleFailure("effect_blocked_by_never_mail")
        elif event_type == "contact_added_to_list":
            if effect.type != "set_sticky_mark":
                raise _ModuleFailure("phase_invalid")
        else:
            raise _ModuleFailure("phase_invalid")

    # ----------------------------------------------------------------- explain
    def explain(self, policy_id: object, reason_code: str) -> Explanation:
        policy = self.repo.get(CompliancePolicy, _uuid(policy_id, what="policy id"))
        if policy is None:
            raise LookupError("policy not found")
        loaded = self._resolve_loaded(policy.module_id, policy.module_version)
        if loaded is None:
            raise LookupError("module unavailable")
        try:
            return self._explain_validated(loaded.module, loaded.metadata, reason_code)
        except _ModuleFailure as exc:
            raise ValueError(f"explanation unavailable: {exc.code}") from None

    # ------------------------------------------------------------- audit/events
    def record_event(
        self,
        event_type: str,
        *,
        decision: str | None = None,
        reason_code: str | None = None,
        explanation: str | None = None,
        source_ids: list[str] | None = None,
        effects_json: dict[str, Any] | None = None,
        message_id: object = None,
        policy_id: object = None,
        module_id: str | None = None,
        module_version: str | None = None,
        actor_type: str = "system",
        actor_id: str | None = None,
        request_id: str | None = None,
    ) -> Any:
        return self.repo.add_compliance_event(
            event_type=event_type,
            decision=decision,
            reason_code=reason_code,
            explanation=explanation,
            source_ids=list(source_ids or []),
            effects_json=effects_json,
            message_id=message_id,
            policy_id=policy_id,
            module_id=module_id,
            module_version=module_version,
            actor_type=actor_type,
            actor_id=actor_id,
            request_id=request_id,
        )

    def _audit(
        self,
        action: str,
        *,
        target_type: str,
        target_id: str,
        before: dict[str, Any] | None = None,
        after: dict[str, Any] | None = None,
        actor_type: str = "system",
        actor_id: str | None = None,
    ) -> None:
        write_audit(
            self.session,
            tenant_id=self.tenant_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            before=before,
            after=after,
        )

    def _audit_decision(
        self,
        action: str,
        *,
        decision: str | None,
        reason_code: str | None,
        source_ids: tuple[str, ...],
        message_id: object,
        policy: CompliancePolicy | None,
        module_id: str | None,
        module_version: str | None,
        effect_types: tuple[str, ...] = (),
        extra: dict[str, Any] | None = None,
        actor_type: str = "system",
        actor_id: str | None = None,
    ) -> None:
        after: dict[str, Any] = {
            "policy_id": str(policy.id) if policy is not None else None,
            "message_id": str(message_id) if message_id is not None else None,
            "module_id": module_id,
            "module_version": module_version,
            "module_contract_version": CONTRACT_VERSION,
            "decision": decision,
            "reason_code": reason_code,
            "source_ids": list(source_ids),
            "effect_types": list(effect_types),
            "effect_count": len(effect_types),
        }
        if extra:
            after.update(extra)
        self._audit(
            action,
            target_type="message" if message_id is not None else "policy",
            target_id=str(message_id if message_id is not None else (policy.id if policy else "")),
            after=after,
            actor_type=actor_type,
            actor_id=actor_id,
        )

    def _set_message_state(self, message: Message, state: str, now: datetime) -> None:
        if message.state != state:
            self.repo.update(Message, message.id, state=state, updated_at=now)

    # ----------------------------------------------------------- pre-send check
    def _precedence_reason(
        self,
        state: _MessageState,
        inbound_reply_event_id: object,
    ) -> tuple[str | None, Any | None, LedgerSnapshot | None]:
        """Return (core reason code or None, loaded module, snapshot)."""
        if state.tenant.status != "active":
            return "tenant_inactive", None, None
        policy = state.policy
        if policy is None:
            return "module_unavailable", None, None
        if policy.disabled_at is not None:
            return "policy_disabled", None, None
        loaded = self._resolve_loaded(policy.module_id, policy.module_version)
        if loaded is None:
            return "module_unavailable", None, None
        snapshot = self._snapshot(
            state.recipient_email, exclude_message_id=state.message.id
        )
        metadata = loaded.metadata
        if snapshot.never_mail:
            return "never_mail", loaded, snapshot
        if snapshot.active_send_hold:
            return "send_hold_active", loaded, snapshot
        if any(mark != metadata.sticky_mark for mark in snapshot.sticky_marks):
            return "sticky_mark_mismatch", loaded, snapshot
        if state.message.message_kind == "reply":
            _event_id, _text, valid = self._inbound_reply_evidence(
                state.message, state.campaign, None
            )
            if not valid:
                return "reply_evidence_required", loaded, snapshot
        if state.message.message_kind not in MESSAGE_KINDS:
            return "invalid_message_kind", loaded, snapshot
        return None, loaded, snapshot

    def _assess_core_hold(
        self,
        state: _MessageState,
        reason: str,
        *,
        actor_type: str,
        actor_id: str | None,
    ) -> AssessmentOutcome:
        now = self._now()
        policy = state.policy
        module_id = policy.module_id if policy is not None else None
        module_version = policy.module_version if policy is not None else None
        try:
            self._set_message_state(state.message, "held", now)
            explanation_text = CORE_EXPLANATIONS.get(reason, "The send was held.")
            self.record_event(
                "assess",
                decision="held",
                reason_code=reason,
                explanation=explanation_text,
                source_ids=[],
                effects_json={"effects": [], "effect_count": 0},
                message_id=state.message.id,
                policy_id=policy.id if policy is not None else None,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self._audit_decision(
                "compliance.assess",
                decision="held",
                reason_code=reason,
                source_ids=(),
                message_id=state.message.id,
                policy=policy,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.session.commit()
        except Exception:
            self.session.rollback()
            raise
        return AssessmentOutcome(
            allowed=False,
            state="held",
            reason_code=reason,
            explanation=explanation_text,
            source_ids=(),
            module_id=module_id,
            module_version=module_version,
        )

    def _assess_fail_safe(
        self,
        state: _MessageState,
        error_code: str,
        *,
        actor_type: str,
        actor_id: str | None,
    ) -> AssessmentOutcome:
        policy = state.policy
        module_id = policy.module_id if policy is not None else None
        module_version = policy.module_version if policy is not None else None
        explanation_text = CORE_EXPLANATIONS["module_error"]
        try:
            self.session.rollback()
        except Exception:
            pass
        try:
            now = self._now()
            self._set_message_state(state.message, "held", now)
            self.record_event(
                "assess",
                decision="held",
                reason_code="module_error",
                explanation=explanation_text,
                source_ids=[],
                effects_json={"effects": [], "effect_count": 0, "error_code": error_code},
                message_id=state.message.id,
                policy_id=policy.id if policy is not None else None,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.record_event(
                "module_error",
                decision="held",
                reason_code="module_error",
                explanation=explanation_text,
                source_ids=[],
                effects_json={"stage": "assess", "error_code": error_code},
                message_id=state.message.id,
                policy_id=policy.id if policy is not None else None,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self._audit_decision(
                "compliance.module_error",
                decision="held",
                reason_code="module_error",
                source_ids=(),
                message_id=state.message.id,
                policy=policy,
                module_id=module_id,
                module_version=module_version,
                extra={"event_type": "assess", "error_code": error_code},
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.session.commit()
        except Exception:
            self.session.rollback()
            raise
        return AssessmentOutcome(
            allowed=False,
            state="held",
            reason_code="module_error",
            explanation=explanation_text,
            source_ids=(),
            module_id=module_id,
            module_version=module_version,
            error=error_code,
        )

    # ------------------------------------------------------------- effects
    def _existing_claim_for_message(self, message_id: object) -> LedgerOneShot | None:
        return self.session.scalar(
            select(LedgerOneShot)
            .where(
                LedgerOneShot.tenant_id == self.tenant_id,
                LedgerOneShot.message_id == _uuid(message_id, what="message id"),
                LedgerOneShot.state.in_(("claimed", "consumed")),
            )
            .order_by(LedgerOneShot.updated_at.desc())
            .limit(1)
        )

    def _claim_for_message(self, message_id: object) -> LedgerOneShot | None:
        return self.session.scalar(
            select(LedgerOneShot)
            .where(
                LedgerOneShot.tenant_id == self.tenant_id,
                LedgerOneShot.message_id == _uuid(message_id, what="message id"),
            )
            .order_by(LedgerOneShot.updated_at.desc())
            .limit(1)
        )

    def claim_one_shot(
        self,
        *,
        message_id: object,
        email: str,
        channel: str = CHANNEL,
        policy_id: object = None,
        sending_domain: str | None = None,
    ) -> uuid.UUID | None:
        existing = self._existing_claim_for_message(message_id)
        if existing is not None:
            return existing.id
        return self.repo.claim_one_shot(
            message_id=message_id,
            email=email,
            channel=channel,
            policy_id=policy_id,
            sending_domain=sending_domain,
        )

    def consume_one_shot(
        self, one_shot_id: object, *, outcome: str, hold: dict[str, Any] | None = None
    ) -> uuid.UUID | None:
        return self.repo.consume_one_shot(one_shot_id, outcome=outcome, hold=hold)

    def release_one_shot(self, one_shot_id: object, *, reason: str | None = None) -> None:
        self.repo.release_one_shot(one_shot_id, reason=reason)

    def create_send_hold(self, **kwargs: Any) -> uuid.UUID:
        return self.repo.create_send_hold(**kwargs)

    def lift_send_hold(
        self,
        *,
        message_id: object,
        reply_email: str,
        reply_event_id: object,
        evidence_ref: str | None,
        intent: str = "positive",
    ) -> Any:
        return self.repo.lift_hold_for_reply(
            message_id=message_id,
            reply_email=reply_email,
            reply_event_id=reply_event_id,
            intent=intent,
            evidence_ref=evidence_ref,
            consent_scope="",
            grant_consent=False,
        )

    def grant_consent(
        self,
        *,
        email: str,
        reply_event_id: object,
        evidence_ref: str | None,
        channel: str,
        scope: str,
        wording_version: str | None = None,
        module_id: str | None = None,
        module_version: str | None = None,
    ) -> uuid.UUID:
        return self.repo.add_consent(
            email=email,
            reply_event_id=reply_event_id,
            evidence_ref=evidence_ref,
            channel=channel,
            scope=scope,
            wording_version=wording_version,
            module_id=module_id,
            module_version=module_version,
        )

    def set_never_mail(
        self,
        *,
        email: str,
        reason: str,
        scope: str | None = None,
        channel: str | None = CHANNEL,
        evidence_ref: str | None = None,
        message_id: object = None,
        reply_event_id: object = None,
        actor_id: str | None = None,
    ) -> list[uuid.UUID]:
        created_by = None
        if actor_id:
            try:
                created_by = uuid.UUID(actor_id)
            except ValueError:
                created_by = None
        return self.repo.record_suppression(
            email=email,
            reason=reason,
            recipient_scope=scope,
            channel=channel,
            evidence_ref=evidence_ref,
            message_id=message_id,
            reply_event_id=reply_event_id,
            created_by=created_by,
        )

    def set_sticky_mark(
        self,
        *,
        contact: Contact,
        mark: str,
        source_list_id: object,
        evidence_ref: str | None = None,
        actor_type: str | None = None,
        actor_id: uuid.UUID | None = None,
    ) -> int:
        return self.repo._mark_contact(
            contact,
            mark=mark,
            source_list_id=(
                _uuid(source_list_id, what="list id") if source_list_id is not None else None
            ),
            actor_type=actor_type,
            actor_id=actor_id,
            evidence_ref=evidence_ref,
        )

    def _safe_effect_summary(self, effect: Effect) -> dict[str, Any]:
        safe_keys = {"channel", "scope", "reason", "mark", "wording_version", "reason_code"}
        summary: dict[str, Any] = {"type": effect.type}
        for key, value in effect.params.items():
            if key in safe_keys and isinstance(value, (str, int, bool)):
                summary[key] = value
        return summary

    def apply_effects(
        self,
        effects: Any,
        *,
        phase: str,
        metadata: Any,
        event_type: str | None = None,
        intent: str | None = None,
        reply_matches: bool = False,
        reply_event: ReplyEvent | None = None,
        snapshot: LedgerSnapshot | None = None,
        has_claim: bool | None = None,
        **kwargs: Any,
    ) -> list[Effect]:
        """Validate then execute effects; used by the engine and contract tests.

        The concrete writes are performed by :meth:`_execute_effects`.
        """
        validated = self._validate_effects(
            effects,
            phase=phase,
            metadata=metadata,
            event_type=event_type,
            intent=intent,
            reply_matches=reply_matches,
            reply_event=reply_event,
            snapshot=snapshot,
            has_claim=has_claim,
        )
        self._execute_effects(validated, phase=phase, **kwargs)
        return list(validated)

    def _execute_effects(
        self,
        effects: tuple[Effect, ...],
        *,
        phase: str,
        state: Any,
        metadata: Any,
        loaded: Any,
        actor_type: str,
        actor_id: str | None,
        applied: list[dict[str, Any]],
    ) -> None:
        actor_uuid: uuid.UUID | None = None
        if actor_id:
            try:
                actor_uuid = uuid.UUID(actor_id)
            except ValueError:
                actor_uuid = None
        for effect in effects:
            params = effect.params
            summary = self._safe_effect_summary(effect)
            if effect.type == "claim_one_shot":
                existing = self._existing_claim_for_message(state.message.id)
                if existing is not None:
                    summary["one_shot_id"] = str(existing.id)
                    summary["reused"] = True
                else:
                    claim_id = self.repo.claim_one_shot(
                        message_id=state.message.id,
                        email=state.recipient_email,
                        channel=params.get("channel", CHANNEL),
                        policy_id=state.policy.id if state.policy else None,
                        sending_domain=state.sending_domain or None,
                    )
                    if claim_id is None:
                        raise _OneShotConflict()
                    summary["one_shot_id"] = str(claim_id)
                    summary["reused"] = False
            elif effect.type == "set_send_hold":
                claim = self._claim_for_message(state.message.id)
                if claim is None:
                    raise _ModuleFailure("set_send_hold_without_claim")
                hold_id = self.repo.create_send_hold(
                    email=state.recipient_email,
                    message_id=state.message.id,
                    one_shot_id=claim.id,
                    channel=CHANNEL,
                    policy_id=state.policy.id if state.policy else None,
                    module_id=metadata.id,
                    module_version=metadata.version,
                    sending_domain=state.sending_domain,
                    recipient_key=state.contact.company_key,
                )
                summary["hold_id"] = str(hold_id)
            elif effect.type == "lift_send_hold":
                result = self.repo.lift_hold_for_reply(
                    message_id=state.message.id,
                    reply_email=state.replying_email,
                    reply_event_id=state.reply_event_id,
                    intent="positive",
                    evidence_ref=state.evidence_ref,
                    consent_scope="",
                    grant_consent=False,
                )
                summary["hold_id"] = str(result.lifted_hold_id) if result.lifted_hold_id else None
            elif effect.type == "grant_consent":
                consent_id = self.repo.add_consent(
                    email=state.replying_email,
                    reply_event_id=state.reply_event_id,
                    evidence_ref=state.evidence_ref,
                    channel=params["channel"],
                    scope=params["scope"],
                    wording_version=params.get("wording_version"),
                    module_id=metadata.id,
                    module_version=metadata.version,
                    created_by=actor_uuid,
                )
                summary["consent_id"] = str(consent_id)
            elif effect.type == "set_never_mail":
                target_email = (
                    state.replying_email
                    if state.event_type == "replied"
                    else state.recipient_email
                )
                created = self.repo.record_suppression(
                    email=target_email,
                    reason=params["reason"],
                    recipient_scope=params.get("scope"),
                    channel=CHANNEL,
                    evidence_ref=state.evidence_ref,
                    message_id=state.message.id if state.message is not None else None,
                    reply_event_id=state.reply_event_id,
                    created_by=actor_uuid,
                )
                summary["suppression_count"] = len(created)
                summary["recipient_scope"] = params.get("scope")
            elif effect.type == "set_sticky_mark":
                if state.contact is None or state.list_row is None:
                    raise _ModuleFailure("set_sticky_mark_without_contact")
                written = self.repo._mark_contact(
                    state.contact,
                    mark=params.get("mark", metadata.sticky_mark),
                    source_list_id=state.list_row.id,
                    actor_type=actor_type,
                    actor_id=actor_uuid,
                    evidence_ref=state.evidence_ref
                    or f"module:{metadata.id}",
                )
                summary["marks_written"] = written
            elif effect.type in ("hold_for_review", "require_approval"):
                summary["reason_code"] = params.get("reason_code")
            applied.append(summary)

    # ------------------------------------------------------------- assess API
    def assess_message(
        self,
        message_id: object,
        *,
        inbound_reply_event_id: object = None,
        inbound_reply_text: object = None,
        actor_type: str = "system",
        actor_id: str | None = None,
    ) -> AssessmentOutcome:
        state = self._message_state(message_id)
        if state.message.state not in PRE_SEND_STATES:
            raise ValueError("message is not in a pre-send state")
        now = self._now()
        reason, loaded, snapshot = self._precedence_reason(state, inbound_reply_event_id)
        if reason is not None or loaded is None or snapshot is None:
            return self._assess_core_hold(
                state, reason or "module_unavailable",
                actor_type=actor_type, actor_id=actor_id,
            )
        metadata = loaded.metadata
        module = loaded.module
        ctx = self._build_send_context(
            state, metadata, snapshot, inbound_reply_event_id, inbound_reply_text, now
        )
        try:
            decision = module.assess(ctx)
            if not isinstance(decision, Decision):
                raise _ModuleFailure("invalid_decision")
            if not isinstance(decision.allowed, bool):
                raise _ModuleFailure("invalid_decision")
            if not isinstance(decision.effects, tuple):
                raise _ModuleFailure("invalid_effects")
            explanation = self._explain_validated(module, metadata, decision.reason_code)
            effects = self._validate_effects(
                decision.effects, phase="assess", metadata=metadata
            )
            claim_effects = [e for e in effects if e.type == "claim_one_shot"]
            hold_effects = [e for e in effects if e.type == "hold_for_review"]
            approval_effects = [e for e in effects if e.type == "require_approval"]
            existing_claim = self._existing_claim_for_message(state.message.id)
            if (
                decision.allowed
                and state.message.message_kind == "consent_request"
                and "ledger.one_shot" in metadata.requires
                and not claim_effects
                and existing_claim is None
            ):
                raise _ModuleFailure("missing_claim_one_shot")
            outcome_reason = decision.reason_code
            outcome_expl = explanation
            if decision.allowed and hold_effects and hold_effects[0].params.get("reason_code"):
                outcome_reason = hold_effects[0].params["reason_code"]
                outcome_expl = self._explain_validated(module, metadata, outcome_reason)
            elif (
                decision.allowed
                and approval_effects
                and approval_effects[0].params.get("reason_code")
            ):
                outcome_reason = approval_effects[0].params["reason_code"]
                outcome_expl = self._explain_validated(module, metadata, outcome_reason)
            target_state = state.message.state
            if not decision.allowed or hold_effects:
                target_state = "held"
            elif approval_effects:
                target_state = "pending_review"
            may_send = decision.allowed and target_state not in ("held", "pending_review")
            allowed_effects = effects if decision.allowed else ()
            applied: list[dict[str, Any]] = []
            try:
                if allowed_effects:
                    self._execute_effects(
                        allowed_effects,
                        phase="assess",
                        state=state,
                        metadata=metadata,
                        loaded=loaded,
                        actor_type=actor_type,
                        actor_id=actor_id,
                        applied=applied,
                    )
                self._set_message_state(state.message, target_state, now)
                if not decision.allowed:
                    decision_value = "denied"
                elif may_send:
                    decision_value = "allowed"
                else:
                    decision_value = "held"
                self.record_event(
                    "assess",
                    decision=decision_value,
                    reason_code=outcome_reason,
                    explanation=outcome_expl.text,
                    source_ids=list(outcome_expl.source_ids),
                    effects_json={
                        "effects": applied,
                        "effect_count": len(effects),
                        "effect_types": [e.type for e in effects],
                    },
                    message_id=state.message.id,
                    policy_id=state.policy.id if state.policy else None,
                    module_id=metadata.id,
                    module_version=metadata.version,
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self._audit_decision(
                    "compliance.assess",
                    decision=decision_value,
                    reason_code=outcome_reason,
                    source_ids=outcome_expl.source_ids,
                    message_id=state.message.id,
                    policy=state.policy,
                    module_id=metadata.id,
                    module_version=metadata.version,
                    effect_types=tuple(e.type for e in effects),
                    extra={"state": target_state},
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self.session.commit()
            except _OneShotConflict:
                self.session.rollback()
                return self._assess_core_hold(
                    state, "one_shot_used", actor_type=actor_type, actor_id=actor_id
                )
            except _ModuleFailure:
                raise
            except Exception as exc:
                return self._assess_fail_safe(
                    state, f"db_error:{type(exc).__name__}",
                    actor_type=actor_type, actor_id=actor_id,
                )
            return AssessmentOutcome(
                allowed=may_send,
                state=target_state,
                reason_code=outcome_reason,
                explanation=outcome_expl.text,
                source_ids=outcome_expl.source_ids,
                module_id=metadata.id,
                module_version=metadata.version,
                effects=tuple(item["type"] for item in applied),
            )
        except _OneShotConflict:
            self.session.rollback()
            return self._assess_core_hold(
                state, "one_shot_used", actor_type=actor_type, actor_id=actor_id
            )
        except _ModuleFailure as exc:
            return self._assess_fail_safe(
                state, exc.code, actor_type=actor_type, actor_id=actor_id
            )
        except Exception as exc:
            return self._assess_fail_safe(
                state, f"exception:{type(exc).__name__}",
                actor_type=actor_type, actor_id=actor_id,
            )

    # -------------------------------------------------------- content guard API
    def guard_content(
        self,
        message_id: object,
        *,
        actor_type: str = "system",
        actor_id: str | None = None,
    ) -> GuardOutcome:
        state = self._message_state(message_id)
        if state.message.state not in PRE_SEND_STATES:
            raise ValueError("message is not in a pre-send state")
        now = self._now()
        reason, loaded, _snapshot = self._precedence_reason(state, None)
        policy = state.policy
        module_id = policy.module_id if policy is not None else None
        module_version = policy.module_version if policy is not None else None
        if reason is not None or loaded is None:
            reason = reason or "module_unavailable"
            explanation_text = CORE_EXPLANATIONS.get(reason, "The content was held.")
            try:
                self._set_message_state(state.message, "held", now)
                self.record_event(
                    "content_guard",
                    decision="held",
                    reason_code=reason,
                    explanation=explanation_text,
                    source_ids=[],
                    effects_json={"guard_ok": False, "guard_reason_codes": [reason]},
                    message_id=state.message.id,
                    policy_id=policy.id if policy is not None else None,
                    module_id=module_id,
                    module_version=module_version,
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self._audit_decision(
                    "compliance.content_guard",
                    decision="held",
                    reason_code=reason,
                    source_ids=(),
                    message_id=state.message.id,
                    policy=policy,
                    module_id=module_id,
                    module_version=module_version,
                    extra={"guard_ok": False, "guard_reason_codes": [reason]},
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self.session.commit()
            except Exception:
                self.session.rollback()
                raise
            return GuardOutcome(
                ok=False,
                state="held",
                reasons=(reason,),
                explanation=explanation_text,
                source_ids=(),
                module_id=module_id,
                module_version=module_version,
            )
        metadata = loaded.metadata
        module = loaded.module
        ctx = self._build_draft_context(state, metadata, now)
        try:
            result = module.content_guard(ctx)
            if not isinstance(result, GuardResult):
                raise _ModuleFailure("invalid_guard_result")
            if not isinstance(result.ok, bool):
                raise _ModuleFailure("invalid_guard_result")
            if not isinstance(result.reasons, tuple) or any(
                not isinstance(item, str) or not item for item in result.reasons
            ):
                raise _ModuleFailure("invalid_guard_result")
            if not result.ok and not result.reasons:
                raise _ModuleFailure("invalid_guard_result")
            explanations: list[Explanation] = []
            source_ids: list[str] = []
            for code in result.reasons:
                explanation = self._explain_validated(module, metadata, code)
                explanations.append(explanation)
                for source_id in explanation.source_ids:
                    if source_id not in source_ids:
                        source_ids.append(source_id)
            explanation_text = " ".join(item.text for item in explanations)
            if not result.ok:
                target_state = "held"
                decision_value = "held"
                reason_code = result.reasons[0]
            else:
                target_state = state.message.state
                decision_value = "allowed"
                reason_code = result.reasons[0] if result.reasons else "content_guard_allowed"
                if not result.reasons:
                    explanation_text = CORE_EXPLANATIONS["content_guard_allowed"]
            try:
                self._set_message_state(state.message, target_state, now)
                self.record_event(
                    "content_guard",
                    decision=decision_value,
                    reason_code=reason_code,
                    explanation=explanation_text or None,
                    source_ids=source_ids,
                    effects_json={
                        "guard_ok": result.ok,
                        "guard_reason_codes": list(result.reasons),
                    },
                    message_id=state.message.id,
                    policy_id=policy.id if policy else None,
                    module_id=metadata.id,
                    module_version=metadata.version,
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self._audit_decision(
                    "compliance.content_guard",
                    decision=decision_value,
                    reason_code=reason_code,
                    source_ids=tuple(source_ids),
                    message_id=state.message.id,
                    policy=policy,
                    module_id=metadata.id,
                    module_version=metadata.version,
                    extra={
                        "guard_ok": result.ok,
                        "guard_reason_codes": list(result.reasons),
                    },
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                if not result.ok:
                    self._audit_decision(
                        "compliance.content_guard_failed",
                        decision="held",
                        reason_code=reason_code,
                        source_ids=tuple(source_ids),
                        message_id=state.message.id,
                        policy=policy,
                        module_id=metadata.id,
                        module_version=metadata.version,
                        extra={
                            "guard_ok": False,
                            "guard_reason_codes": list(result.reasons),
                        },
                        actor_type=actor_type,
                        actor_id=actor_id,
                    )
                self.session.commit()
            except Exception as exc:
                try:
                    self.session.rollback()
                except Exception:
                    pass
                return self._guard_fail_safe(
                    state, f"db_error:{type(exc).__name__}",
                    actor_type=actor_type, actor_id=actor_id,
                )
            return GuardOutcome(
                ok=result.ok,
                state=target_state,
                reasons=tuple(result.reasons),
                explanation=explanation_text,
                source_ids=tuple(source_ids),
                module_id=metadata.id,
                module_version=metadata.version,
            )
        except _ModuleFailure as exc:
            return self._guard_fail_safe(
                state, exc.code, actor_type=actor_type, actor_id=actor_id
            )
        except Exception as exc:
            return self._guard_fail_safe(
                state, f"exception:{type(exc).__name__}",
                actor_type=actor_type, actor_id=actor_id,
            )

    def _guard_fail_safe(
        self,
        state: _MessageState,
        error_code: str,
        *,
        actor_type: str,
        actor_id: str | None,
    ) -> GuardOutcome:
        policy = state.policy
        module_id = policy.module_id if policy is not None else None
        module_version = policy.module_version if policy is not None else None
        explanation_text = CORE_EXPLANATIONS["module_error"]
        try:
            self.session.rollback()
        except Exception:
            pass
        try:
            now = self._now()
            self._set_message_state(state.message, "held", now)
            self.record_event(
                "content_guard",
                decision="held",
                reason_code="module_error",
                explanation=explanation_text,
                source_ids=[],
                effects_json={
                    "guard_ok": False,
                    "guard_reason_codes": ["module_error"],
                    "error_code": error_code,
                },
                message_id=state.message.id,
                policy_id=policy.id if policy is not None else None,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.record_event(
                "module_error",
                decision="held",
                reason_code="module_error",
                explanation=explanation_text,
                source_ids=[],
                effects_json={"stage": "content_guard", "error_code": error_code},
                message_id=state.message.id,
                policy_id=policy.id if policy is not None else None,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self._audit_decision(
                "compliance.module_error",
                decision="held",
                reason_code="module_error",
                source_ids=(),
                message_id=state.message.id,
                policy=policy,
                module_id=module_id,
                module_version=module_version,
                extra={"event_type": "content_guard", "error_code": error_code},
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self._audit_decision(
                "compliance.content_guard_failed",
                decision="held",
                reason_code="module_error",
                source_ids=(),
                message_id=state.message.id,
                policy=policy,
                module_id=module_id,
                module_version=module_version,
                extra={
                    "guard_ok": False,
                    "guard_reason_codes": ["module_error"],
                    "error_code": error_code,
                },
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.session.commit()
        except Exception:
            self.session.rollback()
            raise
        return GuardOutcome(
            ok=False,
            state="held",
            reasons=("module_error",),
            explanation=explanation_text,
            source_ids=(),
            module_id=module_id,
            module_version=module_version,
            error=error_code,
        )

    # --------------------------------------------------------------- events API
    def _consume_message_claim(self, message_id: object, outcome: str) -> LedgerOneShot | None:
        claim = self._claim_for_message(message_id)
        if claim is None:
            return None
        if claim.state == "claimed":
            self.repo.consume_one_shot(claim.id, outcome=outcome)
        return claim

    def _release_message_claim(self, message_id: object) -> bool:
        """Release a claimed one-shot only with a persisted definitive failed delivery."""
        claim = self._claim_for_message(message_id)
        if claim is None or claim.state != "claimed":
            return False
        evidence = self.session.scalar(
            select(DeliveryEvent.id)
            .where(
                DeliveryEvent.tenant_id == self.tenant_id,
                DeliveryEvent.message_id == _uuid(message_id, what="message id"),
                DeliveryEvent.status == "failed",
                DeliveryEvent.definitive.is_(True),
            )
            .limit(1)
        )
        if evidence is None:
            return False
        self.repo.release_one_shot(claim.id)
        return True

    def _apply_core_baseline(
        self,
        state: _EventState,
        *,
        actor_type: str,
        actor_id: str | None,
        fail_safe_hold: bool = False,
    ) -> dict[str, Any]:
        """Apply the non-overridable core baseline for one event; return details."""
        details: dict[str, Any] = {}
        created_by = None
        if actor_id:
            try:
                created_by = uuid.UUID(actor_id)
            except ValueError:
                created_by = None
        if state.event_type == "message_sent":
            claim = self._consume_message_claim(
                state.message.id, state.delivery_outcome or "possibly_sent"
            )
            if claim is not None:
                details["one_shot_id"] = str(claim.id)
                details["claim_state"] = "consumed"
                if fail_safe_hold:
                    hold_id = self.repo.create_send_hold(
                        email=state.recipient_email,
                        message_id=state.message.id,
                        one_shot_id=claim.id,
                        channel=CHANNEL,
                        policy_id=state.policy.id if state.policy else None,
                        module_id=state.policy.module_id if state.policy else None,
                        module_version=state.policy.module_version if state.policy else None,
                        sending_domain=state.sending_domain,
                        recipient_key=state.contact.company_key if state.contact else None,
                    )
                    details["fail_safe_hold_id"] = str(hold_id)
            elif fail_safe_hold:
                details["fail_safe_hold_skipped"] = "no_claim"
        elif state.event_type == "delivery_failed":
            claim = self._claim_for_message(state.message.id)
            if claim is not None and claim.state == "claimed":
                if self._release_message_claim(state.message.id):
                    details["released_one_shot_id"] = str(claim.id)
                else:
                    details["release_refused"] = "delivery_evidence_missing"
        elif state.event_type == "opt_out":
            rows = self.repo.record_suppression(
                email=state.recipient_email,
                reason="opt_out",
                channel=CHANNEL,
                evidence_ref=state.evidence_ref,
                message_id=state.message.id if state.message is not None else None,
                reply_event_id=state.reply_event_id,
                created_by=created_by,
            )
            details["baseline_suppression"] = len(rows)
        elif state.event_type == "replied" and state.intent in ("negative", "opt_out"):
            reason = "negative_reply" if state.intent == "negative" else "opt_out"
            rows = self.repo.record_suppression(
                email=state.replying_email,
                reason=reason,
                channel=CHANNEL,
                evidence_ref=state.evidence_ref,
                message_id=state.message.id if state.message is not None else None,
                reply_event_id=state.reply_event_id,
                created_by=created_by,
            )
            details["baseline_suppression"] = len(rows)
            details["suppression_reason"] = reason
        return details

    def _event_fail_safe(
        self,
        state: _EventState,
        error_code: str,
        *,
        actor_type: str,
        actor_id: str | None,
        loaded: Any | None,
    ) -> EventOutcome:
        policy = state.policy
        module_id = (
            loaded.metadata.id if loaded is not None else (
                policy.module_id if policy is not None else None
            )
        )
        module_version = (
            loaded.metadata.version if loaded is not None else (
                policy.module_version if policy is not None else None
            )
        )
        explanation_text = CORE_EXPLANATIONS["module_error"]
        try:
            self.session.rollback()
        except Exception:
            pass
        try:
            details = self._apply_core_baseline(
                state,
                actor_type=actor_type,
                actor_id=actor_id,
                fail_safe_hold=True,
            )
            message_id = state.message.id if state.message is not None else None
            self.record_event(
                f"event.{state.event_type}",
                decision="held",
                reason_code="module_error",
                explanation=explanation_text,
                source_ids=[],
                effects_json={"effects": [], "baseline": details, "error_code": error_code},
                message_id=message_id,
                policy_id=policy.id if policy is not None else None,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.record_event(
                "module_error",
                decision="held",
                reason_code="module_error",
                explanation=explanation_text,
                source_ids=[],
                effects_json={
                    "stage": f"event.{state.event_type}",
                    "error_code": error_code,
                },
                message_id=message_id,
                policy_id=policy.id if policy is not None else None,
                module_id=module_id,
                module_version=module_version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self._audit_decision(
                "compliance.module_error",
                decision="held",
                reason_code="module_error",
                source_ids=(),
                message_id=message_id,
                policy=policy,
                module_id=module_id,
                module_version=module_version,
                extra={"event_type": state.event_type, "error_code": error_code},
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.session.commit()
        except Exception:
            self.session.rollback()
            raise
        return EventOutcome(
            event_type=state.event_type,
            effects=(),
            reason_code="module_error",
            explanation=explanation_text,
            source_ids=(),
            module_id=module_id,
            module_version=module_version,
            reply_matches_recipient=(
                state.reply_matches if state.event_type == "replied" else None
            ),
            error=error_code,
        )

    def handle_event(
        self,
        event_type: str,
        *,
        message_id: object = None,
        intent: object = None,
        reply_text: object = None,
        reply_event_id: object = None,
        evidence_ref: object = None,
        delivery_outcome: object = None,
        list_id: object = None,
        contact_id: object = None,
        actor_type: str = "system",
        actor_id: str | None = None,
        replying_email: object = None,
    ) -> EventOutcome:
        state = self._resolve_event(
            event_type,
            message_id=message_id,
            intent=intent,
            reply_text=reply_text,
            reply_event_id=reply_event_id,
            evidence_ref=evidence_ref,
            delivery_outcome=delivery_outcome,
            list_id=list_id,
            contact_id=contact_id,
            replying_email=replying_email,
        )
        policy = state.policy
        message_id_value = state.message.id if state.message is not None else None
        loaded: Any | None = None
        availability_reason: str | None = None
        if policy is None:
            availability_reason = "module_unavailable"
        elif policy.disabled_at is not None:
            availability_reason = "policy_disabled"
        else:
            loaded = self._resolve_loaded(policy.module_id, policy.module_version)
            if loaded is None:
                availability_reason = "module_unavailable"
        # Positive reply that does not match the original recipient/curated alias is
        # quarantined before on_event: no lift, no consent, no hold change.
        if (
            event_type == "replied"
            and state.intent == "positive"
            and not state.reply_matches
        ):
            now = self._now()
            explanation_text = CORE_EXPLANATIONS["reply_quarantined"]
            module_id = policy.module_id if policy is not None else None
            module_version = policy.module_version if policy is not None else None
            try:
                self._audit(
                    "compliance.reply_quarantined",
                    target_type="message",
                    target_id=str(message_id_value),
                    after={
                        "policy_id": str(policy.id) if policy is not None else None,
                        "message_id": str(message_id_value),
                        "module_id": module_id,
                        "module_version": module_version,
                        "module_contract_version": CONTRACT_VERSION,
                        "event_type": "replied",
                        "decision": "held",
                        "reason_code": "reply_quarantined",
                        "reply_event_id": state.reply_event_id,
                        "email_hash": state.replying_email_hash,
                        "quarantined": True,
                        "source_ids": [],
                        "effect_types": [],
                        "effect_count": 0,
                    },
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self.record_event(
                    "event.replied",
                    decision="held",
                    reason_code="reply_quarantined",
                    explanation=explanation_text,
                    source_ids=[],
                    effects_json={
                        "effects": [],
                        "quarantined": True,
                        "reply_matches_recipient": False,
                    },
                    message_id=message_id_value,
                    policy_id=policy.id if policy is not None else None,
                    module_id=module_id,
                    module_version=module_version,
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self.session.commit()
            except Exception:
                self.session.rollback()
                raise
            return EventOutcome(
                event_type=event_type,
                effects=(),
                reason_code="reply_quarantined",
                explanation=explanation_text,
                source_ids=(),
                module_id=module_id,
                module_version=module_version,
                quarantined=True,
                reply_matches_recipient=False,
            )
        if availability_reason is not None or loaded is None:
            # Core baseline still applies for post-send events (no module effects).
            code = availability_reason or "module_unavailable"
            explanation_text = CORE_EXPLANATIONS.get(code, "The module is unavailable.")
            try:
                details = self._apply_core_baseline(
                    state,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    fail_safe_hold=(event_type == "message_sent"),
                )
                self.record_event(
                    f"event.{event_type}",
                    decision="held",
                    reason_code=code,
                    explanation=explanation_text,
                    source_ids=[],
                    effects_json={"effects": [], "baseline": details},
                    message_id=message_id_value,
                    policy_id=policy.id if policy is not None else None,
                    module_id=policy.module_id if policy is not None else None,
                    module_version=policy.module_version if policy is not None else None,
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self.record_event(
                    "module_error",
                    decision="held",
                    reason_code=code,
                    explanation=explanation_text,
                    source_ids=[],
                    effects_json={
                        "stage": f"event.{event_type}",
                        "error_code": code,
                        "baseline": details,
                    },
                    message_id=message_id_value,
                    policy_id=policy.id if policy is not None else None,
                    module_id=policy.module_id if policy is not None else None,
                    module_version=policy.module_version if policy is not None else None,
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self._audit_decision(
                    "compliance.module_error",
                    decision="held",
                    reason_code=code,
                    source_ids=(),
                    message_id=message_id_value,
                    policy=policy,
                    module_id=policy.module_id if policy is not None else None,
                    module_version=policy.module_version if policy is not None else None,
                    extra={"event_type": event_type, "error_code": code},
                    actor_type=actor_type,
                    actor_id=actor_id,
                )
                self.session.commit()
            except Exception:
                self.session.rollback()
                raise
            return EventOutcome(
                event_type=event_type,
                effects=(),
                reason_code=code,
                explanation=explanation_text,
                source_ids=(),
                module_id=policy.module_id if policy is not None else None,
                module_version=policy.module_version if policy is not None else None,
                reply_matches_recipient=(
                    state.reply_matches if event_type == "replied" else None
                ),
            )
        metadata = loaded.metadata
        module = loaded.module
        now = self._now()
        try:
            ctx = self._build_event_context(state, metadata, now)
            raw_effects = module.on_event(ctx)
            claim = (
                self._claim_for_message(state.message.id)
                if state.message is not None
                else None
            )
            snapshot = ctx.ledger
            reply_sender_suppressed = bool(
                event_type == "replied"
                and state.replying_email
                and self.repo.has_permanent_suppression(state.replying_email)
            )
            effects = self._validate_effects(
                raw_effects,
                phase="on_event",
                metadata=metadata,
                event_type=event_type,
                intent=state.intent,
                reply_matches=state.reply_matches,
                reply_event=state.reply_event,
                reply_sender_suppressed=reply_sender_suppressed,
                snapshot=snapshot,
                has_claim=claim is not None,
            )
        except _ModuleFailure as exc:
            return self._event_fail_safe(
                state, exc.code, actor_type=actor_type, actor_id=actor_id, loaded=loaded
            )
        except Exception as exc:
            return self._event_fail_safe(
                state, f"exception:{type(exc).__name__}",
                actor_type=actor_type, actor_id=actor_id, loaded=loaded,
            )
        applied: list[dict[str, Any]] = []
        try:
            baseline = self._apply_core_baseline(
                state, actor_type=actor_type, actor_id=actor_id, fail_safe_hold=False
            )
            if effects:
                self._execute_effects(
                    effects,
                    phase="on_event",
                    state=state,
                    metadata=metadata,
                    loaded=loaded,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    applied=applied,
                )
            self.record_event(
                f"event.{event_type}",
                decision=None,
                reason_code=None,
                explanation=None,
                source_ids=[],
                effects_json={
                    "effects": applied,
                    "effect_count": len(effects),
                    "effect_types": [e.type for e in effects],
                    "baseline": baseline,
                },
                message_id=message_id_value,
                policy_id=policy.id if policy is not None else None,
                module_id=metadata.id,
                module_version=metadata.version,
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self._audit_decision(
                "compliance.event",
                decision=None,
                reason_code=None,
                source_ids=(),
                message_id=message_id_value,
                policy=policy,
                module_id=metadata.id,
                module_version=metadata.version,
                effect_types=tuple(e.type for e in effects),
                extra={"event_type": event_type},
                actor_type=actor_type,
                actor_id=actor_id,
            )
            self.session.commit()
        except Exception as exc:
            return self._event_fail_safe(
                state, f"db_error:{type(exc).__name__}",
                actor_type=actor_type, actor_id=actor_id, loaded=loaded,
            )
        return EventOutcome(
            event_type=event_type,
            effects=tuple(e.type for e in effects),
            reason_code=None,
            explanation=None,
            source_ids=(),
            module_id=metadata.id,
            module_version=metadata.version,
            reply_matches_recipient=state.reply_matches if event_type == "replied" else None,
        )


class _OneShotConflict(Exception):
    pass


# Convenient aliases for callers that use the shorter names.
ComplianceEngine = ComplianceHost
Engine = ComplianceHost


__all__ = [
    "AssessmentOutcome",
    "ComplianceEngine",
    "ComplianceHost",
    "Engine",
    "EventOutcome",
    "GuardOutcome",
]
