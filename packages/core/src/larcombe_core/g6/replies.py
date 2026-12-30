"""Reply payload validation, matching, engine calls and follow-ups (ADR 0008 §5-8)."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from larcombe_core.audit import write_audit
from larcombe_core.compliance import loader as loader_module
from larcombe_core.db.models import (
    Campaign,
    CompliancePolicy,
    Contact,
    LedgerConsent,
    List,
    ListMembership,
    Message,
    ReplyEvent,
    Tenant,
)
from larcombe_core.g5.campaigns import G5Error
from larcombe_core.g5.templates import (
    TemplateError,
    link_mode_for,
    render_message,
    template_needs_unsubscribe_url,
    validate_template,
)
from larcombe_core.g6.intent import Classification, classify_reply, normalise_text
from larcombe_core.g6.unsubscribe import (
    FOLLOW_UP_PLACEHOLDER,
    get_follow_up_template,
    issue_unsubscribe_token,
)

ALLOWED_HEADERS = {
    "auto-submitted": "Auto-Submitted",
    "in-reply-to": "In-Reply-To",
    "references": "References",
    "message-id": "Message-ID",
    "x-autoreply": "X-Autoreply",
    "precedence": "Precedence",
    "x-msg-ref": "X-Msg-Ref",
}
ALLOWED_TOP = {
    "message_ref", "from", "subject", "text", "headers", "provider_message_id",
    "idempotency_key", "truncated",
}
REPLYABLE_STATES = ("sent", "possibly_sent", "replied")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MSGID_RE = re.compile(r"<([^<>]+)>")


def _has_control(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_reply_payload(data: object) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise G5Error(422, "validation_failed")
    if set(data) - ALLOWED_TOP:
        raise G5Error(422, "validation_failed")
    required = {"message_ref", "from", "subject", "text", "headers", "provider_message_id",
                "idempotency_key"}
    if not required <= set(data):
        raise G5Error(422, "validation_failed")
    if any(
        isinstance(value, (dict, list, tuple)) and key != "headers"
        for key, value in data.items()
    ):
        raise G5Error(422, "validation_failed")
    ref_raw = data.get("message_ref")
    message_ref = None
    if ref_raw is not None:
        if not isinstance(ref_raw, str):
            raise G5Error(422, "validation_failed")
        try:
            message_ref = str(uuid.UUID(ref_raw))
        except ValueError:
            raise G5Error(422, "validation_failed") from None
    sender = data.get("from")
    if not isinstance(sender, str) or len(sender) > 320:
        raise G5Error(422, "validation_failed")
    sender = sender.strip().lower()
    if (
        not sender or sender.count("@") != 1 or any(ch.isspace() for ch in sender)
        or _has_control(sender) or "<" in sender or ">" in sender
        or not sender.split("@", 1)[0] or not sender.split("@", 1)[1]
    ):
        raise G5Error(422, "validation_failed")
    subject = data.get("subject")
    if (
        not isinstance(subject, str) or len(subject) > 2000
        or "\r" in subject or "\n" in subject or _has_control(subject)
    ):
        raise G5Error(422, "validation_failed")
    text = data.get("text")
    if not isinstance(text, str) or len(text) > 32_000:
        raise G5Error(422, "validation_failed")
    headers_raw = data.get("headers")
    if not isinstance(headers_raw, dict):
        raise G5Error(422, "validation_failed")
    headers: dict[str, str] = {}
    combined = 0
    for key, value in headers_raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise G5Error(422, "validation_failed")
        canonical = ALLOWED_HEADERS.get(key.strip().lower())
        if canonical is None:
            raise G5Error(422, "validation_failed")
        if len(value) > 2000 or "\r" in value or "\n" in value or _has_control(value):
            raise G5Error(422, "validation_failed")
        headers[canonical] = value
        combined += len(key) + len(value)
    if combined > 8 * 1024:
        raise G5Error(422, "validation_failed")
    provider = data.get("provider_message_id")
    if not isinstance(provider, str) or not 1 <= len(provider) <= 512 or _has_control(provider):
        raise G5Error(422, "validation_failed")
    key = data.get("idempotency_key")
    if not isinstance(key, str) or not 1 <= len(key) <= 200 or _has_control(key):
        raise G5Error(422, "validation_failed")
    truncated_raw = data.get("truncated", False)
    if not isinstance(truncated_raw, bool):
        raise G5Error(422, "validation_failed")
    return {
        "message_ref": message_ref, "from": sender, "subject": subject, "text": text,
        "headers": headers, "provider_message_id": provider,
        "idempotency_key": key, "truncated": truncated_raw,
    }


def normalise_subject(subject: str) -> str:
    value = normalise_text(subject)
    while True:
        stripped = re.sub(r"^\s*(?:re|fwd|fw)\s*:\s*", "", value)
        if stripped == value:
            break
        value = stripped
    return " ".join(value.split())


def _msg_ids(value: str | None) -> list[str]:
    if not isinstance(value, str) or not value.strip():
        return []
    found = [match.strip() for match in _MSGID_RE.findall(value) if match.strip()]
    return found or value.split()


def _msg_id_variants(token: str) -> list[str]:
    """Return raw/angle-bracketed forms so G5 Message-ID storage matches."""
    token = token.strip()
    if not token:
        return []
    plain = token.strip("<>").strip()
    variants: list[str] = []
    for candidate in (token, plain, f"<{plain}>" if plain else ""):
        if candidate and candidate not in variants:
            variants.append(candidate)
    return variants


def _match_message(
    repo, cipher, payload: dict[str, Any]
) -> tuple[Message | None, str | None, str | None]:
    """Return (message, matched_by, quarantine_reason)."""
    session = repo.session
    refs = []
    if payload["message_ref"]:
        refs.append(payload["message_ref"])
    header_ref = payload["headers"].get("X-Msg-Ref")
    if header_ref:
        refs.append(header_ref)
    for ref in refs:
        try:
            mid = uuid.UUID(ref)
        except (ValueError, AttributeError):
            continue
        message = repo.get(Message, mid)
        if message is not None:
            if message.state in REPLYABLE_STATES:
                return message, "message_ref", None
            return None, "message_ref", "message_not_replyable"
    for name in ("In-Reply-To", "References"):
        matched_by = "in_reply_to" if name == "In-Reply-To" else "references"
        for token in _msg_ids(payload["headers"].get(name)):
            variants = _msg_id_variants(token)
            if not variants:
                continue
            message = session.scalar(
                repo.select(Message, Message.provider_message_id.in_(variants)).limit(1)
            )
            if message is not None:
                if message.state in REPLYABLE_STATES:
                    return message, matched_by, None
                return None, matched_by, "message_not_replyable"
    contact = session.scalar(
        repo.select(Contact, Contact.email_hash == cipher.email_hash(payload["from"])).limit(1)
    )
    if contact is not None:
        candidates = session.scalars(
            repo.select(
                Message,
                Message.contact_id == contact.id,
                Message.state.in_(REPLYABLE_STATES),
                Message.subject_enc.is_not(None),
            )
            .order_by(Message.created_at.desc(), Message.id.desc())
            .limit(50)
        ).all()
        wanted = normalise_subject(payload["subject"])
        for message in candidates:
            try:
                candidate_subject = cipher.decrypt(
                    message.subject_enc, tenant_id=repo.tenant_id, table="messages",
                    column="subject_enc", row_id=message.id,
                )
            except Exception:
                continue
            if normalise_subject(candidate_subject) == wanted:
                return message, "subject", None
    return None, None, "unmatched"


def _response(reply: ReplyEvent, message: Message | None, *, idempotent: bool) -> dict[str, Any]:
    return {
        "ok": True,
        "reply_id": str(reply.id),
        "message_id": str(message.id) if message is not None else None,
        "state": message.state if message is not None else None,
        "quarantined": message is None,
        "idempotent": idempotent,
    }


def _audit(
    session, tenant_id, action, *, target_type, target_id, after,
    actor_type="worker", actor_id=None,
):
    write_audit(
        session, tenant_id=tenant_id, actor_type=actor_type, actor_id=actor_id,
        action=action, target_type=target_type, target_id=str(target_id), after=after,
    )


def _own_footer_lines(policy: CompliancePolicy | None, tenant: Tenant | None) -> tuple[str, ...]:
    values = []
    if policy is not None and isinstance(policy.config_json, dict):
        for key in ("legal_name", "postal_address", "opt_out_line"):
            value = policy.config_json.get(key)
            if isinstance(value, str) and value.strip():
                values.append(value)
    if tenant is not None and tenant.legal_name:
        values.append(tenant.legal_name)
    return tuple(dict.fromkeys(values))


def _follow_up_skip(repo, reply, reason, *, actor_type="system", actor_id=None):
    _audit(
        repo.session, repo.tenant_id, "follow_up.skipped", target_type="reply",
        target_id=str(reply.id),
        after={"reply_event_id": str(reply.id), "reason_code": reason,
               "source_message_id": str(reply.message_id) if reply.message_id else None},
        actor_type=actor_type, actor_id=actor_id,
    )


def _ensure_follow_up(
    repo, engine, cipher, reply: ReplyEvent, message: Message, *, now: datetime,
    base_url: str, settings, actor_type: str = "system", actor_id: str | None = None,
) -> str | None:
    """Create one follow-up campaign+draft for a matched positive consented reply."""
    session = repo.session
    existing = session.scalar(
        repo.select(Campaign, Campaign.source_reply_event_id == reply.id)
    )
    if existing is not None:
        return str(existing.id)
    source_campaign = repo.get(Campaign, message.campaign_id)
    tenant = session.get(Tenant, repo.tenant_id)
    if source_campaign is None or tenant is None:
        _follow_up_skip(repo, reply, "source_campaign_missing")
        return None
    policy = repo.get(CompliancePolicy, message.policy_id)
    if policy is None:
        _follow_up_skip(repo, reply, "policy_unavailable")
        return None
    if policy.disabled_at is not None:
        _follow_up_skip(repo, reply, "policy_disabled")
        return None
    loaded = loader_module.get_loaded_module(policy.module_id, version=policy.module_version)
    if loaded is None:
        _follow_up_skip(repo, reply, "module_unavailable")
        return None
    metadata = loaded.metadata
    if "ledger.one_shot" not in metadata.requires:
        _follow_up_skip(repo, reply, "not_one_shot")
        return None
    list_row = repo.get(List, source_campaign.list_id)
    if list_row is None or list_row.policy_id != message.policy_id:
        _follow_up_skip(repo, reply, "policy_mismatch")
        return None
    contact = session.scalar(
        repo.select(Contact, Contact.email_hash == reply.from_email_hash).limit(1)
    )
    if contact is None:
        _follow_up_skip(repo, reply, "reply_contact_missing")
        return None
    member = session.scalar(
        select(ListMembership.list_id).where(
            ListMembership.tenant_id == repo.tenant_id,
            ListMembership.list_id == source_campaign.list_id,
            ListMembership.contact_id == contact.id,
        )
    )
    if member is None:
        _follow_up_skip(repo, reply, "list_membership_missing")
        return None
    consent = session.scalar(
        repo.select(LedgerConsent, LedgerConsent.reply_event_id == reply.id).limit(1)
    )
    if consent is None:
        _follow_up_skip(repo, reply, "consent_missing")
        return None
    template, source = get_follow_up_template(repo, metadata)
    try:
        validate_template(template, link_mode="allowed")
    except TemplateError:
        template, source = dict(FOLLOW_UP_PLACEHOLDER), "placeholder"
    follow_message_id = uuid.uuid4()
    name = f"Follow-up: {source_campaign.name}"[:200]
    try:
        with session.begin_nested():
            # Token issuance, rendering and both inserts share one savepoint so
            # a failed or losing unique race leaves no orphan token record.
            mode, wording = link_mode_for(metadata, "follow_up")
            url = None
            if template_needs_unsubscribe_url(template, metadata, "follow_up"):
                url = issue_unsubscribe_token(
                    repo, cipher, policy=policy, contact=contact,
                    message_id=follow_message_id, metadata=metadata,
                    message_kind="follow_up", now=now, settings=settings,
                    base_url=base_url,
                )
            rendered = render_message(
                template, tenant=tenant, policy=policy, contact=contact, cipher=cipher,
                metadata=metadata, message_kind="follow_up", unsubscribe_url=url,
            )
            campaign = repo.add(
                Campaign(
                    tenant_id=repo.tenant_id, list_id=source_campaign.list_id,
                    policy_id=policy.id, name=name, template_json=template,
                    message_kind="follow_up", status="active", origin="follow_up",
                    source_campaign_id=source_campaign.id,
                    source_reply_event_id=reply.id,
                    follow_up_template_source=source,
                )
            )
            repo.add(
                Message(
                    id=follow_message_id, tenant_id=repo.tenant_id, campaign_id=campaign.id,
                    contact_id=contact.id, policy_id=policy.id, message_kind="follow_up",
                    origin="follow_up", follow_up_reply_event_id=reply.id,
                    draft_template_json=template,
                    unsubscribe_link_rendered=rendered.unsubscribe_link_rendered,
                    state="draft",
                    subject_enc=repo._encrypt(
                        rendered.subject, table="messages", column="subject_enc",
                        row_id=follow_message_id,
                    ),
                    body_enc=repo._encrypt(
                        rendered.letter_body, table="messages", column="body_enc",
                        row_id=follow_message_id,
                    ),
                    key_id=cipher.key_metadata(repo.tenant_id)[0],
                    key_version=cipher.key_metadata(repo.tenant_id)[1],
                    sending_domain=tenant.sending_domains[0] if tenant.sending_domains else None,
                    scheduled_at=now, attempt_count=0, approved_by=None, approved_at=None,
                    error=None,
                )
            )
    except TemplateError:
        _follow_up_skip(repo, reply, "placeholder_invalid")
        return None
    except Exception:
        # A concurrent creator may have won the one-follow-up-per-reply unique
        # constraint; re-read and treat that committed draft as success.
        existing_campaign = session.scalar(
            repo.select(Campaign, Campaign.source_reply_event_id == reply.id)
        )
        existing_message = session.scalar(
            repo.select(Message, Message.follow_up_reply_event_id == reply.id)
        )
        if existing_campaign is not None and existing_message is not None:
            return str(existing_campaign.id)
        _follow_up_skip(repo, reply, "already_created")
        return None
    _audit(
        session, repo.tenant_id, "follow_up.campaign_created", target_type="campaign",
        target_id=str(campaign.id),
        after={"campaign_id": str(campaign.id), "source_campaign_id": str(source_campaign.id),
               "reply_event_id": str(reply.id), "source_message_id": str(message.id),
               "follow_up_template_source": source, "placeholder": source == "placeholder",
               "origin": "follow_up"},
        actor_type=actor_type, actor_id=actor_id,
    )
    _audit(
        session, repo.tenant_id, "follow_up.created", target_type="message",
        target_id=str(follow_message_id),
        after={"follow_up_message_id": str(follow_message_id),
               "campaign_id": str(campaign.id), "reply_event_id": str(reply.id),
               "source_message_id": str(message.id), "contact_id": str(contact.id),
               "follow_up_template_source": source, "placeholder": source == "placeholder",
               "origin": "follow_up"},
        actor_type=actor_type, actor_id=actor_id,
    )
    return str(campaign.id)


def _stop_contact_sequences(repo, message: Message, now: datetime, actor_id: str | None):
    session = repo.session
    rows = session.scalars(
        repo.select(
            Message,
            Message.contact_id == message.contact_id,
            Message.id != message.id,
            Message.state == "approved",
        )
    ).all()
    for row in rows:
        result = session.execute(
            update(Message)
            .where(
                Message.tenant_id == repo.tenant_id,
                Message.id == row.id,
                Message.state == "approved",
            )
            .values(state="held", error="reply_stopped", updated_at=now)
        )
        if result.rowcount == 1:
            _audit(
                session, repo.tenant_id, "message.held", target_type="message",
                target_id=str(row.id),
                after={"message_id": str(row.id), "campaign_id": str(row.campaign_id),
                       "policy_id": str(row.policy_id), "state": "held",
                       "reason_code": "reply_stopped", "error_code": "reply_stopped"},
                actor_type="system", actor_id=None,
            )


def _process_reply(
    repo, engine, cipher, reply: ReplyEvent, *, now: datetime, base_url: str,
    settings, actor_type: str, actor_id: str | None,
) -> Message | None:
    """Engine call + state/sequence/follow-up/processed in the G6 processing transaction."""
    session = repo.session
    message = repo.get(Message, reply.message_id) if reply.message_id is not None else None
    if message is None:
        repo.update(ReplyEvent, reply.id, processed_at=now)
        session.commit()
        return None
    from_text = cipher.decrypt(
        reply.from_email_enc, tenant_id=repo.tenant_id, table="reply_events",
        column="from_email_enc", row_id=reply.id,
    ) if reply.from_email_enc is not None else ""
    outcome = engine.handle_event(
        "replied", message_id=message.id, reply_event_id=reply.id,
        replying_email=from_text, intent=reply.intent, evidence_ref=reply.evidence_ref,
        actor_type=actor_type, actor_id=actor_id,
    )
    session.expire_all()
    message = repo.get(Message, message.id)
    reply = repo.get(ReplyEvent, reply.id)
    if message is None or reply is None:
        return None
    matched = bool(outcome.reply_matches_recipient)
    if matched and message.state in REPLYABLE_STATES:
        transitioned = session.execute(
            update(Message)
            .where(
                Message.tenant_id == repo.tenant_id,
                Message.id == message.id,
                Message.state.in_(REPLYABLE_STATES),
            )
            .values(state="replied", updated_at=now)
        ).rowcount
        if transitioned == 1:
            _audit(
                session, repo.tenant_id, "message.replied", target_type="message",
                target_id=str(message.id),
                after={"message_id": str(message.id), "campaign_id": str(message.campaign_id),
                       "policy_id": str(message.policy_id), "state": "replied",
                       "reply_event_id": str(reply.id), "intent": reply.intent},
                actor_type=actor_type, actor_id=actor_id,
            )
    _stop_contact_sequences(repo, message, now, actor_id)
    follow_campaign_id = None
    if matched and reply.intent == "positive" and not outcome.quarantined and outcome.error is None:
        try:
            follow_campaign_id = _ensure_follow_up(
                repo, engine, cipher, reply, message, now=now, base_url=base_url,
                settings=settings, actor_type=actor_type, actor_id=actor_id,
            )
        except Exception:
            _follow_up_skip(
                repo, reply, "creation_failed", actor_type=actor_type, actor_id=actor_id
            )
    repo.update(
        ReplyEvent, reply.id,
        processed_at=now, reply_matches_recipient=matched,
    )
    _audit(
        session, repo.tenant_id, "reply.processed", target_type="reply",
        target_id=str(reply.id),
        after={"reply_event_id": str(reply.id), "message_id": str(message.id),
               "intent": reply.intent, "reply_matches_recipient": matched,
               "quarantined": outcome.quarantined,
               "source_message_id": str(message.id),
               "follow_up_campaign_id": follow_campaign_id},
        actor_type=actor_type, actor_id=actor_id,
    )
    session.commit()
    session.refresh(message)
    return message


def handle_reply(
    repo, engine, cipher, *, payload: object, now: datetime, base_url: str, settings,
    actor_type: str = "worker", actor_id: str | None = None,
) -> dict[str, Any]:
    data = validate_reply_payload(payload)
    session = repo.session
    tenant = session.get(Tenant, repo.tenant_id)
    key = data["idempotency_key"]
    provider = data["provider_message_id"]
    from_hash = cipher.email_hash(data["from"])

    def replay(existing: ReplyEvent) -> dict[str, Any]:
        if (
            existing.provider_message_id != provider
            or existing.from_email_hash != from_hash
            or (
                data["message_ref"] is not None and existing.message_id is not None
                and str(existing.message_id) != data["message_ref"]
            )
        ):
            raise G5Error(409, "idempotency_conflict")
        existing_message = (
            repo.get(Message, existing.message_id) if existing.message_id is not None else None
        )
        if existing.processed_at is None and existing_message is not None:
            existing_message = _process_reply(
                repo, engine, cipher, existing, now=now, base_url=base_url,
                settings=settings, actor_type=actor_type, actor_id=actor_id,
            )
        _audit(
            session, repo.tenant_id, "reply.duplicate", target_type="reply",
            target_id=str(existing.id),
            after={"reply_event_id": str(existing.id), "idempotent": True,
                   "provider_message_id_present": True, "from_email_present": True},
            actor_type=actor_type, actor_id=actor_id,
        )
        session.commit()
        return _response(existing, existing_message, idempotent=True)

    existing_key = session.scalar(
        repo.select(ReplyEvent, ReplyEvent.idempotency_key == key).limit(1)
    )
    if existing_key is not None:
        return replay(existing_key)
    existing_provider = session.scalar(
        repo.select(ReplyEvent, ReplyEvent.provider_message_id == provider).limit(1)
    )
    if existing_provider is not None:
        return replay(existing_provider)

    message, matched_by, quarantine_reason = _match_message(repo, cipher, data)
    policy = (
        repo.get(CompliancePolicy, message.policy_id)
        if message is not None and message.policy_id is not None else None
    )
    classification: Classification = classify_reply(
        data["headers"], data["subject"], data["text"], truncated=data["truncated"],
        own_footer_lines=_own_footer_lines(policy, tenant),
    )
    reply_id = uuid.uuid4()
    evidence_ref = f"reply:{reply_id}"
    reply = ReplyEvent(
        id=reply_id, tenant_id=repo.tenant_id,
        message_id=message.id if message is not None else None,
        from_email_hash=from_hash, intent=classification.intent,
        body_enc=repo._encrypt(
            data["text"], table="reply_events", column="body_enc", row_id=reply_id
        ),
        from_email_enc=repo._encrypt(
            data["from"], table="reply_events", column="from_email_enc", row_id=reply_id
        ),
        subject_enc=repo._encrypt(
            data["subject"], table="reply_events", column="subject_enc", row_id=reply_id
        ),
        key_id=cipher.key_metadata(repo.tenant_id)[0],
        key_version=cipher.key_metadata(repo.tenant_id)[1],
        headers_json=dict(data["headers"]),
        classification_json=classification.as_dict(),
        evidence_ref=evidence_ref, provider_message_id=provider,
        idempotency_key=key, received_at=now,
        processed_at=now if message is None else None,
        reply_matches_recipient=None,
    )
    session.add(reply)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        existing = session.scalar(
            repo.select(ReplyEvent, ReplyEvent.idempotency_key == key).limit(1)
        ) or session.scalar(
            repo.select(ReplyEvent, ReplyEvent.provider_message_id == provider).limit(1)
        )
        if existing is None:
            raise G5Error(409, "idempotency_conflict") from None
        return replay(existing)
    _audit(
        session, repo.tenant_id, "reply.received", target_type="reply", target_id=str(reply_id),
        after={
            "reply_event_id": str(reply_id), "provider_message_id_present": True,
            "from_email_present": True, "header_names_present": sorted(data["headers"].keys()),
            "intent": classification.intent, "matched_rule": classification.matched_rule,
            "truncated": classification.truncated,
            "opt_out_text_in_auto_reply": classification.opt_out_text_in_auto_reply,
            "source_message_id": str(message.id) if message is not None else None,
        },
        actor_type=actor_type, actor_id=actor_id,
    )
    if message is None:
        _audit(
            session, repo.tenant_id, "reply.quarantined", target_type="reply",
            target_id=str(reply_id),
            after={"reply_event_id": str(reply_id), "reason_code": quarantine_reason or "unmatched",
                   "matched_by": matched_by, "intent": classification.intent,
                   "quarantined": True},
            actor_type=actor_type, actor_id=actor_id,
        )
        session.commit()
        return _response(reply, None, idempotent=False)
    _audit(
        session, repo.tenant_id, "reply.matched", target_type="reply", target_id=str(reply_id),
        after={"reply_event_id": str(reply_id), "message_id": str(message.id),
               "source_message_id": str(message.id), "matched_by": matched_by,
               "intent": classification.intent},
        actor_type=actor_type, actor_id=actor_id,
    )
    session.commit()
    processed_message = _process_reply(
        repo, engine, cipher, reply, now=now, base_url=base_url, settings=settings,
        actor_type=actor_type, actor_id=actor_id,
    )
    session.refresh(reply)
    return _response(reply, processed_message, idempotent=False)


def create_follow_up_for_reply(
    repo, engine, cipher, *, reply_id, now: datetime, base_url: str, settings,
    actor_type: str = "user", actor_id: str | None = None,
) -> dict[str, Any]:
    reply = repo.get(ReplyEvent, uuid.UUID(str(reply_id)))
    if reply is None:
        raise G5Error(404, "not_found")
    if reply.message_id is None:
        _follow_up_skip(repo, reply, "unmatched", actor_type=actor_type, actor_id=actor_id)
        repo.session.commit()
        return {"created": False, "reason_code": "unmatched"}
    message = repo.get(Message, reply.message_id)
    if message is None:
        raise G5Error(404, "not_found")
    if reply.reply_matches_recipient is not True or reply.intent != "positive":
        _follow_up_skip(
            repo, reply, "not_matched_positive", actor_type=actor_type, actor_id=actor_id
        )
        repo.session.commit()
        return {"created": False, "reason_code": "not_matched_positive"}
    session = repo.session
    existing_message = session.scalar(
        repo.select(Message, Message.follow_up_reply_event_id == reply.id).limit(1)
    )
    if existing_message is not None:
        return {"created": True, "message_id": str(existing_message.id), "idempotent": True}
    campaign_id = _ensure_follow_up(
        repo, engine, cipher, reply, message, now=now, base_url=base_url,
        settings=settings, actor_type=actor_type, actor_id=actor_id,
    )
    session.commit()
    if campaign_id is None:
        return {"created": False, "reason_code": "conditions_not_met"}
    follow_message = session.scalar(
        repo.select(Message, Message.follow_up_reply_event_id == reply.id).limit(1)
    )
    return {
        "created": True,
        "message_id": str(follow_message.id) if follow_message else None,
        "campaign_id": campaign_id,
    }


def edit_follow_up(
    repo, engine, cipher, *, message_id, subject, body, now: datetime,
    actor_id: str | None, base_url: str, settings,
) -> Message:
    mid = uuid.UUID(str(message_id))
    message = repo.get(Message, mid)
    if message is None or message.origin != "follow_up" or message.message_kind != "follow_up":
        raise G5Error(404, "not_found")
    if message.state not in ("draft", "held", "pending_review"):
        raise G5Error(409, "invalid_state")
    try:
        template = validate_template(
            {"subject": subject, "body": body}, link_mode="allowed"
        )
        clean = {"subject": template[0], "body": template[1]}
    except TemplateError as exc:
        raise G5Error(422, exc.code) from None
    session = repo.session
    tenant = session.get(Tenant, repo.tenant_id)
    policy = repo.get(CompliancePolicy, message.policy_id)
    contact = repo.get(Contact, message.contact_id)
    if tenant is None or policy is None or contact is None:
        raise G5Error(404, "not_found")
    loaded = loader_module.get_loaded_module(policy.module_id, version=policy.module_version)
    if loaded is None:
        raise G5Error(422, "module_unavailable")
    metadata = loaded.metadata
    try:
        validate_template(clean, link_mode="allowed")
        url = None
        if template_needs_unsubscribe_url(clean, metadata, "follow_up"):
            url = issue_unsubscribe_token(
                repo, cipher, policy=policy, contact=contact, message_id=message.id,
                metadata=metadata, message_kind="follow_up", now=now,
                settings=settings, base_url=base_url,
            )
        rendered = render_message(
            clean, tenant=tenant, policy=policy, contact=contact, cipher=cipher,
            metadata=metadata, message_kind="follow_up", unsubscribe_url=url,
        )
    except TemplateError as exc:
        raise G5Error(422, exc.code) from None
    if not rendered.within_bounds:
        raise G5Error(422, "template_limit_exceeded")
    repo.update(
        Message, message.id,
        subject_enc=repo._encrypt(
            rendered.subject, table="messages", column="subject_enc", row_id=message.id
        ),
        body_enc=repo._encrypt(
            rendered.letter_body, table="messages", column="body_enc", row_id=message.id
        ),
        draft_template_json=clean,
        unsubscribe_link_rendered=rendered.unsubscribe_link_rendered,
        state="draft", error=None, attempt_count=0, scheduled_at=now,
        approved_by=None, approved_at=None, lease_expires_at=None,
        idempotency_key=None, updated_at=now,
    )
    digest = hashlib.sha256(
        json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    _audit(
        session, repo.tenant_id, "follow_up.edited", target_type="message",
        target_id=str(message.id),
        after={"follow_up_message_id": str(message.id), "campaign_id": str(message.campaign_id),
               "reply_event_id": str(message.follow_up_reply_event_id),
               "config_hash": digest, "state": "draft"},
        actor_type="user", actor_id=actor_id,
    )
    session.commit()
    engine.guard_content(message.id)
    session.expire_all()
    refreshed = repo.get(Message, message.id)
    if refreshed is not None and refreshed.state in ("draft", "held", "pending_review"):
        engine.assess_message(message.id)
    session.expire_all()
    return repo.get(Message, message.id)
