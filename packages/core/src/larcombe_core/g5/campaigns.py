"""Campaign validation, lifecycle, materialization and operator approval (ADR 0007 §3–4)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import and_, select, update

from larcombe_core.audit import write_audit
from larcombe_core.compliance import loader as loader_module
from larcombe_core.db.models import (
    Campaign,
    CompliancePolicy,
    Contact,
    List,
    ListMembership,
    Message,
    Tenant,
)
from larcombe_core.g5.templates import (
    MAX_BODY,
    MAX_SUBJECT,
    TemplateError,
    link_mode_for,
    render_message,
    template_needs_unsubscribe_url,
    validate_template_for_module,
)
from larcombe_core.g6.dns_settings import dns_hold_for_tenant


class G5Error(Exception):
    def __init__(self, status_code: int, code: str, *, fields: list[str] | None = None) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.fields = fields


@dataclass(frozen=True)
class ApprovalResult:
    message_id: str
    approved: bool
    outcome: str
    state: str
    reason_code: str | None
    explanation: str | None = None
    source_ids: tuple[str, ...] = ()
    module_id: str | None = None
    module_version: str | None = None
    campaign_id: str | None = None


def campaign_kind(metadata: Any) -> str:
    return "consent_request" if "ledger.one_shot" in metadata.requires else "sequence"


def _uuid(value: object) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        raise G5Error(404, "not_found") from None


def _audit(
    repo, action: str, *, target_type: str, target_id: str, after: dict[str, Any],
    actor_id: str | None, actor_type: str = "user", ip: str | None = None,
    user_agent: str | None = None,
) -> None:
    write_audit(
        repo.session, tenant_id=repo.tenant_id, actor_type=actor_type, actor_id=actor_id,
        action=action, target_type=target_type, target_id=target_id, after=after,
        ip=ip, user_agent=user_agent,
    )


def _validated_name(name: object) -> str:
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 200:
        raise G5Error(422, "validation_failed", fields=["name"])
    return name.strip()


def _validate_binding(repo, *, list_id: object, loader=None):
    loader = loader or loader_module
    list_uuid = _uuid(list_id)
    list_row = repo.get(List, list_uuid)
    if list_row is None:
        raise G5Error(404, "not_found")
    if list_row.policy_id is None:
        raise G5Error(422, "list_policy_required")
    policy = repo.get(CompliancePolicy, list_row.policy_id)
    if policy is None:
        raise G5Error(422, "module_unavailable")
    if policy.disabled_at is not None:
        raise G5Error(409, "policy_disabled")
    loaded = loader.get_loaded_module(policy.module_id, version=policy.module_version)
    if loaded is None:
        raise G5Error(422, "module_unavailable")
    return list_row, policy, loaded.metadata


def validate_campaign_input(
    repo, *, name: object, list_id: object, template: object, loader=None
) -> tuple[str, List, CompliancePolicy, str, dict]:
    clean_name = _validated_name(name)
    list_row, policy, metadata = _validate_binding(repo, list_id=list_id, loader=loader)
    kind = campaign_kind(metadata)
    try:
        subject, body = validate_template_for_module(template, metadata, kind)
    except TemplateError as exc:
        code = exc.code
        fields = ["subject"] if code == "template_limit_exceeded" else ["subject", "body"]
        raise G5Error(422, code, fields=fields) from None
    return clean_name, list_row, policy, kind, {"subject": subject, "body": body}


def eligible_lists(repo, loader=None) -> list[dict[str, Any]]:
    loader = loader or loader_module
    rows = repo.all(List, List.policy_id.is_not(None))
    result: list[dict[str, Any]] = []
    for list_row in rows:
        policy = repo.get(CompliancePolicy, list_row.policy_id)
        if policy is None or policy.disabled_at is not None:
            continue
        loaded = loader.get_loaded_module(policy.module_id, version=policy.module_version)
        if loaded is None:
            continue
        result.append(
            {
                "id": str(list_row.id),
                "name": list_row.name,
                "policy_id": str(policy.id),
                "policy_name": policy.name,
                "module_id": policy.module_id,
                "module_version": policy.module_version,
                "message_kind": campaign_kind(loaded.metadata),
            }
        )
    return result


def create_campaign(
    repo, *, name, list_id, template, now: datetime, actor_id: str | None,
    loader=None, ip=None, user_agent=None,
) -> Campaign:
    clean_name, list_row, policy, kind, clean_template = validate_campaign_input(
        repo, name=name, list_id=list_id, template=template, loader=loader
    )
    campaign = repo.add(
        Campaign(
            tenant_id=repo.tenant_id, list_id=list_row.id, policy_id=policy.id,
            name=clean_name, template_json=clean_template, message_kind=kind,
            status="draft",
        )
    )
    _audit(
        repo, "campaign.created", target_type="campaign", target_id=str(campaign.id),
        after={
            "campaign_id": str(campaign.id), "list_id": str(list_row.id),
            "policy_id": str(policy.id), "message_kind": kind,
        },
        actor_id=actor_id, ip=ip, user_agent=user_agent,
    )
    repo.session.commit()
    repo.session.refresh(campaign)
    return campaign


def update_campaign(
    repo, campaign: Campaign, *, name, list_id, template, now: datetime,
    actor_id: str | None, loader=None, ip=None, user_agent=None,
) -> Campaign:
    if campaign.status != "draft":
        raise G5Error(409, "invalid_state")
    clean_name, list_row, policy, kind, clean_template = validate_campaign_input(
        repo, name=name, list_id=list_id, template=template, loader=loader
    )
    campaign.name = clean_name
    campaign.list_id = list_row.id
    campaign.policy_id = policy.id
    campaign.message_kind = kind
    campaign.template_json = clean_template
    campaign.updated_at = now
    _audit(
        repo, "campaign.updated", target_type="campaign", target_id=str(campaign.id),
        after={
            "campaign_id": str(campaign.id), "list_id": str(list_row.id),
            "policy_id": str(policy.id), "message_kind": kind,
        },
        actor_id=actor_id, ip=ip, user_agent=user_agent,
    )
    repo.session.commit()
    repo.session.refresh(campaign)
    return campaign


def activate_campaign(
    repo, cipher, *, tenant: Tenant, campaign: Campaign, now: datetime,
    actor_id: str | None, loader=None, ip=None, user_agent=None,
    public_base_url: str | None = None, settings=None,
) -> dict[str, int]:
    # Serialize activation on the campaign row and re-read its fresh status so
    # two concurrent activations cannot both materialize messages.
    locked = repo.session.scalar(
        select(Campaign)
        .where(Campaign.tenant_id == repo.tenant_id, Campaign.id == campaign.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if locked is None:
        raise G5Error(404, "not_found")
    campaign = locked
    if campaign.origin == "follow_up":
        raise G5Error(409, "invalid_state")
    if campaign.status != "draft":
        raise G5Error(409, "invalid_state")
    list_row, policy, metadata = _validate_binding(
        repo, list_id=campaign.list_id, loader=loader
    )
    if policy.id != campaign.policy_id:
        raise G5Error(422, "policy_mismatch")
    if campaign_kind(metadata) != campaign.message_kind:
        raise G5Error(422, "message_kind_mismatch")
    try:
        validate_template_for_module(
            campaign.template_json, metadata, campaign.message_kind
        )
    except TemplateError as exc:
        raise G5Error(422, exc.code) from None
    contacts = repo.session.scalars(
        select(Contact)
        .join(
            ListMembership,
            and_(
                ListMembership.tenant_id == Contact.tenant_id,
                ListMembership.contact_id == Contact.id,
            ),
        )
        .where(
            ListMembership.tenant_id == repo.tenant_id,
            ListMembership.list_id == list_row.id,
            Contact.tenant_id == repo.tenant_id,
        )
        .order_by(Contact.created_at, Contact.id)
    ).all()
    existing = set(
        repo.session.scalars(
            select(Message.contact_id).where(
                Message.tenant_id == repo.tenant_id,
                Message.campaign_id == campaign.id,
            )
        ).all()
    )
    created = held = 0
    sending_domain = tenant.sending_domains[0] if tenant.sending_domains else None
    for contact in contacts:
        if contact.id in existing:
            continue
        message_id = uuid.uuid4()
        url = None
        if template_needs_unsubscribe_url(
            campaign.template_json, metadata, campaign.message_kind
        ):
            from larcombe_core.g6.unsubscribe import issue_unsubscribe_token

            url = issue_unsubscribe_token(
                repo, cipher, policy=policy, contact=contact, message_id=message_id,
                metadata=metadata, message_kind=campaign.message_kind, now=now,
                settings=settings, base_url=public_base_url or "https://localhost",
            )
        rendered = render_message(
            campaign.template_json, tenant=tenant, policy=policy, contact=contact,
            cipher=cipher, metadata=metadata, message_kind=campaign.message_kind,
            unsubscribe_url=url,
        )
        subject_txt = rendered.subject
        body_txt = rendered.letter_body
        state = "draft" if rendered.within_bounds else "held"
        error = None if rendered.within_bounds else "render_limit_exceeded"
        message = Message(
            id=message_id, tenant_id=repo.tenant_id, campaign_id=campaign.id,
            contact_id=contact.id, policy_id=policy.id, message_kind=campaign.message_kind,
            state=state,
            subject_enc=repo._encrypt(
                subject_txt, table="messages", column="subject_enc", row_id=message_id
            ),
            body_enc=repo._encrypt(
                body_txt, table="messages", column="body_enc", row_id=message_id
            ),
            key_id=cipher.key_metadata(tenant.id)[0],
            key_version=cipher.key_metadata(tenant.id)[1],
            sending_domain=sending_domain, scheduled_at=now,
            attempt_count=0, approved_by=None, approved_at=None, error=error,
            origin="campaign",
            unsubscribe_link_rendered=rendered.unsubscribe_link_rendered,
        )
        repo.add(message)
        created += 1
        if state == "held":
            held += 1
            _audit(
                repo, "message.held", target_type="message", target_id=str(message_id),
                after={
                    "message_id": str(message_id), "campaign_id": str(campaign.id),
                    "policy_id": str(policy.id), "error_code": "render_limit_exceeded",
                    "state": "held",
                },
                actor_id=actor_id, ip=ip, user_agent=user_agent,
            )
    campaign.status = "active"
    campaign.updated_at = now
    _audit(
        repo, "campaign.activated", target_type="campaign", target_id=str(campaign.id),
        after={
            "campaign_id": str(campaign.id), "list_id": str(list_row.id),
            "policy_id": str(policy.id), "message_kind": campaign.message_kind,
            "count": created, "held_count": held,
        },
        actor_id=actor_id, ip=ip, user_agent=user_agent,
    )
    repo.session.commit()
    repo.session.refresh(campaign)
    return {"materialized": created, "held": held}


def _decrypt_message(cipher, message: Message) -> tuple[str, str]:
    subject = ""
    body = ""
    if message.subject_enc is not None:
        subject = cipher.decrypt(
            message.subject_enc, tenant_id=message.tenant_id, table="messages",
            column="subject_enc", row_id=message.id,
        )
    if message.body_enc is not None:
        body = cipher.decrypt(
            message.body_enc, tenant_id=message.tenant_id, table="messages",
            column="body_enc", row_id=message.id,
        )
    return subject, body


def _set_hold(
    repo, message: Message, code: str, now: datetime, *, actor_id: str | None,
    ip=None, user_agent=None,
) -> None:
    repo.update(
        Message, message.id, state="held", error=code, updated_at=now,
        lease_expires_at=None,
    )
    _audit(
        repo, "message.held", target_type="message", target_id=str(message.id),
        after={
            "message_id": str(message.id), "campaign_id": str(message.campaign_id),
            "policy_id": str(message.policy_id), "error_code": code, "state": "held",
        },
        actor_id=actor_id, ip=ip, user_agent=user_agent,
    )
    repo.session.commit()


def _refusal_audit(
    repo, message: Message, *, outcome: ApprovalResult, code: str,
    module_id: str | None, module_version: str | None, actor_id: str | None,
    ip=None, user_agent=None,
) -> None:
    _audit(
        repo, "message.approval_refused", target_type="message", target_id=str(message.id),
        after={
            "message_id": str(message.id), "campaign_id": str(message.campaign_id),
            "policy_id": str(message.policy_id), "module_id": module_id,
            "module_version": module_version, "decision": code,
            "reason_code": outcome.reason_code, "source_ids": list(outcome.source_ids),
            "state": outcome.state,
        },
        actor_id=actor_id, ip=ip, user_agent=user_agent,
    )


def approve_message(
    repo, engine, cipher, *, message_id: object, actor_id: str, now: datetime,
    ip=None, user_agent=None,
) -> ApprovalResult:
    mid = _uuid(message_id)
    message = repo.get(Message, mid)
    if message is None:
        raise G5Error(404, "not_found")
    campaign = repo.get(Campaign, message.campaign_id)
    if campaign is None:
        raise G5Error(404, "not_found")
    policy = repo.get(CompliancePolicy, message.policy_id)
    module_id = policy.module_id if policy is not None else None
    module_version = policy.module_version if policy is not None else None
    if message.state == "approved":
        return ApprovalResult(
            str(mid), True, "already_approved", "approved", None,
            module_id=module_id, module_version=module_version,
            campaign_id=str(campaign.id),
        )
    if message.state in ("dispatched", "sent", "possibly_sent", "failed", "replied"):
        result = ApprovalResult(
            str(mid), False, "refused", message.state, "invalid_state",
            module_id=module_id, module_version=module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result, code="held", module_id=module_id,
            module_version=module_version, actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    if campaign.status != "active":
        result = ApprovalResult(
            str(mid), False, "refused", message.state, "invalid_state",
            module_id=module_id, module_version=module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result, code="held", module_id=module_id,
            module_version=module_version, actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    member = repo.session.scalar(
        select(ListMembership.list_id).where(
            ListMembership.tenant_id == repo.tenant_id,
            ListMembership.list_id == campaign.list_id,
            ListMembership.contact_id == message.contact_id,
        )
    )
    if member is None:
        _set_hold(
            repo, message, "list_membership_removed", now, actor_id=actor_id,
            ip=ip, user_agent=user_agent,
        )
        result = ApprovalResult(
            str(mid), False, "refused", "held", "list_membership_removed",
            module_id=module_id, module_version=module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result, code="held", module_id=module_id,
            module_version=module_version, actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    try:
        subject, body = _decrypt_message(cipher, message)
    except Exception:
        subject, body = "", ""
    if not (1 <= len(subject) <= MAX_SUBJECT) or not body or len(body) > MAX_BODY:
        _set_hold(
            repo, message, "render_limit_exceeded", now, actor_id=actor_id,
            ip=ip, user_agent=user_agent,
        )
        result = ApprovalResult(
            str(mid), False, "refused", "held", "render_limit_exceeded",
            module_id=module_id, module_version=module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result, code="held", module_id=module_id,
            module_version=module_version, actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    loaded = None
    if policy is not None:
        loaded = loader_module.get_loaded_module(
            policy.module_id, version=policy.module_version
        )
    if (
        loaded is not None
        and link_mode_for(loaded.metadata, message.message_kind)[0] == "required"
        and message.unsubscribe_link_rendered is False
    ):
        _set_hold(
            repo, message, "missing_unsubscribe_url", now, actor_id=actor_id,
            ip=ip, user_agent=user_agent,
        )
        result = ApprovalResult(
            str(mid), False, "refused", "held", "missing_unsubscribe_url",
            module_id=module_id, module_version=module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result, code="held",
            module_id=module_id, module_version=module_version,
            actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    dns_tenant = repo.session.get(Tenant, repo.tenant_id)
    if dns_tenant is not None and dns_tenant.status == "active":
        dns_code = dns_hold_for_tenant(repo, dns_tenant)
        if dns_code is not None:
            _set_hold(
                repo, message, dns_code, now, actor_id=actor_id,
                ip=ip, user_agent=user_agent,
            )
            result = ApprovalResult(
                str(mid), False, "refused", "held", dns_code,
                module_id=module_id, module_version=module_version,
                campaign_id=str(campaign.id),
            )
            _refusal_audit(
                repo, message, outcome=result, code="held",
                module_id=module_id, module_version=module_version,
                actor_id=actor_id, ip=ip, user_agent=user_agent,
            )
            repo.session.commit()
            return result
    if message.state in ("held", "pending_review"):
        # Explicit operator retry: re-evaluate from draft so a G4 hold can clear.
        repo.update(Message, message.id, state="draft", updated_at=now)
        repo.session.commit()
        message = repo.get(Message, mid)
        assert message is not None

    guard = engine.guard_content(message.id)
    message = repo.get(Message, mid)
    assert message is not None
    if not guard.ok or guard.state == "held":
        reason = guard.reasons[0] if guard.reasons else "content_guard_failed"
        result = ApprovalResult(
            str(mid), False, "held", message.state, reason,
            explanation=guard.explanation, source_ids=guard.source_ids,
            module_id=guard.module_id or module_id,
            module_version=guard.module_version or module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result, code="held",
            module_id=result.module_id, module_version=result.module_version,
            actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    outcome = engine.assess_message(message.id)
    message = repo.get(Message, mid)
    assert message is not None
    if not (outcome.allowed and outcome.state not in ("held", "pending_review")):
        result = ApprovalResult(
            str(mid), False, "held" if outcome.state == "held" else "refused",
            outcome.state, outcome.reason_code, explanation=outcome.explanation,
            source_ids=outcome.source_ids, module_id=outcome.module_id or module_id,
            module_version=outcome.module_version or module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result,
            code="held" if outcome.state in ("held", "pending_review") else "denied",
            module_id=result.module_id, module_version=result.module_version,
            actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    actor_uuid = uuid.UUID(str(actor_id)) if actor_id else None
    rowcount = repo.session.execute(
        update(Message)
        .where(
            Message.tenant_id == repo.tenant_id,
            Message.id == mid,
            Message.state == "draft",
        )
        .values(
            state="approved", approved_by=actor_uuid, approved_at=now, scheduled_at=now,
            attempt_count=0, error=None, updated_at=now,
        )
    ).rowcount
    if rowcount != 1:
        repo.session.rollback()
        result = ApprovalResult(
            str(mid), False, "refused", "held", "invalid_state",
            module_id=outcome.module_id or module_id,
            module_version=outcome.module_version or module_version,
            campaign_id=str(campaign.id),
        )
        _refusal_audit(
            repo, message, outcome=result, code="held",
            module_id=result.module_id, module_version=result.module_version,
            actor_id=actor_id, ip=ip, user_agent=user_agent,
        )
        repo.session.commit()
        return result
    _audit(
        repo, "message.approved", target_type="message", target_id=str(mid),
        after={
            "message_id": str(mid), "campaign_id": str(campaign.id),
            "policy_id": str(message.policy_id),
            "module_id": outcome.module_id or module_id,
            "module_version": outcome.module_version or module_version,
            "decision": "allowed", "reason_code": outcome.reason_code,
            "source_ids": list(outcome.source_ids), "state": "approved",
            "attempt_count": 0,
        },
        actor_id=actor_id, ip=ip, user_agent=user_agent,
    )
    repo.session.commit()
    return ApprovalResult(
        str(mid), True, "approved", "approved", outcome.reason_code,
        explanation=outcome.explanation, source_ids=outcome.source_ids,
        module_id=outcome.module_id or module_id,
        module_version=outcome.module_version or module_version,
        campaign_id=str(campaign.id),
    )
