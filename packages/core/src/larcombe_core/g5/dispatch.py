"""Reaper, pre-flight reassessment and the single atomic outbox lease (ADR 0007 §5)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, or_, select, text, update
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.compliance import loader as compliance_loader
from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.db.models import (
    Campaign,
    CompliancePolicy,
    Contact,
    ListMembership,
    Message,
    Tenant,
)
from larcombe_core.db.repository import tenant_repository
from larcombe_core.g5.pacing import dispatch_gate, get_pacing
from larcombe_core.g5.templates import link_mode_for
from larcombe_core.g6.dns_settings import dns_hold_for_tenant

PREFLIGHT_MAX_CANDIDATES = 5


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _lock(repo) -> None:
    repo.session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"larcombe:dispatch:{repo.tenant_id}"},
    )


def _audit_worker(
    repo, action: str, message: Message, *, actor_type: str, actor_id: str | None,
    after: dict,
) -> None:
    write_audit(
        repo.session, tenant_id=repo.tenant_id, actor_type=actor_type, actor_id=actor_id,
        action=action, target_type="message", target_id=str(message.id), after=after,
    )


def _hold_approved_message(
    repo, message: Message, code: str, now: datetime, *, actor_type: str,
    actor_id: str | None, worker_token_id: str | None = None,
) -> bool:
    """Conditionally hold a still-approved message; never overwrite a newer state."""
    mid = str(message.id)
    campaign_id = str(message.campaign_id)
    policy_id = str(message.policy_id)
    result = repo.session.execute(
        update(Message)
        .where(
            Message.tenant_id == repo.tenant_id,
            Message.id == message.id,
            Message.state == "approved",
        )
        .values(state="held", error=code, updated_at=now)
    )
    if result.rowcount != 1:
        repo.session.rollback()
        return False
    _audit_worker(
        repo, "message.held", message, actor_type=actor_type, actor_id=actor_id,
        after={
            "message_id": mid, "campaign_id": campaign_id, "policy_id": policy_id,
            "state": "held", "error_code": code,
            "worker_token_id": worker_token_id,
        },
    )
    repo.session.commit()
    return True


def _g6_hold_code(repo, message: Message) -> str | None:
    """Link-required and DNS hold checks for a message about to be sent."""
    policy = repo.get(CompliancePolicy, message.policy_id)
    if policy is not None:
        loaded = compliance_loader.get_loaded_module(
            policy.module_id, version=policy.module_version
        )
        if (
            loaded is not None
            and link_mode_for(loaded.metadata, message.message_kind)[0] == "required"
            and message.unsubscribe_link_rendered is False
        ):
            return "missing_unsubscribe_url"
    tenant = repo.session.get(Tenant, repo.tenant_id)
    if tenant is not None and tenant.status == "active":
        return dns_hold_for_tenant(repo, tenant)
    return None


def reap_expired_leases(repo, engine, now: datetime, *, limit: int = 100) -> int:
    """Move dispatched messages whose lease expired to possibly_sent, then engine event."""
    rows = repo.session.scalars(
        select(Message)
        .where(
            Message.tenant_id == repo.tenant_id,
            Message.state == "dispatched",
            Message.lease_expires_at.is_not(None),
            Message.lease_expires_at <= now,
        )
        .order_by(Message.lease_expires_at.asc(), Message.id.asc())
        .limit(limit)
    ).all()
    reaped = 0
    for message in list(rows):
        mid = message.id
        lease = _iso(message.lease_expires_at) if message.lease_expires_at else None
        result = repo.session.execute(
            update(Message)
            .where(
                Message.tenant_id == repo.tenant_id,
                Message.id == mid,
                Message.state == "dispatched",
                Message.lease_expires_at.is_not(None),
                Message.lease_expires_at <= now,
            )
            .values(state="possibly_sent", error="lease_expired", updated_at=now)
        )
        if result.rowcount != 1:
            repo.session.rollback()
            continue
        _audit_worker(
            repo, "message.possibly_sent", message, actor_type="system", actor_id=None,
            after={
                "message_id": str(mid), "campaign_id": str(message.campaign_id),
                "policy_id": str(message.policy_id), "attempt_count": message.attempt_count,
                "state": "possibly_sent", "reason_code": "lease_expired",
                "error_code": "lease_expired", "lease_expires_at": lease,
            },
        )
        repo.session.commit()
        reaped += 1
        engine.handle_event(
            "message_sent", message_id=mid, delivery_outcome="possibly_sent",
            actor_type="system", actor_id=None,
        )
    return reaped


def preflight_approved(repo, engine, now: datetime, *, batch: int = 20) -> int:
    """Re-run guard+assess on due approved messages; never approves or leases."""
    rows = repo.session.scalars(
        select(Message)
        .join(
            Campaign,
            and_(Campaign.tenant_id == Message.tenant_id, Campaign.id == Message.campaign_id),
        )
        .where(
            Message.tenant_id == repo.tenant_id,
            Message.state == "approved",
            Campaign.status == "active",
            or_(Message.scheduled_at.is_(None), Message.scheduled_at <= now),
        )
        .order_by(Message.scheduled_at.asc().nullsfirst(), Message.id.asc())
        .limit(batch)
    ).all()
    processed = 0
    for message in list(rows):
        mid = message.id
        campaign = repo.get(Campaign, message.campaign_id)
        if campaign is None or campaign.status != "active":
            continue
        member = repo.session.scalar(
            select(ListMembership.list_id).where(
                ListMembership.tenant_id == repo.tenant_id,
                ListMembership.list_id == campaign.list_id,
                ListMembership.contact_id == message.contact_id,
            )
        )
        if member is None:
            _hold_approved_message(
                repo, message, "list_membership_removed", now,
                actor_type="system", actor_id=None,
            )
            processed += 1
            continue
        code = _g6_hold_code(repo, message)
        if code is not None:
            _hold_approved_message(
                repo, message, code, now, actor_type="system", actor_id=None,
            )
            processed += 1
            continue
        engine.guard_content(mid)
        repo.session.refresh(message)
        if message.state != "approved":
            processed += 1
            continue
        engine.assess_message(mid)
        processed += 1
    return processed


def lease_next(
    repo, engine, cipher, *, token_id: str | None, now: datetime, settings,
    actor_id: str | None = None,
) -> tuple[dict | None, int | None]:
    """Lease at most one approved due message; return (payload, retry_after)."""
    reap_expired_leases(repo, engine, now)
    pacing = get_pacing(repo, settings)
    gate = dispatch_gate(repo, now, pacing)
    if not gate.allowed:
        return None, gate.retry_after
    tried: list[uuid.UUID] = []
    for _ in range(PREFLIGHT_MAX_CANDIDATES):
        statement = (
            select(Message)
            .join(
                Campaign,
                and_(
                    Campaign.tenant_id == Message.tenant_id,
                    Campaign.id == Message.campaign_id,
                ),
            )
            .where(
                Message.tenant_id == repo.tenant_id,
                Message.state == "approved",
                Campaign.status == "active",
                or_(Message.scheduled_at.is_(None), Message.scheduled_at <= now),
                Message.subject_enc.is_not(None),
                Message.body_enc.is_not(None),
            )
            .order_by(Message.scheduled_at.asc().nullsfirst(), Message.id.asc())
            .limit(1)
        )
        if tried:
            statement = statement.where(Message.id.not_in(tried))
        candidate = repo.session.scalar(statement)
        if candidate is None:
            return None, None
        mid = candidate.id
        tried.append(mid)
        campaign = repo.get(Campaign, candidate.campaign_id)
        member = repo.session.scalar(
            select(ListMembership.list_id).where(
                ListMembership.tenant_id == repo.tenant_id,
                ListMembership.list_id == campaign.list_id,
                ListMembership.contact_id == candidate.contact_id,
            )
        )
        if member is None:
            _hold_approved_message(
                repo, candidate, "list_membership_removed", now,
                actor_type="worker", actor_id=actor_id, worker_token_id=token_id,
            )
            continue
        code = _g6_hold_code(repo, candidate)
        if code is not None:
            _hold_approved_message(
                repo, candidate, code, now,
                actor_type="worker", actor_id=actor_id, worker_token_id=token_id,
            )
            continue
        guard = engine.guard_content(mid)
        repo.session.refresh(candidate)
        if not guard.ok or candidate.state != "approved":
            continue
        assess = engine.assess_message(mid)
        repo.session.refresh(candidate)
        if not assess.allowed or candidate.state != "approved":
            continue
        # Lease transaction under the tenant dispatch advisory lock.
        _lock(repo)
        gate = dispatch_gate(repo, now, pacing)
        if not gate.allowed:
            repo.session.rollback()
            return None, gate.retry_after
        fresh = repo.get(Message, mid)
        if fresh is None or fresh.state != "approved":
            repo.session.rollback()
            continue
        campaign = repo.get(Campaign, fresh.campaign_id)
        if campaign is None or campaign.status != "active":
            repo.session.rollback()
            continue
        member = repo.session.scalar(
            select(ListMembership.list_id).where(
                ListMembership.tenant_id == repo.tenant_id,
                ListMembership.list_id == campaign.list_id,
                ListMembership.contact_id == fresh.contact_id,
            )
        )
        if member is None:
            repo.session.rollback()
            continue
        code = _g6_hold_code(repo, fresh)
        if code is not None:
            repo.session.rollback()
            reloaded = repo.get(Message, mid)
            if reloaded is not None:
                _hold_approved_message(
                    repo, reloaded, code, now,
                    actor_type="worker", actor_id=actor_id, worker_token_id=token_id,
                )
            continue
        contact = repo.get(Contact, fresh.contact_id)
        if contact is None:
            repo.session.rollback()
            continue
        try:
            to_email = cipher.decrypt(
                contact.email_enc, tenant_id=repo.tenant_id, table="contacts",
                column="email_enc", row_id=contact.id,
            )
            subject = cipher.decrypt(
                fresh.subject_enc, tenant_id=repo.tenant_id, table="messages",
                column="subject_enc", row_id=fresh.id,
            )
            body = cipher.decrypt(
                fresh.body_enc, tenant_id=repo.tenant_id, table="messages",
                column="body_enc", row_id=fresh.id,
            )
        except Exception:
            repo.session.rollback()
            reloaded = repo.get(Message, mid)
            if reloaded is not None:
                _hold_approved_message(
                    repo, reloaded, "render_failed", now,
                    actor_type="worker", actor_id=actor_id, worker_token_id=token_id,
                )
            continue
        lease_key = f"lease:{uuid.uuid4()}"
        lease_expires = now + timedelta(seconds=settings.lease_seconds)
        next_slot = now + timedelta(seconds=pacing.spacing_seconds)
        leased = repo.session.execute(
            update(Message)
            .where(
                Message.tenant_id == repo.tenant_id,
                Message.id == mid,
                Message.state == "approved",
            )
            .values(
                state="dispatched", dispatched_at=now, lease_expires_at=lease_expires,
                attempt_count=Message.attempt_count + 1,
                idempotency_key=lease_key, next_available_at=next_slot,
                error=None, updated_at=now,
            )
            .returning(Message)
        ).scalar_one_or_none()
        if leased is None:
            repo.session.rollback()
            continue
        _audit_worker(
            repo, "message.dispatched", leased, actor_type="worker", actor_id=actor_id,
            after={
                "message_id": str(mid), "campaign_id": str(leased.campaign_id),
                "policy_id": str(leased.policy_id), "state": "dispatched",
                "attempt_count": leased.attempt_count,
                "lease_expires_at": _iso(lease_expires),
                "next_available_at": _iso(next_slot),
                "idempotency_key": lease_key, "worker_token_id": token_id,
            },
        )
        repo.session.commit()
        return {
            "id": str(mid),
            "to": to_email,
            "subject": subject,
            "body": body,
            "letter_body": body,
            "headers": {"X-Msg-Ref": str(mid)},
            "next_available_at": _iso(next_slot),
            "attempt": leased.attempt_count,
            "idempotency_key": lease_key,
            "lease_expires_at": _iso(lease_expires),
        }, None
    return None, None


def dispatch_once(engine, settings, cipher, now: datetime) -> dict[str, int]:
    """One dispatcher pass over all tenants: reap leases then preflight due approved."""
    counts = {"reaped": 0, "preflighted": 0, "tenants": 0}
    with Session(engine) as listing:
        tenant_rows = listing.execute(select(Tenant.id, Tenant.status)).all()
    for tenant_id, status in tenant_rows:
        with Session(engine) as session:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            engine_obj = ComplianceEngine(repo, cipher)
            counts["tenants"] += 1
            counts["reaped"] += reap_expired_leases(repo, engine_obj, now)
            if status == "active":
                counts["preflighted"] += preflight_approved(
                    repo, engine_obj, now, batch=settings.preflight_batch
                )
    return counts
