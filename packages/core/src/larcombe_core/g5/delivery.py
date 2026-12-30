"""Delivery-report validation, sanitization, state machine and engine calls (ADR 0007 §6)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from larcombe_core.db.models import Campaign, DeliveryEvent, Message
from larcombe_core.g5.campaigns import G5Error
from larcombe_core.g5.pacing import retry_backoff_seconds

_EMAIL_RE = re.compile(r"[^\s\"'<>]+@[^\s\"'<>]+")
_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization|bearer)\b\s*[:=]\s*\S+"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_ERROR_CODE_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_ALLOWED_KEYS = {
    "message_id", "status", "definitive", "provider_message_id", "error_code", "error",
    "idempotency_key",
}


def sanitize_error(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise G5Error(422, "validation_failed")
    cleaned = _CONTROL_RE.sub(" ", value)
    cleaned = _SECRET_RE.sub("[redacted]", cleaned)
    cleaned = _EMAIL_RE.sub("[redacted]", cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:500] or None


def validate_delivery_payload(data: object) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise G5Error(422, "validation_failed")
    if set(data) - _ALLOWED_KEYS:
        raise G5Error(422, "validation_failed")
    if any(isinstance(value, (dict, list)) for value in data.values()):
        raise G5Error(422, "validation_failed")
    message_id = data.get("message_id")
    if not isinstance(message_id, str):
        raise G5Error(422, "validation_failed")
    try:
        import uuid

        uuid.UUID(message_id)
    except ValueError:
        raise G5Error(422, "validation_failed") from None
    status = data.get("status")
    if status not in ("sent", "failed"):
        raise G5Error(422, "validation_failed")
    definitive_raw = data.get("definitive")
    if definitive_raw is not None and not isinstance(definitive_raw, bool):
        raise G5Error(422, "validation_failed")
    if status == "sent":
        if definitive_raw is False:
            raise G5Error(422, "validation_failed")
        definitive = True
    else:
        definitive = bool(definitive_raw) if definitive_raw is not None else False
    provider = data.get("provider_message_id")
    if provider is not None:
        if not isinstance(provider, str) or len(provider) > 255 or _CONTROL_RE.search(provider):
            raise G5Error(422, "validation_failed")
        if any(ord(ch) < 32 for ch in provider):
            raise G5Error(422, "validation_failed")
    error_code = data.get("error_code")
    if error_code is not None:
        if not isinstance(error_code, str) or not _ERROR_CODE_RE.fullmatch(error_code):
            raise G5Error(422, "validation_failed")
    error = sanitize_error(data.get("error"))
    key = data.get("idempotency_key")
    if not isinstance(key, str) or not 1 <= len(key) <= 200:
        raise G5Error(422, "validation_failed")
    return {
        "message_id": message_id,
        "status": status,
        "definitive": definitive,
        "provider_message_id": provider,
        "error_code": error_code,
        "error": error,
        "idempotency_key": key,
    }


def _audit_delivery(
    repo, action: str, message: Message, *, actor_id: str | None, after: dict[str, Any]
) -> None:
    from larcombe_core.audit import write_audit

    write_audit(
        repo.session, tenant_id=repo.tenant_id, actor_type="worker", actor_id=actor_id,
        action=action, target_type="message", target_id=str(message.id), after=after,
    )


def _invoke_engine(engine, message: Message, event: str, *, actor_id: str | None) -> None:
    if event == "sent":
        engine.handle_event(
            "message_sent", message_id=message.id, delivery_outcome="provider_accepted",
            actor_type="worker", actor_id=actor_id,
        )
    elif event == "ambiguous":
        engine.handle_event(
            "message_sent", message_id=message.id, delivery_outcome="possibly_sent",
            actor_type="worker", actor_id=actor_id,
        )
    elif event == "failed":
        engine.handle_event(
            "delivery_failed", message_id=message.id, actor_type="worker", actor_id=actor_id
        )


def _response(message: Message, *, idempotent: bool) -> dict[str, Any]:
    return {
        "ok": True,
        "message_id": str(message.id),
        "state": message.state,
        "attempts": message.attempt_count,
        "idempotent": idempotent,
    }


def _replay(
    repo, engine, message: Message, existing: DeliveryEvent, normalized: dict[str, Any],
    *, actor_id: str | None,
) -> dict[str, Any]:
    same = (
        existing.message_id == message.id
        and existing.status == normalized["status"]
        and bool(existing.definitive) == normalized["definitive"]
        and existing.provider_message_id == normalized["provider_message_id"]
    )
    if not same:
        raise G5Error(409, "idempotency_conflict")
    # Heal a crash between the G5 commit and the engine call, without ever
    # affecting a newer retry lease.
    if existing.status == "sent":
        if message.state in ("sent", "possibly_sent", "replied"):
            _invoke_engine(engine, message, "sent", actor_id=actor_id)
    elif existing.definitive:
        if message.state in ("failed", "possibly_sent"):
            _invoke_engine(engine, message, "failed", actor_id=actor_id)
    elif message.state == "possibly_sent":
        _invoke_engine(engine, message, "ambiguous", actor_id=actor_id)
    repo.session.refresh(message)
    return _response(message, idempotent=True)


def handle_delivery(
    repo, engine, *, payload: object, settings, now: datetime, worker_token_id: str | None,
    actor_id: str | None = None,
) -> dict[str, Any]:
    data = validate_delivery_payload(payload)
    mid = data["message_id"]
    message = repo.get(Message, mid)
    if message is None:
        raise G5Error(404, "not_found")
    actor = actor_id or worker_token_id
    key = data["idempotency_key"]
    existing = repo.session.scalar(
        select(DeliveryEvent).where(
            DeliveryEvent.tenant_id == repo.tenant_id,
            DeliveryEvent.idempotency_key == key,
        )
    )
    if existing is not None:
        return _replay(repo, engine, message, existing, data, actor_id=actor)

    if message.idempotency_key != key:
        raise G5Error(409, "idempotency_key_mismatch")
    state = message.state
    if state not in ("dispatched", "possibly_sent"):
        raise G5Error(409, "invalid_state")
    status = data["status"]
    definitive = data["definitive"]
    error_text = data["error"] or data["error_code"]
    campaign = repo.get(Campaign, message.campaign_id)
    event = DeliveryEvent(
        tenant_id=repo.tenant_id,
        message_id=message.id,
        status=status,
        definitive=definitive if status == "failed" else True,
        provider_message_id=data["provider_message_id"],
        idempotency_key=key,
        raw_json={
            "status": status,
            "definitive": definitive,
            "error_code": data["error_code"],
            "error": data["error"],
        },
    )
    repo.session.add(event)
    try:
        repo.session.flush()
    except IntegrityError:
        repo.session.rollback()
        existing = repo.session.scalar(
            select(DeliveryEvent).where(
                DeliveryEvent.tenant_id == repo.tenant_id,
                DeliveryEvent.idempotency_key == key,
            )
        )
        if existing is None:
            raise G5Error(409, "idempotency_key_mismatch") from None
        message = repo.get(Message, mid)
        if message is None:
            raise G5Error(404, "not_found") from None
        return _replay(repo, engine, message, existing, data, actor_id=actor)

    engine_event = ""
    audit_action = ""
    audit_after: dict[str, Any] = {
        "message_id": str(message.id), "campaign_id": str(message.campaign_id),
        "policy_id": str(message.policy_id), "attempt_count": message.attempt_count,
        "idempotency_key": key, "worker_token_id": actor,
    }
    if status == "sent":
        repo.update(
            Message, message.id, state="sent", sent_at=now, error=None,
            lease_expires_at=None, updated_at=now,
            provider_message_id=data["provider_message_id"],
        )
        engine_event = "sent"
        audit_action = "message.sent"
        audit_after.update({"state": "sent", "decision": "allowed"})
    elif not definitive:
        repo.update(
            Message, message.id, state="possibly_sent", sent_at=None,
            error=error_text or "ambiguous_delivery", lease_expires_at=None, updated_at=now,
        )
        engine_event = "ambiguous"
        audit_action = "message.possibly_sent"
        audit_after.update(
            {"state": "possibly_sent", "reason_code": "ambiguous_delivery",
             "error_code": data["error_code"] or "ambiguous_delivery", "definitive": False}
        )
    elif state == "possibly_sent":
        repo.update(
            Message, message.id, state="possibly_sent",
            error=error_text or "delivery_definitive_failure", updated_at=now,
        )
        engine_event = "failed"
        audit_action = "message.possibly_sent"
        audit_after.update(
            {"state": "possibly_sent", "reason_code": "late_definitive_failure",
             "error_code": data["error_code"] or "definitive_failure", "definitive": True}
        )
    else:
        max_attempts = settings.delivery_max_attempts
        if message.attempt_count < max_attempts and campaign is not None and (
            campaign.status == "active"
        ):
            delay = retry_backoff_seconds(settings.retry_backoff_seconds, message.attempt_count)
            next_time = now + timedelta(seconds=delay)
            repo.update(
                Message, message.id, state="approved", scheduled_at=next_time,
                lease_expires_at=None, error=error_text or "definitive_failure",
                updated_at=now,
            )
            audit_action = "message.retry_scheduled"
            audit_after.update(
                {"state": "approved", "next_available_at": next_time.isoformat(),
                 "error_code": data["error_code"] or "definitive_failure",
                 "definitive": True}
            )
        else:
            repo.update(
                Message, message.id, state="failed", lease_expires_at=None,
                error=error_text or "definitive_failure", updated_at=now,
            )
            audit_action = "message.failed"
            audit_after.update(
                {"state": "failed", "error_code": data["error_code"] or "definitive_failure",
                 "definitive": True}
            )
        engine_event = "failed"
    _audit_delivery(repo, audit_action, message, actor_id=actor, after=audit_after)
    repo.session.commit()
    repo.session.refresh(message)
    response = _response(message, idempotent=False)
    _invoke_engine(engine, message, engine_event, actor_id=actor)
    return response
