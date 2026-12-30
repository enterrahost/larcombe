"""Audit log helper: append-only, tenant-scoped and PII-free by construction.

``write_audit`` inserts one row in the caller's open transaction so the
audited change and its audit row commit or roll back together. There is no
update or delete helper; the database trigger and grants reject both.
Snapshots are validated against a key allowlist and reject email-shaped
strings, so encrypted field plaintext and raw tokens cannot be written here.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from larcombe_core.db.models import AuditLog
from larcombe_core.db.tenant import TENANT_INFO_KEY, bind_tenant

ACTOR_TYPES = ("user", "worker", "system", "anonymous")

# Ids, states, hashes and policy metadata only. Email, names, subjects, bodies,
# tokens and provider credentials are deliberately absent.
AUDIT_SNAPSHOT_KEYS = frozenset(
    {
        "action",
        "accepted_count",
        "actor_id",
        "actor_type",
        "after_state",
        "attempt_count",
        "before_state",
        "campaign_id",
        "channel",
        "company_key",
        "context",
        "config_hash",
        "contact_id",
        "count",
        "country",
        "canonical_company_key",
        "deactivated",
        "decision",
        "deleted",
        "domain",
        "duplicate_count",
        "effect_count",
        "effect_types",
        "email_hash",
        "enrolment_pending",
        "error_code",
        "event_type",
        "evidence_ref",
        "factor",
        "file_size",
        "granted_at",
        "guard_ok",
        "guard_reason_codes",
        "hold_id",
        "id",
        "invite_id",
        "ip_attempt_count",
        "key_id",
        "key_version",
        "locked_until",
        "list_id",
        "mark",
        "member_count",
        "message_id",
        "message_kind",
        "method",
        "module_contract_version",
        "module_id",
        "module_version",
        "one_shot_id",
        "outcome",
        "passkey_id",
        "path",
        "policy_id",
        "quarantined",
        "reason_code",
        "recipient_key",
        "recipient_scope",
        "reply_event_id",
        "rejected_count",
        "requested_policy_id",
        "role",
        "session_id",
        "sending_domain",
        "source_count",
        "state",
        "status",
        "strictness",
        "source_ids",
        "target_id",
        "target_type",
        "tenant_id",
        "total_rows",
        "definitive",
        "held_count",
        "idempotency_key",
        "lease_expires_at",
        "next_available_at",
        "note",
        "per_hour",
        "daily_cap",
        "cidr",
        "provider_message_id_present",
        "rotated_from",
        "scopes",
        "timezone",
        "token_hint",
        "worker_token_id",
        "accent_color",
        "already_unsubscribed",
        "display_name",
        "expiry_days",
        "follow_up_message_id",
        "from_email_present",
        "header_names_present",
        "idempotent",
        "intent",
        "intro_text",
        "logo_url",
        "matched_by",
        "matched_rule",
        "message_state",
        "mode",
        "opt_out_text_in_auto_reply",
        "reply_matches_recipient",
        "selector",
        "source",
        "source_message_id",
        "truncated",
        "follow_up_campaign_id",
        "follow_up_template_source",
        "origin",
        "placeholder",
        "source_campaign_id",
    }
)


def _validate_snapshot(snapshot: dict[str, Any] | None, label: str) -> dict[str, Any] | None:
    """Validate an audit snapshot against the allowlist of safe fields."""
    if snapshot is None:
        return None
    if not isinstance(snapshot, dict):
        raise TypeError(f"{label} must be a dict")

    def check(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key not in AUDIT_SNAPSHOT_KEYS:
                    raise ValueError(f"{label} contains {key!r}, which is not audit-safe")
                check(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                check(item)
        elif isinstance(value, str):
            if "@" in value:
                raise ValueError(f"{label} must not contain an email address")
        elif value is not None and not isinstance(value, (bool, int, float)):
            raise TypeError(f"{label} contains a non-scalar value of type {type(value).__name__}")

    check(snapshot)
    return snapshot


def write_audit(
    session: Session,
    *,
    actor_type: str,
    action: str,
    tenant_id: UUID | str | None = None,
    actor_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    reason: str | None = None,
    request_id: str | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
) -> int:
    """Insert one audit row in the open transaction and return its id.

    A tenant row requires ``tenant_id``; its value must match the session's
    bound tenant (the session is bound when it had none). A global row
    (``tenant_id`` None) is allowed only for ``system`` or ``anonymous``
    actors and holds no attempted email, token or credential.
    """
    if actor_type not in ACTOR_TYPES:
        raise ValueError(f"unknown actor_type {actor_type!r}")
    if tenant_id is None:
        if actor_type not in ("system", "anonymous"):
            raise ValueError("a tenant-less audit row requires actor_type system or anonymous")
        canonical_tenant = None
    else:
        canonical_tenant = str(UUID(str(tenant_id)))
        bound = session.info.get(TENANT_INFO_KEY)
        if bound is None:
            bind_tenant(session, canonical_tenant)
        elif bound != canonical_tenant:
            raise ValueError("audit tenant_id does not match the session's bound tenant")

    before_checked = _validate_snapshot(before, "before")
    after_checked = _validate_snapshot(after, "after")

    if canonical_tenant is None:
        # A global row is inserted through the global INSERT policy and, by
        # design, is invisible to the SELECT policy. An ORM insert would add
        # RETURNING and fail the invisible-row check, so insert without it and
        # read the identity value from the session-local sequence.
        session.execute(
            text(
                "INSERT INTO audit_log (tenant_id, actor_type, actor_id, action, "
                "target_type, target_id, before_json, after_json, reason, request_id, ip, "
                "user_agent) VALUES (NULL, :actor_type, :actor_id, :action, :target_type, "
                ":target_id, CAST(:before_json AS jsonb), CAST(:after_json AS jsonb), "
                ":reason, :request_id, CAST(:ip AS inet), :user_agent)"
            ),
            {
                "actor_type": actor_type,
                "actor_id": actor_id,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "before_json": json.dumps(before_checked) if before_checked is not None else None,
                "after_json": json.dumps(after_checked) if after_checked is not None else None,
                "reason": reason,
                "request_id": request_id,
                "ip": ip,
                "user_agent": user_agent,
            },
        )
        return int(
            session.execute(
                text("SELECT currval(pg_get_serial_sequence('audit_log', 'id'))")
            ).scalar_one()
        )

    row = AuditLog(
        tenant_id=canonical_tenant,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        before_json=before_checked,
        after_json=after_checked,
        reason=reason,
        request_id=request_id,
        ip=ip,
        user_agent=user_agent,
    )
    session.add(row)
    session.flush()
    return int(row.id)
