"""Invite token resolution and email masking for the enrolment page."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from larcombe_core.auth.security import hash_session_token
from larcombe_core.db.models import Membership, Tenant, User
from larcombe_core.db.models_auth import Invite


def resolve_invite(
    db: Session, *, session_secret: bytes, raw_token: str, now: datetime
) -> tuple[Invite, Tenant, User, Membership] | None:
    """Resolve a raw invite token to its active invite, tenant, user and membership."""
    token_hash = hash_session_token(session_secret, raw_token)
    invite = db.scalar(
        select(Invite).where(
            Invite.token_hash == token_hash,
            Invite.used_at.is_(None),
            Invite.revoked_at.is_(None),
            Invite.expires_at > now,
        )
    )
    if invite is None:
        return None
    tenant = db.get(Tenant, invite.tenant_id)
    user = db.scalar(select(User).where(User.email_hash == invite.email_hash))
    if tenant is None or user is None or tenant.status != "active" or user.status != "active":
        return None
    membership = db.scalar(
        select(Membership).where(
            Membership.tenant_id == invite.tenant_id,
            Membership.user_id == user.id,
            Membership.status == "active",
        )
    )
    if membership is None:
        return None
    return invite, tenant, user, membership


def resolve_invite_by_id(
    db: Session, *, invite_id: UUID, now: datetime
) -> tuple[Invite, Tenant, User, Membership] | None:
    """Resolve an active invite by id (used when the token was already verified)."""
    invite = db.get(Invite, invite_id)
    if (
        invite is None
        or invite.used_at is not None
        or invite.revoked_at is not None
        or invite.expires_at <= now
    ):
        return None
    tenant = db.get(Tenant, invite.tenant_id)
    user = db.scalar(select(User).where(User.email_hash == invite.email_hash))
    if tenant is None or user is None or tenant.status != "active" or user.status != "active":
        return None
    membership = db.scalar(
        select(Membership).where(
            Membership.tenant_id == invite.tenant_id,
            Membership.user_id == user.id,
            Membership.status == "active",
        )
    )
    if membership is None:
        return None
    return invite, tenant, user, membership
