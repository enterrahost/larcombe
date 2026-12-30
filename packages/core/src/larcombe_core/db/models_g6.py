"""SQLAlchemy models for G6 opaque unsubscribe tokens and public rate limits."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, Text, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from larcombe_core.db.base import Base


class UnsubscribeToken(Base):
    """Opaque server-recorded capability; only the SHA-256 token hash is stored."""

    __tablename__ = "unsubscribe_tokens"
    __table_args__ = (
        Index("ix_unsubscribe_tokens_tenant", "tenant_id"),
        Index("ix_unsubscribe_tokens_tenant_message", "tenant_id", "message_id"),
        Index("ix_unsubscribe_tokens_tenant_email", "tenant_id", "email_hash"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    recipient_key: Mapped[str] = mapped_column(Text, nullable=False)
    email_hash: Mapped[str] = mapped_column(Text, nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    message_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    revoked_reason: Mapped[str | None] = mapped_column(Text)


class PublicRateLimit(Base):
    """Hashed-IP fixed-window bucket for public capability routes."""

    __tablename__ = "public_rate_limits"
    __table_args__ = (CheckConstraint("count >= 0", name="count"),)

    bucket: Mapped[str] = mapped_column(Text, primary_key=True)
    window_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
