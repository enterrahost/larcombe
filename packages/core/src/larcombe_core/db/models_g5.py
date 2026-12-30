"""SQLAlchemy models for the G5 worker tables (ADR 0007 §2)."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, UUID
from sqlalchemy.orm import Mapped, mapped_column

from larcombe_core.db.base import Base


class WorkerToken(Base):
    """Global identity table for Sender App bearer tokens (RLS-exempt)."""

    __tablename__ = "worker_tokens"
    __table_args__ = (
        CheckConstraint(
            "cardinality(scopes) > 0 AND scopes <@ "
            "ARRAY['outbox:read','delivery:write','replies:write']::text[]",
            name="scopes",
        ),
        CheckConstraint("rate_window_count >= 0", name="rate_window_count"),
        Index("ix_worker_tokens_tenant", "tenant_id"),
        Index("ix_worker_tokens_tenant_revoked", "tenant_id", "revoked_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    token_hash: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    token_hint: Mapped[str] = mapped_column(Text, nullable=False)
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_reason: Mapped[str | None] = mapped_column(Text)
    rotated_from: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    rate_window_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rate_window_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )


class WorkerIpAllowlist(Base):
    """Tenant-owned worker egress allowlist (RLS enabled and forced)."""

    __tablename__ = "worker_ip_allowlist"
    __table_args__ = (
        UniqueConstraint("tenant_id", "cidr", name="uq_worker_ip_allowlist_tenant_cidr"),
        Index("ix_worker_ip_allowlist_tenant", "tenant_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    cidr: Mapped[str] = mapped_column(CIDR, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
