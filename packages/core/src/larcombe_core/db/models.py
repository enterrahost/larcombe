"""SQLAlchemy models for the G1 core and compliance tables (ADR 0003 §5).

Identity tables (``tenants``, ``users``, ``memberships``) are global; every
other table here is tenant-owned, carries ``tenant_id`` and is protected by
forced row-level security in the migration. Auth tables (sessions, passkeys,
TOTP, recovery, invites, login attempts) and worker tables are deliberately
absent: they arrive in G2 and G5.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, BYTEA, INET, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from larcombe_core.db.base import Base


def _uuid_pk() -> Any:
    """Return a UUID primary key column with a database-side default."""
    return mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
        default=uuid.uuid4,
    )


def _tenant_id() -> Any:
    """Return the mandatory tenant foreign key column for tenant-owned rows."""
    return mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False)


def _created_at() -> Any:
    """Return a non-null UTC creation timestamp defaulting to now()."""
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))


def _updated_at() -> Any:
    """Return a non-null UTC update timestamp defaulting to now()."""
    return mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
        onupdate=func.now(),
    )


class Tenant(Base):
    """One sending legal entity. The tenant id is the legal-entity key."""

    __tablename__ = "tenants"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active','suspended','terminated')",
            name="status",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    slug: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    legal_name: Mapped[str] = mapped_column(Text, nullable=False)
    registration_number: Mapped[str | None] = mapped_column(Text)
    address: Mapped[str | None] = mapped_column(Text)
    sending_domains: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'::text[]")
    )
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'active'"))
    status_reason: Mapped[str | None] = mapped_column(Text)
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status_changed_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class User(Base):
    """Global identity; credentials arrive in G2 and are user-level."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("status IN ('active','disabled')", name="status"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    email_enc: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    email_hash: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'active'"))
    key_id: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class Membership(Base):
    """A user's role in one tenant; tenant_id is mandatory."""

    __tablename__ = "memberships"
    __table_args__ = (
        CheckConstraint("role IN ('owner','operator','viewer')", name="role"),
        CheckConstraint("status IN ('active','disabled')", name="status"),
        UniqueConstraint("tenant_id", "user_id"),
        UniqueConstraint("tenant_id", "id"),
        UniqueConstraint("tenant_id", "user_id", "id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    role: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'active'"))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class CompanyAlias(Base):
    """Operator-curated mapping of a domain to a canonical company key."""

    __tablename__ = "company_aliases"
    __table_args__ = (
        UniqueConstraint("tenant_id", "domain"),
        UniqueConstraint("tenant_id", "id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    domain: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_company_key: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _created_at()
    deactivated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CompliancePolicy(Base):
    """A pinned module id + version + config; rows are never deleted."""

    __tablename__ = "compliance_policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name"),
        UniqueConstraint("tenant_id", "id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    module_id: Mapped[str] = mapped_column(Text, nullable=False)
    module_version: Mapped[str] = mapped_column(Text, nullable=False)
    module_contract_version: Mapped[str | None] = mapped_column(Text)
    strictness: Mapped[int] = mapped_column(Integer, nullable=False)
    sticky_mark: Mapped[str | None] = mapped_column(Text)
    config_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class List(Base):
    """A tenant list; policy_id is NULL until a policy is attached in G3/G4."""

    __tablename__ = "lists"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id"),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
            ondelete="RESTRICT",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class Contact(Base):
    """A tenant contact with encrypted personal fields and a unified company key."""

    __tablename__ = "contacts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "email_hash"),
        UniqueConstraint("tenant_id", "id"),
        Index("ix_contacts_tenant_company_key", "tenant_id", "company_key"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    email_enc: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    email_hash: Mapped[str] = mapped_column(Text, nullable=False)
    first_name_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    last_name_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    company_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    company_key: Mapped[str] = mapped_column(Text, nullable=False)
    country: Mapped[str | None] = mapped_column(Text)
    key_id: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class ListMembership(Base):
    """List membership; deleting a list or contact cascades only to this table."""

    __tablename__ = "list_memberships"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "list_id"],
            ["lists.tenant_id", "lists.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "contact_id"],
            ["contacts.tenant_id", "contacts.id"],
            ondelete="CASCADE",
        ),
        Index("ix_list_memberships_tenant_contact", "tenant_id", "contact_id"),
    )

    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    list_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    contact_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)


class Campaign(Base):
    """A campaign binds a list, policy, template and message kind."""

    __tablename__ = "campaigns"
    __table_args__ = (
        CheckConstraint(
            "status IN ('draft','active','paused','archived')",
            name="status",
        ),
        CheckConstraint("origin IN ('standard','follow_up')", name="origin"),
        CheckConstraint(
            "follow_up_template_source IS NULL OR "
            "follow_up_template_source IN ('tenant','placeholder')",
            name="follow_up_template_source",
        ),
        UniqueConstraint("tenant_id", "id"),
        ForeignKeyConstraint(
            ["tenant_id", "list_id"],
            ["lists.tenant_id", "lists.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
        Index("ix_campaigns_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    list_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    policy_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    template_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    message_kind: Mapped[str] = mapped_column(Text, nullable=False)
    origin: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'standard'")
    )
    source_campaign_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    source_reply_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    follow_up_template_source: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'draft'"))
    paused_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    pause_reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class Message(Base):
    """A rendered message and its dispatch state machine."""

    __tablename__ = "messages"
    __table_args__ = (
        CheckConstraint(
            "state IN ('draft','approved','dispatched','sent','replied','failed',"
            "'possibly_sent','held','pending_review')",
            name="state",
        ),
        CheckConstraint("origin IN ('campaign','follow_up')", name="origin"),
        UniqueConstraint("tenant_id", "id"),
        UniqueConstraint("tenant_id", "idempotency_key"),
        ForeignKeyConstraint(
            ["tenant_id", "campaign_id"],
            ["campaigns.tenant_id", "campaigns.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "contact_id"],
            ["contacts.tenant_id", "contacts.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
        Index("ix_messages_tenant_state_next", "tenant_id", "state", "next_available_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    campaign_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    contact_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    policy_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    message_kind: Mapped[str] = mapped_column(Text, nullable=False)
    origin: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'campaign'")
    )
    follow_up_reply_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    draft_template_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    unsubscribe_link_rendered: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    state: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'draft'"))
    subject_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    body_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    key_id: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_available_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provider_message_id: Mapped[str | None] = mapped_column(Text)
    idempotency_key: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    sending_domain: Mapped[str | None] = mapped_column(Text)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class DeliveryEvent(Base):
    """Append-only delivery report from a worker."""

    __tablename__ = "delivery_events"
    __table_args__ = (
        CheckConstraint("status IN ('sent','failed')", name="status"),
        UniqueConstraint("tenant_id", "idempotency_key"),
        UniqueConstraint("tenant_id", "id"),
        ForeignKeyConstraint(
            ["tenant_id", "message_id"],
            ["messages.tenant_id", "messages.id"],
        ),
        Index("ix_delivery_events_tenant_message", "tenant_id", "message_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    message_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    definitive: Mapped[bool | None] = mapped_column(Boolean)
    provider_message_id: Mapped[str | None] = mapped_column(Text)
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)
    raw_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    created_at: Mapped[datetime] = _created_at()


class ReplyEvent(Base):
    """Append-only inbound reply; message_id NULL marks a quarantined reply."""

    __tablename__ = "reply_events"
    __table_args__ = (
        CheckConstraint(
            "intent IS NULL OR intent IN ('positive','negative','opt_out','auto_reply','unknown')",
            name="intent",
        ),
        UniqueConstraint("tenant_id", "id"),
        Index(
            "uq_reply_events_tenant_idempotency",
            "tenant_id",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
        Index("ix_reply_events_tenant_processed_at", "tenant_id", "processed_at"),
        Index(
            "uq_reply_events_tenant_provider_message",
            "tenant_id",
            "provider_message_id",
            unique=True,
            postgresql_where=text("provider_message_id IS NOT NULL"),
        ),
        ForeignKeyConstraint(
            ["tenant_id", "message_id"],
            ["messages.tenant_id", "messages.id"],
        ),
        Index("ix_reply_events_tenant_message", "tenant_id", "message_id"),
        Index("ix_reply_events_tenant_from_email_hash", "tenant_id", "from_email_hash"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    message_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    from_email_hash: Mapped[str | None] = mapped_column(Text)
    intent: Mapped[str | None] = mapped_column(Text)
    body_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    key_id: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    headers_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    evidence_ref: Mapped[str | None] = mapped_column(Text)
    from_email_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    subject_enc: Mapped[bytes | None] = mapped_column(BYTEA)
    classification_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    reply_matches_recipient: Mapped[bool | None] = mapped_column(Boolean)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provider_message_id: Mapped[str | None] = mapped_column(Text)
    idempotency_key: Mapped[str | None] = mapped_column(Text)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    created_at: Mapped[datetime] = _created_at()


class Setting(Base):
    """Per-tenant key/value settings."""

    __tablename__ = "settings"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), primary_key=True
    )
    key: Mapped[str] = mapped_column(Text, primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


class AuditLog(Base):
    """Append-only audit row; tenant_id NULL only for system/anonymous rows."""

    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint(
            "tenant_id IS NOT NULL OR actor_type IN ('system','anonymous')",
            name="tenant_or_global_actor",
        ),
        CheckConstraint(
            "actor_type IN ('user','worker','system','anonymous')",
            name="actor_type",
        ),
        Index("ix_audit_log_tenant_id_id", "tenant_id", "id"),
        Index("ix_audit_log_tenant_created_at", "tenant_id", "created_at"),
        Index(
            "ix_audit_log_global_created_at",
            "created_at",
            postgresql_where=text("tenant_id IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=True
    )
    actor_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    target_type: Mapped[str | None] = mapped_column(Text)
    target_id: Mapped[str | None] = mapped_column(Text)
    before_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    after_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    reason: Mapped[str | None] = mapped_column(Text)
    request_id: Mapped[str | None] = mapped_column(Text)
    ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(Text)
    prev_hash: Mapped[bytes | None] = mapped_column(BYTEA)
    hash: Mapped[bytes | None] = mapped_column(BYTEA)
    hash_key_version: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = _created_at()


class ComplianceEvent(Base):
    """Append-only record of compliance decisions and ledger transitions."""

    __tablename__ = "compliance_events"
    __table_args__ = (
        CheckConstraint(
            "decision IS NULL OR decision IN ('allowed','denied','held')",
            name="decision",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "message_id"],
            ["messages.tenant_id", "messages.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
        Index("ix_compliance_events_tenant_message", "tenant_id", "message_id"),
        Index("ix_compliance_events_tenant_created_at", "tenant_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    module_id: Mapped[str | None] = mapped_column(Text)
    module_version: Mapped[str | None] = mapped_column(Text)
    message_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    decision: Mapped[str | None] = mapped_column(Text)
    reason_code: Mapped[str | None] = mapped_column(Text)
    explanation: Mapped[str | None] = mapped_column(Text)
    source_ids: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'::text[]")
    )
    effects_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    actor_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[str | None] = mapped_column(Text)
    request_id: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _created_at()


class LedgerOneShot(Base):
    """Permanent one-approach claim per tenant and canonical recipient key."""

    __tablename__ = "ledger_one_shot"
    __table_args__ = (
        CheckConstraint("state IN ('claimed','consumed','released')", name="state"),
        CheckConstraint(
            "consumed_outcome IS NULL OR consumed_outcome IN ('provider_accepted','possibly_sent')",
            name="consumed_outcome",
        ),
        CheckConstraint(
            "(state = 'claimed' AND consumed_at IS NULL AND released_at IS NULL "
            "AND consumed_outcome IS NULL AND release_reason IS NULL) "
            "OR (state = 'consumed' AND consumed_at IS NOT NULL AND consumed_outcome IS NOT NULL "
            "AND released_at IS NULL AND release_reason IS NULL) "
            "OR (state = 'released' AND released_at IS NOT NULL AND release_reason IS NOT NULL "
            "AND consumed_at IS NULL AND consumed_outcome IS NULL)",
            name="state_fields",
        ),
        UniqueConstraint("tenant_id", "id"),
        Index(
            "uq_ledger_one_shot_live_recipient",
            "tenant_id",
            "recipient_key",
            unique=True,
            postgresql_where=text("state IN ('claimed', 'consumed')"),
        ),
        ForeignKeyConstraint(
            ["tenant_id", "message_id"],
            ["messages.tenant_id", "messages.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
        Index("ix_ledger_one_shot_tenant_email_hash", "tenant_id", "email_hash"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    recipient_key: Mapped[str] = mapped_column(Text, nullable=False)
    email_hash: Mapped[str] = mapped_column(Text, nullable=False)
    channel: Mapped[str] = mapped_column(Text, nullable=False)
    sending_domain: Mapped[str | None] = mapped_column(Text)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    message_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'claimed'"))
    consumed_outcome: Mapped[str | None] = mapped_column(Text)
    claimed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    release_reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class LedgerNeverMail(Base):
    """Permanent suppression; append-only and never lifted."""

    __tablename__ = "ledger_never_mail"
    __table_args__ = (
        CheckConstraint("recipient_scope IN ('email','company')", name="recipient_scope"),
        CheckConstraint(
            "reason IN ('opt_out','negative_reply','hard_bounce','complaint',"
            "'manual_suppression','legal_hold','imported_suppression')",
            name="reason",
        ),
        UniqueConstraint("tenant_id", "recipient_scope", "recipient_key", "reason"),
        UniqueConstraint("tenant_id", "id"),
        ForeignKeyConstraint(
            ["tenant_id", "message_id"],
            ["messages.tenant_id", "messages.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "reply_event_id"],
            ["reply_events.tenant_id", "reply_events.id"],
        ),
        Index("ix_ledger_never_mail_tenant_recipient_key", "tenant_id", "recipient_key"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    recipient_scope: Mapped[str] = mapped_column(Text, nullable=False)
    recipient_key: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    channel: Mapped[str | None] = mapped_column(Text)
    evidence_ref: Mapped[str | None] = mapped_column(Text)
    message_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    reply_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _created_at()


class LedgerSendHold(Base):
    """A liftable post-send hold for an exact email address."""

    __tablename__ = "ledger_send_hold"
    __table_args__ = (
        CheckConstraint("state IN ('held','lifted')", name="state"),
        CheckConstraint(
            "(state = 'held' AND lifted_at IS NULL AND lift_reply_event_id IS NULL "
            "AND lift_evidence_ref IS NULL) "
            "OR (state = 'lifted' AND lifted_at IS NOT NULL AND lift_reply_event_id IS NOT NULL "
            "AND lift_evidence_ref IS NOT NULL AND lift_evidence_ref <> '')",
            name="state_fields",
        ),
        UniqueConstraint("tenant_id", "id"),
        Index(
            "uq_ledger_send_hold_active_email",
            "tenant_id",
            "email_hash",
            unique=True,
            postgresql_where=text("state = 'held'"),
        ),
        ForeignKeyConstraint(
            ["tenant_id", "message_id"],
            ["messages.tenant_id", "messages.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "one_shot_id"],
            ["ledger_one_shot.tenant_id", "ledger_one_shot.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "lift_reply_event_id"],
            ["reply_events.tenant_id", "reply_events.id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
        Index("ix_ledger_send_hold_tenant_email_held", "tenant_id", "email_hash", "held_at"),
        Index("ix_ledger_send_hold_tenant_message", "tenant_id", "message_id"),
        Index("ix_ledger_send_hold_tenant_one_shot", "tenant_id", "one_shot_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    email_hash: Mapped[str] = mapped_column(Text, nullable=False)
    recipient_key: Mapped[str] = mapped_column(Text, nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    module_id: Mapped[str | None] = mapped_column(Text)
    module_version: Mapped[str | None] = mapped_column(Text)
    channel: Mapped[str] = mapped_column(Text, nullable=False)
    sending_domain: Mapped[str | None] = mapped_column(Text)
    message_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    one_shot_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'held'"))
    held_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    lifted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lift_reply_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    lift_evidence_ref: Mapped[str | None] = mapped_column(Text)
    lifted_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()


class LedgerConsent(Base):
    """Append-only consent for one exact email, channel and scope."""

    __tablename__ = "ledger_consent"
    __table_args__ = (
        CheckConstraint("scope <> ''", name="scope"),
        CheckConstraint("evidence_ref <> ''", name="evidence_ref"),
        UniqueConstraint("tenant_id", "reply_event_id"),
        UniqueConstraint("tenant_id", "id"),
        ForeignKeyConstraint(
            ["tenant_id", "reply_event_id"],
            ["reply_events.tenant_id", "reply_events.id"],
        ),
        Index("ix_ledger_consent_tenant_email_channel", "tenant_id", "email_hash", "channel"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    email_hash: Mapped[str] = mapped_column(Text, nullable=False)
    recipient_key: Mapped[str] = mapped_column(Text, nullable=False)
    channel: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(Text, nullable=False)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reply_event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    evidence_ref: Mapped[str] = mapped_column(Text, nullable=False)
    wording_version: Mapped[str | None] = mapped_column(Text)
    module_id: Mapped[str | None] = mapped_column(Text)
    module_version: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _created_at()


class LedgerMark(Base):
    """Append-only sticky classification; only a deleted list nulls source_list_id."""

    __tablename__ = "ledger_marks"
    __table_args__ = (
        CheckConstraint("recipient_scope IN ('company','email')", name="recipient_scope"),
        UniqueConstraint("tenant_id", "recipient_key", "mark"),
        UniqueConstraint("tenant_id", "id"),
        ForeignKeyConstraint(
            ["tenant_id", "source_list_id"],
            ["lists.tenant_id", "lists.id"],
            ondelete="SET NULL (source_list_id)",
        ),
        Index("ix_ledger_marks_tenant_recipient_key", "tenant_id", "recipient_key"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_id()
    recipient_key: Mapped[str] = mapped_column(Text, nullable=False)
    recipient_scope: Mapped[str] = mapped_column(Text, nullable=False)
    mark: Mapped[str] = mapped_column(Text, nullable=False)
    source_list_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    actor_type: Mapped[str | None] = mapped_column(Text)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    evidence_ref: Mapped[str | None] = mapped_column(Text)
    marked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
