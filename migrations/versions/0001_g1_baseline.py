"""G1 baseline schema: tenancy, identity, ledgers, encryption columns, audit.

Revision ID: 0001_g1
Revises:
Create Date: 2026-12-29

The migration is the executable form of ADR 0003. It creates every G1 table,
composite foreign key, check, partial unique index, RLS policy, append-only or
guard trigger and the ``larcombe_app`` grants. Auth and worker tables belong to
G2 and G5.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_g1"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)

# Tables with tenant-owned business data; every one gets forced RLS.
RLS_TABLES = (
    "company_aliases",
    "lists",
    "contacts",
    "list_memberships",
    "compliance_policies",
    "campaigns",
    "messages",
    "delivery_events",
    "reply_events",
    "settings",
    "audit_log",
    "compliance_events",
    "ledger_one_shot",
    "ledger_never_mail",
    "ledger_send_hold",
    "ledger_consent",
    "ledger_marks",
)

IDENTITY_TABLES = ("tenants", "users", "memberships")

# Runtime role grants: SELECT only on the RLS-exempt identity tables (bootstrap
# and administration write them through the owner/privileged role), SELECT and
# INSERT on the tenant application tables, UPDATE/DELETE only where listed.
APP_TABLES = (
    "company_aliases",
    "compliance_policies",
    "lists",
    "contacts",
    "list_memberships",
    "campaigns",
    "messages",
    "delivery_events",
    "reply_events",
    "settings",
    "audit_log",
    "compliance_events",
    "ledger_one_shot",
    "ledger_never_mail",
    "ledger_send_hold",
    "ledger_consent",
    "ledger_marks",
)

APP_DELETE_TABLES = ("lists", "list_memberships", "contacts", "campaigns", "settings")

APP_UPDATE_TABLES = (
    "company_aliases",
    "compliance_policies",
    "lists",
    "contacts",
    "campaigns",
    "messages",
    "settings",
    "ledger_one_shot",
    "ledger_send_hold",
)


def _id() -> sa.Column:
    return sa.Column(
        "id",
        UUID,
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
    )


def _tenant(*, nullable: bool = False) -> sa.Column:
    return sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=nullable)


def _created() -> sa.Column:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def _updated() -> sa.Column:
    return sa.Column(
        "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def upgrade() -> None:
    """Create the G1 schema and its database-level guarantees."""
    op.execute("CREATE SCHEMA larcombe")
    # The migration role is named ``larcombe`` and the search path normally
    # starts with a same-named schema. Pin table creation to public so every
    # table, policy and grant targets the same place.
    op.execute("SET LOCAL search_path = public")
    op.execute(
        """
        CREATE FUNCTION larcombe.current_tenant_id() RETURNS uuid
        LANGUAGE sql STABLE PARALLEL SAFE
        AS $$ SELECT NULLIF(current_setting('larcombe.tenant_id', true), '')::uuid $$
        """
    )

    op.create_table(
        "tenants",
        _id(),
        sa.Column("slug", sa.Text, nullable=False, unique=True),
        sa.Column("display_name", sa.Text, nullable=False),
        sa.Column("legal_name", sa.Text, nullable=False),
        sa.Column("registration_number", sa.Text, nullable=True),
        sa.Column("address", sa.Text, nullable=True),
        sa.Column(
            "sending_domains",
            postgresql.ARRAY(sa.Text),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
        sa.Column("status", sa.Text, nullable=False, server_default=sa.text("'active'")),
        sa.Column("status_reason", sa.Text, nullable=True),
        sa.Column("status_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status_changed_by", UUID, nullable=True),
        _created(),
        _updated(),
        sa.CheckConstraint(
            "status IN ('active','suspended','terminated')", name="ck_tenants_status"
        ),
    )

    op.create_table(
        "users",
        _id(),
        sa.Column("email_enc", postgresql.BYTEA, nullable=False),
        sa.Column("email_hash", sa.Text, nullable=False, unique=True),
        sa.Column("display_name", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default=sa.text("'active'")),
        sa.Column("key_id", sa.Text, nullable=False),
        sa.Column("key_version", sa.Integer, nullable=False, server_default=sa.text("1")),
        _created(),
        _updated(),
        sa.CheckConstraint("status IN ('active','disabled')", name="ck_users_status"),
    )

    op.create_table(
        "memberships",
        _id(),
        _tenant(),
        sa.Column("user_id", UUID, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("role", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default=sa.text("'active'")),
        _created(),
        _updated(),
        sa.CheckConstraint("role IN ('owner','operator','viewer')", name="ck_memberships_role"),
        sa.CheckConstraint("status IN ('active','disabled')", name="ck_memberships_status"),
        sa.UniqueConstraint("tenant_id", "user_id", name="uq_memberships_tenant_user"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_memberships_tenant_id"),
        sa.UniqueConstraint("tenant_id", "user_id", "id", name="uq_memberships_tenant_user_id"),
    )

    op.create_table(
        "company_aliases",
        _id(),
        _tenant(),
        sa.Column("domain", sa.Text, nullable=False),
        sa.Column("canonical_company_key", sa.Text, nullable=False),
        sa.Column("note", sa.Text, nullable=True),
        sa.Column("created_by", UUID, nullable=True),
        _created(),
        sa.Column("deactivated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "domain", name="uq_company_aliases_tenant_domain"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_company_aliases_tenant_id"),
    )

    op.create_table(
        "compliance_policies",
        _id(),
        _tenant(),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("module_id", sa.Text, nullable=False),
        sa.Column("module_version", sa.Text, nullable=False),
        sa.Column("module_contract_version", sa.Text, nullable=True),
        sa.Column("strictness", sa.Integer, nullable=False),
        sa.Column("sticky_mark", sa.Text, nullable=True),
        sa.Column(
            "config_json",
            postgresql.JSONB,
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("created_by", UUID, nullable=True),
        _created(),
        _updated(),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "name", name="uq_compliance_policies_tenant_name"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_compliance_policies_tenant_id"),
    )

    op.create_table(
        "lists",
        _id(),
        _tenant(),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("policy_id", UUID, nullable=True),
        _created(),
        _updated(),
        sa.UniqueConstraint("tenant_id", "id", name="uq_lists_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
            ondelete="RESTRICT",
        ),
    )

    op.create_table(
        "contacts",
        _id(),
        _tenant(),
        sa.Column("email_enc", postgresql.BYTEA, nullable=False),
        sa.Column("email_hash", sa.Text, nullable=False),
        sa.Column("first_name_enc", postgresql.BYTEA, nullable=True),
        sa.Column("last_name_enc", postgresql.BYTEA, nullable=True),
        sa.Column("company_enc", postgresql.BYTEA, nullable=True),
        sa.Column("company_key", sa.Text, nullable=False),
        sa.Column("country", sa.Text, nullable=True),
        sa.Column("key_id", sa.Text, nullable=False),
        sa.Column("key_version", sa.Integer, nullable=False, server_default=sa.text("1")),
        _created(),
        _updated(),
        sa.UniqueConstraint("tenant_id", "email_hash", name="uq_contacts_tenant_email_hash"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_contacts_tenant_id"),
    )

    op.create_table(
        "list_memberships",
        _tenant(),
        sa.Column("list_id", UUID, primary_key=True),
        sa.Column("contact_id", UUID, primary_key=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "list_id"],
            ["lists.tenant_id", "lists.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "contact_id"],
            ["contacts.tenant_id", "contacts.id"],
            ondelete="CASCADE",
        ),
    )

    op.create_table(
        "campaigns",
        _id(),
        _tenant(),
        sa.Column("list_id", UUID, nullable=False),
        sa.Column("policy_id", UUID, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column(
            "template_json",
            postgresql.JSONB,
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("message_kind", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default=sa.text("'draft'")),
        sa.Column("paused_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("pause_reason", sa.Text, nullable=True),
        _created(),
        _updated(),
        sa.CheckConstraint(
            "status IN ('draft','active','paused','archived')", name="ck_campaigns_status"
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_campaigns_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "list_id"], ["lists.tenant_id", "lists.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
    )

    op.create_table(
        "messages",
        _id(),
        _tenant(),
        sa.Column("campaign_id", UUID, nullable=False),
        sa.Column("contact_id", UUID, nullable=False),
        sa.Column("policy_id", UUID, nullable=False),
        sa.Column("message_kind", sa.Text, nullable=False),
        sa.Column("state", sa.Text, nullable=False, server_default=sa.text("'draft'")),
        sa.Column("subject_enc", postgresql.BYTEA, nullable=True),
        sa.Column("body_enc", postgresql.BYTEA, nullable=True),
        sa.Column("key_id", sa.Text, nullable=False),
        sa.Column("key_version", sa.Integer, nullable=False, server_default=sa.text("1")),
        sa.Column("scheduled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_available_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provider_message_id", sa.Text, nullable=True),
        sa.Column("idempotency_key", sa.Text, nullable=True),
        sa.Column("error", sa.Text, nullable=True),
        sa.Column("sending_domain", sa.Text, nullable=True),
        _created(),
        _updated(),
        sa.CheckConstraint(
            "state IN ('draft','approved','dispatched','sent','replied','failed',"
            "'possibly_sent','held','pending_review')",
            name="ck_messages_state",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_messages_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id", "idempotency_key", name="uq_messages_tenant_idempotency_key"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "campaign_id"], ["campaigns.tenant_id", "campaigns.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "contact_id"], ["contacts.tenant_id", "contacts.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
    )

    op.create_table(
        "delivery_events",
        _id(),
        _tenant(),
        sa.Column("message_id", UUID, nullable=False),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("definitive", sa.Boolean, nullable=True),
        sa.Column("provider_message_id", sa.Text, nullable=True),
        sa.Column("idempotency_key", sa.Text, nullable=False),
        sa.Column("raw_json", postgresql.JSONB, nullable=True),
        sa.Column(
            "reported_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        _created(),
        sa.CheckConstraint("status IN ('sent','failed')", name="ck_delivery_events_status"),
        sa.UniqueConstraint(
            "tenant_id", "idempotency_key", name="uq_delivery_events_tenant_idempotency_key"
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_delivery_events_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "message_id"], ["messages.tenant_id", "messages.id"]
        ),
    )

    op.create_table(
        "reply_events",
        _id(),
        _tenant(),
        sa.Column("message_id", UUID, nullable=True),
        sa.Column("from_email_hash", sa.Text, nullable=True),
        sa.Column("intent", sa.Text, nullable=True),
        sa.Column("body_enc", postgresql.BYTEA, nullable=True),
        sa.Column("key_id", sa.Text, nullable=False),
        sa.Column("key_version", sa.Integer, nullable=False, server_default=sa.text("1")),
        sa.Column("headers_json", postgresql.JSONB, nullable=True),
        sa.Column("evidence_ref", sa.Text, nullable=True),
        sa.Column("provider_message_id", sa.Text, nullable=True),
        sa.Column("idempotency_key", sa.Text, nullable=True),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        _created(),
        sa.CheckConstraint(
            "intent IS NULL OR intent IN ('positive','negative','opt_out','auto_reply','unknown')",
            name="ck_reply_events_intent",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_reply_events_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "message_id"], ["messages.tenant_id", "messages.id"]
        ),
    )

    op.create_table(
        "settings",
        sa.Column(
            "tenant_id", UUID, sa.ForeignKey("tenants.id"), primary_key=True, nullable=False
        ),
        sa.Column("key", sa.Text, primary_key=True),
        sa.Column(
            "value_json",
            postgresql.JSONB,
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("updated_by", UUID, nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger, sa.Identity(always=True), primary_key=True),
        _tenant(nullable=True),
        sa.Column("actor_type", sa.Text, nullable=False),
        sa.Column("actor_id", sa.Text, nullable=True),
        sa.Column("action", sa.Text, nullable=False),
        sa.Column("target_type", sa.Text, nullable=True),
        sa.Column("target_id", sa.Text, nullable=True),
        sa.Column("before_json", postgresql.JSONB, nullable=True),
        sa.Column("after_json", postgresql.JSONB, nullable=True),
        sa.Column("reason", sa.Text, nullable=True),
        sa.Column("request_id", sa.Text, nullable=True),
        sa.Column("ip", postgresql.INET, nullable=True),
        sa.Column("user_agent", sa.Text, nullable=True),
        sa.Column("prev_hash", postgresql.BYTEA, nullable=True),
        sa.Column("hash", postgresql.BYTEA, nullable=True),
        _created(),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL OR actor_type IN ('system','anonymous')",
            name="ck_audit_log_tenant_or_global_actor",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user','worker','system','anonymous')",
            name="ck_audit_log_actor_type",
        ),
    )

    op.create_table(
        "compliance_events",
        sa.Column("id", sa.BigInteger, sa.Identity(always=True), primary_key=True),
        _tenant(),
        sa.Column("policy_id", UUID, nullable=True),
        sa.Column("module_id", sa.Text, nullable=True),
        sa.Column("module_version", sa.Text, nullable=True),
        sa.Column("message_id", UUID, nullable=True),
        sa.Column("event_type", sa.Text, nullable=False),
        sa.Column("decision", sa.Text, nullable=True),
        sa.Column("reason_code", sa.Text, nullable=True),
        sa.Column("explanation", sa.Text, nullable=True),
        sa.Column(
            "source_ids",
            postgresql.ARRAY(sa.Text),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
        sa.Column("effects_json", postgresql.JSONB, nullable=True),
        sa.Column("actor_type", sa.Text, nullable=False),
        sa.Column("actor_id", sa.Text, nullable=True),
        sa.Column("request_id", sa.Text, nullable=True),
        _created(),
        sa.CheckConstraint(
            "decision IS NULL OR decision IN ('allowed','denied','held')",
            name="ck_compliance_events_decision",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "message_id"], ["messages.tenant_id", "messages.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
    )

    op.create_table(
        "ledger_one_shot",
        _id(),
        _tenant(),
        sa.Column("recipient_key", sa.Text, nullable=False),
        sa.Column("email_hash", sa.Text, nullable=False),
        sa.Column("channel", sa.Text, nullable=False),
        sa.Column("sending_domain", sa.Text, nullable=True),
        sa.Column("policy_id", UUID, nullable=True),
        sa.Column("message_id", UUID, nullable=False),
        sa.Column("state", sa.Text, nullable=False, server_default=sa.text("'claimed'")),
        sa.Column("consumed_outcome", sa.Text, nullable=True),
        sa.Column(
            "claimed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("release_reason", sa.Text, nullable=True),
        _created(),
        _updated(),
        sa.CheckConstraint(
            "state IN ('claimed','consumed','released')", name="ck_ledger_one_shot_state"
        ),
        sa.CheckConstraint(
            "consumed_outcome IS NULL OR consumed_outcome IN "
            "('provider_accepted','possibly_sent')",
            name="ck_ledger_one_shot_consumed_outcome",
        ),
        sa.CheckConstraint(
            "(state = 'claimed' AND consumed_at IS NULL AND released_at IS NULL "
            "AND consumed_outcome IS NULL AND release_reason IS NULL) "
            "OR (state = 'consumed' AND consumed_at IS NOT NULL AND consumed_outcome IS NOT NULL "
            "AND released_at IS NULL AND release_reason IS NULL) "
            "OR (state = 'released' AND released_at IS NOT NULL AND release_reason IS NOT NULL "
            "AND consumed_at IS NULL AND consumed_outcome IS NULL)",
            name="ck_ledger_one_shot_state_fields",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ledger_one_shot_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "message_id"], ["messages.tenant_id", "messages.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
    )

    op.create_table(
        "ledger_never_mail",
        _id(),
        _tenant(),
        sa.Column("recipient_scope", sa.Text, nullable=False),
        sa.Column("recipient_key", sa.Text, nullable=False),
        sa.Column("reason", sa.Text, nullable=False),
        sa.Column("channel", sa.Text, nullable=True),
        sa.Column("evidence_ref", sa.Text, nullable=True),
        sa.Column("message_id", UUID, nullable=True),
        sa.Column("reply_event_id", UUID, nullable=True),
        sa.Column("created_by", UUID, nullable=True),
        _created(),
        sa.CheckConstraint(
            "recipient_scope IN ('email','company')",
            name="ck_ledger_never_mail_recipient_scope",
        ),
        sa.CheckConstraint(
            "reason IN ('opt_out','negative_reply','hard_bounce','complaint',"
            "'manual_suppression','legal_hold','imported_suppression')",
            name="ck_ledger_never_mail_reason",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "recipient_scope",
            "recipient_key",
            "reason",
            name="uq_ledger_never_mail_tenant_scope_key_reason",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ledger_never_mail_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "message_id"], ["messages.tenant_id", "messages.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "reply_event_id"], ["reply_events.tenant_id", "reply_events.id"]
        ),
    )

    op.create_table(
        "ledger_send_hold",
        _id(),
        _tenant(),
        sa.Column("email_hash", sa.Text, nullable=False),
        sa.Column("recipient_key", sa.Text, nullable=False),
        sa.Column("policy_id", UUID, nullable=True),
        sa.Column("module_id", sa.Text, nullable=True),
        sa.Column("module_version", sa.Text, nullable=True),
        sa.Column("channel", sa.Text, nullable=False),
        sa.Column("sending_domain", sa.Text, nullable=True),
        sa.Column("message_id", UUID, nullable=False),
        sa.Column("one_shot_id", UUID, nullable=False),
        sa.Column("state", sa.Text, nullable=False, server_default=sa.text("'held'")),
        sa.Column(
            "held_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("lifted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lift_reply_event_id", UUID, nullable=True),
        sa.Column("lift_evidence_ref", sa.Text, nullable=True),
        sa.Column("lifted_by", UUID, nullable=True),
        _created(),
        _updated(),
        sa.CheckConstraint(
            "state IN ('held','lifted')", name="ck_ledger_send_hold_state"
        ),
        sa.CheckConstraint(
            "(state = 'held' AND lifted_at IS NULL AND lift_reply_event_id IS NULL "
            "AND lift_evidence_ref IS NULL) "
            "OR (state = 'lifted' AND lifted_at IS NOT NULL AND lift_reply_event_id IS NOT NULL "
            "AND lift_evidence_ref IS NOT NULL AND lift_evidence_ref <> '')",
            name="ck_ledger_send_hold_state_fields",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ledger_send_hold_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "message_id"], ["messages.tenant_id", "messages.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "one_shot_id"], ["ledger_one_shot.tenant_id", "ledger_one_shot.id"]
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "lift_reply_event_id"],
            ["reply_events.tenant_id", "reply_events.id"],
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["compliance_policies.tenant_id", "compliance_policies.id"],
        ),
    )

    op.create_table(
        "ledger_consent",
        _id(),
        _tenant(),
        sa.Column("email_hash", sa.Text, nullable=False),
        sa.Column("recipient_key", sa.Text, nullable=False),
        sa.Column("channel", sa.Text, nullable=False),
        sa.Column("scope", sa.Text, nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reply_event_id", UUID, nullable=False),
        sa.Column("evidence_ref", sa.Text, nullable=False),
        sa.Column("wording_version", sa.Text, nullable=True),
        sa.Column("module_id", sa.Text, nullable=True),
        sa.Column("module_version", sa.Text, nullable=True),
        sa.Column("created_by", UUID, nullable=True),
        _created(),
        sa.CheckConstraint("scope <> ''", name="ck_ledger_consent_scope"),
        sa.CheckConstraint("evidence_ref <> ''", name="ck_ledger_consent_evidence_ref"),
        sa.UniqueConstraint(
            "tenant_id", "reply_event_id", name="uq_ledger_consent_tenant_reply_event"
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ledger_consent_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "reply_event_id"], ["reply_events.tenant_id", "reply_events.id"]
        ),
    )

    op.create_table(
        "ledger_marks",
        _id(),
        _tenant(),
        sa.Column("recipient_key", sa.Text, nullable=False),
        sa.Column("recipient_scope", sa.Text, nullable=False),
        sa.Column("mark", sa.Text, nullable=False),
        sa.Column("source_list_id", UUID, nullable=True),
        sa.Column("actor_type", sa.Text, nullable=True),
        sa.Column("actor_id", UUID, nullable=True),
        sa.Column("evidence_ref", sa.Text, nullable=True),
        sa.Column(
            "marked_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "recipient_scope IN ('company','email')",
            name="ck_ledger_marks_recipient_scope",
        ),
        sa.UniqueConstraint(
            "tenant_id", "recipient_key", "mark", name="uq_ledger_marks_tenant_key_mark"
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ledger_marks_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_list_id"],
            ["lists.tenant_id", "lists.id"],
            ondelete="SET NULL (source_list_id)",
        ),
    )

    # --- indexes required by ADR 0003 §3 and §10 ---------------------------
    op.create_index(
        "ix_contacts_tenant_company_key", "contacts", ["tenant_id", "company_key"]
    )
    op.create_index(
        "ix_list_memberships_tenant_contact",
        "list_memberships",
        ["tenant_id", "contact_id"],
    )
    op.create_index("ix_campaigns_tenant_status", "campaigns", ["tenant_id", "status"])
    op.create_index(
        "ix_messages_tenant_state_next",
        "messages",
        ["tenant_id", "state", "next_available_at"],
    )
    op.create_index(
        "ix_delivery_events_tenant_message", "delivery_events", ["tenant_id", "message_id"]
    )
    op.create_index(
        "ix_reply_events_tenant_message", "reply_events", ["tenant_id", "message_id"]
    )
    op.create_index(
        "ix_reply_events_tenant_from_email_hash",
        "reply_events",
        ["tenant_id", "from_email_hash"],
    )
    op.create_index(
        "uq_reply_events_tenant_provider_message",
        "reply_events",
        ["tenant_id", "provider_message_id"],
        unique=True,
        postgresql_where=sa.text("provider_message_id IS NOT NULL"),
    )
    op.create_index("ix_audit_log_tenant_id_id", "audit_log", ["tenant_id", "id"])
    op.create_index(
        "ix_audit_log_tenant_created_at", "audit_log", ["tenant_id", "created_at"]
    )
    op.create_index(
        "ix_audit_log_global_created_at",
        "audit_log",
        ["created_at"],
        postgresql_where=sa.text("tenant_id IS NULL"),
    )
    op.create_index(
        "ix_compliance_events_tenant_message",
        "compliance_events",
        ["tenant_id", "message_id"],
    )
    op.create_index(
        "ix_compliance_events_tenant_created_at",
        "compliance_events",
        ["tenant_id", "created_at"],
    )
    op.create_index(
        "uq_ledger_one_shot_live_recipient",
        "ledger_one_shot",
        ["tenant_id", "recipient_key"],
        unique=True,
        postgresql_where=sa.text("state IN ('claimed', 'consumed')"),
    )
    op.create_index(
        "ix_ledger_one_shot_tenant_email_hash",
        "ledger_one_shot",
        ["tenant_id", "email_hash"],
    )
    op.create_index(
        "ix_ledger_never_mail_tenant_recipient_key",
        "ledger_never_mail",
        ["tenant_id", "recipient_key"],
    )
    op.create_index(
        "uq_ledger_send_hold_active_email",
        "ledger_send_hold",
        ["tenant_id", "email_hash"],
        unique=True,
        postgresql_where=sa.text("state = 'held'"),
    )
    op.create_index(
        "ix_ledger_send_hold_tenant_email_held",
        "ledger_send_hold",
        ["tenant_id", "email_hash", "held_at"],
    )
    op.create_index(
        "ix_ledger_send_hold_tenant_message",
        "ledger_send_hold",
        ["tenant_id", "message_id"],
    )
    op.create_index(
        "ix_ledger_send_hold_tenant_one_shot",
        "ledger_send_hold",
        ["tenant_id", "one_shot_id"],
    )
    op.create_index(
        "ix_ledger_consent_tenant_email_channel",
        "ledger_consent",
        ["tenant_id", "email_hash", "channel"],
    )
    op.create_index(
        "ix_ledger_marks_tenant_recipient_key",
        "ledger_marks",
        ["tenant_id", "recipient_key"],
    )

    # --- trigger functions --------------------------------------------------
    op.execute(
        """
        CREATE FUNCTION larcombe.forbid_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'table % is append-only: % is not allowed',
                TG_TABLE_NAME, TG_OP USING ERRCODE = '55000';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_ledger_marks() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'ledger_marks is append-only: DELETE is not allowed'
                    USING ERRCODE = '55000';
            END IF;
            -- Deleting a list nulls source_list_id through the composite FK;
            -- that is the only mutation allowed on a mark.
            IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.id IS DISTINCT FROM OLD.id
                OR NEW.recipient_key IS DISTINCT FROM OLD.recipient_key
                OR NEW.recipient_scope IS DISTINCT FROM OLD.recipient_scope
                OR NEW.mark IS DISTINCT FROM OLD.mark
                OR NEW.actor_type IS DISTINCT FROM OLD.actor_type
                OR NEW.actor_id IS DISTINCT FROM OLD.actor_id
                OR NEW.evidence_ref IS DISTINCT FROM OLD.evidence_ref
                OR NEW.marked_at IS DISTINCT FROM OLD.marked_at THEN
                RAISE EXCEPTION 'ledger_marks is append-only: only source_list_id may be nulled'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.source_list_id IS NOT NULL AND NEW.source_list_id IS NULL THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'ledger_marks is append-only: UPDATE is not allowed'
                USING ERRCODE = '55000';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_ledger_one_shot() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'ledger_one_shot rows are never deleted'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.state <> 'claimed' THEN
                RAISE EXCEPTION 'ledger_one_shot row is terminal in state %', OLD.state
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.state NOT IN ('consumed','released') THEN
                RAISE EXCEPTION 'ledger_one_shot updates must move claimed to consumed or released'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.recipient_key IS DISTINCT FROM OLD.recipient_key
                OR NEW.email_hash IS DISTINCT FROM OLD.email_hash
                OR NEW.message_id IS DISTINCT FROM OLD.message_id
                OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
                OR NEW.channel IS DISTINCT FROM OLD.channel
                OR NEW.sending_domain IS DISTINCT FROM OLD.sending_domain
                OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'ledger_one_shot key columns are immutable'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_ledger_send_hold() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'ledger_send_hold rows are never deleted'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.state <> 'held' OR NEW.state <> 'lifted' THEN
                RAISE EXCEPTION 'ledger_send_hold allows only the held to lifted transition'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.id IS DISTINCT FROM OLD.id
                OR NEW.email_hash IS DISTINCT FROM OLD.email_hash
                OR NEW.recipient_key IS DISTINCT FROM OLD.recipient_key
                OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
                OR NEW.module_id IS DISTINCT FROM OLD.module_id
                OR NEW.module_version IS DISTINCT FROM OLD.module_version
                OR NEW.channel IS DISTINCT FROM OLD.channel
                OR NEW.sending_domain IS DISTINCT FROM OLD.sending_domain
                OR NEW.message_id IS DISTINCT FROM OLD.message_id
                OR NEW.one_shot_id IS DISTINCT FROM OLD.one_shot_id
                OR NEW.held_at IS DISTINCT FROM OLD.held_at
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'ledger_send_hold key columns are immutable'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )

    op.execute(
        """
        CREATE TRIGGER forbid_mutation BEFORE UPDATE OR DELETE ON audit_log
        FOR EACH ROW EXECUTE FUNCTION larcombe.forbid_mutation()
        """
    )
    for table in (
        "ledger_never_mail",
        "ledger_consent",
        "compliance_events",
        "delivery_events",
        "reply_events",
    ):
        op.execute(
            f"CREATE TRIGGER forbid_mutation BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION larcombe.forbid_mutation()"
        )
    op.execute(
        """
        CREATE TRIGGER guard_ledger_marks BEFORE UPDATE OR DELETE ON ledger_marks
        FOR EACH ROW EXECUTE FUNCTION larcombe.guard_ledger_marks()
        """
    )
    op.execute(
        """
        CREATE TRIGGER guard_ledger_one_shot BEFORE UPDATE OR DELETE ON ledger_one_shot
        FOR EACH ROW EXECUTE FUNCTION larcombe.guard_ledger_one_shot()
        """
    )
    op.execute(
        """
        CREATE TRIGGER guard_ledger_send_hold BEFORE UPDATE OR DELETE ON ledger_send_hold
        FOR EACH ROW EXECUTE FUNCTION larcombe.guard_ledger_send_hold()
        """
    )

    # --- row-level security -------------------------------------------------
    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            "USING (tenant_id = larcombe.current_tenant_id()) "
            "WITH CHECK (tenant_id = larcombe.current_tenant_id())"
        )
    op.execute(
        """
        CREATE POLICY audit_global_insert ON audit_log FOR INSERT
        WITH CHECK (tenant_id IS NULL AND actor_type IN ('system','anonymous'))
        """
    )

    # --- grants to the runtime role when it exists (never created here) -----
    identity_sql = ", ".join(f"'{table}'" for table in IDENTITY_TABLES)
    tables_sql = ", ".join(f"'{table}'" for table in APP_TABLES)
    update_sql = ", ".join(f"'{table}'" for table in APP_UPDATE_TABLES)
    delete_sql = ", ".join(f"'{table}'" for table in APP_DELETE_TABLES)
    op.execute(
        f"""
        DO $$
        DECLARE
            tbl text;
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app') THEN
                GRANT USAGE ON SCHEMA public TO larcombe_app;
                GRANT USAGE ON SCHEMA larcombe TO larcombe_app;
                GRANT EXECUTE ON FUNCTION larcombe.current_tenant_id() TO larcombe_app;
                FOREACH tbl IN ARRAY ARRAY[{identity_sql}] LOOP
                    EXECUTE 'GRANT SELECT ON TABLE public.'
                        || quote_ident(tbl) || ' TO larcombe_app';
                END LOOP;
                FOREACH tbl IN ARRAY ARRAY[{tables_sql}] LOOP
                    EXECUTE 'GRANT SELECT, INSERT ON TABLE public.'
                        || quote_ident(tbl) || ' TO larcombe_app';
                END LOOP;
                FOREACH tbl IN ARRAY ARRAY[{update_sql}] LOOP
                    EXECUTE 'GRANT UPDATE ON TABLE public.'
                        || quote_ident(tbl) || ' TO larcombe_app';
                END LOOP;
                FOREACH tbl IN ARRAY ARRAY[{delete_sql}] LOOP
                    EXECUTE 'GRANT DELETE ON TABLE public.'
                        || quote_ident(tbl) || ' TO larcombe_app';
                END LOOP;
                GRANT USAGE, SELECT ON SEQUENCE public.audit_log_id_seq TO larcombe_app;
                GRANT USAGE, SELECT ON SEQUENCE public.compliance_events_id_seq TO larcombe_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    """Drop every G1 object in reverse dependency order."""
    op.execute("SET LOCAL search_path = public")
    for table in (
        "ledger_marks",
        "ledger_consent",
        "ledger_send_hold",
        "ledger_never_mail",
        "ledger_one_shot",
        "compliance_events",
        "audit_log",
        "settings",
        "reply_events",
        "delivery_events",
        "messages",
        "campaigns",
        "list_memberships",
        "contacts",
        "lists",
        "company_aliases",
        "compliance_policies",
        "memberships",
        "users",
        "tenants",
    ):
        op.drop_table(table)
    op.execute("DROP SCHEMA IF EXISTS larcombe CASCADE")
