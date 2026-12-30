"""G6 replies, follow-ups, opaque unsubscribe tokens and public rate limits (ADR 0008 §2)."""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_g6"
down_revision: str | None = "0003_g5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB(astext_type=sa.Text())


def _id() -> sa.Column:
    return sa.Column("id", UUID, primary_key=True, server_default=sa.text("gen_random_uuid()"))


def upgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    # --- reply_events additions and one-way processed trigger -----------------
    op.add_column(
        "reply_events",
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("reply_events", sa.Column("reply_matches_recipient", sa.Boolean, nullable=True))
    op.add_column("reply_events", sa.Column("from_email_enc", postgresql.BYTEA, nullable=True))
    op.add_column("reply_events", sa.Column("subject_enc", postgresql.BYTEA, nullable=True))
    op.add_column("reply_events", sa.Column("classification_json", JSONB, nullable=True))
    op.create_index(
        "uq_reply_events_tenant_idempotency",
        "reply_events",
        ["tenant_id", "idempotency_key"],
        unique=True,
        postgresql_where=sa.text("idempotency_key IS NOT NULL"),
    )
    op.create_index(
        "ix_reply_events_tenant_processed_at", "reply_events", ["tenant_id", "processed_at"]
    )
    op.execute("DROP TRIGGER IF EXISTS forbid_mutation ON reply_events")
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_reply_events() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'reply events are append-only' USING ERRCODE = '55000';
            END IF;
            IF OLD.processed_at IS NOT NULL OR NEW.processed_at IS NULL THEN
                RAISE EXCEPTION 'reply events are append-only except one-way processing'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.reply_matches_recipient IS NOT NULL AND
                NEW.reply_matches_recipient IS DISTINCT FROM OLD.reply_matches_recipient THEN
                RAISE EXCEPTION 'reply_matches_recipient is one-way'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.message_id IS DISTINCT FROM OLD.message_id
                OR NEW.from_email_hash IS DISTINCT FROM OLD.from_email_hash
                OR NEW.from_email_enc IS DISTINCT FROM OLD.from_email_enc
                OR NEW.subject_enc IS DISTINCT FROM OLD.subject_enc
                OR NEW.intent IS DISTINCT FROM OLD.intent
                OR NEW.body_enc IS DISTINCT FROM OLD.body_enc
                OR NEW.key_id IS DISTINCT FROM OLD.key_id
                OR NEW.key_version IS DISTINCT FROM OLD.key_version
                OR NEW.headers_json IS DISTINCT FROM OLD.headers_json
                OR NEW.evidence_ref IS DISTINCT FROM OLD.evidence_ref
                OR NEW.provider_message_id IS DISTINCT FROM OLD.provider_message_id
                OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
                OR NEW.received_at IS DISTINCT FROM OLD.received_at
                OR NEW.created_at IS DISTINCT FROM OLD.created_at
                OR NEW.classification_json IS DISTINCT FROM OLD.classification_json THEN
                RAISE EXCEPTION 'reply evidence columns are immutable' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER guard_reply_events BEFORE UPDATE OR DELETE ON reply_events "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_reply_events()"
    )

    # --- opaque unsubscribe tokens --------------------------------------------
    op.create_table(
        "unsubscribe_tokens",
        _id(),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("token_hash", sa.Text, nullable=False, unique=True),
        sa.Column("recipient_key", sa.Text, nullable=False),
        sa.Column("email_hash", sa.Text, nullable=False),
        sa.Column("policy_id", UUID, nullable=True),
        sa.Column("message_id", UUID, nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("revoked_reason", sa.Text, nullable=True),
    )
    op.create_index("ix_unsubscribe_tokens_tenant", "unsubscribe_tokens", ["tenant_id"])
    op.create_index(
        "ix_unsubscribe_tokens_tenant_message", "unsubscribe_tokens", ["tenant_id", "message_id"]
    )
    op.create_index(
        "ix_unsubscribe_tokens_tenant_email", "unsubscribe_tokens", ["tenant_id", "email_hash"]
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_unsubscribe_tokens() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'unsubscribe tokens are never deleted' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
                OR NEW.recipient_key IS DISTINCT FROM OLD.recipient_key
                OR NEW.email_hash IS DISTINCT FROM OLD.email_hash
                OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
                OR NEW.message_id IS DISTINCT FROM OLD.message_id
                OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'unsubscribe token identity columns are immutable'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.revoked_at IS NOT NULL AND (
                NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
                OR NEW.revoked_reason IS DISTINCT FROM OLD.revoked_reason
            ) THEN
                RAISE EXCEPTION 'unsubscribe token revocation is one-way'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.applied_at IS NOT NULL AND
                NEW.applied_at IS DISTINCT FROM OLD.applied_at THEN
                RAISE EXCEPTION 'unsubscribe application is one-way'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER guard_unsubscribe_tokens BEFORE UPDATE OR DELETE ON unsubscribe_tokens "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_unsubscribe_tokens()"
    )

    # --- campaigns additions ---------------------------------------------------
    op.add_column(
        "campaigns",
        sa.Column("origin", sa.Text, nullable=False, server_default=sa.text("'standard'")),
    )
    op.create_check_constraint("origin", "campaigns", "origin IN ('standard','follow_up')")
    op.add_column("campaigns", sa.Column("source_campaign_id", UUID, nullable=True))
    op.add_column("campaigns", sa.Column("source_reply_event_id", UUID, nullable=True))
    op.add_column("campaigns", sa.Column("follow_up_template_source", sa.Text, nullable=True))
    op.create_check_constraint(
        "follow_up_template_source", "campaigns",
        "follow_up_template_source IS NULL OR "
        "follow_up_template_source IN ('tenant','placeholder')",
    )
    op.create_foreign_key(
        "fk_campaigns_source_campaign", "campaigns", "campaigns",
        ["tenant_id", "source_campaign_id"], ["tenant_id", "id"],
    )
    op.create_foreign_key(
        "fk_campaigns_source_reply_event", "campaigns", "reply_events",
        ["tenant_id", "source_reply_event_id"], ["tenant_id", "id"],
    )
    op.create_index(
        "ix_campaigns_tenant_source_campaign", "campaigns", ["tenant_id", "source_campaign_id"]
    )
    op.create_index(
        "uq_campaigns_tenant_source_reply", "campaigns", ["tenant_id", "source_reply_event_id"],
        unique=True, postgresql_where=sa.text("source_reply_event_id IS NOT NULL"),
    )

    # --- messages additions ----------------------------------------------------
    op.add_column(
        "messages",
        sa.Column("origin", sa.Text, nullable=False, server_default=sa.text("'campaign'")),
    )
    op.create_check_constraint("origin", "messages", "origin IN ('campaign','follow_up')")
    op.add_column("messages", sa.Column("follow_up_reply_event_id", UUID, nullable=True))
    op.add_column("messages", sa.Column("draft_template_json", JSONB, nullable=True))
    op.add_column(
        "messages",
        sa.Column(
            "unsubscribe_link_rendered", sa.Boolean, nullable=False, server_default=sa.text("false")
        ),
    )
    op.create_foreign_key(
        "fk_messages_follow_up_reply_event", "messages", "reply_events",
        ["tenant_id", "follow_up_reply_event_id"], ["tenant_id", "id"],
    )
    op.create_index(
        "uq_messages_tenant_follow_up_reply", "messages", ["tenant_id", "follow_up_reply_event_id"],
        unique=True, postgresql_where=sa.text("follow_up_reply_event_id IS NOT NULL"),
    )
    op.create_index(
        "ix_messages_tenant_origin_state", "messages", ["tenant_id", "origin", "state"]
    )

    # --- public rate limits ----------------------------------------------------
    op.create_table(
        "public_rate_limits",
        sa.Column("bucket", sa.Text, primary_key=True),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.Integer, nullable=False, server_default=sa.text("0")),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint("count >= 0", name="count"),
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app') THEN
                GRANT SELECT, INSERT, UPDATE ON TABLE public.unsubscribe_tokens TO larcombe_app;
                GRANT SELECT, INSERT, UPDATE ON TABLE public.public_rate_limits TO larcombe_app;
                GRANT UPDATE ON TABLE public.reply_events TO larcombe_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    op.drop_table("public_rate_limits")
    op.drop_index("ix_messages_tenant_origin_state", table_name="messages")
    op.drop_index("uq_messages_tenant_follow_up_reply", table_name="messages")
    op.drop_constraint("fk_messages_follow_up_reply_event", "messages", type_="foreignkey")
    op.drop_column("messages", "unsubscribe_link_rendered")
    op.drop_column("messages", "draft_template_json")
    op.drop_column("messages", "follow_up_reply_event_id")
    op.drop_constraint("origin", "messages", type_="check")
    op.drop_column("messages", "origin")
    op.drop_index("uq_campaigns_tenant_source_reply", table_name="campaigns")
    op.drop_index("ix_campaigns_tenant_source_campaign", table_name="campaigns")
    op.drop_constraint("fk_campaigns_source_reply_event", "campaigns", type_="foreignkey")
    op.drop_constraint("fk_campaigns_source_campaign", "campaigns", type_="foreignkey")
    op.drop_constraint("follow_up_template_source", "campaigns", type_="check")
    op.drop_column("campaigns", "follow_up_template_source")
    op.drop_column("campaigns", "source_reply_event_id")
    op.drop_column("campaigns", "source_campaign_id")
    op.drop_constraint("origin", "campaigns", type_="check")
    op.drop_column("campaigns", "origin")
    op.execute("DROP TRIGGER IF EXISTS guard_unsubscribe_tokens ON unsubscribe_tokens")
    op.execute("DROP FUNCTION IF EXISTS larcombe.guard_unsubscribe_tokens()")
    op.drop_table("unsubscribe_tokens")
    op.execute("DROP TRIGGER IF EXISTS guard_reply_events ON reply_events")
    op.execute("DROP FUNCTION IF EXISTS larcombe.guard_reply_events()")
    op.execute(
        "CREATE TRIGGER forbid_mutation BEFORE UPDATE OR DELETE ON reply_events "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.forbid_mutation()"
    )
    op.drop_index("ix_reply_events_tenant_processed_at", table_name="reply_events")
    op.drop_index("uq_reply_events_tenant_idempotency", table_name="reply_events")
    op.drop_column("reply_events", "classification_json")
    op.drop_column("reply_events", "subject_enc")
    op.drop_column("reply_events", "from_email_enc")
    op.drop_column("reply_events", "reply_matches_recipient")
    op.drop_column("reply_events", "processed_at")
