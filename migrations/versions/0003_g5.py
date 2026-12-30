"""G5 worker tokens, worker IP allowlist and message dispatch columns (ADR 0007 §2)."""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_g5"
down_revision: str | None = "0002_g2_auth"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)


def _id() -> sa.Column:
    return sa.Column("id", UUID, primary_key=True, server_default=sa.text("gen_random_uuid()"))


def _ts(name: str, *, nullable: bool = False) -> sa.Column:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=sa.text("now()") if not nullable else None,
    )


def upgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    op.create_table(
        "worker_tokens",
        _id(),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("token_hash", sa.Text, nullable=False, unique=True),
        sa.Column("token_hint", sa.Text, nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text), nullable=False),
        sa.Column("created_by", UUID, nullable=True),
        _ts("created_at"),
        _ts("last_used_at", nullable=True),
        _ts("revoked_at", nullable=True),
        sa.Column("revoked_reason", sa.Text, nullable=True),
        sa.Column("rotated_from", UUID, nullable=True),
        _ts("rate_window_started_at", nullable=True),
        sa.Column("rate_window_count", sa.Integer, nullable=False, server_default=sa.text("0")),
        sa.CheckConstraint(
            "cardinality(scopes) > 0 AND scopes <@ "
            "ARRAY['outbox:read','delivery:write','replies:write']::text[]",
            name="scopes",
        ),
        sa.CheckConstraint("rate_window_count >= 0", name="rate_window_count"),
    )
    op.create_index("ix_worker_tokens_tenant", "worker_tokens", ["tenant_id"])
    op.create_index(
        "ix_worker_tokens_tenant_revoked", "worker_tokens", ["tenant_id", "revoked_at"]
    )

    op.create_table(
        "worker_ip_allowlist",
        _id(),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("cidr", postgresql.CIDR, nullable=False),
        sa.Column("note", sa.Text, nullable=True),
        sa.Column("created_by", UUID, nullable=True),
        _ts("created_at"),
        sa.UniqueConstraint("tenant_id", "cidr", name="uq_worker_ip_allowlist_tenant_cidr"),
    )
    op.create_index("ix_worker_ip_allowlist_tenant", "worker_ip_allowlist", ["tenant_id"])
    op.execute("ALTER TABLE worker_ip_allowlist ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE worker_ip_allowlist FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON worker_ip_allowlist "
        "USING (tenant_id = larcombe.current_tenant_id()) "
        "WITH CHECK (tenant_id = larcombe.current_tenant_id())"
    )

    op.add_column("messages", sa.Column("approved_by", UUID, nullable=True))
    op.add_column("messages", sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "messages",
        sa.Column("attempt_count", sa.Integer, nullable=False, server_default=sa.text("0")),
    )
    op.create_check_constraint("attempt_count", "messages", "attempt_count >= 0")
    op.create_index(
        "ix_messages_tenant_state_scheduled", "messages", ["tenant_id", "state", "scheduled_at"]
    )
    op.create_index("ix_messages_tenant_dispatched_at", "messages", ["tenant_id", "dispatched_at"])

    op.execute(
        """
        CREATE FUNCTION larcombe.guard_worker_tokens() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'worker tokens are never deleted' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
                OR NEW.token_hint IS DISTINCT FROM OLD.token_hint
                OR NEW.created_by IS DISTINCT FROM OLD.created_by
                OR NEW.created_at IS DISTINCT FROM OLD.created_at
                OR NEW.rotated_from IS DISTINCT FROM OLD.rotated_from
                OR NEW.name IS DISTINCT FROM OLD.name
                OR NEW.scopes IS DISTINCT FROM OLD.scopes THEN
                RAISE EXCEPTION 'worker token identity columns are immutable'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.revoked_at IS NOT NULL AND (
                NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
                OR NEW.revoked_reason IS DISTINCT FROM OLD.revoked_reason
            ) THEN
                RAISE EXCEPTION 'worker token revocation is one-way' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER guard_worker_tokens BEFORE UPDATE OR DELETE ON worker_tokens "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_worker_tokens()"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app') THEN
                GRANT SELECT, INSERT, UPDATE ON TABLE public.worker_tokens TO larcombe_app;
                GRANT SELECT, INSERT, DELETE ON TABLE public.worker_ip_allowlist TO larcombe_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    op.execute("DROP TRIGGER IF EXISTS guard_worker_tokens ON worker_tokens")
    op.execute("DROP FUNCTION IF EXISTS larcombe.guard_worker_tokens()")
    op.drop_index("ix_messages_tenant_dispatched_at", table_name="messages")
    op.drop_index("ix_messages_tenant_state_scheduled", table_name="messages")
    op.drop_constraint("attempt_count", "messages", type_="check")
    op.drop_column("messages", "attempt_count")
    op.drop_column("messages", "approved_at")
    op.drop_column("messages", "approved_by")
    op.drop_table("worker_ip_allowlist")
    op.drop_index("ix_worker_tokens_tenant_revoked", table_name="worker_tokens")
    op.drop_index("ix_worker_tokens_tenant", table_name="worker_tokens")
    op.drop_table("worker_tokens")
