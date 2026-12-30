"""G7 per-tenant data-encryption keys (wrapped DEKs) and guards."""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_g7_encryption"
down_revision: str | None = "0005_g7_audit_chain"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
BYTEA = postgresql.BYTEA


def upgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    op.create_table(
        "tenant_data_keys",
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("key_version", sa.Integer, nullable=False),
        sa.Column("wrapped_key", BYTEA, nullable=False),
        sa.Column("wrap_key_id", sa.Text, nullable=False),
        sa.Column("wrap_key_version", sa.Integer, nullable=False),
        sa.Column("state", sa.Text, nullable=False, server_default=sa.text("'active'")),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", UUID, nullable=True),
        sa.PrimaryKeyConstraint("tenant_id", "key_version"),
        sa.CheckConstraint("key_version > 0", name="ck_tenant_data_keys_version"),
        sa.CheckConstraint(
            "wrap_key_version > 0", name="ck_tenant_data_keys_wrap_version"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) = 60", name="ck_tenant_data_keys_wrapped_len"
        ),
        sa.CheckConstraint(
            "state IN ('active','retired')", name="ck_tenant_data_keys_state"
        ),
        sa.CheckConstraint(
            "(state = 'active' AND retired_at IS NULL) OR "
            "(state = 'retired' AND retired_at IS NOT NULL)",
            name="ck_tenant_data_keys_retired",
        ),
    )
    op.create_index(
        "uq_tenant_data_keys_active", "tenant_data_keys", ["tenant_id"],
        unique=True, postgresql_where=sa.text("state = 'active'"),
    )
    op.execute("ALTER TABLE tenant_data_keys ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_data_keys FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON tenant_data_keys
        USING (tenant_id = larcombe.current_tenant_id())
        WITH CHECK (tenant_id = larcombe.current_tenant_id())
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_tenant_data_keys() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'tenant data keys are never deleted' USING ERRCODE = '55000';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'active' OR NEW.retired_at IS NOT NULL THEN
                    RAISE EXCEPTION 'new tenant data keys must start active'
                        USING ERRCODE = '55000';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.key_version IS DISTINCT FROM OLD.key_version
                OR NEW.wrapped_key IS DISTINCT FROM OLD.wrapped_key
                OR NEW.wrap_key_id IS DISTINCT FROM OLD.wrap_key_id
                OR NEW.wrap_key_version IS DISTINCT FROM OLD.wrap_key_version
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'tenant data key material and identity are immutable'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.state = 'retired' AND NEW.state IS DISTINCT FROM OLD.state THEN
                RAISE EXCEPTION 'tenant data key retirement is one-way'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.activated_at IS NOT NULL
                AND NEW.activated_at IS DISTINCT FROM OLD.activated_at THEN
                RAISE EXCEPTION 'tenant data key activation is one-way'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at THEN
                RAISE EXCEPTION 'tenant data key retirement timestamp is one-way'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.state = 'active' AND NEW.retired_at IS NOT NULL THEN
                RAISE EXCEPTION 'active key cannot have retired_at'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.state = 'retired' AND NEW.retired_at IS NULL THEN
                RAISE EXCEPTION 'retired key requires retired_at'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER guard_tenant_data_keys BEFORE INSERT OR UPDATE OR DELETE "
        "ON tenant_data_keys FOR EACH ROW EXECUTE FUNCTION larcombe.guard_tenant_data_keys()"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app') THEN
                GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_data_keys TO larcombe_app;
                REVOKE DELETE ON TABLE public.tenant_data_keys FROM larcombe_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_audit') THEN
                GRANT SELECT ON TABLE public.tenant_data_keys TO larcombe_audit;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_backup') THEN
                GRANT SELECT ON TABLE public.tenant_data_keys TO larcombe_backup;
            END IF;
        END
        $$
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    op.execute("DROP TRIGGER IF EXISTS guard_tenant_data_keys ON tenant_data_keys")
    op.execute("DROP FUNCTION IF EXISTS larcombe.guard_tenant_data_keys()")
    op.drop_table("tenant_data_keys")
