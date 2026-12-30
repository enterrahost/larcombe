"""G7 audit hash chain: metadata, heads, trigger and one-way initialization."""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_g7_audit_chain"
down_revision: str | None = "0004_g6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    op.add_column("audit_log", sa.Column("hash_key_version", sa.Integer, nullable=True))
    op.create_check_constraint(
        "ck_audit_log_chain_fields",
        "audit_log",
        "(prev_hash IS NULL AND hash IS NULL AND hash_key_version IS NULL) OR "
        "(prev_hash IS NOT NULL AND hash IS NOT NULL AND hash_key_version IS NOT NULL "
        "AND hash_key_version > 0 AND octet_length(prev_hash) = 32 "
        "AND octet_length(hash) = 32)",
    )
    op.create_index(
        "ix_audit_log_global_id", "audit_log", ["id"],
        postgresql_where=sa.text("tenant_id IS NULL"),
    )
    op.create_table(
        "audit_chain_heads",
        sa.Column("chain_key", sa.Text, primary_key=True),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=True),
        sa.Column("last_id", sa.BigInteger, nullable=True),
        sa.Column("last_hash", postgresql.BYTEA, nullable=True),
        sa.Column("row_count", sa.BigInteger, nullable=False, server_default=sa.text("0")),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "(row_count = 0 AND last_id IS NULL AND last_hash IS NULL) OR "
            "(row_count > 0 AND last_id IS NOT NULL AND octet_length(last_hash) = 32)",
            name="ck_audit_chain_heads_count",
        ),
        sa.CheckConstraint(
            "(tenant_id IS NULL AND chain_key = 'global') OR "
            "(tenant_id IS NOT NULL AND chain_key = 'tenant:' || tenant_id::text)",
            name="ck_audit_chain_heads_tenant",
        ),
        sa.CheckConstraint("row_count >= 0", name="ck_audit_chain_heads_nonnegative"),
    )
    op.execute("ALTER TABLE audit_chain_heads ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_chain_heads FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY audit_chain_heads_access ON audit_chain_heads
        USING (tenant_id IS NULL OR tenant_id = larcombe.current_tenant_id())
        WITH CHECK (tenant_id IS NULL OR tenant_id = larcombe.current_tenant_id())
        """
    )
    op.create_table(
        "audit_meta",
        sa.Column("id", sa.SmallInteger, primary_key=True),
        sa.Column("initialized", sa.Boolean, nullable=False, server_default=sa.text("false")),
        sa.Column("initialized_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("audit_key_version_at_init", sa.Integer, nullable=True),
        sa.CheckConstraint("id = 1", name="ck_audit_meta_singleton"),
    )
    op.execute("INSERT INTO audit_meta (id, initialized) VALUES (1, false)")
    # The migration runs as the owner. Temporarily NO FORCE RLS so the
    # emptiness check sees tenant and global rows, then restore FORCE.
    op.execute("ALTER TABLE audit_log NO FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        DO $$
        DECLARE cnt bigint;
        BEGIN
            SELECT count(*) INTO cnt FROM public.audit_log;
            IF cnt = 0 THEN
                UPDATE public.audit_meta
                SET initialized = true, initialized_at = now()
                WHERE id = 1;
            END IF;
        END
        $$
        """
    )
    op.execute("ALTER TABLE audit_log FORCE ROW LEVEL SECURITY")

    op.execute(
        """
        CREATE FUNCTION larcombe.guard_audit_chain_heads() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'audit chain heads are never deleted' USING ERRCODE = '55000';
            END IF;
            IF TG_OP = 'INSERT' THEN
                RETURN NEW;
            END IF;
            IF NEW.chain_key IS DISTINCT FROM OLD.chain_key
                OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
                RAISE EXCEPTION 'audit chain head identity is immutable' USING ERRCODE = '55000';
            END IF;
            IF NEW.row_count < OLD.row_count THEN
                RAISE EXCEPTION 'audit chain head row_count cannot move backwards'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.last_id IS NOT NULL AND (NEW.last_id IS NULL OR NEW.last_id < OLD.last_id) THEN
                RAISE EXCEPTION 'audit chain head cannot move backwards' USING ERRCODE = '55000';
            END IF;
            IF OLD.last_id IS NOT NULL AND NEW.last_id = OLD.last_id
                AND NEW.last_hash IS DISTINCT FROM OLD.last_hash THEN
                RAISE EXCEPTION 'audit chain head hash for the same id is immutable'
                    USING ERRCODE = '55000';
            END IF;
            IF OLD.last_hash IS NOT NULL AND NEW.last_id = OLD.last_id
                AND NEW.last_hash IS DISTINCT FROM OLD.last_hash THEN
                RAISE EXCEPTION 'audit chain head hash for the same id is immutable'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER guard_audit_chain_heads BEFORE UPDATE OR DELETE ON audit_chain_heads "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_audit_chain_heads()"
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_audit_log() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = public, pg_temp AS $$
        DECLARE
            ck text;
            h_id bigint;
            h_hash bytea;
            h_count bigint;
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'audit_log is append-only: DELETE is not allowed'
                    USING ERRCODE = '55000';
            END IF;
            IF TG_OP = 'UPDATE' THEN
                IF OLD.hash IS NULL AND NEW.hash IS NOT NULL
                    AND NEW.prev_hash IS NOT NULL AND NEW.hash_key_version IS NOT NULL
                    AND octet_length(NEW.prev_hash) = 32 AND octet_length(NEW.hash) = 32
                    AND NEW.hash_key_version > 0
                    AND (to_jsonb(NEW) - 'prev_hash' - 'hash' - 'hash_key_version')
                        = (to_jsonb(OLD) - 'prev_hash' - 'hash' - 'hash_key_version') THEN
                    RETURN NEW;
                END IF;
                RAISE EXCEPTION 'audit_log is append-only: UPDATE is not allowed'
                    USING ERRCODE = '55000';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM public.audit_meta WHERE id = 1 AND initialized = true
            ) THEN
                RAISE EXCEPTION 'audit chain is not initialized' USING ERRCODE = '55000';
            END IF;
            IF NEW.prev_hash IS NULL OR NEW.hash IS NULL OR NEW.hash_key_version IS NULL
                OR octet_length(NEW.prev_hash) <> 32 OR octet_length(NEW.hash) <> 32
                OR NEW.hash_key_version <= 0 THEN
                RAISE EXCEPTION 'audit row must carry a complete chain hash'
                    USING ERRCODE = '55000';
            END IF;
            ck := CASE WHEN NEW.tenant_id IS NULL THEN 'global'
                       ELSE 'tenant:' || NEW.tenant_id::text END;
            PERFORM pg_advisory_xact_lock(hashtextextended('larcombe:audit:' || ck, 0));
            INSERT INTO public.audit_chain_heads (chain_key, tenant_id, row_count)
            VALUES (ck, NEW.tenant_id, 0)
            ON CONFLICT (chain_key) DO NOTHING;
            SELECT last_id, last_hash, row_count INTO h_id, h_hash, h_count
            FROM public.audit_chain_heads WHERE chain_key = ck FOR UPDATE;
            IF NEW.prev_hash IS DISTINCT FROM
                COALESCE(h_hash, decode(repeat('00', 32), 'hex')) THEN
                RAISE EXCEPTION 'audit row prev_hash does not match chain head'
                    USING ERRCODE = '55000';
            END IF;
            IF h_id IS NOT NULL AND NEW.id <= h_id THEN
                RAISE EXCEPTION 'audit row id must advance the chain'
                    USING ERRCODE = '55000';
            END IF;
            UPDATE public.audit_chain_heads
            SET last_id = NEW.id, last_hash = NEW.hash, row_count = h_count + 1,
                tenant_id = NEW.tenant_id, updated_at = now()
            WHERE chain_key = ck;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute("DROP TRIGGER IF EXISTS forbid_mutation ON audit_log")
    op.execute(
        "CREATE TRIGGER guard_audit_log BEFORE INSERT OR UPDATE OR DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_audit_log()"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app') THEN
                GRANT SELECT ON TABLE public.audit_meta TO larcombe_app;
                GRANT SELECT ON TABLE public.audit_chain_heads TO larcombe_app;
                REVOKE UPDATE, DELETE ON TABLE public.audit_log FROM larcombe_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_audit') THEN
                GRANT USAGE ON SCHEMA public TO larcombe_audit;
                GRANT SELECT ON TABLE public.tenants, public.alembic_version,
                    public.audit_meta, public.audit_chain_heads, public.audit_log
                    TO larcombe_audit;
                GRANT SELECT, INSERT, UPDATE ON TABLE public.audit_log TO larcombe_audit;
                GRANT SELECT, INSERT, UPDATE ON TABLE public.audit_chain_heads TO larcombe_audit;
                GRANT SELECT, UPDATE ON TABLE public.audit_meta TO larcombe_audit;
                GRANT USAGE, SELECT ON SEQUENCE public.audit_log_id_seq TO larcombe_audit;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_backup') THEN
                GRANT USAGE ON SCHEMA public TO larcombe_backup;
                GRANT SELECT ON ALL TABLES IN SCHEMA public TO larcombe_backup;
                GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO larcombe_backup;
            END IF;
        END
        $$
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL search_path = public")
    op.execute("DROP TRIGGER IF EXISTS guard_audit_log ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS larcombe.guard_audit_log()")
    op.execute("ALTER TABLE audit_log NO FORCE ROW LEVEL SECURITY")
    op.execute(
        "UPDATE audit_log SET prev_hash = NULL, hash = NULL, hash_key_version = NULL"
    )
    op.execute("ALTER TABLE audit_log FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE TRIGGER forbid_mutation BEFORE UPDATE OR DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.forbid_mutation()"
    )
    op.execute("DROP TRIGGER IF EXISTS guard_audit_chain_heads ON audit_chain_heads")
    op.execute("DROP FUNCTION IF EXISTS larcombe.guard_audit_chain_heads()")
    op.drop_table("audit_meta")
    op.drop_table("audit_chain_heads")
    op.drop_index("ix_audit_log_global_id", table_name="audit_log")
    op.drop_constraint("ck_audit_log_chain_fields", "audit_log", type_="check")
    op.drop_column("audit_log", "hash_key_version")
