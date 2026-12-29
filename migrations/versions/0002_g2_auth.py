"""G2 auth tables: sessions, passkeys, TOTP, recovery codes, invites, attempts, challenges.

Revision ID: 0002_g2_auth
Revises: 0001_g1
Create Date: 2026-12-29
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_g2_auth"
down_revision: str | None = "0001_g1"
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
    """Create the seven G2 auth tables, guards, indexes and runtime grants."""
    op.execute("SET LOCAL search_path = public")

    op.create_table(
        "invites",
        _id(),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("email_hash", sa.Text, nullable=False),
        sa.Column("token_hash", sa.Text, nullable=False, unique=True),
        sa.Column("role", sa.Text, nullable=False),
        sa.Column("created_by", UUID, nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        _ts("created_at"),
        sa.CheckConstraint("role IN ('owner','operator','viewer')", name="ck_invites_role"),
    )
    op.create_index(
        "uq_invites_active_tenant_email",
        "invites",
        ["tenant_id", "email_hash"],
        unique=True,
        postgresql_where=sa.text("used_at IS NULL AND revoked_at IS NULL"),
    )
    op.create_index(
        "ix_invites_tenant_email_hash", "invites", ["tenant_id", "email_hash"]
    )

    op.create_table(
        "sessions",
        _id(),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("user_id", UUID, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("membership_id", UUID, nullable=False),
        sa.Column("token_hash", sa.Text, nullable=False, unique=True),
        _ts("created_at"),
        _ts("last_seen_at"),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("elevated_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.Text, nullable=True),
        sa.Column(
            "enrolment_pending", sa.Boolean, nullable=False, server_default=sa.text("false")
        ),
        sa.Column("invite_id", UUID, sa.ForeignKey("invites.id"), nullable=True),
        sa.Column("ip", postgresql.INET, nullable=True),
        sa.Column("user_agent", sa.Text, nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id", "membership_id"],
            ["memberships.tenant_id", "memberships.user_id", "memberships.id"],
            ondelete="RESTRICT",
        ),
    )
    op.create_index("ix_sessions_tenant_user", "sessions", ["tenant_id", "user_id"])
    op.create_index("ix_sessions_user", "sessions", ["user_id"])
    op.create_index("ix_sessions_idle_expires_at", "sessions", ["idle_expires_at"])
    op.create_index(
        "ix_sessions_absolute_expires_at", "sessions", ["absolute_expires_at"]
    )

    op.create_table(
        "passkey_credentials",
        _id(),
        sa.Column("user_id", UUID, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("credential_id", sa.Text, nullable=False, unique=True),
        sa.Column("public_key", postgresql.BYTEA, nullable=False),
        sa.Column("sign_count", sa.BigInteger, nullable=False, server_default=sa.text("0")),
        sa.Column("transports", postgresql.ARRAY(sa.Text), nullable=True),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("aaguid", sa.Text, nullable=True),
        sa.Column("backup_eligible", sa.Boolean, nullable=True),
        sa.Column("backup_state", sa.Boolean, nullable=True),
        _ts("created_at"),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_passkey_credentials_user", "passkey_credentials", ["user_id"])

    op.create_table(
        "totp_secrets",
        _id(),
        sa.Column(
            "user_id", UUID, sa.ForeignKey("users.id"), nullable=False, unique=True
        ),
        sa.Column("secret_enc", postgresql.BYTEA, nullable=False),
        sa.Column("key_id", sa.Text, nullable=False),
        sa.Column("key_version", sa.Integer, nullable=False, server_default=sa.text("1")),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_step", sa.BigInteger, nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
    )

    op.create_table(
        "recovery_codes",
        _id(),
        sa.Column("user_id", UUID, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("code_hash", sa.Text, nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        _ts("created_at"),
    )
    op.create_index(
        "ix_recovery_codes_unused_user",
        "recovery_codes",
        ["user_id"],
        postgresql_where=sa.text("used_at IS NULL"),
    )

    op.create_table(
        "login_attempts",
        sa.Column("id", sa.BigInteger, sa.Identity(always=True), primary_key=True),
        sa.Column("tenant_id", UUID, nullable=True),
        sa.Column("user_id", UUID, nullable=True),
        sa.Column("email_hash", sa.Text, nullable=True),
        sa.Column("ip", postgresql.INET, nullable=True),
        sa.Column("user_agent", sa.Text, nullable=True),
        sa.Column("method", sa.Text, nullable=False),
        sa.Column("outcome", sa.Text, nullable=False),
        sa.Column("reason_code", sa.Text, nullable=True),
        _ts("created_at"),
        sa.CheckConstraint(
            "method IN ('passkey','totp','recovery')", name="ck_login_attempts_method"
        ),
        sa.CheckConstraint(
            "outcome IN ('success','failure')", name="ck_login_attempts_outcome"
        ),
    )
    op.create_index(
        "ix_login_attempts_user_created_at", "login_attempts", ["user_id", "created_at"]
    )
    op.create_index(
        "ix_login_attempts_email_created_at",
        "login_attempts",
        ["email_hash", "created_at"],
    )
    op.create_index(
        "ix_login_attempts_ip_created_at", "login_attempts", ["ip", "created_at"]
    )

    op.create_table(
        "auth_challenges",
        _id(),
        sa.Column("user_id", UUID, nullable=True),
        sa.Column("invite_id", UUID, nullable=True),
        sa.Column("purpose", sa.Text, nullable=False),
        sa.Column("challenge", sa.Text, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        _ts("created_at"),
        sa.CheckConstraint(
            "purpose IN ('passkey_register','passkey_login','step_up_passkey')",
            name="ck_auth_challenges_purpose",
        ),
    )
    op.create_index("ix_auth_challenges_expires_at", "auth_challenges", ["expires_at"])

    # --- guard trigger functions -------------------------------------------
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_sessions() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'sessions are never deleted' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.user_id IS DISTINCT FROM OLD.user_id
                OR NEW.membership_id IS DISTINCT FROM OLD.membership_id
                OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
                OR NEW.created_at IS DISTINCT FROM OLD.created_at
                OR NEW.absolute_expires_at IS DISTINCT FROM OLD.absolute_expires_at
                OR NEW.invite_id IS DISTINCT FROM OLD.invite_id
                OR NEW.ip IS DISTINCT FROM OLD.ip
                OR NEW.user_agent IS DISTINCT FROM OLD.user_agent THEN
                RAISE EXCEPTION 'sessions immutable columns changed' USING ERRCODE = '55000';
            END IF;
            IF NEW.enrolment_pending IS DISTINCT FROM OLD.enrolment_pending
                AND NOT (OLD.enrolment_pending AND NOT NEW.enrolment_pending) THEN
                RAISE EXCEPTION 'enrolment_pending can only move true to false'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_passkey_credentials() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'passkey credentials are never deleted' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.user_id IS DISTINCT FROM OLD.user_id
                OR NEW.credential_id IS DISTINCT FROM OLD.credential_id
                OR NEW.public_key IS DISTINCT FROM OLD.public_key
                OR NEW.transports IS DISTINCT FROM OLD.transports
                OR NEW.aaguid IS DISTINCT FROM OLD.aaguid
                OR NEW.backup_eligible IS DISTINCT FROM OLD.backup_eligible
                OR NEW.backup_state IS DISTINCT FROM OLD.backup_state
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'passkey credential identity columns are immutable'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_totp_secrets() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'totp secrets are never deleted' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.user_id IS DISTINCT FROM OLD.user_id
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'totp secret identity columns are immutable'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_recovery_codes() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'recovery codes are never deleted' USING ERRCODE = '55000';
            END IF;
            IF OLD.used_at IS NOT NULL THEN
                RAISE EXCEPTION 'a used recovery code is immutable' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.user_id IS DISTINCT FROM OLD.user_id
                OR NEW.code_hash IS DISTINCT FROM OLD.code_hash
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'recovery code identity columns are immutable'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_invites() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'invites are never deleted' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                OR NEW.email_hash IS DISTINCT FROM OLD.email_hash
                OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
                OR NEW.role IS DISTINCT FROM OLD.role
                OR NEW.created_by IS DISTINCT FROM OLD.created_by
                OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'invite identity columns are immutable' USING ERRCODE = '55000';
            END IF;
            IF OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at THEN
                RAISE EXCEPTION 'invite used_at cannot change once set' USING ERRCODE = '55000';
            END IF;
            IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                RAISE EXCEPTION 'invite revoked_at cannot change once set' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION larcombe.guard_auth_challenges() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'auth challenges are never deleted' USING ERRCODE = '55000';
            END IF;
            IF OLD.consumed_at IS NOT NULL THEN
                RAISE EXCEPTION 'a consumed challenge is immutable' USING ERRCODE = '55000';
            END IF;
            IF NEW.id IS DISTINCT FROM OLD.id
                OR NEW.user_id IS DISTINCT FROM OLD.user_id
                OR NEW.invite_id IS DISTINCT FROM OLD.invite_id
                OR NEW.purpose IS DISTINCT FROM OLD.purpose
                OR NEW.challenge IS DISTINCT FROM OLD.challenge
                OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
                OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'challenge identity columns are immutable' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )

    op.execute(
        "CREATE TRIGGER guard_sessions BEFORE UPDATE OR DELETE ON sessions "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_sessions()"
    )
    op.execute(
        "CREATE TRIGGER guard_passkey_credentials BEFORE UPDATE OR DELETE ON passkey_credentials "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_passkey_credentials()"
    )
    op.execute(
        "CREATE TRIGGER guard_totp_secrets BEFORE UPDATE OR DELETE ON totp_secrets "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_totp_secrets()"
    )
    op.execute(
        "CREATE TRIGGER guard_recovery_codes BEFORE UPDATE OR DELETE ON recovery_codes "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_recovery_codes()"
    )
    op.execute(
        "CREATE TRIGGER guard_invites BEFORE UPDATE OR DELETE ON invites "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_invites()"
    )
    op.execute(
        "CREATE TRIGGER guard_auth_challenges BEFORE UPDATE OR DELETE ON auth_challenges "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.guard_auth_challenges()"
    )
    op.execute(
        "CREATE TRIGGER forbid_mutation BEFORE UPDATE OR DELETE ON login_attempts "
        "FOR EACH ROW EXECUTE FUNCTION larcombe.forbid_mutation()"
    )

    # --- runtime grants when larcombe_app exists ---------------------------
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app') THEN
                GRANT USAGE ON SCHEMA public TO larcombe_app;
                GRANT SELECT, INSERT, UPDATE ON TABLE
                    public.sessions, public.passkey_credentials, public.totp_secrets,
                    public.recovery_codes, public.auth_challenges TO larcombe_app;
                GRANT SELECT, UPDATE ON TABLE public.invites TO larcombe_app;
                GRANT SELECT, INSERT ON TABLE public.login_attempts TO larcombe_app;
                GRANT USAGE, SELECT ON SEQUENCE public.login_attempts_id_seq TO larcombe_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    """Drop triggers, functions and auth tables in reverse dependency order."""
    op.execute("SET LOCAL search_path = public")
    for table, trigger in (
        ("login_attempts", "forbid_mutation"),
        ("auth_challenges", "guard_auth_challenges"),
        ("invites", "guard_invites"),
        ("recovery_codes", "guard_recovery_codes"),
        ("totp_secrets", "guard_totp_secrets"),
        ("passkey_credentials", "guard_passkey_credentials"),
        ("sessions", "guard_sessions"),
    ):
        op.execute(f"DROP TRIGGER IF EXISTS {trigger} ON {table}")
    for function in (
        "guard_auth_challenges",
        "guard_invites",
        "guard_recovery_codes",
        "guard_totp_secrets",
        "guard_passkey_credentials",
        "guard_sessions",
    ):
        op.execute(f"DROP FUNCTION IF EXISTS larcombe.{function}()")
    for table in (
        "sessions",
        "passkey_credentials",
        "totp_secrets",
        "recovery_codes",
        "auth_challenges",
        "login_attempts",
        "invites",
    ):
        op.drop_table(table)
