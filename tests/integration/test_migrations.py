"""G1 migration checks: empty DB -> head, schema objects, RLS, triggers, grants, downgrade."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import inspect, text

from larcombe_core.db.base import Base

pytestmark = pytest.mark.gate_g1

ROOT = Path(__file__).resolve().parents[2]


def _alembic_config(url: str) -> AlembicConfig:
    cfg = AlembicConfig(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg

G1_TABLES = {
    "tenants",
    "users",
    "memberships",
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
}

RLS_TABLES = (G1_TABLES - {"tenants", "users", "memberships"}) | {"worker_ip_allowlist"}

APPEND_ONLY_TABLES = {
    "audit_log",
    "ledger_never_mail",
    "ledger_consent",
    "compliance_events",
    "delivery_events",
    "reply_events",
}

REQUIRED_COLUMNS = {
    "tenants": {"slug", "display_name", "legal_name", "registration_number", "address",
                "sending_domains", "status", "status_reason", "status_changed_at",
                "status_changed_by"},
    "users": {"email_enc", "email_hash", "display_name", "status", "key_id", "key_version"},
    "memberships": {"tenant_id", "user_id", "role", "status"},
    "company_aliases": {"tenant_id", "domain", "canonical_company_key", "note", "created_by",
                        "deactivated_at"},
    "lists": {"tenant_id", "name", "policy_id"},
    "contacts": {"tenant_id", "email_enc", "email_hash", "first_name_enc", "last_name_enc",
                 "company_enc", "company_key", "country", "key_id", "key_version"},
    "list_memberships": {"tenant_id", "list_id", "contact_id"},
    "compliance_policies": {"tenant_id", "name", "module_id", "module_version",
                            "module_contract_version", "strictness", "sticky_mark", "config_json",
                            "created_by", "disabled_at"},
    "campaigns": {"tenant_id", "list_id", "policy_id", "name", "template_json", "message_kind",
                  "status", "paused_at", "pause_reason"},
    "messages": {"tenant_id", "campaign_id", "contact_id", "policy_id", "message_kind", "state",
                 "subject_enc", "body_enc", "key_id", "key_version", "scheduled_at",
                 "lease_expires_at", "next_available_at", "dispatched_at", "sent_at",
                 "provider_message_id", "idempotency_key", "error", "sending_domain"},
    "delivery_events": {"tenant_id", "message_id", "status", "definitive",
                        "provider_message_id", "idempotency_key", "raw_json", "reported_at"},
    "reply_events": {"tenant_id", "message_id", "from_email_hash", "intent", "body_enc",
                     "key_id", "key_version", "headers_json", "evidence_ref",
                     "provider_message_id", "idempotency_key", "received_at"},
    "settings": {"tenant_id", "key", "value_json", "updated_by", "updated_at"},
    "audit_log": {"id", "tenant_id", "actor_type", "actor_id", "action", "target_type",
                  "target_id", "before_json", "after_json", "reason", "request_id", "ip",
                  "user_agent", "prev_hash", "hash", "created_at"},
    "compliance_events": {"id", "tenant_id", "policy_id", "module_id", "module_version",
                          "message_id", "event_type", "decision", "reason_code", "explanation",
                          "source_ids", "effects_json", "actor_type", "actor_id", "request_id",
                          "created_at"},
    "ledger_one_shot": {"tenant_id", "recipient_key", "email_hash", "channel", "sending_domain",
                        "policy_id", "message_id", "state", "consumed_outcome", "claimed_at",
                        "consumed_at", "released_at", "release_reason"},
    "ledger_never_mail": {"tenant_id", "recipient_scope", "recipient_key", "reason", "channel",
                          "evidence_ref", "message_id", "reply_event_id", "created_by"},
    "ledger_send_hold": {"tenant_id", "email_hash", "recipient_key", "policy_id", "module_id",
                         "module_version", "channel", "sending_domain", "message_id",
                         "one_shot_id", "state", "held_at", "lifted_at", "lift_reply_event_id",
                         "lift_evidence_ref", "lifted_by"},
    "ledger_consent": {"tenant_id", "email_hash", "recipient_key", "channel", "scope",
                       "granted_at", "reply_event_id", "evidence_ref", "wording_version",
                       "module_id", "module_version", "created_by"},
    "ledger_marks": {"tenant_id", "recipient_key", "recipient_scope", "mark", "source_list_id",
                     "actor_type", "actor_id", "evidence_ref", "marked_at"},
}


def test_upgrade_head_creates_every_table_and_column(owner_engine) -> None:
    """Every ADR 0003 G1 table and required column exists after upgrade head."""
    inspector = inspect(owner_engine)
    tables = set(inspector.get_table_names())
    assert G1_TABLES <= tables
    for table, columns in REQUIRED_COLUMNS.items():
        present = {column["name"] for column in inspector.get_columns(table)}
        assert columns <= present, f"{table} missing {columns - present}"


def test_models_match_migrated_schema(owner_engine) -> None:
    """The SQLAlchemy models and the migration describe the same tables and columns."""
    inspector = inspect(owner_engine)
    for table in G1_TABLES:
        model_columns = {c.name: c for c in Base.metadata.tables[table].columns}
        db_columns = {c["name"]: c for c in inspector.get_columns(table)}
        assert set(model_columns) == set(db_columns), f"column drift in {table}"
        for name, column in model_columns.items():
            assert column.nullable == db_columns[name]["nullable"], (
                f"nullability drift {table}.{name}"
            )


def test_rls_is_enabled_and_forced_on_tenant_tables(owner_engine) -> None:
    """Every tenant-owned G1 table has RLS enabled and forced; identity tables are exempt."""
    with owner_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relkind = 'r'"
            )
        ).all()
    state = {name: (enabled, forced) for name, enabled, forced in rows}
    for table in RLS_TABLES:
        assert state[table] == (True, True), table
    for table in ("tenants", "users", "memberships"):
        assert state[table] == (False, False), f"{table} is identity and must be exempt"


def test_rls_policies_and_triggers_exist(owner_engine) -> None:
    """Tenant isolation policies, the global audit insert policy and all triggers exist."""
    with owner_engine.connect() as conn:
        policies = {
            (table, name)
            for table, name in conn.execute(
                text("SELECT tablename, policyname FROM pg_policies WHERE schemaname = 'public'")
            ).all()
        }
        triggers = {
            (table, name)
            for table, name in conn.execute(
                text(
                    "SELECT event_object_table, trigger_name FROM information_schema.triggers "
                    "WHERE trigger_schema = 'public'"
                )
            ).all()
        }
    for table in RLS_TABLES:
        assert (table, "tenant_isolation") in policies, table
    assert ("audit_log", "audit_global_insert") in policies
    for table in APPEND_ONLY_TABLES:
        if table == "reply_events":
            # G6 allows only the one-way processed_at/reply_matches_recipient update.
            assert (table, "guard_reply_events") in triggers, table
        else:
            assert (table, "forbid_mutation") in triggers, table
    assert ("ledger_marks", "guard_ledger_marks") in triggers
    assert ("ledger_one_shot", "guard_ledger_one_shot") in triggers
    assert ("ledger_send_hold", "guard_ledger_send_hold") in triggers


def test_app_role_grants_match_adr(owner_engine) -> None:
    """larcombe_app has no UPDATE/DELETE on append-only rows and no DDL."""
    with owner_engine.connect() as conn:
        def privilege(table: str, action: str) -> bool:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege('larcombe_app', :tbl, :action)"),
                    {"tbl": f"public.{table}", "action": action},
                ).scalar()
            )

        for table in APPEND_ONLY_TABLES:
            assert privilege(table, "SELECT")
            assert privilege(table, "INSERT")
            if table == "reply_events":
                # G6 grants only the guarded one-way processed_at update.
                assert privilege(table, "UPDATE"), table
            else:
                assert not privilege(table, "UPDATE"), table
            assert not privilege(table, "DELETE"), table
        for table in ("tenants", "users", "memberships"):
            assert privilege(table, "SELECT"), table
            assert not privilege(table, "INSERT"), table
            assert not privilege(table, "UPDATE"), table
            assert not privilege(table, "DELETE"), table
        assert privilege("ledger_one_shot", "UPDATE")
        assert not privilege("ledger_one_shot", "DELETE")
        assert privilege("ledger_send_hold", "UPDATE")
        assert not privilege("ledger_send_hold", "DELETE")
        for table in ("lists", "list_memberships", "contacts", "campaigns", "settings"):
            assert privilege(table, "DELETE"), table
        assert privilege("contacts", "UPDATE")
        assert not privilege("contacts", "TRUNCATE")
        schema_create = conn.execute(
            text("SELECT has_schema_privilege('larcombe_app', 'public', 'CREATE')")
        ).scalar()
        assert not schema_create
        assert conn.execute(
            text("SELECT has_schema_privilege('larcombe_app', 'larcombe', 'USAGE')")
        ).scalar()


def test_downgrade_to_base_and_upgrade_again(owner_engine, test_db_url) -> None:
    """Downgrade removes every G1 table and schema, then upgrade recreates them."""
    cfg = _alembic_config(test_db_url)
    alembic_command.downgrade(cfg, "base")
    inspector = inspect(owner_engine)
    assert not (G1_TABLES & set(inspector.get_table_names()))
    with owner_engine.connect() as conn:
        assert conn.execute(
            text("SELECT count(*) FROM pg_namespace WHERE nspname = 'larcombe'")
        ).scalar() == 0
        assert conn.execute(
            text("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                 "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relrowsecurity")
        ).scalar() == 0
    alembic_command.upgrade(cfg, "head")
    inspector = inspect(owner_engine)
    assert G1_TABLES <= set(inspector.get_table_names())
    with owner_engine.connect() as conn:
        assert conn.execute(
            text("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                 "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relrowsecurity "
                 "AND c.relforcerowsecurity")
        ).scalar() == len(RLS_TABLES)


@pytest.mark.gate_g6
def test_migration_0004_g6_objects_indexes_grants_and_triggers(owner_engine) -> None:
    inspector = inspect(owner_engine)
    tables = set(inspector.get_table_names())
    assert {"unsubscribe_tokens", "public_rate_limits"} <= tables
    cols = {t: {c["name"] for c in inspector.get_columns(t)} for t in tables}
    assert {
        "origin", "source_campaign_id", "source_reply_event_id",
        "follow_up_template_source",
    } <= cols["campaigns"]
    assert {
        "origin", "follow_up_reply_event_id", "draft_template_json",
        "unsubscribe_link_rendered",
    } <= cols["messages"]
    assert {
        "processed_at", "reply_matches_recipient", "from_email_enc",
        "subject_enc", "classification_json",
    } <= cols["reply_events"]
    assert {
        "tenant_id", "token_hash", "recipient_key", "email_hash", "policy_id",
        "message_id", "expires_at", "revoked_at", "applied_at", "created_at",
        "revoked_reason",
    } <= cols["unsubscribe_tokens"]
    with owner_engine.connect() as conn:
        indexes = {
            (table, name)
            for table, name in conn.execute(
                text("SELECT tablename, indexname FROM pg_indexes WHERE schemaname='public'")
            ).all()
        }
        triggers = {
            (table, name)
            for table, name in conn.execute(
                text(
                    "SELECT event_object_table, trigger_name FROM information_schema.triggers "
                    "WHERE trigger_schema='public'"
                )
            ).all()
        }
        checks = {
            (table, name)
            for table, name in conn.execute(
                text(
                    "SELECT c.relname, con.conname FROM pg_constraint con "
                    "JOIN pg_class c ON c.oid = con.conrelid "
                    "WHERE con.contype='c' AND c.relnamespace='public'::regnamespace"
                )
            ).all()
        }
        reply_fn = conn.execute(
            text("SELECT pg_get_functiondef('larcombe.guard_reply_events()'::regprocedure)")
        ).scalar()
        token_fn = conn.execute(
            text("SELECT pg_get_functiondef('larcombe.guard_unsubscribe_tokens()'::regprocedure)")
        ).scalar()
        rls = {
            name: (enabled, forced)
            for name, enabled, forced in conn.execute(
                text(
                    "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                    "WHERE relname IN ('reply_events','unsubscribe_tokens',"
                    "'public_rate_limits')"
                )
            ).all()
        }

        def privilege(table: str, action: str) -> bool:
            return bool(conn.execute(
                text("SELECT has_table_privilege('larcombe_app', :tbl, :action)"),
                {"tbl": f"public.{table}", "action": action},
            ).scalar())

        for table in ("unsubscribe_tokens", "public_rate_limits"):
            assert privilege(table, "SELECT") and privilege(table, "INSERT")
            assert privilege(table, "UPDATE")
            assert not privilege(table, "DELETE")
        assert privilege("reply_events", "UPDATE")
        assert not privilege("reply_events", "DELETE")
    assert ("reply_events", "uq_reply_events_tenant_idempotency") in indexes
    assert ("reply_events", "ix_reply_events_tenant_processed_at") in indexes
    assert ("campaigns", "uq_campaigns_tenant_source_reply") in indexes
    assert ("campaigns", "ix_campaigns_tenant_source_campaign") in indexes
    assert ("messages", "uq_messages_tenant_follow_up_reply") in indexes
    assert ("messages", "ix_messages_tenant_origin_state") in indexes
    assert ("unsubscribe_tokens", "ix_unsubscribe_tokens_tenant") in indexes
    assert ("reply_events", "guard_reply_events") in triggers
    assert ("unsubscribe_tokens", "guard_unsubscribe_tokens") in triggers
    assert ("campaigns", "ck_campaigns_origin") in checks
    assert ("campaigns", "ck_campaigns_follow_up_template_source") in checks
    assert ("messages", "ck_messages_origin") in checks
    assert "processed_at" in reply_fn and "reply_matches_recipient" in reply_fn
    assert "DELETE" in reply_fn
    assert "identity columns are immutable" in token_fn
    assert "one-way" in token_fn
    assert rls["reply_events"] == (True, True)
    assert rls["unsubscribe_tokens"] == (False, False)
    assert rls["public_rate_limits"] == (False, False)
    # ORM metadata now mirrors the G6 reply_events indexes as well.
    model_indexes = {idx.name for idx in Base.metadata.tables["reply_events"].indexes}
    assert {
        "uq_reply_events_tenant_idempotency",
        "ix_reply_events_tenant_processed_at",
    } <= model_indexes
