-- Provision or refresh the Larcombe database roles and least-privilege grants.
--
-- Run AFTER migrations as a database superuser (the postgres OS account on the
-- reference host via its local peer login, or another database administrator
-- with SUPERUSER). No sudo shell or general-purpose psql helper is granted to
-- the backup account. The three role passwords come from psql variables or
-- environment variables (never from command-line arguments on shared hosts):
--   LARCOMBE_APP_ROLE_PASSWORD      -> larcombe_app
--   LARCOMBE_AUDIT_ROLE_PASSWORD    -> larcombe_audit
--   LARCOMBE_BACKUP_ROLE_PASSWORD   -> larcombe_backup
-- Example (as the database administrator):
--   psql -v dbname=<database> -f scripts/setup_app_role.sql
--
-- Roles:
--   larcombe_app    runtime: LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE
--   larcombe_audit  audit/doctor: LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE
--                   explicit SELECT only on audit/heads/meta/tenants/
--                   tenant_data_keys/alembic_version (no pg_read_all_data);
--                   write audit rows for init
--   larcombe_backup backup/restore drill: LOGIN NOSUPERUSER CREATEDB BYPASSRLS
--                   member of pg_read_all_data; USAGE on public; no table writes
--
-- `-v dbname=<database>` must name the database this psql session is connected
-- to (the script refuses a mismatch). The script grants CONNECT/SELECT/USAGE
-- on that database only. `createdb`/`dropdb` and the restore existence check
-- connect to the maintenance database (normally `postgres`), which keeps the
-- default PUBLIC CONNECT grant; if the host revokes PUBLIC CONNECT, grant
-- CONNECT on that maintenance database to larcombe_backup separately.
--
-- The script is idempotent: it creates roles when absent, refreshes attributes/
-- passwords as superuser, and resets the exact grants below. Migrations never
-- create roles; the 0005/0006 migrations additionally grant to larcombe_audit
-- only when that role already exists. Running this script after migrations
-- creates/ refreshes all three roles and grants, so role creation is not a
-- prerequisite for the migration's conditional grants.
\set ON_ERROR_STOP on

\if :{?dbname}
\else
\getenv dbname PGDATABASE
\endif
\if :{?dbname}
\else
DO $$ BEGIN RAISE EXCEPTION 'setup_app_role: pass -v dbname=<database> or set PGDATABASE'; END $$;
\endif
SELECT :'dbname' = current_database() AS db_matches \gset
\if :db_matches
\else
DO $$ BEGIN RAISE EXCEPTION 'setup_app_role: -v dbname must equal the database this psql session is connected to'; END $$;
\endif

\if :{?app_password}
\else
\getenv app_password LARCOMBE_APP_ROLE_PASSWORD
\endif
\if :{?audit_password}
\else
\getenv audit_password LARCOMBE_AUDIT_ROLE_PASSWORD
\endif
\if :{?backup_password}
\else
\getenv backup_password LARCOMBE_BACKUP_ROLE_PASSWORD
\endif

-- Create missing roles with their final attributes. A superuser is required
-- for BYPASSRLS/CREATEDB and to grant predefined roles; the script's comments
-- state this explicitly and the ALTER below fails closed for other callers.
SELECT 'CREATE ROLE larcombe_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app')\gexec
SELECT 'CREATE ROLE larcombe_audit LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_audit')\gexec
SELECT 'CREATE ROLE larcombe_backup LOGIN NOSUPERUSER CREATEDB BYPASSRLS NOCREATEROLE'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_backup')\gexec

SELECT current_setting('is_superuser') = 'on' AS is_super \gset
\if :is_super
ALTER ROLE larcombe_app WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE
    PASSWORD :'app_password';
ALTER ROLE larcombe_audit WITH LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE
    PASSWORD :'audit_password';
ALTER ROLE larcombe_backup WITH LOGIN NOSUPERUSER CREATEDB BYPASSRLS NOCREATEROLE
    PASSWORD :'backup_password';
-- Remove legacy default privileges that auto-granted broad table/sequence
-- rights to larcombe_app on objects created later by the owner. G7 uses
-- explicit per-table grants (migrations and the grants below); keep the
-- owner's default ACLs empty so new objects start with no runtime grant.
ALTER DEFAULT PRIVILEGES FOR ROLE larcombe IN SCHEMA public
    REVOKE ALL ON TABLES FROM larcombe_app;
ALTER DEFAULT PRIVILEGES FOR ROLE larcombe IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM larcombe_app;
-- The backup role needs read-all for pg_dump; the audit role deliberately
-- does NOT (its read scope is the explicit SELECT list below). Revoke any
-- earlier membership from larcombe_audit so a rerun tightens an existing
-- host. BYPASSRLS lets both read forced-RLS rows for verification/pg_dump.
GRANT pg_read_all_data TO larcombe_backup;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_auth_members am
        JOIN pg_roles r ON r.oid = am.member
        JOIN pg_roles m ON m.oid = am.roleid
        WHERE r.rolname = 'larcombe_audit' AND m.rolname = 'pg_read_all_data'
    ) THEN
        REVOKE pg_read_all_data FROM larcombe_audit;
    END IF;
END
$$;
\else
-- A non-superuser CREATEROLE caller may refresh login/password only; it cannot
-- grant BYPASSRLS/CREATEDB or pg_read_all_data. Run the full script as a
-- superuser on a fresh host.
ALTER ROLE larcombe_app WITH LOGIN PASSWORD :'app_password';
ALTER ROLE larcombe_audit WITH LOGIN PASSWORD :'audit_password';
ALTER ROLE larcombe_backup WITH LOGIN PASSWORD :'backup_password';
\endif

-- Database and schema access.
GRANT CONNECT ON DATABASE :"dbname" TO larcombe_app, larcombe_audit, larcombe_backup;
GRANT USAGE ON SCHEMA public TO larcombe_app, larcombe_audit, larcombe_backup;
GRANT USAGE ON SCHEMA larcombe TO larcombe_app, larcombe_audit, larcombe_backup;
GRANT EXECUTE ON FUNCTION larcombe.current_tenant_id() TO larcombe_app;

-- ===========================================================================
-- Runtime application role: larcombe_app
-- ===========================================================================
-- Reset all table/sequence privileges first so a rerun leaves exactly this
-- least-privilege set even after a role previously had broader grants.
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM larcombe_app;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM larcombe_app;

-- Identity tables are global and RLS-exempt; the runtime role may only read
-- them. Bootstrap/administration writes them through the owner role.
GRANT SELECT ON TABLE public.tenants, public.users, public.memberships TO larcombe_app;

-- Tenant application tables: SELECT and INSERT.
GRANT SELECT, INSERT ON TABLE
    public.company_aliases,
    public.compliance_policies, public.lists, public.contacts, public.list_memberships,
    public.campaigns, public.messages, public.delivery_events, public.reply_events,
    public.settings, public.audit_log, public.compliance_events,
    public.ledger_one_shot, public.ledger_never_mail, public.ledger_send_hold,
    public.ledger_consent, public.ledger_marks
TO larcombe_app;

-- UPDATE only on mutable tables, the guarded one-shot/send-hold rows and
-- reply processing (0004 grants UPDATE on reply_events for processed_at/
-- reply_matches_recipient); append-only ledgers/audit remain update-free.
GRANT UPDATE ON TABLE
    public.company_aliases, public.compliance_policies, public.lists, public.contacts,
    public.campaigns, public.messages, public.settings, public.ledger_one_shot,
    public.ledger_send_hold, public.reply_events
TO larcombe_app;

-- DELETE only on mutable non-ledger/non-audit tables.
GRANT DELETE ON TABLE
    public.lists, public.list_memberships, public.contacts, public.campaigns,
    public.settings
TO larcombe_app;

-- G2 auth tables: the runtime role maintains sessions, passkeys, TOTP,
-- recovery codes and challenges, reads/consumes invites, and appends login
-- attempts; it never deletes auth rows.
GRANT SELECT, INSERT, UPDATE ON TABLE
    public.sessions, public.passkey_credentials, public.totp_secrets,
    public.recovery_codes, public.auth_challenges
TO larcombe_app;
GRANT SELECT, UPDATE ON TABLE public.invites TO larcombe_app;
GRANT SELECT, INSERT ON TABLE public.login_attempts TO larcombe_app;

-- G5 worker tables. worker_tokens is an identity table (no delete);
-- worker_ip_allowlist is tenant-owned and may be maintained/deleted by the
-- runtime role. Neither is writable by any other runtime path.
GRANT SELECT, INSERT, UPDATE ON TABLE public.worker_tokens TO larcombe_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.worker_ip_allowlist TO larcombe_app;

-- G6 public unsubscribe capability and rate-limit rows.
GRANT SELECT, INSERT, UPDATE ON TABLE
    public.unsubscribe_tokens, public.public_rate_limits
TO larcombe_app;

-- G7: runtime reads chain heads/meta only; the audit trigger (SECURITY
-- DEFINER) advances heads. Per-tenant DEKs are lazily created/updated through
-- RLS; DELETE is never granted.
GRANT SELECT ON TABLE public.audit_chain_heads, public.audit_meta TO larcombe_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_data_keys TO larcombe_app;
REVOKE DELETE ON TABLE public.tenant_data_keys FROM larcombe_app;
REVOKE UPDATE, DELETE ON TABLE public.audit_log FROM larcombe_app;

-- Identity/sequence usage for inserts into audited/event/login tables.
GRANT USAGE, SELECT ON SEQUENCE
    public.audit_log_id_seq, public.compliance_events_id_seq,
    public.login_attempts_id_seq
TO larcombe_app;

-- ===========================================================================
-- Audit/doctor role: larcombe_audit
-- ===========================================================================
-- Used as LARCOMBE_ADMIN_DATABASE_URL for audit init/verify/export/anchor and
-- doctor's privileged checks. It has no CREATEDB and must never be the
-- runtime application role and no pg_read_all_data membership. The explicit
-- SELECT grants below are its complete read scope; INSERT/UPDATE on the audit
-- tables and sequence below support one-way init.
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM larcombe_audit;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM larcombe_audit;
GRANT SELECT ON TABLE
    public.tenants, public.audit_log, public.audit_chain_heads, public.audit_meta,
    public.tenant_data_keys, public.alembic_version
TO larcombe_audit;
-- One-way audit backfill/init needs INSERT/UPDATE on rows/heads and UPDATE of
-- the singleton meta row; no DELETE is ever granted.
GRANT INSERT, UPDATE ON TABLE public.audit_log, public.audit_chain_heads TO larcombe_audit;
GRANT UPDATE ON TABLE public.audit_meta TO larcombe_audit;
GRANT USAGE, SELECT ON SEQUENCE public.audit_log_id_seq TO larcombe_audit;

-- ===========================================================================
-- Backup/restore role: larcombe_backup
-- ===========================================================================
-- Used by scripts/backup.sh and scripts/restore.sh through libpq PG* env or a
-- 0600 PGPASSFILE. It has CREATEDB for fresh larcombe_restore_* drill
-- databases and BYPASSRLS + pg_read_all_data for pg_dump and restore checks.
-- It gets no table writes and no superuser/sudo shell. pg_read_all_data
-- membership (granted above) provides the read grants; explicit grants below
-- keep the policy visible and cover owners that inspect ACLs.
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM larcombe_backup;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM larcombe_backup;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO larcombe_backup;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO larcombe_backup;
