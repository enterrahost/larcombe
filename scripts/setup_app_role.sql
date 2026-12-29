-- Provision or refresh the non-owner runtime role used by the application.
--
-- Run AFTER migrations as a database administrator (superuser or a role with
-- CREATEROLE; on the shared host use postgres via sudo, in CI the database
-- owner is superuser). The password can come from psql -v app_password=...
-- or from the LARCOMBE_APP_ROLE_PASSWORD environment variable, for example:
--   LARCOMBE_APP_ROLE_PASSWORD='...' psql "$ADMIN_DATABASE_URL" \
--        -v dbname=larcombe_test -f scripts/setup_app_role.sql
--
-- The script is idempotent: it creates the role when absent, refreshes its
-- attributes and password, and resets the exact least-privilege grants that
-- the migration also applies for the same tables. Migrations never create
-- roles; they only grant to this role when it already exists.
\set ON_ERROR_STOP on

\if :{?app_password}
\else
\getenv app_password LARCOMBE_APP_ROLE_PASSWORD
\endif

SELECT 'CREATE ROLE larcombe_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'larcombe_app')\gexec

-- Setting the NOSUPERUSER/NOBYPASSRLS attributes on an existing role requires
-- a superuser. A role created above already has those safe defaults; a
-- non-superuser CREATEROLE caller only refreshes login and password.
SELECT current_setting('is_superuser') = 'on' AS is_super \gset
\if :is_super
ALTER ROLE larcombe_app WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE
    PASSWORD :'app_password';
\else
ALTER ROLE larcombe_app WITH LOGIN PASSWORD :'app_password';
\endif

GRANT CONNECT ON DATABASE :"dbname" TO larcombe_app;
GRANT USAGE ON SCHEMA public TO larcombe_app;
GRANT USAGE ON SCHEMA larcombe TO larcombe_app;
GRANT EXECUTE ON FUNCTION larcombe.current_tenant_id() TO larcombe_app;

-- Reset privileges on the Larcombe tables so a re-run leaves exactly the
-- least-privilege set even if the role previously had broader grants.
REVOKE ALL PRIVILEGES ON TABLE
    public.tenants, public.users, public.memberships, public.company_aliases,
    public.compliance_policies, public.lists, public.contacts, public.list_memberships,
    public.campaigns, public.messages, public.delivery_events, public.reply_events,
    public.settings, public.audit_log, public.compliance_events,
    public.ledger_one_shot, public.ledger_never_mail, public.ledger_send_hold,
    public.ledger_consent, public.ledger_marks
FROM larcombe_app;

-- Identity tables are global and RLS-exempt; the runtime role may only read
-- them. Bootstrap and administration write them through the owner role.
GRANT SELECT ON TABLE public.tenants, public.users, public.memberships TO larcombe_app;

-- SELECT and INSERT on the tenant application tables.
GRANT SELECT, INSERT ON TABLE
    public.company_aliases,
    public.compliance_policies, public.lists, public.contacts, public.list_memberships,
    public.campaigns, public.messages, public.delivery_events, public.reply_events,
    public.settings, public.audit_log, public.compliance_events,
    public.ledger_one_shot, public.ledger_never_mail, public.ledger_send_hold,
    public.ledger_consent, public.ledger_marks
TO larcombe_app;

-- UPDATE only on mutable tables, the guarded one-shot and send-hold rows.
GRANT UPDATE ON TABLE
    public.company_aliases, public.compliance_policies, public.lists, public.contacts,
    public.campaigns, public.messages, public.settings, public.ledger_one_shot,
    public.ledger_send_hold
TO larcombe_app;

-- DELETE only on mutable non-ledger tables.
GRANT DELETE ON TABLE
    public.lists, public.list_memberships, public.contacts, public.campaigns,
    public.settings
TO larcombe_app;

REVOKE ALL PRIVILEGES ON SEQUENCE
    public.audit_log_id_seq, public.compliance_events_id_seq
FROM larcombe_app;
GRANT USAGE, SELECT ON SEQUENCE
    public.audit_log_id_seq, public.compliance_events_id_seq
TO larcombe_app;

-- G2 auth tables (created by migration 0002). The runtime role maintains
-- sessions, passkeys, TOTP, recovery codes and challenges, reads/consumes
-- invites, and appends login attempts; it never deletes auth rows.
REVOKE ALL PRIVILEGES ON TABLE
    public.sessions, public.passkey_credentials, public.totp_secrets,
    public.recovery_codes, public.invites, public.login_attempts,
    public.auth_challenges
FROM larcombe_app;
GRANT SELECT, INSERT, UPDATE ON TABLE
    public.sessions, public.passkey_credentials, public.totp_secrets,
    public.recovery_codes, public.auth_challenges
TO larcombe_app;
GRANT SELECT, UPDATE ON TABLE public.invites TO larcombe_app;
GRANT SELECT, INSERT ON TABLE public.login_attempts TO larcombe_app;
REVOKE ALL PRIVILEGES ON SEQUENCE public.login_attempts_id_seq FROM larcombe_app;
GRANT USAGE, SELECT ON SEQUENCE public.login_attempts_id_seq TO larcombe_app;
