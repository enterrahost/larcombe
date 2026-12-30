# Larcombe deployment notes — v0.1.0-internal

Release label: **`v0.1.0-internal`** (package metadata remains `0.1.0`).
These notes are the release-level deployment summary. The authoritative
procedures, exact commands and host-specific placeholders are in the
[operator runbook](runbook.md); generic units/templates are in
[deploy/README.md](../deploy/README.md) and `deploy/`. Read both before a
production or staging rollout. Nothing here is legal advice.

## 1. What is in this release

Larcombe v0.1.0-internal is a single-host control plane for permission-based
email outreach with a compliance engine, append-only audit chain, per-tenant
encryption, a tenant-side Sender App and a hardened backup/restore path.
Feature summaries and known limitations are in [CHANGELOG.md](../CHANGELOG.md).
The release has been exercised through G0–G7 (CLI, policy, engine, campaigns,
replies/unsubscribe/DNS, audit/encryption/deployment/backups); G8 covers
documentation, acceptance, CI and internal release packaging. `v0.1.0-internal`
is an internal release, not a commercial/public service.

The control plane never sends email and holds no SMTP/IMAP/LLM credentials in
the default worker-pull model. Tenant Sender Apps send through tenant-owned
providers and call the worker API outbound over HTTPS.

## 2. Prerequisites and owner-supplied inputs

Reference host: Ubuntu 24.04 with systemd, nginx and Python 3.12; PostgreSQL 16
server (loopback/local) plus **PostgreSQL 16 client tools**; GPG; `uv` (managed
under `/opt/larcombe/tools/uv-venv`, Python under `/opt/larcombe/python`); a
GPG keypair for backups with the private key/passphrase in offline custody.
The scripts enforce matching PostgreSQL client/server major versions;
`pg_dump`/`pg_restore` 18 clients fail against a PG16 server. CI pins
`ubuntu-24.04` (PG16) for this reason; use matching client tools on the host.

Owner/operator inputs (kept out of the repository and tickets):

- canonical browser hostname/origin (HTTPS outside loopback) and matching TLS
  certificate; `LARCOMBE_ORIGIN`, `LARCOMBE_RP_ID`;
- admin IP addresses/CIDRs for portal/static/healthz, and worker egress
  IPs/CIDRs for `/api/v1/` (for staging, test clients may use loopback and the
  admin CIDRs); mirror the admin list in `ADMIN_ALLOWED_IPS` and the nginx
  snippet; keep nginx and app allowlists aligned;
- GPG backup public-key fingerprint and offline custody for the private key
  and passphrase; an operator restore keyring/passphrase for drills (0700/0600,
  separate from the daily backup job);
- backup destination (local and/or remote `rsync`/`scp`/`sftp` with
  host/user/port/absolute path, SSH key or password file, optional pre-populated
  `known_hosts`), schedule `BACKUP_TIME_UTC` (default 02:15 UTC), retention
  count or daily/weekly/monthly tiers, `BACKUP_TYPE=full`, `BACKUP_ENCRYPTION=gpg`;
- master, blind-index and audit keys with separate custody; a real
  `LARCOMBE_KEY_ID`/`LARCOMBE_KEY_VERSION` (dev/test key ids and known dev key
  bytes are refused outside loopback/test).

If an owner input is missing, stop; do not leave an admin allowlist open,
invent worker CIDRs, or claim off-host backup success. The staging host may
run encrypted local backups with a recorded owner-approved exception; remote
off-host backup is owner-configurable for production.

## 3. Host layout, accounts and database roles

Two no-login/no-sudo OS accounts (see runbook §2):

| Account | Runs | Owns |
|---|---|---|
| `larcombe` | `larcombe-web`, `larcombe-dispatch` | app, venv, python, tools, logs, theme, env dir group access; app.env 0600 |
| `larcombe-backup` | `larcombe-backup.service`, backup/restore scripts, operator CLI | backups, `.work`, restore work dir, public GPG keyring, backup.env/pgpass/operator envs; member of group `larcombe` read-only for the app/venv CLI |

Neither account has sudo. `/opt/larcombe/env` is `root:larcombe 0750`; env
files are `0600` and outside the web root; `/opt/larcombe/backups` and
`/opt/larcombe/restore-work` are `larcombe-backup` 0700; `/opt/larcombe/gpg-backup`
is public-only (0 secret keys) 0700. The app/venv/CLI are read-only to the
service under systemd hardening.

Three non-owner database roles plus the owner/migrator, provisioned by
`scripts/setup_app_role.sql` after migrations (run as database superuser with
`-v dbname=<connected-db>` and the three role-password env vars):

| Role | Attributes | Use |
|---|---|---|
| `larcombe_app` | LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE | runtime web/dispatcher/worker; exact G1–G7 grants; no DDL/audit update/delete |
| `larcombe_audit` | LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE; **no** `pg_read_all_data` | audit init/verify/export/anchor and doctor; explicit SELECT on tenants/audit tables/tenant_data_keys/alembic_version; audit INSERT/UPDATE for init; no CREATEDB |
| `larcombe_backup` | LOGIN NOSUPERUSER CREATEDB BYPASSRLS; member of `pg_read_all_data` | `pg_dump`, `createdb`/`pg_restore`/`dropdb` for fresh drill DBs, read-only checks; no table writes |
| `larcombe` (owner) | LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE | migrations, bootstrap, tenant DEK rotation (`larcombe keys`); subject to forced RLS, so not used for full `pg_dump`/all-chain audit reads |

Credentials live in 0600 `PGPASSFILE`/env files, never argv/logs. For
`larcombe_backup` the pgpass entry must cover the maintenance `postgres` DB and
fresh restore DBs as well as the live DB — use the database wildcard
`host:port:*:user:password`. The setup script revokes legacy owner default
privileges so future tables/sequences are not auto-granted to `larcombe_app`;
G7 uses explicit per-object grants. It also revokes any legacy
`pg_read_all_data` membership from `larcombe_audit`.

`LARCOMBE_ADMIN_DATABASE_URL` selects the privileged DB for CLI commands: use
the **`larcombe_audit`** URL for `larcombe audit *` and `larcombe doctor`, and
the **owner `larcombe`** URL for `larcombe admin bootstrap` and `larcombe keys
init/rotate`. Keep operator environments separate and never print them.

## 4. Migrations and first-time database setup

Migrations are Alembic revisions under `migrations/versions/`; run as the
owner with `LARCOMBE_MIGRATION_URL` and never as `larcombe_app`:

| Revision | Adds |
|---|---|
| `0001_g1` | G1 baseline: tenancy (tenants, users, memberships), contacts/lists/campaigns/messages/events, ledgers, compliance policies, audit, encryption columns and RLS/triggers |
| `0002_g2_auth` | G2 auth: sessions, passkeys, TOTP, recovery codes, invites, login attempts/challenges |
| `0003_g5` | G5 worker tokens, worker IP allowlist and message dispatch/lease/retry fields |
| `0004_g6` | G6 replies/follow-ups, opaque unsubscribe tokens, public rate limits |
| `0005_g7_audit_chain` | G7 audit hash-chain heads/meta, guard trigger, one-way init/backfill and audit-role grants |
| `0006_g7_encryption` | G7 per-tenant `tenant_data_keys` (wrapped DEKs) and guards |

`alembic upgrade head` applies all; `alembic current` should report
`0006_g7_encryption`. There are no migrations beyond 0006 in this release. A
fresh empty database can be used by tests/CI; on an **existing** database
(existing audit rows) stop writers and run `larcombe audit init --all` with the
audit-role URL and audit key ring before starting the G7 app/dispatcher. Never
run migrations against a test database by accident; verify the DB name.

**Supported rollback:** audit chain/encryption are forward-only. Do not run
`0005`/`0006` downgrades on live data (0006 drops tenant DEKs; 0005 drops chain
columns/heads and loses chain history). The supported rollback is restoring
the verified pre-upgrade backup with pre-G7 code and matching pre-G7 keys in a
maintenance window; otherwise roll forward with fixed G7 code. See
[the runbook](runbook.md) §12.

## 5. Deploy / upgrade order

1. **Read the release notes/migration list; stop old writers:** stop
   `larcombe-web` and `larcombe-dispatch.timer` (wait for any one-shot
   dispatch to finish) for the migration window. Keep backup/nginx/postgres
   up. Do not start migrations until the pre-change backup below exists.
2. **Pre-change backup:** for a database already at G7 (`0005`/`0006`
   applied, `larcombe_backup` role/`backup.env`/PGPASSFILE/keyring in place),
   run `scripts/backup.sh` as `larcombe-backup` and record
   manifest/SHA-256/anchor. `scripts/backup.sh` is a **G7+ tool** (anchor
   capture needs the 0005 audit tables/audit role). For an upgrade from
   pre-G7 (for example `0004_g6`, no 0005/0006 tables), use the one-off
   procedure in [runbook §5.1](runbook.md#51-pre-g7-upgrade-backup-one-off-no-audit-anchor):
   before migrating, either create the dedicated `larcombe_backup` login role
   (`LOGIN NOSUPERUSER CREATEDB BYPASSRLS`, `pg_read_all_data`, CONNECT/USAGE
   on the database — no G7 table grants are needed for a dump) with a 0600
   PGPASSFILE, or use a one-off database-superuser dump as the documented
   exception; run `pg_dump -Fc` piped directly to GPG with the backup public
   key (or to a 0600 root-disk temp file that is encrypted then shredded),
   keep only the encrypted artifact, record SHA-256/size/DB/migration and
   decrypt-verify it with the custody key. There is **no audit anchor or G7
   manifest** for this pre-G7 artifact. Never leave an unencrypted dump; do
   not run `scripts/backup.sh` until after migrations, role setup, audit init
   and keys init.
3. **Accounts/ownership/env:** create `larcombe`/`larcombe-backup` if absent,
   set ownership/modes (§3), remove stale env copies, and rotate
   session/worker secrets if a copy was exposed (rotating the worker secret
   invalidates existing worker tokens; reissue them). Install the G7
   `app.env` (audit key/version, app-role URL, closed `ADMIN_ALLOWED_IPS`,
   owner admin URL for keys, 0600) and the 0600 `backup.env`, PGPASSFILE and
   operator audit/owner envs.
4. **Code/venv:** deploy the approved clean commit to `/opt/larcombe/app`; as
   `larcombe` run locked sync:
   `UV_PROJECT_ENVIRONMENT=/opt/larcombe/venv UV_PYTHON_INSTALL_DIR=/opt/larcombe/python UV_CACHE_DIR=/opt/larcombe/tools/uv-cache <uv> sync --all-packages --dev --locked`.
5. **Migrations:** as owner `larcombe` assert the target DB is the intended
   one, run `alembic upgrade head`; expect `0006_g7_encryption`.
6. **Roles/grants:** run `scripts/setup_app_role.sql` as superuser with the
   three role-password env vars; verify only `larcombe_backup` has
   `pg_read_all_data`, audit/backup attributes and grants.
7. **Audit init:** on an existing DB run `larcombe audit init --all` with the
   audit-role URL and audit key ring (services still stopped); verify with
   `larcombe audit verify --all` and capture an anchor. A fresh empty DB is
   auto-initialized by migration 0005; verify either way.
8. **Keys:** `larcombe keys init --all` with the owner URL (before strict
   sign-off if tenants exist). If re-encrypting legacy ciphertext, verify a
   fresh backup, run `larcombe keys rotate --all --dry-run`, then execute the
   approved rotation (contacts/messages move to the active DEK; immutable
   `reply_events` retain their creation version and old DEKs stay `retired`).
   Re-run the dry-run/rotation later only with a new backup and maintenance
   window; `--resume` continues an interrupted target.
9. **Units/nginx:** install the repo units (web/dispatch as `larcombe`,
   backup as `larcombe-backup`); install the Larcombe-only nginx snippet and
   `/etc/nginx/conf.d/larcombe-limits.conf` with owner CIDRs host-only; back
   up the old snippet, run `nginx -t`, reload only (never restart), and keep a
   timed auto-revert during staged changes. `/u/` is public GET/POST with
   rate-limit/16 KiB body cap; `/static/` and `/healthz` admin/loopback only
   (static **preserves** the `/larcombe` prefix; `/u/`, `/api/v1/`, `/healthz`
   strip it); `/api/v1/` is admin + worker egress CIDRs + loopback; portal is
   admin/loopback. Nginx overwrites `X-Forwarded-For` with `$remote_addr`.
10. **Start and verify:** start `larcombe-web` and dispatch/backup timers, run
    a dispatcher pass (`larcombe dispatch --once`) and a backup via the
    hardened `larcombe-backup.service` (or wait for the timer). Run
    `larcombe doctor --strict` with operator env (audit URL + audit/DEK keys +
    `BACKUP_LOCAL_DIR` + restore keyring for decrypt test); verify audit
    anchor, backup `--verify`/decrypt, restore drill, public `/u/` and
    admin/non-admin smokes, and the scans below. See [runbook](runbook.md)
    §5/§11.

## 6. Environment configuration

`deploy/env.example` documents every app variable; values are host-specific
and 0600. Main groups: database URLs (`LARCOMBE_DATABASE_URL` runtime
`larcombe_app`; `LARCOMBE_ADMIN_DATABASE_URL` privileged/bootstrap owner URL
or separate operator env per command; `LARCOMBE_MIGRATION_URL` Alembic only);
secrets/keys (`LARCOMBE_MASTER_KEY`, `LARCOMBE_BLIND_INDEX_KEY`,
`LARCOMBE_AUDIT_KEY`/`_VERSION`/`_PREVIOUS_KEYS`, `LARCOMBE_SESSION_SECRET`,
`LARCOMBE_WORKER_TOKEN_SECRET`; `_FILE` forms for keys; a real
`LARCOMBE_KEY_ID`/`KEY_VERSION`; keys 32 random bytes base64; master, blind
and audit keys distinct and backed up separately); origin/paths/access
(`LARCOMBE_ORIGIN`, `LARCOMBE_RP_ID`, `LARCOMBE_ROOT_PATH`, `LARCOMBE_WEB_DIR`,
`ADMIN_ALLOWED_IPS`, `TRUSTED_PROXY_IPS`); dispatch/pacing/worker limits
(`LARCOMBE_HOURLY_PACE` 20/50/100, `LARCOMBE_DAILY_CAP` 1–10000,
`LARCOMBE_TENANT_TIMEZONE`, `LARCOMBE_DISPATCH_INTERVAL_SECONDS`,
`LARCOMBE_PREFLIGHT_BATCH`, `LARCOMBE_LEASE_SECONDS`,
`LARCOMBE_DELIVERY_MAX_ATTEMPTS`, `LARCOMBE_RETRY_BACKOFF_SECONDS`,
`LARCOMBE_WORKER_RATE_LIMIT_PER_MINUTE`); unsubscribe (`LARCOMBE_UNSUBSCRIBE_EXPIRY_DAYS`,
`LARCOMBE_UNSUBSCRIBE_RATE_LIMIT`); optional doctor inputs
(`LARCOMBE_ENV_FILE`, `LARCOMBE_KEY_DIR`). Role passwords
(`LARCOMBE_APP_ROLE_PASSWORD`, `LARCOMBE_AUDIT_ROLE_PASSWORD`,
`LARCOMBE_BACKUP_ROLE_PASSWORD`) are for `setup_app_role.sql` only, not the
running app. `backup.env` is separate (libpq/PGPASSFILE, GPG public keyring and
fingerprint, backup dirs/retention/time/destination, audit-role URL for keyless
anchor capture, `RESTORE_WORK_DIR`); it carries **no** audit/encryption keys and
no private key. Operator audit/owner env files (0600 `larcombe-backup`) hold
the audit-role or owner URL for CLI/doctor/keys; the restore keyring/passphrase
are separate.

## 7. Backups, restore and key custody

- **Backup:** `larcombe-backup.service` (oneshot) / `.timer` run
  `scripts/backup.sh` as `larcombe-backup` with `backup.env` (G7+ database
  only; for a pre-G7 upgrade use the one-off encrypted dump in §5 and
  runbook §5.1 before migration). `pg_dump -Fc` runs as `larcombe_backup` via
  libpq/PGPASSFILE and writes a **0600 plaintext custom-format temp file**
  under the 0700 run work dir (`BACKUP_WORK_DIR`, default
  `/opt/larcombe/backups/.work`). The script encrypts that file with GPG
  AES-256 to the pinned public key, then removes/shreds the temp dump and
  cleans the work dir through its EXIT trap on success and failure; the
  published dump and manifest/SHA-256/anchor describe the encrypted artifact.
  No plaintext remains after cleanup (a running backup briefly holds a
  plaintext temp file inside the 0700 work dir, which is not copied to the
  remote destination). A failure/partial never becomes `latest`. Retention
  (count or daily/weekly/monthly) only removes Larcombe timestamped
  artifacts; unrelated files are preserved. Remote destinations:
  `rsync`/`scp` run remote `sha256sum -c`;
  `sftp` fetches the uploaded archive back and hashes it locally. Staging uses
  local encrypted backups; an off-host destination is owner-configurable for
  production. Change `BACKUP_TIME_UTC` with
  `deploy/larcombe-install-backup-timer.sh [HH:MM]` (or a timer drop-in) and
  align the doctor 26-hour freshness threshold.
- **Restore drill:** `scripts/restore.sh <manifest|dump|DIR> [--keep] [--yes]
  [--require-head]` as `larcombe-backup` with the restore keyring/passphrase and
  audit key ring. It refuses existing/live/system names, decrypts once to a
  0600 file under `RESTORE_WORK_DIR` (default `/opt/larcombe/restore-work`,
  outside backups; refused if inside backup dirs), creates a fresh
  `larcombe_restore_*` DB as `larcombe_backup` (`--no-owner`), verifies
  alembic head/counts/audit with anchor/runtime smoke, and drops the DB unless
  `--keep`. It never restores over the live DB.
- **Key custody:** master, blind-index and audit keys are separate from the DB
  and backups; the backup private key and passphrase are offline custody; the
  host backup keyring holds only the public key. Restore keyring/passphrase are
  separate and protected (0700/0600). Losing the master key loses encrypted
  data; losing an audit key version breaks verification of rows signed with
  it; losing the backup private key makes encrypted backups unreadable.
- **Accepted limitations:** master-key rewrap and blind-index rotation are not
  in this release; audit export is in-memory; an external anchor is needed to
  detect a DBA rewriting rows and heads together; `reply_events` DEKs are
  retained rather than re-encrypted; remote destination is not configured on
  staging. See [CHANGELOG.md](../CHANGELOG.md) and [backlog](backlog.md).

## 8. Nginx, units and hardening

- Web/dispatch units run as `larcombe` with `NoNewPrivileges`, empty
  `CapabilityBoundingSet`, `PrivateTmp`, `ProtectSystem=strict`,
  `ProtectHome`, kernel/device/namespace/syscall restrictions and only
  `/opt/larcombe/logs` writable. The backup unit runs as `larcombe-backup`
  with `SupplementaryGroups=larcombe`, `ReadWritePaths=/opt/larcombe/backups`,
  read-only app/venv/public keyring and no sudo/superuser shell. Use the
  repo's generic units, adapting only paths/accounts to local policy.
- nginx changes are Larcombe-only (`deploy/nginx/*.example`): keep the existing
  shared vhost/config/firewall untouched; back up the snippet; `nginx -t` then
  `reload`; keep a timed revert while testing. Install both the snippet and
  `larcombe-limits.conf` (zone + content-type CSP `$larcombe_u_csp`). `/u/`
  hides upstream security headers and re-adds the public set at location
  level; theme CSS gets `default-src 'none'`; HTML/nginx-429 gets the public
  page CSP. Other Larcombe locations use `add_header` blocks so server-level
  shared headers are not duplicated/widened. HSTS only if Larcombe owns the
  hostname or the owner confirms all co-hosted paths are HTTPS. Cloudflare
  real-IP config must be present if the host is proxied; `X-Forwarded-For` is
  overwritten with `$remote_addr`; `TRUSTED_PROXY_IPS` is loopback only.
- Reference host smoke (from an allowed admin egress and from a non-admin
  egress): public `/u/<valid token>` 200 with page CSP/no-referrer/no-store/
  noindex/nosniff/frame-deny; theme.css 200 with `default-src 'none'`;
  `/larcombe/`, `/larcombe/login`, `/larcombe/static/...`,
  `/larcombe/healthz` 403 from public egress; admin portal/login/static/
  healthz 200 or login redirect. Do not smoke the public internet with real
  recipient data; revoke/remove temporary test tokens afterward.

## 9. Verification, CI and release checks

Run before sign-off (record commands/results):

- `alembic current` = `0006_g7_encryption`; `larcombe audit verify --all
  --anchor-file <anchor> --json` ok; `larcombe keys rotate --all --dry-run`
  (or note active DEK state) and `larcombe doctor --strict` (with restore
  keyring for the decrypt test; strict may warn on TLS certificate expiry
  under 45 days or a missing restore keyring — resolve or record accepted
  warning).
- `larcombe dispatch --once` succeeds; `larcombe-backup.service` succeeds and
  latest manifest is fresh; `scripts/backup.sh --verify` and decrypt test pass;
  restore drill passes and leaves no plaintext/leftover DB; raw checks show
  encrypted fields and 60-byte wrapped DEKs; env/key/artifact modes are 0600/
  0700 and outside webroot.
- Scans: `python3 deploy/secret-scan.py`; the dependency licence scan
  `uv run python deploy/license-scan.py` (installed locked metadata; flags
  disallowed/unknown; review-ok weak-copyleft entries are printed);
  `uv run --with pip-audit pip-audit -r <exported locked requirements>` with
  the time-bounded accepted-risk ignore for `PYSEC-2026-1845` (pytest 8.4.2;
  fixed in 9.0.3; expiry 2027-01-31); `uv run ruff check .`; and the
  project's full test suite/CI. Record network failures as failures, not clean.
- Known non-blocking caveats are listed in [CHANGELOG.md](../CHANGELOG.md) and
  [docs/backlog.md](backlog.md). They include the pytest advisory above, the
  shared-host TLS certificate renewal window, audit export memory use,
  external-anchor requirement, SFTP extra download for remote verification,
  operator reply-kind one-off not implemented, legal caveats R4/R5/R6, and
  master/blind rotation not in G7.

## 10. Rollback and incident quick reference

- **Failed migration/deploy:** stop writers, restore the verified pre-upgrade
  backup with pre-G7 code and matching keys (maintenance-only; downgrade
  migrations are destructive and not a normal rollback), or fix forward with
  G7 code. Preserve audit/ledgers; never delete ledger/audit rows to clean up.
- **Leaked secret:** remove the copy, rotate every affected secret (session,
  worker token secret, DB role passwords, etc.) and follow the incident
  process; a leaked master key is a full re-key project — stop sending and
  preserve evidence. Worker tokens created before a worker-secret rotation
  must be reissued.
- **Backup private key loss:** encrypted backups cannot be restored; recover
  from offline custody or treat them as lost. Keep key and passphrase separate.
- **Database corruption/loss:** restore into a fresh DB, verify audit with its
  anchor, then perform the approved incident cutover; keys are not in the
  database or backups.
- **Reported abuse:** suspend/pause/terminate with a recorded reason and audit
  entry, stop leases/sends, preserve audit/ledger/reply evidence and a backup
  before disabling anything.

See [docs/runbook.md](runbook.md) for the complete procedures and
[SECURITY.md](../SECURITY.md) for private vulnerability reporting. Never put
real secrets, host addresses, owner IPs or personal data in this repository,
tickets or reports.
