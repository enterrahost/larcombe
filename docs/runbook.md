# Larcombe operator runbook

Public, host-generic procedures for deploying, hardening, backing up and
recovering Larcombe. Replace every `<placeholder>` with the operator's own
values. Never put real secrets, admin IP addresses, hostnames, customer data or
personal contact details in this repository, tickets, shell history or logs.
Design rationale: `docs/adr/0009-audit-encryption-deploy-backups.md` (as
amended by the G7 architecture review) and the earlier ADRs.

## 1. Prerequisites and owner inputs

Before a hardened deployment, the product owner/operator supplies:

- the portal/admin IP addresses or CIDRs (kept out of the repository, in the
  host nginx snippet, and mirrored into `ADMIN_ALLOWED_IPS`);
- the operator-supplied worker egress IPs/CIDRs for `/api/v1/` (the Sender App
  egress addresses; per-token tenant allowlists remain enforced in the app);
- the canonical browser hostname and a TLS certificate covering it;
- the GPG backup key fingerprint and the offline-custody location for the
  private key and passphrase;
- the backup destination (local directory and/or remote `rsync`/`scp`/`sftp`
  host, user, absolute path, authentication key and a pre-populated
  `known_hosts` file where possible), plus schedule, retention, copies and
  backup type (G7 supports full custom-format dumps);
- custody of the master, blind-index and audit keys, separate from the
  database and its backups;
- approval of the dedicated-role/no-sudo workflow in §4.
- PostgreSQL client tools whose **major version matches the database server
  major** (for a PostgreSQL 16 server, PG16 `pg_dump`/`pg_restore`/`psql`, for
  example from Ubuntu 24.04). `pg_dump`/`pg_restore` check this and fail with
  an actionable message on a mismatch. CI pins `ubuntu-24.04` (PG16 client)
  because GitHub's `ubuntu-latest` now ships a PostgreSQL 18 client, which
  fails against the `postgres:16` service (`transaction_timeout` and other
  newer settings). Do not "fix" a mismatch by ignoring the error.

If an input is missing, the relevant host checkpoint is blocked; never leave
an admin allowlist open or claim off-host backup success.

## 2. Host layout and service accounts

There are **two** unprivileged OS accounts; neither has sudo:

| Account | Shell | Purpose |
|---|---|---|
| `larcombe` | nologin | web and dispatcher units; owns app/venv/logs/theme |
| `larcombe-backup` | nologin | backup/restore scripts; owns backups, work dir, public GPG keyring, `backup.env`; added to group `larcombe` read-only so it can execute the installed CLI |

Run backup/restore as `larcombe-backup` through the administrator's own
privileged access (for example `sudo -u larcombe-backup ...`); never give
either service account sudo or a login shell.

Reference layout:

| Path | Owner / mode | Purpose |
|---|---|---|
| `/opt/larcombe/app` | `larcombe:larcombe`, read-only to service | approved checkout |
| `/opt/larcombe/venv`, `/opt/larcombe/python` | `larcombe:larcombe`, group read/execute | virtualenv and interpreter |
| `/opt/larcombe/env` | restricted directory, e.g. `root:larcombe 0750` | config outside web root/repo |
| `/opt/larcombe/env/app.env` | `larcombe:larcombe 0600` | app env (keys/secrets) |
| `/opt/larcombe/env/backup.env` | `larcombe-backup:larcombe-backup 0600` | backup job env, separate from app.env |
| `/opt/larcombe/env/backup.pgpass` | `larcombe-backup:larcombe-backup 0600` | `larcombe_backup` libpq credential (preferred over password env) |
| `/opt/larcombe/backups` | `larcombe-backup:larcombe-backup 0700` | encrypted dumps, manifests, anchors |
| `/opt/larcombe/backups/.work` | `larcombe-backup 0700` | root-disk run/work dir; a backup briefly writes its 0600 plaintext custom dump here before encrypting and removing/shredding it (EXIT-trap cleanup); same filesystem, never `/tmp`, never published or remote-copied |
| `/opt/larcombe/restore-work` | `larcombe-backup 0700` | separate restore-only work dir for the temporary decrypted dump; **not** inside backups or remote-copy scope |
| `/opt/larcombe/gpg-backup` | `larcombe-backup 0700` | public-only GPG keyring |
| `/opt/larcombe/logs` | `larcombe:larcombe 0750` | only app-writable directory |
| `/opt/larcombe/theme` | `larcombe:larcombe` | deployment custom assets |

Web-root maintenance assets may live under the docroot; application code,
configuration, keys and dumps must never be placed there. The backup work
directory is on the root disk; a small tmpfs `/tmp` must not hold dumps,
decrypted plaintext, restores, GPG temporary files or key material. During a
backup the 0600 plaintext custom-format dump exists only in the 0700 run
directory under `BACKUP_WORK_DIR` (default `/opt/larcombe/backups/.work`);
`scripts/backup.sh` encrypts it, removes/shreds the temp dump immediately and
cleans the run directory in its EXIT trap on success or failure. Published
artifacts are encrypted and the work directory is never copied to the remote
destination. Restore uses its own work directory (`RESTORE_WORK_DIR`, default
`/opt/larcombe/restore-work`), never `BACKUP_LOCAL_DIR`/`BACKUP_WORK_DIR`; the
script refuses a work dir inside either backup directory.

## 3. Keys and custody

- `LARCOMBE_MASTER_KEY` wraps per-tenant data-encryption keys (DEKs) and
  encrypts global identity fields. `LARCOMBE_BLIND_INDEX_KEY` is a separate
  HMAC key for exact-email lookup hashes and ledger keys. `LARCOMBE_AUDIT_KEY`
  (with `LARCOMBE_AUDIT_KEY_VERSION` and optional
  `LARCOMBE_AUDIT_PREVIOUS_KEYS`) signs the audit hash chain.
- `LARCOMBE_SESSION_SECRET` and `LARCOMBE_WORKER_TOKEN_SECRET` are separate
  secrets. Use a dedicated worker-token secret.
- Keys are 32 random bytes, base64. Generate into a protected file/secret
  store (`openssl rand -base64 32`); never echo a key into history or logs.
  Each secret also accepts a `_FILE` form: a 0600 regular file, outside the
  repository and web root, owned by the service/operator account. Setting both
  env and `_FILE` for one secret is an error.
- Store master, blind-index, audit and backup private keys in separate custody
  from the database and its backups. Losing the master key makes encrypted
  fields unreadable; losing the blind-index key breaks exact-email lookup and
  ledger linkage; losing an audit key version breaks verification of rows
  signed with it; losing the database loses one-shots, holds, consents,
  suppressions and audit history even if keys remain.
- Generate the backup GPG keypair on the host. The public-only keyring is
  `/opt/larcombe/gpg-backup` (0700, owned `larcombe-backup`); pin its
  fingerprint in `BACKUP_GPG_FINGERPRINT`. Export the private key and its
  passphrase separately (0600) outside backups/app/web root for owner offline
  custody. Do not place the private key or passphrase in the daily backup job.
  Restore uses a separate GNUPGHOME (`RESTORE_GNUPGHOME`, 0700) containing the
  private key and a separate passphrase file (`RESTORE_GPG_PASSPHRASE_FILE`,
  0600); prepare it under the operator's control and remove it after the drill
  unless custody policy says otherwise.

## 4. Database roles and no-sudo access

Migrations never create roles. Run `scripts/setup_app_role.sql` **after**
migrations as a database superuser (for example local peer login as `postgres`)
with the three role-password environment variables set in the operator
session (never in argv or logs):
`psql -d <database> -v dbname=<database> -v ON_ERROR_STOP=1 -f scripts/setup_app_role.sql`
(`-v dbname` must equal the connected database; the script refuses a mismatch).

| Role | Attributes | Purpose / grants |
|---|---|---|
| `larcombe_app` | `LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` | runtime web/dispatcher/worker API; least-privilege table grants including G5/G6/G7 tables; no DDL, no audit update/delete |
| `larcombe_audit` | `LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE`, **no** `pg_read_all_data` membership | `larcombe audit init/verify/export/anchor` and `larcombe doctor` privileged checks: explicit SELECT on audit/heads/meta/tenants/`tenant_data_keys`/`alembic_version` only; INSERT/UPDATE audit tables for init; no table writes otherwise, no CREATEDB |
| `larcombe_backup` | `LOGIN NOSUPERUSER CREATEDB BYPASSRLS`, member of `pg_read_all_data` | backup/restore scripts: `pg_dump`, `createdb`/`pg_restore`/`dropdb` for fresh drill DBs, read-only `psql` checks; no table writes, no sudo |
| `larcombe` (owner/migrator) | `LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` | Alembic, bootstrap and tenant DEK rotation; subject to forced RLS, so it is **not** used for full `pg_dump` or all-chain audit reads |

- `setup_app_role.sql` creates/refreshes all three roles and resets exact
  grants for every G1–G7 table/sequence: `tenants`, `users`, `memberships`,
  `company_aliases`, `compliance_policies`, `lists`, `contacts`,
  `list_memberships`, `campaigns`, `messages`, `delivery_events`,
  `reply_events`, `settings`, `audit_log`, `compliance_events`,
  `ledger_one_shot`, `ledger_never_mail`, `ledger_send_hold`, `ledger_consent`,
  `ledger_marks`, auth tables, `worker_tokens`, `worker_ip_allowlist`,
  `unsubscribe_tokens`, `public_rate_limits`, `audit_chain_heads`,
  `audit_meta`, `tenant_data_keys`, and the three sequences (`audit_log_id_seq`,
  `compliance_events_id_seq`, `login_attempts_id_seq`). Passwords come from
  `LARCOMBE_APP_ROLE_PASSWORD`, `LARCOMBE_AUDIT_ROLE_PASSWORD` and
  `LARCOMBE_BACKUP_ROLE_PASSWORD`. Only `larcombe_backup` is a member of
  `pg_read_all_data` (needed by `pg_dump`); the audit role's read scope is the
  explicit SELECT list above, and a rerun revokes any earlier
  `pg_read_all_data` membership from `larcombe_audit`.
- The script also removes legacy `ALTER DEFAULT PRIVILEGES` entries for the
  owner `larcombe` that would auto-grant future tables/sequences to
  `larcombe_app`. G7 relies on explicit per-table grants (migrations and this
  script), so new objects must be granted deliberately; removing the broad
  default ACLs also lets the non-superuser `larcombe_backup` restore drill
  replay a dump (PostgreSQL rejects `ALTER DEFAULT PRIVILEGES FOR ROLE
  larcombe` from a non-member).
- **No sudoers file, no `pg_dump`/`psql` shell and no shared sudo account.**
  The backup service runs as `larcombe-backup` and connects with libpq
  `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD`/`PGPASSFILE` (preferred `PGPASSFILE`)
  or an optional `BACKUP_DB_URL`; the scripts reject a non-empty
  `BACKUP_SUDO`/`RESTORE_SUDO`. Never pass a password or URL with a password
  on a command line.
- The CLI selects its privileged database from `LARCOMBE_ADMIN_DATABASE_URL`:
  use the **`larcombe_audit`** URL for `larcombe audit *` and `larcombe doctor`;
  use the **owner `larcombe`** URL for `larcombe keys init/rotate` (it must
  modify tenant rows/DEKs and therefore must not run as the read-only audit
  role). Keep these operator environments separate and never print either URL.
- Restore drill creation is done by `larcombe_backup` (`CREATEDB`) in a fresh
  `larcombe_restore_*` database owned by that role. `pg_restore --no-owner` is
  used because the backup role is not a superuser: objects in the temporary
  drill DB are owned by `larcombe_backup`, grants from the dump are restored,
  and the database is dropped after the drill. `RESTORE_DB_OWNER` is optional
  and normally left empty. The live database is never restored over.

## 5. Clean deploy / update order

1. Read the release notes and migration list. Stop old writers for the
   migration/rotation window: `larcombe-web` and `larcombe-dispatch.timer`
   (wait for any running `larcombe-dispatch.service` pass to finish). Keep
   backup/nginx/postgres up. Do not start migrations until the pre-change
   backup below exists.
2. Take a verified pre-change backup and record its non-secret metadata.
   `scripts/backup.sh` is a **G7+ tool**: it requires the `0005_g7_audit_chain`
   tables/`larcombe_audit` role for anchor capture and the `larcombe_backup`
   role/`backup.env` configuration from §7.
   - **Database already at G7 (`0005`/`0006` applied):** run
     `/opt/larcombe/app/scripts/backup.sh` as `larcombe-backup` and record
     manifest/SHA-256/anchor. Never run it on a pre-G7 database.
   - **Upgrading from pre-G7 (for example `0004_g6`):** use the one-off
     encrypted dump procedure in §5.1; it has no audit anchor/G7 manifest.
     Do not run `scripts/backup.sh` until after migrations, role setup, audit
     init and keys init have succeeded.
3. Update `/opt/larcombe/app` to the approved commit (clean tree); sync the
   venv: `UV_PROJECT_ENVIRONMENT=/opt/larcombe/venv
   UV_PYTHON_INSTALL_DIR=/opt/larcombe/python
   /opt/larcombe/tools/uv-venv/bin/uv sync --all-packages --dev --locked`.
4. Run migrations as the owner/migrator, never `larcombe_app` and never any
   test database by accident: `cd /opt/larcombe/app &&
   LARCOMBE_MIGRATION_URL='postgresql+psycopg://larcombe:<password>@127.0.0.1:5432/<database>'
   /opt/larcombe/venv/bin/alembic upgrade head`, then `alembic current`. G7
   adds `0005_g7_audit_chain` and `0006_g7_encryption`.
5. Run `scripts/setup_app_role.sql` as database superuser (with the three role
   passwords in the operator environment) to create/refresh roles and grants.
6. Configure the audit key ring in the operator environment and run
   `larcombe audit init --all` with `LARCOMBE_ADMIN_DATABASE_URL` set to the
   **`larcombe_audit`** URL. Services must be stopped; the trigger rejects
   unchained inserts before init. A fresh empty database is auto-initialized
   by migration 0005. Verify with `larcombe audit verify --all` and an anchor.
7. Optionally provision DEKs: `larcombe keys init --tenant <id|slug>|--all`
   (idempotent; lazy creation also works) using `LARCOMBE_ADMIN_DATABASE_URL`
   set to the **owner `larcombe`** URL. To re-encrypt historical tenant rows,
   run `larcombe keys rotate --all --dry-run` first, then the approved rotation
   with the same owner URL; reply evidence is immutable and keeps its creation
   key version.
8. Install/update the generic units on the host: app units run as `larcombe`
   (no sudo, hardened); the backup unit runs as `larcombe-backup`
   (no-login/no-sudo, separate env). `daemon-reload`, start `larcombe-web`,
   enable/start `larcombe-dispatch.timer`; install/enable
   `larcombe-backup.timer` only after its env/config/keyring exist.
9. Nginx changes only through the Larcombe snippet/limits templates:
   back up the old snippet, install the new snippet and
   `/etc/nginx/conf.d/larcombe-limits.conf`, run `nginx -t`, then reload
   (`systemctl reload nginx`; never restart). Admin/worker CIDRs are
   host-local and mirrored in `ADMIN_ALLOWED_IPS`.
10. Run `larcombe doctor --strict` with the operator env (app env, audit role
    URL, backup dir, and a temporary decrypt keyring if strict green is
    required — see §11). If tenants already exist, run
    `larcombe keys init --all` with the owner URL first so the DEK check does
    not warn about lazy creation. Smoke the allowed/denied IP paths, public
    `/u/`, worker API, audit verify and services. Take a post-change
    encrypted backup and run the restore drill (§8).

### 5.1 Pre-G7 upgrade backup (one-off, no audit anchor)

`scripts/backup.sh` cannot be used before G7: `larcombe audit anchor --all`
needs the `0005_g7_audit_chain` tables and the `larcombe_audit` role, and the
`larcombe_backup` role/`backup.env`/PGPASSFILE may not exist yet. On a
pre-G7 database (for example `0004_g6`), with old writers stopped as in step 1
of §5, take a one-off encrypted `pg_dump` before applying `0005`/`0006`:

1. **Prepare destination/keyring:** use the public-only GPG keyring and pinned
   backup fingerprint, an encrypted destination on the root disk outside
   `/tmp` and the web root (0700 directory owned by the backup account or
   root), and offline custody of the private key/passphrase. Confirm free
   space. Never write a plaintext dump to the web root, `/tmp` or a shared
   location.
2. **Choose the database identity for the one-off dump:**
   - **Preferred — create the dedicated backup role first.** As the database
     superuser, create/refresh the no-sudo backup login role with read access
     to existing tables (no G7 table grants are needed for `pg_dump`):

     ```sql
     CREATE ROLE larcombe_backup LOGIN NOSUPERUSER CREATEDB BYPASSRLS NOCREATEROLE
       PASSWORD '<generated>';
     -- if the role already exists, ALTER ROLE ... with the same attributes/password
     GRANT pg_read_all_data TO larcombe_backup;
     GRANT CONNECT ON DATABASE <database> TO larcombe_backup;
     GRANT USAGE ON SCHEMA public TO larcombe_backup;
     ```

     Create a 0600 PGPASSFILE for the `larcombe-backup` OS account. Use the
     database wildcard (`host:port:*:larcombe_backup:<password>`) so later
     restore/home maintenance connections match too. After migration,
     `scripts/setup_app_role.sql` creates/refreshes all roles, attributes and
     grants; keep the same backup password in `backup.env`/PGPASSFILE if you
     provision them once.
   - **Alternative — one-off database-superuser dump.** If the role cannot be
     created before migration, an administrator with database-superuser access
     may run this single upgrade dump as the superuser (for example via the
     database's local admin login). This is a one-off upgrade exception, not a
     reusable superuser shell or sudoers rule; daily backups must use the
     no-superuser `larcombe_backup` design after upgrade.
3. **Dump and encrypt without leaving plaintext.** Emit encrypted output
   directly through a pipe (or write a 0600 root-disk temp file, encrypt it
   with the backup public key, then shred it immediately). Example as
   `larcombe-backup` with PGPASSFILE (the URL/name values are not secrets;
   never put a password in argv):

   ```sh
   set -euo pipefail
   umask 077
   STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
   OUT="/opt/larcombe/backups/pre-g7-${STAMP}.dump.gpg"   # or a root-only dir
   PGPASSFILE=/opt/larcombe/env/backup.pgpass \
   PGHOST=127.0.0.1 PGPORT=5432 PGUSER=larcombe_backup PGDATABASE="<database>" \
   pg_dump -Fc --no-password --dbname="<database>" \
     | gpg --batch --yes --trust-model always --cipher-algo AES256 \
         --recipient "<backup-key-fingerprint>" \
         --homedir /opt/larcombe/gpg-backup --output "$OUT" --encrypt
   ```

   Check both pipeline exit statuses (`set -o pipefail`), that `$OUT` is
   non-empty and mode 0600, and the GPG container (`gpg --list-packets
   "$OUT"`). For the superuser alternative, run `pg_dump -Fc` as the superuser
   in the same pipeline (or to a 0600 root-disk file that you encrypt, then
   shred). Deleting the only plaintext copy before encryption is verified is
   not allowed; never leave an unencrypted dump behind.
4. **Record non-secret metadata** separately from the artifact (root-only or
   backup-account note): timestamp, database name, `alembic current` revision
   (for example `0004_g6`), optional row counts, SHA-256 and size of the
   encrypted file, and the GPG fingerprint. **Do not capture an audit anchor
   or create a G7 manifest/latest** — the `0005` tables do not exist yet.
5. **Decrypt-verify** the artifact with the custody private key/restore
   keyring to `/dev/null` (or into a protected pre-G7 test DB using the
   pre-G7 code path) before migrating. Keep the encrypted artifact in
   root-only/backup storage until sign-off; it is the rollback backup.
6. **After** `0005`/`0006` migrations, `setup_app_role.sql`, `audit init
   --all` and `keys init --all` all succeed, switch to the normal
   `scripts/backup.sh`/`larcombe-backup.service` (anchor, manifest,
   retention). Take a fresh post-upgrade backup and run the restore drill (§8)
   as part of sign-off.

## 6. Nginx, allowlists and shared-host safety

Use only the Larcombe-only snippet and limits file (`deploy/nginx/*.example`).
Do not edit the shared vhost's other locations, `nginx.conf`, firewall rules,
PostgreSQL config or co-hosted sites. Port 443 stays shared/public because the
public unsubscribe capability and co-hosted sites need it; admin restriction
is at the Larcombe portal location plus the application allowlist.

- `/larcombe/u/` — public, GET/POST only, `limit_req zone=larcombe_u
  burst=10 nodelay`, `client_max_body_size 16k`. `proxy_pass` strips the
  `/larcombe` prefix (`http://127.0.0.1:8000/u/`), because
  `PortalMiddleware` checks the raw `request.url.path` before routing and
  exempts only `/u/`, `/static/`, `/api/v1/` and `/healthz`; preserving the
  prefix would hide the public page behind the portal IP gate. The
  location-level header block (`proxy_hide_header` + `add_header`) stops
  shared server-level headers duplicating/widening the public values:
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Robots-Tag:
  noindex, nofollow`, `nosniff`, frame-deny, and `Content-Security-Policy`
  chosen by upstream content type through `$larcombe_u_csp` in
  `larcombe-limits.conf` — HTML pages and nginx-generated 429/error responses
  get the app's public page CSP (`default-src 'none'; script-src 'none';
  style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none';
  frame-ancestors 'none'`), while `text/css` (`/u/<token>/theme.css`) keeps the
  app's stricter `default-src 'none'`. `theme.css` responses omit
  `nosniff`/frame headers in the app; nginx adds those uniformly as extra
  hardening. Verify the installed vhost's headers with curl after reload.
  Public page styling must come from under `/u/`, never `/static/` (the public
  template in this release renders the token theme stylesheet but not a
  tenant logo).
- `/larcombe/static/` and `/larcombe/healthz` — admin/loopback allowlist only.
  `/larcombe/healthz` strips `/larcombe` so upstream sees `/healthz`; static
  **preserves** the `/larcombe` prefix because the app's StaticFiles mount is
  `/static` under `root_path=/larcombe` and the file request only matches
  with the prefix (stripping it produces the app's 404). PortalMiddleware
  checks the raw path, so preserved-prefix static requests still pass through
  the admin/loopback allowlist rather than the `/static/` exemption.
- `/larcombe/api/v1/` — admin + operator-supplied worker egress CIDRs +
  loopback; not public; body cap 128k (above the app's 64 KiB worker cap).
- `/larcombe/` portal and all other paths — admin/loopback allowlist only,
  mirrored in `ADMIN_ALLOWED_IPS`. Portal upload cap is
  `client_max_body_size 12m` for CSV imports (app CSV file limit 10 MiB /
  10,000 rows; larger requests get nginx 413). Portal
  `proxy_read_timeout` and `proxy_send_timeout` are 120s for slow uploads
  and large imports; `/u/` stays 16k and `/api/v1/` stays 128k. Mirror these
  portal limits in any external reverse proxy/CDN in front of nginx.
- nginx overwrites `X-Forwarded-For` with `$remote_addr` (not
  `$proxy_add_x_forwarded_for`); the app trusts only loopback nginx. Use the
  CDN real-IP configuration where the canonical host is proxied; never add
  public CDN ranges to `TRUSTED_PROXY_IPS`.
- One canonical browser hostname: `LARCOMBE_ORIGIN` and `LARCOMBE_RP_ID` must
  match it, and the other spelling (apex vs `www`) must redirect to it.
- Test changes with a backup and a timed automatic revert. Disallowed-IP test:
  temporarily allow only a documentation/test CIDR plus loopback in the portal
  location while keeping `/u/` and worker policy intact; from a non-allowed
  client expect portal 403 from nginx, `/u/` 200, `/static/` and `/healthz`
  denied; then restore the final owner-approved allowlist, `nginx -t` and
  reload. Verify from an allowed owner IP before declaring final.

## 7. Backup configuration, schedule and verification

`scripts/backup.sh` and `scripts/restore.sh` target **G7+ databases** (0005
audit tables/audit role plus the `larcombe_backup` role and config below). For
a pre-G7 upgrade, first take the one-off encrypted dump in §5.1 (no audit
anchor); switch to `scripts/backup.sh` after migrations, role setup, audit init
and keys init.

1. Create `/opt/larcombe/env/backup.env` (0600, owned `larcombe-backup`)
   from `deploy/backup.env.example`. This is separate from `app.env` and holds
   no app/session/master/blind-index/audit keys. Set libpq connection settings
   for `larcombe_backup` (`PGHOST`, `PGPORT`, `PGUSER=larcombe_backup`,
   `PGDATABASE`, `PGPASSFILE=/opt/larcombe/env/backup.pgpass` 0600), or
   `BACKUP_DB_URL` (parsed into PG* env, never argv), plus
   `BACKUP_GPG_FINGERPRINT`, `GNUPGHOME=/opt/larcombe/gpg-backup`,
   `BACKUP_LOCAL_DIR`, `BACKUP_WORK_DIR` (root disk, same filesystem, not
   `/tmp`), retention, destination and `LARCOMBE_ADMIN_DATABASE_URL` set to
   the **`larcombe_audit`** URL for read-only anchor capture. The database
   name is derived from `BACKUP_DB_NAME`, `PGDATABASE`, `BACKUP_DB_URL` and
   `LARCOMBE_ADMIN_DATABASE_URL`; if present values disagree the script
   refuses (it never guesses a different database). `BACKUP_PGHOST` is
   forwarded as `PGHOST` when set.
2. Validate without dumping: `/opt/larcombe/app/scripts/backup.sh --dry-run`
   (checks config, GPG recipient, DB connectivity, remote destination
   reachability and free space).
3. Take a backup: `/opt/larcombe/app/scripts/backup.sh` as
   `larcombe-backup`. It runs `pg_dump -Fc --no-password` directly as
   `larcombe_backup` (no sudo/superuser shell) to a **0600 plaintext
   custom-format temp file** under the 0700 run work dir (`BACKUP_WORK_DIR`,
   default `/opt/larcombe/backups/.work`), captures an audit anchor
   (read-only; backup.env has no audit key), GPG-encrypts that temp file with
   AES-256 to the pinned public key, then removes/shreds the temp dump; the
   EXIT trap cleans the run work dir on success and failure. It writes the
   manifest/sha256/anchor/latest atomically, copies the encrypted artifacts to
   the configured remote destination and verifies the remote checksum/marker.
   Published artifacts are encrypted and no plaintext remains after cleanup;
   the work dir (including the brief plaintext temp dump) is never published
   or copied to the remote destination. A partial/failed backup or failed
   remote copy is never green and never replaces the last good manifest.
4. Verify an existing backup:
   `backup.sh --verify <manifest-or-dump>` checks manifest, size, SHA-256,
   anchor JSON and the GPG container; with `BACKUP_VERIFY_DECRYPT=1` and a
   restore GNUPGHOME/passphrase file it also tests decryption.
5. Schedule: `deploy/larcombe-backup.timer` defaults to daily 02:15 UTC,
   `Persistent=true`, randomized delay. To set a different
   `BACKUP_TIME_UTC` documented in `backup.env`, run
   `deploy/larcombe-install-backup-timer.sh [HH:MM]` as administrator; it
   writes `/etc/systemd/system/larcombe-backup.timer.d/10-time.conf`, reloads
   systemd and restarts the timer. A 6-hourly schedule is possible; align the
   doctor 26-hour freshness threshold with the chosen cadence.
6. Retention: default keep the newest 14 Larcombe encrypted files/manifests
   (`BACKUP_RETENTION_COUNT`), or configured daily/weekly/monthly tiers.
   Retention acts only on known `larcombe-<UTC timestamp>` files with
   manifests; never on the latest good backup, env/key copies or unrelated
   files. Off-host retention is the destination owner's responsibility with at
   least the same retention.
7. Off-host: the backup job's remote destination (rsync/scp/sftp) must pass
   remote SHA-256/marker verification; a local-only staging host is an explicit
   owner-approved exception recorded outside the green claim. Remote host,
   user, port and absolute path are validated (no leading `-`/shell
   metacharacters); key auth is preferred, optional password auth uses
   `sshpass -f` with BatchMode disabled and preferred password/keyboard auth;
   set a pre-populated `BACKUP_REMOTE_KNOWN_HOSTS` for strict host-key
   checking (otherwise accept-new/TOFU applies). rsync/scp run
   `sha256sum -c` on the remote host; sftp has no remote shell, so it fetches
   the uploaded archive back and hashes the fetched bytes locally (plus
   compares the remote checksum file) — this verifies the actual remote
   artifact at the cost of an extra download. Remote verification status is
   written to `<timestamp>.remote.json`; failed copy sets `failed` and alerts.
8. Alerts: `BACKUP_ALERT_CMD` receives only a sanitized summary; never dump
   content, URLs, passwords or keys.

## 8. Restore drill (fresh database only)

Run as the `larcombe-backup` account using the administrator's own privilege
and a restore operator environment containing:

- `RESTORE_GNUPGHOME` (0700; separate GNUPGHOME with the backup private key
  imported from offline custody) and optional `RESTORE_GPG_PASSPHRASE_FILE`
  (0600);
- optional `RESTORE_WORK_DIR` (default `/opt/larcombe/restore-work`, 0700,
  owned by `larcombe-backup`) for the temporary decrypted dump. It must be
  outside `BACKUP_LOCAL_DIR` and `BACKUP_WORK_DIR`; the script refuses a work
  dir inside either backup directory, so plaintext is never in the retention
  or remote-copy scope;
- libpq connection settings for `larcombe_backup` (`PGHOST`/`PGPORT`/`PGUSER`/
  `PGPASSWORD` or `PGPASSFILE`, or `BACKUP_DB_URL`) used for `createdb`,
  `pg_restore`, `dropdb` and checks — no sudo shell. A `PGPASSFILE` entry must
  cover the maintenance database (`postgres`) and the fresh
  `larcombe_restore_*` database as well as `larcombe_stage`; use the database
  wildcard (`host:port:*:user:password`), otherwise restore prompts for a
  password during its `psql -d postgres` existence check or `createdb`/
  `pg_restore` steps;
- the audit key ring (usually loaded from app/operator protected env) needed
  by `larcombe audit verify`;
- `RESTORE_ADMIN_DATABASE_URL` (the `larcombe_audit` URL, or `RESTORE_DB_URL`
  for a single URL) for the fresh-database alembic/audit verification URLs;
  when neither is set, the restore role's own `PG*` env is used. Objects in
  the fresh DB are owned by the backup role (`pg_restore --no-owner`), so the
  owner `LARCOMBE_MIGRATION_URL` is **not** used by default for `alembic
  current`; set `RESTORE_MIGRATION_URL_BASE` only to override that URL
  explicitly with a role that can read `alembic_version`.
  `RESTORE_APP_DATABASE_URL_BASE` (or `LARCOMBE_DATABASE_URL`) is used for
  the runtime-role smoke;
- `LARCOMBE_BIN`/`LARCOMBE_CLI` if the CLI is not `larcombe` on PATH.

```sh
# Operator/admin prepares the restore GNUPGHOME from offline custody; do not
# print env values. Run as the no-login backup account through admin privilege.
sudo -u larcombe-backup env -i ...
```

Operationally, source protected operator env without printing it, export the
`RESTORE_*` values and run:

```sh
/opt/larcombe/app/scripts/restore.sh /opt/larcombe/backups --yes
```

`restore.sh` accepts a manifest, a `.dump.gpg` file or a backup directory
(using the `latest` pointer). It:

1. validates manifest, size, SHA-256, anchor and GPG recipient/key and
   decrypts the dump **once to a 0600 root-disk work file** under
   `RESTORE_WORK_DIR` (default `/opt/larcombe/restore-work`) before creating
   anything (this is not a pure streaming restore; the plaintext work file is
   outside `/tmp`, the web root, the repository and the backup directories, is
   shredded/removed immediately after `pg_restore`, and is removed by the EXIT
   trap on every failure path; the work directory is removed too);
2. creates only a fresh `larcombe_restore_<UTC>_<pid>` database (prefix
   checked; existing/live/system names refused) as `larcombe_backup`
   (`CREATEDB`, owned by that role; `RESTORE_DB_OWNER` is normally empty);
3. runs `pg_restore --no-password --exit-on-error --no-owner` from the
   decrypted work file into the fresh DB (no superuser, no sudo);
4. checks `alembic current` against the manifest head, restored row counts
   against the manifest (fail-closed if lower), runs
   `larcombe audit verify --all --anchor-file <anchor> --json` (add
   `--require-head` for a quiesced/exact-head backup) with the fresh admin
   URL, and performs the `larcombe_app` read smoke when a runtime URL base is
   supplied;
5. on success drops the temporary database unless `--keep` is given; on any
   failure drops the database and work files in a trap. `--keep` is for
   operator inspection only; drop it manually afterwards.

Never restore over the live staging database as a normal operation. A
production incident restore needs an approved procedure, a verified
pre-restore backup and a maintenance window; this script never modifies the
live database.

## 9. Audit verify, export, anchors and key rotation

- `larcombe audit verify --all [--anchor-file FILE] [--json] [--strict]
  [--require-head]` recomputes every chain, checks heads/row counts and an
  external anchor prefix. `--all`/`--global` require
  `LARCOMBE_ADMIN_DATABASE_URL` pointing at the privileged audit role
  (`larcombe_audit`); `--tenant <uuid|slug>` may use the runtime URL with
  tenant binding.
- `larcombe audit export --tenant <uuid|slug> --format jsonl [--output FILE]`
  (or `--global`) writes rows plus a typed head trailer; files are 0600 and
  contain no key or decrypted tenant data.
- `larcombe audit anchor [--all|--tenant|--global] --output FILE` captures
  head metadata for the backup manifest and restore drill. It is read-only and
  the backup job carries no audit key ring; the CLI must run anchor capture
  without the audit key. The backup script calls `--all` automatically.
- Audit key rotation: stop writers, take a verified backup, generate a new
  32-byte audit key, set it as current with an incremented
  `LARCOMBE_AUDIT_KEY_VERSION`, move the previous current key/version into
  `LARCOMBE_AUDIT_PREVIOUS_KEYS`, restart services, then run
  `larcombe audit verify --all --strict` (with the audit role URL and key
  ring). New rows use the new version; old rows remain verifiable with
  retained versions. Never delete a retained key version while any row
  references it; do not rehash or reset the chain.

## 10. Tenant DEK rotation

Per-tenant DEKs are wrapped by the master key. G7 does not rotate the master
key or the blind-index key.

1. Stop web and dispatcher writers for the affected tenant(s) and take a
   verified backup.
2. With `LARCOMBE_ADMIN_DATABASE_URL` set to the **owner `larcombe`** URL
   (not the read-only audit role), run
   `larcombe keys rotate --tenant <uuid|slug> --dry-run` and review counts by
   table/current key version, including retained immutable `reply_events`.
3. Run without `--dry-run`; on interruption rerun (or `--resume`). Mutable
   `contacts`/`messages` ciphertexts are re-encrypted with the new active DEK
   and verified; `reply_events` evidence is immutable and stays readable under
   its creation DEK/legacy key, so every referenced version is retained.
4. Restart services and verify with raw SQL/doctor that new tenant rows use
   `tenant-dek`/the active version; `reply_events` rows stay on their original
   version. Old DEKs are never deleted; a second run is idempotent.

## 11. Doctor

`larcombe doctor [--json] [--strict]` is a read-only control-plane check. It
reports `pass`/`warn`/`fail` per named check and exits 0 with no failures (1
for a failure, 2 if it could not run); `--strict` treats warnings as failures.

- Run it with the app env (`LARCOMBE_DATABASE_URL` runtime role,
  `LARCOMBE_ADMIN_DATABASE_URL` = `larcombe_audit` URL), the audit key ring,
  `BACKUP_LOCAL_DIR=/opt/larcombe/backups`, and `RESTORE_GNUPGHOME` pointing
  to an operator-approved restore keyring if decrypt-testing is wanted.
- Optional filesystem checks: `LARCOMBE_ENV_FILE` (must exist and be mode
  0600) and `LARCOMBE_KEY_DIR` (must be a 0700 directory) are checked when
  set; set them in the operator environment for strict sign-off. `BACKUP_LOCAL_DIR`
  must be 0700.
- **Backup check**: doctor requires a manifest less than 26 hours old, a
  non-empty encrypted file with matching SHA-256 and an audit anchor, and no
  partial files. If `RESTORE_GNUPGHOME` is set it decrypt-tests the latest
  backup (`pass`); if it is not available it returns **warn "not
  decrypt-tested"**. `--strict` turns that warning into a failure. Offline
  custody of the restore key is the default, so a strict-green staging check
  needs a temporary operator restore keyring (or a documented accepted
  warning outside strict). Remote destination status (`*.remote.json`) and
  off-host copies are not proven by the local backup check; review them and
  alert separately.
- **Services**: checks `larcombe-web`, `larcombe-dispatch.timer` and
  `larcombe-backup.timer` are active when systemd is available.
- **IP/access**: doctor validates `ADMIN_ALLOWED_IPS`/trusted-proxy settings
  and runtime configuration. It does **not** parse or verify the installed
  nginx snippet; verify `/u/`, portal/static/healthz/API allowlists and
  headers with the curl smoke tests in §6 after any nginx change.
- **Database/audit**: runtime role must be least privilege, migration head
  must match, `tenant_data_keys`/audit tables must exist, admin URL must read
  the migration revision, and audit must be initialized and verifiable with
  the audit role URL + key ring. `larcombe keys` operations instead use the
  owner `larcombe` URL as described in §4.
- **DEKs**: doctor's `deks` check warns (`N tenant(s) have no active DEK yet
  (lazy creation)`) while any existing tenant lacks an active DEK, because
  the runtime creates DEKs lazily. Run `larcombe keys init --all` with
  `LARCOMBE_ADMIN_DATABASE_URL` set to the **owner `larcombe`** URL before
  `larcombe doctor --strict` sign-off when tenants already exist; the audit
  role only reads `tenants`/`tenant_data_keys` for this check.

Troubleshooting: audit/keys failures usually mean missing audit key ring,
wrong `LARCOMBE_ADMIN_DATABASE_URL` role for the command, or a key file
permission/ownership error (0600 file, 0700 dir); never print key values.
Backup/restore errors `pg_dump major version ... does not match PostgreSQL
server major ...` / `pg_restore major version ...` mean the installed client
tools do not match the server major: install the matching client major (PG16
for a PG16 server, e.g. Ubuntu 24.04), not just `libpq`. On a `pg_dump` or
`pg_restore` failure the script prints the last 20 lines of that tool's stderr
(diagnostic text only, never dump contents) before exiting.
Allowlist failures mean the host snippet and `ADMIN_ALLOWED_IPS` do not mirror
the owner-supplied CIDRs. Backup failures usually mean the stale/absent
manifest, a GPG recipient/keyring problem, missing backup role credentials,
remote verification failure, or an unset `RESTORE_GNUPGHOME`. Do not weaken
unit hardening to fix a path/key/config error.

## 12. Rollback, incidents and scans

- **Rollback**: the audit chain is forward-only. Do not downgrade 0005/0006
  on live data: 0005 drops chain columns/heads and 0006 drops tenant DEKs and
  would make DEK-encrypted data unreadable. The supported rollback is forward
  G7 code; for a failed migration restore the verified pre-upgrade backup with
  pre-G7 code and matching pre-G7 keys in a maintenance window.
- **Leaked secret**: remove the copy, rotate every affected secret and follow
  the incident process. A leaked `app.env`/`backup.env` copy requires rotating
  session, worker-token, database-role and any other exposed credentials; a
  leaked master key is a full re-key project outside G7 — stop sending,
  preserve evidence and notify per policy. Do not simply delete the file and
  continue. Revoke/reissue worker tokens after rotating the worker-token
  secret.
- **Reported abuse**: suspend the tenant/campaign with a recorded reason and
  audit entry, stop further leasing/sending, preserve audit log, ledgers,
  reply evidence and a backup before disabling anything, then investigate.
  Never delete ledger or audit rows to clean up an incident.
- **Database corruption/loss**: restore the latest verified encrypted backup
  into a fresh database (as the backup account), verify audit with its anchor,
  then perform the approved incident cutover; keys are never recovered from
  the database or a backup.
- **Backup private key loss**: encrypted backups cannot be restored; recover
  the private key from offline custody or treat earlier encrypted backups as
  lost. Store the private key and passphrase separately and test restore.
- **Dependency/secret/lint checks** before a release or host checkpoint:
  `uv export --frozen --no-hashes --no-emit-project -o
  /tmp/larcombe-requirements.txt && uv run --with pip-audit pip-audit -r
  /tmp/larcombe-requirements.txt` (no known high/critical vulnerability unless
  documented with a time-bounded accepted-risk entry), the repository secret
  scan (`python3 deploy/secret-scan.py`, also run in CI), and
  `uv run ruff check .`. Record exact commands/results; a network failure is
  recorded, not treated as clean.
- **Accepted dependency risk (reviewed 2026-12-30, expires 2027-01-31)**:
  `pip-audit` against the locked dependency set reports `PYSEC-2026-1845` /
  `CVE-2025-71176` / `GHSA-6w46-j5rx-g56g` in `pytest 8.4.2` (moderate:
  predictable local temporary directory handling, `CVSS:3.1/AV:L/AC:L/PR:N/
  UI:N/S:C/C:L/I:L/A:L`; fixed in `9.0.3`). The project pins
  `pytest>=8.3,<9`; the dependency bump to `pytest>=9.0.3` is tracked
  separately. Until then CI runs `pip-audit` with
  `--ignore-vuln PYSEC-2026-1845` **and** a hard expiry check that fails the
  job after 2027-01-31; remove both with the upgrade. Mitigation meanwhile:
  CI/test runs use ephemeral runners, and local test runs should use a
  private `TMPDIR`; do not run untrusted code as the same user on a shared
  host. Evidence: `pip-audit -r <locked requirements>` reported only this
  finding (2 advisory rows, 1 package); with the ignore it reports "No known
  vulnerabilities found, 2 ignored". CI performs the same requirements export
  and audit. The repository secret scan passed over 242 files (2026-12-30)
  and is enforced in CI.
