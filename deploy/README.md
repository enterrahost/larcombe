# Larcombe deployment assets

Public, generic systemd units and an environment template for a single-host
install. Hosts adapt the service account and paths to local policy. No
generated environment file or secret belongs in this repository.

## Files

| File | Purpose |
|---|---|
| `larcombe-web.service` | FastAPI/Uvicorn web portal on `127.0.0.1:8000`, behind nginx |
| `larcombe-dispatch.service` | One-shot dispatcher pass (`larcombe dispatch --once`) |
| `larcombe-dispatch.timer` | Runs the dispatcher pass every 30 seconds |
| `larcombe-backup.service` | One-shot encrypted `pg_dump` backup job (dedicated backup env) |
| `larcombe-backup.timer` | Daily 02:15 UTC backup schedule, persistent, randomized delay |
| `env.example` | Environment template showing every variable the app reads |
| `backup.env.example` | Separate 0600 backup-job environment template |
| `larcombe-install-backup-timer.sh` | Renders `BACKUP_TIME_UTC` into a timer drop-in |
| `nginx/larcombe-staging.conf.example` | Larcombe-only nginx locations/allowlists template |
| `nginx/larcombe-limits.conf.example` | Additive `limit_req_zone` and `$larcombe_u_csp` content-type CSP map for the public `/u/` page |
| `secret-scan.py` | Repository secret scan (`python3 deploy/secret-scan.py`; CI step) |
| `license-scan.py` | No-network dependency licence scan (`uv run python deploy/license-scan.py` from the synced project env; CI step) |

Related documentation: the release summary is
[docs/deployment-notes.md](../docs/deployment-notes.md); the full operator
procedure is [docs/runbook.md](../docs/runbook.md); tenant usage is
[docs/tenant-guide.md](../docs/tenant-guide.md), the worker/public API contract
is [docs/api-reference.md](../docs/api-reference.md), and module authorship is
[docs/module-author-guide.md](../docs/module-author-guide.md). The release
history and deferred work are in [CHANGELOG.md](../CHANGELOG.md) and
[docs/backlog.md](../docs/backlog.md).

## Layout and service account

- Application checkout: `/opt/larcombe/app`
- Virtualenv: `/opt/larcombe/venv` (built with
  `uv sync --all-packages --dev --locked`)
- Environment file: `/opt/larcombe/env/app.env`, mode `0600`
- Writable logs directory: `/opt/larcombe/logs`
- Backup directory: `/opt/larcombe/backups` (`0700`); work dir under it (`0700`,
  root disk, never `/tmp`); separate restore work dir
  `/opt/larcombe/restore-work` (`0700`, never inside backups); public-only
  backup GPG keyring at `/opt/larcombe/gpg-backup` (`0700`)
- The web and dispatcher units run as the dedicated, unprivileged `larcombe`
  account (no sudo; hardened with NoNewPrivileges/CapabilityBoundingSet=).
  Create it
  during deployment (for example `useradd --system --home-dir /opt/larcombe
  --shell /usr/sbin/nologin larcombe`) or adjust `User=`/`Group=` to the
  host's own service account. It must be able to read the app and venv and
  write the logs directory. systemd reads `EnvironmentFile` as root before
  dropping privileges, so the env file may stay `0600`.
- Backup/restore run as a **separate** no-login/no-sudo `larcombe-backup`
  account, added to the `larcombe` group read-only so it can execute the
  installed CLI. It owns `/opt/larcombe/backups` (and `.work`),
  `/opt/larcombe/restore-work`, `/opt/larcombe/gpg-backup` (public-only
  keyring) and
  `/opt/larcombe/env/backup.env` (0600). Do not share the app account or give
  it sudo; database access uses dedicated roles and libpq credentials.

## Environment

Copy `env.example` to `/opt/larcombe/env/app.env`, fill in real values and
keep it out of git. Important variables:

- `LARCOMBE_DATABASE_URL` — runtime connection for the web app **and** the
  dispatcher. It must use the non-owner `larcombe_app` role (`NOSUPERUSER`,
  `NOBYPASSRLS`); startup refuses anything else.
- `LARCOMBE_ADMIN_DATABASE_URL` — bootstrap and privileged administration
  only. It has no fallback; the dispatcher uses only the runtime URL.
- `LARCOMBE_MIGRATION_URL` — Alembic only. Never read by the running
  processes.
- Database roles: `larcombe_app` (runtime), `larcombe_audit` (privileged
  audit/doctor explicit-SELECT scope + audit init, no `pg_read_all_data`; used
  as `LARCOMBE_ADMIN_DATABASE_URL` for audit commands) and `larcombe_backup`
  (backup/restore; `CREATEDB BYPASSRLS` + `pg_read_all_data`).
  `scripts/setup_app_role.sql` provisions all three
  after migrations; passwords come from `LARCOMBE_APP_ROLE_PASSWORD`,
  `LARCOMBE_AUDIT_ROLE_PASSWORD`, `LARCOMBE_BACKUP_ROLE_PASSWORD` in the
  operator environment, never from argv or logs.
- `LARCOMBE_WORKER_TOKEN_SECRET` — dedicated HMAC secret for hashing worker
  bearer tokens (ADR 0007 §7.1). At least 32 random bytes, for example
  `openssl rand -base64 48`. When unset, the app falls back to the
  domain-separated session secret; a dedicated value is recommended. Rotating
  it invalidates every issued worker token, which must then be reissued in
  the portal. Never commit or print it.
- `LARCOMBE_SESSION_SECRET`, `LARCOMBE_MASTER_KEY`,
  `LARCOMBE_BLIND_INDEX_KEY` and `LARCOMBE_KEY_ID` /
  `LARCOMBE_KEY_VERSION` — session, CSRF and field-encryption secrets. Back
  them up separately from the database.
- `LARCOMBE_AUDIT_KEY` / `LARCOMBE_AUDIT_KEY_VERSION` (and optional
  `LARCOMBE_AUDIT_PREVIOUS_KEYS`) — audit hash-chain HMAC key ring; retain
  every version referenced by rows. Master, blind-index and audit keys also
  accept `_FILE` paths (0600, outside web root/repo). Use a real
  `LARCOMBE_KEY_ID` outside local/test; dev key IDs are refused there.
- `LARCOMBE_ORIGIN`, `LARCOMBE_RP_ID`, `LARCOMBE_ROOT_PATH`,
  `LARCOMBE_WEB_DIR`, `ADMIN_ALLOWED_IPS`, `TRUSTED_PROXY_IPS` — browser
  origin and WebAuthn RP ID, the reverse-proxy prefix (`/larcombe` here), the
  deployed `web/` directory, and the portal IP allowlist / trusted proxies.
  See `env.example` and ADR 0004.
- `LARCOMBE_DISPATCH_INTERVAL_SECONDS` (default `15`) and
  `LARCOMBE_PREFLIGHT_BATCH` (default `20`) — dispatcher loop interval and
  per-tenant bounded pre-flight batch (ADR 0007 §5.2).
- `LARCOMBE_HOURLY_PACE` (default `20`; must be one of `20`, `50`, `100`),
  `LARCOMBE_DAILY_CAP` (default `200`; range 1–10,000) and
  `LARCOMBE_TENANT_TIMEZONE` (default `UTC`; validated IANA zone) — default
  tenant pacing. Minimum spacing between leases is `3600 / per_hour` seconds
  (20 → 180 s, 50 → 72 s, 100 → 36 s), with no burst or credit accumulation.
  A tenant settings row can override these within the allowed presets.
- `LARCOMBE_LEASE_SECONDS` (default `120`; range 30–3600) — worker lease TTL.
  There is no heartbeat at G5; an unreported lease becomes `possibly_sent` at
  expiry, and a late `sent` report can still confirm it.
- `LARCOMBE_DELIVERY_MAX_ATTEMPTS` (default `3`: one initial + two retries;
  range 1–5) and `LARCOMBE_RETRY_BACKOFF_SECONDS` (default `300`) — definite
  failure retry policy. The delay is base × 2^(attempt−1), capped at 3600 s;
  `possibly_sent` is never retried automatically.
- `LARCOMBE_WORKER_RATE_LIMIT_PER_MINUTE` (default `60`; range 1–600) —
  per-token fixed-window worker API limit (over limit → 429 with
  `Retry-After`). It is per token, not per tenant; pacing and the
  one-outstanding-lease gates still apply.
- `LARCOMBE_UNSUBSCRIBE_EXPIRY_DAYS` (default `365`) and
  `LARCOMBE_UNSUBSCRIBE_RATE_LIMIT` (default `30` per 600 s) — public
  unsubscribe capability limits.

## Database migrations (upgrade)

Migrations run as the owner/migrator role, never as `larcombe_app` and never
as a superuser through the application:

```sh
cd /opt/larcombe/app
LARCOMBE_MIGRATION_URL='postgresql+psycopg://<owner>:<password>@127.0.0.1:5432/<database>' \
  /opt/larcombe/venv/bin/alembic upgrade head
/opt/larcombe/venv/bin/alembic current
```

Create the `larcombe_app` login role **before** migrating: migrations grant
explicit least-privilege table/sequence privileges only when that role
already exists, and they never create roles. After migrations, run
`scripts/setup_app_role.sql` as the database superuser with
`LARCOMBE_APP_ROLE_PASSWORD`, `LARCOMBE_AUDIT_ROLE_PASSWORD` and
`LARCOMBE_BACKUP_ROLE_PASSWORD` set; it creates/refreshes all three login
roles (`larcombe_app`, `larcombe_audit`, `larcombe_backup`) and resets their
least-privilege grants. It is safe to rerun after every migration.

The G5 dispatcher/worker release adds migration **`0003_g5`** (worker tokens,
worker IP allowlist and message lease/retry columns). Run `alembic upgrade
head` as the owner after deploying the G5 code and before restarting the web
service or starting the dispatcher. G1–G4 installed up to `0002_g2_auth`;
G5 is the first release to require `0003_g5`.

## Installing the units

Web portal:

```sh
sudo install -m 0644 deploy/larcombe-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now larcombe-web
```

Dispatcher (timer-driven, one pass every 30 seconds):

```sh
sudo install -m 0644 deploy/larcombe-dispatch.service /etc/systemd/system/
sudo install -m 0644 deploy/larcombe-dispatch.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now larcombe-dispatch.timer
systemctl list-timers larcombe-dispatch.timer
```

Enable only the timer. Running `larcombe-dispatch.service` directly is fine
for a one-off pass (`systemctl start larcombe-dispatch.service`); it is a
`Type=oneshot` unit, not a long-running daemon.

### What the dispatcher does

Per ADR 0007 §5.2, `larcombe dispatch` is the **pre-flight re-assessor and
lease-expiry reaper**, not a lease point. One pass (`--once`):

1. reaps expired `dispatched` leases into `possibly_sent` (never back to
   `approved`), consulting the compliance engine so POPIA claims/holds stay
   fail-closed;
2. pre-flights approved, due messages — campaign active, contact still in the
   list, `scheduled_at <= now` — running the content guard and compliance
   assessment so held/pending messages are moved before a worker fetches
   them (up to `LARCOMBE_PREFLIGHT_BATCH` per tenant);
3. skips suspended/terminated tenants and paused/archived campaigns.

It never leases, consumes or releases a message, and it never sends mail.
`GET /api/v1/outbox/next` is the single lease point; the tenant Sender App
pulls and sends with its own provider credentials. Without `--once`, the
command runs a loop with interval `LARCOMBE_DISPATCH_INTERVAL_SECONDS`
(default 15 s), which can be used instead of the timer by running the service
as a long-lived unit; do not enable both the loop and the timer.

## Update order

1. Sync the approved commit into `/opt/larcombe/app`.
2. `/opt/larcombe/tools/uv-venv/bin/uv sync --all-packages --dev --locked`
   with `UV_PROJECT_ENVIRONMENT=/opt/larcombe/venv`.
3. Run `alembic upgrade head` as the owner with `LARCOMBE_MIGRATION_URL` if
   the release adds a migration (G5: `0003_g5`; G6: `0004_g6`; G7:
   `0005_g7_audit_chain` then `0006_g7_encryption`).
4. Run `scripts/setup_app_role.sql` as the database superuser (with the three
   role-password environment variables) to create/refresh the runtime, audit
   and backup roles and their grants. For a fresh G7 audit chain, run
   `larcombe audit init --all` with `LARCOMBE_ADMIN_DATABASE_URL` set to the
   `larcombe_audit` URL and the audit key ring in the operator environment.
5. `sudo systemctl restart larcombe-web`.
6. Install or update the dispatcher units and `sudo systemctl enable --now
   larcombe-dispatch.timer`; check `systemctl status` and the journal.
7. Install/refresh the backup service and timer
   (`deploy/larcombe-backup.service`, `.timer`), run
   `deploy/larcombe-install-backup-timer.sh` if `BACKUP_TIME_UTC` differs
   from 02:15, and verify `backup.sh --dry-run` as `larcombe-backup`.
8. Smoke the dispatcher with `larcombe dispatch --once` (under the staging
   environment) and check `GET /healthz` and the portal login page.

## Backups, restore and G7 deployment hardening

The full operator procedure is in `docs/runbook.md`. Summary:

- `scripts/backup.sh` reads its own 0600 `backup.env` (not `app.env`), dumps
  the database directly as the dedicated **`larcombe_backup`** role
  (`LOGIN NOSUPERUSER CREATEDB BYPASSRLS`, member of `pg_read_all_data`) via
  libpq `PG*` env/`PGPASSFILE` (or `BACKUP_DB_URL`); no sudo or superuser
  shell. It is a **G7+ tool**: it needs the `0005` audit tables/audit role for
  anchor capture and the `larcombe_backup` role/config; for a pre-G7 upgrade
  use the one-off encrypted dump in [docs/runbook.md §5.1](../docs/runbook.md)
  before migrating. `pg_dump -Fc` writes a 0600 plaintext temp dump under the
  0700 run work dir (`BACKUP_WORK_DIR`, default `/opt/larcombe/backups/.work`);
  the script GPG-encrypts it, removes/shreds the temp dump (EXIT-trap cleanup)
  and publishes only encrypted artifacts with an atomic
  manifest/sha256/anchor/latest plus optional verified remote copy. No
  plaintext remains after cleanup, and the work dir is not copied remotely.
  It supports `--dry-run` and `--verify`; retention only touches
  Larcombe timestamped files. The database name is derived from
  `BACKUP_DB_NAME`/`PGDATABASE`/`BACKUP_DB_URL`/`LARCOMBE_ADMIN_DATABASE_URL`
  and conflicting names are refused. `larcombe audit anchor` must run without
  an audit key ring; backup.env carries no audit/encryption keys.
  rsync/scp verify the remote file with remote `sha256sum -c`; sftp has no
  remote shell, so it fetches the uploaded archive back and hashes the fetched
  bytes locally (extra download).
- `scripts/restore.sh <manifest|dump|DIR> [--keep] [--yes]` restores only into
  a fresh `larcombe_restore_<UTC>` database owned by the backup role, verifies
  manifest/checksum/GPG, runs `alembic current`, row-count and audit-anchor
  verification and a runtime role smoke, then drops the temporary DB unless
  `--keep`. It uses libpq `PG*` env/`PGPASSFILE` (dedicated backup role, no
  sudo) and `--no-owner` for the temporary drill DB; `RESTORE_ADMIN_DATABASE_URL`
  / `RESTORE_DB_URL` supply the alembic/audit verification URLs. The temporary
  decrypted dump lives under `RESTORE_WORK_DIR` (default
  `/opt/larcombe/restore-work`; refused inside the backup directories) and is
  shredded/removed after `pg_restore` and in the EXIT trap.
- `larcombe-backup.timer` defaults to daily 02:15 UTC. Change the time with
  `deploy/larcombe-install-backup-timer.sh` (or a timer drop-in), and keep
  `BACKUP_TIME_UTC` documented in `backup.env`.
- nginx changes are Larcombe-only (`deploy/nginx/*.example`): public `/u/`
  only, `/static/` + `/healthz` admin/loopback, `/api/v1/` admin + worker
  egress CIDRs + loopback, portal admin allowlist mirrored in
  `ADMIN_ALLOWED_IPS`. `proxy_pass` strips `/larcombe` for `/u/`, `/api/v1/`
  and `/healthz` so the upstream path matches the middleware exemptions and
  routes; `/larcombe/static/` preserves the prefix because the app's
  StaticFiles mount only matches under `root_path` (stripping it returns 404),
  while the raw-path middleware check keeps static admin/loopback-only.
  Upload body caps: `/u/` is 16k and `/api/v1/` is 128k (above the app's
  64 KiB worker cap); the `/larcombe/` portal is **12m** for CSV imports
  (app CSV file limit 10 MiB / 10,000 rows; requests above 12m get nginx
  413). Portal `proxy_read_timeout` and `proxy_send_timeout` are **120s** for
  slow uploads/large imports (other locations keep their existing timeouts).
  Mirror these portal limits in your own reverse proxy/CDN.
  `/u/` CSP is selected by upstream content type via the map in
  `larcombe-limits.conf` (page CSP vs `default-src 'none'` for theme.css).
  Back up the snippet, run `nginx -t`, reload only and keep a timed revert
  while testing.
- The web/dispatch units add kernel/device/namespace/syscall restrictions.
  The backup unit runs as `larcombe-backup`, keeps `NoNewPrivileges` and an
  empty capability set, and uses no sudo; its only writable path is the
  backup directory.

## Manual local SMTP capture (G5 checkpoint)

Use a loopback capture only, with reserved/test addresses — never real
recipients from staging or CI. `aiosmtpd` is a development/test-only
dependency:

```sh
uv run python -m aiosmtpd -n -l 127.0.0.1:8025
```

Point a local Sender App at `127.0.0.1:8025` with SMTP security `none`, run
the app and `larcombe dispatch --once`, then approve and send one CAN-SPAM
message and confirm the captured `To`, `Subject`, body, footer and
`X-Msg-Ref`, the `sent` state and audit rows. Approve a second POPIA message
for the same contact and confirm it cannot be fetched or sent. Trigger an
ambiguous send to confirm `possibly_sent` with no retry, verify raw database
ciphertext, and confirm `larcombe dispatch --once` reaps an expired lease.
Staging capture is allowed only under the approved runbook.

## Security notes

No environment file, key or token may be committed. Keep `app.env` at mode
`0600` outside the web root, restrict admin/bootstrap credentials to
operator use, and back up the master, blind-index and token secrets
separately from the database. IP allowlists, dedicated service accounts,
Postgres loopback binding and encrypted backups are production requirements;
the staging allowlist may be temporarily open during gate testing and must
be restricted before G7 sign-off.
