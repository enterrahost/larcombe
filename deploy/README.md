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
| `env.example` | Environment template showing every variable the app reads |

## Layout and service account

- Application checkout: `/opt/larcombe/app`
- Virtualenv: `/opt/larcombe/venv` (built with
  `uv sync --all-packages --dev --locked`)
- Environment file: `/opt/larcombe/env/app.env`, mode `0600`
- Writable logs directory: `/opt/larcombe/logs`
- The units run as the dedicated, unprivileged `larcombe` account. Create it
  during deployment (for example `useradd --system --home-dir /opt/larcombe
  --shell /usr/sbin/nologin larcombe`) or adjust `User=`/`Group=` to the
  host's own service account. It must be able to read the app and venv and
  write the logs directory. systemd reads `EnvironmentFile` as root before
  dropping privileges, so the env file may stay `0600`.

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
already exists, and they never create roles. `scripts/setup_app_role.sql`
refreshes the role's attributes, password and grants afterwards if needed.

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
   the release adds a migration (G5: `0003_g5`).
4. `sudo systemctl restart larcombe-web`.
5. Install or update the dispatcher units and `sudo systemctl enable --now
   larcombe-dispatch.timer`; check `systemctl status` and the journal.
6. Smoke the dispatcher with `larcombe dispatch --once` (under the staging
   environment) and check `GET /healthz` and the portal login page.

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
