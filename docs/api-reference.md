# Larcombe API reference

Release: `v0.1.0-internal` (package version `0.1.0`). This reference covers the
worker HTTP API, the public unsubscribe capability, the CLI, and the
Sender App call sequence. It is derived from the code and ADRs 0007/0008; if
this page and the code differ, the code and its tests win. JSON examples use
reserved `.example` values and are illustrative.

Base URL: the tenant's browser origin plus `LARCOMBE_ROOT_PATH` (for example
`https://mail.example.com/larcombe`). Upstream paths are stripped by nginx as
documented in the [operator runbook](runbook.md): `/api/v1/...` on the app,
exposed at `<root_path>/api/v1/...`; `/u/...` at `<root_path>/u/...`.

## 1. Conventions and limits

- JSON over HTTPS. Worker error responses have the shape
  `{"error": "<code>", "message": "<safe message>"}` and `Cache-Control:
  no-store`. Portal endpoints normally render HTML; where a portal route
  supports JSON, it returns JSON when `Accept: application/json` is sent
  without `text/html`, or when the request `Content-Type` is
  `application/json`. The worker API below is JSON-only.
- **No interactive OpenAPI/Swagger UI or `/openapi.json` is exposed.** The app
  factory disables FastAPI's `docs_url`, `redoc_url` and `openapi_url`; the
  worker router is mounted as a plain API router. This document and the code
  are the contract. Do not rely on `/docs`, `/redoc` or `/openapi.json`.
- Transport limits: nginx allows up to 128 KiB on `/api/v1/`; the application
  independently enforces a **64 KiB** JSON body limit for worker endpoints and
  returns `413 payload_too_large` above it. The public `/u/` location allows
  **16 KiB** request bodies.
- All worker endpoints are rate-limited per **token** in a fixed 60-second
  window (default `LARCOMBE_WORKER_RATE_LIMIT_PER_MINUTE=60`, range 1–600).
  `429` responses include `Retry-After` (seconds). The rate-limit counter is
  consumed before the per-endpoint IP-allowlist check.
- Client address: nginx overwrites `X-Forwarded-For` with `$remote_addr`; the
  app trusts proxy headers only from `TRUSTED_PROXY_IPS` (loopback nginx). The
  tenant worker IP allowlist is matched against that resolved client address.
- Database credentials, tokens, passwords, encryption keys and raw contact
  data are never returned by these APIs. Do not log request bodies, token
  values or reply content.

## 2. Worker authentication and authorization

Worker endpoints are under `/api/v1/` and require a bearer token:

```http
Authorization: Bearer lcw_<opaque token shown once at creation>
Content-Type: application/json      # required for POST bodies
```

Tokens are created/rotated/revoked in the portal under **Settings → Workers**;
only a keyed hash is stored. The raw token is shown once. A dedicated
`LARCOMBE_WORKER_TOKEN_SECRET` is recommended (the app falls back to a
domain-separated session secret if it is unset); rotating it invalidates every
previously issued token. Token scopes:

| Scope | Endpoint(s) |
|---|---|
| `outbox:read` | `GET /api/v1/outbox/next` |
| `delivery:write` | `POST /api/v1/delivery` |
| `replies:write` | `POST /api/v1/replies` |

`POST /api/v1/whoami` requires a valid token but no particular scope, and does
**not** enforce the IP allowlist (it reports whether the current address is
allowed).

Authorization checks, in order for each protected endpoint:

1. Parse `Authorization: Bearer <raw>` strictly (`Bearer` case-insensitive,
   exactly two space-separated parts, raw value non-empty, ≤200 chars, no
   whitespace). Missing/invalid/revoked/unknown token → `401
   worker_auth_required`; the response is generic and does not reveal which
   check failed. Authentication failures are audited as
   `worker.auth_failed` where possible (no raw token is logged).
2. Tenant must exist and be `active`; otherwise `403 tenant_inactive`.
3. Required scope must be present; otherwise `403 insufficient_scope`.
4. Per-token rate limit; otherwise `429 rate_limited` with `Retry-After`.
5. For outbox/delivery/replies (not whoami): the resolved source address must
   match a CIDR in that tenant's worker IP allowlist; otherwise `403
   ip_denied` and a `worker.ip_denied` audit row. Keep the allowlist and the
   host nginx `/api/v1/` allowlist aligned; the app check is the per-tenant
   enforcement.

## 3. `GET /api/v1/outbox/next`

Lease at most one approved, due message for the authenticated tenant. Requires
`outbox:read` and an allowlisted source address.

Request: no body.

Response: `204 No Content` when there is no leasable message (the response may
include `Retry-After` when the pacing gate is waiting; `Cache-Control:
no-store` always). Otherwise `200 OK` with a JSON object:

```json
{
  "id": "3f0c7d9e-6a5b-4c1d-9e2f-7a8b9c0d1e2f",
  "to": "recipient@example.test",
  "subject": "A permitted subject",
  "body": "Rendered plain-text body...\n\n--\n...",
  "letter_body": "Rendered plain-text body...\n\n--\n...",
  "headers": {"X-Msg-Ref": "3f0c7d9e-6a5b-4c1d-9e2f-7a8b9c0d1e2f"},
  "next_available_at": "2026-12-30T12:00:00+00:00",
  "attempt": 1,
  "idempotency_key": "lease:8e3c2a10-...",
  "lease_expires_at": "2026-12-30T12:02:00+00:00"
}
```

- `body` and `letter_body` are the same complete rendered body, including the
  automatic footer and any unsubscribe wording. `headers.X-Msg-Ref` carries the
  opaque message id for reply matching.
- `idempotency_key` is the lease key. The Sender App must echo it in the
  delivery report for this attempt.
- The server reaps expired leases, applies tenant pacing/daily cap (spacing is
  `3600 / per_hour`, presets 20/50/100; no burst credit), selects an approved
  due message in an active campaign, rechecks list membership, runs content
  guard and compliance assessment, and atomically moves the message to
  `dispatched` with a lease (`LARCOMBE_LEASE_SECONDS`, default 120). Refused or
  invalid candidates are held/retried/skipped internally and not returned.
- `attempt` is the incremented attempt count. A delivered report must use the
  current lease's `idempotency_key`; a mismatched key is rejected.
- `204` is not an error; back off and poll again (honour any `Retry-After`).

Errors: `401 worker_auth_required`; `403 tenant_inactive`,
`insufficient_scope`, `ip_denied`; `429 rate_limited`.

## 4. `POST /api/v1/delivery`

Report the outcome of a lease. Requires `delivery:write` and an allowlisted
source address. The request body must be a JSON object with exactly these
allowed keys (unknown keys, nested objects/lists, or wrong types → `422
validation_failed`):

| Field | Type | Rules |
|---|---|---|
| `message_id` | string (UUID) | Required; must belong to the tenant |
| `status` | string | `"sent"` or `"failed"` |
| `definitive` | boolean, optional | For `sent`, must be absent/true; for `failed`, default `false` (ambiguous) |
| `provider_message_id` | string, optional | ≤255 chars, no control characters |
| `error_code` | string, optional | `^[a-z0-9_]{1,64}$` |
| `error` | string, optional | Control chars collapsed; email addresses and password/token/secret-like fragments replaced with `[redacted]`; trimmed to 500 chars |
| `idempotency_key` | string | Required, 1–200 chars; must equal the message's current lease key |

Success response (`200 OK`, `Cache-Control: no-store`):

```json
{"ok": true, "message_id": "3f0c7d9e-6a5b-4c1d-9e2f-7a8b9c0d1e2f",
 "state": "sent", "attempts": 1, "idempotent": false}
```

State effects (all audited; engine events drive ledgers/policy effects):

- `status="sent"` → message `sent`, `sent_at` set, `provider_message_id`
  stored; engine receives `message_sent` with outcome `provider_accepted`.
- `status="failed", definitive=false` → message `possibly_sent`; engine
  receives `message_sent` with outcome `possibly_sent`; never auto-retried.
- `status="failed", definitive=true` → engine receives `delivery_failed`. If
  the message has attempts remaining and the campaign is active, it is
  re-scheduled as `approved` with exponential backoff
  (`LARCOMBE_RETRY_BACKOFF_SECONDS`, attempt-based, cap 3600s), state
  `approved`; otherwise state `failed`. A late definitive failure for a
  `possibly_sent` message keeps state `possibly_sent` and records the failure
  evidence.

Idempotency and errors:

- Replaying the same `idempotency_key` (or the same message/status/definitive/
  provider id for an already-recorded key) returns `200` with `idempotent:
  true` and the current state; conflicting replay returns `409
  idempotency_conflict`.
- A key that is not the message's current lease key returns `409
  idempotency_key_mismatch`.
- Missing message → `404 not_found`; a message in a state other than
  `dispatched` or `possibly_sent` (after idempotent checks) → `409
  invalid_state`.
- `401`/`403`/`429` as in §2; `415 json_required` when
  `Content-Type` is not `application/json`; `413 payload_too_large`; `400
  bad_json`; `422 validation_failed`.

## 5. `POST /api/v1/replies`

Submit one inbound reply captured by the Sender App's IMAP poller (or another
tenant-side collector). Requires `replies:write` and an allowlisted source
address. The body must be a JSON object with exactly these keys (except
`truncated`, all are required):

| Field | Type | Rules |
|---|---|---|
| `message_ref` | string (UUID) or null | The `X-Msg-Ref`/message id if known |
| `from` | string | Sender address; trimmed/lowercased, single `@`, ≤320 chars, no display name/angle brackets/control chars |
| `subject` | string | ≤2000 chars; no CR/LF/control chars |
| `text` | string | Plain-text reply/excerpt, ≤32,000 chars |
| `headers` | object | String→string; only `Auto-Submitted`, `In-Reply-To`, `References`, `Message-ID`, `X-Autoreply`, `Precedence`, `X-Msg-Ref` (lower-case input keys accepted); each value ≤2000 chars, no control/CR/LF, combined key+value ≤8 KiB; unknown headers → `422` |
| `provider_message_id` | string | 1–512 chars, no control chars |
| `idempotency_key` | string | Required, 1–200 chars, no control chars |
| `truncated` | boolean, optional | Default `false`; true when the captured text was capped |

Any other top-level key, or a nested object/list other than `headers`, is
rejected with `422 validation_failed`.

Response: `201 Created` for a new reply, or `200 OK` for an idempotent replay;
`Cache-Control: no-store`. Body:

```json
{"ok": true, "reply_id": "b6a1...", "message_id": "3f0c...",
 "state": "replied", "quarantined": false, "idempotent": false}
```

When the reply cannot be matched to a message, `message_id` and `state` are
`null` and `quarantined` is `true`; the reply is still stored as encrypted
evidence and can be reviewed in **Replies → Quarantine**. It does not create
consent or trigger a send.

Behaviour (see [tenant guide](tenant-guide.md) §7):

- Reply matching uses `message_ref` plus `X-Msg-Ref`, `In-Reply-To`,
  `References` and `Message-ID` variants, then a sender/own-address fallback
  for messages in `sent`, `possibly_sent` or `replied`. Unmatched → quarantine.
- The intent classifier records `positive`, `negative`, `opt_out`,
  `auto_reply` or `unknown`, with rule/truncation/opt-out-in-auto-reply detail.
  Auto-reply/unknown do not create permanent suppression or consent. Opt-out
  and negative replies produce permanent never-mail via the policy module.
- Any matched reply stops approved sequence messages for that contact (they are
  held with `reply_stopped`). A genuine positive reply to an eligible one-shot
  POPIA request may create a follow-up draft (subject to policy/consent/list
  eligibility) and lift the exact-email send hold; follow-ups still require
  editing/approval in the portal.
- Reply body/from/subject are encrypted at rest with the tenant DEK; evidence
  is immutable and included in backups/audit. The API never returns the reply
  content; use the portal page with an authorised session.

Idempotency/errors: a repeat `idempotency_key` (or matching
`provider_message_id`) with the same provider id, sender and `message_ref` is
idempotent (`200`); conflicting reuse → `409 idempotency_conflict`; malformed
payload → `422 validation_failed`; `401`/`403`/`429` as §2; `415`/`413`/`400`
as §4. Reply-side store failures use safe messages and do not echo content.

## 6. `POST /api/v1/whoami`

Diagnostic for a Sender App/token. Requires any valid token; **no scope** and
**no IP allowlist enforcement** (a rate-limit count is still consumed). Request
body is ignored/none. Response `200 OK`, `Cache-Control: no-store`:

```json
{
  "tenant_id": "5866...",
  "token_id": "a1b2...",
  "token_name": "acme-sender-1",
  "scopes": ["outbox:read", "delivery:write", "replies:write"],
  "client_ip": "203.0.113.10",
  "allowed": true,
  "allowlist_count": 2,
  "rate_limit_per_minute": 60
}
```

`allowed` reports whether `client_ip` matches the tenant worker allowlist
(`allowlist_count` is the number of CIDR rows). `whoami` never returns the
token hash or raw token, contact data, or secret configuration. Errors:
`401 worker_auth_required`, `403 tenant_inactive`, `429 rate_limited`.

## 7. Public unsubscribe capability

These routes require no login and are the only public application surface.
Serve them only from the `/u/` nginx location (`allow all`, GET/POST,
`limit_req` zone `larcombe_u`, 16 KiB body cap); do not expose the portal,
static assets, health endpoint or worker API publicly. Public responses set
`Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `X-Robots-Tag:
noindex, nofollow` and the public CSP (`default-src 'none'; script-src 'none';
style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none';
frame-ancestors 'none'`). Nginx re-applies the same public headers at its
location so shared-host headers cannot widen or duplicate them.

### `GET /u/{token}`

- `<token>` has the form `v1.<urlsafe-random>`; it is a bearer capability and
  must not be logged, shared or placed in analytics. Only its SHA-256 hash is
  stored.
- A valid, unexpired, unrevoked token returns `200` HTML with the tenant's
  unsubscribe page (display name, masked recipient where resolvable, intro
  text and token-scoped theme stylesheet; a stored logo URL setting is not
  rendered by the public template in this release). The page posts back to
  the same `/u/{token}` path.
- Invalid/expired/revoked/unknown token returns a generic `404` HTML page (no
  token echo, no indication whether it existed).
- Public rate limit: fixed window per hashed client address + server secret
  (`LARCOMBE_UNSUBSCRIBE_RATE_LIMIT`, default 30 per 600 seconds). Over the
  limit → `429` HTML with `Retry-After`. Rate-limited requests are audited
  without raw IP or token data.

### `POST /u/{token}`

- A valid token confirms the opt-out: sets `applied_at` (one-way, concurrency
  safe), records permanent never-mail (`opt_out`) by the token's email and
  recipient/company keys, and applies the policy module's `opt_out` event when
  the linked contact/message match. Returns `200` HTML confirmation.
- Repeating the POST for the same token returns `200` idempotently; an
  already-recorded unsubscribe is reported as already applied. Invalid token →
  generic `404`; rate limit → `429` with `Retry-After`.
- Audit rows: `unsubscribe.applied` (safe fields including token hint,
  message/policy ids, evidence ref, idempotent flag) and public rate-limit
  audit; no raw token, address or IP is stored in the audit row.
- Opt-out/never-mail is permanent for the tenant/sending entity and address/
  company mapping; a later positive reply or re-import cannot override it.

### `GET /u/{token}/theme.css`

Token-scoped theme stylesheet (`Content-Type: text/css`). With a valid token it
uses the tenant branding accent; unknown tokens get a safe default theme (the
stylesheet route does not reveal token validity). `200` with `Cache-Control:
no-store`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`
and CSP `default-src 'none'`; rate-limited requests → `429` with
`Retry-After` and the same restrictive headers. Nginx's `/u/` CSP map selects
`default-src 'none'` for `text/css` and the public page CSP for HTML/429.

## 8. Portal authentication endpoints (summary)

The browser portal is not a JSON API for third-party integration, but its
security-relevant routes are: `GET /login`, passkey login/registration
begin/complete endpoints, TOTP setup/confirm/login, recovery login/codes,
step-up, session listing/revocation/logout, and the invite route
`GET /invite/{token}` (one-time, hashed token; creates a passkey and TOTP).
There is no password login. State-changing portal requests require CSRF and
same-origin protections; sensitive actions require a recent step-up. These
routes are admin-allowlisted at both nginx and the app; do not expose them
publicly.

## 9. CLI reference

Run with the deployment environment appropriate to the operation; secrets are
read from env/0600 files, never argv. `larcombe --version` prints the package
version. `larcombe --help` and `<command> --help` are authoritative for flags.

| Command | Purpose / key flags |
|---|---|
| `larcombe admin bootstrap --tenant SLUG --email EMAIL [--role owner\|operator\|viewer] [--display-name NAME]` | Create tenant/user/membership if absent and print a one-time invite URL once. Needs a privileged `LARCOMBE_ADMIN_DATABASE_URL`; refuses `larcombe_app`. |
| `larcombe doctor [--json] [--strict]` | Read-only control-plane checks: config, keys, database, audit, deks, http, ip_access, filesystem, backup, services. Run with app env + audit-role URL + `BACKUP_LOCAL_DIR` (+ `RESTORE_GNUPGHOME` for strict backup decrypt test). |
| `larcombe modules list [--all]` | List available compliance modules and sources; `--all` includes rejected/unavailable entry points with safe diagnostics. |
| `larcombe policies show [--tenant SLUG] [POLICY_ID]` | Show a policy, pinned module sources/version and upgrade history; with `--tenant` and no id, list that tenant's policies. |
| `larcombe policies explain [--tenant SLUG] POLICY_ID REASON_CODE` | Explain a decision reason code with its cited module sources. |
| `larcombe policies upgrade [--tenant SLUG] --to-version VERSION POLICY_ID` | Explicit, audited module-version upgrade; refuses strictness decrease, sticky-mark change, invalid config or disabled policy. |
| `larcombe dispatch [--once]` | Run one pre-flight re-assessor/lease-expiry reaper pass (`--once`) or the loop (default; do not run the loop alongside the timer). |
| `larcombe dns check --domain DOMAIN --selector SELECTOR [--json]` | Read-only SPF/DKIM/DMARC diagnostics. |
| `larcombe audit init --all` | One-way backfill/initialize audit chains on an existing database (maintenance window; privileged audit-role URL + audit key ring). |
| `larcombe audit verify [--tenant T\|--global\|--all] [--anchor-file FILE] [--require-head] [--allow-unchained] [--json] [--strict]` | Verify chains, heads and optional external anchor prefix. `--all`/`--global` need the privileged audit-role URL. Exit 0 ok, 1 failed, 2 usage/config. |
| `larcombe audit export [--tenant T\|--global] [--format jsonl] [--output FILE]` | Export chain rows plus typed head trailer as JSONL (one tenant or `--global`; there is no `--all` option); output files 0600 and no keys/decrypted data. Export is in-memory at this release. |
| `larcombe audit anchor [--tenant T\|--global\|--all] --output FILE` | Write an external anchor (head metadata) for later prefix verification; files 0600. |
| `larcombe keys init [--tenant T\|--all]` | Create active tenant DEK v1 if absent (idempotent); owner-role URL required. |
| `larcombe keys rotate [--tenant T\|--all] [--dry-run] [--resume] [--batch N]` | Advance DEK version and re-encrypt mutable `contacts`/`messages`; `reply_events` retained on creation version. `--dry-run` writes nothing; `--resume` continues an interrupted target. Owner-role URL required. |
| `scripts/backup.sh [--config FILE] [--dry-run]` / `--verify TARGET` | Backup job for G7+ databases (not a `larcombe` subcommand): reads 0600 backup env; `pg_dump -Fc` writes a 0600 plaintext temp dump in the 0700 run work dir (`BACKUP_WORK_DIR`, default `/opt/larcombe/backups/.work`), which the script encrypts with GPG then removes/shreds (EXIT-trap cleanup); writes manifest/anchor/latest; `--verify` checks artifact; `BACKUP_VERIFY_DECRYPT=1` tests decryption. Pre-G7 upgrades use the one-off procedure in [runbook §5.1](runbook.md). |
| `scripts/restore.sh TARGET [--keep] [--yes] [--require-head]` | Fresh-DB restore drill (not a `larcombe` subcommand): validates/decrypts to a protected work file, restores as `larcombe_backup`, verifies alembic/counts/audit/runtime, drops the temporary DB unless `--keep`. |
| `scripts/setup_app_role.sql` | Run with `psql -d DB -v dbname=DB -v ON_ERROR_STOP=1 -f ...` as a superuser with the three role-password env vars to create/refresh `larcombe_app`, `larcombe_audit`, `larcombe_backup` and exact grants; refuses a `dbname` mismatch. |
| `larcombe-sender [--config FILE] doctor` / `run [--once]` | Tenant-side Sender App (separate process); see §10. |

There is **no** `larcombe backup` or `larcombe restore` subcommand in this
release; use the scripts above. Full operator procedures and environment
variables are in [docs/runbook.md](runbook.md) and
[deploy/README.md](../deploy/README.md).

## 10. Sender App call sequence

The Sender App (`larcombe-sender`) is a tenant-side worker with a 0600 TOML
config and secrets in named env vars. A single cycle:

1. Replay any pending local journal report(s) first (idempotent delivery/reply
   posts; `sending` entries from a crash become ambiguous `possibly_sent`, never
   retried blind).
2. If IMAP polling is enabled, fetch new messages within the configured cap
   (`max_messages_per_poll`, `max_message_bytes`) and `POST /api/v1/replies`
   with a stable `idempotency_key` per message. Do not mark seen unless
   configured; do not fetch or log secrets.
3. `GET /api/v1/outbox/next` with the worker bearer token. On `200`, send the
   message through the tenant's SMTP provider using the returned `to`,
   `subject`, `body`/`letter_body` and headers (including `X-Msg-Ref`), then
   journal and `POST /api/v1/delivery` with `message_id`, status, definitive
   flag, provider id/error and the returned lease `idempotency_key`. On `204`,
   back off (honour `Retry-After`); on `401/403`, stop and diagnose via
   `whoami`/config; on `429`, back off.
4. `doctor` is read-only: config/permission, env presence, `whoami`, SMTP
   connectivity/auth (no message sent), and IMAP checks when enabled. It
   redacts secrets and never sends mail.

See the [tenant guide](tenant-guide.md) §6 for the TOML example and
[ADR 0007](../docs/adr/0007-campaigns-dispatch-sender-app.md) /
[ADR 0008](../docs/adr/0008-replies-unsubscribe-dns.md) for design detail.

## 11. Error-code quick reference

| HTTP | `error` | Meaning / handling |
|---|---|---|
| 400 | `bad_json` | Body is not valid JSON; send a JSON object. |
| 401 | `worker_auth_required` | Missing/invalid/revoked bearer token. Reissue/rotate and retry with the current raw token. |
| 403 | `tenant_inactive` | Tenant is not active. Contact the operator; do not retry blindly. |
| 403 | `insufficient_scope` | Token lacks the scope for the endpoint. Create a token with the needed scope. |
| 403 | `ip_denied` | Source address is not in the tenant worker allowlist. Fix the allowlist/egress. |
| 404 | `not_found` | Message (or other resource) not in this tenant. |
| 409 | `idempotency_conflict` | Same idempotency key/provider id reused with different content/message. Generate a new report key for a new attempt; do not reuse a lease key across attempts. |
| 409 | `idempotency_key_mismatch` | Delivery key is not the message's current lease key (e.g. stale/duplicate attempt). Refetch a lease; never reuse an old key for a new attempt. |
| 409 | `invalid_state` | Operation not valid for the current message state. |
| 413 | `payload_too_large` | Body exceeds 64 KiB app cap (or nginx limit). Reduce/replace large content; never send partial JSON. |
| 415 | `json_required` | POST `Content-Type` must be `application/json`. |
| 422 | `validation_failed` | Field missing/invalid/unknown or wrong shape. See per-endpoint tables. |
| 429 | `rate_limited` | Per-token fixed 60s window exhausted. Honour `Retry-After`; reduce poll/report rate. |
| 404/429 (HTML) | — | Public `/u/` invalid token (404) or public rate limit (429 + `Retry-After`); see §7. |

All worker responses include `Cache-Control: no-store`; public `/u/` responses
include the headers listed in §7. Report a suspected vulnerability privately
per [SECURITY.md](../SECURITY.md); never include real tokens, keys, contact data
or personal data in a report.
