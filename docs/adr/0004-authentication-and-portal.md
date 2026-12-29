# ADR 0004 — Authentication, sessions, CSRF, IP allowlists and the G2 portal

- Status: accepted
- Date: 2026-12-29
- Deciders: product owner, architecture, security, backend and frontend engineering
- Scope: binds G2 and the auth/portal decisions every later gate builds on (G5 worker auth, G6 unsubscribe, G7 hardening)
- Related: ADR 0002 (theme stylesheets), ADR 0003 (schema, tenancy, sessions identity)

## Context

G2 is the first gate that exposes an HTTP surface. G1 fixed the database
guarantees the portal must live within:

- `larcombe_app` has **SELECT only** on `tenants`, `users` and `memberships`
  and no UPDATE on `audit_log`. Identity rows are written only by a
  privileged bootstrap/administration role (ADR 0003 §1.2, §4).
- `sessions` is designed and frozen in ADR 0003 §4: a session is bound to one
  `(tenant_id, user_id, membership_id)` through a composite foreign key and
  is valid only in that tenant.
- Credential tables (`passkey_credentials`, `totp_secrets`,
  `recovery_codes`, `invites`, `login_attempts`, `sessions`) are exempt from
  RLS because they are resolved before a tenant context exists.
- The portal is served behind a path prefix in the internal deployment
  (`/larcombe` example), and the G2 plan requires passkey + TOTP, no password
  login, server-side sessions, step-up, CSRF/origin checks, IP allowlists and
  minimal server-rendered templates with `style.css` as the system default
  theme and `custom.css` loaded last.

The decisions below keep the runtime web process on the least-privilege role,
make the privileged actions explicit, and give the frontend, core and
deployment work one contract.

## Decision

### 1. Application factory and process

- `larcombe_core.app:create_app` is the only ASGI entry point and is a
  factory: `create_app(settings: Settings | None = None) -> FastAPI`. It reads
  `Settings()` when none is passed. Uvicorn target:
  `uvicorn larcombe_core.app:create_app --factory --host 127.0.0.1 --port 8000`.
  Tests call `create_app(settings)` with overridden settings; no module-level
  `app` singleton is required.
- `LARCOMBE_ROOT_PATH` (default `""`, example `/larcombe`) is passed as
  `FastAPI(root_path=...)`. Routes are declared without the prefix
  (`/auth/...`, `/invite/{token}`, `/account/...`, `/`). The reverse proxy
  strips the prefix before forwarding and passes `X-Forwarded-Prefix`; the app
  never assumes the browser path is the upstream path. All generated URLs use
  `request.url_for` or a prefix-aware helper; templates use those helpers, not
  hard-coded absolute paths.
- The web root is `web/` at the repository root: templates in
  `web/templates/`, static files in `web/static/`. `LARCOMBE_WEB_DIR` may
  override it; the app fails at startup if `templates/` or
  `static/css/style.css` is missing. `StaticFiles` is mounted at `/static`
  with `html=False`. `GET /theme/custom.css` is a dedicated same-origin route,
  not a directory mount.
- Cookie `Path` is `LARCOMBE_ROOT_PATH` when set (e.g. `/larcombe`) and `/`
  otherwise. There is no cookie `Domain`; cookies are host-only.
- `LARCOMBE_ORIGIN` is the browser-facing origin only
  (`scheme://host[:port]`, no path, no trailing slash). `LARCOMBE_RP_ID` is the
  WebAuthn RP ID and must equal the origin hostname without port. Startup
  refuses to start on a malformed origin, an RP ID mismatch, or an `http`
  origin whose host is not `localhost`, `127.0.0.1` or `::1` (local
  development only). `LARCOMBE_COOKIE_SECURE` may override the default, which
  is `true` for `https` origins and `false` only for those loopback `http`
  origins.
- `GET /healthz` returns `{"status":"ok"}` with no database read; it is the
  only unauthenticated route at G2 besides the static/theme assets, and is
  excluded from the portal IP allowlist.

### 2. Database roles and environment names

Three connections are distinct and named distinctly:

| Variable | Used by | Role / privilege |
|---|---|---|
| `LARCOMBE_DATABASE_URL` (falls back to `DATABASE_URL`) | web app, dispatcher, Sender-App-facing API | must be `larcombe_app`: non-owner, `NOSUPERUSER`, `NOBYPASSRLS`; startup refuses to run otherwise |
| `LARCOMBE_ADMIN_DATABASE_URL` | `larcombe admin bootstrap` and privileged administration only | owner/migrator or superuser; no fallback to any runtime or migration URL |
| `LARCOMBE_MIGRATION_URL` | Alembic only (existing) | owner/migrator |
| `LARCOMBE_APP_ROLE_PASSWORD` | `scripts/setup_app_role.sql` only | never read by the app |

- Runtime startup runs a privilege check (`pg_roles` for `current_user`):
  `rolsuper` or `rolbypassrls` is a hard failure with a clear message. The
  runtime role must not be the owner of the Larcombe tables. CI and tests use
  the dedicated `larcombe_app` URL (`TEST_APP_DATABASE_URL`); there is no
  bypass flag.
- Bootstrap refuses to run with `larcombe_app` (checked by attempting the
  required privileges / `has_table_privilege` on `tenants` and `invites`), and
  refuses a URL whose current user lacks INSERT on identity and auth tables.
- `Settings` gains: `admin_database_url`, `root_path`, `web_dir`, `origin`,
  `rp_id`, `session_secret`, `custom_css_path`, `allowed_ips` (from
  `ADMIN_ALLOWED_IPS`), `trusted_proxy_ips` (`TRUSTED_PROXY_IPS`), plus the
  lifetimes and thresholds in §11. `LARCOMBE_MASTER_KEY`,
  `LARCOMBE_BLIND_INDEX_KEY`, `LARCOMBE_KEY_ID` and `LARCOMBE_KEY_VERSION`
  keep their G1 names.
- `.env.example` / deployment docs show the three URLs, the role provisioning
  order (`alembic upgrade head` then `scripts/setup_app_role.sql`, or role
  before migration) and the local-development values (`LARCOMBE_ORIGIN=
  http://localhost:8000`, `LARCOMBE_RP_ID=localhost`, `LARCOMBE_ROOT_PATH=`,
  `ADMIN_ALLOWED_IPS=127.0.0.1/32,::1/128`, `TRUSTED_PROXY_IPS=`).

### 3. G2 migration: auth tables

Migration `0002_g2_auth` (down revision `0001_g1`) creates the tables below.
They are global identity/credential/capability tables: no `tenant_id`-based
RLS, listed as RLS-exempt alongside ADR 0003 §1.2. `auth_challenges` is added
to that exemption list. None of these tables holds contact or message content.

- **`sessions`** — exactly the ADR 0003 §4 schema plus the G2 columns:
  `id`, `tenant_id`, `user_id`, `membership_id`, `token_hash text NOT NULL
  UNIQUE`, `created_at`, `last_seen_at`, `idle_expires_at`,
  `absolute_expires_at`, `elevated_until`, `revoked_at NULL`,
  `revoked_reason text NULL`, `enrolment_pending boolean NOT NULL DEFAULT
  false`, `invite_id uuid NULL`, `ip inet NULL`, `user_agent text NULL`.
  Composite FK `(tenant_id, user_id, membership_id) → memberships
  (tenant_id, user_id, id) ON DELETE RESTRICT`; FK `invite_id → invites(id)`.
  Indexes `(tenant_id, user_id)`, `(user_id)`, `(idle_expires_at)`,
  `(absolute_expires_at)`. `token_hash` is `HMAC-SHA256(session_secret,
  raw_token)` in lowercase hex; the raw token is never stored.
- **`passkey_credentials`** — `id uuid PK`, `user_id uuid NOT NULL REFERENCES
  users(id)`, `credential_id text NOT NULL UNIQUE` (base64url), `public_key
  bytea NOT NULL`, `sign_count bigint NOT NULL DEFAULT 0`, `transports text[]
  NULL`, `name text NOT NULL`, `aaguid text NULL`, `backup_eligible boolean
  NULL`, `backup_state boolean NULL`, `created_at`, `last_used_at NULL`.
  Index `(user_id)`.
- **`totp_secrets`** — `id uuid PK`, `user_id uuid NOT NULL UNIQUE REFERENCES
  users(id)`, `secret_enc bytea NOT NULL`, `key_id text NOT NULL`,
  `key_version integer NOT NULL DEFAULT 1`, `confirmed_at timestamptz NULL`,
  `last_used_step bigint NULL`, `created_at`, `updated_at`. One TOTP row per
  user. The secret is encrypted with `FieldCipher` (AES-256-GCM) using AAD
  `global|totp_secrets|secret_enc|<row id>` — the same `"global"` literal as
  `users.email_enc` because the credential is user-level, not tenant-level.
- **`recovery_codes`** — `id uuid PK`, `user_id uuid NOT NULL REFERENCES
  users(id)`, `code_hash text NOT NULL` (Argon2id), `used_at timestamptz
  NULL`, `created_at`. Index `(user_id) WHERE used_at IS NULL`.
- **`invites`** — `id uuid PK`, `tenant_id uuid NOT NULL REFERENCES
  tenants(id)`, `email_hash text NOT NULL`, `token_hash text NOT NULL UNIQUE`,
  `role text NOT NULL CHECK (role IN ('owner','operator','viewer'))`,
  `created_by uuid NULL`, `expires_at timestamptz NOT NULL`, `used_at
  timestamptz NULL`, `revoked_at timestamptz NULL`, `created_at`. Partial
  unique `(tenant_id, email_hash) WHERE used_at IS NULL AND revoked_at IS
  NULL`; index `(tenant_id, email_hash)`.
- **`login_attempts`** — append-only operational ledger: `id bigint GENERATED
  ALWAYS AS IDENTITY PK`, `tenant_id uuid NULL`, `user_id uuid NULL`,
  `email_hash text NULL`, `ip inet NULL`, `user_agent text NULL`, `method text
  NOT NULL CHECK (method IN ('passkey','totp','recovery'))`, `outcome text
  NOT NULL CHECK (outcome IN ('success','failure'))`, `reason_code text
  NULL`, `created_at timestamptz NOT NULL DEFAULT now()`. Indexes `(user_id,
  created_at)`, `(email_hash, created_at)`, `(ip, created_at)`. Never stores
  a raw email, code, token or credential; only `email_hash`.
- **`auth_challenges`** — `id uuid PK`, `user_id uuid NULL`, `invite_id uuid
  NULL`, `purpose text NOT NULL CHECK (purpose IN ('passkey_register',
  'passkey_login','step_up_passkey'))`, `challenge text NOT NULL`,
  `expires_at timestamptz NOT NULL`, `consumed_at timestamptz NULL`,
  `created_at`. Index `(expires_at)`. Single-use consumption is an atomic
  `UPDATE … SET consumed_at = now() WHERE id = :id AND consumed_at IS NULL
  AND expires_at > now() RETURNING …`; a challenge that is expired or already
  consumed is rejected.

**Grants (least privilege).** The migration grants, and
`scripts/setup_app_role.sql` re-applies identically when the role exists:

- `larcombe_app`: `sessions`, `passkey_credentials`, `totp_secrets`,
  `recovery_codes`, `auth_challenges`: SELECT, INSERT, UPDATE. `invites`:
  SELECT, UPDATE. `login_attempts`: SELECT, INSERT. No DELETE on any auth
  table. Sequence `login_attempts_id_seq`: USAGE, SELECT.
- Identity tables stay SELECT-only for `larcombe_app` (existing G1 rule).
  `tenants`, `users`, `memberships`, `invites` INSERT and all identity/auth
  maintenance use `LARCOMBE_ADMIN_DATABASE_URL`.
- The privileged role may insert/update/delete auth and identity rows for
  bootstrap and cleanup (expired challenges/attempts, invite revocation).

**Immutability triggers.** `login_attempts` is append-only
(`forbid_mutation`). Guard triggers make the credential identifiers
immutable and limit updates to the mutable columns: sessions allow
`last_seen_at`, `idle_expires_at`, `elevated_until`, `revoked_at`,
`revoked_reason`, `enrolment_pending` (true→false only); passkeys allow
`sign_count`, `last_used_at`, `name`; TOTP allows `secret_enc`, `key_id`,
`key_version`, `confirmed_at`, `last_used_step` for the same user row;
recovery codes allow only `used_at` NULL→timestamp; invites allow only
`used_at`/`revoked_at` NULL→timestamp; auth challenges allow only
`consumed_at` NULL→timestamp. No DELETE on these tables for the app role.
Downgrade drops triggers, tables and indexes in reverse dependency order;
upgrade→downgrade→upgrade must be clean.

**Worker tables.** `worker_tokens` and `worker_ip_allowlist` are **G5**
tables (with the worker routes); they are not created at G2. G2 delivers the
client-IP resolver and a reusable allowlist dependency used by the portal;
G5 reuses them with a non-empty tenant allowlist (empty blocks all) and a
token-hashed credential. No worker route exists at G2.

### 4. Bootstrap and invite flow

- CLI: `larcombe admin bootstrap --tenant <slug> --email <address> [--role
  owner] [--display-name <name>]`. It reads **only**
  `LARCOMBE_ADMIN_DATABASE_URL`; it never falls back to the runtime or
  migration URL. In one transaction (`LARCOMBE_ADMIN_DATABASE_URL`):
  - create the tenant when the slug is absent (audit `tenant.created`, with
    the new tenant's id);
  - create the user when the email blind index is absent (encrypted email,
    `email_hash`, global AAD); otherwise reuse;
  - create the membership (`owner` by default) when absent; refuse if the
    user is disabled or the tenant is not active;
  - revoke (set `revoked_at`) any still-active invite for the same tenant +
    email hash, then insert the new invite with
    `token_hash = HMAC-SHA256(session_secret, raw_token)`, `expires_at =
    now + LARCOMBE_INVITE_TTL_HOURS` (default 24);
  - audit `invite.created` (tenant row, target invite id, role; no raw token
    or email), and return the **one-time** invite URL on stdout:
    `{LARCOMBE_ORIGIN}{root_path}/invite/{raw_token}`. The raw token appears
    only in that output; it is never logged, stored or audited.
- Bootstrap refuses to issue an invite when the user already has a confirmed
  passkey or TOTP; such a user signs in and adds factors with step-up. This
  keeps the invite page a single path: passkey → TOTP → recovery codes.
- Invite page: `GET /invite/{token}` resolves the invite by token hash
  (unused, unrevoked, unexpired), shows the tenant's display name and a
  masked email, and starts passkey registration. Invalid/expired/reused
  tokens get the generic error page with no tenant data and an audit global
  row (`auth.invite_invalid`, only token hash prefix/id is never logged).
- Flow:
  1. `POST /auth/passkey/register/begin` (invite context) → options;
     `POST /auth/passkey/register/complete` stores the credential.
  2. In the same transaction the server marks the invite's role/tenant
     context confirmed, creates a **pending session** (`enrolment_pending =
     true`, `invite_id = invite.id`, `elevated_until = now + step_up
     minutes`, tenant/user/membership binding to the invite's tenant and the
     user's active membership), sets the session cookie, and audits
     `invite.passkey_registered`. The invite itself is not yet consumed.
  3. While `enrolment_pending` is true, session middleware allows only:
     `GET /`, `GET/POST /auth/totp/setup|confirm|qr.svg`,
     `GET /auth/recovery-codes` (display), `POST /auth/logout`, static/theme
     assets, and `GET /invite/{token}`; any other portal route returns 403
     (or redirects to enrolment). The pending session cannot read tenant
     business data.
  4. `POST /auth/totp/confirm` with a valid code, in one transaction:
     confirms TOTP, sets `last_used_step` to the matched step, generates 10
     recovery codes (hashes stored, plaintext returned once in the response
     and rendered once), marks the invite `used_at = now()`, sets
     `enrolment_pending = false`, revokes every other session for the user,
     and audits `auth.enrolment_completed` / `invite.redeemed`. The response
     page is the only place recovery codes appear; reloading does not show
     them again.
  5. Abandoned enrolment leaves the invite unused and the pending session
     expires normally; a new invite is issued through bootstrap (which
     revokes the old one). Passkeys already registered remain user
     credentials.

### 5. Passkey contracts

All JSON bodies are `application/json`; all responses are JSON; all POSTs
require the CSRF token and origin rules from §8. Errors are generic
(`{"error": "..."}`) and never distinguish unknown user, wrong credential or
wrong code in the page text.

- **Register begin** — `POST /auth/passkey/register/begin`, authenticated
  session (including `enrolment_pending`). Body `{}` or `{"name": "..."}`.
  Server generates a 32-byte challenge, stores an `auth_challenges` row
  (`passkey_register`, user_id, optional invite_id, 5-minute expiry), and
  returns:
  `{"challenge_id": "<uuid>", "publicKey": <PublicKeyCredentialCreationOptions
  JSON>}`. Options: `rp.id = LARCOMBE_RP_ID`, `rp.name = "Larcombe"`,
  `user.id = user UUID bytes`, `user.name` = the user's decrypted email,
  `user.displayName` = display name, `challenge`, `timeout = 60000`,
  `attestation = "none"`, `authenticatorSelection = {residentKey:
  "preferred", userVerification: "preferred"}`, `excludeCredentials` = this
  user's existing passkey credential ids and transports.
- **Register complete** — `POST /auth/passkey/register/complete`, body
  `{"challenge_id": "<uuid>", "credential": <RegistrationResponse JSON>,
  "name": "..."}`. Server consumes the challenge atomically for this session's
  user (`passkey_register`, unexpired), then verifies with
  `verify_registration_response` using `expected_challenge`, `expected_origin
  = LARCOMBE_ORIGIN`, `expected_rp_id = LARCOMBE_RP_ID`. On success: store
  credential (base64url id, public key bytes, sign_count, transports, aaguid,
  backup flags, name), audit `auth.passkey_registered` (tenant row; target
  passkey id, no key material), revoke all other sessions for the user, and
  return `{"ok": true, "next": "totp"}` (invite flow) or
  `{"ok": true}` (adding a passkey). On any verification failure: consume the
  challenge, audit `auth.passkey_register_failed`, return 400
  `{"error": "passkey_failed"}`.
- **Login begin** — `POST /auth/passkey/login/begin`, unauthenticated
  (portal IP allowlist still applies). Body `{"email": "...", "tenant_slug":
  "..."}` (`tenant_slug` optional). Resolve the user by email blind index;
  unknown or disabled user → generic 400 `{"error": "login_failed"}` after
  recording a failed `login_attempts` row (and audit global). Known user:
  check lockout (§6), store an `auth_challenges` row (`passkey_login`,
  user_id, 5-minute expiry), return `{"challenge_id": "<uuid>",
  "publicKey": <PublicKeyCredentialRequestOptions JSON>}` with `rpId =
  LARCOMBE_RP_ID`, `timeout = 60000`, `userVerification = "preferred"`,
  `allowCredentials` = the user's credentials (id + transports). Passkey
  login is email-first; discoverable-credential login is a later enhancement.
- **Login complete** — `POST /auth/passkey/login/complete`, body
  `{"challenge_id": "<uuid>", "credential": <AuthenticationResponse JSON>,
  "tenant_slug": "..."}`. Consume the challenge (must be unexpired, unused,
  and from this user), verify with `verify_authentication_response` using
  `expected_challenge`, `expected_origin`, `expected_rp_id`, stored public
  key and current sign count. Counter rules: if the stored counter is greater
  than zero, the new counter must be strictly greater; a decrease is rejected
  and audited; a stored-zero/new-zero synced passkey is accepted. On
  success update `sign_count` and `last_used_at`, resolve the tenant as in
  §7 (explicit `tenant_slug` or the sole active membership; more than one
  without a slug → 400 `tenant_required`, no session), create the session,
  set cookies, record a success `login_attempts` row and audit
  `auth.login_succeeded` (tenant row, method `passkey`), return
  `{"ok": true, "redirect": "<root_path>/"}`. Failure records a failed
  attempt, audits `auth.login_failed` (global until tenant is known), and
  returns 401 `{"error": "login_failed"}`.
- Credential IDs are globally unique; a registration that collides is
  rejected. Passkey registration and login are unit-tested with mocked
  `verify_*` and browser-tested through Playwright (§12).

### 6. TOTP, recovery codes and lockout

- Parameters: RFC 6238, SHA-1, 6 digits, 30-second step, ±1 window, 160-bit
  base32 secret. `pyotp` is used for generation/Vectors; verification checks
  the three candidate steps explicitly for a constant-time match and
  enforces replay with `last_used_step`.
- **Enrolment** (authenticated; pending invite session or after step-up when
  a confirmed TOTP already exists):
  - `POST /auth/totp/setup` generates or replaces the user's unconfirmed
    secret, encrypts it (`FieldCipher`, AAD as above, `key_id`/`key_version`),
    resets `last_used_step`, returns `{"otpauth_uri": "...", "secret":
    "<base32>", "qr_svg_url": "<root_path>/auth/totp/qr.svg"}`. The QR is a
    same-origin `GET /auth/totp/qr.svg` (`image/svg+xml`, no-store,
    `nosniff`) for the unconfirmed secret; the manual key is shown as text
    for accessibility. Audits `auth.totp_setup_started` (no secret).
  - `POST /auth/totp/confirm` with `{"code": "123456"}` verifies against the
    unconfirmed secret in the ±1 window; requires the matched step to be
    newer than any recorded step; atomically sets `confirmed_at` and
    `last_used_step = matched_step`. On success returns
    `{"ok": true, "recovery_codes": ["...", ...]}` (10 single-use codes,
    plaintext shown once) and performs the completion steps from §4 when the
    session is a pending invite session. On failure 400 `totp_failed`; the
    secret stays unconfirmed.
- **TOTP login** — `POST /auth/totp/login`, body `{"email": "...", "code":
  "...", "tenant_slug": "..."}`. Same generic failure and lockout rules as
  passkey login. A code is accepted only if its matched step is greater than
  `last_used_step`; the step advance is an atomic conditional UPDATE, so two
  concurrent submissions of the same code cannot both succeed. Success
  creates a session (tenant resolution §7) and audits
  `auth.login_succeeded` (method `totp`).
- **Recovery-code login** — `POST /auth/recovery/login`, body `{"email":
  "...", "code": "...", "tenant_slug": "..."}`. Codes are 10 groups of
  unambiguous base32 characters, shown once at enrolment and stored only as
  Argon2id hashes (`argon2-cffi`, default parameters). Verification checks
  unused codes for the user and consumes the match with an atomic `UPDATE …
  SET used_at = now() WHERE id = :id AND used_at IS NULL RETURNING id`; a
  reused code fails. Success creates a session, revokes all other sessions
  for the user (possible-compromise assumption), records a success attempt
  and audits `auth.recovery_used`. Lockout applies as for other factors.
- **Step-up** — `POST /auth/step-up` (authenticated session), JSON/form
  `{"method": "totp"|"recovery", "code": "..."}`; passkey step-up is
  `POST /auth/step-up/passkey/begin|complete` using an `auth_challenges` row
  with purpose `step_up_passkey` and the same verification rules (§5). A
  successful step-up sets `elevated_until = min(now + LARCOMBE_STEP_UP_MINUTES
  (default 10), absolute_expires_at)` and audits `auth.step_up` (method,
  session id); it does not change the session token. Failures record a
  failed `login_attempts` row and count toward lockout.
- **Lockout.** Defaults: `LARCOMBE_LOGIN_MAX_FAILURES=5`,
  `LARCOMBE_LOGIN_WINDOW_MINUTES=15`, `LARCOMBE_LOCKOUT_MINUTES=15`. A user
  (or an unknown email hash) with at least N failed attempts in the window
  is locked until the last failure + lockout minutes. While locked, every
  factor returns 429 `{"error": "login_locked"}` with no verification
  attempted; the lockout is audited once per lock window
  (`auth.lockout`). Success resets the count implicitly by the window. A
  coarse per-IP failure cap (`LARCOMBE_IP_MAX_FAILURES=30` per window) is
  enforced through the same `login_attempts` table. The clock is injectable
  for tests (`larcombe_core.clock.now()` or a settings/fixture clock); no
  test sleeps. `login_attempts` is operational; audit events are the
  evidence of record.
- Recovery codes and TOTP secrets are never written to logs, audit snapshots
  or error pages. A failed recovery-code attempt audits only the email hash
  and method.

### 7. Sessions, step-up and tenant binding

- `POST` login success mints a **new** session row: raw token
  `secrets.token_urlsafe(32)` (256 bits), `token_hash` as in §3, `created_at
  = last_seen_at = now()`, `idle_expires_at = now + 30 min`,
  `absolute_expires_at = now + 12 h`, `elevated_until = now + 10 min`
  (a fresh authentication counts as recent authentication), `ip` and
  `user_agent` from the request. The token is returned only in the cookie.
- Cookie `larcombe_session`: `HttpOnly`, `SameSite=Lax`, `Secure` when
  `LARCOMBE_COOKIE_SECURE`/https, `Path` as §1, host-only, session cookie (no
  `Max-Age`; the server enforces both lifetimes). Never accept the token from
  a query string or body.
- Session middleware (for all portal routes):
  1. resolve `sessions` by token hash; missing/unknown → anonymous; a
     `revoked_at` or expired (`idle_expires_at`, `absolute_expires_at`) row
     is rejected and the cookie cleared;
  2. verify the membership is active and the tenant is `active`; otherwise
     revoke the session and deny;
  3. bind the DB session to `sessions.tenant_id` through `bind_tenant`
     before any repository call (ADR 0003 §1); never take a tenant from the
     path/body/header;
  4. slide idle to `min(now + idle minutes, absolute_expires_at)` and update
     `last_seen_at` (best-effort write; no audit per request).
  A session is valid only in the tenant of its bound membership. There is no
  cross-tenant session; switching tenant requires a new sign-in (or a fresh
  login choosing the other membership).
- **Tenant resolution at login:** request `tenant_slug` must name an active
  membership of the user and an active tenant; if omitted and the user has
  exactly one active membership, use it; if several, return 400
  `tenant_required` and the login page shows a tenant/workspace field. A
  disabled membership, suspended/terminated tenant or disabled user fails
  the login generically.
- **`enrolment_pending` sessions** follow §4: only enrolment/recovery/logout/
  static routes; never tenant business routes.
- **Session management:** `GET /account/sessions` lists the current user's
  sessions in the current tenant (`id`, created, last seen, IP, user agent,
  current marker) with CSRF-protected forms. `POST /auth/sessions/{id}/revoke`
  revokes one of the user's own sessions (in any tenant? only current tenant
  is listed; an id from another tenant/user is 404); revoking a session other
  than the current one requires step-up. `POST /auth/sessions/revoke-all`
  revokes every active session for the user across tenants, requires
  step-up, audits `auth.sessions_revoked` with the count, and clears the
  current cookie. `POST /auth/logout` revokes the current session and clears
  cookies (no step-up; always safe).
- **Revoke on factor change:** registering a passkey, confirming TOTP,
  changing/resetting TOTP, or using a recovery code revokes every other
  session for that user (current initiating session survives when it is the
  fresh pending/authenticated session; recovery-code login revokes all
  existing sessions). Each revoke is audited with the count. Credential
  changes also clear any pending invites for that user? No: invites are
  consumed/revoked only by bootstrap or redemption.
- **Step-up declaration:** FastAPI dependency `require_step_up` (on the
  router or route) returns **403** `{"error": "step_up_required"}` (HTML
  pages render the step-up form with status 403) when `now >=
  sessions.elevated_until`, or when the session is pending enrolment. The
  dependency is the only way a route declares sensitivity; an
  `step_up_required` flag on the route is also recorded so tests can assert
  the sensitive-route list. G2 applies it to revoke-other/revoke-all,
  passkey registration on an already-enrolled account, and TOTP re-setup for
  a confirmed TOTP. Later gates apply it to policy change, list/contact
  deletion, tenant suspend, contact export and batch approval; tests in each
  gate enumerate the list. A successful step-up only extends the current
  session's `elevated_until`; it never extends `absolute_expires_at`.

### 8. CSRF, Origin and security headers

- **CSRF token.** Cookie `larcombe_csrf` is `HttpOnly`, `SameSite=Lax`,
  `Secure` when the session cookie is, `Path` as §1. On anonymous pages
  (login, invite) its value is a random 32-byte base64url token set on GET
  and rendered into the form's hidden `csrf_token` and the page's
  `<meta name="csrf-token">`. After authentication the value is
  `base64url(HMAC-SHA256(session_secret, "larcombe-csrf:" +
  session.token_hash))`, so it is bound to the session and needs no column.
  It is rotated on login and logout. HTML form POSTs carry hidden
  `csrf_token`; JSON/fetch POSTs carry `X-CSRF-Token` (the same value) read
  from the meta tag. Every state-changing route (including
  `/auth/passkey/*/begin|complete`, `/auth/totp/login`, `/auth/step-up*`,
  `/invite/*`, logout, revoke) verifies the cookie equals the submitted value
  in constant time and, for an authenticated session, that the value equals
  the derived token. Missing/mismatched → 403 `{"error":"csrf_failed"}`
  (HTML error page), audit global `auth.csrf_failed`. No unsafe route is
  exempt.
- **Origin / Fetch Metadata.** For every POST/PUT/PATCH/DELETE: if `Origin`
  is present it must equal `LARCOMBE_ORIGIN` exactly; if it differs → 403
  `bad_origin`. If `Origin` is absent and `Sec-Fetch-Site` is present, it
  must be `same-origin` or `none`; `cross-site` or `same-site` → 403. If
  neither header is present (non-browser client or older browser), the CSRF
  token check still applies. GET/HEAD are side-effect free and do not
  require these checks. Audit `auth.origin_rejected` on rejects.
- **Responses.** Every response, including errors and static/theme, carries:
  `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src
  'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src
  'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`;
  `X-Content-Type-Options: nosniff`; `Referrer-Policy: same-origin` (the
  later public `/u/` route sets `no-referrer` and `no-store` itself);
  `Permissions-Policy: camera=(), microphone=(), geolocation=(),
  payment=()`; `X-Frame-Options: DENY` as a legacy backup. HTML/auth pages
  additionally send `Cache-Control: no-store`; static assets are cacheable
  with ETag/`?v=` hashes. No inline `<script>`, inline `style` attributes or
  event-handler attributes; `style.css` is the only default stylesheet and
  `custom.css` is an external same-origin file loaded last (ADR 0002).
  Passkey JS lives in `web/static/js/auth.js`. QR is a same-origin SVG
  endpoint. HSTS stays at the reverse proxy (G7).
- Templates autoescape; no `|safe` on tenant/user content; `custom.css`
  serves only after the ADR 0002 validation rules (size cap 256 KB, no
  `@import`, no remote `url()`, no `javascript:`/`expression()`, no HTML);
  an invalid or absent file means `style.css` alone. `GET /theme/custom.css`
  is same-origin, `text/css`, nosniff, with ETag/`?v=<sha256 prefix>`; it is
  in the public-asset exemption list of §9 so a public `/u/` page (G6) can
  use it.

### 9. Client IP, trusted proxies and IP allowlists

- `larcombe_core.auth.ip.client_ip(request, trusted_proxy_ips)`:
  - if the TCP peer (`request.client.host`) is not in `TRUSTED_PROXY_IPS`,
    the client is the peer and `X-Forwarded-For` is ignored entirely;
  - if the peer is trusted, take the `X-Forwarded-For` chain (comma
    separated, left-to-right) followed by the peer and walk **right to
    left**, skipping addresses that are themselves trusted proxies; the
    first non-trusted address is the client. If every entry is trusted, use
    the leftmost. `Forwarded` is not trusted. Malformed entries are ignored
    conservatively (fall back to the peer / last valid).
  - `TRUSTED_PROXY_IPS` is a comma-separated IP/CIDR list; empty (default)
    trusts no proxy. Invalid entries fail startup.
- `ADMIN_ALLOWED_IPS` is a comma-separated IP/CIDR list and is required for
  the portal (unset/empty or invalid → startup fails; fail closed). The
  portal allowlist middleware runs before session resolution and returns a
  generic 403 page (or JSON for `Accept: application/json`) when the client
  IP is not allowed, and writes one global audit row `auth.ip_denied`
  (action, client IP, path; no email/token).
- Exempt from the **portal** allowlist: `GET /healthz`, `GET /static/*`,
  `GET /theme/custom.css`, and the public unsubscribe routes `GET|POST
  /u/{token}` (G6; no such route exists at G2). Worker routes `/api/v1/*`
  (G5) are not portal routes; they require a bearer token and a non-empty
  tenant allowlist. In the proxied deployment the proxy peer is loopback, so
  `TRUSTED_PROXY_IPS` must include that peer and `ADMIN_ALLOWED_IPS` must
  contain the real admin client addresses — **do not** put loopback in
  `ADMIN_ALLOWED_IPS` behind the proxy. Local development sets the loopback
  allowlist and leaves `TRUSTED_PROXY_IPS` empty.
- IP denials are audited as global rows (no tenant context exists before
  authentication); the audit helper's snapshot allowlist is extended with
  non-PII auth keys (§10).

### 10. Audit and login attempts

- `write_audit` remains the only audit path and writes in the same
  transaction as the change where possible. Auth events and their tenant
  placement:

| Event | tenant_id | actor |
|---|---|---|
| `invite.created`, `invite.redeemed`, `auth.enrolment_completed`, `auth.passkey_registered`, `auth.totp_confirmed`, `auth.login_succeeded`, `auth.logout`, `auth.session_revoked`, `auth.sessions_revoked`, `auth.step_up`, `auth.recovery_used` (after login tenant known), `auth.tenant_switched` (none at G2) | the resolved tenant | `user` / `system` |
| `auth.login_failed`, `auth.lockout` before tenant resolution, `auth.invite_invalid`, `auth.ip_denied`, `auth.csrf_failed`, `auth.origin_rejected`, `auth.passkey_register_failed` for an invalid invite | `NULL` (system/anonymous) | `anonymous` / `system` |
| `tenant.created` (bootstrap) | new tenant, or global when no tenant yet | `system`/`user` |
| `auth.login_failed` with a known sole-tenant user | may carry that tenant | `anonymous` is not allowed with a tenant; use `user` with actor_id null only after the user is identified, otherwise keep global |

  Before a tenant is resolved, rows are global (`tenant_id NULL`,
  `actor_type` `system` or `anonymous`), never contain the attempted email,
  token, code or secret — only `email_hash`, method, outcome and reason.
  `login_attempts` is operational state; audit is evidence. Snapshot keys
  added to the allowlist: `method`, `outcome`, `factor`, `session_id`,
  `invite_id`, `passkey_id`, `attempt_count`, `locked_until`, `context`,
  `enrolment_pending` (all non-PII; strings containing `@` remain rejected).
- Lockout checks read `login_attempts`; successes are recorded there too.
  Audit failure rows are not used for lockout arithmetic (so audit tamper
  cannot unlock an account). Purge of old attempts/challenges is a
  privileged maintenance job, never an app-role DELETE.

### 11. Configuration summary

| Variable | Default | Notes |
|---|---|---|
| `LARCOMBE_DATABASE_URL` / `DATABASE_URL` | — | runtime; must be `larcombe_app` |
| `LARCOMBE_ADMIN_DATABASE_URL` | — | bootstrap/admin only; no fallback |
| `LARCOMBE_MIGRATION_URL` | — | Alembic only |
| `LARCOMBE_APP_ROLE_PASSWORD` | — | setup script only |
| `LARCOMBE_ORIGIN` | — | required; browser origin, no path |
| `LARCOMBE_RP_ID` | — | required; must equal origin host |
| `LARCOMBE_ROOT_PATH` | `""` | e.g. `/larcombe`; cookie path too |
| `LARCOMBE_WEB_DIR` | repo `web/` | must contain templates and style.css |
| `LARCOMBE_CUSTOM_CSS` | unset | optional absolute path; validated |
| `LARCOMBE_SESSION_SECRET` | — | required; ≥32 random bytes; token HMAC and CSRF derivation |
| `LARCOMBE_COOKIE_SECURE` | derived | https → true; loopback http → false |
| `ADMIN_ALLOWED_IPS` | — | required CIDR list; empty/unset refuses start |
| `TRUSTED_PROXY_IPS` | `""` | trusted reverse-proxy CIDRs |
| `LARCOMBE_SESSION_IDLE_MINUTES` | `30` | sliding idle |
| `LARCOMBE_SESSION_ABSOLUTE_HOURS` | `12` | hard cap |
| `LARCOMBE_STEP_UP_MINUTES` | `10` | recent-authentication window |
| `LARCOMBE_INVITE_TTL_HOURS` | `24` | invite expiry |
| `LARCOMBE_LOGIN_MAX_FAILURES` | `5` | per user/email hash |
| `LARCOMBE_LOGIN_WINDOW_MINUTES` | `15` | failure window |
| `LARCOMBE_LOCKOUT_MINUTES` | `15` | lock duration |
| `LARCOMBE_IP_MAX_FAILURES` | `30` | per-IP cap per window |
| `LARCOMBE_MASTER_KEY`, `LARCOMBE_BLIND_INDEX_KEY`, `LARCOMBE_KEY_ID`, `LARCOMBE_KEY_VERSION` | — | existing G1 names |

`Settings` validates at startup: required secrets present and decodable,
origin/rp mismatch refused, `http` only on loopback, allowlist/trusted-proxy
CIDRs valid, web dir complete, runtime DB role not superuser/BYPASSRLS and
not table owner, and `LARCOMBE_WEB_DIR` style/JS files present.

### 12. Templates, static files and Playwright

- Files at G2: `web/templates/base.html` (HTML5, `lang`, viewport, `meta
  csrf-token`, `style.css` first, `custom.css` last when available, `auth.js`
  defer); `web/templates/error.html` (generic 403/404/500, no tenant data);
  `web/templates/auth/login.html` (passkey button, TOTP and recovery forms,
  optional tenant/workspace field); `web/templates/auth/invite.html`
  (passkey step); `web/templates/auth/totp_setup.html` (QR, manual secret,
  code confirm); `web/templates/auth/recovery_codes.html` (shown once);
  `web/templates/auth/step_up.html`; `web/templates/account/sessions.html`;
  `web/static/css/style.css` (system default: `--lc-*` tokens, `@layer
  lc.style`, `data-lc-component`/`data-lc-region` hooks per ADR 0002, no
  deployment-specific branding); `web/static/js/auth.js` (base64url helpers,
  passkey register/login/step-up ceremonies, CSRF header from meta, no inline
  script). `custom.css` is never committed; it is deployment-provided and
  served from `LARCOMBE_CUSTOM_CSS` as above. Base layout is shared by every
  HTML surface (login, invite, portal, and later `/u/`).
- **Playwright strategy (Chromium).** Tests start the app (factory with
  `LARCOMBE_ORIGIN=http://localhost:<port>`, `LARCOMBE_RP_ID=localhost`,
  `LARCOMBE_ROOT_PATH=""`, `ADMIN_ALLOWED_IPS=127.0.0.1/32`) on an ephemeral
  loopback port and drive it with Playwright's sync API. A CDP session on the
  page (`context.new_cdp_session(page)`) calls `WebAuthn.enable` and
  `WebAuthn.addVirtualAuthenticator` with `protocol: "ctap2"`, `transport:
  "internal"`, `hasResidentKey: true`, `hasUserVerification: true`,
  `isUserVerified: true`, `automaticPresenceSimulation: true`, before
  navigation. The test runs: open invite URL → register passkey (virtual
  authenticator) → read the TOTP secret from the enrolment page and generate
  a code with `pyotp` → confirm → read recovery codes once → logout → login
  with passkey → logout → login with TOTP → login with a recovery code once
  and confirm reuse fails. Address assertions confirm the browser origin is
  `http://localhost:<port>`; a second, cheaper run may set
  `LARCOMBE_ROOT_PATH=/larcombe` with a local prefix proxy or use
  `root_path`-aware unit assertions for links/cookies, because WebAuthn's
  expected origin must match the browser origin. The Playwright test is
  `@pytest.mark.gate_g2` and runs in CI after `playwright install --with-deps
  chromium`; if the browser binary is unavailable locally the test fails
  with install instructions unless the gate's recorded manual substitute is
  explicitly used (CI never skips it). Staging manual verification uses the
  real HTTPS origin and RP ID (no `localhost` RP ID).
- Other G2 tests (all `gate_g2`): unit — TOTP RFC 6238 vectors, ±1 window,
  wrong code, step replay, recovery code Argon2 single-use, lockout with the
  injectable clock, CSRF derivation and origin rules, trusted-proxy XFF
  parsing and CIDR matching, settings startup validation, passkey
  `verify_*` mocked success/failure/challenge replay/sign-count. Integration
  — migration 0002 columns/grants/triggers/indexes and
  downgrade→upgrade; bootstrap with the privileged URL refuses the runtime
  URL; invite single-use/expiry/revocation and raw token never stored; full
  invite enrolment with mocked passkey → TOTP → recovery codes once; pending
  session route restriction; login success/failure for each factor; lockout
  and unlock; TOTP replay; recovery reuse; session cookie flags, idle and
  absolute expiry, revoke, revoke-all, revoke on factor change; session
  tenant binding (a session/token for tenant A cannot reach tenant B; a
  disabled membership or suspended tenant is denied); step-up 403
  `step_up_required` then granted and expiry; CSRF/origin rejection on form
  and JSON routes; security headers on every response; IP allowlist
  allowed/denied with audit and spoofed `X-Forwarded-For` from an untrusted
  peer ignored; audit success/failure events for login, enrol, revoke,
  lockout, IP denial with no raw email/token/code; no route authenticates
  with a password (route inventory + a password-shaped POST is rejected).
  The full suite and `ruff` stay green; the G2 checkpoint and manual steps
  1–4 are recorded in the checkpoints log.

### 13. Follow-ups and boundaries

- G5: `worker_tokens`/`worker_ip_allowlist` migration, token scopes, worker
  middleware (token + mandatory non-empty allowlist; empty blocks all), same
  client-IP resolver. G6: public `/u/{token}` route added to the allowlist
  exemptions, `Referrer-Policy: no-referrer`/`no-store`, signed unsubscribe
  tokens, no session required. G7: HSTS at the proxy, rate-limit tuning,
  key/DEK rotation for TOTP secrets (`key_id`/`key_version` already stored),
  cleanup job for expired sessions/challenges/attempts, operator theme
  management UI, `larcombe doctor` checks.
- Later UX: discoverable-credential (usernameless) passkey login, passkey
  management/rename/removal, TOTP reset via a second admin-issued invite,
  recovery-code regeneration, per-tenant passkey policy, login page
  branding under `custom.css`.
- No password fallback is ever added; password-shaped routes are absent and
  tested. No auth table is exposed to tenant business queries outside the
  auth services; all tenant reads stay behind `require_tenant`/repository
  scoping and RLS.

## Consequences

- The runtime web process never needs identity-table write grants or
  superuser/BYPASSRLS; bootstrap, migrations and auth-table maintenance have
  explicit privileged URLs and roles. A deployment that points the app at an
  owner or superuser URL fails at startup instead of silently bypassing RLS.
- Sessions, passkeys, TOTP, recovery codes and invites are global auth tables
  by design; their tenant binding is carried in columns and composite FKs,
  and every handler resolves the tenant from the session, never from the
  request. All credential state transitions are single-use, atomic and
  audited.
- CSRF tokens, Origin/Fetch-Metadata checks, security headers, trusted-proxy
  parsing and the portal allowlist are enforced centrally, so later routes
  inherit them; the public `/u/` and `/api/v1/` exemptions are explicit and
  tested when those routes land.
- Server-rendered templates with `style.css` then `custom.css` keep the
  theme contract from ADR 0002 and the no-SPA rule; passkey ceremonies need
  only one same-origin JS file and the CDP virtual authenticator gives real
  WebAuthn coverage in CI.
- The default lockout/lifetime numbers are fixed here as settings defaults;
  changing them later is a config change, not a schema change (except any
  new auth column, which follows ADR 0003's additive migration rule).
