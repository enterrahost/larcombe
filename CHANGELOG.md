# Changelog

All notable changes to Larcombe. Larcombe is pre-release software; this file
records the internal release `v0.1.0-internal` (package metadata remains
`0.1.0`). Legal and compliance statements here are not legal advice; obtain
local counsel review before commercial use.

## v0.1.0-internal — internal release (2026-12-30)

This is the first internal release candidate. It covers gates G0–G7 and the
release-preparation documentation/licence scan of G8. Gate-by-gate acceptance
evidence, review notes and the final G8 sign-off are recorded in
[`docs/checkpoints-log.md`](docs/checkpoints-log.md); the backlog of work
intentionally left out is in [`docs/backlog.md`](docs/backlog.md).

### G0 — repository, tooling and CI

- Python 3.12 workspace with `uv` lock: `larcombe-contracts`, `larcombe-core`,
  `larcombe-compliance-can-spam`, `larcombe-compliance-popia`,
  `larcombe-sender`.
- FastAPI/SQLAlchemy/Alembic/PostgreSQL 16 project skeleton; pytest, ruff,
  Playwright UI e2e and gate markers; GitHub Actions CI with a PostgreSQL 16
  service, lint, tests and Playwright Chromium installation (G7/G8 add the
  secret scan, dependency audit and licence scan steps).
- Coding conventions, ADR process, checkpoint log and gate plan.

### G1 — schema, tenancy, ledgers and encryption v0

- Shared-schema multi-tenancy with tenant-scoped repositories, composite
  foreign keys and forced row-level security under the non-owner runtime role.
- Tenants, users, memberships, contacts, lists, campaigns, messages, delivery
  evidence, compliance policies, append-only audit log, tenant settings.
- Permanent never-mail ledger separate from the liftable POPIA send hold;
  one-shot, consent, send-hold and sticky-mark ledgers keyed to the sending
  legal entity and recipient/company/domain concepts.
- Field-encryption columns, blind-index lookup hashes, key version metadata
  and legacy-compatible encryption envelopes.
- Responsive plain-text/HTML-free portal styling with deployment
  `custom.css` theming.

### G2 — authentication, sessions and portal security

- Invite-only passwordless accounts: WebAuthn passkeys, TOTP authenticator,
  one-time recovery codes and step-up re-authentication.
- Sessions with idle/absolute expiry, secure/HttpOnly/SameSite cookies,
  per-session revocation and revoke-all; CSRF and Origin checks on
  state-changing requests; security headers and CSP; no-store on sensitive
  responses.
- Login lockout/rate controls (per-account and per-IP) applied before
  verification, audited failures; admin IP allowlist enforced in app and
  example nginx; trusted-proxy client-IP parsing.
- Tenant bootstrap CLI creating tenant/user/membership and a one-time invite
  URL (raw token shown once, hash stored; runtime role refused).

### G3 — lists, contacts, CSV import and policies

- Portal CRUD for lists, contacts and compliance policies; list policy
  binding; contact deduplication and normalisation; optional country.
- CSV import (`email,first_name,last_name,company,country`) with 500-row and
  2 MiB read / 3 MiB request caps, per-row rejected/duplicate reporting,
  UTF-8 validation and audit of failures.
- Policy config validated against the module's schema; policy names unique per
  tenant; policy disable and stricter-only upgrade rules; policy/list/contact
  actions audited; delete keeps ledgers/audit/POPIA sticky marks.
- Policy page showing module, pinned version, strictness, sticky mark,
  config validation and source citations.

### G4 — compliance contract, engine and modules

- Frozen, dependency-free `larcombe-contracts` (contract version 1):
  `SendContext`, `DraftContext`, `EventContext`, `LedgerSnapshot`, `Decision`,
  `GuardResult`, `Effect`, `Explanation`, `Source`, `ModuleMetadata`;
  canonical message kinds, event types, intents, delivery outcomes, eight
  effect types with phase/capability/param validation and core capability set.
- Real `larcombe.compliance` entry-point loader: name==id, capability
  negotiation, reserved first-party ids, duplicate/shadowing rejection,
  metadata/source/schema validation, fail-closed diagnostics; registry and
  metadata facade; CLI `modules list [--all]`, `policies show/explain/upgrade`.
- Compliance engine: send-gate precedence, one-shot claim lifecycle,
  send-hold/consent/sticky effects, reply matching/quarantine, policy pinning,
  explicit audited module-version upgrade (no auto-upgrade, no strictness
  downgrade, no sticky-mark change), tamper-evident policy/decision audit
  evidence and source citations.
- First-party `can-spam` (US) and `popia` (ZA) modules with static policy
  schemas, official HTTPS sources and `explain` coverage for every reason
  code. POPIA one-shot consent request, sticky marking, post-send liftable
  hold, positive-reply consent and permanent never-mail on negative/opt-out.
- Reusable conformance harness and test-only example module
  (`tests/contract/`); all three modules conform.

### G5 — campaigns, templates, dispatcher, Sender App and worker API

- Campaigns bound to a list/policy; message kind derived from the module
  (`consent_request` for one-shot, otherwise `sequence`); draft/active/
  paused/archived states; message generation and individual/campaign approval
  with content guard + compliance reassessment and audited decisions.
- Plain-text templates with subject/body limits (200 / 10,000 chars), merge
  variables (`first_name`, `company`, `sender_name`, `legal_name`, body-only
  `unsubscribe_url`), literal substitution, fallbacks, automatic footer and
  module-aware unsubscribe rules; preview with bounds/fallback/link status.
- Dispatcher (`larcombe dispatch --once` or loop) as pre-flight re-assessor
  and lease-expiry reaper (never a lease point); `larcombe-dispatch.timer`;
  strict states, refused/held transitions, retry backoff.
- Tenant worker API (`/api/v1/outbox/next`, `/delivery`, `/whoami`) with
  scoped bearer tokens, IP allowlists, per-token rate limits,
  streaming 64 KiB body cap, strict JSON validation, `Cache-Control: no-store`
  and stable error codes/idempotency keys.
- Tenant-side Sender App (`larcombe-sender`): 0600 TOML config, secrets only
  from named env vars, SMTP transports (implicit TLS/STARTTLS; plaintext only
  on loopback), lease/send/report loop with local journal/replay, no secret
  or body logging, read-only doctor; optional IMAP reply polling (G6).
- Portal worker settings: token create/rotate/revoke (raw token shown once,
  hash stored), worker IP allowlist management, guardrails/pacing (20/50/100
  per hour presets, daily cap, IANA timezone), worker-token docs and UI e2e.

### G6 — replies, unsubscribe, DNS diagnostics and follow-ups

- Reply intake: strict payload validation, encrypted immutable evidence,
  `X-Msg-Ref`/`In-Reply-To`/`References`/`Message-ID` matching with sender
  fallback, unmatched quarantine with reasons, idempotency by key/provider id,
  header/text intent classification (positive, negative, opt-out, auto-reply,
  unknown), safe auditing without raw content, sequence stop on any matched
  reply, permanent never-mail on opt-out/negative, OOO nuance.
- Worker reply intake endpoint `POST /api/v1/replies` (scope
  `replies:write`, tenant IP allowlist, strict payload/header validation,
  idempotent evidence, quarantine response).
- POPIA positive-reply follow-up: automatic draft follow-up for eligible
  one-shot campaigns within consent scope; editable/approvable follow-up queue,
  tenant follow-up template settings, placeholder template, audit trail;
  immutable reply evidence retained under its creation key version.
- Public unsubscribe capability `/u/<token>` (GET confirmation, POST apply,
  token-scoped `theme.css`): opaque `v1.` token hashed at rest, per-tenant
  branding, configurable expiry (1–3650 days, default 365; CAN-SPAM tokens
  non-expiring), per-hashed-IP public rate limit, generic 404/429 behaviour,
  permanent never-mail by email/company keys, idempotent apply, no-store/
  no-referrer/CSP/noindex/nosniff/frame headers, audit evidence; nginx-only
  public location with rate-limit zone and 16 KiB body cap.
- Portal reply/review/quarantine and follow-up pages; public unsubscribe
  settings (display name, accent colour, intro text, expiry; a logo URL is
  validated/stored but not rendered by the public template in this release)
  and unsubscribe branding validation (no `@`/unsafe input).
- DNS diagnostics: read-only SPF/DKIM/DMARC checks with TTL cache and safe
  warning codes; tenant DNS settings (domain must be an owned sending domain,
  selector, mode `warn` or `hold`); hold-mode dispatch blocking when DNS is
  incomplete/unavailable; portal page and `larcombe dns check` CLI.

### G7 — audit chain, tenant DEKs, deployment hardening, backups and doctor

- Audit hash chain: per-tenant and global chains, dedicated
  `LARCOMBE_AUDIT_KEY` ring with previous-key verification, one-way
  `larcombe audit init --all` backfill/initialize for existing databases,
  `verify` (tenant/global/all, anchor prefix, require-head, strict, JSON),
  `export` JSONL with typed head trailer (0600), `anchor` head capture;
  external anchors detect rows+heads rewrites; privileged audit role for
  all-chain reads and RLS-scoped access for tenant verification.
- Per-tenant DEKs (`tenant_data_keys`): AES-GCM wrapped DEKs with AAD, `LC2`
  envelope, lazy or eager (`larcombe keys init --all`) provisioning, master
  key wraps DEKs, legacy compatibility for pre-G7 ciphertext; rotation
  (`larcombe keys rotate`) re-encrypts mutable contacts/messages to the next
  active version while immutable `reply_events` stay on their creation
  version and every referenced DEK is retained (`retired`); dry-run/resume/
  batch; fail-closed key/provider handling; dev-key guard and `_FILE` keys.
- Deployment hardening: two no-sudo/no-login accounts (`larcombe`,
  `larcombe-backup`), three database roles (`larcombe_app`,
  `larcombe_audit`, `larcombe_backup`), `scripts/setup_app_role.sql` with
  exact G1–G7 grants, removal of legacy default privileges and legacy
  `pg_read_all_data` from the audit role; no sudoers file/psql shell/shared
  sudo account; hardened systemd units (empty capabilities,
  `NoNewPrivileges`, kernel/device/namespace/syscall restrictions, protected
  filesystems); separate 0600 env/pgpass files; keyless audit-role anchor
  capture with no audit/private key in the backup job.
- nginx reference template: only `/u/` public (GET/POST, rate limit, 16 KiB);
  `/static/`, `/healthz`, portal admin/loopback only; `/api/v1/` admin +
  operator worker CIDRs + loopback; prefix stripping for `/u/`, `/api/v1/`,
  `/healthz` and portal (static preserves `/larcombe` for the app mount);
  location-level security headers with content-type CSP map for theme CSS;
  HTTP/3/TLS/real-IP notes; shared-host safety and timed-revert guidance.
- Encrypted backups and restore: dedicated `larcombe-backup` account/role
  with `PGPASSFILE`/libpq (no sudo/superuser shell), `scripts/backup.sh`
  writes a 0600 plaintext custom-format `pg_dump -Fc` temp file in the 0700
  run work dir under `BACKUP_WORK_DIR` (default
  `/opt/larcombe/backups/.work`), encrypts it with GPG AES-256 to the pinned
  public key (public-only host keyring; private key/passphrase offline), then
  removes/shreds the temp dump; the EXIT trap cleans the work dir on success
  and failure. Published artifacts (dump/manifest/SHA-256/anchor/latest) are
  encrypted and no plaintext remains after cleanup. It publishes atomic
  manifest/SHA-256/anchor/latest, supports retention count or
  daily/weekly/monthly tiers, configurable
  `BACKUP_TIME_UTC` with timer helper, optional `rsync`/`scp`/`sftp` remote
  destination with validation and remote SHA-256 verification (SFTP fetches
  the artifact back and hashes locally), verified per-run status, sanitized
  alerts/hooks, `--dry-run`/`--verify`/decrypt-test.
- `scripts/restore.sh` fresh-DB drill: manifest/checksum/anchor/GPG
  validation, decrypt once to a 0600 work file in a separate root-disk
  restore work directory outside backups, create only
  `larcombe_restore_*` as `larcombe_backup`, `pg_restore --no-owner`,
  alembic-head/row-count/audit-anchor/runtime-role verification, temp DB
  dropped (or `--keep`), plaintext shredded/cleaned on every path; refuses
  live/system/non-fresh names.
- `larcombe doctor` (read-only, `--json`, `--strict`): config, keys, database
  role/migration, audit verification, DEK status, HTTP health/TLS expiry,
  IP/access config, filesystem free space, backup freshness/checksum/optional
  decrypt test, services/timers; redacted output; strict treats warnings as
  failures. Runbook, deployment notes, security policy and recovery/incident
  procedures; `deploy/secret-scan.py` and locked-requirement `pip-audit` in CI
  (the dependency licence scan is added in G8 release preparation).
- PostgreSQL client/server major guard in backup/restore scripts with
  actionable diagnostics and `pg_dump`/`pg_restore` stderr tails on failure;
  client tools must match the server major (CI pins Ubuntu 24.04 / PG16; a
  PG18 client fails against a PG16 server).

### G8 release preparation

- Release documentation set: tenant guide, module author guide, API reference,
  deployment notes, changelog, backlog, README, architecture overview,
  contributing guide, security policy, operator runbook and legal drafts
  (compliance-owned; drafts only, not legal advice).
- `deploy/license-scan.py`: deterministic, no-network scan of installed
  locked dependency licence metadata (`uv run python deploy/license-scan.py`),
  passing permissive licences and policy-reviewed weak-copyleft entries while
  failing disallowed (GPL/AGPL/SSPL/BUSL etc.) and unknown/missing licences.
  Run in CI alongside the secret scan and pip-audit. Final G8 gate evidence and
  tag/sign-off are recorded separately in `docs/checkpoints-log.md`.

### Security hardening summary

- No shared/root database superuser path for application or backup jobs;
  least-privilege roles, explicit grants, forced RLS, BYPASSRLS only where
  required (audit/backup); `larcombe_app` is refused by privileged CLI
  bootstrap/keys paths where inappropriate.
- Passwordless passkeys/TOTP/recovery, step-up, CSRF/Origin checks, secure
  cookies, session revocation, lockouts, admin/worker IP allowlists, rate
  limits, request-size caps and strict JSON/header validation.
- Field/DEK encryption, key versioning, encrypted backups, temporary plaintext
  dumps removed/shredded after use and by cleanup traps, restricted file modes
  and key custody.
- Append-only audit chain with external anchor support, one-way init,
  tenant-scoped audit reads, privileged all-chain verification.
- nginx prefix stripping and location-level headers, security headers/CSP,
  `no-store` on sensitive/worker/public responses, trusted-proxy client IP.
- Secret scan, licence scan, dependency audit and documented accepted risks;
  stale env copy shredded and affected session/worker/database credentials
  rotated during the staging upgrade.

## Known limitations and accepted caveats

- **Not legal advice / not a compliance certification.** The engine and
  modules implement policy rules as technical guardrails. Legal review is
  required before commercial use. Current legal caveats (not legal advice):
  R4 — pre-POPIA CAN-SPAM history does not populate the POPIA one-shot ledger;
  R5 — POPIA consent requests are reply-only and must not contain a URL;
  R6 — CAN-SPAM does not enforce an advertisement-label field, which is
  operationally relevant before commercial CAN-SPAM use.
- **Modules are in-process only.** No per-module process isolation/timeout or
  sandbox in this release; install reviewed modules only.
- **Audit export is in-memory** (not streamed), and an **external anchor** is
  needed to detect a DBA rewriting rows and heads together.
- **Master-key rewrap and blind-index rotation** are not in G7; do not change
  the master key without a rewrap. **Blind-index** rotation is out of scope.
- **`reply_events` DEKs are retained**, not re-encrypted (immutable evidence);
  old DEKs stay retired and must be kept. DEK rotation covers mutable
  contacts/messages only.
- **Operator reply-kind one-off** (replying as an operator with reply evidence
  bypassing one-shot block) is documented but not implemented; use follow-up/
  standard approval flows.
- **SFTP remote verification** fetches the uploaded artifact back and hashes
  it locally (verified but doubles transfer); a future remote-side hash without
  download is backlog. **Remote off-host backup destination** is
  owner-configurable; the reference staging setup uses encrypted local backups
  only (recorded exception), not a claim of off-host success.
- **pytest 8.4.2 advisory** `PYSEC-2026-1845` / `CVE-2025-71176` (moderate
  local-tmpdir issue, fixed 9.0.3) remains because the project pins
  `pytest>=8.3,<9`. CI ignores it only until **2027-01-31** with a hard expiry
  check; upgrade pytest and remove the ignore/runbook entry before then.
- **TLS certificate expiry warning:** `larcombe doctor` warns when the
  canonical certificate has <45 days left, so strict doctor can warn between
  renewal windows; normal certbot renewal clears it. Shared-host certificate
  renewal remains an operator/owner action.
- **Sender App IMAP partial fetch** relies on the server honouring the byte
  count; bounded in practice but hardening remains. Public rate-limit bucket
  pruning and anonymous invalid-token audit sampling were deferred to bound
  writes. Full public-suffix coverage, module timeouts/isolation and advanced
  deploy sandboxing remain follow-ups.
- **Source/accuracy caveats:** compliance sources and module rules are dated
  and heuristic in places; verify current law, official sources and
  `docs/compliance-sources.md` before relying on a decision. Static
  explanations are not a legal opinion.
- **Staging/rollout notes:** staging test data remains after the G7 rollout;
  worker tokens created before the worker-secret rotation must be reissued;
  sessions created before the session-secret rotation are invalidated.

## Upgrade notes for v0.1.0-internal

- Apply migrations `0001_g1` through `0006_g7_encryption` as the owner; on an
  existing database run `larcombe audit init --all` (audit key ring +
  `larcombe_audit` URL) with writers stopped before starting the app;
  fresh empty databases are initialized by migration 0005.
- Upgrading from pre-G7 (`0004_g6` or earlier): do not run
  `scripts/backup.sh` before `0005`/`0006` are applied (it needs the 0005
  audit tables/audit role for anchor capture and may not have the
  `larcombe_backup` role/config yet). Take the one-off encrypted `pg_dump`
  described in the runbook §5.1 first — create the dedicated backup role (or
  use a one-off database-superuser dump), encrypt with the backup public key,
  verify decryption, and record SHA-256/size/DB/migration; there is no audit
  anchor. After migrations, role setup, audit init and keys init, use
  `scripts/backup.sh` for subsequent backups.
- Run `scripts/setup_app_role.sql` as superuser with the three role password
  env vars and `-v dbname=<connected-db>`; `larcombe keys init --all` (owner
  URL) if tenants are pre-existing; rotate DEKs only after a verified backup.
- Install the hardened units and the Larcombe-only nginx snippet + limits
  config (both files) with owner CIDRs host-only; keep the old snippet backup
  and use `nginx -t` + reload. The static proxy mapping must preserve
  `/larcombe`; `/u/`, `/api/v1/`, `/healthz` strip it.
- Set a real `LARCOMBE_KEY_ID`/`LARCOMBE_KEY_VERSION`, a new 32-byte
  `LARCOMBE_AUDIT_KEY` (version 1), closed `ADMIN_ALLOWED_IPS`, and rotate
  session/worker secrets if any env copy was exposed. Reissue worker tokens
  after worker-secret rotation.
- Configure `backup.env` (no audit/private keys), PGPASSFILE with wildcard DB
  entry, public-only backup keyring, restore workdir/keyring; run a backup,
  verify + decrypt test, restore drill and `larcombe doctor --strict` with
  operator audit/owner envs as appropriate.
- PostgreSQL client tools must match the server major (PG16 for PG16; CI pins
  Ubuntu 24.04).

## Licensing

Larcombe is Apache-2.0; see `LICENSE`, `NOTICE` and `THIRD-PARTY-NOTICES`.
Larcombe's design was informed by SellBird as a design reference; no SellBird
code is copied/vendored and SellBird is not a runtime/build dependency. Third-
party dependency licences are inventoried by `deploy/license-scan.py`; the
release set is permissive plus policy-reviewed weak-copyleft packages (MPL-2.0
for `certifi`; LGPL-3.0-only for `psycopg`/`psycopg-binary`), with licence
notices/obligations to be retained. This changelog is not legal advice.
