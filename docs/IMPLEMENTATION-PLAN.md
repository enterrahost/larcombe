# Larcombe — Gated Implementation Plan

**Status:** Build plan. Each gate is blocking: the next stage starts only after every item in the gate is tested and signed off.
**Date:** 2026-12-29
**Master plan:** `docs/PROJECT-PLAN.md`
**Compliance contract spec:** `docs/superpowers/specs/2026-12-29-compliance-module-contract.md`
**POPIA rules:** `docs/superpowers/specs/2026-12-29-south-africa-popia-consent-mode-design.md`, `docs/popia-reply-lifecycle.md`
**Decisions already fixed:** Python 3.12+, FastAPI + PostgreSQL, passkey + TOTP auth, Apache-2.0, Sender App pulls over HTTPS with per-tenant token **and** IP allowlist, templates first (no LLM), SMTP+IMAP then Mailgun then Cloudflare, unsubscribe link + reply opt-out, internal phase on existing nginx host(s), name Larcombe.

---

## 1. How to use this plan

- **One gate at a time.** Gates are `G0` → `G8` in order. Do not begin stage `N+1` until gate `N` is checked off in `docs/checkpoints-log.md`.
- **A gate passes only with evidence:** the gate's tests pass, the full suite still passes, the manual check is recorded, and the gate log has a commit hash and date. A red test means stop and fix; never "come back to it".
- **Every gate has automated tests** marked with `@pytest.mark.gate_gn` and a command `pytest -m gate_gn -q`. Those tests are the contract of the gate.
- **Install as needed:** each stage lists the packages it introduces. Add them to the relevant `pyproject.toml`; pin versions. Do not add a dependency before the stage that needs it.
- **Manual checks** are written as numbered steps. Record the result and any screenshot/link in the log.
- **If implementation changes a design decision**, update the plan and spec first, then implement; do not silently diverge.

### Gate sign-off format (append to `docs/checkpoints-log.md`)

```markdown
## G1 — <YYYY-MM-DD> — commit <hash>
- [x] `pytest -m gate_g1 -q` → <N passed>
- [x] `pytest -q` → <N passed>
- [x] manual: <what was checked, result>
- Notes: <deviations, follow-ups>
```

### Code comments and commit messages (project convention)

Read **`docs/CODING-CONVENTIONS.md`** before writing code. In brief:

- **Comments describe the code as it is now** — module/class/function docstrings plus short comments on every non-obvious step (transactions, locks/claims, idempotency, state changes, tenant scoping, encryption, failure semantics, legal rules). No narration of fixes, no issue numbers, no "changed from…", no commented-out code, no TODO/FIXME.
- **Commit messages are brief, human, imperative** — one line by default (`Add CSV list import`), 50–72 chars, no sensitive or revealing detail (no exploit/security specifics, customer data, keys, hostnames, incident stories). Details live in the code/PR, not the commit message.
- **Every gate review checks both** (see `docs/CODING-CONVENTIONS.md` §1 review checklist and §2 gate checks). Update a comment in the same change as the code; never leave a stale comment.

### Definition of done for every gate
- [ ] All stage tasks complete.
- [ ] Stage gate tests green AND full suite green.
- [ ] Migration works from an empty database (where the stage touches schema).
- [ ] Audit rows written for the actions introduced (where applicable).
- [ ] Cross-tenant test proves another tenant cannot read/write the new data.
- [ ] Comments/docstrings reviewed against `docs/CODING-CONVENTIONS.md` §1 (accurate, complete, no fix-history/issue comments).
- [ ] Stage commit messages reviewed against `docs/CODING-CONVENTIONS.md` §2 (brief, human, non-revealing).
- [ ] Log updated with date, commit, command output summary and manual check result.

---

## 2. Stack and repository layout

- **Python 3.12+**; `uv` workspace recommended (pip fallback works).
- **API/web:** FastAPI + Uvicorn, server-rendered Jinja2 templates + minimal vanilla JS (no SPA build step).
- **DB/migrations:** PostgreSQL 16+, SQLAlchemy 2.0, Alembic, `psycopg[binary]` (sync sessions; a separate dispatcher process for background work).
- **Auth/crypto:** `webauthn` (WebAuthn/passkeys), `pyotp`, `qrcode`, `argon2-cffi`, `cryptography` (AES-GCM), `itsdangerous` (signed tokens).
- **Mail/network:** `httpx`, `smtplib` (Sender App), `imaplib`/`imap-tools`, `dnspython`. Test SMTP: `aiosmtpd`.
- **Testing/quality:** `pytest`, `pytest-asyncio`, `pytest-cov`, `ruff`, `pip-audit`, `playwright` (browser smoke for auth + unsubscribe).

```
larcombe/
  pyproject.toml                 # uv workspace root, dev deps, pytest markers gate_g0…gate_g8
  packages/
    contracts/                   # larcombe-contracts: shared context/decision/effect types
    core/                        # larcombe-core: app, models, services, api, auth, migrations
    compliance-can-spam/         # entry point group larcombe.compliance; module id "can-spam"
    compliance-popia/            # entry point group larcombe.compliance; module id "popia"
    sender-app/                  # larcombe-sender: local SMTP/IMAP worker + doctor
  web/                           # Jinja templates + static
  migrations/                    # Alembic env + versions (owned by core)
  tests/
    unit/ integration/ e2e/ contract/
  scripts/                       # dev_seed, backup, restore, smoke
  deploy/                        # nginx vhost, systemd unit, env template
  docs/
```

Test DB: `TEST_DATABASE_URL` points at a dedicated Postgres database; tests run migrations once and isolate each test in a transaction rollback. CI starts a Postgres service container. Never use the dev/production DB for tests.

---

## 3. Gate overview

| Gate | Theme | Gate test command | Exit evidence |
|---|---|---|---|
| **G0** | Repo, packages, CI, licence, attribution | `pytest -m gate_g0 -q` | clean-clone install + CI green |
| **G1** | Schema, migrations, tenant scoping, dev encryption, seed | `pytest -m gate_g1 -q` | fresh migrate + cross-tenant tests + ciphertext check |
| **G2** | Auth: passkey + TOTP, sessions, step-up, IP allowlists | `pytest -m gate_g2 -q` | browser passkey/TOTP smoke + lockout/allowlist tests |
| **G3** | Lists, contacts, import, policies, sticky marks | `pytest -m gate_g3 -q` | import report + policy-downgrade blocked + audit |
| **G4** | Compliance engine + CAN-SPAM + POPIA modules | `pytest -m gate_g4 -q` | contract acceptance suite + both modules loaded |
| **G5** | Campaigns, dispatcher, Sender App SMTP, pacing | `pytest -m gate_g5 -q` | local SMTP e2e CAN-SPAM send + concurrency/pacing |
| **G6** | Replies/intent, opt-out, unsubscribe, DNS diagnostics | `pytest -m gate_g6 -q` | local e2e reply flow + unsubscribe POST + POPIA rules |
| **G7** | Audit hardening, encryption upgrade, deploy hardening, backups | `pytest -m gate_g7 -q` | host smoke + restore drill + audit tamper test |
| **G8** | CI, docs, full acceptance run, internal release | `pytest -m gate_g8 -q` | all gates logged + acceptance scenarios + tag |

---

## 4. G0 — Repo, tooling, CI (start here)

**Install:** pytest, ruff, FastAPI, SQLAlchemy, Alembic (placeholders only).

### Tasks
- [ ] **G0.1** Create repo `larcombe`, default branch `main`. Add `LICENSE` (Apache-2.0), `NOTICE`, `README.md` with the prior-art/attribution paragraph (project plan §12a), `CONTRIBUTING.md` (links to `docs/CODING-CONVENTIONS.md` and states the comment + commit rules), `SECURITY.md`, `.gitignore` (`.env`, `data/`, `*.db`, keys), and copy `docs/CODING-CONVENTIONS.md` into the repo `docs/`.
- [ ] **G0.2** Root `pyproject.toml`: uv workspace members, dev dependencies, pytest config, markers `gate_g0`…`gate_g8`, ruff config. Add `tests/conftest.py` with a `gate` marker helper.
- [ ] **G0.3** Create the five packages with importable modules and `__version__`; declare entry-point group `larcombe.compliance` in both compliance packages.
- [ ] **G0.4** Add `python -m larcombe_core --version` and a `larcombe` console script stub (`doctor` prints "not implemented yet").
- [ ] **G0.5** GitHub Actions: Postgres service, install workspace, `ruff check`, `pytest -q`. Add branch protection for `main` (tests required).
- [ ] **G0.6** `docs/checkpoints-log.md` created from the template in §7.

### Tests (marker `gate_g0`)
`tests/unit/test_packages.py`: import all five packages; `importlib.metadata` finds `larcombe.compliance` group (may be empty — modules land in G4); LICENSE and NOTICE exist; README contains "SellBird" attribution and "not copied".

### Gate G0 checkpoint (blocking)
- [ ] Clean clone in a fresh venv/uv env installs with one documented command.
- [ ] `pytest -m gate_g0 -q` → pass; `ruff check` → pass; CI green.
- [ ] `python -m larcombe_core --version` prints a version.
- [ ] `git status` clean; no `.env`/key/secret in history.

---

## 5. G1 — Schema, tenancy, encryption v0

**Install:** SQLAlchemy, Alembic, psycopg, pydantic, pydantic-settings, cryptography.

### Tables to create (initial migration)

Core: `tenants`; `users`; `memberships` (user↔tenant, role); `lists`; `contacts`; `list_memberships`; `campaigns`; `messages`; `delivery_events`; `reply_events`; `settings`; `audit_log`.
Compliance state: `compliance_policies` (module id + version + config JSON); `ledger_one_shot`; `ledger_never_mail`; `ledger_consent`; `ledger_marks`.
Later migrations: auth tables in G2 (`sessions`, `passkey_credentials`, `totp_secrets`, `recovery_codes`, `invites`); worker tables (`worker_tokens`, `worker_ip_allowlist`).

Every tenant-owned table has `tenant_id NOT NULL` with an index; unique constraints include `tenant_id` (e.g. email hash unique per tenant). Timestamps are UTC `TIMESTAMPTZ`.

### Tasks
- [ ] **G1.1** Alembic baseline; `scripts/dev_reset.sh` creates a DB and runs migrations; `scripts/dev_seed.py` creates tenant + user + one CAN-SPAM policy (config placeholder) + list + contact.
- [ ] **G1.2** `TenantScopedRepository` base: every select/update/delete requires `tenant_id`. No raw ORM query outside repositories for tenant data.
- [ ] **G1.3** `FieldCipher`: AES-256-GCM, random nonce per field; HMAC-SHA256 blind index for normalised email with a separate key; master key from env for dev (`LARCOMBE_MASTER_KEY`, 32 bytes base64). Columns: `contacts.email_enc`, `first_name_enc`, `last_name_enc`, `company_enc`; `messages.subject_enc`, `body_enc`; `reply_events.body_enc`; evidence. Tests decrypt round-trip and differ per row.
- [ ] **G1.4** Audit insert helper in a transaction with the change; no update/delete helper.
- [ ] **G1.5** Migrations test: empty DB → `alembic upgrade head` → assert every expected table/column; then downgrade base and upgrade again (if downgrade safe; otherwise document why not).

### Tests (marker `gate_g1`)
- `tests/integration/test_migrations.py`
- `tests/integration/test_tenancy.py` — tenant B cannot read/update/delete tenant A rows; cross-tenant FK impossible; same email allowed in two tenants; unique email blocked within a tenant.
- `tests/unit/test_crypto.py` — round-trip; raw SQL on `contacts`/`messages` returns ciphertext not plaintext; blind index matches; wrong key fails.

### Gate G1 checkpoint (blocking)
- [ ] Fresh empty database: `alembic upgrade head` succeeds; `\dt` lists all core/compliance tables.
- [ ] `pytest -m gate_g1 -q` passes; full suite passes.
- [ ] Raw `SELECT` on `contacts`/`messages` shows no plaintext email or body.
- [ ] `dev_seed.py` produces a tenant/list/contact visible only through that tenant's repository.
- [ ] Checkpoint log row committed.

---

## 6. G2 — Authentication: passkey + TOTP, sessions, step-up, IP allowlists

**Install:** `webauthn`, `pyotp`, `qrcode`, `argon2-cffi`, `itsdangerous`, `playwright` (tests).

### Tasks
- [ ] **G2.1** Auth tables migration: `sessions`, `passkey_credentials`, `totp_secrets` (encrypted), `recovery_codes` (Argon2 hashes, single-use), `invites`, `login_attempts`.
- [ ] **G2.2** Bootstrap: `larcombe admin bootstrap --tenant <slug> --email <address>` creates tenant if needed, first owner user, one-time invite URL (token stored hashed, 24 h expiry). Invite page enrols a passkey, then TOTP, then shows recovery codes once.
- [ ] **G2.3** Passkey endpoints: `POST /auth/passkey/register/begin|complete`, `POST /auth/passkey/login/begin|complete` using `webauthn`; RP ID/origin config (`LARCOMBE_RP_ID`, `LARCOMBE_ORIGIN`). **No password login.**
- [ ] **G2.4** TOTP: `POST /auth/totp/setup` (secret + QR) and `/auth/totp/login`; RFC 6238, ±1 window, single-use per time step (replay rejected); recovery codes login; rate limit + lockout on failures. TOTP is the fallback login and the step-up factor.
- [ ] **G2.5** Sessions: random 256-bit token, stored hashed, cookie `larcombe_session` (`HttpOnly`, `Secure` in prod, `SameSite=Lax`); idle timeout 30 min and absolute 12 h (configurable); `sessions` list/revoke, sign-out-all; revoke on password-free factors change. Step-up: sensitive routes (change policy, delete list, suspend tenant, export contacts, approve batch) require an authentication within the last 10 minutes (`POST /auth/step-up` with passkey/TOTP) — without it return 403 `step_up_required`.
- [ ] **G2.6** Origin/CSRF: reject cross-origin mutations; CSRF token for HTML forms; `Sec-Fetch-Site` check; security headers (CSP `default-src 'self'`, `frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy: same-origin`).
- [ ] **G2.7** IP allowlists: portal middleware checks `ADMIN_ALLOWED_IPS`; worker middleware checks the token's tenant allowlist (`worker_ip_allowlist` table, CIDR list). Trust `X-Forwarded-For` only when the peer is `TRUSTED_PROXY_IPS`. Rejections logged + audited.
- [ ] **G2.8** Minimal templates: login (passkey/TOTP), enrol passkey, enrol TOTP, recovery codes, account/sessions.

### Tests (marker `gate_g2`)
- TOTP: RFC 6238 vectors, wrong code, replay, window, recovery-code single use, lockout after N failures (injectable clock).
- Passkey: unit tests with a mocked `verify_*`; a Playwright Chromium test using a CDP virtual authenticator performs enrol → logout → login.
- Sessions: expiry (idle/absolute), revocation, sign-out-all, cookie flags; step-up required then granted; CSRF/origin rejection.
- IP: allowed IP passes; disallowed IP 403 with audit; spoofed `X-Forwarded-For` from untrusted peer ignored.
- Audit: success and failure events recorded for login, enrol, revoke, lockout.

### Manual checkpoint (record in log)
1. On localhost, run app; bootstrap; open invite URL; enrol a passkey/Chromium virtual authenticator; enrol TOTP (authenticator app or pyotp CLI); save recovery codes.
2. Logout; login with passkey; logout; login with TOTP; use a recovery code once and confirm reuse fails.
3. Open a sensitive action: confirm it asks for step-up and works after re-auth.
4. From a disallowed IP (or via `curl --interface` / simulated peer), confirm portal refused; from allowed IP, works.

### Gate G2 checkpoint (blocking)
- [ ] `pytest -m gate_g2 -q` passes; full suite passes.
- [ ] Manual steps 1–4 recorded; Playwright passkey test passes (if the harness cannot run WebAuthn, the manual step is the substitute and must be recorded).
- [ ] No route exists that authenticates with a password.
- [ ] Checkpoint log row committed.

---

## 7. G3 — Lists, contacts, CSV import, policies, sticky marks

**Install:** python-multipart (file upload).

### Tasks
- [ ] **G3.1** List CRUD + contact CRUD, tenant-scoped; contact email normalised (lowercase, trim) and stored encrypted + blind index; dedupe within tenant.
- [ ] **G3.2** CSV import (`POST /lists/{id}/import`): columns `email` required; optional `first_name,last_name,company,country`; validation report (accepted / rejected with row+reason / duplicates); max row limit; streaming or bounded read; every import audited. Never fail the whole file for one bad row unless the header is wrong.
- [ ] **G3.3** Policy model + CRUD: select installed module, config (e.g. CAN-SPAM postal address/opt-out line; POPIA legal name/address/opt-out line). List ↔ policy, one policy per list. Policy edit is audited. **Downgrade block:** module metadata gains `strictness: int` (CAN-SPAM 10, POPIA 50); changing a list's policy to a lower strictness is refused; a clearer/other policy needs a new list, logged. Upgrade is allowed and audited.
- [ ] **G3.4** Sticky marking: module metadata gains `sticky_mark: str | None` ("popia" for POPIA). When a contact is added to a list whose policy module declares a sticky mark, core writes `ledger_marks` for `(tenant, sending identity, recipient key, mark)`; re-adding or deleting the list never clears it. Recipient key: recipient company domain if known, else email hash.
- [ ] **G3.5** Delete semantics: deleting a list deletes only memberships (contacts remain in tenant); deleting a contact deletes the contact record but never its ledger rows or audit rows. Tests pin this.
- [ ] **G3.6** UI pages for lists/contacts/import report/policy selection.

### Tests (marker `gate_g3`)
`tests/integration/test_lists_import.py`, `test_policy_and_marks.py`:
- valid CSV import counts; bad rows rejected with reasons; duplicate row skipped; header-only file handled; wrong header rejected.
- list delete removes memberships only; contact delete leaves ledger marks/never-mail/audit; re-import same email reports duplicate.
- policy downgrade refused + audit; upgrade allowed.
- adding contact to POPIA list sets sticky mark; moving to CAN-SPAM list retains it; mark survives list deletion.
- cross-tenant list/contact access denied.

### Gate G3 checkpoint (blocking)
- [ ] `pytest -m gate_g3 -q` passes; full suite passes.
- [ ] Import a 500-row CSV through the UI; report shows accepted/duplicate/rejected; audit entries present.
- [ ] Try to downgrade a POPIA list to CAN-SPAM: refused in UI/API, audit row written.
- [ ] Delete a POPIA list; query ledger and audit: rows remain; contact remains in tenant.
- [ ] Checkpoint log row committed.

---

## 8. G4 — Compliance engine + CAN-SPAM and POPIA modules

**Install:** nothing new beyond contracts (pydantic is shared).

### Tasks
- [ ] **G4.1** `larcombe-contracts`: frozen contexts (`SendContext`, `DraftContext`, `EventContext`), `Decision`, `GuardResult`, `Effect`, `Source`, `Explanation`, `ComplianceModule` protocol; add metadata `strictness: int` and `sticky_mark: str | None`; define effect types (the engine's closed set). Include `contact_added_to_list` and `message_sent`/`replied`/`opt_out`/`delivery_failed` event types. `Source`: `id, title, url, publisher, provision, version_date, official, accessed_at, notes`; `Explanation`: `text, source_ids`.
- [ ] **G4.2** Loader: `importlib.metadata.entry_points(group="larcombe.compliance")`; load `id`, `version`, `jurisdictions`, `requires`, `sources`, `SOURCES`, `policy_schema`; capability negotiation against core v1 (`ledger.one_shot`, `ledger.never_mail`, `ledger.consent`, `ledger.sticky_marking`, `content.guard`, `reply.intent`, `audit.append`); refuse to enable a module with missing capability or with no `official=True` source. Module install/upgrade audited; policy pins module `id`+`version`; upgrading a pinned policy is an explicit audited action.
- [ ] **G4.3** `ComplianceHost` + engine: `assess(send_context)` → Decision; execute returned effects in one DB transaction with the message state change; `content_guard`; `on_event` → effects; `explain(code) → Explanation`; write `compliance_events`/audit with module id+version+reason+`source_ids`. Any module exception / malformed result / unknown effect type → **hold** the message (`pending_review` or `held`), audit, no fallback to another policy/module.
- [ ] **G4.4** `compliance-can-spam`: `strictness=10`, `sticky_mark=None`; `assess` allows non-suppressed contacts; `content_guard` requires the configured opt-out line and postal address in cold messages; `on_event`: opt-out → never-mail, delivered → nothing, reply → stop sequence (state handled by core). `SOURCES`: `US-CANSPAM-STATUTE` (15 U.S.C. § 7704, govinfo PDF/HTML), `US-CANSPAM-RULE` (16 CFR Part 316, eCFR), `US-FTC-GUIDE` — exact URLs in `docs/compliance-sources.md` §2; every reason code maps via `explain()` to one of these.
- [ ] **G4.5** `compliance-popia`: `strictness=50`, `sticky_mark="popia"`; capabilities as spec. `assess`:
  - no prior request, no never-mail, no consent, not declined → allow only `kind == consent_request`; effects claim one-shot (core atomic); if send accepted, mark never-mail until positive reply.
  - prior request exists and no positive reply → deny (`one_shot_used` / `never_mail`).
  - consent exists → allow `kind == follow_up` within scope.
  - sticky POPIA mark + non-POPIA policy → core denies before module (cross-policy rule).
  - `content_guard` for `consent_request`: short non-pitch copy; allow a brief sentence on what the sender does and why; reject links, price/offer/discount/trial/demo/booking CTA, urgency, feature list, social proof, case study, multiple CTAs; require sender identity and opt-out line. `follow_up` after consent may use normal content but still no false claims; respect opt-out.
  - `on_event`: positive reply → consent + scope + evidence; negative/opt-out → never-mail; auto-reply/OOO/unknown → no consent and no permanent block, the send hold stays and listening continues; late positive reply while held → consent with evidence (permanent suppression always wins). ADR 0006 §11 records the reconciled rulings where they differ from this summary.
  - Wording template + `SOURCES`: `ZA-POPIA-ACT`, `ZA-POPIA-S69`, `ZA-POPIA-REG6`, `ZA-POPIA-REG6-FORM4`, `ZA-POPIA-DM-GUIDANCE`, `ZA-POPIA-ACT-S11` — exact URLs in `docs/compliance-sources.md` §1; every reason code maps via `explain()` to one of these; copy examples in module data.
- [ ] **G4.6** CLI `larcombe modules list` (id, version, jurisdictions, sources with URLs, capabilities), `larcombe policies show/explain` (shows reason code, explanation, citation link); admin UI showing module version + source citation(s) and decision explanation.
- [ ] **G4.7** Contract conformance suite (`tests/contract/`): reusable assertions a third-party module must pass; a tiny example module in tests (not shipped) proves the harness.

### Tests (marker `gate_g4`) — includes the 10 contract acceptance clauses (the spec §10 list is authoritative; ADR 0006 §10 maps them)
`tests/contract/test_contract_conformance.py`, `tests/unit/test_popia_module.py`, `tests/unit/test_can_spam_module.py`, `tests/unit/test_sources.py`, `tests/integration/test_compliance_engine.py`:
- core with no modules cannot create a policy; module missing capability refuses to load.
- CAN-SPAM content guard rejects missing opt-out/postal; accepts valid; opt-out → never-mail.
- POPIA: neutral example passes; sales words, URL, price, feature list, booking CTA rejected; missing identity/opt-out rejected.
- POPIA one-shot: first claim granted; second denied (same entity/company); different company allowed; concurrent claims → one winner; sticky POPIA mark in CAN-SPAM list → held; sent → never-mail; positive reply → consent → follow_up allowed; negative/OOO → never-mail; late positive reply after never-mail → consent.
- module raises → message held + audit; unknown effect type refused; version recorded on every decision; policy pinned to version.
- deleting list/contact does not remove ledgers (re-run at engine level).
- **sources**: both modules have non-empty `SOURCES`, at least one `official=True`, all URLs `https://`; every reason code emitted by `assess`/`content_guard`/`on_event` resolves via `explain()` to an existing source id; module without sources or without official source is refused at enable; UI/CLI shows the citation URL next to the reason.

### Gate G4 checkpoint (blocking)
- [ ] `pytest -m gate_g4 -q` passes; `pytest tests/contract -q` passes; full suite passes.
- [ ] `larcombe modules list` shows both modules with versions and sources; a policy can be created for each; explanations are visible in UI/CLI.
- [ ] Both modules' `SOURCES` URLs match `docs/compliance-sources.md`; open the official links in a browser once during the gate and record result.
- [ ] Cannot create a POPIA policy if the module is uninstalled/disabled (fail closed, message held).
- [ ] Checkpoint log row committed.

---

## 9. G5 — Campaigns, dispatcher, Sender App (SMTP) and pacing

**Install:** `aiosmtpd` (dev/test only); Sender App uses stdlib `smtplib` + `httpx`.

### Tasks
- [ ] **G5.1** Template/campaign: template with merge variables `{{first_name}}`, `{{company}}`, `{{sender_name}}`, `{{legal_name}}`; campaign binds list + policy + template + message kind (`consent_request` for POPIA first, `sequence` for CAN-SPAM). Render per contact; preview; **operator approval** (single/batch). No autopilot. Approval audited.
- [ ] **G5.2** Dispatcher (`larcombe dispatch` process): selects approved, due messages; claims atomically (`UPDATE … WHERE state='approved' … RETURNING`); sets `dispatched`, `lease_expires_at`, `next_available_at`; computes pacing per tenant **20 / 50 / 100 per hour** (config) + daily cap; one message at a time via `next_available_at`, never a burst; no message leased twice.
- [ ] **G5.3** Worker API (bearer token + IP allowlist): `GET /api/v1/outbox/next` (lease one message, return `id, to, subject, body, headers {X-Msg-Ref}, letter-body, next_available_at`, or 204); `POST /api/v1/delivery` (`{message_id, status: sent|failed, provider_message_id, error?, idempotency_key}`); auth failures 401/403; body JSON only; per-token rate limit.
- [ ] **G5.4** State machine: `draft → approved → dispatched → sent | failed | possibly_sent`. Provider accepts → `sent` (sender sends a `delivery` event). Provider definite failure → `failed` (retry policy: at most N for definite failures, then failed; POPIA one-shot claim is only consumed on possible/actual send). Exception/timeout after send attempt → `possibly_sent`, **never auto-retried**, visible for operator review; POPIA one-shot stays consumed. Lease expiry with no report → `possibly_sent` (never released back as fresh).
- [ ] **G5.5** Sender App (`larcombe-sender`): config file; secret from local env/file; loop: fetch → SMTP send (support `implicit_tls` (SMTPS, e.g. Cloudflare 465), `starttls`, `none` for local test) → report; exponential backoff on network errors; `doctor` checks config, token, control-plane connectivity, SMTP login (does not send). No inbound listener. Provider credentials never logged or sent to the control plane.
- [ ] **G5.6** `POST /api/v1/whoami` for IP allowlist diagnostics; tenant UI shows egress IP + allowlist editor.

### Tests (marker `gate_g5`)
`tests/e2e/test_can_spam_flow.py` and `tests/integration/test_dispatcher.py`:
- local aiosmtpd captures message; CAN-SPAM flow: seed tenant/list/policy/contact/template → approve → dispatch → Sender App (or its send function) delivers to local SMTP → POST delivery → message `sent`; captured To/Subject/Body/headers correct; opt-out line + postal address present; `X-Msg-Ref` opaque.
- two simultaneous `outbox/next` calls → exactly one lease; second gets 204/nothing.
- pacing: with an injected clock, 100/hour configuration spaces sends at ~36 s; 20/hour and 50/hour too; daily cap blocks at limit; no burst.
- timeout after SMTP acceptance (fake provider raises after accepting) → `possibly_sent`; second fetch does not resend; operator sees review item.
- idempotent `POST delivery` with the same `idempotency_key` → one state change.
- worker token scoped: a token only gets worker routes; cross-tenant token can't fetch another tenant's message; IP allowlist rejection.
- raw DB after send still shows ciphertext for body/subject.

### Gate G5 checkpoint (blocking)
- [ ] `pytest -m gate_g5 -q` passes; full suite passes.
- [ ] Manual: run app + dispatcher + Sender App against local SMTP capture; approve one message; confirm received content; approve a second message for the same POPIA contact and confirm it cannot fetch/send.
- [ ] Audit entries for approval, dispatch, delivery; message state correct.
- [ ] Checkpoint log row committed.

---

## 10. G6 — Replies, intent, opt-out, unsubscribe, DNS diagnostics

**Install:** `imap-tools` (or stdlib `imaplib`), `dnspython`.

### Tasks
- [ ] **G6.1** Sender App IMAP poller: fetch new messages (by UID; remember last UID per mailbox in local state), parse headers/body, skip our own outbound, post `POST /api/v1/replies` with `{message_ref, from, subject, text, headers: {Auto-Submitted, In-Reply-To, Message-ID, X-Autoreply}, provider_message_id, idempotency_key}`; idempotent; reconnect/backoff; `doctor` tests IMAP login. A provider-API reply adapter is a later addition.
- [ ] **G6.2** Reply intake + matching: find message by `X-Msg-Ref`, fallback `In-Reply-To`/`Message-ID`/recipient+subject; record `reply_events`; set message `replied`; dedupe by provider message id; unknown reply → quarantine (no state change) + alert.
- [ ] **G6.3** Intent classification (deterministic, code logic — no model):
  - opt-out: standard phrases (stop/unsubscribe/remove me/opt out/do not contact/no thanks etc.) in English, plus bare "STOP"/"NO"; quoted-own-text removed before checking; negative response → opt-out for POPIA? A "no thanks" is a refusal (never-mail), not necessarily "unsubscribe"; both end sending.
  - auto-reply: `Auto-Submitted` (RFC 3834 anything not "no"), `X-Autoreply`, `Precedence: bulk`, OOO subject/body patterns; classify `auto_reply`.
  - positive: "yes", "send more", "more info", "tell me more", "interested", "please send"; classify `positive` (any question asking for information counts positive for POPIA consent? Be conservative: a clear request for more info or a question is positive; ambiguous → `unknown`).
  - negative: no thanks, not interested, don't contact; classify `negative`.
  - ambiguous → `unknown`; for POPIA treat as no positive → never-mail; for CAN-SPAM stop sequence and queue for human.
  - Map intent → module event; module returns effects (consent/never-mail) applied transactionally; audit.
- [ ] **G6.4** POPIA state transitions: sent mail → `never_mail`; positive reply → consent (scope: goods/services, channel, evidence) and creates a `follow_up` draft for operator approval (human approves; no auto-send); negative/OOO/unknown → stays `never_mail`; late positive reply (any time) → consent update, allowed. CAN-SPAM: opt-out → never-mail; negative → stop; auto-reply → stop sequence, no auto-reply to the auto-reply; human may decide.
- [ ] **G6.5** Unsubscribe:
  - token: signed (HMAC) payload `{tenant_id, recipient_key, policy_id, nonce}`; opaque; one-purpose; long random; no PII in URL; expiry configurable/tenant-scoped; cannot be used for another tenant.
  - `GET /u/<token>` → confirmation page only (no state change): tenant display name, masked recipient, "Unsubscribe" button (POST), explanation. No third-party assets, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, CSP.
  - `POST /u/<token>` → records opt-out via engine (never-mail) idempotently; audit; rate limit by IP; works whether or not a session exists; if token invalid/expired → generic error (no tenant data).
  - tenant theming: display name/logo/colour from tenant settings on the default page. Self-hosted/tenant-domain page: documented as later milestone (requires inbound listener on Sender App).
  - footer: modules decide whether the unsubscribe link goes in the email and its wording (CAN-SPAM requires; POPIA request footer has stop mechanism). Core renders `{{unsubscribe_url}}` only if the module allows.
- [ ] **G6.6** Reply-based opt-out: handler maps opt-out intent → never-mail + audit (no link needed). Both paths converge on the same ledger.
- [ ] **G6.7** DNS diagnostics: `larcombe dns check --domain <domain> --selector <s>` and UI panel: SPF TXT (exists, mechanisms, `all`), DKIM TXT at selector, DMARC TXT at `_dmarc`; warnings (missing, multiple SPF, permissive `all`); read-only; cached with TTL; tests with mocked DNS resolver. Optional tenant setting "warn/hold if DNS not configured" (default warn only; we don't send anyway).

### Tests (marker `gate_g6`)
`tests/unit/test_intent.py`, `tests/integration/test_replies.py`, `tests/e2e/test_popia_flow.py`, `tests/integration/test_unsubscribe.py`, `tests/unit/test_dns_check.py`:
- intent: positive/negative/opt-out/OOO (headers and wording)/ambiguous; own-footer quoting not mistaken for opt-out; multi-language at least English + common phrases.
- POPIA e2e: send request → ledger never-mail; OOO reply → still never-mail, no auto reply; late positive reply → consent + follow-up draft allowed (after approval) ; negative → never-mail; opt-out → never-mail permanent.
- CAN-SPAM: unsubscribe reply → never-mail; re-add to new list/campaign → blocked; auto-reply doesn't trigger follow-up.
- unsubscribe: GET does not change state; POST does; second POST idempotent; forged/expired token rejected; token from tenant A cannot affect tenant B; rate limit; page has no-store/no-referrer.
- DNS: mocked SPF/DKIM/DMARC present/missing/multiple; no network in unit tests.
- raw DB: reply evidence encrypted.

### Gate G6 checkpoint (blocking)
- [ ] `pytest -m gate_g6 -q` passes; full suite passes.
- [ ] Local e2e: reply-positive → follow-up allowed; reply-negative → never-mail; **no auto-reply to OOO**; late positive reply after a period of never-mail updates to consent.
- [ ] Playwright: `/u/<token>` GET shows confirm page with no state change; clicking POST unsubscribes; second click harmless; no tenant data beyond display name/masked email.
- [ ] Manual DNS check on a real domain (e.g. a tenant test domain) matches a known resolver; record output.
- [ ] Checkpoint log row committed.

---

## 11. G7 — Audit hardening, encryption upgrade, deploy hardening, backups

**Install:** `age` or GPG, `pip-audit`, `gitleaks` (or trufflehog), nginx/systemd on host.

### Tasks
- [ ] **G7.1** Audit hardening: Postgres trigger forbids `UPDATE`/`DELETE` on `audit_log`; hash chain per tenant (`prev_hash`, `hash = HMAC(audit_key, prev + canonical_row)`); `larcombe audit verify` CLI; `larcombe audit export --tenant --format jsonl`; tests tamper via direct SQL and verify detects; every gate's new action has an audit entry.
- [ ] **G7.2** Encryption upgrade: per-tenant DEK table (wrapped by master key, key version); field encryption uses tenant DEK; blind index key separate and versioned; key rotation script (re-encrypt with new key version) + test on a copy; raw DB plaintext scan test; key never in DB/backup; dev key only for local.
- [ ] **G7.3** Deployment hardening:
  - dedicated OS user `larcombe`, app at `/opt/larcombe` (or similar), config/secrets outside docroot, data directory owned by service user;
  - systemd unit: `User=larcombe`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `NoNewPrivileges=true`, `ReadWritePaths` only data/log dir, `EnvironmentFile` mode 0600;
  - nginx vhost: HTTPS only (existing cert/Let's Encrypt), portal `allow <ip1>; allow <ip2>; deny all;`, separate vhost; public `/u/` location only for unsubscribe; all other paths denied; security headers; request body limits; `limit_req` on `/u/`;
  - firewall: allow 443 only from admin IPs + public `/u/` as needed; Postgres bound to localhost/private interface, not public;
  - `larcombe doctor` checks DB connectivity, key file permissions, HTTPS, session config, IP config, disk, backup freshness.
- [ ] **G7.4** Backups: `scripts/backup.sh` runs `pg_dump` → encrypt (age/GPG) → timestamped file, off-host copy; `scripts/restore.sh` restores to a fresh DB; **restore drill** (restore to new DB, run `alembic current`, query ledgers + audit, verify a known hash); schedule + retention documented; master key/DEK recovery documented separately (losing keys loses data; losing DB loses one-shot history).
- [ ] **G7.5** Security tests: cross-tenant attack matrix (read/update/delete each resource type via API + direct repo); worker token scope; worker IP allowlist; portal IP allowlist; session fixation/revocation; CSRF; rate limits; file upload limits; dependency audit (`pip-audit` no known high/critical); secret scan; `ruff` clean.
- [ ] **G7.6** `SECURITY.md` contact + disclosure process; `docs/runbook.md` (deploy, update, rollback, restore, key rotation, incident/abuse suspend).

### Tests (marker `gate_g7`)
- audit trigger + hash chain + verify + export; tamper detection.
- encryption round-trip with per-tenant keys, wrong-tenant key fails, raw scan finds no plaintext, rotation test.
- security matrix tests; rate limit tests; IP allowlist tests.
- restore test automated against a temp DB from an encrypted dump (test harness can decrypt in CI with test key).

### Gate G7 checkpoint (blocking)
- [ ] `pytest -m gate_g7 -q` passes; full suite passes; `pip-audit` clean (or documented accepted risks).
- [ ] Deployed to the internal host: HTTPS works for the allowed admin IPs; disallowed IP is refused at nginx/firewall; public `/u/` reachable only on that path; `larcombe doctor` all green.
- [ ] Restore drill: backup → restore to fresh DB → all ledgers + audit present; `audit verify` passes; record commands + results.
- [ ] Encryption check on the live DB: raw SQL shows ciphertext; key file mode 0600 outside web root; backups encrypted.
- [ ] Checkpoint log row committed.

---

## 12. G8 — CI, docs, acceptance run, internal release

### Tasks
- [ ] **G8.1** CI matrix (Python 3.12, Postgres 16): migrate fresh, `ruff`, unit/integration/e2e/contract, coverage report (target: `core` ≥ 80%, contract 100% of listed acceptance tests), `pip-audit`, licence/secret scans; `gate_g0…g8` tests cover all checkpoint assertions. Add `make`/scripts: `make test`, `make gate GATE=4`.
- [ ] **G8.2** Documentation: README (what it is, quick start, architecture link, attribution to SellBird, "not legal advice"), operator runbook (already in G7), tenant guide (users, lists, policies, sending, replies), **module author guide** (entry point example, contract, capabilities, sources/citations, conformance tests, publishing), API reference (OpenAPI auto + worker endpoints), backup/restore, security, checklist for adding a country module; keep `docs/compliance-sources.md` current (links, accessed dates) and linked from the UI; include `docs/CODING-CONVENTIONS.md` in contributor docs.
- [ ] **G8.3** Acceptance run against a staging-like environment (two tenants): execute scenarios A–E in §13, record results in `docs/checkpoints-log.md`; verify per-tenant isolation, POPIA never-mail, CAN-SPAM flow, unsubscribe, audit after delete, encryption, IP allowlist.
- [ ] **G8.4a** Review the full commit history and source comments before release: messages brief/human/non-revealing, no secrets/customer data/exploit detail, comments accurate and free of fix-history. Rewrite/squash local history if needed before publishing.
- [ ] **G8.4** Draft legal artifacts (not legal advice): `docs/legal/terms-draft.md`, `docs/legal/aup-draft.md` (acceptable use: tenant is sender, selects policy, no purchased/unconsented lists where prohibited, no circumventing opt-outs; operator may pause/suspend/terminate; log/evidence retention; data processing/operator role wording). Mark clearly as drafts for South African counsel before commercial use.
- [ ] **G8.5** Release: tag `v0.1.0-internal`; CHANGELOG; deployment notes; confirm all `docs/checkpoints-log.md` gates G0–G8 are checked.
- [ ] **G8.6** Backlog (not in v0.1): MCP server for setup/drafts, Mailgun + Cloudflare adapters, self-hosted unsubscribe page (tenant-domain), tenant LLM generation, KMS/hosted hardening, billing, external multi-tenant commercial legal review.

### Tests (marker `gate_g8`)
- `tests/e2e/test_acceptance.py` runs the full scenarios A–E (or a deterministic subset in CI + full local run) with local SMTP capture and a fake IMAP source; asserts no duplicate sends, correct states, audit entries, no plaintext in DB.
- CI configuration test: all gate markers have at least one test (prevent an empty gate).
- Docs link check: every path referenced in README/plan exists.

### Gate G8 checkpoint (final, blocking)
- [ ] All gates G0–G8 logged with today's date and commit; `pytest -q` green; CI green.
- [ ] Acceptance scenarios A–E executed and recorded; every assertion passed.
- [ ] A second operator (or reviewer) can follow the README + runbook on a clean host and complete a full CAN-SPAM send and a POPIA one-shot send + reply + opt-out cycle.
- [ ] v0.1.0-internal tagged. Checkpoint log row committed.
- [ ] **Do not start commercial/public work (M5) until this gate is signed.**

---

## 13. Acceptance scenarios (run at G5–G8; all must pass)

### A. CAN-SPAM flow (tenant 1)
1. Create tenant, owner, passkey + TOTP, add tenant admin IP and worker IP allowlist.
2. Create CAN-SPAM policy with postal address + opt-out line; create list; import 3 contacts.
3. Create template; campaign; approve 3 messages; dispatcher + Sender App fetch and send via local SMTP capture; report delivery.
4. Verify: exactly 3 capture messages, footer present, `X-Msg-Ref` present, bodies rendered, messages `sent`; no plaintext in DB; audit rows.
5. Reply "unsubscribe" (fake IMAP source) → never-mail; re-add same address to a new list/campaign → send blocked; audit shows reason.

### B. POPIA flow (tenant 2)
1. Create tenant 2 (legal entity), POPIA policy; create list; import contacts `a@acme.test` and `b@acme.test` (same company) and `c@other.test`.
2. First message kind = consent_request; approval → dispatcher → Sender App → local capture.
3. Verify content passes guard, no link/price/features; after delivery reported, both `a` and `b` are never-mail and one-shot row exists for `acme.test`; a second campaign for `b` cannot fetch/send.
4. OOO reply for `a` → no auto-reply, remains never-mail.
5. Late positive reply from `a` ("yes, send more") → consent recorded, follow-up draft appears (operator approval), send allowed; verify state/evidence.
6. Negative reply from `c` → never-mail; opt-out reply → never-mail; re-import → blocked.
7. Delete POPIA list; reimport `a` into CAN-SPAM list and create campaign → blocked by sticky mark; audit + ledger remain.
8. Unsubscribe: send a message with link; GET link (no change) then POST (never-mail); verify tenant 2's ledger; tenant 1 token cannot affect tenant 2.

### C. Concurrency & ambiguity
- Two dispatcher/Sender App processes fetch at once → one message leased once.
- Provider accepts then connection drops → message `possibly_sent`, no retry, POPIA claim consumed, operator sees review item.
- Delivery event replayed → idempotent.

### D. Auth & exposure
- Passkey enrol/login; TOTP fallback; recovery code single use; lockout; step-up required then granted.
- Portal from non-allowlisted IP refused; Sender App from non-allowlisted IP refused even with a valid token.
- `/u/` only reachable public path; no other `/api` or portal route reachable from the public network; headers present.

### E. Audit & persistence
- Every action in A–D has an audit row (actor, action, target, timestamp, reason where applicable).
- Audit update/delete fails at DB; hash chain verifies.
- Delete lists/contacts → audit, never-mail, consent, marks intact.
- Backups restore into a fresh DB with ledgers + audit; verify chain.

---

## 14. Data-model appendix (names fixed; add columns as needed)

| Table | Key fields |
|---|---|
| `tenants` | `id`, `slug`, `display_name`, `legal_name`, `registration_number`, `address`, `sending_domains`, `created_at` |
| `users` | `id`, `email`, `display_name`, `created_at` |
| `memberships` | `user_id`, `tenant_id`, `role` (`owner`/`operator`/`viewer`) |
| `sessions` | `id`, `user_id`, `token_hash`, `created_at`, `last_seen`, `idle_expires`, `absolute_expires`, `elevated_until`, `revoked_at` |
| `passkey_credentials` | `id`, `user_id`, `credential_id`, `public_key`, `sign_count`, `transports`, `name`, `created_at`, `last_used_at` |
| `totp_secrets` | `user_id`, `secret_enc`, `confirmed_at` |
| `recovery_codes` | `id`, `user_id`, `code_hash`, `used_at` |
| `invites` | `id`, `tenant_id`, `email`, `token_hash`, `role`, `expires_at`, `used_at` |
| `worker_tokens` | `id`, `tenant_id`, `name`, `token_hash`, `scopes`, `created_at`, `last_used_at`, `revoked_at` |
| `worker_ip_allowlist` | `id`, `tenant_id`, `token_id?`/tenant-wide, `cidr`, `note` |
| `lists` | `id`, `tenant_id`, `name`, `policy_id`, `created_at` |
| `contacts` | `id`, `tenant_id`, `email_enc`, `email_hash`, `first_name_enc`, `last_name_enc`, `company_enc`, `company_key`, `country`, `created_at` |
| `list_memberships` | `list_id`, `contact_id`, unique; tenant via both |
| `compliance_policies` | `id`, `tenant_id`, `name`, `module_id`, `module_version`, `config_json`, `strictness`, `created_at` |
| `ledger_one_shot` | `id`, `tenant_id`, `sending_identity`, `recipient_company_key`, `channel`, `state`, `message_id`, `created_at`; unique `(tenant_id, sending_identity, recipient_company_key, channel)` |
| `ledger_never_mail` | `id`, `tenant_id`, `sending_identity`, `recipient_key`, `reason`, `evidence`, `created_at`; unique active per key |
| `ledger_consent` | `id`, `tenant_id`, `sending_identity`, `recipient_key`, `scope`, `channel`, `evidence`, `granted_at` |
| `ledger_marks` | `id`, `tenant_id`, `sending_identity`, `recipient_key`, `mark`, `source_list_id`, `created_at`; unique |
| `campaigns` | `id`, `tenant_id`, `list_id`, `policy_id`, `name`, `template_json`, `message_kind`, `created_at` |
| `messages` | `id`, `tenant_id`, `campaign_id`, `contact_id`, `policy_id`, `state`, `subject_enc`, `body_enc`, `scheduled_at`, `lease_expires_at`, `next_available_at`, `dispatched_at`, `sent_at`, `provider_message_id`, `idempotency_key`, `error`, `created_at` |
| `delivery_events` | `id`, `tenant_id`, `message_id`, `status`, `provider_message_id`, `idempotency_key`, `reported_at`, `raw_json` |
| `reply_events` | `id`, `tenant_id`, `message_id`, `from_email_hash`, `intent`, `body_enc`, `headers_json`, `evidence_ref`, `received_at` |
| `audit_log` | `id`, `tenant_id`, `actor_type`, `actor_id`, `action`, `target_type`, `target_id`, `before_json`, `after_json`, `reason`, `request_id`, `ip`, `user_agent`, `created_at`, `prev_hash`, `hash` |
| `settings` | `tenant_id`, `key`, `value_json` (pacing 20/50/100, daily cap, timezone, theme, etc.) |

Append-only tables get DB triggers: `audit_log` no UPDATE/DELETE; `ledger_*` rows no delete (or delete only by explicit retention job not exposed via API).

---

## 15. Environment variables (initial set)

| Variable | Purpose |
|---|---|
| `DATABASE_URL` / `TEST_DATABASE_URL` | Postgres connection (app / tests) |
| `LARCOMBE_MASTER_KEY` | base64 32-byte master key (dev: local file; prod: secret store) |
| `LARCOMBE_BLIND_INDEX_KEY` | HMAC key for email blind indexes |
| `LARCOMBE_SESSION_SECRET` | session token hashing/HMAC secret |
| `LARCOMBE_RP_ID` / `LARCOMBE_ORIGIN` | passkey RP ID and expected origin |
| `ADMIN_ALLOWED_IPS` | portal IP allowlist (comma-separated CIDRs) |
| `TRUSTED_PROXY_IPS` | proxies whose `X-Forwarded-For` is trusted |
| `PER_HOUR_PACE` / `DEFAULT_HOURLY_LIMIT` | default pacing (20/50/100) |
| `DEFAULT_DAILY_CAP` | per-tenant daily cap |
| `UNSUBSCRIBE_TOKEN_TTL` | unsubscribe token lifetime (optional) |
| `SMTP_*` / `IMAP_*` | Sender App only (never control plane) |

---

## 16. Checkpoints log template (`docs/checkpoints-log.md`)

```markdown
# Larcombe checkpoints

## G0 — <date> — commit <hash>
- [ ] clean install; [ ] pytest -m gate_g0 (N passed); [ ] CI green; [ ] version prints
Manual: <...>
Notes: <...>

## G1 — ...
...
```

**Rule:** a gate is not done until this file has an entry with its tests, results and date. An entry with an unchecked item is not a passed gate.
