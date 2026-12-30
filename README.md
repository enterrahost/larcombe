# Larcombe

Larcombe is a self-hosted, multi-tenant, **compliance-first email campaign
control plane** with a small tenant-side **Sender App**. It holds lists,
contacts, compliance policies, campaigns, message state, durable consent and
suppression ledgers, and an append-only audit trail, and it enforces a send
gate before any message can leave.

The control plane never sends mail and does not need real mail-provider
credentials. A tenant runs the Sender App on their own machine: it pulls
approved, compliance-checked work over outbound HTTPS with a scoped worker
token and an allowlisted IP, hands it to the tenant's own SMTP provider, and
polls the tenant's IMAP inbox for replies. Sending identity, provider
credentials and mailbox access stay on the tenant side.

Larcombe is deterministic software, not a legal service. Compliance rules are
implemented as versioned, source-citing Python modules; they are product
requirements and heuristics, not a certification and not legal advice.

## Status

**Internal release `v0.1.0-internal` — not a public or commercial release.**

Gates G0–G8 are complete for this internal release: repository/CI tooling; schema, tenancy and
encryption; passkey/TOTP authentication and the portal; lists, contacts, CSV
import and policies; the compliance engine with first-party CAN-SPAM and POPIA
modules; campaigns, operator approval, dispatcher, worker API and Sender App;
reply intake, follow-up drafts, public unsubscribe and DNS diagnostics; and
the audit hash chain, per-tenant data-encryption keys, deployment hardening
and encrypted backups with restore drills; and G8 — CI matrix/coverage and
scans, documentation, legal drafts, the two-tenant acceptance run and the
internal release checks. `v0.1.0-internal` is an internal release, not a
public or commercial release and not legal advice.

See the [implementation plan](docs/IMPLEMENTATION-PLAN.md) for the gate
sequence and the [checkpoints log](docs/checkpoints-log.md) for sign-off
evidence and accepted follow-ups. The
[CHANGELOG](CHANGELOG.md) summarises the internal release; the
[backlog](docs/backlog.md) lists work intentionally left out of v0.1.

This release is for internal evaluation and staging. Legal drafts are drafts
for South African counsel review and must not be relied on for commercial use
until reviewed; see [not legal advice](#not-legal-advice-and-known-caveats).

## What it does

- **Tenancy, authentication and roles** — a tenant is a sending legal entity;
  passkey (WebAuthn) primary login with TOTP fallback, single-use recovery
  codes, short-lived sessions, step-up confirmation for sensitive actions,
  owner/operator/viewer roles, and portal and worker IP allowlists.
- **Lists, contacts and policies** — CSV import with bounded size/row limits,
  encrypted contact fields with blind-index lookup, and per-tenant policies
  that pin a compliance module and version.
- **Compliance engine** — a versioned module contract with capabilities,
  deterministic content guards, send assessment, source-cited explanations and
  event effects. The first-party modules are `can-spam` (default) and `popia`
  (strict opt-in). Third-party modules are ordinary Python packages discovered
  through the `larcombe.compliance` entry-point group.
- **Campaigns and approval** — plain-text templates with merge variables, a
  rendered preview per contact, and explicit owner/operator approval (never
  autopilot) with step-up and CSRF protection.
- **Dispatch and delivery** — a dispatcher runs pre-flight checks and replays,
  reaps expired leases, and applies tenant pacing, daily caps and
  one-outstanding-lease rules. A single atomic outbox lease hands work to the
  Sender App. Ambiguous sends become `possibly_sent`, are shown in the
  read-only review queue and are never retried automatically.
- **Replies and follow-ups** — the Sender App reports replies to the worker
  API; deterministic intent classification, matching and quarantine decide
  what is safe to record. POPIA follow-up drafts from positive replies are
  never auto-created without the required contact/list evidence, never
  auto-sent, and require operator review and approval.
- **Unsubscribe** — reply-based opt-out and opaque, server-recorded link
  tokens. The public confirmation page is served only under `/u/<token>`,
  works without JavaScript, changes nothing on GET, and on POST writes
  permanent suppression. It is self-contained under `/u/`: all styling comes
  from the same-origin token theme stylesheet, with no `/static/` or
  third-party requests.
- **DNS diagnostics** — read-only SPF, DKIM and DMARC checks with warnings and
  an optional tenant `warn`/`hold` setting. Diagnostics are not a compliance
  certificate.
- **Audit, encryption and recovery** — append-only tenant and global audit
  chains with HMAC verification, export and external anchors; per-tenant
  data-encryption keys (wrapped by the master key, with rotation) for mutable
  contact and message fields; immutable reply evidence retained under its
  creation key; and encrypted backups with a tested restore path.

## Architecture at a glance

```
 Tenant browser ──HTTPS──▶ nginx ──▶ control plane (FastAPI + Jinja portal)
                                       │  auth, lists, contacts, policies,
                                       │  campaigns, approval, replies,
                                       │  settings, audit
                                       ├─ compliance engine + modules
                                       ├─ dispatcher (pre-flight, pacing, leases)
                                       ├─ worker API /api/v1/*
                                       └─ PostgreSQL 16 (RLS, ledgers, audit, DEKs)
 Tenant Sender App ──outbound HTTPS──▶ worker API (scoped token + IP allowlist)
        │
        ├──▶ tenant SMTP provider (sends approved messages)
        └──▶ tenant IMAP mailbox (polls replies, reports them)

 Public, unauthenticated: /u/<token> confirmation page and its theme CSS only.
```

Full component, flow, trust-boundary and data-lifecycle detail is in
[docs/architecture-overview.md](docs/architecture-overview.md). The design
decisions are recorded in [ADRs 0001–0009](docs/adr/).

## Safety and compliance properties

- **No send without explicit approval.** A message reaches the outbox only
  after an owner/operator approval that passes the content guard and
  assessment. Viewer accounts are read-only.
- **Fail closed.** Module load/validation failures, missing consent, a
  permanent never-mail row, an active send hold, a whole-company one-shot
  conflict, a guard failure or a DNS hold block sends; ambiguous delivery is
  not retried.
- **Tenant isolation by construction.** Tenant-scoped repositories filter
  every read/write and PostgreSQL row-level security is forced; the runtime
  role cannot bypass RLS. Cross-tenant access is tested at the API, repository
  and direct-SQL levels.
- **Permanent suppression is separate from a liftable hold.** POPIA "never
  mail" from a consent request is a liftable `ledger_send_hold`; a late
  positive reply with the right evidence can lift it. Permanent never-mail
  (opt-out, negative reply, bounce, complaint) is never overridden.
- **Append-only evidence.** Audit rows and reply evidence cannot be updated or
  deleted through the application; audit hashes chain per tenant and globally,
  and verification detects changed, deleted, inserted or truncated rows
  (with an external anchor).
- **Encryption at rest.** Contact and message fields use per-tenant DEKs in an
  envelope format; reply evidence is immutable and retains its creation key.
  Keys live outside the repository and database.
- **Least privilege on the wire.** Worker tokens are hashed at rest, scoped,
  revocable, rate-limited and restricted to tenant IP allowlists; the portal
  and worker API are admin/worker-network only. The only public application
  surface is `/u/`.
- **Public page privacy.** `/u/<token>` shows only the tenant display name,
  a masked recipient address and the confirmation copy. Tokens are opaque and
  stored hash-only; GET never mutates; no session, no script, no third-party
  asset, no `/static/` dependency.

## Quick start (local development)

Prerequisites: Python 3.12+, [uv](https://docs.astral.sh/uv/), PostgreSQL 16
running locally, and (for browser tests) Chromium installed through Playwright.
The walkthrough below uses loopback addresses and a disposable `*_test`
database. For a hardened deployment see the
[operator runbook](docs/runbook.md) and
[deployment notes](docs/deployment-notes.md) instead.

### 1. Install

```sh
uv sync --all-packages --dev --locked
uv run playwright install --with-deps chromium   # browser e2e only
```

### 2. Local database and environment

Create a local database owned by a migrator role, then export loopback
settings. Replace every `CHANGE_ME` placeholder with a local-only password
before running anything; generate fresh random keys for every local session.
`deploy/env.example` documents every variable.

```sh
# As your PostgreSQL administrator, once (example names):
createuser --login --pwprompt larcombe
createdb --owner=larcombe larcombe_test

export LARCOMBE_ORIGIN=http://localhost:8000
export LARCOMBE_RP_ID=localhost
export LARCOMBE_ROOT_PATH=
export ADMIN_ALLOWED_IPS='127.0.0.1/32,::1/128'
export TRUSTED_PROXY_IPS=
export LARCOMBE_DATABASE_URL='postgresql+psycopg://larcombe_app:CHANGE_ME@127.0.0.1:5432/larcombe_test'
export LARCOMBE_ADMIN_DATABASE_URL='postgresql+psycopg://larcombe:CHANGE_ME@127.0.0.1:5432/larcombe_test'
export LARCOMBE_MIGRATION_URL="$LARCOMBE_ADMIN_DATABASE_URL"
export LARCOMBE_SESSION_SECRET="$(openssl rand -base64 48)"
export LARCOMBE_WORKER_TOKEN_SECRET="$(openssl rand -base64 48)"
export LARCOMBE_MASTER_KEY="$(openssl rand -base64 32)"
export LARCOMBE_BLIND_INDEX_KEY="$(openssl rand -base64 32)"
export LARCOMBE_AUDIT_KEY="$(openssl rand -base64 32)"
export LARCOMBE_KEY_ID=dev-key-1
export LARCOMBE_KEY_VERSION=1
export LARCOMBE_APP_ROLE_PASSWORD='CHANGE_ME'
export LARCOMBE_AUDIT_ROLE_PASSWORD='CHANGE_ME'
export LARCOMBE_BACKUP_ROLE_PASSWORD='CHANGE_ME'
```

Migrate as the owner/migrator role, then run the idempotent role and grant
setup as a PostgreSQL administrator (with the three role password variables
above exported). Migrations never create login roles.

```sh
uv run alembic upgrade head
psql -v dbname=larcombe_test -f scripts/setup_app_role.sql
```

### 3. Bootstrap the first owner and run the control plane

`admin bootstrap` creates the tenant, user and membership if absent and prints
a one-time invite URL. Open it in a browser and enrol a passkey and TOTP.

```sh
uv run larcombe admin bootstrap --tenant demo --email owner@demo.example --role owner
uv run uvicorn larcombe_core.app:create_app --factory --host 127.0.0.1 --port 8000
```

Use the portal to create the sending legal entity's policy (CAN-SPAM or
POPIA), a list, contacts and a campaign. This release seeds no policy and
cannot authorise a send without one. Signing in opens the **Dashboard** with
the workflow, a getting-started checklist, delivery and reply totals and DNS
setup health. Every portal page has its own short first-visit walkthrough, and
**Help** in the account bar replays the current page's steps. **Guide** (or
`/guide`) explains every page and key term in plain language.

### 4. Optional test-database helpers

These helpers are for a disposable database whose name ends in `_test`; they
refuse anything else. `scripts/dev_reset.sh` drops and re-migrates the test database
(rerun the role setup afterwards); `scripts/dev_seed.py` creates a demo tenant, user,
list and contact but no policy.

```sh
export TEST_DATABASE_URL="$LARCOMBE_ADMIN_DATABASE_URL"
export TEST_APP_DATABASE_URL="$LARCOMBE_DATABASE_URL"
ALEMBIC="$PWD/.venv/bin/alembic" scripts/dev_reset.sh
# rerun the role setup after the reset, then:
uv run python scripts/dev_seed.py
```

### 5. Send one message through the loopback capture

The Sender App is a separate tenant-side process. Create a worker token and
add your loopback address to the tenant worker allowlist in the portal's
Settings pages, then write a mode-0600 TOML config as shown in the
[tenant guide](docs/tenant-guide.md): control plane
`http://localhost:8000` with `verify_tls = false` for loopback; provider
`127.0.0.1`, port `8025`, `transport = "none"`; `[worker].token_env` naming
the environment variable that holds the raw token. Keep the token and any
provider password in environment variables, never in the TOML file.

```sh
# Terminal 1: capture only; reserved/test addresses only, never real recipients.
uv run python -m aiosmtpd -n -l 127.0.0.1:8025

# Terminal 2: the tenant-side Sender App.
export LARCOMBE_WORKER_TOKEN='<raw worker token shown once at creation>'
uv run larcombe-sender --config <sender-config.toml> doctor
uv run larcombe-sender --config <sender-config.toml> run --once   # or omit --once to poll
```

After approving a CAN-SPAM or POPIA message in the portal, run one dispatcher
pass and one Sender cycle; the Sender fetches the leased message, sends it to
the local capture, reports delivery, and the message moves to `sent`.

```sh
uv run larcombe dispatch --once
```

Never point the loopback capture or tests at real recipients. For the IMAP
reply path and a full TOML example, see the [tenant guide](docs/tenant-guide.md)
and [ADR 0007 §8](docs/adr/0007-campaigns-dispatch-sender-app.md).

### 6. Tests and Make targets

Database tests need `TEST_DATABASE_URL` (owner/migrator on a dedicated
`*_test` database) and `TEST_APP_DATABASE_URL` (the non-owner `larcombe_app`
role on the same database) exported. The test suite depends on a disposable
`*_test` database; never point it at development, staging or production data.

```sh
make lint                         # ruff check .
make test                         # uv run pytest -q
make gate GATE=4                  # uv run pytest -m gate_g4 -q
make acceptance                   # uv run pytest tests/e2e/test_acceptance.py -q
make coverage                     # core coverage report (pytest-cov)
make license                      # offline dependency licence scan
make help
```

`make test` runs the full suite; `gate_g0`…`gate_g8` markers select the
evidence for one gate. Contract tests live in `tests/contract/`, browser flows
in `tests/e2e/`, and the documentation link check in
`tests/unit/test_docs_links.py`. CI configuration is in
`.github/workflows/ci.yml`: lint, secret and licence scans, dependency audit,
a fresh PostgreSQL 16 service, Chromium and the full suite. See the
[checkpoints log](docs/checkpoints-log.md) for the signed gate results and the
current release status.

Do not commit `.env` files, keys, real customer data or provider credentials.
Local secrets belong outside the repository; use reserved .test/.example
addresses in fixtures and captures.

## Documentation

| Document | What it covers |
|---|---|
| [Architecture overview](docs/architecture-overview.md) | Components, request and worker flows, trust boundaries, data lifecycle and ADR map |
| [Tenant guide](docs/tenant-guide.md) | Day-to-day use: tenants, roles, lists, contacts, policies, campaigns, approval, Sender App, replies, unsubscribe, DNS, backup and audit |
| [Module author guide](docs/module-author-guide.md) | Compliance contract, capabilities, sources/citations, conformance harness, packaging and versioning |
| [API reference](docs/api-reference.md) | Worker API endpoints, public `/u/` routes, error codes and CLI commands |
| [Operator runbook](docs/runbook.md) | Hardened deployment, roles, keys, nginx, audit/DEK rotation, backup, restore and incidents |
| [Deployment notes](docs/deployment-notes.md) | Release deployment notes for `v0.1.0-internal`; see also [deploy/README.md](deploy/README.md) |
| [Security policy](SECURITY.md) | Vulnerability disclosure and operational security expectations |
| [Compliance sources](docs/compliance-sources.md) | Official sources, access dates and caveats behind the modules |
| [POPIA control plane requirements](docs/popia-tenant-control-plane.md) | Binding tenancy, audit, encryption and never-mail rules |
| [POPIA reply lifecycle](docs/popia-reply-lifecycle.md) | Liftable hold, permanent never-mail, consent and follow-up lifecycle |
| [Compliance module contract](docs/superpowers/specs/2026-12-29-compliance-module-contract.md) | Versioned contract, capabilities, events and effects |
| [POPIA consent-mode design](docs/superpowers/specs/2026-12-29-south-africa-popia-consent-mode-design.md) | Product rules behind the POPIA module |
| [Architecture decisions](docs/adr/) | ADR 0001 entry-point namespace, 0002 theming, 0003 schema/tenancy/ledgers, 0004 auth, 0005 lists/contacts/policies, 0006 contract/engine, 0007 campaigns/Sender App, 0008 replies/unsubscribe/DNS, 0009 audit/encryption/backups |
| [Coding and commit conventions](docs/CODING-CONVENTIONS.md) | Comments, docstrings, commit messages and review checklist |
| [Contributing](CONTRIBUTING.md) | Setup, Make targets, gates, tests, migrations, module contributions, PRs and security rules |
| [Implementation plan](docs/IMPLEMENTATION-PLAN.md) and [project plan](docs/PROJECT-PLAN.md) | Gate tasks, tests, scope and architecture rationale |
| [Checkpoints log](docs/checkpoints-log.md) | Gate evidence, reviews, staging runs and accepted follow-ups |
| [Changelog](CHANGELOG.md) and [backlog](docs/backlog.md) | What is in `v0.1.0-internal` and what is intentionally deferred |
| [Terms draft](docs/legal/terms-draft.md) and [acceptable-use draft](docs/legal/aup-draft.md) | **Drafts only** for South African counsel review; not legal advice |
| [Licence](LICENSE), [NOTICE](NOTICE), [third-party notices](THIRD-PARTY-NOTICES) | Apache-2.0 terms, attribution and dependency licensing |

## Compliance modules and third-party code

Compliance behaviour is not hard-coded country law. A policy pins a module id
and version; the module declares the core capabilities it requires, its
policy schema, jurisdictions and official sources, and implements content
guarding, assessment, event effects and explanations. The core owns
persistence, transactions, tenancy, ledgers and audit, so a module never
touches the database directly. The loader validates metadata and capabilities
and fails closed when a module is missing, malformed or requires an
unsupported capability.

To add a country module, follow the
[module author guide](docs/module-author-guide.md), use the conformance
harness in `tests/contract/`, declare only official HTTPS sources, and expect
review like any other dependency: modules are executable Python code, are not
sandboxed in this release, and must be installed only from sources the
operator trusts. Callable capabilities, events and effects are frozen in
[ADR 0006](docs/adr/0006-compliance-contract-and-engine.md) and the
[contract specification](docs/superpowers/specs/2026-12-29-compliance-module-contract.md).

## Deployment, security and operations

Larcombe is designed for a single-host control plane behind nginx, with
PostgreSQL on loopback and a separate tenant-run Sender App. Deployment assets
(nginx location templates, systemd units for web, dispatcher and backup,
environment templates) are in [deploy/](deploy/README.md). Only `/u/` is
public; portal, static assets, health and worker API are restricted to
allowlisted networks. Routine, backup, restore, key rotation, audit
verification and incident procedures are in the
[operator runbook](docs/runbook.md). Report vulnerabilities as described in
[SECURITY.md](SECURITY.md) — not in a public issue.

## Not legal advice and known caveats

**Larcombe is not legal advice, and using it does not guarantee compliance
with CAN-SPAM, POPIA or any other law. Legal review is required before
commercial use.** The first-party modules encode product requirements and cite
official sources; they are deterministic engineering controls, not a legal
opinion or certification. Tenants remain responsible for their sends, lists,
consent, sender identity and legal position, and should obtain advice from
qualified counsel. Where a cited source is marked unverified, treat it as
unverified. See [compliance sources](docs/compliance-sources.md).

Known caveats in `v0.1.0-internal`:

- **R4 — prior CAN-SPAM history does not populate the POPIA one-shot ledger.**
  A contact that received earlier CAN-SPAM messages is not treated as having
  had a POPIA consent request for one-shot purposes.
- **R5 — POPIA consent requests are reply-only.** The POPIA module forbids an
  unsubscribe URL in a `consent_request`; opt-out for those messages is
  reply-based. POPIA follow-up/reply messages may carry a link, with the
  reply fallback documented on the public page.
- **R6 — no CAN-SPAM advertisement-label field or enforcement.** The module
  does not provide or enforce a dedicated advertisement-label control; this
  is a known gap that matters before commercial CAN-SPAM use.
- **Deterministic heuristics are conservative.** Reply intent uses curated,
  multilingual phrase lexicons and fails closed to `unknown`; scope
  conformance for a follow-up is an operator/legal judgment, with a UI
  reminder rather than a deterministic "outside consent scope" verdict.
- **Legal drafts are drafts.** [Terms](docs/legal/terms-draft.md) and
  [acceptable-use](docs/legal/aup-draft.md) are marked for South African
  counsel review and are not for commercial use until reviewed. Operator
  agreements, data-processing wording, fees and jurisdiction placeholders
  still need counsel.
- **Release scope.** Audit export is in memory; an external anchor is needed
  to detect a database administrator rewriting rows and heads together;
  master-key rewrap and blind-index rotation are not in this release;
  `reply_events` are immutable and deliberately not re-encrypted by DEK
  rotation; operator one-off `reply`-kind creation from an inbound reply is
  documented but not implemented; there is no MCP server, hosted service,
  billing, or third-party provider adapter in v0.1. The
  [backlog](docs/backlog.md) lists the deferred work, and the
  [checkpoints log](docs/checkpoints-log.md) records accepted follow-ups.

## Prior art, licence and attribution

Larcombe is licensed under the **Apache License, Version 2.0**. See
[LICENSE](LICENSE), [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES). Copyright 2026 Enterrahost.

The design of Larcombe was informed by
[SellBird](https://github.com/ethanplusai/sellbird), an open-source outreach
platform released under AGPL-3.0-only, as a **design reference** for the
problems it solves — the send gate, the consent/ledger model and compliance
thinking. **No SellBird code is copied, vendored or distributed in this
repository or in any Larcombe package, and SellBird is not a runtime or build
dependency.** Larcombe is not a fork of SellBird and does not use its name,
logo, README or prompt text; its code, documentation and structure are
independent. Third-party libraries remain under their own licences; see
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES) and the release licence scan
(`deploy/license-scan.py`) for the inventory.

## Contributing

Contributions are welcome under the Apache-2.0 terms. Read
[CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/CODING-CONVENTIONS.md](docs/CODING-CONVENTIONS.md) before your first
change: they cover setup, Make targets, gates, tests, migrations, module
contributions, commit messages, the public-safe/secret rules and the legal
"not advice" boundary. Do not open a public issue for a security problem;
follow [SECURITY.md](SECURITY.md).
