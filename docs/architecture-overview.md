# Larcombe architecture overview

This document describes how Larcombe's components fit together, where trust
boundaries lie, and how data moves through the system. It is an orientation
for contributors and operators; the binding details live in the
[architecture decisions](adr/) and the implementation. For day-to-day use see
the [tenant guide](tenant-guide.md); for operations see the
[runbook](runbook.md) and [deployment notes](deployment-notes.md).

## 1. Purpose and shape

Larcombe is a self-hosted, multi-tenant, compliance-first email campaign
control plane plus a tenant-side Sender App. A **tenant** is a sending legal
entity with its own people, contacts, lists, policies, sending domains,
ledgers and audit trail.

The control plane does **not** send mail, run an SMTP server, host mailboxes or
hold real provider credentials. It stores and evaluates what may be sent,
records who approved it and what happened, and queues approved messages for a
tenant-run Sender App. The Sender App pulls work outbound over HTTPS, sends
through the tenant's own SMTP provider, reports delivery, polls the tenant's
IMAP inbox for replies, and reports those too. No inbound listener is exposed
on the Sender App and no database is shared with it.

Compliance is modular. The core knows no country law. A policy pins a
compliance module id and version; the module declares the core capabilities it
needs, its policy schema, jurisdictions and official sources, and returns
decisions, guard results, effects and explanations. The engine applies those
against generic ledgers and records the reasoning. The first-party modules are
`can-spam` (US, default) and `popia` (ZA, strict opt-in); third-party modules
are ordinary Python packages.

The system is deterministic software: there is no model call on the sending,
reply-classification or unsubscribe paths. Reply intent uses curated
multilingual lexicons and fails closed to `unknown`.

## 2. Component map

| Component | Where | Responsibility |
|---|---|---|
| Control-plane web app | `packages/core` (`larcombe_core.app:create_app`, `web/`) | FastAPI application and server-rendered Jinja portal: authentication, tenant/role handling, lists, contacts, policies, campaigns, approval, replies, follow-ups, settings, DNS diagnostics, audit views, public unsubscribe routes and worker API |
| Core services and domain model | `packages/core/src/larcombe_core/` (services, db, compliance, g5, g6, recipients, crypto, keys) | Tenant-scoped repositories, message/campaign state, compliance engine and loader, ledgers, reply matching/persistence, follow-up creation, unsubscribe token handling, DNS checks, encryption and audit-chain support |
| Compliance modules | `packages/compliance-can-spam`, `packages/compliance-popia`, and installed third-party packages | Pure-policy implementations discovered through the `larcombe.compliance` entry-point group; declare capabilities/sources/policy schema and implement guard, assess, event and explanation behaviour without database access |
| Shared contract types | `packages/contracts` (`larcombe_contracts`) | DTOs and protocols shared by the engine, modules and conformance harness |
| PostgreSQL 16 | `migrations/versions/0001_g1_baseline.py` … `migrations/versions/0006_g7_encryption.py` | System of record: tenancy, identity, lists/contacts, policies, campaigns/messages, ledgers, replies, unsubscribe capabilities, worker tokens/allowlists, audit rows and chain heads, per-tenant wrapped DEKs, rate-limit buckets |
| Dispatcher | `larcombe dispatch --once` / `larcombe-dispatch.timer` | Pre-flight guard/assess re-runs and lease-expiry reaping; no sending, no approval |
| Worker API | `/api/v1/*` in the control-plane app | Tenant Sender App surface: outbox lease, delivery reports, reply intake, whoami; bearer token, scope, IP allowlist and rate-limit gated |
| Tenant Sender App | `packages/sender-app` (`larcombe-sender`) | Tenant-side loop: fetch lease, SMTP send, report delivery, IMAP reply polling/reporting, local journal and `doctor`; holds provider and mailbox credentials locally |
| Public unsubscribe | `web/templates/public/**`, `/u/<token>` routes in the app | Anonymous capability page: confirmation on GET, permanent opt-out on POST, token-scoped self-contained theme CSS, no JavaScript and no `/static/` or third-party assets |
| Operator tooling | `larcombe` CLI, `scripts/backup.sh`, `scripts/restore.sh`, `deploy/` | Bootstrap, module/policy inspection, DNS check, dispatch, audit verify/export/anchor, DEK init/rotate, doctor checks, encrypted backup/restore, systemd/nginx templates |
| Web assets | `web/static/css/style.css`, `web/static/js/auth.js`, optional deployment custom stylesheet | Portal default theme and the small shared auth/step-up script; the public page does not load these |

## 3. Request and worker flows

### 3.1 Portal request

1. nginx terminates TLS and exposes the portal only to configured admin
   networks. It also applies scheme/host/body limits and security headers.
2. The app resolves the client IP through trusted proxies, applies the portal
   IP allowlist (the public `/u/` paths, worker API, static and health paths are
   handled by their own boundary rules), and attaches security headers.
3. Session cookies identify a user and tenant binding. Mutating requests
   require a valid CSRF token and same-origin checks. Sensitive actions
   (policy create/change/disable, list/contact delete, campaign activation and
   approval, worker/settings changes, follow-up edits, DNS/unsubscribe/
   follow-up-template settings) require a recent step-up (TOTP, passkey or
   recovery code) for an owner/operator; viewers are read-only.
4. Routes use tenant-scoped repositories. The repository binds the tenant for
   the transaction; PostgreSQL row-level security is forced and the runtime
   role cannot bypass it. A resource from another tenant resolves as not
   found, never as a cross-tenant read.
5. Templates autoescape by default. There is no `|safe` on tenant content and
   no inline script or style. The shared `web/static/js/auth.js` only handles passkey/TOTP
   and step-up interactions; the rest of the portal is plain forms.

### 3.2 Policy, campaign and approval

A policy pins a module id and version and validated configuration (for example
legal name, postal address and opt-out line for CAN-SPAM or POPIA). Creating a
list under a policy applies the module's sticky marks to members where
declared. Changing policy is upgrade-only where a stricter or sticky policy
applies.

Creating a campaign validates the plain-text template against the module's
allowed merge variables, the policy's pinned module and the message kind.
Activation materialises a draft message per list member through the generic
one-shot path; POPIA consent requests create the company-scoped one-shot claim
at that point. Sending is never automatic.

Operator approval (single or bounded batch) moves a message only if the
compliance engine's content guard and assessment both allow it now. The engine
records its decision, explanation and cited source ids; a refusal leaves the
message held or pending review with the reason shown in the portal. Approval
re-runs the guard and assessment, so a stale earlier decision cannot authorise
a send.

### 3.3 Dispatcher and outbox lease

`larcombe dispatch --once` (run by the timer) performs boundedly:

- reaps expired leases to `possibly_sent` — an unreported lease is ambiguous
  and is never retried automatically;
- computes the send gate for approved work: compliance guard/assessment,
  DNS warn/hold, permanent never-mail and send-hold checks, one-outstanding
  lease and tenant pacing/daily-cap rules;
- releases or holds messages as the gate requires.

The Sender App calls `GET /api/v1/outbox/next`. The outbox lease is a single
atomic claim protected by a per-tenant lock and state predicates, so two
fetchers cannot lease the same message. The lease carries a TTL and an
idempotency key; pacing is tenant-configurable within allowed presets
(20/50/100 per hour), with one outstanding lease and a daily cap in the
tenant's timezone.

The Sender sends the leased message via SMTP, captures the provider's
message id, and POSTs the outcome to `/api/v1/delivery`. Idempotent replay is
accepted. Definitive pre-acceptance failures may be retried only under the
bounded retry policy and only with persisted definitive evidence; ambiguous
outcomes (`possibly_sent`) stop and appear in the read-only review queue for
an operator. A late `sent` report can confirm an ambiguous message.

### 3.4 Replies, follow-ups and opt-out

The Sender App polls the tenant IMAP mailbox read-only (EXAMINE/BODY.PEEK, no
EXPUNGE), skips its own outbound mail, keeps a local 0600 UID cursor and
reports messages to `POST /api/v1/replies` with a scope-limited worker token.
The worker API applies body/size caps and a strict payload/header allowlist,
then matches a reply to a sent message using the opaque `X-Msg-Ref` (or the
explicit message reference), `In-Reply-To`/`References` against provider
message ids, and finally exact-email contact plus normalised subject within a
bounded recent window. A reply that matches nothing is **quarantined**: it is
recorded as encrypted evidence with no consent, suppression or state change.

Deterministic classification runs in this order: transport auto-reply headers,
explicit opt-out in the sender-authored text, out-of-office content, negative
content, positive/information question, then unknown. Quoted history,
signatures and configured footers are stripped first; truncated or oversized
content fails closed to unknown. The reply is stored encrypted, then the
engine handles the `replied` event and records effects through the generic
ledgers:

- positive, recipient-matched reply on a POPIA consent request may lift the
  liftable send hold and record exact-email consent;
- negative or opt-out intent writes permanent never-mail (`negative_reply` or
  `opt_out`);
- auto-replies, unknown intent and unmatched replies never create consent or
  a follow-up, and nothing auto-replies to a reply.

A follow-up draft is created only from a positive, recipient-matched reply
when all conditions hold: the engine recorded consent, the exact replying
email is an existing contact, the source list still binds the policy, the
policy is enabled and the module is available. There is no automatic contact
or list creation. At most one follow-up campaign and one draft exist per reply
event. The draft starts as `draft` (never sent), carries its source reply,
message, campaign and consent evidence, and is flagged for review when the
neutral placeholder template was used. An operator edits and explicitly
approves it through the same G5 approval path; editing re-renders and
re-guards but never approves.

The unsubscribe footer link is an additive, versioned module declaration:
CAN-SPAM sequence/follow-up/reply messages require it (with wording), POPIA
consent requests forbid it, and POPIA follow-up/reply messages allow it. The
`{{unsubscribe_url}}` variable is body-only. Tokens are opaque `v1.` plus 256
random bits, stored only as a SHA-256 hash with recipient keys and no FK
dependencies; CAN-SPAM tokens do not expire, POPIA tokens follow the tenant
expiry setting with reply-based opt-out as the fallback.

### 3.5 Public unsubscribe

`GET /u/<token>` is a public capability route: no session, no CSRF cookie and
no JavaScript. A hashed-IP public rate limit is applied before token lookup.
The page shows only the tenant's configured display name, a masked recipient
address (or "your email address"), a short explanation and a single POST
button. The response is `no-store`, `no-referrer`, `noindex`, framed-denied,
`nosniff`, with a public CSP that disallows scripts; the page's only
stylesheet is the same-origin token theme route `/u/<token>/theme.css`, which
also serves default base styles for invalid/expired tokens without tenant
data. No `/static/` request is made.

`POST /u/<token>` is the capability itself; no CSRF cookie is required because
the opaque token is unguessable and single-purpose and GET never mutates. The
POST validates the record, writes permanent never-mail rows for the exact
email (and company scope where the recipient key is corporate) through the
opaque-key ledger path — independent of message/contact/policy/module
survival — sets the token's applied timestamp, and, when the linked message
and contact still match, also feeds the engine `opt_out` event. It is
idempotent under concurrency; a repeated POST returns the same success page
with an "already unsubscribed" note and no duplicate ledger rows. Suspended or
terminated tenants still accept an opt-out. Invalid, expired, revoked and
rate-limited requests get a generic error with no tenant data and no token
echo.

### 3.6 DNS diagnostics

`GET /settings/dns` and `larcombe dns check --domain … --selector …` run
read-only SPF, DKIM and DMARC lookups through a shared checker with an
in-process TTL cache and no DNS table. Results use "record found", "record not
found", "warning" or a resolver error, never a "compliant" verdict. The tenant
setting `dns.mode` is `warn` (diagnostics only) or `hold` (approval, pre-flight
and lease block while a blocking DNS problem exists). Check output is
diagnostic; it is not a compliance certificate.

## 4. Trust boundaries

| Boundary | Who / what crosses it | Controls |
|---|---|---|
| Public internet → `/u/` | Anonymous recipient with a capability token | Opaque token hash lookup; hashed-IP rate limit before lookup; GET no mutation; POST idempotent; masked data only; no session, script or third-party asset; strict CSP/no-referrer/no-store; nginx exposes only `/u/` publicly with method and body limits |
| Admin/worker networks → portal, static, health | Operators and tenant users; static assets and health checks | nginx allowlists plus in-app IP allowlist with trusted-proxy handling; passkey/TOTP session auth; CSRF/origin on mutations; step-up on sensitive actions; roles; static and health remain admin/loopback-only |
| Sender App → worker API `/api/v1/*` | Tenant-run sender with a bearer token | Per-tenant worker token hashed at rest, scopes, revocation, tenant IP allowlist, per-token rate limit, body caps, strict payload validation, idempotency, no-store responses; network allowlist at nginx too |
| Sender App host → tenant SMTP/IMAP | Tenant-controlled process and credentials | Provider/mailbox credentials live only in the tenant's environment/config (0600); control plane never receives them; outbound HTTPS only; no inbound listener; no database access |
| App runtime → PostgreSQL | `larcombe_app` runtime role | Non-owner, `NOSUPERUSER`, `NOBYPASSRLS`; row-level security forced; tenant binding per transaction; append-only/guard triggers; least-privilege grants; runtime role checked at startup |
| Operator/audit → audit chain and keys | `larcombe_audit` and admin tools | Dedicated roles; `larcombe audit init/verify` need the audit key ring and an appropriately privileged URL; audit export/anchor are keyless; keys in 0600 env/files outside the database, repository and web root; global audit rows are invisible to tenant sessions |
| Backup/restore → database and backups | `larcombe-backup` role and scripts | Separate no-login/no-sudo OS account; `CREATEDB BYPASSRLS` + read-all for dumps; GPG-encrypted archives; private key/passphrase outside daily job; dedicated restore work directory; fresh restore DB only; checksum/anchor verification |
| Core → compliance module | In-process Python module code | Modules are vetted like dependencies and are **not sandboxed** in this release; they receive contexts/DTOs and return decisions/effects, never a database handle or network access by contract; loader validates metadata/capabilities and fails closed; capability/effect vocabulary is frozen by ADR 0006 |

## 5. Data model and lifecycle

The schema is one PostgreSQL database with shared tables and forced row-level
security rather than per-tenant schemas. The main groups, in migration order:

- **G1 baseline** (`0001_g1_baseline`): tenants, users, memberships,
  contacts, lists and memberships, compliance policies/events, campaigns,
  messages, delivery/reply events, the generic ledgers (`ledger_one_shot`,
  `ledger_never_mail`, `ledger_consent`, `ledger_send_hold`, `ledger_marks`),
  company aliases, settings and audit log.
- **G2 auth** (`0002_g2_auth`): invites, sessions, passkey credentials, TOTP
  secrets, recovery codes, login attempts and auth challenges.
- **G5** (`0003_g5`): worker tokens and IP allowlist; message approval,
  attempt/lease/retry columns and provider message ids.
- **G6** (`0004_g6`): reply evidence columns/one-way processing, opaque
  unsubscribe tokens, campaign/message origin and follow-up links/draft
  templates, public rate limits, reply idempotency uniqueness.
- **G7 audit** (`0005_g7_audit_chain`): audit hash-key version, per-chain
  heads/metadata, initialisation state and the SECURITY DEFINER guard
  trigger.
- **G7 encryption** (`migrations/versions/0006_g7_encryption.py`): `tenant_data_keys` (wrapped per-
  tenant DEKs, active/retired), guards and grants.

Contact and message fields, and new `reply_events` rows since G7, are
encrypted with per-tenant DEKs (AES-256-GCM envelope `LC2`) wrapped under the
master key; blind-index lookup uses a separate HMAC key. Legacy pre-G7 reply
rows and platform identity fields (users and TOTP) remain under the master key
for backward compatibility. Reply events are append-only and deliberately not
re-encrypted by DEK rotation: each immutable row keeps the creation key
(tenant DEK version or legacy master key) that encrypted it. The master,
blind-index, audit and backup keys are independent secrets held outside the
database and its backups.

Ledger semantics:

- `ledger_one_shot` — one live approach per tenant/sending identity/recipient
  company/channel; claimed atomically before a POPIA consent request is sent,
  consumed on send/definitive exhaustion, never resurrected by a retry.
- `ledger_never_mail` — permanent suppression by exact email and/or company
  scope (`opt_out`, `negative_reply`, `hard_bounce`, `complaint`); never lifted
  by a later reply.
- `ledger_consent` — append-only consent records with scope, channel,
  evidence and date.
- `ledger_send_hold` — a liftable post-send hold (POPIA "never mail" after a
  consent request) that only a positive reply with evidence can lift.
- `ledger_marks` — sticky marks (POPIA marks) that follow the contact and
  cannot be cleared by moving or deleting lists; deletion of lists/contacts
  never removes ledgers, audit or marks.

Reply evidence is append-only and encrypted; audit rows are append-only and
hash-chained per tenant and globally. Audit and compliance snapshots carry
ids, hashes and reason codes rather than message bodies or full addresses.
Settings are tenant-scoped (pacing, unsubscribe branding/expiry, DNS, follow-
up template); the audit chain heads/meta and public rate-limit buckets are
global. Backups are encrypted dumps of the whole database plus an audit anchor;
restore is to a fresh database with ledger and audit verification.

## 6. Design decisions

| ADR | Decision |
|---|---|
| [0001](adr/0001-compliance-entry-point-namespace.md) | Canonical module entry-point group `larcombe.compliance`; first-party ids `can-spam` and `popia` |
| [0002](adr/0002-theme-stylesheets.md) | System default stylesheet plus a deployment-level optional custom stylesheet loaded last; token hooks and stable selectors |
| [0003](adr/0003-schema-tenancy-and-ledgers.md) | Shared schema, forced RLS, tenant-bound repositories/sessions, composite tenant FKs, legal-entity ledger keys, append-only history and one-shot claim semantics |
| [0004](adr/0004-authentication-and-portal.md) | Passkey-primary auth with TOTP/recovery fallback, sessions, CSRF/origin, step-up, IP allowlists, invite/bootstrap rules and portal security headers |
| [0005](adr/0005-lists-contacts-policies-import.md) | Lists, contacts, CSV import bounds/dedupe, policy pinning and upgrade-only changes, sticky marks and deletion semantics |
| [0006](adr/0006-compliance-contract-and-engine.md) | Versioned compliance contract, loader/capability negotiation, engine precedence, ledgers, events/effects, source-cited explanations and conformance harness |
| [0007](adr/0007-campaigns-dispatch-sender-app.md) | Templates/merge/footer rules, explicit approval, dispatcher/pre-flight/reaper, atomic outbox lease, pacing, worker API/tokens and the tenant Sender App |
| [0008](adr/0008-replies-unsubscribe-dns.md) | Reply intake/matching/classification, quarantine, POPIA follow-up drafts, opaque unsubscribe tokens and public page, DNS diagnostics |
| [0009](adr/0009-audit-encryption-deploy-backups.md) | Audit hash chain/verification/export/anchors, per-tenant DEKs and rotation, least-privilege deployment hardening, no-sudo backup/restore roles, doctor checks |

## 7. Operating model and further reading

- **Local development and tests**: [README](../README.md),
  [CONTRIBUTING](../CONTRIBUTING.md), [coding conventions](CODING-CONVENTIONS.md).
- **Tenant use**: [tenant guide](tenant-guide.md); **API and worker
  integration**: [API reference](api-reference.md); **module authorship**:
  [module author guide](module-author-guide.md).
- **Deployment and operations**: [runbook](runbook.md),
  [deployment notes](deployment-notes.md), [deploy assets](../deploy/README.md).
- **Compliance posture**: [compliance sources](compliance-sources.md),
  [POPIA control-plane requirements](popia-tenant-control-plane.md),
  [POPIA reply lifecycle](popia-reply-lifecycle.md) and the legal drafts
  ([terms](legal/terms-draft.md), [acceptable use](legal/aup-draft.md)) — drafts
  for counsel, not legal advice.
- **Release scope and deferrals**: [CHANGELOG](../CHANGELOG.md),
  [backlog](backlog.md) and the [checkpoints log](checkpoints-log.md).

Larcombe is not legal advice; legal review is required before commercial use.
See the [README](../README.md#not-legal-advice-and-known-caveats) for the
current caveats.
