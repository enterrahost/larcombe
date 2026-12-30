# Larcombe tenant guide

Release: `v0.1.0-internal` (package version `0.1.0`). This guide is for the
people who use a Larcombe workspace to prepare, approve and review permitted
email outreach. It is accurate to the code in this repository at that release;
where a detail is operator-specific, this guide says so and points to the
[operator runbook](runbook.md).

Larcombe is a control plane and compliance guardrail, not a law firm and not a
certification service. It does not send mail by itself and it does not decide
that a list is lawful. The tenant is the sender of record and remains
responsible for its data, consents, content and legal basis. See
[POPIA control plane requirements](popia-tenant-control-plane.md),
[POPIA reply lifecycle](popia-reply-lifecycle.md) and the
[compliance sources](compliance-sources.md). Nothing in this guide is legal
advice; obtain local counsel review before commercial use.

## 1. Roles, sign-in and sessions

A tenant is one sending legal entity with its own users, contacts, lists,
policies, campaigns, reply evidence, ledgers, keys and audit history. Data is
isolated between tenants.

| Role | Typical abilities |
|---|---|
| `owner` | Full workspace management, including sensitive settings and worker-token management |
| `operator` | Day-to-day management: lists, contacts, policies, campaigns, approval, replies, follow-ups, worker tokens and settings |
| `viewer` | Read-only access to workspace pages; cannot perform management actions |

Roles are enforced by the application (and sensitive actions require a recent
step-up confirmation). The portal has no passwords. Users sign in with a
passkey and/or a TOTP authenticator code; one-time recovery codes are shown
once and stored offline. Sessions can be reviewed and revoked from the account
sessions page. A session that has been idle or reached its absolute lifetime
must sign in again.

### First-time setup (operator/admin)

An operator with a privileged database URL creates the tenant, user and
membership and issues a one-time invite URL:

```sh
larcombe admin bootstrap --tenant acme --email owner@acme.example \
  --role owner --display-name "Acme Owner"
```

`--role` accepts `owner`, `operator` or `viewer` (default `owner`). Bootstrap
requires a privileged `LARCOMBE_ADMIN_DATABASE_URL`; it refuses the runtime
`larcombe_app` role. The command prints the invite URL once and stores only a
hash of its token. Treat that URL as a one-time secret and deliver it only to
the invitee. Invite lifetime is controlled by the operator
(`LARCOMBE_INVITE_TTL_HOURS`, default 24 hours).

The invitee opens the URL in a current browser, creates a passkey, confirms
TOTP enrolment, and saves the recovery codes offline. If the user already has
a confirmed passkey or TOTP, bootstrap refuses to issue another invite (the
user should sign in and manage factors with step-up, or the operator should use
a different address/account).

### Signing in

The login page accepts a passkey, a 6-digit authenticator code, or a recovery
code. Recovery codes work once. Sensitive operations (for example worker-token
changes, policy or guardrail changes, and other management actions) may ask
for a fresh passkey/authenticator/recovery step-up; you stay signed in.

### Browser and network access

The portal, uploads, API and health endpoint are admin-only at both nginx and
the application. Only `/u/<token>` (the public unsubscribe capability) is
public. If a page is refused with `403`, your source address is not on the
operator's admin allowlist or your session is not allowed to perform that
action. Ask the operator to add the correct admin CIDR; do not try to bypass
the allowlist.

## 2. Recommended first run

1. Operator provisions the tenant and first owner (above).
2. Owner signs in and opens **Settings → Workers**: create a worker token for
   the Sender App, copy the raw token shown once, and add the Sender App's
   egress IP/CIDR to the tenant worker allowlist. Keep the token and provider
   passwords in environment variables on the Sender host, never in a config
   file or ticket.
3. Operator/owner confirms tenant identity, sending domains, sending limits
   and backup/restore configuration (operator settings; see §11).
4. Create a **Policy** (CAN-SPAM or POPIA), then a **List** bound to that
   policy, then import or add contacts.
5. Create a **Campaign** from that list, preview the rendered message, activate
   and approve its messages.
6. Run the dispatcher and the Sender App (for example
   `larcombe dispatch --once`, then `larcombe-sender --config <file> run --once`)
   and confirm the message state and delivery evidence.
7. Watch **Replies**, **Quarantine**, **Review** and **Follow-ups**; run
   `larcombe audit verify` periodically as described in §10.

### Dashboard and first-time guide

Signing in opens the **Dashboard** at `/`. Every role can view it read-only.
It shows what needs attention, the five-step workflow, a getting-started
checklist until the first send, and live tenant totals. The first dashboard
visit opens a short guided tour. Every authenticated portal page (menu
sections and their detail/form pages) has its own short walkthrough: the first
visit to a page opens it automatically, and **Help** in the account bar replays
that page's steps at any time. Completion is remembered per page in browser
storage. **Guide** in the account bar (also `/guide`) explains every page and
key term in plain language. The tour and checklist use browser storage only and
do not change tenant data. Sign-in, invite and public unsubscribe pages do not
run portal tours.

Dashboard totals are read from the tenant's existing records:

- **Lists / Active contacts** — list count and memberships; active contacts are
  contacts not matched by a current permanent never-mail rule (exact email or
  company-scoped key in the contact's alias class). Liftable POPIA send holds
  are not counted as do-not-mail.
- **Do not mail** — distinct recipient keys (addresses and companies) in the
  permanent suppression ledger, with counts by row and reason. **Unsubscribes**
  counts distinct email-scoped `opt_out` suppressions.
- **Active campaigns / Sending pace** — campaign status counts and the current
  guardrail pace (`per hour`, daily cap, tenant timezone).
- **Delivery rate (last 30 days)** — messages in `sent`/`replied` over that
  window divided by those plus messages in `failed`; shown as `—` when there
  are no outcomes.
- **Failed deliveries** — currently `failed` messages, grouped from the latest
  delivery report (`recipient_rejected`, `sender_rejected`, `data_rejected`,
  `temporary`, `connection_auth`, `other`). This release has no separate
  asynchronous DSN or mailbox-provider bounce webhook: the card reflects
  recorded delivery reports and the suppression ledger, not post-send inbox
  bounce classification. A `hard_bounce` suppression appears only if it was
  recorded in the ledger.
- **Positive replies** — inbound replies classified `positive` (with the count
  received in the last 30 days).
- **DNS health** — a 0–100 setup-health heuristic per SPF/DKIM/DMARC record
  from the same read-only diagnostics as **Settings → DNS**. It is not inbox
  placement and does not guarantee deliverability. If DNS is not configured,
  or the lookup fails, the card links to the diagnostics page instead.

## 3. Lists and contacts

### Lists

**Lists** are named groups of contacts with one compliance policy. A list must
have a policy before a campaign can use it. A list's policy can be changed
only in the stricter/upgrade direction; downgrading a policy (for example a
POPIA list to CAN-SPAM) is refused. Deleting a list removes its memberships
but does not delete audit rows, ledgers, suppression history or POPIA sticky
marks.

### Contacts

**Contacts** hold an email address plus optional first name, last name,
company and country. Email addresses are trimmed and lowercased and must be a
single valid-looking address (`local@domain`, at most 254 characters). Other
fields are limited to 200 characters; `country` is stored uppercased. Imported
or manual contacts are encrypted at rest (email/name/company columns) and are
scoped to the tenant.

Deleting a contact does not erase the audit trail, never-mail/one-shot/consent
ledgers, or a POPIA sticky mark; those records are intentionally independent
of the contact row.

### CSV import

On a list page, **Import CSV** accepts UTF-8 text with this exact header row:

```text
email,first_name,last_name,company,country
```

Only those five columns are accepted. Limits: at most **10,000 data rows**, at
most **10 MiB** of CSV read (a request larger than **12 MiB** is rejected
before parsing; larger uploads must also fit the reverse proxy's portal body
limit, **12m** in the supplied nginx configuration). Invalid rows are reported
as rejected with a reason; duplicate addresses (in the file or already in
contacts) are reported as duplicates. Nothing is silently dropped: JSON responses
include every row; the HTML report shows up to **2,000 rows** (rejected and
duplicate rows prioritised, then accepted rows) and states when it is truncated, with
summary counts always covering the whole file. A CSV import is audited
(`list.import_failed` on failure, with a safe reason code).

### POPIA sticky marks

When an address is marked for POPIA for a tenant/sending domain, that marking is
permanent for that tenant/domain. It cannot be cleared by deleting a list or
contact, re-importing the address into a CAN-SPAM list, or creating a new
campaign. A CAN-SPAM list that receives a POPIA-marked address cannot use it
as an ordinary CAN-SPAM recipient; sending is blocked or treated under the
stricter policy. Do not attempt to work around a sticky mark by re-importing or
renaming; the guardrail and audit record will show it.

## 4. Policies and compliance modules

A policy pins a compliance module id and version plus a validated config
object. Supported modules in this release are **CAN-SPAM (US)** and **POPIA
(ZA)**. The policy page shows the module, pinned version, strictness, sticky
mark and settings. A policy can be disabled; campaigns/lists that depend on a
disabled or unavailable module fail closed. Policy configuration is validated
by the module's schema before it is saved, and changes are audited. Policy
module versions do not auto-upgrade; an operator explicitly upgrades with
`larcombe policies upgrade` after a new module version is installed.

### CAN-SPAM policy

Required config: `postal_address` and `opt_out_line` (each up to 500
characters); optional `sender_name` (up to 200). The module `can-spam` applies
to sequence, follow-up and operator reply messages. It refuses
`consent_request` (a POPIA-only kind). At send time it blocks permanent
suppression and active send holds; its content guard requires the configured
opt-out line and postal address in the rendered body, rejects deceptive
subject prefixes that imitate a reply/forward (`Re:`, `Fwd:`), and requires a
working unsubscribe link in the body. The module supplies the standard
`Unsubscribe: {url}` wording, which is appended automatically to the footer;
do not also put `{{unsubscribe_url}}` in a CAN-SPAM template (the template
validator rejects that as `unsubscribe_url_auto_appended`). The unsubscribe
URL may not be placed in the subject. Opt-out and negative replies create
permanent never-mail; ordinary replies stop approved sequences. CAN-SPAM does
not enforce an advertisement-label field in this release; see the
changelog/backlog for that known limitation.

### POPIA policy

Required config: `legal_name`, `postal_address`, `opt_out_line`; optional
`registration_number` and `sender_name`. POPIA is stricter (module strictness
50, sticky mark `popia`) and applies to `consent_request`, `follow_up` and
`reply` kinds (a `sequence` is not allowed). A POPIA `consent_request` is a
one-shot request per sending entity + recipient company; it cannot contain a
URL, HTML, tracking, price/offer, booking CTA, urgency, feature list, social
proof or presumptive promises, and must include the legal identity, postal
address, opt-out wording, a reason for writing and a single clear reply
invitation. Use the preview and the returned reason codes before approval; the
module's `explain` text (shown in the policy page/CLI) cites official sources.

Sending any POPIA mail records a liftable exact-email **send hold**. Nothing
automatic is sent while held; auto-replies and unknown intents do not lift it
and do not create consent. A genuine positive reply from the recipient records
consent and lifts the hold for the allowed follow-up scope. A negative reply,
opt-out or unsubscribe creates permanent never-mail that a later positive
reply cannot override. Out-of-office/auto-reply and unknown replies stay held;
keep listening for a later genuine reply. Do not send reminders, second
requests or "just checking in" mail while held — the guardrail will refuse it.

### Inspecting and explaining policies

```sh
larcombe modules list [--all]
larcombe policies show [--tenant <slug>] [<policy-id>]
larcombe policies explain [--tenant <slug>] <policy-id> <reason-code>
larcombe policies upgrade [--tenant <slug>] --to-version <version> <policy-id>
```

`modules list --all` also lists rejected/unavailable module entry points with a
safe diagnostic. `policies explain` returns the static explanation and cited
source ids for a reason code. `policies upgrade` refuses a disabled policy,
unavailable target, strictness decrease, sticky-mark change or invalid config,
and writes `policy.module_upgrade` audit evidence.

## 5. Campaigns, templates and approval

1. **Create a campaign** from a list that has a policy. The message kind is
   derived from the module: `consent_request` for a one-shot module (POPIA),
   otherwise `sequence`. The list, policy and message kind are fixed once the
   campaign exists; to send under a different list/policy, archive this
   campaign and create a new one.
2. **Write the template** as plain text with exactly two parts, `subject` and
   `body`. Limits: subject up to 200 characters, body up to 10,000 characters.
   Allowed merge variables are `{{first_name}}`, `{{company}}`,
   `{{sender_name}}`, `{{legal_name}}`, and (body only) `{{unsubscribe_url}}`.
   `{{unsubscribe_url}}` is not allowed in the subject. Unknown braces or
   variables are rejected. Merge values are inserted literally and are never
   re-expanded. When a first name/company is absent the fallback is `there` /
   `your company`.
3. **Footer**: every rendered message appends a footer with `--`, the legal
   name, postal address and configured opt-out line. For modules that require
   an unsubscribe link and supply unsubscribe wording (CAN-SPAM), the wording
   `Unsubscribe: {url}` is appended automatically using the per-recipient
   link; do not also place `{{unsubscribe_url}}` yourself in that case. For
   modules where the link is allowed (POPIA follow-up/reply and the tenant
   follow-up template), place `{{unsubscribe_url}}` in the body if you want
   the link; POPIA `consent_request` forbids it.
4. **Preview** the campaign. The preview shows the rendered body, whether the
   subject/body are within bounds, which fallbacks were used and whether the
   unsubscribe link was rendered. A message that would exceed bounds or fail
   content guard is created in a held state, not approved automatically.
5. **Activate** the campaign (draft → active) and **approve** messages. You can
   approve from a campaign or an individual message page; approval requires the
   owner/operator role and may require step-up. Approval runs the content guard
   and compliance assessment again and records the decision, reason code,
   explanation and cited source ids. Messages that are held/pending review must
   be corrected and re-approved; they are never sent while held.
6. **Review queue** (**Review**) lists messages needing attention (held,
   pending review, failed/needs correction). Fix the template/campaign or
   contact/policy issue as appropriate, then re-approve. A held or refused
   message cannot be forced through.

The control plane never sends the mail. Approved due messages are leased by
the Sender App through the worker API, and the tenant's own SMTP provider sends
them. See §6.

## 6. Dispatcher, Sender App, worker tokens and pacing

### Worker tokens and IP allowlist

In **Settings → Workers**, an owner/operator creates a named worker token and
selects scopes:

- `outbox:read` — fetch the next leased message;
- `delivery:write` — report sent/failed/ambiguous outcomes;
- `replies:write` — submit inbound replies;
- default selection: `outbox:read` + `delivery:write`.

The raw token (`lcw_...`) is shown **once** at creation; only a hash is stored.
Treat it like a password. Tokens can be rotated or revoked; rotation invalidates
the old raw token. Add the Sender App's egress addresses to the tenant worker
IP allowlist in the same settings area. A valid token is necessary but not
sufficient: the source address must also be allowlisted for outbox/delivery/
reply endpoints (the `whoami` diagnostic reports whether it is allowed).
Rate limits are per token per minute; the default is 60 requests/minute
(operator-configurable within 1–600). `429` responses include `Retry-After`.

### Running the dispatcher

The dispatcher is a one-shot pass (`larcombe dispatch --once`) scheduled by
`larcombe-dispatch.timer` on the control-plane host. It reaps expired leases
into `possibly_sent` and pre-flights approved due messages (campaign active,
contact still in the list, content/compliance re-check). It never leases or
sends mail; leasing is the Sender App's `GET /api/v1/outbox/next` call. Keep the
timer (or the loop mode, not both) running while you expect sends.

### Sender App

The Sender App is a separate tenant-side process with its own 0600 TOML
config and no database or web server. It pulls leases, sends through your SMTP
provider, reports delivery and optionally polls IMAP for replies. Secrets are
read from environment variables whose names are in the TOML; never put raw
tokens or passwords in the TOML.

Minimal local capture example (reserved/test addresses only):

```toml
# sender.toml — mode 0600
[control_plane]
url = "http://localhost:8000"   # https outside loopback
timeout_seconds = 15
verify_tls = false              # loopback only

[sender]
from = "Acme <hello@acme.example>"
reply_to = "hello@acme.example"

[provider]
type = "smtp"
host = "127.0.0.1"
port = 8025
transport = "none"              # loopback only; use starttls/implicit_tls otherwise
username = ""                    # omit or leave empty for no auth

[worker]
token_env = "LARCOMBE_WORKER_TOKEN"
poll_seconds = 15
max_backoff_seconds = 300
state_dir = "./sender-state"    # 0700; journal files 0600

[imap]
enabled = false
```

For provider credentials, set `username = "<smtp-user>"` and
`password_env = "LARCOMBE_SMTP_PASSWORD"` (name only). For reply polling set
`[imap] enabled = true`, `host`, `port`, `transport`, `username`,
`password_env` (for example `LARCOMBE_IMAP_PASSWORD`), `mailbox = "INBOX"`,
`poll_seconds` (5–3600), `max_backoff_seconds` (1–3600),
`max_messages_per_poll` (1–100), `max_message_bytes` (64 KiB–1 MiB; default
128 KiB) and optional `own_addresses` (≤20 bare addresses). `mark_seen` defaults
to `false`. `transport = "none"` and `verify_tls = false` are accepted only
for loopback hosts. Config permissions, missing env vars and required sections
are validated by `doctor`.

```sh
# Terminal 1: loopback capture only, reserved/test addresses only.
uv run python -m aiosmtpd -n -l 127.0.0.1:8025

# Terminal 2: separate environment variables for the raw token/passwords.
export LARCOMBE_WORKER_TOKEN='<raw token shown once at creation>'
larcombe-sender --config sender.toml doctor
larcombe-sender --config sender.toml run --once
# or omit --once to run the polling loop
```

The default config path is `~/.config/larcombe-sender/config.toml`; override
it with `--config` or `LARCOMBE_SENDER_CONFIG`. `LARCOMBE_SENDER_LOG_LEVEL` is
optional. `doctor` performs read-only config/permission, env-presence,
`whoami`, SMTP and (when enabled) IMAP checks; it never sends a message or
exposes secret values.

### Pacing

**Settings → Guardrails** sets the tenant's per-hour pace (presets 20, 50 or
100, which give minimum spacing of 180, 72 or 36 seconds), daily cap (1–10,000)
and IANA timezone (default `UTC`). Defaults come from the operator's
`LARCOMBE_HOURLY_PACE`, `LARCOMBE_DAILY_CAP` and `LARCOMBE_TENANT_TIMEZONE`.
No burst/credit accumulates; a lease older than `LARCOMBE_LEASE_SECONDS`
(default 120) becomes `possibly_sent` when reaped. Definite failures retry only
if attempts remain (`LARCOMBE_DELIVERY_MAX_ATTEMPTS`, default 3) and the
campaign is active, with exponential backoff from
`LARCOMBE_RETRY_BACKOFF_SECONDS` (default 300s, capped at 3600s).
`possibly_sent` is never retried automatically.

## 7. Replies, review and follow-ups

- **Replies** lists matched inbound replies and their intent classification
  (positive, negative, opt-out, auto-reply, unknown), evidence reference and
  linked message. Reply bodies/addresses are encrypted at rest; evidence is
  immutable.
- **Quarantine** (Replies filtered to quarantined, or the nav badge) holds
  replies that could not be matched to a sent/possibly_sent/replied message.
  They are recorded with a reason and never trigger automated sending. Review
  them manually; an unmatched reply is not consent and must not be treated as
  permission to send a new campaign.
- Any matched reply stops approved sequence messages for that contact
  (held with `reply_stopped`). Positive, negative, opt-out, auto-reply and
  unknown are classified using headers (Auto-Submitted, Precedence,
  X-Autoreply, In-Reply-To/References, Message-ID, X-Msg-Ref) and text rules.
  Out-of-office/auto-replies do not create consent and do not permanently
  suppress; a later genuine positive reply can still update state. Opt-out and
  negative replies create permanent never-mail.
- **Follow-ups**: on a genuine positive reply to a POPIA one-shot request, a
  follow-up campaign/message is created (draft/held/pending review) under the
  configured follow-up template, within the consent scope, and must still be
  edited if needed and approved by an owner/operator. The follow-up queue lists
  these; only draft/held/pending-review follow-ups can be edited. The
  placeholder template is used until a tenant template is saved; the template
  follows the same merge-variable and link rules and cannot remove required
  opt-out/identity content.
- **Settings → Follow-ups** lets you edit or reset the tenant follow-up
  template. **Settings → Unsubscribe** controls the public unsubscribe page
  (display name, accent colour, intro text up to 500 characters, and token
  expiry 1–3650 days, default 365). Branding must not contain `@` or control
  characters. A logo URL setting is validated/stored for forward
  compatibility (site-relative path, no `@`), but the public template does
  **not** render a logo in this release.
- An operator-authored one-off `reply`-kind message to an inbound reply is
  **not implemented** in this release (documented backlog item). Use the
  follow-up/standard approval flow and the reply as evidence; do not invent a
  send path that bypasses the guard.

## 8. Unsubscribe and never-mail

Every required CAN-SPAM link points at the public unsubscribe capability
`<origin><root_path>/u/<token>` (for example
`https://mail.example.com/larcombe/u/v1...`). The token is a bearer
capability: do not log or share it; it is stored hashed and can be revoked or
expire per tenant settings (CAN-SPAM tokens do not expire by default; other
modules use the tenant expiry). The public page never requires sign-in and is
rate-limited per source address.

Opening the link shows a confirmation page and a token-scoped theme stylesheet
(`/u/<token>/theme.css`). Confirming (POST) records permanent never-mail for the
sender/address (and company mapping) and applies the module opt-out event; the
page confirms the request, and repeated submissions are idempotent. Invalid,
expired, revoked or unknown tokens get a generic `404` page without disclosing
whether the token exists; rate-limited requests get `429` with `Retry-After`.
All public responses are `no-store` with a restrictive CSP, `no-referrer`,
frame-deny and no-index headers. Never-mail blocks outbound sends to the
recipient; it does not block inbound reply collection or the audit trail. The
unsubscribe page writes audit evidence (`unsubscribe.applied`/rate-limit events
with safe metadata only).

## 9. DNS diagnostics

**Settings → DNS** stores a domain (must be one of the tenant's
`sending_domains`), a DKIM selector and mode `warn` (default) or `hold`, and can
run a read-only SPF/DKIM/DMARC check. The check reports record summaries,
statuses and warning codes (for example missing/malformed/multiple SPF,
permissive/soft `all`, lookup-limit, missing DKIM/DMARC); it never changes DNS.
In `hold` mode, dispatch is held with a safe code (`dns_not_configured` or
`dns_unavailable`) when the configured domain/selector lack complete records,
so fix DNS and re-check before approving/sending. The CLI form is also
available:

```sh
larcombe dns check --domain acme.example --selector mail [--json]
```

Diagnostics are advisory checks of public DNS, not a deliverability guarantee.
The portal's DNS page uses its own resolver/cache and does not expose provider
credentials. The dashboard's **DNS health** card shows the same checks as a
0–100 setup-health score (100 clean; missing/malformed records fail); open
**Settings → DNS** for the underlying record summaries and warnings.

## 10. Audit, keys and doctor

### Audit verification and export

Audit is an append-only hash chain per tenant plus a global chain. The
`tenant` chain keys include the tenant id; the global chain is `global`.
Routine checks use the privileged audit role URL
(`LARCOMBE_ADMIN_DATABASE_URL` set to the `larcombe_audit` URL) and the audit
key ring:

```sh
larcombe audit verify --all [--anchor-file FILE] [--require-head] [--strict] [--json]
larcombe audit export --tenant <uuid|slug> --format jsonl [--output FILE]
larcombe audit export --global --format jsonl [--output FILE]
larcombe audit anchor --all --output FILE
```

`verify --all` requires the privileged URL; a single `--tenant` may use the
runtime URL with tenant binding. Exit codes are 0 (ok), 1 (verification
failed), 2 (usage/configuration). `--strict` may stop on warnings; `--json`
emits a machine-readable report. `export` writes JSONL rows plus a typed head
trailer; files are created 0600 and contain no key material or decrypted
tenant data. An external anchor file lets a later verification detect a
rewrite of rows and heads together; keep anchors outside the database. Export
is currently in memory (large chains are a backlog item). Backups also capture
an anchor.

### Key rotation and DEKs

- **Audit HMAC key**: `LARCOMBE_AUDIT_KEY` plus `LARCOMBE_AUDIT_KEY_VERSION`
  and optional `LARCOMBE_AUDIT_PREVIOUS_KEYS` (retain every version referenced
  by rows). Rotate by stopping writers, taking a verified backup, setting the
  new key/version (previous current version in `PREVIOUS_KEYS`), restarting and
  verifying with `larcombe audit verify --all --strict`. Never delete a
  retained key; never rehash/reset the chain.
- **Tenant DEKs**: `larcombe keys init --all` creates active DEK v1 for each
  tenant (lazy creation also works; doctor warns until every existing tenant
  has an active DEK, so run init before strict sign-off). `larcombe keys rotate
  --tenant <id|slug>|--all [--dry-run] [--resume] [--batch N]` advances to the
  next DEK version and re-encrypts mutable `contacts`/`messages` ciphertexts;
  `reply_events` evidence is deliberately immutable and stays on its creation
  version, and every referenced DEK version is retained. A normal rerun creates
  a new version; use `--resume` after an interruption. Keys commands use the
  **owner** `larcombe` URL as `LARCOMBE_ADMIN_DATABASE_URL`, not the audit
  role. Never delete old DEKs or rewrite reply evidence.
- **Master/blind-index keys** are not rotated in this release; changing the
  master key without a rewrap would make DEKs/legacy rows unreadable. Keep the
  master, blind-index and audit keys in separate custody from the database and
  backups. See `docs/backlog.md`.

### Doctor

`larcombe doctor [--json] [--strict]` is read-only and reports named checks:
config, keys, database, audit, deks, http, ip_access, filesystem, backup
(freshness, checksum, decrypt-test when `RESTORE_GNUPGHOME` is set) and
services. Run it with the app env, the audit-role URL, `BACKUP_LOCAL_DIR` and
an operator restore keyring for strict green. `--strict` turns warnings
(including "not decrypt-tested" without a restore keyring, or a TLS certificate
expiring under 45 days) into failure; normal mode exits 0 with no failures.
Doctor does not parse the host's nginx config — verify allowlists and headers
with the operator smoke tests. Full details and fixes are in
[the runbook](runbook.md).

## 11. Backups, restore and operator configuration

Backups, restore drills and key custody are operator duties; the tenant guide
summarises the defaults so tenant owners know what to ask for. Full procedures
are in [the runbook](runbook.md) and
[deploy/README.md](../deploy/README.md).

- The backup job runs as the no-login/no-sudo `larcombe-backup` OS account and
  database role, reads through `PGPASSFILE`/libpq (or `BACKUP_DB_URL`), and
  never uses a superuser shell. Its PGPASSFILE entry must cover the maintenance
  `postgres` database and fresh `larcombe_restore_*` databases as well as the
  live database; use a wildcard database field (for example
  `127.0.0.1:5432:*:larcombe_backup:<password>`).
- `scripts/backup.sh` reads a separate 0600 `backup.env` (not the app env),
  runs `pg_dump -Fc` as `larcombe_backup` to a **0600 plaintext custom-format
  temp file** under the 0700 run work dir (`BACKUP_WORK_DIR`, default
  `/opt/larcombe/backups/.work`), encrypts that file with GPG AES-256 to the
  pinned public key (the daily job's keyring holds no private key), then
  removes/shreds the temp dump; the EXIT trap cleans the work dir on success
  and failure. It writes an atomic manifest/SHA-256/anchor/latest and verifies
  the encrypted artifact. Published artifacts are encrypted and no plaintext
  remains after cleanup; a running backup briefly holds a plaintext temp file
  only inside the 0700 work dir, which is never copied to the remote
  destination or used as a published artifact.
- Configuration covers local directory and/or `rsync`/`scp`/`sftp` remote
  destination, host/user/port/absolute path, SSH key or `sshpass -f` password
  file (key preferred), optional pre-populated `known_hosts`, retention count
  or daily/weekly/monthly tiers, `BACKUP_TIME_UTC` (default 02:15 UTC, change
  with `deploy/larcombe-install-backup-timer.sh`), `BACKUP_TYPE=full` and
  `BACKUP_ENCRYPTION=gpg`. `rsync`/`scp` verify the remote file with a remote
  SHA-256 check; `sftp` has no remote shell, so it fetches the uploaded archive
  back and hashes it locally (an extra download). A failed verification is
  never green. For this release the supplied staging setup uses encrypted local
  backups; a remote off-host destination is owner-configurable for production.
- Run `scripts/backup.sh --dry-run` before relying on it, and
  `scripts/backup.sh --verify <manifest|dump|DIR>` to re-check size, SHA-256,
  anchor and GPG structure; add `BACKUP_VERIFY_DECRYPT=1` with a restore keyring
  to test decryption.
- Restore is **fresh-database only**: `scripts/restore.sh <manifest|dump|DIR>
  [--keep] [--yes] [--require-head]` validates the manifest/checksum/anchor and
  GPG recipient, decrypts once to a 0600 work file under the separate
  `RESTORE_WORK_DIR` (default `/opt/larcombe/restore-work`, never inside the
  backup directories), creates a fresh `larcombe_restore_*` database as
  `larcombe_backup`, runs `pg_restore --no-owner` and verifies alembic head,
  row counts, audit with the backup anchor, and a `larcombe_app` runtime
  smoke, then drops the temporary database unless `--keep`. It refuses
  live/test/system database names. The restore keyring/passphrase are separate
  from the daily backup job and should be handled as offline-custody material.
- PostgreSQL client tools (`pg_dump`/`pg_restore`) must match the PostgreSQL
  server major version; the scripts check this and fail with an actionable
  message. The reference host uses PostgreSQL 16 clients against PostgreSQL 16
  (CI pins Ubuntu 24.04 for this reason). On a dump/restore failure the last
  lines of the tool's stderr are shown; no dump contents are logged.
- The operator sets `ADMIN_ALLOWED_IPS`, nginx admin CIDRs, `TRUSTED_PROXY_IPS`
  (loopback nginx only), worker egress CIDRs (staging may use admin CIDRs for
  test clients), env file modes (0600), the public hostname/TLS certificate,
  GPG fingerprint and custody. These values are host-only and never belong in
  the repository or a ticket.

## 12. Common errors and troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `403` on portal/login from a browser | Source address is not in the admin allowlist (nginx and/or `ADMIN_ALLOWED_IPS`). Ask the operator to add the correct CIDR; loopback/admin smoke only from an allowed network. |
| `403` on `/u/...` | The public capability location is not being hit (wrong hostname/path or host nginx mapping). `/u/<token>` must be public; portal/static/healthz are not. |
| Worker `401 worker_auth_required` | Missing/malformed bearer token, revoked token, or raw `lcw_...` token does not match the stored hash. Reissue a token in Settings → Workers; rotate invalidates the old token. |
| Worker `403 insufficient_scope` / `ip_denied` / `tenant_inactive` | Token lacks the endpoint scope, source address is not in the tenant worker allowlist, or the tenant is not active. Use `whoami` to check `allowed`/`scopes`; add the egress CIDR or recreate the token with the right scope. |
| Worker `429 rate_limited` | Per-token per-minute limit reached; honour `Retry-After` (default 60/min). Reduce polling/report bursts. |
| Worker `413 payload_too_large` / `415 json_required` / `400 bad_json` / `422 validation_failed` | Body exceeds 64 KiB (app cap; nginx allows 128k), wrong `Content-Type` (must be `application/json`), invalid JSON/non-object, or payload field invalid. Check the API reference payload rules. |
| Message `held` / `pending_review` after approval | Content guard or compliance assessment refused it. Read the reason code/explanation on the message; run `larcombe policies explain <policy-id> <reason-code>`; fix the template/config/list or remove the suppression/hold as appropriate, then re-approve. Do not bypass the guard. |
| POPIA consent request refused (`link_not_allowed`, `price_or_offer`, `missing_reason_for_writing`, etc.) | The one-shot request copy is too promotional or contains a URL/HTML/tracking. Rewrite as a plain, non-promotional consent request with identity, postal address, opt-out line, reason for writing and one reply invitation. |
| POPIA send held (`send_hold_present`) or `consent_required` | A mail was already sent and the recipient has not given a genuine positive reply, or consent scope/channel does not match. Wait for/listen for a reply; only a positive reply lifts the hold and permits an in-scope follow-up. A negative/opt-out is permanent. |
| CAN-SPAM message held (`missing_opt_out_line`, `missing_postal_address`, `missing_unsubscribe_url`, `deceptive_subject`) | Add the configured opt-out line and postal address to the body, include/allow the unsubscribe link, and remove misleading `Re:`/`Fwd:` subject prefixes. |
| Follow-up not created or not editable | Follow-ups are created only for genuine positive replies to eligible one-shot (POPIA) campaigns and require consent/list/policy eligibility; only draft/held/pending-review follow-ups can be edited. Check the reply detail for the skip reason. |
| Unsubscribe page `404` / `429` | Token is invalid/expired/revoked (or wrong path), or the public rate limit was exceeded. Reissue a message link where appropriate; wait for the rate-limit window. Never retry by guessing tokens. |
| DNS check warnings / dispatch held | Publish/fix SPF, DKIM (selector) and DMARC records for the tenant's sending domain; in `hold` mode incomplete records hold dispatch. Re-run the check after DNS propagation. |
| `doctor` warning `not decrypt-tested` or TLS expiry under 45 days | Strict mode treats these as failures. Provide a temporary operator restore keyring for the backup decrypt test and renew the certificate (certbot) before sign-off, or record the warning as accepted outside strict. |
| Backup fails on `pg_dump`/`pg_restore` with major mismatch | Install PostgreSQL client tools matching the server major (PG16 for a PG16 server; CI pins Ubuntu 24.04). The error text names the versions; do not ignore it. |
| Restore prompts for a password or fails connecting to `postgres`/`larcombe_restore_*` | PGPASSFILE has an entry scoped only to the live database. Use a wildcard database field so maintenance and fresh restore databases match. |
| Role/permission errors from `setup_app_role.sql` | Run it as a database superuser with the three role-password environment variables and `-v dbname=<connected-db>`; it refuses a database-name mismatch. See runbook §4. |

Operator-only failures (backup timer/service, nginx, certificate, database
role/key custody) are covered in [the runbook](runbook.md). Never paste raw
tokens, passwords, key material or real contact data into an issue, ticket or
report; see [SECURITY.md](../SECURITY.md).
