# ADR 0007 — Campaigns, approval, dispatcher, worker API and tenant Sender App

- Status: accepted
- Date: 2026-12-30
- Deciders: product owner, architecture, compliance, backend engineering, sender engineering, portal engineering
- Scope: binds G5 and every later path that renders, approves, leases, sends or reports mail (G6 reply intake, G7 hardening, G8 acceptance)
- Related: ADR 0003 (schema, ledgers, message states), ADR 0004 (auth, client IP, audit, config), ADR 0006 (compliance contract and engine), `docs/IMPLEMENTATION-PLAN.md` G5, `docs/PROJECT-PLAN.md` §12.2/§12.4, `docs/popia-reply-lifecycle.md`

## Context

G4 made the control plane able to decide whether a message may be sent and what
ledger facts follow a send. G5 turns that decision into real mail without
turning the control plane into a mail sender or a credential store:

- The control plane renders and stores the message, but **never sends mail and
  never stores SMTP/IMAP provider credentials**.
- A tenant-hosted Sender App pulls one message at a time over outbound HTTPS,
  sends through the tenant's own SMTP provider, and reports the outcome back.
- Every send requires an explicit operator approval (**R8** in ADR 0006); there
  is no autopilot, no auto-approval and no scheduled approval.
- The G4 engine owns compliance decisions, one-shot claims, send holds,
  consent and never-mail. G5 must call `guard_content`, `assess_message` and
  `handle_event` at the right moments and must not bypass or duplicate them.
- A provider outcome is not binary: a timeout after the message data was
  accepted is **possibly sent**. That state must never be auto-retried, must
  stay visible for operator review, and must still consume the POPIA one-shot
  claim and create the POPIA post-send hold.
- The G1 schema already has `messages` (`dispatched_at`, `lease_expires_at`,
  `next_available_at`, `attempt_count` absent), `campaigns`, `delivery_events`
  and `worker_tokens`/`worker_ip_allowlist` deferred to G5. This ADR freezes
  the missing columns/tables, the worker API, the pacing model, the Sender App
  contract and the tests.

Several ambiguities are resolved here rather than left to implementation:

1. **Where the lease happens.** The worker API `GET /api/v1/outbox/next` is
   the single atomic lease point. `larcombe dispatch` is the background
   pre-flight re-assessor and lease-expiry reaper; it never leases a message
   by itself (a lease with no waiting worker would turn a message `dispatched`
   with no sender and later `possibly_sent`).
2. **Ambiguity reporting.** A delivery report has `status` `sent` or `failed`;
   for `failed`, `definitive=true` means the provider definitively refused
   before acceptance. `definitive=false` (and omission) means the outcome is
   ambiguous and maps to `possibly_sent`; it is never retried.
3. **Transaction order with the G4 engine.** G5 commits the delivery event and
   message state first and then calls `handle_event` in a second transaction.
   This is required because G4's fail-safe path rolls its session back; sharing
   the transaction would discard the persisted definitive-failure evidence and
   the G5 state on a module error. The engine call remains idempotent and its
   core baseline still runs; a replay heals a crash between the two
   transactions.
4. **Pacing is per tenant, not per token.** Multiple worker tokens for one
   tenant share one pacing slot and at most one outstanding lease. A second
   token cannot double-send speed.
5. **Worker diagnostics can see the egress IP before allowlisting.** `POST
   /api/v1/whoami` requires a valid token but is not subject to the tenant IP
   allowlist, so an operator can learn the Sender App's source IP and add it.
   It exposes no tenant business data and is rate-limited.

## 1. Canonical vocabulary and invariants

### 1.1 States

`campaigns.status` (existing CHECK): `draft`, `active`, `paused`, `archived`.

- `draft`: editable; no messages are leased and approval is refused.
- `active`: the recipient set is materialized; drafts can be approved;
  dispatcher/worker may lease approved messages.
- `paused`: no new leases or approvals; in-flight leases and delivery reports
  still settle; approved/draft messages remain and resume on `active`.
- `archived`: terminal; no leases or approvals; existing messages keep their
  state. `paused → active` and `active → paused`; `draft → active`;
  `active|paused → archived`.

`messages.state` (existing CHECK):
`draft`, `approved`, `dispatched`, `sent`, `replied`, `failed`,
`possibly_sent`, `held`, `pending_review`.

| State | Owner / meaning |
|---|---|
| `draft` | Rendered message not yet approved. Operator approval is the only way out (or a compliance guard/assess hold). |
| `pending_review` | G4 engine `require_approval` outcome. Not sendable until an operator re-runs approval and the module allows. |
| `held` | G4 engine hold/denial/failure, or a G5 hold for missing membership/render failure. Not leased. |
| `approved` | Explicit operator approval and both G4 checks passed at approval; claim for a mandatory `consent_request` is already taken. Eligible for dispatch when due, campaign active, membership still present and pacing allows. |
| `dispatched` | Leased to one worker fetch; lease active until `lease_expires_at`. G5 owns. |
| `sent` | Worker reported provider acceptance (or a late `sent` confirmed a `possibly_sent` attempt). G5 owns; G6 may later move `sent → replied`. |
| `possibly_sent` | Ambiguous outcome or expired lease. Never auto-retried; visible in operator review; POPIA one-shot stays consumed and the post-send hold exists. |
| `failed` | Terminal after the last permitted attempt (or a definitive failure that cannot be retried because the campaign is not active). Distinct from a retryable failure, which returns to `approved`. |
| `replied` | G6 owns; set on a matched inbound reply. G5 never sets it. |

`delivery_events` is append-only: `status` `sent|failed`, `definitive` true
only for a definite pre-acceptance refusal (false/null for ambiguous or
accepted reports), provider id, idempotency key, sanitized raw JSON.

### 1.2 Terms

- **Attempt**: one lease of a message to a worker. `attempt_count` starts at 0
  and increments atomically on each lease; it is never decremented.
- **Lease**: the exclusive window (`state='dispatched'`, `lease_expires_at`)
  during which one worker may send the fetched message. Default TTL 120 s.
- **Pacing slot**: the earliest time the tenant may lease another message,
  derived from the latest `dispatched_at` plus the interval for the configured
  hourly rate. Only one message may be leased at a time per tenant.
- **Idempotency key**: server-issued value stored on the current lease in
  `messages.idempotency_key` (for example `lease:<uuid>`), returned in the
  outbox response, and required on the delivery report for that attempt.
  `delivery_events.idempotency_key` has a unique `(tenant_id, key)` constraint.
- **`X-Msg-Ref`**: opaque, PII-free header value. At G5 it is the canonical
  message UUID string (`str(message.id)`), a random 128-bit identifier. It is
  not an email, name, subject, campaign name or sequential number. No separate
  reference column is added.
- **Definitive success/refusal**: SMTP acceptance is the server's positive
  reply after the message data (RFC 5321 `250`). A refusal is definitive only
  when the Sender App knows the provider did not accept the message (failure
  before/during MAIL/RCPT/DATA, or a non-2xx reply to DATA). A timeout,
  disconnect or exception after the message data began is ambiguous.
- **R8**: every real send has an explicit operator approval recorded before
  `dispatched`; no component auto-approves.

### 1.3 Hard invariants carried from G4/ADR 0003

- No modules / unavailable module / disabled policy / inactive tenant / never
  mail / active send hold / sticky-mark mismatch → never leased.
- A `consent_request` requires an allowed `assess_message`; `claim_one_shot`
  is executed by `assess_message` at approval (and idempotently reused on
  re-assessment), never by guard, preview or the Sender App.
- `guard_content` and `assess_message` run at approval; both run again before
  dispatch; a failure holds/pends the message and it is never leased.
- POPIA `message_sent` sets the post-send hold **only for `consent_request`**
  (ADR 0006 §5.2); follow-up/reply `message_sent` has no module effect.
- `handle_event(delivery_failed)` releases a claim only with a persisted
  definitive failed `delivery_events` row; a missing or non-definitive report
  leaves the claim claimed. G5 never manufactures that evidence.
- `possibly_sent` is terminal for automatic retries. A claim is consumed,
  never released, and the POPIA hold stays.
- Provider credentials never enter the control plane database, audit, logs or
  worker API. The control plane never opens an SMTP connection.
- No HTML, attachments or multipart at G5; plain-text UTF-8 only.

## 2. Migration 0003_g5

`migrations/versions/0003_g5.py`, revision `0003_g5`, down_revision `0002_g2_auth`.
It adds only what G5 needs. Provider credentials have no table or column.

### 2.1 `worker_tokens` (identity table, RLS-exempt like `sessions`)

| Column | Type / rule |
|---|---|
| `id` | `uuid` PK, default `gen_random_uuid()` |
| `tenant_id` | `uuid NOT NULL REFERENCES tenants(id)` |
| `name` | `text NOT NULL` (non-empty, max 200; human label) |
| `token_hash` | `text NOT NULL UNIQUE` (hex HMAC-SHA256, never the raw token) |
| `token_hint` | `text NOT NULL` (first 8 hex chars of `token_hash`; UI display only) |
| `scopes` | `text[] NOT NULL`, `CHECK (cardinality(scopes) > 0 AND scopes <@ ARRAY['outbox:read','delivery:write','replies:write']::text[])` |
| `created_by` | `uuid NULL` (user id; no cross-tenant FK) |
| `created_at` | `timestamptz NOT NULL DEFAULT now()` |
| `last_used_at` | `timestamptz NULL` |
| `revoked_at` | `timestamptz NULL` |
| `revoked_reason` | `text NULL` (`rotated`, `revoked`, `admin`) |
| `rotated_from` | `uuid NULL` (previous token id; audit lineage) |
| `rate_window_started_at` | `timestamptz NULL` |
| `rate_window_count` | `integer NOT NULL DEFAULT 0 CHECK (rate_window_count >= 0)` |

- Raw token format: `lcw_` + 32 random bytes base64url (no padding); 256 bits
  of entropy. Only `token_hash = HMAC-SHA256(worker_token_secret,
  "larcombe-worker-token:" + raw_token)` is stored. `worker_token_secret` is
  `LARCOMBE_WORKER_TOKEN_SECRET` when set, otherwise the session secret with
  the same domain-separation prefix; setting a dedicated secret is recommended
  and the ADR does not require a schema change to add it.
- Indexes: `(tenant_id)`, `(tenant_id, revoked_at)`, unique `(token_hash)`.
- No DELETE. Trigger `guard_worker_tokens` rejects DELETE and changes to
  `id`, `tenant_id`, `token_hash`, `created_by`, `created_at`, `rotated_from`;
  it permits only `last_used_at`, `revoked_at`/`revoked_reason` (one-way:
  once revoked, no un-revoke), `rate_window_started_at`,
  `rate_window_count`. It also rejects changing `name` or `scopes` after
  creation (rotate to change; keeps audit simple).
- Rotation inserts a new row (`rotated_from` = old id, same name/scopes) and
  sets the old row `revoked_at`/`revoked_reason='rotated'` in one transaction.
  Raw tokens are shown once and never stored/logged.
- Runtime grants: `SELECT, INSERT, UPDATE` to `larcombe_app` (no DELETE).
  Rows are resolved globally by `token_hash`, then the tenant is established
  before any tenant data query, like `sessions` in ADR 0004. Portal writes
  still scope through the tenant repository/session and audit.

### 2.2 `worker_ip_allowlist` (tenant-owned, RLS enabled and forced)

| Column | Type / rule |
|---|---|
| `id` | `uuid` PK, default `gen_random_uuid()` |
| `tenant_id` | `uuid NOT NULL REFERENCES tenants(id)` |
| `cidr` | `cidr NOT NULL` (IPv4/IPv6 network; app validates/normalises with `ipaddress.ip_network(..., strict=False)`) |
| `note` | `text NULL` (max 200) |
| `created_by` | `uuid NULL` |
| `created_at` | `timestamptz NOT NULL DEFAULT now()` |

- Tenant-wide only at G5 (no per-token column); every worker request for the
  tenant checks the same list. `UNIQUE (tenant_id, cidr)`; index `(tenant_id)`.
- RLS `tenant_isolation` policy as ADR 0003; grants `SELECT, INSERT, DELETE`
  to `larcombe_app` (no UPDATE; an entry is added or removed, not edited).
  A removal is audited; no history row is required because the audit log holds
  the change. No secret or token material is stored.
- Empty list blocks every worker route with 403 `ip_denied` (mandatory
  non-empty allowlist, ADR 0004). There is no setting that disables it at G5.

### 2.3 `messages` additions

| Column | Type / rule |
|---|---|
| `approved_by` | `uuid NULL` (approving user id) |
| `approved_at` | `timestamptz NULL` |
| `attempt_count` | `integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0)` |

Additional indexes: `ix_messages_tenant_state_scheduled` on
`(tenant_id, state, scheduled_at)` and `ix_messages_tenant_dispatched_at` on
`(tenant_id, dispatched_at)` for the pacing query. Existing columns are reused:

- `scheduled_at`: per-message earliest dispatch time; approval sets it to
  `now`; a retry schedules it at `now + backoff`.
- `dispatched_at`: last lease time (the pacing anchor); overwritten on retry.
- `lease_expires_at`: lease expiry; null/ignored when not `dispatched`.
- `next_available_at`: on a leased message, the tenant's next pacing slot after
  that lease (also returned to the worker). It is not a per-message retry time.
- `idempotency_key`: current lease's delivery idempotency key
  (`lease:<uuid>`), unique per tenant; overwritten per attempt.
- `subject_enc`/`body_enc`: rendered subject and complete letter body
  (plain-text template + footer), encrypted as at G1; never plaintext at rest.

No change to `messages.state` CHECK or `delivery_events`. No new table for
attachments, HTML, provider credentials or inbound mail.

### 2.4 Migration mechanics

- Upgrade order: create `worker_tokens`, create `worker_ip_allowlist` + RLS,
  add message columns/indexes. Downgrade drops message indexes/columns, then
  worker tables/triggers/RLS. Upgrade → downgrade → upgrade must be clean.
- `larcombe_app` grants exactly as above; no DELETE on `worker_tokens`; no
  provider credential table. `worker_ip_allowlist` is RLS-enforced (not an
  identity exemption); `worker_tokens` is in the ADR 0003 identity exemption
  list, with tenant filtering in the application path.
- `test_packages`/`uv.lock`: core gets `aiosmtpd` as a **dev/test-only**
  dependency (for local SMTP capture in G5 tests); the Sender App package adds
  `httpx` (runtime) and keeps `smtplib`/`email` from the standard library.
  No new runtime dependency for the control plane.

## 3. Templates, rendering and campaign lifecycle

### 3.1 Template schema

`campaigns.template_json` is a JSON object with exactly two string keys:

```json
{
  "subject": "A question about {{company}}",
  "body": "Hello {{first_name}},\n\n..."
}
```

- Unknown keys, non-strings, empty subject, empty body, subject > 200 chars
  (template text) or body > 10,000 chars are rejected at create/update.
- Only four merge variables are allowed: `{{first_name}}`, `{{company}}`,
  `{{sender_name}}`, `{{legal_name}}`, with optional spaces inside the braces.
  Any other `{{...}}`, a malformed brace, or a stray `}}` is a validation
  error (no HTML, no expression language, no escaping). Templates are plain
  text; HTML tags are not interpreted and no HTML part is generated.
- Merge values:
  - `first_name`: contact decrypted `first_name`, or `"there"` when empty.
  - `company`: contact decrypted `company`, or `"your company"` when empty.
  - `legal_name`: policy config `legal_name` when non-empty, otherwise the
    tenant `legal_name`, otherwise the tenant `display_name`.
  - `sender_name`: policy config `sender_name` when non-empty, otherwise the
    tenant `display_name`.
  The same precedence is used by the G4 engine `_sender_identity`; G5 uses a
  shared helper so preview, approval and the engine see the same identity.
- Rendering replaces every allowed variable in subject and body. An unresolved
  `{{`/`}}` in the rendered output is impossible for a valid template and is
  treated as a render failure (never sent).

### 3.2 Footer and complete letter body

G5 appends a generated footer to the rendered template body; templates do not
contain the opt-out line or postal address unless the tenant wants extra copy.
The footer is built only from validated policy config and resolved identity:

```
<rendered body, trailing whitespace trimmed>

--
<legal_name>
<postal_address>
<opt_out_line>
```

(one blank line before `--`, one value per line). `postal_address` and
`opt_out_line` come from the policy config (their required presence is enforced
by the module policy schema); `legal_name` is resolved as above. The footer is
a separate paragraph block so the POPIA module's paragraph limit treats it as
the footer; the values are present exactly as configured (Normalised matching in
the compliance modules finds them). The Sender App never appends or edits copy;
what was approved is what is sent.

- `messages.subject_enc` stores the rendered subject.
- `messages.body_enc` stores the **complete letter body** = rendered template
  body + generated footer. `content_guard` runs against this complete body.
- The outbox response exposes both `body` and `letter_body`; at G5 they are the
  same complete plain-text value. `letter_body` is the canonical field the
  Sender App sends; `body` is retained for the contract named in the plan.
  (If a later contract version adds HTML+text, `body` may become the rich part
  and `letter_body` remains the plain-text part; that is additive and requires
  a new contract version, not a silent change at G5.)
- Hard render bounds: rendered subject 1–200 chars; complete letter body
  ≤ 10,000 chars. A contact whose render exceeds a bound is not silently sent:
  activation records a G5 hold for that message (`error='render_limit_exceeded'`,
  audit) and the operator sees it; other contacts may still be materialized.
  (The module's stricter POPIA limits remain a compliance guard decision at
  approval.)

### 3.3 Campaign create/update

- Bind `list_id` owned by the tenant, `policy_id` equal to the list's current
  policy (`lists.policy_id`), and a policy that is not disabled and whose
  pinned module version loads. A list without a policy, a policy disabled or
  module unavailable, or a mismatch is 422/409 with a safe error.
- Message kind is derived and validated:
  - module metadata `requires` contains `ledger.one_shot` → campaign kind
    must be `consent_request`;
  - otherwise → `sequence`.
  `follow_up`, `reply` and unknown values are rejected for G5 campaigns. The
  module's `assess` still has the final word (a third-party module may deny the
  derived kind; the message is held at approval).
- Campaign `status` starts `draft`; only `draft` campaigns are editable. Name
  non-empty ≤ 200; duplicate names allowed? No uniqueness requirement; use id.
- Create/edit require owner/operator, step-up, CSRF, tenant scoping; audited
  (`campaign.created`, `campaign.updated`) with ids/hash counts, never template
  text/body/recipient PII.

### 3.4 Activation, materialization and edits after activation

`POST /campaigns/{id}/activate` (owner/operator, step-up, CSRF, audited
`campaign.activated`):

1. Requires `draft`, valid list/policy/current policy, non-disabled policy and
   available pinned module, and a valid template.
2. In one transaction sets `campaigns.status='active'` and materializes one
   `draft` message for every current member of the campaign list (current
   `list_memberships` joined to `contacts`), with:
   - `campaign_id`, `contact_id`, `policy_id` = campaign policy,
     `message_kind` = campaign kind, `sending_domain` = tenant
     `sending_domains[0]` (or null if none; the engine resolves it),
     `state='draft'`, rendered encrypted `subject_enc`/`body_enc`,
     `scheduled_at = now`, `attempt_count = 0`, `approved_by/at = NULL`.
   - Materialization is idempotent per `(campaign, contact)`: a retry never
     creates a second message for the same campaign/contact; no messages are
     created for contacts already materialized.
   - A contact whose render exceeds a hard bound gets a `held` message with
     the encrypted render available and `error='render_limit_exceeded'` plus
     audit `message.held`; other contacts still get `draft` messages. A held
     message is never leased (and approval re-checks the bounds, §4.2).
3. Does **not** approve any message. Approval is always a separate operator
   action (R8). No messages are created for an empty list (campaign becomes
   active with zero messages; UI explains).
4. After activation, `list_id`, `policy_id`, `message_kind`, template and
   rendered fields are immutable for this campaign. To change them, archive
   the campaign and create a new one. A later list policy change does **not**
   rebind this campaign or its messages: each message keeps its original
   `policy_id`, `message_kind` and pinned module version, and approval/
   dispatch re-run the engine against that pinned policy. If the list's
   current policy differs from the campaign's policy, the UI warns and the
   dispatcher/outbox still apply G4's sticky-mark/policy checks; a mismatch is
   held, never silently sent under the new policy.
5. Pause/resume/archive (`POST /campaigns/{id}/pause|resume|archive`) require
   owner/operator, step-up, CSRF, audit. Pause does not change message states.
   Archive does not delete messages or ledgers; no new leases/approvals.
6. At lease time the worker API/dispatcher verifies the contact is still a
   member of the campaign list. If not, the message is set `held`
   (`error='list_membership_removed'` or equivalent G5 reason, audit
   `message.held`), never leased; an operator may re-add and explicitly
   re-approve. This prevents list removal from being silently ignored.

### 3.5 Preview

`GET /campaigns/{id}/preview` (and optional `?contact_id=`) is read-only and
requires an authenticated session (viewer allowed). It renders on the fly with
the same renderer/footer for the selected contact or the first few list
members; it creates/updates no message, takes no claim, calls no compliance
decision, and logs no recipient/content. It shows merged subject and complete
letter body, the footer, sender identity and any missing-variable fallbacks.
Recipient email is shown only to the authenticated tenant operator. The page is
`no-store`. Edit/approval screens link to it.

## 4. Operator approval (single and batch)

### 4.1 Access and protection

- Owner and operator memberships may approve; viewer is read-only (403). The
  existing session/tenant binding and repository scoping apply.
- Every G5 portal mutation (campaign create/edit/activate/pause/resume/archive,
  approval single/batch, token create/rotate/revoke, allowlist add/remove,
  pacing save) requires recent step-up and CSRF/Origin checks. HTML uses the G2
  step-up page with a safe same-origin `next`; JSON gets 403
  `step_up_required`. No G5 mutation happens on GET.
- Batch approval is bounded to at most 100 messages per request; the UI
  paginates/selects subsets. A batch is a per-message sequence, not one giant
  transaction: each message's guard/assess/state commit is independent, and
  the response/page reports approved/refused/held counts and per-message safe
  reasons. A failure on one message never approves another accidentally.

### 4.2 Single approval flow

`POST /messages/{id}/approve` (owner/operator, step-up, CSRF):

1. Load the message in the tenant repository; require campaign `active` and
   message state in `draft`, `held` or `pending_review` (explicit operator
   retry after a hold/review). `approved` already is an idempotent no-op
   (return current approved state); `dispatched|sent|possibly_sent|failed|
   replied` are refused (409 `invalid_state`) — approval never rewinds a send.
   Re-check the G5 hard bounds (rendered subject 1–200, complete letter body
   ≤ 10,000) and that the contact is still a member of the campaign list; if
   not, refuse (409 `invalid_state`) and keep/create the appropriate G5 hold
   (`render_limit_exceeded`/`list_membership_removed`). A G4-held message may
   be re-approved when the operator explicitly retries; a G5 structural hold
   requires the contact/data condition to be fixed first.
2. Run `guard_content(message.id)` first. If `ok` is false or the outcome is
   held, stop; the message is `held`; record safe audit
   `message.approval_refused` (guard reasons/decision, ids only). Do **not**
   call `assess_message` and do not take a claim.
3. Run `assess_message(message.id)`. Outcomes:
   - `allowed=True`, state sendable (not `held`/`pending_review`) → proceed;
   - `held` or `pending_review` → stop; the engine already set the state and
     recorded explanation/source ids; record safe audit
     `message.approval_refused` with reason/decision. `pending_review` stays
     `pending_review`; an operator may re-run approval later, but G5 cannot
     override a module's `require_approval` or a hold.
4. In a short G5 transaction set the message `approved`, `approved_by` =
   operator user id, `approved_at = now`, `scheduled_at = now`,
   `attempt_count = 0`, clear any prior `error`, and write tenant audit
   `message.approved` (message/campaign/policy ids, module id/version, safe
   outcome fields; never recipient/content). The conditional update must
   require the pre-approval state; if another action changed it, re-read and
   refuse safely rather than overwrite.
5. For a mandatory `consent_request`, the one-shot claim was taken by step 3
   (`assess_message` at approval/assessment) and is reused idempotently. A
   claim taken at approval for a message that later cannot be approved (crash
   or concurrent change) remains live; re-approval reuses it, and no other
   message can use it. This is fail-closed.

### 4.3 Batch approval

`POST /campaigns/{id}/approve` with a bounded list of message ids (or the
current eligible draft page); CSRF/step-up; owner/operator. The server filters
to messages of this tenant/campaign, applies §4.2 to each selected message,
and returns/renders per-message results. It never approves messages the
operator did not select (no "approve all" server default beyond the explicit
bounded list the UI submits). Auditing is per message; no batch shortcut
skips guard/assess/claim.

### 4.4 No autopilot

There is no auto-approval by a campaign activation, scheduling, dispatcher,
worker, importer, template change or background job. The only code path that
sets `approved` is an authenticated owner/operator approval action. The
dispatcher may re-run `guard_content`/`assess_message` on already-approved
messages, which can only move them to `held`/`pending_review`, never to
`approved`.

## 5. Pacing, leases, dispatcher and outbox

### 5.1 Tenant pacing settings

Stored in `settings` under key `pacing` as JSON:
`{"per_hour": 20|50|100, "daily_cap": int, "timezone": IANA name}`.

- Defaults from environment: `LARCOMBE_HOURLY_PACE` (default 20; must be one
  of 20/50/100; all three presets are permitted and are the only values),
  `LARCOMBE_DAILY_CAP` (default **200**; range 1–10,000), `LARCOMBE_TENANT_TIMEZONE`
  (default `UTC`; validated with `zoneinfo`). A tenant settings row can select
  a different allowed preset/daily cap/timezone through the guardrails UI;
  saving requires owner/operator, step-up, CSRF, audit `pacing.updated`.
- Minimum spacing between leases for a tenant: `3600 / per_hour` seconds —
  20 → 180 s, 50 → 72 s, 100 → 36 s. No burst, no credit accumulation: the
  gate is `now >= max(dispatched_at for this tenant) + spacing`; a long idle
  period does not release a burst.
- Daily cap: count distinct messages whose latest `dispatched_at` falls in the
  tenant-local calendar day (timezone from the setting). If count >=
  `daily_cap`, no lease. A retry of the same message on the same day does not
  consume another daily-cap unit, but it does consume a pacing slot and counts
  as another attempt. (Daily-cap units are messages, not SMTP attempts; the
  attempt cap bounds retries.)
- One outstanding lease per tenant: if any message for the tenant is
  `dispatched` with `lease_expires_at > now`, no new lease; expire/reap first.
  Thus at most one message is in flight per tenant even with several tokens.
- All pacing/lease decisions serialize on a tenant advisory transaction lock
  (`pg_advisory_xact_lock(hashtextextended('larcombe:dispatch:' || tenant_id, 0))`).

### 5.2 `larcombe dispatch` process

New CLI command `larcombe dispatch` (runtime `LARCOMBE_DATABASE_URL`
`larcombe_app`, never the admin URL; `--once` for one pass, otherwise a loop
with interval `LARCOMBE_DISPATCH_INTERVAL_SECONDS`, default 15 s). It is the
**pre-flight re-assessor and lease-expiry reaper**, not a lease point:

1. **Reap expired leases** for active tenants (and any tenant with a
   `dispatched` lease): for every message `state='dispatched' AND
   lease_expires_at <= now`, atomically transition it to `possibly_sent` and
   call `engine.handle_event("message_sent", message_id, delivery_outcome=
   "possibly_sent")` so the claim is consumed and a POPIA hold is created (or
   the engine's fail-safe baseline runs). Set `error='lease_expired'` or a
   safe equivalent; audit `message.possibly_sent` reason `lease_expired`.
   Never set it back to `approved`/`dispatched`. This is idempotent under a
   conditional UPDATE `WHERE state='dispatched' AND lease_expires_at <= now`.
2. **Pre-flight approved due messages** (bounded per tenant per pass, e.g. the
   next `LARCOMBE_PREFLIGHT_BATCH` = 20): require campaign `active`, contact
   still a list member, message `approved`, `scheduled_at <= now`; run
   `guard_content` then `assess_message` so held/pending_review messages are
   moved before a worker fetch. It never sets `approved`, never leases, never
   consumes/releases directly; it may only make messages less sendable.
3. It skips suspended/terminated tenants and paused/archived campaigns.
4. All engine/audit effects use the tenant-bound runtime session; no raw PII.

`outbox/next` also invokes the same expiry reaper for its tenant before
leasing, so leases cannot remain stuck if the dispatch process is not running.
The same reaper may be called by an operator CLI `larcombe dispatch --once`.

### 5.3 `GET /api/v1/outbox/next` — the single lease point

Authentication/permissions in §7. Tenant from token only; request body none.
Steps, in order:

1. Resolve token → tenant; require tenant `active` (else 403
   `tenant_inactive`), scope `outbox:read`, IP allowlist, rate limit.
2. Reap expired leases for this tenant (§5.2).
3. Under the tenant advisory lock (or a read before the lock, then re-check
   inside), check one-outstanding-lease and pacing/daily-cap gates. If not
   allowed → 204 (with optional `Retry-After` seconds until the next slot or
   lease expiry; `Cache-Control: no-store`).
4. Select the candidate: `messages.state='approved'`, tenant-bound, campaign
   `active`, `scheduled_at IS NULL OR scheduled_at <= now`, non-null encrypted
   subject/body, contact still in the campaign list; ordered by
   `scheduled_at NULLS FIRST, id` limit 1. (The pre-flight may have moved bad
   ones; the endpoint still re-runs both compliance checks.)
5. For the candidate, run `guard_content(message.id)` then
   `assess_message(message.id)` (each is its own engine transaction and is
   idempotent for an existing claim). If either is not sendable, it is now
   `held`/`pending_review`; continue with the next candidate up to a small
   bound (e.g. 5 candidates per request). A guard failure must not take a
   claim; assess does the claim for `consent_request`. The message must still
   be `approved` (engine leaves an allowed approved message in `approved`).
6. Lease transaction under the advisory lock: re-check pacing/outstanding
   lease and campaign/membership; decrypt subject/body; conditional
   `UPDATE messages SET state='dispatched', dispatched_at=now,
   lease_expires_at=now + lease_ttl, attempt_count=attempt_count + 1,
   idempotency_key=:lease_key, next_available_at=now + spacing,
   error=NULL WHERE id=:id AND tenant_id=:t AND state='approved' RETURNING ...`
   (row count 1; if 0 another caller won → retry next candidate / 204). Set
   the lease key as `lease:<uuid>` (unique per tenant). Write tenant audit
   `message.dispatched` (message/campaign/policy ids, attempt, lease expiry,
   next slot, worker token id; no PII/content) in the same transaction, and
   record the dispatch/compliance event as required by the engine. Commit.
7. Decrypt already held in memory; build and return 200
   `{id, to, subject, body, letter_body, headers: {"X-Msg-Ref": "<message
   uuid>"}, next_available_at, attempt, idempotency_key, lease_expires_at}`
   (`body` and `letter_body` are the complete letter body, §3.2). `to` is the
   contact's exact email; `subject`/`body` are plain text; no other recipient
   data. `next_available_at` and `lease_expires_at` are UTC ISO-8601 strings;
   `attempt` is `attempt_count` after the increment (1-based). Do not include
   policy config, module text, contact id, raw error or internal tokens.
8. If decryption/rendering fails after the lease update, the message is set
   `held` (`error='render_failed'`), audited, and the response is 204/500
   without sending; never return a partial message. Eligibility normally
   guarantees non-null ciphertext.
9. Response headers: `Cache-Control: no-store`, no ETag; no session cookie;
   no redirects.

204 means "nothing to lease now" (no approved/due work, pacing, outstanding
lease, suspended tenant checked earlier, or all candidates held). A 204 MUST
not be interpreted as a failure; the Sender App sleeps (Retry-After if present,
else poll interval). A 200 lease is exclusive: a second simultaneous fetch
either sees the outstanding lease/next pacing slot and gets 204, or loses the
conditional update and tries another/204. Exactly one worker gets the message.

### 5.4 Lease expiry and late reports

- Lease TTL default **120 s** (`LARCOMBE_LEASE_SECONDS`, range 30–3600); no
  heartbeat at G5. A slow send beyond TTL becomes `possibly_sent` at expiry;
  a late `sent` report still confirms it to `sent` (§6.3), so no duplicate is
  resent.
- On expiry the reaper (dispatcher or outbox pre-step) sets the message
  `possibly_sent`, consumes the claim via `handle_event(message_sent,
  possibly_sent)` (POPIA consent_request hold created), audits, and makes it
  visible in the review queue. It is never re-leased, never reset to
  `approved`, and never auto-retried.
- Replayed/duplicate reports use idempotency (§6).

### 5.5 State transition table (G5-owned unless noted)

| From | Trigger | To | Engine call / notes |
|---|---|---|---|
| draft/held/pending_review | operator approve, guard ok, assess sendable | approved | `assess_message` may have claimed; set approved_by/at; audit |
| draft/held/pending_review | operator approve, guard/assess not sendable | held/pending_review (engine sets) | no approval; audit refusal; no claim on guard failure |
| approved | outbox lease | dispatched | attempt_count++, lease/idempotency/next slot; audit `message.dispatched` |
| dispatched | delivery `sent` | sent | delivery event sent; `handle_event(message_sent, provider_accepted)`; sent_at/provider id |
| dispatched | delivery `failed`, definitive=true | approved (retry) or failed (terminal) | delivery event failed definitive=true; `handle_event(delivery_failed)` releases claim; retry requires attempts<max and active campaign; schedule backoff; audit |
| dispatched | delivery `failed`, definitive=false/omitted | possibly_sent | delivery event failed definitive=false; `handle_event(message_sent, possibly_sent)`; no retry; review |
| dispatched | lease expiry reaper | possibly_sent | `handle_event(message_sent, possibly_sent)`; review; never re-leased |
| possibly_sent | late delivery `sent` | sent | confirm; `handle_event(message_sent, provider_accepted)` (claim already consumed; idempotent); audit |
| possibly_sent | late delivery `failed` definitive=true | possibly_sent (stays) | record event; `handle_event(delivery_failed)` (claim already consumed → no release/no retry); review |
| sent | G6 reply / opt-out | replied | G6, not G5 |
| any non-sendable | G4 engine | held/pending_review | G4 owns; G5 never leases |

`failed` is terminal for the Sender App; a later `failed` report with a
different key does not retry (409 `idempotency_key_mismatch`). `sent`/`replied`
are never rewound to `approved`. `replied` is never set by G5.

## 6. Delivery reporting API

### 6.1 `POST /api/v1/delivery` request

Authentication/permissions §7; body must be JSON (`Content-Type:
application/json`), max 64 KiB raw, no unknown fields, no nested objects.
Payload:

```json
{
  "message_id": "<uuid>",
  "status": "sent" | "failed",
  "definitive": true | false,
  "provider_message_id": "optional opaque string",
  "error_code": "optional short code",
  "error": "optional sanitized error text",
  "idempotency_key": "lease:<uuid>"
}
```

- `message_id` required UUID string; lookup is tenant-scoped; a message in
  another tenant is 404 `not_found` (no existence leak).
- `status` required `sent|failed`.
- `definitive` optional boolean; for `failed` default **false** (ambiguous) —
  fail closed. For `sent` it must be absent or true; `sent` with
  `definitive=false` is a validation error (422). Only `failed` +
  `definitive=true` is a definite pre-acceptance refusal.
- `provider_message_id` optional string ≤ 255, no CR/LF/control chars; the
  Sender App normally reports its generated `Message-ID`.
- `error_code` optional token `[a-z0-9_]{1,64}` (for example `smtp_5xx`,
  `timeout_after_data`, `auth_failed`), stored/audited; `error` optional
  string ≤ 500 after sanitization (strip CR/LF/control chars, redact email-
  shaped substrings and any credential-looking values; never carry body/HTML/
  recipient list). Never log or audit raw `error` text; `messages.error` and
  `delivery_events.raw_json.error` hold only the sanitized value.
- `idempotency_key` required string 1–200; must equal the current
  `messages.idempotency_key` for a new report on that message (the lease key
  returned by outbox/next; a mismatch is 409 `idempotency_key_mismatch`). A
  replay of an already-recorded key matches the existing `delivery_events` row
  first, independent of the current message key.
- Wrong Content-Type → 415 `json_required` (or 400 for malformed JSON);
  oversized → 413; schema/validation → 422 with a generic safe message. No
  form data, no query-string fallback.

Duplicate/idempotency rules:

| Existing state/key | Result |
|---|---|
| key already in `delivery_events` for this tenant and same payload (message/status/definitive/provider id match) | 200 `{ok:true, message_id, state, attempts, idempotent:true}`; no new event, no second state change; re-invoke the matching engine event idempotently to heal a crash after commit |
| key already exists but payload contradicts (different message/status/definitive/provider id) | 409 `idempotency_conflict`; no change |
| key not in `delivery_events` and not equal to the current `messages.idempotency_key` | 409 `idempotency_key_mismatch`; no change (covers a new guessed/stale key in any state) |
| current lease key, state not `dispatched`/`possibly_sent` (e.g. `draft`, `approved`, `held`, `pending_review`, `sent`, `replied`, `failed`) | 409 `invalid_state` for a report that would change state (a post-acceptance `failed` on `sent`/`replied` is not a pre-acceptance refusal); a valid replay of a recorded key is handled by the first two rows before this check |
| current lease key, state `dispatched` | normal path §6.2 |
| current lease key, state `possibly_sent`, status `sent` | late confirmation → `sent` |
| current lease key, state `possibly_sent`, status `failed` | record failed report; stay `possibly_sent`; engine `delivery_failed` (no release if consumed), no retry |

All idempotency comparisons are tenant-scoped and use the `(tenant_id,
idempotency_key)` unique constraint; concurrent identical posts serialise on
that constraint (one insert wins; the loser re-reads and returns the idempotent
result or conflict).

### 6.2 Normal delivery semantics

- **`sent`** (state `dispatched` or late `possibly_sent`):
  1. Insert `delivery_events` (`status='sent'`, `definitive=true` or null,
     `provider_message_id`, key, sanitized raw JSON; no body/PII).
  2. Update message: `state='sent'`, `sent_at=now`, `provider_message_id` (if
     supplied), `error=NULL`, `lease_expires_at=NULL`; audit
     `message.sent` (ids, attempt, provider id presence, key hint; no PII/content).
  3. Commit, then call `handle_event("message_sent", message_id,
     delivery_outcome="provider_accepted")` (§6.4).
  4. Return 200 `{ok:true, message_id, state:"sent", attempts, idempotent:false}`.
- **`failed`, `definitive=false`/omitted** (ambiguous, state `dispatched`):
  1. Insert `delivery_events` (`status='failed'`, `definitive=false`, error
     code, sanitized error, key).
  2. Update message: `state='possibly_sent'`, `sent_at=NULL`,
     `error`=sanitized text or `error_code` (or `ambiguous_delivery`),
     `lease_expires_at=NULL`; audit `message.possibly_sent` reason
     `ambiguous_delivery`.
  3. Commit, then `handle_event("message_sent", message_id,
     delivery_outcome="possibly_sent")`: consumes claim, creates POPIA hold
     for consent_request; never releases; no retry.
  4. Return 200 `{ok:true, message_id, state:"possibly_sent", attempts,
     idempotent:false}`.
- **`failed`, `definitive=true`** (state `dispatched`):
  1. Insert `delivery_events` (`status='failed'`, `definitive=true`, error
     code, sanitized error, key).
  2. Set message `error` (sanitized); decide retry:
     - `attempt_count < max_attempts` (default 3) **and** campaign `active`:
       set `state='approved'`, `scheduled_at = now + backoff`,
       `lease_expires_at=NULL`, keep `approved_by/at`, leave `attempt_count`
       (the next lease increments it); audit `message.retry_scheduled` with
       next time and attempt.
     - otherwise: set `state='failed'`, `lease_expires_at=NULL`, audit
       `message.failed` (attempts exhausted or campaign not active).
  3. Commit, then `handle_event("delivery_failed", message_id=...)`. The
     definitive failed row is now persisted, so `_release_message_claim`
     releases the claimed one-shot; if the module fails, the engine's
     fail-safe baseline still sees the committed evidence and releases.
  4. Return 200 `{ok:true, message_id, state, attempts, idempotent:false}`.
- Retry parameters: `LARCOMBE_DELIVERY_MAX_ATTEMPTS` total attempts (default
  **3**: one initial + two retries; range 1–5), `LARCOMBE_RETRY_BACKOFF_SECONDS`
  base (default **300** s; delay = base × 2^(attempt-1), capped at 3600 s).
  A retry that is reassessed may be held/denied by G4 (no automatic send); a
  retry after release creates a fresh claim for the same message when the
  module requests one (ADR 0003 rule); the leased message id stays the
  same.
- `possibly_sent` is never returned to `approved` by any retry path.

### 6.3 Late reports after lease expiry

- If the reaper already set `possibly_sent` and consumed the claim, a late
  `sent` report with the attempt's idempotency key (still the current
  `messages.idempotency_key`) is accepted: insert the sent delivery event, set `sent`,
  `sent_at`, provider id, clear error, audit, call
  `handle_event(message_sent, provider_accepted)`. The claim is already
  consumed; the engine call records the event and `set_send_hold` is
  idempotent (existing hold). No release ever.
- A late `failed` + `definitive=true` while `possibly_sent`: record the failed
  event, keep `state='possibly_sent'` (do not auto-retry; visible to the
  operator), call `handle_event(delivery_failed)`. If the claim was already
  consumed the engine refuses release and leaves it consumed; if a race left
  it claimed with persisted definitive evidence, the engine may release per
  its normal rule, but the message is still not retried. Operator review
  decides any follow-up, and any new send still needs approval and G4 checks.
- A late `sent` after a definite-failure retry was leased (old attempt key no
  longer current): old key match against `delivery_events` only succeeds if
  that old attempt had a recorded event; otherwise it is
  `idempotency_key_mismatch`/409 and the old attempt's evidence is lost, not
  applied to the new attempt. This is why the Sender App must report promptly
  and persists its journal. The retry's new lease has a new key.

### 6.4 Transaction boundary between G5 and the G4 engine

ADR 0006 §4/§6.3 says `handle_event` is called "in the same transaction as the
message-state update". G4's `handle_event` fail-safe path calls
`session.rollback()` and then applies the core baseline in a fresh
transaction. If G5 shared that session, a module exception on `delivery_failed`
would roll back the just-inserted definitive `delivery_events` row and the
message state, so the engine's release check would see no evidence and the
"release even if the module fails" guarantee would be lost; a `sent` state
would also be lost.

Therefore ADR 0007 **clarifies and narrows** that phrase for G5:

1. G5 performs the delivery `INSERT`, message state update and G5 audit in its
   own short transaction and **commits** it.
2. G5 then calls `ComplianceEngine.handle_event(...)` in a separate
   transaction (same request), in this order: `sent` →
   `message_sent(provider_accepted)`; ambiguous `failed` →
   `message_sent(possibly_sent)`; definitive `failed` → `delivery_failed`;
   lease expiry → `message_sent(possibly_sent)`; late sent → `message_sent(provider_accepted)`.
3. The engine call is idempotent at the ledger level. On a module failure its
   fail-safe baseline runs and its audit/events are recorded; the G5 state and
   delivery event are already durable, which is exactly what the release and
   hold rules require.
4. If the process dies between the two transactions, the G5 state/event is
   durable and the ledger is conservative (claim still claimed/consumed, no
   new send allowed). Replaying the delivery report (same key or a late sent
   while `possibly_sent`) re-invokes the engine event and heals the ledger;
   the G5 delivery handler MUST do this on the idempotent replay path.

This is a deliberate reconciliation with ADR 0006, not a second write path: the
engine remains the only writer of claims, holds, consent, suppression and
compliance events.

## 7. Worker authentication, scopes, allowlist and rate limits

### 7.1 Bearer token middleware

- `Authorization: Bearer <raw>` only (no cookie, query, form or basic auth).
  Parse strictly; missing/malformed/unknown/revoked token → 401 generic
  `worker_auth_required` (no distinction that helps token guessing; no raw
  token in response/log/audit). Resolve by `token_hash` index; tenant is taken
  from the token row, never from the request.
- Missing required scope → 403 `insufficient_scope`. Scope mapping:
  - `GET /api/v1/outbox/next` → `outbox:read`
  - `POST /api/v1/delivery` → `delivery:write`
  - `POST /api/v1/whoami` → any valid token (no scope required)
  - `POST /api/v1/replies` (G6) → `replies:write` (defined now, no route at G5).
- Tenant `/healthz`/portal routes are not worker routes; worker tokens cannot
  authenticate a portal session and portal cookies cannot authenticate worker
  routes (dependency separation + no cookie fallback).
- Tenant `suspended`/`terminated` → 403 `tenant_inactive` for every worker
  route; no data, no lease. (Token resolution may read the tenant status row
  before tenant data.)
- Client IP: same `client_ip()` trusted-proxy resolver as G2/ADR 0004
  (`request.state.client_ip` set by middleware; `/api/v1/` is exempt from the
  portal `ADMIN_ALLOWED_IPS`). Check against `worker_ip_allowlist` rows for the
  tenant; empty list or no match → 403 `ip_denied`. Denial audits tenant
  `worker.ip_denied` (actor_type `worker`, actor_id token id, no PII;
  ip is the audit row's `ip` column / safe `path`; no token). Portal routes
  keep their own allowlist; worker allowlist never affects the portal.
- `whoami` is token-authenticated, rate-limited, and **not** subject to the IP
  allowlist (so an operator can learn the worker's egress IP before adding
  it). It returns only `{tenant_id, token_id, token_name, scopes, client_ip,
  allowed, allowlist_count, rate_limit_per_minute}`; no tenant business
  data. This is a deliberate difference from the sender proposal's allowlist-gated
  recommendation.
- Every authenticated worker request updates `last_used_at` (best effort, dirty
  update allowed); token use is not audited per poll (avoids audit flooding),
  but token create/rotate/revoke and IP denials are audited.
- Revocation takes effect immediately (token row checked each request). Raw
  tokens are shown once in the portal and never retrievable; logs/audit never
  contain raw token or hash.

### 7.2 Rate limit and body limits

- Per-token fixed-window rate limit **60 requests per 60 seconds** default
  (`LARCOMBE_WORKER_RATE_LIMIT_PER_MINUTE`, 1–600); enforced atomically on the
  token row (`rate_window_started_at`, `rate_window_count`) before handler
  work. Over limit → 429 with `Retry-After` and generic error `rate_limited`.
  This is per token, not per tenant; the tenant also has the one-outstanding-
  lease and pacing gates. No burst token bucket at G5 (deliberate simpler
  fixed window; 60/min is far above normal polling and bounded by token auth).
- Worker POST bodies: JSON only, max 64 KiB, strict object, no unknown keys,
  no nested objects; 415 for non-JSON, 413 oversized, 400 malformed, 422
  validation. Error envelope: `{"error":"<code>","message":"<generic safe
  message>"}`; no stack traces, SQL, token or tenant data. Cross-tenant
  message id → 404 `not_found`.
- Responses: `Cache-Control: no-store`, no ETag, no cookies, no redirects;
  JSON UTF-8. GET/204 no body; 429/4xx generic.
- Per-token rate limiting state is operational only (no audit row per 429 by
  default to avoid log amplification; denial counters may be exposed in
  metrics later). G7 hardens rate-limit tuning.

### 7.3 Token lifecycle in the portal

- Guardrails/worker-token page (`/settings/workers` or equivalent) lists
  tokens by name, hint, scopes, created, last used, revoked state; owner/
  operator can create (name + scopes; default `outbox:read` + `delivery:write`;
  `replies:write` selectable for G6), rotate (new raw token, old revoked,
  same name/scopes, `rotated_from`), and revoke (one-way, optional reason).
  Every action requires step-up + CSRF and writes audit
  `worker_token.created|rotated|revoked` (token id, hint, scopes, actor; never
  raw token/hash). The raw token is displayed once in a `no-store` response
  and never stored in logs/audit/DB.
- `worker_ip_allowlist` editor on the same settings page (tenant-wide): list
  CIDRs/notes; add IP/CIDR (validated/normalised, max 50 entries per tenant,
  duplicate conflict); remove with confirmation; empty list warning that all
  workers are blocked. Owner/operator + step-up + CSRF; audit
  `worker_allowlist.added|removed` (cidr, note; no tokens). The page shows the
  current portal request's client IP and a `whoami` hint for the Sender App
  egress IP.
- Pacing guardrails (`/settings/guardrails` or equivalent): per-hour preset
  (20/50/100), daily cap, timezone; save owner/operator + step-up + CSRF;
  audit `pacing.updated` (old/new per_hour, daily_cap, timezone). Read-only
  for viewer.

## 8. Sender App contract (`larcombe-sender`)

### 8.1 Package and configuration

`packages/sender-app` gains a console script **`larcombe-sender`** (subcommands
`run` and `doctor`, `--config PATH`, `run --once` for one cycle) and keeps
`python -m larcombe_sender`. Runtime dependency: `httpx`; SMTP/IMAP use the
standard library (`smtplib`, `imaplib`, `email`, `ssl`). No inbound listener,
no web server, no database. Configuration is TOML, mode 0600 (doctor/run
refuses group/world-readable config), path default `~/.config/larcombe-sender/
config.toml` (overridable):

```toml
[control_plane]
url = "https://larcombe.example"          # https; http only for loopback tests
timeout_seconds = 15
verify_tls = true                         # false only for loopback tests

[sender]
from = "Acme <hello@tenant.example>"
reply_to = "hello@tenant.example"         # optional

[provider]
type = "smtp"
host = "smtp.example"
port = 587
transport = "starttls"                    # implicit_tls | starttls | none
username = "apikey"
password_env = "LARCOMBE_SMTP_PASSWORD"   # name only; secret never in config

[worker]
token_env = "LARCOMBE_WORKER_TOKEN"       # name only; raw token never in config
poll_seconds = 15
max_backoff_seconds = 300
state_dir = "/var/lib/larcombe-sender"    # 0700; journal files 0600

[imap]                                    # parsed/validated now; active at G6
enabled = false
host = ""
port = 993
transport = "implicit_tls"
username = ""
password_env = "LARCOMBE_IMAP_PASSWORD"
```

- Secrets (worker token, SMTP password, IMAP password) come from the named
  environment variables only; config contains variable names, not secrets.
  The control plane never receives `password_env` values. The config never
  stores the raw token.
- `transport` values: `implicit_tls` (SMTPS; default port 465, `ssl` context
  with certificate verification), `starttls` (default 587, `STARTTLS` required
  with certificate verification; refuse plaintext if STARTTLS is unavailable),
  `none` only when host is loopback (`localhost`, `127.0.0.1`, `::1`) for
  local capture/tests; doctor/run refuse `none` for any other host and refuse
  `verify_tls=false` unless the control-plane host is loopback. `imap.enabled`
  must be false at G5 (doctor reports IMAP is not active until G6; the section
  is parsed/validated for forward compatibility, and no IMAP connection is
  opened at G5).
- No logs of token, password, body, recipient, subject or provider response
  containing secrets; log message id/attempt/outcome only at info/debug with
  redaction. HTTP client: TLS verification on by default, **no redirects**
  (`follow_redirects=false`), bounded timeouts.

### 8.2 Loop and journal

Single-threaded, one message at a time; no concurrent sends, no parallel
fetches. Per cycle:

1. **Replay pending journal entries first** (`state_dir/reports/*.json`, 0600,
   atomic write+fsync+rename): each journal entry has message_id, attempt,
   idempotency_key, status (`sending|sent|failed`), definitive,
   provider_message_id, error/error_code, created_at; never subject/body/
   recipient/password/token. A `sending` entry found on startup (crash during
   SMTP) is converted to `failed` + `definitive=false` (ambiguous) and
   reported; it is never resent. POST `/api/v1/delivery` with the same
   idempotency_key and payload, exponential backoff on network/5xx/timeouts;
   2xx → delete/retire journal entry; 409 `idempotency_conflict` → stop and
   log actionable warning (do not loop); 409 other → log/stop; 401/403 →
   exponential backoff and re-auth/config warning (do not busy-loop); 404 →
   log and retire/flag for operator (do not retry forever).
2. `GET /api/v1/outbox/next` with `Authorization: Bearer $LARCOMBE_WORKER_TOKEN`.
   - 204: sleep `max(poll_seconds, Retry-After if present)` and continue.
   - 200: parse `id,to,subject,body,letter_body,headers,next_available_at,
     attempt,idempotency_key,lease_expires_at`. Send this leased message
     **immediately** (steps 3–5); do not wait for `next_available_at` before
     sending — it is the tenant's next-fetch pacing slot (`now + spacing`,
     e.g. 180 s at 20/h) and the lease TTL (default 120 s) is shorter, so
     sleeping first could expire the lease. Do not fetch another message
     while this one is in flight.
   - other status: 429/5xx → exponential backoff with jitter; 401/403 →
     backoff and stop/warn (bad token/allowlist); 4xx → log and backoff.
3. **Build the SMTP message** as plain text UTF-8, no HTML/multipart/attachment:
   `From` from sender config, `To` from `to`, `Reply-To` if configured,
   `Subject` from response, `Date`, `Message-ID` generated per attempt
   (`<uuid@from-domain>`), `X-Msg-Ref` from `headers` (exact, never invented),
   and the body from `letter_body` (canonical; at G5 `body` is identical).
   Use `email.message.EmailMessage` with `set_content(letter_body, subtype=
   "plain", charset="utf-8")`; do not set HTML alternative. Do not alter the
   approved text (no footer injection, no link rewriting, no tracking).
4. **Write the journal entry `sending` before SMTP** (0600, fsync). Then SMTP
   send with configured transport/auth timeout. Classify:
   - provider accepted (positive reply after DATA) → journal `sent`, status
     `sent`, `provider_message_id` = generated `Message-ID` (or provider id if
     the SMTP response supplies one; at least the Message-ID), report.
   - definite pre-acceptance refusal (connect/auth/TLS/MAIL/RCPT failure or
     non-2xx DATA reply before acceptance) → status `failed`, `definitive=true`,
     error_code short, sanitized error text (no secrets/body/recipient).
   - timeout, disconnect, exception during/after DATA, or ambiguous reply →
     status `failed`, `definitive=false` (or omit; server defaults false).
     Never resend this message; server marks `possibly_sent`.
5. Persist the result in the journal, POST `/api/v1/delivery`, retire on 2xx
   as in step 1. Then sleep `max(poll_seconds, next_available_at - now)` before
   the next fetch (the pacing wait belongs here, after the send/report). If no
   next_available_at, poll.
6. On SMTP network errors before any DATA/acceptance, follow the same journal/
   report/backoff path (status failed definitive=true or ambiguous as above);
   on control-plane 5xx/network errors, exponential backoff (base 1 s ×2 up to
   `max_backoff_seconds`, jitter) and retry the pending report; do not fetch
   new work while a report is pending. No busy loops; no unbounded memory.
7. If `run --once` is given, perform at most one fetch/send/report cycle (and
   pending replay) and exit with a status; used by tests and the manual
   runbook.

The journal is a local at-least-once report mechanism, not a message store:
it never contains body/recipient/subject or credentials. If the journal file
is lost, the message remains `dispatched` until lease expiry → `possibly_sent`
and is never auto-retried; operator review remains possible.

### 8.3 `doctor`

`larcombe-sender doctor --config PATH` runs read-only checks and exits non-zero
on any failure, printing only redacted config status:

- config parse and 0600 permissions; required sections/fields; `imap.enabled`
  must be false at G5; `none` only on loopback; `verify_tls=false` only on
  loopback; state_dir permissions (0700) and writability; token/password env
  variables **present** (never print values).
- control-plane connectivity: `POST /api/v1/whoami` with the bearer token;
  verifies token auth, tenant active, returns tenant/token/scopes/client_ip/
  allowed; reports `allowed=false` as an actionable failure (not a
  crash) and does not print the token. `whoami` is token-only so a worker can
  be diagnosed before allowlisting; doctor still reports failure until the
  allowlist accepts it.
- SMTP: connect, EHLO, STARTTLS (when configured) with verification, login
  when configured, `NOOP`, `QUIT`; **never** MAIL FROM, RCPT TO, DATA or any
  message content. `implicit_tls` uses SMTP_SSL; `none` only loopback.
- IMAP section: validate fields now; at G5 report inactive/no connection
  (G6 adds the poller and live check).
- Exit codes: 0 all checks passed; non-zero with a redacted summary otherwise.
  No provider password/token/body/recipient is printed or sent to the control
  plane.

## 9. Portal UI

New authenticated, tenant-scoped, server-rendered pages using the existing
layouts/components (`base.html`, `policies` patterns, `auth.js` only; no inline
script/style or `|safe`):

1. **Campaigns** (`/campaigns`) — list with name, status, list/policy,
   message kind, message counts by state; link to create and detail. Viewer
   read-only. Empty state explains module/policy requirement.
2. **Campaign create/edit** (`/campaigns/new`, `/campaigns/{id}/edit`) — name,
   list (shows policy/module), derived kind, subject/body template with
   allowed-variable help; validation errors; save requires step-up/CSRF.
   Preview link; only `draft` editable.
3. **Preview** (`/campaigns/{id}/preview`) — rendered subject, complete letter
   body with footer, recipient/sender context; no message/claim creation; can
   pick a contact from the list; read-only; no-store.
4. **Campaign detail / approval** (`/campaigns/{id}`) — status/actions
   (activate, pause, resume, archive; step-up/CSRF), message table with state,
   recipient display name/email (operator-authorised), subject preview, guard/
   assess decision summary (reason code, explanation, citations from
   compliance_events for held/pending_review), checkboxes for batch approval
   (bounded), per-message approve button, results/refusal messages. No
   autopilot, no "approve all in background".
5. **Review queue** (`/review`) — `possibly_sent` messages (plus links/
   filters for held/pending_review and failed), showing campaign, recipient
   (operator UI), message id, attempt, dispatched/lease expiry, last delivery
   event status/definitive/provider id, sanitized error_code/error; no retry
   control, no approve control for possibly_sent; pause-campaign link. Explain
   that possibly_sent is never auto-retried and needs human review.
6. **Worker tokens** (`/settings/workers`) — list tokens (name, hint, scopes,
   created/last used/revoked), create form (name, scopes; default
   outbox:read+delivery:write), one-time raw token panel (no-store, copy by
   selection; no persistence), rotate/revoke confirmation; step-up/CSRF;
   audit. Never show a previously created raw token.
7. **Guardrails / worker IP** (`/settings/guardrails`) — pacing preset
   (20/50/100), daily cap, timezone; current portal client IP; allowlist
   add/remove CIDR/note; `whoami` diagnostic hint; empty-allowlist warning.
   Step-up/CSRF; audit. Viewer read-only.
8. **Message detail** (read-only) — state, campaign, recipient, subject/body
   preview (authorised operator), compliance decisions/citations from
   `compliance_events`, delivery events (sanitized), audit link; no send/
   retry override. Review queue links here.

All pages: autoescape on; user/tenant content never marked safe; no raw
recipient/content in audit; UI forms include CSRF; no GET mutates; error pages
use existing templates; `custom.css` remains loaded last and the default
`style.css` is updated only with additions; pagination/caps (campaigns 25,
messages 50) and server-side tenant scoping; 404 for cross-tenant ids.

## 10. Audit, events and PII

Tenant-scoped audit actions added by G5 (actor `user` for portal, `worker` for
worker-triggered lease/delivery, `system` for dispatcher/reaper):

- `campaign.created`, `campaign.updated`, `campaign.activated`,
  `campaign.paused`, `campaign.resumed`, `campaign.archived`
- `message.approved`, `message.approval_refused`, `message.dispatched`,
  `message.sent`, `message.possibly_sent`, `message.retry_scheduled`,
  `message.failed`, `message.held` (G5 membership/render holds)
- `worker_token.created`, `worker_token.rotated`, `worker_token.revoked`
- `worker_allowlist.added`, `worker_allowlist.removed`, `worker.ip_denied`,
  `pacing.updated`
- `worker.auth_failed` (global, anonymous/system, no token) for invalid
  bearer attempts; token hash/prefix may be omitted entirely.

Audit snapshots use ids, states, counts, module id/version, reason codes,
`error_code`, `definitive`, `attempt_count`, `lease_expires_at`,
`next_available_at`, `worker_token_id`, `token_hint`, `scopes`, `cidr`,
`per_hour`, `daily_cap`, `timezone`, `idempotency_key` (server random, no PII).
`provider_message_id` is **not** put in audit snapshots (a `Message-ID` contains
`@`, and the audit helper rejects email-shaped strings; it is stored in
`messages`/`delivery_events` and shown in the operator UI). The allowlist in
`larcombe_core/audit.py` is extended for these non-PII keys; strings containing
`@` remain rejected. **Never** in audit: recipient email/name/company, subject,
body, template text, raw provider error text, provider credentials, raw token
or token hash, SMTP auth details. `compliance_events` continues to record G4
decisions; G5's `handle_event` calls add the `event.*`/`module_error` rows as
G4 specifies. `delivery_events.raw_json` is sanitized (no body, no recipient,
no credentials; error text sanitized) and append-only.

`messages.subject_enc`/`body_enc` remain ciphertext at rest (FieldCipher with
AAD); raw SQL must show ciphertext. Rendered content is decrypted only in the
worker response over TLS and in the authenticated portal preview/detail; it is
never written to audit, logs or compliance events. Worker tokens are hashed;
allowlist CIDRs are operational config (not PII of recipients).

## 11. Gate G5 tests

All G5 tests are marked `gate_g5`; local `aiosmtpd`/fake providers only, no
real network or email addresses.

### 11.1 Unit

- Template: allowed variables/substitution, unknown/malformed variable
  rejection, missing `first_name`/`company` fallbacks, sender identity
  precedence, footer generation, rendered bounds, plain-text/HTML absence,
  body/letter_body canonical equality.
- Campaign validation: list/policy match, disabled/unavailable, derived kind
  (`consent_request` for one-shot, `sequence` otherwise), forbidden kinds.
- Pacing calculator with injected clock: 20/h = 180 s, 50/h = 72 s, 100/h =
  36 s spacing; daily cap reset at tenant-local midnight/timezone; no burst
  after idle; one outstanding lease; settings validation.
- Token: raw format, HMAC hash/domain separation, scopes CHECK, token hint,
  revocation one-way, rate window increment/limit.
- Delivery: request validation (JSON-only, 64 KiB, unknown fields,
  definitive defaults, error sanitization/redaction), idempotency
  classification, retry/backoff/attempt math, state transitions including
  possibly_sent never retried and late sent.
- Sender App: TOML load/0600/permissions, env secret resolution (no secret in
  config), SMTP mode validation (`none` loopback only), message construction
  (headers, Message-ID, X-Msg-Ref, plain text), outcome classification
  boundary (accept/definite/ambiguous), journal replay/`sending` handling,
  no body/recipient in journal, doctor redaction.

### 11.2 Integration

- Migration 0003: empty → head creates worker tables/columns/indexes/triggers/
  RLS/grants; upgrade → downgrade → upgrade clean; `larcombe_app` cannot
  delete worker_tokens or cross tenant; worker_ip_allowlist RLS; token unique
  and scope CHECK.
- Worker auth matrix: missing/invalid/revoked token 401; scope-mismatch 403;
  suspended/terminated 403; empty allowlist/denied IP 403; allowed IP 200;
  whoami token-only; per-token rate limit 429; non-JSON 415; >64 KiB 413;
  cross-tenant message id 404; portal session cannot call worker routes and
  worker token cannot call portal routes; no cookies; no-store/CSP headers.
- Approval: single and batch through real policy modules: guard failure holds
  and takes **no** claim; assess failure/pending_review not approved; allowed
  consent_request takes one claim at approval; batch only selected messages,
  partial results, per-message audit; viewer 403; missing step-up 403; CSRF/
  origin rejected; status/immutability/pause/archive checks; held re-approval;
  no path sets approved except the operator action.
- Lease/outbox with real DB and injected clock: two simultaneous requests →
  exactly one lease, second 204; approved due selection ordering; one
  outstanding lease; paused/archived campaign, removed membership, held/
  pending_review never leased; conditional update race; response fields
  (decrypted to/subject/body/letter_body, X-Msg-Ref opaque = message UUID,
  next_available_at, attempt, idempotency_key, lease_expires_at); 204
  Retry-After; no-store.
- Pacing: with 100/h 36 s spacing, 50/h 72 s, 20/h 180 s; daily cap blocks in
  tenant timezone; idle does not burst; retries consume spacing and attempts.
- Delivery: `sent` → state sent, engine `message_sent` consumes claim, POPIA
  consent_request hold created, delivery_event sent; **CAN-SPAM full flow**
  (seed tenant/list/policy/contact/template → activate/approve → outbox →
  Sender App send function/aiosmtpd capture → delivery) captured To/Subject/
  Body/footer/X-Msg-Ref correct, opt-out line+postal present, state sent;
  **POPIA flow** second message for same contact/company cannot be fetched/
  sent after first claim/hold; consent_request content guard; follow-up/reply
  message_sent no hold; raw DB still ciphertext after send.
- Definitive failure: persisted `delivery_events` failed definitive=true;
  engine `delivery_failed` releases claim; retry re-approval/lease creates
  fresh claim; max attempts 3 → terminal failed; campaign inactive → failed;
  missing/non-definitive evidence cannot release (engine test already; G5
  integration proves handler writes the row before engine).
- Ambiguous/possibly_sent: Sender App/fake provider accepts then raises or
  returns `failed definitive=false` → state possibly_sent, claim consumed,
  POPIA hold, no retry, second fetch does not return it; lease expiry reaper
  → possibly_sent (never fresh), engine event/hold, review queue visible;
  late sent after possibly_sent → sent with no release/duplicate hold;
  late failed definitive → stays possibly_sent, no retry.
- Idempotency: same key+same payload → 200 idempotent true, one event/one
  state change; same key contradictory → 409 idempotency_conflict; different
  key → 409 idempotency_key_mismatch; current key in a terminal/non-leased
  state → 409 invalid_state; replay after commit but before engine heals
  via engine call; delivery event unique constraint race.
- Review queue: possibly_sent rows visible to tenant only; no retry/approve
  control; safe error display; audit has no PII.
- Tokens/allowlist UI integration: create/rotate/revoke, raw shown once,
  audit; add/remove CIDR; pacing save; owner/operator vs viewer; step-up/CSRF.
- Audit/events: approve/dispatch/delivery/possibly_sent/failed/retry audit
  rows; `compliance_events` module id/version/reason/source ids; no plaintext
  email/name/subject/body/token/password/provider error text in audit or
  delivery raw_json; error sanitization redacts emails/credentials.

### 11.3 Browser e2e

Playwright/Chromium with the G2 virtual authenticator (same pattern as G3/G4):
create a CAN-SPAM campaign from a template, preview (rendered body/footer),
activate, batch approve, see approved state; a POPIA campaign/guard refusal
shows held with explanation/citations; worker tokens page create shows raw
once, rotate/revoke; guardrails allowlist add/remove/pacing and egress IP;
review queue shows a seeded possibly_sent without retry; step-up/CSRF on
approve/token/allowlist; no page errors; no raw recipient content in
compliance/audit surfaces. Without Playwright the test fails, not skips.

### 11.4 Manual checkpoint

Run the app, `larcombe dispatch`, and `larcombe-sender` against a local
`aiosmtpd` capture on loopback (no real addresses; staging capture allowed
only per the approved runbook): create/approve/lease/send one CAN-SPAM message
and confirm captured To/Subject/body/footer/X-Msg-Ref, state sent, audit rows;
approve a second POPIA message for the same contact and confirm it cannot be
fetched/sent; trigger an ambiguous send and confirm possibly_sent/review/no
retry; confirm raw DB ciphertext; confirm `larcombe dispatch --once` reaps an
expired lease. Record the checkpoint log row.

## 12. Follow-ups and boundaries

- **G6**: `POST /api/v1/replies` (`replies:write`), IMAP/API polling in the
  Sender App (activate `[imap]`), reply matching by `X-Msg-Ref` → `Message-ID`/
  `In-Reply-To`/recipient+subject, intent classification, `handle_event(replied/
  opt_out)`, sequence stop, unsubscribe `/u/` route, reply notification.
- **G7**: per-call module timeout/isolation, hardening rate limits, audit hash
  chain/key, cleanup of old worker tokens/allowlist history, source IP/
  firewall hardening, portal allowlist restricted; operator theme management.
- **G8**: acceptance runbook, provider adapters (Mailgun/Cloudflare API/email
  service), optional tenant-key LLM in Sender App (compliance guard still
  applies), backup/restore.
- **Operator resolution of possibly_sent**: G5 review is read-only apart from
  pausing/archiving a campaign; a later gate may add an explicit audited
  resolution action (no automatic retry). A late `sent` report is the only
  automatic `possibly_sent → sent` path.
- **No HTML/attachments/multipart** at G5; HTML/rich content requires a
  contract version and guard changes.
- **Manual provider/domain staging** remains test-only until product-owner
  approval; no real recipient addresses without product-owner approval.
- **Template content/legal review**: POPIA R4/R5/R6 legal items remain as ADR
  0006; CAN-SPAM advertisement label absence (R6) and source re-check remain
  legal-review follow-ups.
- **Daily cap unit**: counts distinct messages dispatched per tenant-local
  day; retries count as attempts/pacing but not extra daily-cap units. If a
  stricter attempt-based cap is required later, add an attempt log/ledger
  rather than overloading `messages`.
- **Token secret**: a dedicated `LARCOMBE_WORKER_TOKEN_SECRET` is recommended;
  fallback to the session secret is domain-separated and does not change the
  stored hash format. Rotating the secret invalidates all worker tokens
  (reissue through the UI).

## 13. Reconciliation rulings (sender contract review)

Adopted from the Sender App/worker contract proposals:

- `larcombe-sender` console script; 0600 TOML config with `[control_plane]`
  url/timeout/verify_tls, `[sender]` from/reply_to, `[provider]` type=smtp
  host/port/transport(`implicit_tls|starttls|none`)/username/password_env
  name only, `[worker]` poll/max_backoff/state_dir, `[imap]` parsed/validated
  now and active at G6; token from env; secrets from env only; no inbound
  listener; `none` only loopback/private tests; TLS verification default true.
- Single-threaded loop: replay pending reports first; GET outbox; 204 sleep;
  200 sleep until `next_available_at` if future; SMTP send; POST delivery;
  sleep max(poll, waiting); no concurrent sends; no redirects. SMTP
  classification: accepted → sent (Message-ID as provider_message_id);
  definite pre-acceptance refusal → failed definitive=true; timeout/
  disconnect/exception during/after DATA → ambiguous failed definitive=false,
  never resend. Local 0600 journal before sending; replay after failure; never
  store body/recipient; 409 conflict stops/logs; 401/403 backoff.
- Doctor checks exactly as listed (config/permissions, env names present,
  whoami, SMTP connect/EHLO/STARTTLS/login/QUIT never MAIL/RCPT/DATA, IMAP
  section at G6), non-zero exit, redacted output.
- Worker API: bearer token hashed at rest; scopes; tenant-bound; missing/
  unknown/revoked 401; client IP via trusted-proxy helper; empty allowlist
  blocks all; 403 `ip_denied`; suspended/terminated 403 `tenant_inactive`;
  `insufficient_scope` 403; cross-tenant 404 `not_found`; JSON only/no-store;
  per-token rate limit; 64 KiB payload cap; generic error envelope.
- `GET /api/v1/outbox/next` returns `id,to,subject,body,letter_body,headers:
  {X-Msg-Ref},next_available_at,attempt,idempotency_key,lease_expires_at` or
  204; `letter_body` is canonical and equals `body` at G5; additive
  idempotency/attempt/lease fields.
- `POST /api/v1/delivery` payload includes `status`, `definitive`,
  `provider_message_id`, `error_code`, `error`, `idempotency_key`; ambiguity
  is `failed` + `definitive=false` (default false) → engine
  `message_sent(possibly_sent)`; `sent` → `message_sent(provider_accepted)`;
  `failed` + definitive → `delivery_failed` only with persisted definitive
  failed `delivery_events` row; same key+same payload 200 idempotent true;
  same key contradictory 409 `idempotency_conflict`; different key terminal
  409 `invalid_state`; late sent after reaper possibly_sent accepted → sent,
  no claim release/audit `message.sent`; response `{ok,message_id,state,
  attempts,idempotent}`.
- `POST /api/v1/whoami` returns tenant/token/scopes/client_ip/allowed.
- Outbox/next is the single atomic lease point; `larcombe dispatch` is the
  pre-flight re-assessor + reaper/retry scheduler; pacing per tenant
  independent of tokens; 20=180 s, 50=72 s, 100=36 s; one outstanding lease
  per tenant; daily cap tenant timezone/settings key; no burst; lease TTL
  default 120 s; expiry → engine `message_sent(possibly_sent)` + POPIA hold +
  review, never re-lease; no heartbeat at G5; definitive failure releases
  claim and requeues approved with backoff when attempts remain, max N
  terminal failed; possibly_sent never auto-retried; POPIA reassessment after
  release creates a fresh claim for the same message; operator review for
  possibly_sent.
- `X-Msg-Ref` random 128-bit opaque PII-free (at G5 = message UUID); Message-ID
  worker-generated per attempt; no HTML/multipart at G5.
- Tests: local `aiosmtpd`/fake provider, no real network/email; staging manual
  local capture on loopback acceptable, no real addresses until approved.

Deliberate differences / decisions made by this ADR:

1. **Delivery vs engine transaction order.** The sender proposal suggests state +
   `delivery_events` + engine in one transaction. This ADR commits G5 state
   and the delivery event first, then calls `handle_event` in a second
   transaction, and re-invokes it on idempotent replay (§6.4). Reason: G4's
   fail-safe rolls back its session; sharing the transaction would lose the
   persisted definitive-failure evidence and the G5 state on a module error,
   violating the "release even if the module fails" and "sent state is owned
   by G5" rules. The ledger remains conservative on a crash between the two
   sends and is healed on replay.
2. **`whoami` is not IP-allowlist-gated.** It requires a valid token and is
   rate-limited but returns `client_ip`/`allowed` so an operator can
   configure the allowlist before the worker is admitted. It exposes no
   tenant business data. All other worker routes require a non-empty
   allowlist match and return 403 `ip_denied`.
3. **Rate limit is a fixed 60-request/60-second window per token**, not a
   burst bucket at G5; configurable 1–600. Simpler, shared across processes
   via the token row, and far above normal polling/delivery traffic.
4. **Defaults**: daily cap **200**/tenant-local day, 20/h default preset;
   lease TTL **120 s**; max attempts **3** total; retry base **300 s**
   exponential (cap 3600 s); `poll_seconds` 15. All are env/settings with the
   ranges in §5/§6.
5. **JSON spelling `letter_body`** (snake_case, matching the rest of the API
   and the sender proposal) is canonical; the plan's "letter-body" is the descriptive
   field name. Both `body` and `letter_body` equal the complete approved
   plain-text body at G5.
6. **Token hashing secret**: `LARCOMBE_WORKER_TOKEN_SECRET` when set,
   otherwise domain-separated `LARCOMBE_SESSION_SECRET`; the hash is
   `HMAC-SHA256(secret, "larcombe-worker-token:" + raw)`. Dedicated secret is
   recommended; rotating it revokes all worker tokens.
7. **`X-Msg-Ref` is the message UUID** at G5 (random v4, PII-free); no extra
   ref column is added. A future separate display/reference token would be
   additive.
8. **TLS/config safety**: `verify_tls=false` and `http` control-plane URLs are
   refused unless the host is loopback; `transport=none` is refused outside
   loopback. The sender proposal states TLS verify default true; this ADR makes the
   insecure exceptions explicit and fail closed.
9. **Error text sanitization**: `error` is accepted but redacted/capped before
   storage in `messages.error`/`delivery_events.raw_json`; never audit/log raw
   provider error text; `error_code` is the safe audit field.
10. **Token secret fallback and whoami scope** are the only security-posture
    changes from the sender proposal; everything else above is adopted. No new provider
    credential table or HTML/IMAP functionality is added at G5.
