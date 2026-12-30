# ADR 0008 — Replies, deterministic intent, follow-up drafts, unsubscribe and DNS diagnostics

- Status: accepted
- Date: 2026-12-30
- Deciders: product owner, architecture, compliance, backend engineering, sender engineering, portal engineering
- Scope: binds G6 and every later path that ingests replies, applies reply/opt-out intent, creates follow-up drafts, renders unsubscribe links, serves the public unsubscribe page or runs DNS diagnostics
- Related: ADR 0003 (schema, ledgers, message states), ADR 0004 (auth, client IP, audit, config), ADR 0006 (compliance contract and engine), ADR 0007 (campaigns, approval, dispatcher, worker API, Sender App), `docs/IMPLEMENTATION-PLAN.md` G6, `docs/popia-reply-lifecycle.md`, `docs/popia-tenant-control-plane.md`

## Context

G5 can send an approved message and report its delivery. G6 closes the loop:

- A tenant's Sender App polls its own IMAP mailbox and reports replies over
  outbound HTTPS (`POST /api/v1/replies`). The control plane never receives
  provider credentials and never opens an inbound service.
- Replies are matched to the message they answer, classified deterministically
  (no model), recorded with encrypted evidence, and fed to the G4 engine
  `handle_event("replied", ...)` so consent, send holds, permanent never-mail
  and audit follow the frozen rules.
- **Terminology (binding).** The product's "never-mail" state after a POPIA
  consent request is the **liftable** exact-email `ledger_send_hold`, not
  permanent `ledger_never_mail`. A matched positive reply lifts the hold and
  grants exact-email consent. Permanent `ledger_never_mail` (opt-out, negative
  reply, bounce, complaint, legal hold) is never lifted by a later positive
  reply. Auto-replies/OOO and unknown replies keep the hold and create no
  consent; listening continues. The wording in `docs/popia-reply-lifecycle.md`
  is revised in G6 documentation to say liftable send hold/post-send state
  instead of implying permanent suppression.
- No auto-reply is ever sent to an auto-reply or any other reply. Every
  message-associated reply stops remaining approved messages for the contact;
  only a recipient-matched reply sets the answered message to `replied`.
- A matched POPIA positive reply that produced consent creates a **follow-up
  draft** for explicit operator review/editing and approval, using the G5
  message/approval/outbox machinery. It is never auto-approved or auto-sent.
  If no existing contact exists for the exact replying email (curated alias),
  no contact/list row is auto-created; the reply is reviewed / handled by an
  operator one-off reply instead.
- The public unsubscribe page (`/u/<token>`) is a sessionless capability route:
  GET confirms and changes nothing; POST records a permanent opt-out
  idempotently. The token is **opaque and server-recorded** (random token, no
  readable tenant/policy/message/recipient/email-hash in the URL). The link is
  placed in email only when the module allows it: CAN-SPAM requires a link,
  POPIA `consent_request` forbids URLs (R5), POPIA `follow_up`/`reply` permit
  normal content.
- DNS diagnostics (SPF/DKIM/DMARC) are read-only guidance for operators, cached
  with TTL, and never required to send unless a tenant explicitly opts into the
  `hold` mode (default `warn`). They are not a compliance certificate.

The G1 schema already has `reply_events` (append-only, `message_id NULL` marks
quarantine, unique partial `(tenant_id, provider_message_id)`, encrypted body,
key id/version, headers, evidence_ref, provider id, idempotency key,
received_at). G6 adds the missing constraints/columns, follow-up
representation, opaque unsubscribe records, public rate limiting and the link-
render flag. Sender and compliance proposals are incorporated in §15.

## 1. Vocabulary and invariants

### 1.1 Reply intents (frozen)

Exactly `positive`, `negative`, `opt_out`, `auto_reply`, `unknown` (ADR 0006
§1.3). The classifier is deterministic core code (no LLM/model/network); same
input and headers always produce the same intent. It is pure; it never applies
ledger state itself.

### 1.2 Message states, replyability and sequence stop

`messages.state` is unchanged: `draft`, `approved`, `dispatched`, `sent`,
`replied`, `failed`, `possibly_sent`, `held`, `pending_review`.

- A reply is **message-associated** when matching (§6.1) finds a tenant message
  in a replyable state: `sent`, `possibly_sent` or `replied` (multiple/late
  replies allowed). A header/ref match to a message in `draft`, `approved`,
  `dispatched`, `failed`, `held` or `pending_review` is recorded as a
  quarantined reply event (`message_id NULL` or archived non-replyable) with no
  message/ledger state change; audit `reply.quarantined` reason
  `message_not_replyable`.
- A message-associated reply is **recipient-matched** when the replying address
  is the original recipient or a curated alias (the engine's
  `reply_matches_recipient` rule; exact original email or the alias class,
  active or deactivated). Only a recipient-matched reply sets the answered
  message to `replied` (unless already) and creates consent/lift/follow-up.
- For **every message-associated reply** (matched or non-matching, any intent),
  stop the remaining approved messages for the answered message's contact:
  every other message for the same tenant+contact in state `approved` (across
  campaigns) is set `held` with safe `error`/reason `reply_stopped` and an audit
  row (`message.held`/`sequence.stopped`). Only `approved` messages are
  touched; drafts, sent, held, failed, pending_review and other contacts are
  not touched. No claim is released by the stop sweep (a claimed one-shot with
  no provider call stays claimed; CAN-SPAM sequences have no claims). The
  answered message is not set held. A positive reply's new follow-up draft is
  created after the stop sweep, so it is unaffected.
- **Non-recipient-matched positive**: quarantined/no ledger state (no lift, no
  consent, no never-mail, no draft); the replied message is not set `replied`.
  **Approved ruling (Lead):** ADR 0006 §3/R10's core sequence stop is kept:
  remaining approved messages for the answered contact are `held` with
  `reply_stopped` (no claim release), while the answered message and ledger are
  untouched — no lift, consent, never-mail or draft. This is consistent with
  ADR 0006 "core stops the sequence" and with the compliance addendum's
  no-consent/no-state-quarantine rule for the answered message.
- **Non-recipient-matched negative/opt_out**: the engine's core baseline and
  module still append permanent never-mail for the replying address/company
  (no lift/consent); the answered message is not set `replied`; the sequence
  stop applies as above; no follow-up.
- **Non-recipient-matched auto_reply/unknown**: no consent/lift/never-mail; no
  message `replied`; sequence stop applies; listening continues.
- `replied` is terminal for the G5 outbox; a `replied` message may receive
  further replies (each intent applied; permanent never-mail always wins).
  `sent`/`possibly_sent` are never re-sent by G6.
- No auto-reply is ever generated (including to OOO/auto-reply); no silence
  timer; unmatched replies are quarantined with no message/ledger change.

### 1.3 Permanent never-mail vs liftable hold

- POPIA: `message_sent` for a `consent_request` created/kept the liftable exact-
  email `ledger_send_hold`. A recipient-matched positive reply lifts it and
  appends exact-email consent (G4 `lift_send_hold` + `grant_consent`). Auto/
  unknown/negative/opt-out never lift it; negative/opt-out append permanent
  never-mail. A later positive reply after permanent never-mail cannot lift or
  consent (G4 `effect_blocked_by_never_mail`); the hold stays.
- CAN-SPAM: sequences have no liftable hold. `opt_out` and an explicit
  `negative` reply append permanent never-mail (`opt_out`/`negative_reply`,
  ADR 0006 R3); `auto_reply`/`unknown`/`positive` stop the sequence only, with
  no permanent suppression, no consent and no follow-up. (The implementation-
  plan summary's "negative → stop" is superseded by ADR 0006 R3; both are
  permanent never-mail.) CAN-SPAM auto/unknown/positive never create consent or
  a follow-up.
- Unmatched/quarantined replies never auto-consent, auto-suppress or auto-
  approve; they are stored for operator review. Reply-based opt-out and the
  public link both write permanent never-mail and converge on the same ledger.

### 1.4 Terms

- **Reply reference** / `message_ref`: the outbound `X-Msg-Ref` value captured
  from the inbound headers, or null; canonical message UUID, never PII.
- **Provider message id**: inbound `Message-ID`, or deterministic synthetic id
  when absent; unique per tenant for dedupe.
- **Evidence ref**: opaque stable reference (`reply:<reply_event_uuid>` or
  `unsubscribe:<token_hash prefix>`); never raw body/token/email.
- **Account hash**: keyed/sha256 hash of IMAP account identity used only as a
  local state filename component; no hostname/username/email in filename.
- **Follow-up origin**: a message/campaign created by G6 for a matched POPIA
  positive reply, not by campaign activation.
- **Link mode**: per-module/per-kind `required | allowed | forbidden` for the
  unsubscribe link (§3).
- **Opaque unsubscribe token**: random 256-bit server-recorded token; only its
  SHA-256 hash is stored in `unsubscribe_tokens`; no readable identifiers in the
  URL (§4).
- **Matched reply**: message-associated; **recipient-matched** adds the sender
  match rule. **Quarantined reply**: stored with `message_id NULL` (or
  non-replyable) and no message/ledger state change.

## 2. Migration 0004_g6

`migrations/versions/0004_g6.py`, revision `0004_g6`, down_revision `0003_g5`.
No provider credential table; no DNS cache table; token records are opaque
server rows (no raw tokens/email in URL/DB).

### 2.1 `reply_events` additions

| Column/constraint | Type / rule |
|---|---|
| `processed_at` | `timestamptz NULL` — set when G6 has finished engine/follow-up/state work; NULL lets replay heal. Append-only trigger permits only `NULL → timestamp` and rejects deletes/all other updates. |
| `reply_matches_recipient` | `boolean NULL` — one-way `NULL → boolean`, set from the engine outcome when processed; distinguishes recipient-matched replies for UI/audit. Trigger allows only that one-way set together with `processed_at`; never changed after set. |
| `from_email_enc` | `bytea NULL` — bare From encrypted with existing `reply_events` key (`key_id`/`key_version`, AAD table/column/row); `from_email_hash` remains the blind index. No plaintext email in DB. |
| `subject_enc` | `bytea NULL` — decoded subject encrypted with the same key. |
| `classification_json` | `jsonb NULL` — safe classifier metadata only: `{intent, matched_rule, auto_reply_source, truncated, opt_out_text_in_auto_reply}`; no raw text/subject/headers. |
| unique `(tenant_id, idempotency_key)` | partial unique index `WHERE idempotency_key IS NOT NULL` (provider_message_id already unique partial). |

Existing `body_enc` remains encrypted; `headers_json` stores only allowlisted
header values (Message-ID, In-Reply-To, References, Auto-Submitted,
X-Autoreply, Precedence, X-Msg-Ref; values capped; no raw headers/subject/
body/from). `evidence_ref = "reply:<uuid>"` on insert. Add index
`(tenant_id, processed_at)`. Append-only trigger updated only for the one-way
`processed_at` transition; body/from/subject/hash/headers/evidence stay
immutable. `reply_matches_recipient` is set once (one-way) on the reply row
when processed and recorded in G6 audit/compliance/UI.

### 2.2 `unsubscribe_tokens` (opaque server-side capability, RLS-exempt identity table)

| Column/rule | Type |
|---|---|
| `id` | `uuid` PK default `gen_random_uuid()` |
| `tenant_id` | `uuid NOT NULL REFERENCES tenants(id)` |
| `token_hash` | `text NOT NULL UNIQUE` — SHA-256 hex of the raw random token (no raw token stored) |
| `recipient_key` | `text NOT NULL` — unified key at issue (`e:`/`d:`/`c:`) |
| `email_hash` | `text NOT NULL` — exact recipient blind index |
| `policy_id` | `uuid NULL` — pinned policy at issue (no FK; survives policy changes) |
| `message_id` | `uuid NULL` — answered message at issue (no FK; survives message/contact deletion) |
| `expires_at` | `timestamptz NULL` — NULL = non-expiring (CAN-SPAM); set for POPIA URL links |
| `revoked_at` | `timestamptz NULL` — explicit one-way revocation |
| `applied_at` | `timestamptz NULL` — first opt-out application (for idempotent audit) |
| `created_at` | `timestamptz NOT NULL DEFAULT now()` |
| `revoked_reason` | `text NULL` |

Indexes `(tenant_id)`, `(tenant_id, message_id)`, `(tenant_id, email_hash)`.
App role grants `SELECT, INSERT, UPDATE` (no DELETE); guard trigger rejects
DELETE and immutable `id/tenant_id/token_hash/recipient_key/email_hash/
policy_id/message_id/created_at`; allows `revoked_at` one-way, `applied_at`/
expiry? `expires_at` immutable after issue. No raw token, no plaintext email.
Resolved globally by `token_hash` like worker tokens; tenant established from
the row before any tenant data/ledger write. Records are revocable
(`revoked_at`); random-token hashing does **not** use session/worker secrets,
so secret rotation does not invalidate old links; only explicit revocation,
expiry (POPIA) or deletion of the record (not exposed) does. A privileged G7
cleanup may remove very old records, but CAN-SPAM non-expiring links must remain
usable; records are retained with the ledger at G6.

### 2.3 `campaigns` additions

| Column/constraint | Type / rule |
|---|---|
| `origin` | `text NOT NULL DEFAULT 'standard' CHECK (origin IN ('standard','follow_up'))` |
| `source_campaign_id` | `uuid NULL`; composite FK `(tenant_id, source_campaign_id) → campaigns(tenant_id,id)`; index `(tenant_id, source_campaign_id)` |
| `source_reply_event_id` | `uuid NULL`; composite FK `(tenant_id, source_reply_event_id) → reply_events(tenant_id,id)`; unique partial `(tenant_id, source_reply_event_id) WHERE source_reply_event_id IS NOT NULL` — **one follow-up campaign per reply event** |
| `follow_up_template_source` | `text NULL CHECK (follow_up_template_source IN ('tenant','placeholder'))` — null for standard; flags a placeholder template as default/needs-review |

Follow-up campaigns are created directly `active` with exactly one draft in the
same G6 transaction; they are **never** created/materialized through G5
`activate_campaign` (that function refuses `origin='follow_up'`). Normal G5
campaign create/update leaves origin standard and source ids NULL. A follow-up
campaign binds the source campaign's `list_id` and the source message's pinned
`policy_id`; if that policy is disabled/unavailable or the list's current
policy differs, no follow-up campaign/draft is created (audit/hold for operator
review).

### 2.4 `messages` additions

| Column/constraint | Type / rule |
|---|---|
| `origin` | `text NOT NULL DEFAULT 'campaign' CHECK (origin IN ('campaign','follow_up'))` |
| `follow_up_reply_event_id` | `uuid NULL`; composite FK `(tenant_id, follow_up_reply_event_id) → reply_events(tenant_id,id)`; partial unique `(tenant_id, follow_up_reply_event_id) WHERE NOT NULL` (one draft per reply) |
| `draft_template_json` | `jsonb NULL` — editable `{subject, body}` template for an origin `follow_up` draft; NULL for campaign-origin |
| `unsubscribe_link_rendered` | `boolean NOT NULL DEFAULT false` — true when the rendered body contains/auto-appended the per-message URL for the module's link mode; pre-G6 messages false |

Index `(tenant_id, origin, state)`. Follow-up messages are always
`message_kind='follow_up'`, campaign = follow-up campaign, contact =
replying exact-email contact, policy = source pinned policy, state `draft`
(no claim, no approval). G5 membership check still applies: the contact must be
a member of the source list for approval/outbox. No auto contact/list-create
when absent (§8). List membership is not bypassed.

### 2.5 `public_rate_limits` (global, RLS-exempt)

`bucket text PRIMARY KEY`, `window_started_at timestamptz NOT NULL`, `count
integer NOT NULL CHECK (count >= 0)`, `updated_at timestamptz NOT NULL DEFAULT
now()`. No tenant data/raw IP; bucket `"unsubscribe:" + HMAC(session_secret,
"larcombe-public-rate:" + client_ip)` (hashed IP). App role SELECT/INSERT/
UPDATE (no DELETE; privileged cleanup G7). Atomic row-locked fixed-window
increment; used by public `/u/` GET/POST before token lookup. No tokens/
emails/bodies stored.

### 2.6 Migration mechanics

Upgrade: reply additions/trigger, unsubscribe_tokens, campaign additions,
message additions/indexes, public_rate_limits. Downgrade reverses in reverse
dependency order (tables/columns/indexes/unique/FKs; restore append-only
trigger). Upgrade→downgrade→upgrade clean; migration tests updated
(`unsubscribe_tokens`/`public_rate_limits` are RLS-exempt; reply_events
RLS-enforced/append-only with one-way processed_at; worker tables unchanged).
`packages/core/src/larcombe_core/db/models.py` (and a small G6 model module)
gains columns/tables. No unsubscribe token table at G5 becomes raw; no DNS
cache table.

Dependencies: core adds `dnspython>=2.7,<3` (CLI/UI DNS) in
`packages/core/pyproject.toml`/`uv.lock`; Sender App adds **no** new runtime
dependency (stdlib `imaplib`/`email`); `aiosmtpd` stays dev-only.

## 3. Footer unsubscribe link and the minimal module contract

### 3.1 Additive optional module attributes (contract v1, additive)

ADR 0006's frozen vocabulary/effects/intents/contexts/capabilities are
unchanged. G6 adds optional module attributes validated by the loader and
conformance harness; absent attributes mean link mode `forbidden` (fail closed):

```python
unsubscribe_link: Mapping[str, str]   # message kind -> "required" | "allowed" | "forbidden"
unsubscribe_wording: str | None = None  # required modes with wording: contains exactly one "{url}"
```

- **Contract version decision**: `CONTRACT_VERSION` stays `"1"`. These are
  optional, additive metadata/behaviour for existing modules (absent =
  forbidden; old modules/conformance pass unchanged); no existing type,
  effect, intent, context or capability changes. ADR 0006 §1.7 is amended by
  this ADR to record the optional attributes and fifth template variable;
  first-party modules, loader and harness are updated. A future incompatible
  change would still require a contract version bump.
- Validation: `unsubscribe_link` must be a mapping; keys canonical message
  kinds; values exactly `required|allowed|forbidden`; missing kind = forbidden.
  Invalid attribute/mapping/mode → module invalid/unavailable (fail closed;
  loader diagnostic). `unsubscribe_wording`, when present, is 1–500 chars,
  contains exactly one `{url}`, no other braces, no HTML/`<`/`>` tags, no
  control chars, no email-shaped/PII text; malformed wording on a module with
  any `required` mode → module invalid (loader rejection). A required mode
  with malformed/absent wording is allowed only for the template-variable
  route (below); wording validation applies when the attribute is present.
  Modules without the attrs are valid with all modes forbidden.
- **First-party values**:
  - `can-spam`: `{"sequence": "required", "follow_up": "required", "reply":
    "required"}`; `unsubscribe_wording = "Unsubscribe: {url}"`. Compliance
    recommends requiring the link on reply too unless counsel signs off a
    transactional exemption; default required at G6. (If legal later confirms
    the exemption, `reply` may be changed to `allowed` by a reviewed module
    release; not at G6.)
  - `popia`: `{"consent_request": "forbidden", "follow_up": "allowed", "reply":
    "allowed"}`; no auto wording. R5: `consent_request` never renders or
    permits a URL; its guard (`link_not_allowed`/`opt_out_line_has_url`) is a
    backstop. POPIA `follow_up`/`reply` normal content may include the link
    where the template places it; it is never auto-appended.
- **Reason/explanation codes**:
  - CAN-SPAM adds `missing_unsubscribe_url` (all three sources) for its
    required-link guard check. `content_guard` for a required kind (all
    CAN-SPAM kinds) requires a URL/unsubscribe link in the rendered body; absent
    → `missing_unsubscribe_url`. Core auto-appends the required wording before
    guard, so normal G5/G6 messages pass; standalone module conformance tests
    cover the missing case (test fixtures updated to include a URL where
    required). If a future legal ruling sets `reply=allowed`, the guard follows
    the module's mode.
  - Both modules add explainable codes `unsubscribe_recorded` /
    `opt_out_recorded` and `negative_reply_recorded` (POPIA sources S69/REG6/
    ACT-S11/DM-GUIDANCE; CAN-SPAM all three sources). They are in
    `REASON_CODES`/`explain()` and available for event/UI/audit explanations;
    every code resolves to declared sources. They do not add a second effect
    path (effects remain G4's `set_never_mail`/`lift_send_hold`/etc.).
  - POPIA `follow_up` guard requires `legal_name` + `opt_out_line`, no
    unresolved placeholders and no misleading claims; normal content/URL/
    price/offer within the recorded scope is allowed. G6 does **not** add a
    deterministic `outside_consent_scope` lexicon: `DEFAULT_CONSENT_SCOPE` is
    generic and keyword heuristics would be unreliable and imply a semantic
    guarantee the platform cannot make. Scope conformance remains an operator
    approval/legal judgment, with a scope reminder in the approval UI and a
    documented caveat; revisit only if consent scope becomes structured
    (configured goods/services identifiers captured at consent).
  - Core-owned codes (no module sources): `unsubscribe_url_not_allowed`,
    `unsubscribe_url_auto_appended`, `missing_unsubscribe_url` (core hold
    where applicable), `reply_stopped`, `unsubscribe_url_missing`,
    `dns_not_configured`, `dns_unavailable`; `CORE_EXPLANATIONS` gets plain
    descriptions.

### 3.2 Link modes, variable and rendering (exact)

- `{{unsubscribe_url}}` is the fifth allowed merge variable, **body only,
  never in the subject**. Subject containing it is rejected
  (`unsubscribe_url_not_allowed`). Other template variables unchanged;
  `validate_template` gains module-link-mode awareness (or G6 revalidates with
  the pinned module before render/approval) and G5 direct callers without a
  module keep four-variable default.
- Mode semantics, evaluated against the loaded pinned module's `unsubscribe_link`
  for the message kind:
  - `forbidden` (also absent/unknown kind/module unavailable): a template
    containing `{{unsubscribe_url}}` is rejected for that kind
    (`unsubscribe_url_not_allowed`); no auto-append; no URL placed.
  - `allowed`: the variable may appear in the body; substitute the per-message
    URL if used; if unused, no link is added (never auto-append). If the URL
    cannot be generated/issued, the render/approval holds or refuses; it never
    substitutes an empty string or silently strips the variable.
  - `required` **with `unsubscribe_wording`**: a template containing
    `{{unsubscribe_url}}` is rejected for that kind (`unsubscribe_url_auto_appended`);
    core always appends the module wording (with `{url}` substituted) exactly
    once as a separate footer line after the `opt_out_line` and sets
    `unsubscribe_link_rendered=true`. CAN-SPAM uses this path with default
    wording, so G5 templates need no edit and no variable.
  - `required` **without `unsubscribe_wording`**: the template **must** contain
    `{{unsubscribe_url}}` in the body; missing at validation/render/approval →
    hold/refuse with `missing_unsubscribe_url`; if present substitute exactly
    once and set `unsubscribe_link_rendered=true`.
  - `allowed`/`required` with URL unavailable (module unavailable, token
    create failure, message id absent in a non-preview render) → hold/refuse;
    never an empty URL. Preview with no message id may render the literal
    placeholder `[unsubscribe link]`/visible preview marker but never issues a
    working token.
- Footer order: `--`, `legal_name`, `postal_address`, `opt_out_line`, then the
  required wording line only (separate line). POPIA `follow_up` default
  template places `{{unsubscribe_url}}` in the body (allowed; not
  auto-appended). Generated token URL is `https://origin/root/u/<raw-token>`
  (origin + root_path; no PII in URL because raw token is opaque).
- `messages.unsubscribe_link_rendered` is set true whenever a URL is placed
  (variable or required wording); false for pre-G6 messages (migration
  default) and forbidden/optional-unused. G6 approval, dispatcher pre-flight
  and outbox lease hold a message whose module mode is `required` and whose
  flag is false (`missing_unsubscribe_url`, audit `message.held`), so pre-G6
  materialized messages cannot be sent without the link; operators recreate
  the campaign/draft. (New rendering under G6 always sets it.)
- The URL/token is inside encrypted `body_enc`/`draft_template_json` (template
  has only the variable; raw token only in the ephemeral render and outbox
  TLS response). No plaintext token column; no token in audit/logs.

## 4. Opaque unsubscribe tokens and the public `/u/<token>` page

### 4.1 Opaque server-recorded token

- The URL token is **opaque** random: `v1.` + base64url(32 random bytes)
  (256 bits) — no readable tenant/policy/message/recipient/email-hash claims.
  Server extracts the raw token (≤256 chars; longer invalid), hashes it with
  SHA-256, and looks up `unsubscribe_tokens.token_hash` uniquely. Only the hash
  is stored; raw tokens are never logged/audited. No signing secret is needed
  for lookup, so rotating session/worker/unsubscribe secrets does not
  invalidate existing links. Records are revocable via `revoked_at` (a
  privileged/admin operation; no public endpoint); revocation makes the link
  generic-invalid; CAN-SPAM records default `expires_at=NULL` (non-expiring so
  old sent mail remains usable); POPIA URL links get `expires_at` from tenant
  `unsubscribe.expiry_days` (default 365; 1–3650; POPIA consent_request has no
  URL; POPIA follow_up/reply may expire with reply-based fallback documented).
  `LARCOMBE_UNSUBSCRIBE_EXPIRY_DAYS` default; tenant setting `unsubscribe`
  `{"expiry_days": n}`. If a POPIA link expires, the reply-based opt-out in the
  message footer remains the fallback; UI/copy says so. CAN-SPAM tokens are
  never short-expired/stranded; if a record were ever removed/revoked, the
  email's reply-based opt-out and operator path remain.
- Token record is created at message render (same transaction as the message
  insert in G5 activation or follow-up creation): `tenant_id`, `recipient_key`
  (contact company_key/`e:`), `email_hash`, `policy_id`, `message_id`,
  `expires_at` (CAN-SPAM NULL; POPIA URL link from setting), `created_at`; no
  FK to message/contact so the record survives their deletion. The raw token
  is placed in the encrypted body and discarded. For preview no record is
  created (placeholder only). For a follow-up template edit/re-render, a new
  token record is issued for the new body; the old record remains (its link
  still opts out the same recipient/message; no duplicate ledger effect);
  optionally revoke the old record if known. No raw token/email in URL logs
  by application; access-log caveat §14.
- `GET`/`POST` invalid/expired/revoked/malformed/overlong tokens are generic
  invalid/expired pages with no tenant data. A token is bound to its record's
  tenant/email/recipient/policy/message; a token from tenant A cannot affect
  tenant B, and a record with mismatched tenant/message/contact is generic
  invalid (server-side record is authoritative; no readable claims to tamper).

### 4.2 GET `/u/<token>` — confirmation only

- Exempt from portal `ADMIN_ALLOWED_IPS` (G2 `/u/` exemption) and session auth;
  no session cookie required/set. Public IP rate limit (§4.4) before token
  lookup. Resolve token hash → record; require not revoked, not expired
  (NULL expires_at never expires). No state change.
- Render confirmation page: tenant display name (tenant.display_name or
  `unsubscribe_page.display_name`), masked recipient derived from server-side
  contact lookup by `email_hash` (e.g. `a***@example.com`; if contact absent,
  "your email address"), a plain explanation, one POST button, and a short
  "you can also reply to the email to opt out" note. No policy/message/
  recipient full address/other contacts/IDs/token echo.
- Wording constraint: explain that future emails will stop / opt-out will be
  recorded; do **not** promise deletion of records beyond suppressing future
  email; mention that a suppression/audit record may be kept as required. No
  "unsubscribe from all tenants" or deletion promise.
- Headers: `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Content-Security-Policy: default-src 'self'; script-src 'none'; style-src
  'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src
  'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`,
  `X-Robots-Tag: noindex, nofollow`. No third-party assets/fonts/scripts/
  trackers/analytics. Portal middleware must not overwrite the public route's
  `Referrer-Policy: no-referrer` with its normal `same-origin`.
- **Theming**: `settings.unsubscribe_page`: `display_name` (≤100, optional;
  default tenant.display_name), `accent_color` (`#RRGGBB`, optional default),
  `logo_url` (optional same-origin path only: starts `/`, not `//`, no scheme/
  host/data; e.g. `/static/...` or `/theme/...`), `intro_text` (≤500, optional;
  plain text; autoescaped). No remote images/fonts/scripts; no HTML; no
  uploads at G6. Accent via same-origin dynamic stylesheet
  `GET /u/<token>/theme.css` (validated hex, fixed rules; no token in CSS
  content; route validates token/record and returns default CSS for invalid
  with no tenant data; no-store). Theme settings saved by owner/operator with
  step-up/CSRF, audit `unsubscribe_page.updated`; viewer read-only. Self-hosted
  tenant-domain page remains later (requires inbound listener on Sender App).

### 4.3 POST `/u/<token>` — apply permanent opt-out

- Same public access/rate limit; signed/opaque token is the capability;
  no session/CSRF cookie required (GET never mutates; form-action CSP self;
  `no-referrer`; token unguessable, single-purpose). POST validates token hash
  → record, not revoked, not expired; tenant from record (even suspended/
  terminated: an opt-out is accepted so recipients can withdraw consent; no
  other tenant data exposed).
- **Apply permanent never-mail independent of message/contact/policy/module
  survival**:
  1. Resolve the record's `email_hash` + `recipient_key` (server-side; no
     plaintext email needed). Write permanent `ledger_never_mail` rows for the
     exact email (`scope=email`, key `e:<email_hash>`) and, when the record's
     `recipient_key` is corporate (`d:`/`c:`, i.e. not `e:`), the company-scope
     row (`scope=company`, key `recipient_key`), reason `opt_out`, evidence
     `unsubscribe:<token_hash prefix>`, no raw email/token. Use the tenant-
     bound ledger/repository helper (a core `record_opt_out_by_keys` on the
     same tables/triggers; idempotent unique `(tenant,scope,key,reason)`).
  2. If the record's `message_id` still exists in the tenant and its contact
     still exists and matches `email_hash`/`recipient_key`, also call
     `engine.handle_event("opt_out", message_id=message.id, evidence_ref=...,
     actor_type="system", actor_id=None)` so the engine records the module/
     compliance event and applies the same core baseline. When the message/
     contact is deleted, the policy disabled or the module unavailable/missing,
     the engine call is skipped or its availability path is not required; the
     direct ledger rows from (1) are authoritative and already committed. If
     the engine call fails/raises, the direct rows stay committed; record
     `module_error` audit where possible, never lose the opt-out.
  3. No lift/consent/never-mail removal; permanent suppression wins over any
     consent/hold. Message state is not changed by the link (a `sent`/
     `replied` etc. message remains; no auto-reply).
- Idempotent: repeated POST writes no duplicate rows (uniques/on-conflict),
  returns the same success page ("already unsubscribed" if already present);
  first successful application sets `unsubscribe_tokens.applied_at` (and
  audit `unsubscribe.applied`; repeated POST may audit with `idempotent=true`
  / `already_unsubscribed`; no duplicate ledger/consent/state). Audit safe
  fields: tenant, token record id? use `token_hint`/hash prefix (not raw),
  `message_id` if present, `policy_id`, `recipient_key`, `email_hash` (blind
  index), `evidence_ref`, `already_unsubscribed`, `idempotent`, `source=link`;
  no raw token/email/body. Also `unsubscribe.recorded`/module
  `unsubscribe_recorded`/`opt_out_recorded` explanations where applicable.
- Invalid/expired/revoked/rate-limited: generic error/429; no tenant name/
  address/token. POST body has no payload; token-only. GET does not mutate.
- Reply-based opt-out and link opt-out converge on the same `ledger_never_mail`
  rows; no second ledger path.

### 4.4 Public rate limit

`public_rate_limits` fixed window; bucket
`"unsubscribe:" + HMAC(session_secret, "larcombe-public-rate:" + client_ip)`
(hashed IP; trusted-proxy resolver), window 10 minutes, limit
`LARCOMBE_UNSUBSCRIBE_RATE_LIMIT` default **30** (GET+POST combined; 1–600)
per IP hash. Atomic row-locked increment; over limit → generic 429 with
`Retry-After`; applied **before** token lookup so token guessing/DoS is
throttled. No raw IP/token stored; rate-limit denial may write global
`unsubscribe.rate_limited` with IP/method/path (no token) and no tenant data.
Old rows cleaned by privileged G7 job (no app DELETE).

## 5. `POST /api/v1/replies` — worker API contract

### 5.1 Access and caps

- Route under worker router (`/api/v1/replies`), token bearer only (no cookie),
  tenant from token, active tenant, IP allowlist, scope **`replies:write`**
  (tokens without it 403 `insufficient_scope`; existing G5 tokens need
  add/rotate; doctor hint), per-token rate limit, `Cache-Control: no-store`,
  no cookies/redirects, generic error envelope.
- **JSON only, max 64 KiB request body** (compliance ruling; overrides the
  Sender's 256 KiB proposal — the Sender truncates reply text to fit). Enforce
  the cap while streaming, before buffering the whole body (G6 also applies the
  same streaming cap to delivery). Non-JSON 415, oversized 413, malformed 400,
  validation 422; no form/query fallback; single object; no nested objects
  except `headers`; unknown top-level/header keys rejected.
- Field caps: `from` ≤320 chars (bare lowercase addr-spec, normalised); `text`
  ≤32,000 characters and must fit the 64 KiB request; `subject` ≤2,000 chars;
  headers combined ≤8 KiB (names+values UTF-8); `message_ref`/UUID; provider
  id ≤512; idempotency ≤200; `truncated` optional bool. (Sender truncates to
  these caps; if text >32,000 chars or body >64 KiB, Sender truncates and sets
  `truncated=true`; server also rejects over-cap rather than silently cutting.)
- Cross-tenant: token tenant is authoritative; a ref/provider id from another
  tenant matches nothing → quarantine reply for this tenant; no cross-tenant
  data.

### 5.2 Payload (exact)

Top-level allowed keys: `message_ref`, `from`, `subject`, `text`, `headers`,
`provider_message_id`, `idempotency_key`, **`truncated`** (optional boolean;
G6 compliance addendum; Sender sets true when IMAP raw/body was capped). All
other top-level keys are rejected. Null-vs-omit frozen:

| Field | Rule |
|---|---|
| `message_ref` | must be present; string UUID or `null`; invalid → 422. Sender sends inbound `X-Msg-Ref` header value or null. |
| `from` | required bare lowercase addr-spec (no display name/CR/LF/control, ≤320); server normalises/lowercases; this is the reply sender. |
| `subject` | required string, decoded, no CR/LF/control, ≤2,000 chars; empty allowed. |
| `text` | required string, UTF-8 decoded text/plain or stripped HTML fallback; quoted history retained for core; ≤32,000 chars and fits 64 KiB; empty allowed (non-text/empty → headers may classify auto, else unknown). |
| `headers` | required object, may be `{}`; only allowlisted keys (case-insensitive; canonicalised): `Auto-Submitted`, `In-Reply-To`, `References`, `Message-ID`, `X-Autoreply`, `Precedence`, `X-Msg-Ref`. Values strings, no CR/LF/control, each ≤2,000; combined ≤8 KiB; unknown key/non-string → 422. |
| `provider_message_id` | required non-empty string ≤512, no control; inbound Message-ID or synthetic `imap:<account_hash[:16]>:<uidvalidity>:<uid>`; opaque provider id; may contain `@`/`<`/`>`. |
| `idempotency_key` | required string 1–200, no control; Sender uses `"reply:" + sha256("larcombe-reply:" + account_key + ":" + provider_message_id)` stable across restarts; server enforces uniqueness. |
| `truncated` | optional boolean, default false; true when Sender capped IMAP raw/body (or server capped text at 32,000 chars); contributes to classifier `truncated` flag. |

No attachments/raw MIME/Bcc/Cc/credentials/recipient list; Sender never sends
them. Only allowlisted headers stored (`headers_json`, minimal, no raw headers).

### 5.3 Responses and idempotency

| Case | Response |
|---|---|
| new record processed (matched or quarantined) | 201 `{ok:true, reply_id, message_id (or null), state (or null), quarantined, idempotent:false}` |
| duplicate processed | 200 same shape `idempotent:true`; no new row/state/ledger/consent/follow-up/audit side effects |
| same idempotency key contradictory payload (different provider/from/message binding) | 409 `idempotency_conflict`; no change |
| same provider_message_id with different idempotency key | idempotent replay of existing (200, `idempotent:true`); no second processing |
| existing unprocessed (`processed_at IS NULL`) | resume engine/follow-up/state, set processed_at, return 200 `idempotent:true` |
| validation/caps | 422 generic; 415 non-JSON; 413 >64 KiB; 400 malformed; 429 rate; 401/403 auth; 404/405 |
| server error | 500 generic; Sender retries same UID/key |

Quarantine (unknown/unmatched/non-replyable) is a **2xx success** (201 new, 200
replay) with `quarantined:true`, `message_id:null`, `state:null`. Both unique
constraints (`provider_message_id`, `idempotency_key`) are PostgreSQL-enforced;
concurrent duplicates serialise (one insert wins; loser re-reads → idempotent/
conflict). A 409/422 is permanent for that UID.

## 6. Reply matching, persistence and engine ordering

### 6.1 Matching precedence (tenant-scoped, before writes)

1. **`message_ref` / `X-Msg-Ref`**: if `message_ref` is UUID or
   `headers["X-Msg-Ref"]` present, look up `messages.id` in tenant. Invalid/
   unknown falls through.
2. **`In-Reply-To` / `References`**: parse RFC 5322 msg-id tokens in order;
   match `messages.provider_message_id` in tenant; first match wins.
3. **Recipient + normalised subject fallback**: resolve `from` to tenant
   contacts by exact `email_hash` (no decryption/substring SQL). For the
   contact's replyable-state messages ordered by latest sent/dispatched/
   created descending, bounded recent 50 (and optionally 365 days), decrypt
   candidate `subject_enc` in process, normalise subject (NFKC/casefold, strip
   leading `Re:`/`Fwd:`/`Fw:` repeats, collapse whitespace) and compare exact;
   most recent match wins; no match → unmatched. Curated-alias `from` without a
   contact row cannot use subject fallback (may still match via headers; engine
   alias rules handle).
4. **Unmatched/non-replyable → quarantine**: `reply_events.message_id NULL`
   (unmatched) or associated but non-replyable; no message/ledger state; no
   engine call; classified intent stored; `processed_at` set at insert;
   encrypted body/from/subject; audit `reply.quarantined`; UI quarantine/alert.
   No auto-suppression/consent/draft.
- Deterministic precedence; header/ref beats subject fallback. Forged refs may
  point at a message but engine sender-match/quarantine rules apply; negative/
  opt_out baseline acts on replying address/company; no forged header can
  grant consent to another address. `matched_by` is a safe code only.

### 6.2 Reply event, state, engine and transaction order

For a message-associated replyable message:

1. **G6 transaction 1**: insert `reply_events` row (`message_id`,
   `from_email_hash`, encrypted from/subject/body, `key_id`/`key_version`,
   minimal `headers_json`, `evidence_ref="reply:<uuid>"`, provider/idempotency
   keys, `intent`, `classification_json`, `processed_at=NULL`); no message
   state/stop yet; commit.
2. **Engine call** (separate transaction):
   `engine.handle_event("replied", message_id=message.id,
   reply_event_id=reply.id, replying_email=<normalised from>, intent=<intent>,
   evidence_ref="reply:<uuid>", actor_type="worker", actor_id=<token id>)`.
   Engine loads committed reply event, verifies persisted from hash/intent/
   evidence, computes `reply_matches_recipient` (exact original/curated alias),
   applies core quarantine/baselines and module effects, and returns
   `EventOutcome` (`reply_matches_recipient`, `quarantined`, effects, error).
   Positive non-recipient-matched is quarantined before module (no lift/consent/
   never-mail/hold change; `compliance.reply_quarantined` audit). Negative/
   opt_out baseline uses the replying exact address/company. Module failure
   fail-safe baseline still applies; G6 never loses the reply evidence (already
   committed).
3. **G6 transaction 2**:
   - For **recipient-matched** replies (`reply_matches_recipient=true`):
     set answered message `state='replied'` (unless already). For
     **non-recipient-matched** replies do **not** set `replied` (state remains;
     no lift/consent; negative/opt_out permanent baseline still applied).
   - For every message-associated reply, stop the contact's other `approved`
     messages across campaigns: set `held`, `error='reply_stopped'`, audit
     `message.held`/`sequence.stopped`; no claim release; drafts/other contacts
     untouched. (Flag: non-matching positive also stops the answered contact's
     sequence per ADR 0006 R10; see §1.2.)
   - **POPIA follow-up draft** only when recipient-matched positive, engine
     outcome not quarantined/error and a `LedgerConsent` row exists for this
     `reply_event_id`; create follow-up campaign+draft (§8) if contact/list/
     policy conditions hold; else audit `follow_up.skipped` (reason) for
     operator review/one-off reply. No draft for CAN-SPAM/non-one-shot.
   - Set `reply_events.processed_at=now` and
     `reply_events.reply_matches_recipient=outcome.reply_matches_recipient`
     (one-way); audit `reply.processed`/`follow_up.created|skipped`; commit.
4. **Crash healing**: if G6 dies after step 1 before step 3, reply row has
   `processed_at IS NULL`; replay by provider/idempotency key resumes at step 2
   (engine idempotent: consent unique per reply event, suppression unique, lift
   no-op; quarantine audit may repeat) then step 3 (follow-up unique per reply),
   sets processed_at. Once processed, duplicates return 200 idempotent with no
   side effects. Reply evidence/message state are durable before engine fail-
   safe can roll back; engine never loses reply evidence.
- **Late/duplicate**: later positive after opt-out/negative cannot lift/consent
  (no consent → no draft); later negative/opt-out after positive appends
  permanent never-mail; OOO/auto/unknown after positive leaves consent/hold as
  is; late positive after long hold/possibly_sent processed normally; replies
  to `possibly_sent` accepted; replies to `failed` quarantined as non-
  replyable. No auto-reply ever.

## 7. Deterministic intent classification

`classify_reply(headers, subject, text, *, truncated=False, own_footer_lines=())`
is pure core (no DB/network/model), pinned by `tests/unit/test_intent.py`.
Matched policy footer values (legal_name, postal_address, opt_out_line,
unsubscribe URL) pass as `own_footer_lines`; unmatched pass none.

1. **Prepare** text: NFKC, casefold, collapse whitespace. Strip quote/footer/
   signature before matching: lines starting `>`; blocks after `On ... wrote:`/
   `-----Original Message-----`/`Begin forwarded message:`; text after `-- `
   or `--` signature delimiter; lines equal/containing own footer values and
   generic footer lines (`Unsubscribe:`, `To unsubscribe`, `Reply STOP`);
   trailing quoted original block if it begins with original From/Subject
   pattern. Retain unquoted sender-authored reply content.
2. **Caps/windows**: server text max 32,000 chars; classifier scans first
   16,000 + last 4,000 chars of cleaned/whole text (20,000-char window). If
   `truncated=true` or message/text was longer than the window/longer than
   20,000 chars, the classification is **capped**: strong auto/opt_out/negative
   patterns in either window are honoured; if none, intent is `unknown` and
   **never positive** (no consent from a truncated long message). Strong
   opt_out in either window is honoured; empty/whitespace-only text with no
   auto header → `unknown`.
3. **Precedence (final, compliance ruling)**:
   1. **Transport auto-reply headers → `auto_reply`**: `Auto-Submitted` present
      and trimmed/casefolded value is not `no` (auto-replied/auto-generated/
      auto-notified/empty/other); or `X-Autoreply` / `X-Autorespond` /
      `X-Autoresponder` present with value not empty/`no`/`false`/`0`/`off`
      (or header present without explicit no); or `Precedence` in
      `{bulk, auto_reply, auto-reply, junk}`. If an auto header applies and
      the cleaned sender-authored top text/subject contains an explicit
      opt-out phrase, intent stays `auto_reply` and
      `opt_out_text_in_auto_reply=true` is recorded for operator review; never
      consent, never auto-reply.
   2. **Explicit opt_out in cleaned sender-authored body/subject → `opt_out`**:
      bare whole cleaned content `stop`/`stop all` or `unsubscribe`; or clear phrases `stop
      emailing`, `stop contacting`, `stop messaging`, `please stop`,
      `unsubscribe`, `opt out`, `opt-out`, `remove me`, `remove my email`,
      `remove my address`, `take me off`, `do not contact`, `don't contact`,
      `do not email`, `don't email`, `never email`, `no more emails`, `stop
      sending`, `leave me alone`, `no further contact`; curated multilingual
      equivalents (e.g. Afrikaans `uitskryf`/`verwyder my`/`moenie kontak nie`,
      French `désabonner`/`arrêtez de m'envoyer`/`ne plus contacter`, Spanish
      `darse de baja`/`no contactar`, German `abmelden`/`nicht kontaktieren`,
      Portuguese `descadastrar`/`não contactar`). Phrase tables are module
      constants pinned by tests.
   3. **OOO/auto-reply content patterns → `auto_reply`**: after opt_out (not
      before); deterministic subject/body phrases `out of office`,
      `out-of-office`, `automatic reply`, `auto reply`, `auto-reply`,
      `autoreply`, `away from the office`, `away from work`, `currently away`,
      `on vacation`, `annual leave`, `maternity leave`, `paternity leave`,
      `limited access to email`, `delayed response`, `will respond when I
      return`, multilingual equivalents.
   4. **Negative → `negative`**: bare whole cleaned content `no` or `no thanks`
      (compliance ruling: bare NO is negative/`negative_reply`, not opt-out);
      or phrases `no thanks`, `no thank you`, `not
      interested`, `not for us`, `no interest`, `decline`, `not now`, `no
      need`, `don't want`, `do not want`, `we're okay`, `we are okay`, `not
      looking`, multilingual refusals; explicit opt-out already caught.
   5. **Positive/questions → `positive`**: explicit `yes`, `yes please`, `send
      more`, `send me more`, `more info`, `more information`, `tell me more`,
      `interested`, `please send`, `send details`, `send information`, `I
      would like more`, `would like information`, `sounds good`, `happy to
      hear more`, multilingual positives; or the cleaned content contains `?`
      and is not capped (a direct question counts positive engagement).
      Ambiguous statements, bare thanks/ok/received, empty → `unknown`. A
      capped/truncated/long message never becomes positive.
   6. **Unknown** otherwise; malformed input/error → `unknown` (never
      positive/consent).
- **Output**: `Classification(intent, matched_rule, auto_reply_source,
  truncated, opt_out_text_in_auto_reply)` — safe metadata only; stored in
  `reply_events.classification_json`; `reply_matches_recipient` comes from the
  engine outcome and is stored one-way on `reply_events.reply_matches_recipient`
  and recorded in G6 audit/compliance/UI. Raw reply text is encrypted only;
  never audit/logs. `matched_rule` codes: `auto_submitted`,
  `x_autoreply`, `precedence`, `opt_out_bare`, `opt_out_phrase`, `ooo_phrase`,
  `negative_bare`, `negative_phrase`, `positive_phrase`, `question`, `capped_unknown`,
  `unknown`, `none`; `auto_reply_source`: `auto_submitted`, `x_autoreply`,
  `precedence`, `subject_ooo`, `body_ooo`, `none`.
- **Header names** case-insensitive; values untrusted text; OOO/opt-out/
  negative/positive phrase lists deterministic and pinned; no local/Sender
  classification.

### 7.1 Transition matrix

Bare whole-message rulings: `STOP`, `STOP ALL` and `UNSUBSCRIBE` are opt_out
(permanent never-mail reason `opt_out`); bare `NO` and `NO THANKS` are negative
(permanent never-mail reason `negative_reply`). Both are permanent blocks; the
matrix rows below apply by resulting intent.

| Reply | POPIA one-shot policy | CAN-SPAM/non-one-shot |
|---|---|---|
| recipient-matched `positive` | engine lift hold + grant exact-email consent; message `replied`; `reply_stopped` other approved for contact; follow-up draft if consent/contact/list/policy conditions; no auto-send | message `replied`; `reply_stopped`; no consent/hold/follow-up; no auto-reply |
| recipient-non-matched `positive` | engine quarantine; no lift/consent/never-mail/draft; message state not `replied`; `reply_stopped` applies per §1.2 ruling; audit `compliance.reply_quarantined`; operator review | same |
| `negative` matched | permanent `ledger_never_mail` (`negative_reply`); no lift; message `replied`; stop; no draft | permanent `negative_reply`; `replied`; stop |
| `negative` non-matched | permanent `negative_reply` for replying address/company; message not `replied`; sequence stop applies per §1.2; no draft | same |
| `opt_out` matched | permanent `opt_out`; `replied`; stop; no draft | permanent `opt_out`; `replied`; stop |
| `opt_out` non-matched | permanent `opt_out` for replying address/company; message not `replied`; sequence stop applies per §1.2; no draft | same |
| `auto_reply` matched | no consent/lift/never-mail; hold stays; `replied`; stop; listening continues; no draft | `replied`; stop; no permanent; no draft |
| `auto_reply` non-matched | no consent/lift/never-mail; message not replied; sequence stop applies per §1.2; listening continues | same |
| `unknown` matched/non-matched | no consent/lift/never-mail; message replied only if matched; stop; no draft | no permanent; no consent; stop; no draft |
| unmatched/non-replyable | quarantine no state; stored `message_id NULL`; intent/classification retained; audit/alert; no draft | same |
| `opt_out` link event | permanent never-mail (email+company keys) directly/engine; no message state change | same |

## 8. POPIA `follow_up` drafts and operator approval

- **Creation conditions (all required)**: a recipient-matched positive reply;
  engine outcome did not quarantine/error; a `LedgerConsent` row exists for
  this reply event (successful lift+consent); the **exact replying email** has
  an existing Contact in the tenant; that contact is a member of the source
  campaign's list; the source message's pinned policy exists and is not
  disabled and its module is available; the source list still binds that
  policy (`list.policy_id == source_message.policy_id`). If any fails: **no
  contact/list auto-create**, no follow-up draft; audit `follow_up.skipped`
  with reason (`reply_contact_missing`, `list_membership_missing`,
  `policy_disabled`, `policy_mismatch`, `module_unavailable`,
  `consent_missing`, `not_one_shot`, `placeholder_invalid`); reply detail
  offers operator review / one-off reply-to-inbound (`reply` kind with
  inbound evidence) after an operator explicitly creates/associates the
  contact/list entry. No auto-contact/list-add (compliance final ruling).
- **Idempotent one campaign+draft per reply event**: G6 transaction creates
  a `campaigns` row (`origin='follow_up'`, `source_campaign_id`,
  `source_reply_event_id` unique per reply event, `name="Follow-up: <source
  name>"` ≤200, same `list_id`/`policy_id`, `message_kind='follow_up'`,
  `status='active'`, `template_json` chosen from tenant/policy follow-up
  setting or placeholder, `follow_up_template_source='tenant'|'placeholder'`)
  and exactly one `messages` row (`origin='follow_up'`,
  `follow_up_reply_event_id`, kind follow_up, campaign/contact/policy, state
  `draft`, rendered encrypted subject/body from the template with shared
  footer/link/message-token, `draft_template_json`, `unsubscribe_link_rendered`,
  `scheduled_at=now`, `attempt_count=0`, approved_by/at NULL, error NULL) in the
  **same transaction**. It never goes through G5 `activate_campaign`
  materialization; `activate_campaign` refuses `origin='follow_up'`. Partial
  uniques `(tenant, source_reply_event_id)` and
  `(tenant, follow_up_reply_event_id)` make duplicates impossible. If creation
  races/fails, no send/auto-reply; roll back/audit and operator review.
  Audit `follow_up.created`, ids only (message/campaign/source/reply/contact;
  no raw email/body); `follow_up_template_source` placeholder flagged
  "Default placeholder — review before approval" in UI.
- **Follow-up template setting**: preferred tenant setting
  `follow_up_template` `{subject, body}` (tenant-scoped; could be a policy
  setting later; G6 uses tenant `settings` key). Validate with the template
  validator for POPIA `follow_up` link mode (`allowed`; variables
  first_name/company/sender_name/legal_name/unsubscribe_url; no unresolved
  braces; bounds; body only link), save owner/operator step-up/CSRF, audit
  `follow_up_template.updated` (hash, no body). If absent or invalid, use a
  **neutral placeholder template** (core constant, not de facto legal copy),
  explicitly flag `follow_up_template_source='placeholder'`/needs-review;
  it must still pass guard at approval; operator edits before approval.
  Default placeholder example:
  ```
  subject: "Following up"
  body: "Hello {{first_name}},\n\nThank you for your reply. As requested, here is a little more information about {{legal_name}}.\n\nPlease reply if you would like to discuss this further.\n\nTo stop receiving these emails, you can unsubscribe here: {{unsubscribe_url}}"
  ```
  POPIA follow_up link allowed, so the variable renders; footer adds
  identity/postal/opt-out. Operator may replace with the configured template/
  copy; no auto-copy of legal claims.
- **No auto-send**: message starts `draft`; only owner/operator explicit
  approval via existing G5 `POST /messages/{id}/approve` (step-up+CSRF) moves
  it; dispatcher never approves; outbox only after approval; G5 guard/assess
  run at approval and dispatch. No claim is created at draft creation or
  editing; POPIA `follow_up` has no one-shot claim and `message_sent` for
  follow_up creates no send hold (ADR 0006 §5.2). Later negative/opt-out
  before send writes permanent never-mail; engine precedence holds the
  follow-up at approval/outbox; permanent never-mail always blocks.
- **Editing**: `POST /follow-ups/{message_id}/edit` (owner/operator, step-up,
  CSRF, tenant-scoped; message `origin='follow_up'`, kind follow_up, state
  `draft`/`held`/`pending_review`; **never** approved/dispatched/sent/replied).
  Accepts `{subject, body}` template text; validate with the G6 template
  validator using POPIA follow_up mode (body-only `unsubscribe_url`; bounds;
  no stray braces); render with shared footer/token renderer for the contact/
  policy/current tenant; update encrypted subject/body, `draft_template_json`,
  `unsubscribe_link_rendered`, `state='draft'` (unless engine below sets a
  hold), `error=None`, `attempt_count=0`, `scheduled_at=now`, `approved_by/at=
  NULL`, clear lease; audit `follow_up.edited` (template hash, ids). Editing a
  held message with a live claim must not release the claim (follow_up has no
  claim; no release call is made). Then re-run `guard_content` → `assess_message`
  (engine may set `held`/`pending_review` with explanations/citations); never
  auto-approves. Operator then explicitly approves via G5. Edit refused if
  template/link URL cannot be rendered (never empty).
- **Guard**: POPIA `follow_up` `content_guard` requires `legal_name` +
  `opt_out_line` (G5 footer also postal; no unresolved placeholders; no
  misleading claims); normal content/URL/price/offer within recorded consent
  scope allowed; scope conformance is operator/legal judgment — no
  deterministic `outside_consent_scope` code at G6 (§3.1); permanent
  never-mail blocks at assess/core.
  `assess_message` requires exact-email consent, channel email, default scope,
  no suppression/hold; no claim.
- **UI**: follow-up campaigns/list separate/filtered with "Follow-up" badge and
  placeholder needs-review flag; draft edit/approve; source reply/message/
  consent evidence; G5 explanation/citations; contact/list missing states show
  operator actions (create/associate contact via Contacts UI, add to source
  list; then use `POST /replies/{reply_id}/follow-up` explicit operator action
  to create draft, idempotent, same conditions). No auto-creation/no auto-send;
  one-off reply-to-inbound path is an operator-created `reply` kind message
  with persisted inbound reply evidence (G4/G5 `reply` assess requires
  evidence) after contact association.

## 9. Sender App IMAP poller

### 9.1 Configuration

Activate G5 `[imap]` (was forced disabled) with strict validation; stdlib
`imaplib` + `email` (no imap-tools; no new sender runtime dependency):

```toml
[imap]
enabled = true
host = "imap.example"
port = 993
transport = "implicit_tls"     # implicit_tls | starttls | none (loopback only)
username = "inbox@tenant.example"
password_env = "LARCOMBE_IMAP_PASSWORD"   # name only; local secret
mailbox = "INBOX"
poll_seconds = 60              # 5–3600
max_backoff_seconds = 300      # 1–3600
max_messages_per_poll = 20     # 1–100
max_message_bytes = 131072     # 128 KiB default (compliance); 64 KiB–1 MiB
mark_seen = false              # false default
own_addresses = ["inbox@tenant.example", "sender@tenant.example"]  # optional, ≤20
```

- `enabled` true allowed; false no poller. When enabled require host/username/
  password_env/mailbox; secrets env/config local-only, never sent to control
  plane/audit/logs; `transport` none only loopback; implicit_tls (TLS verify),
  starttls (TLS verify), none loopback; port default 993/143; validate ranges;
  own_addresses validated bare emails ≤20; unknown keys rejected. `mark_seen`
  default false.
- IMAP raw/body cap **128 KiB** (`max_message_bytes` default 131072; 64 KiB–1
  MiB; compliance ruling overrides Sender's 1 MiB default). If RFC822.SIZE >
  cap, fetch a bounded partial body/excerpt up to cap (or headers + bounded
  text) rather than the full message; treat as `truncated=true`; do not lose
  the message solely for size; send the capped excerpt (with `truncated=true`)
  and advance only after 2xx. The classifier's capped rule (§7) applies. If
  partial fetch itself fails, retry/backoff/park attention (no content leak).
- IMAP password/credentials local only; doctor read-only (§9.5).

### 9.2 Local state and idempotency

- `state_dir/imap/<account_hash>.json` mode 0600, atomic temp+fsync+rename;
  content only `{version, account_hash, mailbox, uidvalidity, last_uid,
  updated_at}` — no body/From/subject/Message-ID/token. account_hash = keyed/
  sha256 hash of host/port/username/mailbox/transport; no PII in filename.
  Corrupt/unreadable state quarantined to `state_dir/imap_attention/` and
  treated as first run (baseline highest UID; no historical flood).
- First run/no state/UIDVALIDITY change/mailbox reset: read current highest
  UID, store as `last_uid`, process no historical messages (baseline). Optional
  initial lookback is deferred; G6 baseline only.
- Poll: connect, `EXAMINE`/`SELECT` readonly by default (`mark_seen=false`),
  read `UIDVALIDITY`, `UID SEARCH UID <last_uid+1>:*` (n:* returns highest UID
  even with no new message; filter strictly `uid > last_uid`), bounded chunk
  ≤ `max_messages_per_poll` (20), check `RFC822.SIZE` vs cap, fetch with
  `BODY.PEEK[]`/header+text (and `FLAGS` for \Sent/\Draft skip) without
  changing flags; process ascending UID. Never EXPUNGE/STORE other flags/
  CREATE/DELETE/APPEND/COPY; if `mark_seen=true`, only after 2xx set `\Seen`
  on that UID (never other flags).
- For each UID build payload: `message_ref` = inbound X-Msg-Ref header or null;
  `from` = bare lower-case From; `subject` decoded; `text` decoded/preferred
  text/plain (HTML stripped fallback; attachments skipped; capped to 32,000
  chars and ≤64 KiB payload; quoted history retained for core); `headers` only
  allowlist values present (Auto-Submitted, In-Reply-To, References,
  Message-ID, X-Autoreply, Precedence, X-Msg-Ref; no Reply-To); 
  `provider_message_id` = inbound Message-ID or synthetic
  `imap:<account_hash[:16]>:<uidvalidity>:<uid>`; `idempotency_key =
  "reply:" + sha256("larcombe-reply:" + account_key + ":" +
  provider_message_id)` stable across restarts; `truncated` true when IMAP/
  body was capped. POST; only after 2xx advance `last_uid` and persist state.
  Crash after 2xx before persist re-POSTs same UID/key; server idempotent.
  - 401/403: keep cursor, backoff (token/allowlist/scope; doctor hint); 429/
    5xx/network: retry same UID with exponential backoff/Retry-After, no
    advance; 409/4xx (permanent): park small JSON `{account_hash, mailbox,
    uidvalidity, uid, error_code, status}` in `state_dir/imap_attention/`
    (no body/From/subject/Message-ID), advance, continue; unknown/quarantine
    is 2xx success → advance.
- No persistent reply-body journal: pending reply POSTs are retried in-process
  for the same UID; after restart the UID is refetched because last_uid was not
  advanced. No body/recipient/MIME stored locally beyond the provider mailbox.
  Attention files contain no content.

### 9.3 Loop integration

Single-threaded, one-message-at-a-time process:

1. Replay pending delivery reports (G5 journal) first.
2. If a pending transient reply report exists from the current cycle, retry
   it; **a pending transient reply report blocks new outbox leases**
   (conservative: a known opt-out/reply may not yet be applied; no new send
   until confirmed). Pending delivery reports also block new outbox leases.
3. Poll IMAP when due (`imap.poll_seconds`); IMAP failure/backoff must **not**
   stop SMTP delivery/outbox work: record its failure/backoff and continue to
   outbox unless a pending reply report blocks new leases. Polling continues
   regardless of never-mail/send-hold state (listening is not blocked).
4. Outbox fetch → SMTP send → delivery report as G5. No concurrent SMTP/IMAP
   sends; IMAP poll between cycles; bounded messages/timeouts.
5. `run --once`: pending delivery replay, pending reply retry, one IMAP poll
   if due, one outbox cycle, exit.
- Backoff exponential jitter capped at worker/imap max; 401/403 backoff/warn
  (no busy loop); 409/4xx park/advance.

### 9.4 Parsing and own-message skipping

- Fetch headers From, Subject, Message-ID, In-Reply-To, References,
  Auto-Submitted, X-Autoreply, Precedence, X-Msg-Ref, Reply-To and MIME body
  with `email`/policy; decode RFC 2047/encoded words/charsets with safe
  fallbacks (UTF-8 then latin-1/replacement); one broken message must not fail
  the poll (park/attention/advance or retry safely).
- Prefer `text/plain`; if only HTML, strip tags/scripts/decode entities
  deterministically to text; skip attachments/no local storage; cap text to
  fit 32,000 chars and 64 KiB POST; set `truncated=true` if capped; retain
  quoted history for core (no local quote/footer stripping); no local intent/
  classification; no auto-reply/auto-consent.
- Never skip auto-replies (they must be posted/classified); skip only own
  outbound: From in `own_addresses`, `sender.from`, `reply_to`, or polled
  username (if email), or messages carrying `\Sent`/`\Draft` flags. Other
  tenant/external addresses are not skipped (server classifies/matches/
  quarantines).
- No raw MIME/attachments/credentials in POST/logs/state/attention; log only
  account hash/UID/status/error code (no local intent/body/From/subject).
- `provider_message_id` inbound may contain `@`/domain; stored DB only (not
  audit). Synthetic IDs opaque.

### 9.5 Doctor

When `[imap].enabled=true`: connect (implicit TLS/STARTTLS verify; loopback
none only), LOGIN with env password (never print), EXAMINE/SELECT configured
mailbox, NOOP, LOGOUT/QUIT; **no FETCH/STORE/SEARCH mutation**, no marking
read, no content printed. Failures redacted/non-zero/actionable hint. Disabled:
validate config, report inactive (no connection). Check `whoami` scopes include
`replies:write` when enabled; hint to rotate/create token; server 403 until
then. No inbound listener; outbound HTTPS/IMAP only; provider-API reply adapter
is later with same POST contract.

## 10. DNS diagnostics

- `dnspython>=2.7,<3` core dependency; CLI and portal use the same pure checker;
  in-process TTL cache only (no DNS table); no DNS in unit tests (injected
  resolver). DNS is **diagnostics, not a compliance certificate**; UI/CLI
  wording uses "record found"/"record not found"/"warning", never "compliant".
- CLI `larcombe dns check --domain <domain> --selector <selector> [--json]`
  (read-only DNS; no admin required). Validate labels (LDH, ≤253, no wildcards/
  paths; selector ≤100). Prints readable or JSON `{domain, selector, spf, dkim,
  dmarc, warnings, errors, checked_at, cached}`; exit 0 when checks ran
  (warnings allowed), 1 on resolver/usage error, 2 usage.
- Checks: SPF at domain (v=spf1; missing `spf_missing`; multiple
  `spf_multiple`; `all`/`+all` permissive warning; `~all`/`?all` soft warning;
  no `all`; lookup mechanisms >10 `spf_lookup_limit`; malformed); DKIM at
  `<selector>._domainkey.<domain>` (`v=DKIM1` optional, `p=` required non-empty;
  missing/multiple/revoked/malformed/unsupported key warning); DMARC at
  `_dmarc.<domain>` (`v=DMARC1`, `p=none` warning, quarantine/reject good,
  missing/multiple/malformed, pct<100 warning). NXDOMAIN/NoAnswer = missing
  warning; NoNameservers/timeout/SERVFAIL = error `dns_unresolved`. TXT values
  untrusted: escape/truncate in UI/CLI; never interpolate HTML/commands.
- Cache `(domain, selector, record-name, type)` TTL min(record TTL 300s),
  negative ≤30s; injectable clock/resolver; per-process only.
- Tenant setting `dns` `{domain, selector, mode: "warn"|"hold"}` default
  `{domain: tenant.sending_domains[0] or "", selector: "", mode: "warn"}`.
  Domain must be one of tenant `sending_domains` in UI/setting; CLI syntactically
  valid any. Owner/operator step-up/CSRF; audit `dns.settings_updated` (domain/
  selector/mode; no secrets). `warn` default: UI banner only, no send effect.
  `hold` explicit opt-in: approval, dispatcher pre-flight and outbox lease run
  cached DNS check; if blocking (missing/invalid/multiple SPF/DKIM/DMARC, or
  resolver failure) message held (`dns_not_configured`/`dns_unavailable`, audit
  `message.held`) until fixed/mode changed; default never hold. DNS does not
  modify DNS or send mail.
- UI `/settings/dns` (all authenticated read; manage owner/operator + step-up/
  CSRF): domain/selector/mode, Check now read-only, per-record found/not found/
  warnings, cache age, docs link; autoescaped; no third-party assets.

## 11. Portal UI

Existing components/auth.js only; no inline JS/styles, no `|safe`; autoescape;
tenant scoping; caps/pagination; 404 cross-tenant.

1. **Replies** `/replies`: filters all/matched/quarantined/intent; columns
   received/intent/sender (decrypted from from_email_enc for authorised tenant
   users; quarantine too)/subject (decrypted)/matched message+campaign/state/
   processed; pagination; viewer read-only; nav badge for quarantine.
2. **Reply detail** `/replies/{id}`: allowlisted header summary, decrypted body
   (authorised), intent/classification safe metadata (matched_rule,
   auto_reply_source, truncated, opt_out_text_in_auto_reply, reply_matches_
   recipient from outcome), matched message/campaign, evidence, G4 compliance
   explanation/citations, follow-up link, quarantine reason; no retry/auto-
   reply/approve for replies; body never audit.
3. **Quarantine** `/replies?filter=quarantined` (or `/quarantine`): unmatched/
   non-replyable; read-only at G6; operator can pause campaigns/contact; no
   automatic suppression/consent; no tenant data on public pages.
4. **Follow-ups** `/follow-ups`/filter: drafts/held/pending/approved/replied
   follow-up messages with source campaign/reply/contact/consent evidence;
   placeholder/default badge (needs review) when source=placeholder; edit form
   (`POST /follow-ups/{id}/edit`) with template variables and body-only
   `{{unsubscribe_url}}` help; rendered preview; approve via G5; G5 guard/assess
   explanation/refusal; missing contact/list/policy states show operator
   actions (Contacts/add to list) and explicit `POST /replies/{id}/follow-up`
   when contact now exists; no auto-send/auto-approve; no approve for sent/
   possibly_sent.
5. **Message detail** extended with reply events/follow-up source; no audit
   content.
6. **DNS** `/settings/dns`; **Unsubscribe settings/branding** `/settings/
   unsubscribe` (display_name/accent/logo same-origin/intro/expiry; wording
   preview; audit; viewer read-only); **Follow-up template** on same settings
   or `/settings/follow-ups` (subject/body template validation, placeholder
   reset, hash audit).
7. **Public** `/u/{token}` and `/u/{token}/theme.css`: standalone minimal
   template, no portal nav/session, no third-party assets, single POST button.
8. Nav: Replies, Follow-ups, Settings/DNS; style.css additions only, custom.css
   last/untouched.

## 12. Audit and PII

Tenant-scoped audit actions (worker for API replies, system for engine/sequence
stop/unsubscribe baseline, user for portal edits/settings; global for invalid
public unsubscribe attempts where no tenant is trusted):

- `reply.received`, `reply.matched`, `reply.quarantined`, `reply.processed`,
  `reply.duplicate`, `reply.match_failed` (codes only), `message.replied`
- `message.held`/`sequence.stopped` (`reply_stopped`, other approved contact
  messages)
- `follow_up.created`, `follow_up.edited`, `follow_up.skipped`,
  `follow_up.campaign_created`, `follow_up_template.updated`
- `unsubscribe.applied`, `unsubscribe.invalid`, `unsubscribe.rate_limited`
  (global denial, no token), `unsubscribe_page.updated`,
  `unsubscribe_settings.updated`
- `dns.settings_updated`, `dns.checked` (optional safe codes),
  `message.held` (`unsubscribe_link_missing`/`missing_unsubscribe_url`,
  `dns_not_configured`, `dns_unavailable`)
- `contact.created` only when an operator explicitly creates/associates; no
  auto contact.
- Engine `event.replied`/`compliance.event`/`compliance.reply_quarantined`/
  `module_error` and core effects.

Safe audit keys: `intent`, `matched_rule`, `auto_reply_source`, `matched_by`,
`truncated`, `opt_out_text_in_auto_reply`, `reply_matches_recipient`,
`reply_event_id`, `source_message_id`, `source_campaign_id`,
`follow_up_message_id`, `origin`, `already_unsubscribed`, `idempotent`,
`record_type`, `status`, `warning_codes`, `error_codes`, `dns_domain`,
`dns_selector`, `dns_mode`, `cache_hit`, `evidence_ref`, `recipient_key`,
`email_hash`, `policy_id`, `campaign_id`, `message_id`,
`provider_message_id_present`, `from_email_present` (bool), `classified_truncated`,
`header_names_present` (allowlist names), `token_hint`/hash prefix (never raw
token), `follow_up_template_source`, `placeholder` bool. **Never** audit: From
email, subject, body, MIME, raw header values, raw provider Message-ID (contains
`@`), unsubscribe raw token/URL, nonce, raw IP (bucket hash only), branding
secrets, message content or reply text. `reply_events` stores encrypted body/
from/subject; `headers_json` allowlisted non-PII; `classification_json` safe;
`unsubscribe_tokens` stores hash/opaque keys only; `public_rate_limits` hashed
IP. Raw DB tests assert no plaintext reply body/from/subject/token in
unencrypted columns/audit/logs. Public `/u/` URL necessarily appears in web-
server access logs (token is opaque, single-purpose, no PII; CAN-SPAM non-
expiring and revocable; protect/redact access logs, G7 hardening; accepted
caveat). `no-referrer`/no third-party assets prevent browser Referer leakage.

## 13. Gate G6 tests and manual checklist

All `gate_g6`; no real network/email; mocked DNS/IMAP.

### 13.1 Unit

- `tests/unit/test_intent.py`: positive/negative/opt-out/OOO (headers/wording)/
  ambiguous; quoted own footer/own text not opt-out; bare STOP/STOP ALL and
  UNSUBSCRIBE → opt_out vs bare NO/NO THANKS → negative; multilingual;
  precedence auto-header → opt_out → OOO → negative → positive → unknown;
  auto header + opt-out top text → auto_reply + flag; capped/truncated/long
  never positive; strong opt-out in first/last window; empty unknown; malformed
  unknown; no network/model.
- `tests/unit/test_dns_check.py`: SPF/DKIM/DMARC present/missing/multiple/
  permissive/soft/malformed/lookup-limit; domain/selector validation; resolver
  NXDOMAIN/timeout; cache TTL/negative; no network (fake resolver).
- G6 unit: opaque token random/lookup/hash/no readable claims/revoked/expired/
  non-expiring CAN-SPAM/POPIA expiry; mask; link mode validation required+
  wording rejects variable/auto-appends once, required no wording requires
  variable, allowed optional, forbidden rejects, body-only variable, URL
  unavailable hold; CAN-SPAM `missing_unsubscribe_url`; new explanation codes;
  follow-up template validation/default placeholder; subject normalisation;
  public rate limit; IMAP state/account hash/own skip/HTML fallback/caps/
  partial fetch truncated; reply payload caps/null/header allowlist/
  idempotency math; classification output metadata.

### 13.2 Integration

- `tests/integration/test_replies.py`: `/api/v1/replies` auth matrix (401/403
  replies:write/token/IP/suspended), JSON-only/413 64 KiB/422/400/429, caps
  (text 32k/subject 2k/from 320/headers 8 KiB), cross-tenant, matching
  precedence (message_ref, In-Reply-To/References, subject fallback encrypted
  no SQL substring, ambiguous/latest, non-replyable quarantine), idempotency/
  concurrency (provider/key unique, same key conflict, replay), crash-heal
  processed_at, state/sequence-stop (`reply_stopped`, other approved across
  campaigns, no drafts/other contacts/claim release; only recipient-matched
  sets replied), engine call order/fail-safe, quarantine no state/audit/alert,
  encrypted body/from/subject/classification, no PII audit/events/logs, late/
  multiple, possibly_sent/replied.
- POPIA: positive exact/alias → lift+consent+draft (existing contact+member+
  policy/list match); non-matching positive quarantine/no lift/consent/draft;
  missing contact/list/policy → no draft/`follow_up.skipped`/operator one-off;
  negative/opt-out permanent; OOO/unknown hold stays/no consent/no draft/
  sequence stopped; late positive; permanent never-mail blocks later positive;
  follow-up edit/guard/assess/outbox; no auto-send; no claim at draft; later
  opt-out before send wins; CAN-SPAM positive/negative/opt-out/OOO/unknown
  matrix; CAN-SPAM link required/guard; POPIA R5 forbidden.
- `tests/integration/test_unsubscribe.py`: opaque token no readable claims/no
  PII URL; GET no state/headers/masked/tenant display/no third-party; POST
  permanent never-mail email+company keys via engine when message exists and
  direct fallback when message/contact deleted/policy disabled/module
  unavailable; idempotent repeat; already suppressed; revoked/expired/POPIA
  expiry vs non-expiring CAN-SPAM; wrong tenant/tampered/overlong generic;
  rate limit before lookup/429; public_rate_limits hashed bucket; audit PII;
  reply-based opt-out converges; theme CSS/logo same-origin; token records
  survive message/contact delete; body/from encrypted; no raw token storage.
- DNS warn/hold: settings validation/audit; warn no hold; hold blocks at
  approval/preflight/outbox when missing; resolver failure holds in hold mode;
  complete records allow; cache reuse; mocked resolver.

### 13.3 E2E and Sender App

- `tests/e2e/test_popia_flow.py`: seed POPIA list/policy/template/contact
  (same-company second contact), send via G5/local capture → hold; OOO →
  no auto-reply/hold stays; late positive → consent + follow-up draft; edit/
  approve → outbox → SMTP capture sent; negative/opt-out permanent; re-add
  CAN-SPAM blocked by sticky; unsubscribe link GET/POST.
- Sender IMAP tests (fake in-process IMAP/injected imaplib/aiosmtpd not IMAP):
  UID polling/last UID/UIDVALIDITY baseline/reset, n:* filter, readonly
  EXAMINE/BODY.PEEK/no EXPUNGE, own skip, auto-reply never skipped, HTML
  fallback/attachment skip/charset, 128 KiB cap/partial/truncated/classifier
  capped, no auto contact; crash after 2xx before persist re-POST same key;
  401/403 keep cursor/backoff; 429/5xx retry; 409/4xx park attention/advance;
  pending reply report blocks outbox; IMAP failure doesn't stop SMTP delivery;
  doctor IMAP login no FETCH/STORE; no body/recipient in state/log/attention.
- Playwright/Chromium: `/u/token` GET/POST/repeat/invalid/no state/no third-
  party/headers; replies list/detail/quarantine; follow-up placeholder/edit/
  approve; DNS panel; settings role/step-up/CSRF; no `|safe`/inline; missing
  Playwright fails not skips.

### 13.4 Manual checklist

Local app + dispatcher + Sender App with local SMTP capture and fake/local IMAP
(no real addresses): POPIA positive → follow-up after operator approval;
negative → never-mail; OOO no auto-reply/hold stays; late positive → consent.
Playwright `/u/token` GET/POST/repeat. DNS check on real test domain/selector
with system resolver, record output. Verify raw DB reply body/from/subject
encrypted, no PII audit; checkpoint log.

## 14. Follow-ups and accepted caveats

- **G7**: audit hash chain, pre-auth worker rate limiting/audit-flood hardening,
  cleanup of `public_rate_limits`, access-log token redaction/retention,
  token-record privileged cleanup/revocation UI, DNS persistent cache if needed,
  hardening, legal review of follow-up/unsubscribe wording.
- **Later**: self-hosted tenant-domain unsubscribe page (inbound Sender App
  listener, opt-in), provider-API reply adapters, richer multilingual lexicon,
  historical IMAP lookback, operator quarantine actions/manual suppression,
  policy-level follow-up template setting, imap-tools alternative.
- **Accepted caveats**: unsubscribe tokens appear in web-server access logs
  (opaque, no PII; CAN-SPAM non-expiring/revocable; protect logs); no auto
  contact/list-add means alias replies without an existing exact-email contact/
  list membership do not auto-create follow-up drafts — operator reviews/uses
  one-off reply after associating contact; IMAP at-least-once/cursor depends on
  local state; truncated/oversize messages never become positive and only
  strong auto/opt_out/negative in scanned windows classify; subject fallback
  bounded/recent; forged refs cannot grant consent (engine sender match);
  non-matching positive sequence stop ruled by Lead (§1.2); DNS is
  guidance, not compliance certificate; `hold` can block on resolver failure by
  design; pre-G6 messages `unsubscribe_link_rendered=false` held if required
  (recreate; no automatic re-render); `docs/popia-reply-lifecycle.md` wording
  revised in G6 docs; CAN-SPAM `reply` link required at G6 (legal exemption can
  change module mapping in a later reviewed release); POPIA follow-up default
  placeholder not legal copy; legal review R4/R5/R6 and wording before
  commercial use; no model/LLM in replies/DNS/unsubscribe/follow-up; no auto-
  reply ever.
- **Sequence stop (Lead-approved)**: §1.2 keeps `reply_stopped` — holding
  remaining approved messages for the answered contact with no claim release —
  for every message-associated reply, including non-recipient-matched positive;
  the answered message is not set `replied` and no lift/consent/never-mail/
  draft is created. This matches ADR 0006's core sequence stop and resolves the
  addendum's "quarantines no state" wording as to the answered message/ledger.
- **G6 docs task (confirmed)**: update `docs/popia-reply-lifecycle.md` (and the
  `docs/popia-tenant-control-plane.md` §5 wording) in G6 to map the product's
  post-send "never-mail" state to the liftable `ledger_send_hold`, distinct from
  permanent `ledger_never_mail`; a late positive lifts the hold and grants
  exact-email consent, while permanent never-mail is never overridden. This is a
  required G6 documentation deliverable, not an optional follow-up.

## 15. Reconciliation rulings (sender and compliance proposals)

### 15.1 Adopted from the Sender App/IMAP proposal

- Activate `[imap]`; add `poll_seconds` 60 (5–3600), `max_backoff_seconds` 300,
  `max_messages_per_poll` 20 (1–100), `max_message_bytes` default **128 KiB**
  (compliance; overrides Sender's 1 MiB; 64 KiB–1 MiB), `mark_seen=false`,
  `own_addresses` optional; strict validation; loopback-only `none`; password
  env local-only; doctor read-only login/select/NOOP/logout, no FETCH/STORE.
- Single process/thread cycle: delivery journal replay → pending reply report
  replay → IMAP poll if due → outbox fetch/SMTP/report; per-poll cap; IMAP
  failure doesn't stop SMTP; pending transient reply report blocks new outbox
  leases (adopted).
- Stdlib `imaplib` + `email`; no imap-tools/no sender dependency.
- 0600 state file only version/account_hash/mailbox/uidvalidity/last_uid/
  updated_at; atomic; advance only after 2xx; crash re-POST same key; baseline
  first run/UIDVALIDITY/mailbox reset; corrupt state quarantined.
- SELECT/EXAMINE readonly, BODY.PEEK, UID SEARCH filter > last_uid (n:*),
  RFC822.SIZE/128 KiB cap, bounded chunks, mark_seen only after 2xx, never
  EXPUNGE/STORE other flags/CREATE/DELETE/APPEND/COPY.
- Parse headers/body; never skip auto-replies; skip own outbound via
  own_addresses/sender.from/reply_to/username/\Sent/\Draft; text/plain preferred,
  HTML stripped fallback, attachments skipped, charset fallback; quoted text
  retained; cap 32,000 chars/64 KiB; no local intent; `truncated` set when
  capped.
- `POST /api/v1/replies` payload `{message_ref (inbound X-Msg-Ref or null),
  from (bare lowercase), subject, text, headers allowlist, provider_message_id
  (inbound or synthetic account_hash|uidvalidity|uid), idempotency_key
  ("reply:"+sha256(...)), truncated?}`; responses 200/201 `{ok, reply_id,
  message_id, state, quarantined, idempotent}`; quarantine 2xx; 401/403 keep
  cursor/backoff; 409/4xx park `state_dir/imap_attention` (UID/account/error
  only) and advance; 429/5xx/network retry same UID with Retry-After/no
  advance. Token needs `replies:write`; doctor hint. Poll regardless of
  never-mail/hold.
- **Difference**: body cap **64 KiB** (compliance) overrides Sender's 256 KiB
  proposal; Sender truncates text (≤32,000 chars and payload fit) and sets
  `truncated=true`; server rejects over-cap. `max_message_bytes` **128 KiB**
  (not 1 MiB) with partial/capped excerpt + `truncated=true` rather than
  parking/advancing all >1 MiB messages; oversized/parse-failed partial still
  parks attention only when fetch/parse fails.

### 15.2 Adopted from the compliance proposal and addendum

- Opaque server-recorded unsubscribe tokens (`unsubscribe_tokens`, random
  256-bit raw, SHA-256 hash only, no readable tenant/policy/message/recipient/
  email_hash in URL); GET tenant display name + masked recipient only; generic
  invalid/expired; no PII URL. POST permanent never-mail for email+company keys
  independent of message/contact/policy/module survival, with engine
  `handle_event("opt_out")` when message/contact exists plus direct ledger
  fallback; idempotent; CAN-SPAM non-expiring/revocable, POPIA URLs expiry with
  reply fallback; secret rotation does not invalidate (random token hash), no
  signing secret; token records revocable.
- Follow-up only after matched positive + successful engine lift+consent;
  target replying exact email; **no auto contact/list-add**; require existing
  contact + source list membership + original pinned policy not disabled/list
  policy match; one follow-up campaign+draft per reply event, created active
  with exactly one draft, never via G5 activation; `follow_up_template` tenant
  setting preferred, else neutral placeholder flagged needs-review/must pass
  guard; operator edit draft/held/pending_review with shared footer renderer,
  audit, guard→assess, never after approved/dispatched, no claim release; no
  claim at draft; permanent never-mail blocks; later opt-out before send wins.
- Link modes exact: optional `unsubscribe_link` map kind→required|allowed|
  forbidden (absent/unknown forbidden, invalid module invalid/unavailable);
  required+wording rejects variable/`unsubscribe_url_auto_appended` and
  auto-appends wording once; required no wording requires variable/missing
  `missing_unsubscribe_url`; allowed body-only variable/no auto; forbidden
  rejects; wording 1–500 chars exactly one {url}/no other braces/HTML/control/
  PII; body-only variable never subject; module-aware validation; POPIA R5
  forbidden consent_request; POPIA follow_up/reply allowed; CAN-SPAM sequence/
  follow_up/reply required with wording default; new module codes
  `missing_unsubscribe_url`, `unsubscribe_recorded`/`opt_out_recorded`,
  `negative_reply_recorded`; new core codes
  `unsubscribe_url_not_allowed`, `unsubscribe_url_auto_appended`,
  `missing_unsubscribe_url`, `reply_stopped`, etc. Contract stays v1 additive
  (optional attrs/fifth variable; existing modules valid; absent forbidden).
- Intent precedence final: transport auto headers → explicit opt_out cleaned
  body/subject → OOO content → negative → positive/question → unknown; auto
  header + top-text opt-out stays auto_reply with
  `opt_out_text_in_auto_reply` review flag; no consent/auto-reply.
- Caps: POST replies **64 KiB**; text ≤32,000 chars; subject ≤2,000; from
  ≤320; headers combined ≤8 KiB; IMAP raw body cap 128 KiB; truncated/oversize
  never positive; scan first 16,000+last 4,000 chars; strong opt_out in either
  window honoured; empty unknown; safe classifier metadata only.
- `reply_stopped`: G5 `held`, safe error/reason, apply remaining approved
  messages for the contact across campaigns, no claim release, don't touch
  other contacts/drafts; only recipient-matched set message replied; non-
  matching positive quarantines no ledger/message state (sequence-stop ruling
  §1.2); non-matching negative/opt_out permanent for replying address/company
  without lift/consent.
- Theming: display name/same-origin logo/local colour/intro; no third-party
  assets/fonts/scripts/trackers; CSP self/no-referrer/no-store; no tenant data
  on invalid/expired; wording permanent future-email suppression, no deletion
  promise beyond suppression; single POST button.
- DNS diagnostics not compliance certificate; warnings-only default, hold
  explicit opt-in; UI "record found/not found"/"warning"; mocked resolver tests.
- Terminology mapping and docs revision; unknown/auto never consent/no auto-
  reply; CAN-SPAM positive/auto/unknown stop only; negative/opt_out permanent;
  raw type/body/from/subject encrypted only; audit/logs safe.

### 15.3 Decisions / differences and Lead rulings

1. Opaque server-side token table chosen over readable HMAC payload or AEAD
   payload (revocable, no readable claims in URL, CAN-SPAM non-expiring,
   survives message/contact deletion; random token hash no signing secret).
2. Contract version remains `"1"` (optional additive attributes/fifth body-only
   variable; absent=forbidden; old modules valid). **Lead-approved**: existing
   modules remain valid; first-party behavior for already-pinned policies
   changes only under module-version/policy-upgrade rules.
3. Follow-up one campaign+draft per reply event (compliance) rather than one
   shared per-source campaign; no auto-contact/list-add (**Lead-approved,
   compliance final**) rather than automatic contact/list creation; operator
   action `POST /replies/{id}/follow-up` after contact/list exists; one-off
   reply path documented.
4. Follow-up edit re-renders template (variables/link) rather than editing final
   rendered copy; no claim release; guard→assess re-run; no auto-approval.
5. Body cap 64 KiB and IMAP 128 KiB adopted from compliance; Sender's 256 KiB/
   1 MiB proposals overridden, sender truncates/sets truncated. **Lead-approved**
   together with capped excerpt/`truncated`, `truncated` payload key, opaque
   token table and no auto-contact/list-add.
6. Non-matching positive sequence stop accepted per **Lead ruling** (§1.2):
   keep `reply_stopped` for the answered contact's remaining approved messages
   (no claim release), do not set the answered message `replied`, and create no
   lift/consent/never-mail/draft. All other compliance rulings adopted without
   disagreement.
7. `outside_consent_scope` is omitted at G6 (compliance ruling): no reliable
   deterministic rule with the generic consent-scope constant; scope
   conformance is operator approval/legal judgment with a UI reminder and
   documented caveat.
8. Follow-up template setting tenant-scoped at G6 (`settings.follow_up_template`);
   policy-level setting deferred; placeholder flagged.
9. DNS hold enforced at approval/preflight/outbox; warn only UI; dnspython core.
10. No CSRF/public cookie on `/u/` (opaque capability token, GET no state);
    rate limit before lookup; no third-party assets; access-log token caveat.
11. Omission of `outside_consent_scope` confirmed by compliance; revisit only
    if consent scope becomes structured (configured goods/services identifiers
    captured at consent) with a real mapping to message content.
12. CAN-SPAM `reply` link required by default **Lead-approved**; a legal
    transactional exemption would be a later reviewed module change (`allowed`).

No commit/push; ADR 0008 complete for G6 implementation.
