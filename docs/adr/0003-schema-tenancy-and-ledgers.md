# ADR 0003 — Schema, tenancy enforcement and legal-entity ledger keys

- Status: accepted
- Date: 2026-12-29
- Deciders: product owner, architecture, compliance, backend engineering
- Scope: binds the G1 schema and every later migration (G2–G8)

## Context

Larcombe runs one shared PostgreSQL schema. One tenant is one sending legal
entity. G1 must create the core and compliance tables, but several separate
requirements collided in the data model:

- The compliance contract keys one-shot claims by `(tenant, sending domain,
  recipient company, channel)`; the POPIA consent-mode design keys them by
  `(entity_id, company_id, email/domain)` and forbids a second approach on
  *any* channel; the implementation plan keys them by
  `(tenant_id, sending_identity, recipient_key, channel)`. A later key lets a
  second sending domain or another channel evade the one-approach rule.
- "Never-mail" is used for two different facts: a permanent opt-out /
  suppression, and the POPIA post-send state that a genuine positive reply may
  lift. One table cannot safely represent both.
- The plan recommends schema-per-tenant but builds a shared schema, and its
  tables do not bind sessions to a tenant or `list_memberships` to a tenant.
- `compliance_events`, key-version columns, tenant/campaign suspend state and
  `login_attempts` are required by the contract and product rules but absent
  from the data-model appendix.
- The G1.1 seed creates a CAN-SPAM policy before modules exist, contradicting
  "no modules → no policy or send".
- Pre-authentication audit rows have no tenant to belong to.

The product owner accepted the rulings recorded here: shared schema with
database-enforced tenant isolation; sessions and memberships tenant-bound;
ledgers keyed by the legal entity; consent per exact email with scope;
permanent suppression separate from a liftable post-send hold; full history;
one-shot claimed before dispatch. Compliance review accepted the
permanent-suppression / `ledger_send_hold` split subject to the requirements
in §3 and the tests in §11.

## Decision

### 1. Tenancy: one shared schema, three enforcement layers

Every tenant-owned table has `tenant_id uuid NOT NULL`. The tenant row is the
legal entity; a different legal entity is always a new tenant, and a tenant is
never reused for another entity. Sending domains are attributes of the tenant,
never part of a ledger key.

Isolation is enforced at three layers, each independently useful:

1. **Repository API (G1.2).** Every select, update and delete on tenant data
   requires an explicit `tenant_id`. No raw ORM query against tenant tables
   outside repositories.
2. **Composite foreign keys.** Every tenant-owned table that can be
   referenced gets `UNIQUE (tenant_id, id)`. Every foreign key between
   tenant-owned rows is composite and carries the tenant:
   `FOREIGN KEY (tenant_id, parent_id) REFERENCES parent (tenant_id, id)`.
   A child row therefore cannot reference another tenant's parent, and a
   token/cookie bug cannot create a cross-tenant join. This is the structural
   guarantee and it is visible to SQLAlchemy. Pairs include
   `lists → compliance_policies`, `list_memberships → lists, contacts`,
   `campaigns → lists, compliance_policies`, `messages → campaigns, contacts,
   compliance_policies`, `delivery_events → messages`, `reply_events →
   messages`, `compliance_events → messages, compliance_policies`,
   `ledger_marks.source_list_id → lists`, `ledger_consent → reply_events`,
   `ledger_never_mail → reply_events`, `ledger_send_hold → reply_events`,
   `ledger_send_hold → one_shot`/`messages`, and the optional message/policy/
   one-shot references on ledger rows. `reply_events` and every other
   referenced parent carry `UNIQUE (tenant_id, id)`.
3. **Row-level security.** Every tenant-owned table (see §1.2 for the
   exemptions) has RLS **enabled and forced**, with one permissive policy:

   ```sql
   USING (tenant_id = larcombe.current_tenant_id())
   WITH CHECK (tenant_id = larcombe.current_tenant_id())
   ```

   `larcombe.current_tenant_id()` returns the value of the transaction-local
   setting `larcombe.tenant_id` as `uuid`, or NULL when unset. Every
   application transaction starts by `SELECT set_config('larcombe.tenant_id',
   :tenant_id, true)` (SQLAlchemy `after_begin`), and the setting is never
   session-scoped. An unset or empty setting yields NULL, no policy matches,
   reads return zero rows and writes fail — fail closed. Runtime connects as
   a dedicated non-owner role `larcombe_app` (`NOSUPERUSER`, `NOBYPASSRLS`,
   no `CREATEDB`/`CREATEROLE`). Migrations run as the table owner. Role
   provisioning is a deployment concern; migrations do not create roles.
   Tests prove RLS through `larcombe_app`; the CI database superuser bypasses
   RLS and is never the proof.

**1.1 How tenant context is obtained.** The request path is one of:

- an authenticated session: resolve the session row by hashed token, then set
  `larcombe.tenant_id` from the session's bound tenant (§4);
- a worker request: resolve the worker token by hash, then set tenant from the
  token;
- a signed unsubscribe token: verify the HMAC with the server key, then set
  tenant from the verified payload;
- bootstrap/admin CLI: connect as a privileged role, not `larcombe_app`.

No tenant query is issued before the tenant id is known. Because the signing,
hashing and session lookups do not read tenant business data, no security
definer function is needed at G1.

**1.2 RLS exemptions.** RLS filters *tenant-owned business data*. The
identity, credential and capability-resolution tables are global by nature
(a user, passkey or session belongs to a person or a bearer token, and they
are resolved before a tenant exists): `tenants`, `users`, `memberships`,
`sessions`, `passkey_credentials`, `totp_secrets`, `recovery_codes`,
`invites`, `login_attempts`, `worker_tokens`. These still carry `tenant_id`
where tenant-scoped, still have tenant-leading indexes, and every listing
query filters by tenant; they hold no contact/message content. Everything
else in §5 is RLS-enforced, including `audit_log`, `settings`,
`compliance_events`, all ledgers, `company_aliases` and `worker_ip_allowlist`.

**1.3 Deletion.** Deleting a list deletes `list_memberships` only (cascade).
Deleting a contact cascades to its list memberships only. No foreign key or
trigger from a ledger, `compliance_events` or `audit_log` cascades from a
list or contact; `ledger_marks.source_list_id` is set to NULL and nothing else
on the mark changes.

### 2. Recipient identity: `email_hash` and unified `recipient_key`

- `email_hash` = lowercase hex of `HMAC-SHA256(blind_index_key,
  normalise_email(email))`; `normalise_email` trims and lowercases. It is a
  blind index, never reversible, and is the key for exact-email facts. The
  email-scope key is `e:<email_hash>`.
- `recipient_key` is the unified ledger key. It is one of:
  - `e:<email_hash>` — a free-mail address, or an address with no usable
    corporate domain; here the email is its own company;
  - `d:<registrable-domain>` — a corporate domain (lowercase ASCII/punycode
    eTLD+1), not in the curated free-mail set;
  - `c:<slug>` — the canonical key chosen by an operator-curated alias.
  `company_key` on `contacts` stores exactly this unified `recipient_key`.
- **Derivation order:** a curated alias for the domain (`company_aliases`,
  tenant-scoped) resolves the domain to its canonical key; otherwise a
  corporate domain yields `d:<registrable-domain>`; otherwise the key is
  `e:<email_hash>`.
- The free-mail domain set is a curated, versioned list in code; it is never
  inferred per tenant and a free-mail domain is never accepted in
  `company_aliases`. Aliases are added/edited only by an operator, are
  audited, and are additive: deactivating or changing an alias never removes
  a claim, hold, consent or mark. Every company-scoped lookup checks the
  canonical key (`c:<slug>`) and every key in its alias class (each mapped
  `d:<domain>` and any `e:` key already recorded). Alias edits and one-shot
  claims take the same tenant-scoped advisory lock, so an alias change cannot
  race a claim.
- **Every new one-shot claim resolves the recipient to the current canonical
  key of its alias class** — from the recipient's address/domain at claim
  time, not from a previously stored `company_key` — while holding that
  tenant-scoped advisory lock, and inserts `recipient_key = <that canonical
  key>`. Two different domains in one alias class therefore produce the same
  `recipient_key` at insert, and the partial unique index on
  `(tenant_id, recipient_key)` (not merely an application lookup) makes
  concurrent claims for them yield exactly one live claim. An unaliased
  corporate domain resolves to `d:<domain>`; a free-mail address to
  `e:<email_hash>`. A claim for a domain while an alias edit is in flight is
  serialised by the same lock.
- **Adding an alias never creates a new scope that avoids existing facts.**
  Lookups expand over the whole alias class, so a claim, hold, suppression or
  mark written under `d:a.example` is still seen when `d:b.example` is later
  mapped to the same canonical key; no ledger row is rewritten.
  Historical rows keep the key they were written with.
- `company_key` is computed when a contact is created/imported (G3 helper)
  and stored on the contact; it is not editable by list, campaign or contact
  edits. Non-claim ledger rows store the key derived at that time; claim
  inserts always resolve the current canonical key (§3.1); history is never
  rewritten.

**Channels.** The across-channel reading wins: the POPIA "once" rule is one
approach per legal entity and recipient company on any electronic channel.
`channel` and `sending_domain` are recorded on ledger rows as provenance but
are **not** part of any unique key. This is stricter than the contract's
per-channel sketch; the compliance-module contract must be aligned before G4
(§12).

### 3. Ledger tables (exact keys and semantics)

All are tenant-owned, RLS-enforced, `tenant_id uuid NOT NULL REFERENCES
tenants(id)`, with `UNIQUE (tenant_id, id)` where referenced. Timestamps are
`timestamptz` UTC. States and reasons are `text` + `CHECK` constraints, not
PostgreSQL enums, so additions are ordinary migrations. `recipient_key` is
the unified key from §2; `email_hash` is the hex blind index.

**3.1 `ledger_one_shot` — permanent one-approach claim**

Columns: `id uuid PK`, `tenant_id`, `recipient_key text NOT NULL`,
`email_hash text NOT NULL`, `channel text NOT NULL`, `sending_domain text
NULL`, `policy_id uuid NULL`, `message_id uuid NOT NULL`, `state text NOT NULL
CHECK (state IN ('claimed','consumed','released'))`, `consumed_outcome text
NULL CHECK (consumed_outcome IN ('provider_accepted','possibly_sent'))`,
`claimed_at timestamptz NOT NULL DEFAULT now()`, `consumed_at timestamptz
NULL`, `released_at timestamptz NULL`, `release_reason text NULL`,
`created_at`, `updated_at`. `message_id` is `NOT NULL` from claim time, has a
composite FK to `messages (tenant_id, id)`, and is retained in every state;
no state transition clears or changes it.

- **Key:** partial unique index
  `UNIQUE (tenant_id, recipient_key) WHERE state IN ('claimed','consumed')`.
  At most one live claim per legal entity and canonical recipient key
  (company, across aliases, channels, policies and sending domains). Index
  `(tenant_id, email_hash)`.
- **Alias-class resolution at insert:** before the insert, under the
  tenant-scoped advisory lock shared with alias edits, the claim path
  resolves the recipient from its address/domain to the **current canonical
  key** of its alias class and writes that value to `recipient_key`. The
  unique index is therefore on the resolved class key, so two concurrent
  claims naming different domains of one alias class collide on the same key.
  A previously stored contact `company_key` is not trusted for this step.
- **CHECK:** `message_id` is NOT NULL on every row. `claimed` has none of
  `consumed_at`, `released_at`, `consumed_outcome`; `consumed` has
  `consumed_at` and `consumed_outcome`; `released` has `released_at` and
  `release_reason`.
- **Claim before dispatch:** the claim row is inserted in the same transaction
  that moves the message to `dispatched`/leased, before any worker can see it:
  `INSERT … ON CONFLICT (tenant_id, recipient_key) WHERE state IN
  ('claimed','consumed') DO NOTHING RETURNING id`. No row returned means the
  message is held with `one_shot_used`; it is not leased.
- **Transitions:** `claimed → consumed` with `consumed_outcome =
  'provider_accepted'` when the worker reports provider acceptance (`sent`),
  or `consumed_outcome = 'possibly_sent'` when the outcome is ambiguous
  (timeout, dropped connection, or lease expiry with no report → message
  `possibly_sent`). `claimed → released` only on a definite provider refusal
  before acceptance (a `failed` delivery report with `definitive = true`).
  A `claimed` row on which no provider call was ever made stays `claimed`; it
  is never silently released. `consumed` is terminal: a post-acceptance hard
  bounce does **not** release the claim — the claim stays consumed and the
  send-hold stays in place. A later attempt after a release inserts a new
  row; the released row stays.
- **Trigger:** no DELETE; UPDATE only `claimed → consumed` or `claimed →
  released`; key columns (`tenant_id`, `recipient_key`, `email_hash`,
  `message_id`, `channel`, `sending_domain`) are immutable. Released rows are
  history and are never deleted.

**3.2 `ledger_never_mail` — permanent suppression only**

Columns: `id uuid PK`, `tenant_id`, `recipient_scope text NOT NULL CHECK
(recipient_scope IN ('email','company'))`, `recipient_key text NOT NULL`
(`e:<email_hash>` when scope is `email`; `d:<domain>` or `c:<slug>` when
scope is `company`), `reason text NOT NULL CHECK (reason IN ('opt_out',
'negative_reply','hard_bounce','complaint','manual_suppression',
'legal_hold','imported_suppression'))`, `channel text NULL`, `evidence_ref
text NULL`, `message_id uuid NULL`, `reply_event_id uuid NULL`, `created_by
uuid NULL`, `created_at timestamptz NOT NULL DEFAULT now()`. The optional
`(tenant_id, reply_event_id)` reference is a composite FK to `reply_events
(tenant_id, id)`; when `reply_event_id` is set, the reply event must belong
to the same tenant (MATCH SIMPLE skips the check only while the column is
NULL).

- **Unique:** `(tenant_id, recipient_scope, recipient_key, reason)`.
  Index `(tenant_id, recipient_key)`.
- **Append-only:** no UPDATE, no DELETE, ever. A second event of the same
  reason adds nothing; the event history lives in `compliance_events` and
  the audit log. This table is the permanent block; it is never lifted.
- **Blocking:** a recipient is permanently blocked when any row matches
  `scope='email'` and `e:<recipient email_hash>`, or `scope='company'` and
  any key in the recipient's company alias class. It blocks every channel and
  every policy for the tenant.
- **What sets what:** an opt-out (reply or link) or a negative reply writes
  an `email` row for `e:<email_hash>` and, when the address has a corporate
  company key, a `company` row for `d:`/`c:`. A hard bounce writes an `email`
  row only. `manual_suppression`, `legal_hold` and `imported_suppression` may
  be email- or company-scoped; `complaint` is company-scoped for a corporate
  address (email-scoped only for free-mail). For a free-mail key (`e:`) the
  email row is sufficient and the redundant company-scope row is skipped.

**3.3 `ledger_send_hold` — the POPIA post-send hold (liftable)**

This is a new core table, named generically because core contains no country
law; POPIA is its first user. It records "a consent request was sent; nothing
may be sent to this exact email until a positive reply with evidence".

Columns: `id uuid PK`, `tenant_id`, `email_hash text NOT NULL` (the email
that actually received the request), `recipient_key text NOT NULL`, `policy_id
uuid NULL`, `module_id text NULL`, `module_version text NULL`, `channel text
NOT NULL`, `sending_domain text NULL`, `message_id uuid NOT NULL`,
`one_shot_id uuid NOT NULL`, `state text NOT NULL CHECK (state IN
('held','lifted'))`, `held_at timestamptz NOT NULL DEFAULT now()`,
`lifted_at timestamptz NULL`, `lift_reply_event_id uuid NULL`,
`lift_evidence_ref text NULL`, `lifted_by uuid NULL`, `created_at`,
`updated_at`. `message_id` and `one_shot_id` are retained so a later reply or
alias reply can be traced to the request that created the hold. The
`lift_reply_event_id` reference is a nullable composite FK to `reply_events
(tenant_id, id)`: a reply event from another tenant cannot lift the hold.

- **Key:** partial unique index
  `UNIQUE (tenant_id, email_hash) WHERE state = 'held'`; index `(tenant_id,
  email_hash, held_at)`, plus `(tenant_id, message_id)`. The hold is per
  exact email, not company-wide. Silencing one address does not create
  company-scope permanent suppression; other addresses at the same company
  are already blocked from a second request by the consumed one-shot and the
  sticky mark, have no exact-email consent, and each needs its own positive
  reply to become consented.
- **CHECK:** `held` has `lifted_at IS NULL`; `lifted` has `lifted_at`,
  `lift_reply_event_id` and `lift_evidence_ref` NOT NULL. `message_id` and
  `one_shot_id` are NOT NULL and are composite FKs to `messages (tenant_id,
  id)` and `ledger_one_shot (tenant_id, id)`; `lift_reply_event_id` is set only
  when a reply lifts the hold and must reference a `reply_events` row of the
  same tenant.
- **Created** when a send is consumed for a module that requests a post-send
  hold (POPIA consent request): in the same transaction as `claimed →
  consumed` on the one-shot, or when a `possibly_sent` outcome is recorded.
- **Lift:** the only mutation is `held → lifted`, in one transaction that also
  appends the `ledger_consent` row and a `compliance_events` row, on a
  positive reply classified with evidence. A trigger permits only that
  transition and forbids DELETE; key/identity columns cannot change. There is
  no API route, UI control or repository helper that lifts or clears a hold
  outside the compliance engine. A later opt-out does not "un-lift" history:
  it appends permanent suppression, which always takes precedence.
- **Which hold a positive reply lifts:**
  - The reply is matched to the message it answers (via the opaque message
    header, `In-Reply-To`/`Message-ID`, or the worker's reply matching at
    G6), which identifies the hold by `message_id`/`one_shot_id`.
  - If the reply comes from the address that received the request, that
    hold is lifted and consent attaches to that exact email.
  - If the reply comes from a **curated alias** address of the same
    company/alias class, the hold on the email that actually received the
    request is lifted, while consent attaches only to the **replying** exact
    email (`e:<reply email_hash>`). The original recipient then has no
    consent of its own and cannot receive a follow-up.
  - A reply from a different address at the same company that is **not** a
    curated alias lifts nothing: the reply is quarantined for operator
    review and no ledger state changes.
  - Negative, OOO/auto-reply, unknown intent and silence never lift a hold.

**3.4 `ledger_consent` — append-only permission, per exact email**

Columns: `id uuid PK`, `tenant_id`, `email_hash text NOT NULL`, `recipient_key
text NOT NULL`, `channel text NOT NULL`, `scope text NOT NULL`, `granted_at
timestamptz NOT NULL`, `reply_event_id uuid NOT NULL`, `evidence_ref text
NOT NULL`, `wording_version text NULL`, `module_id text NULL`, `module_version
text NULL`, `created_by uuid NULL`, `created_at`. `(tenant_id, reply_event_id)`
is a composite FK to `reply_events (tenant_id, id)`: a consent can only cite
a reply event from the same tenant.

- **Unique:** `(tenant_id, reply_event_id)` (one consent per reply event,
  idempotent). **Lookup index:** `(tenant_id, email_hash, channel)`.
- **Append-only:** no UPDATE or DELETE. A later refusal is expressed by
  appending to `ledger_never_mail`, not by editing consent. Consent is never
  company-wide: a consent for one address does not cover a sibling address.
- `scope` is the non-empty description of the goods/services the recipient
  was asked about; the default scope is what the approved consent request
  asked about. The module decides scope fit; the core stores it verbatim with
  its evidence. Both `reply_event_id` and `evidence_ref` are mandatory.
- **Consent gate:** a send may rely on consent only when there is an
  exact-email `ledger_consent` row for the required `channel` whose `scope`
  covers the content, **and** there is no permanent `ledger_never_mail` row
  (email or company alias class), **and** there is no active
  `ledger_send_hold` for that email. Permanent suppression always wins over
  consent; an active hold always wins over consent.

**3.5 `ledger_marks` — sticky classifications**

Columns: `id uuid PK`, `tenant_id`, `recipient_key text NOT NULL`,
`recipient_scope text NOT NULL CHECK (recipient_scope IN ('company','email'))`,
`mark text NOT NULL`, `source_list_id uuid NULL`, `actor_type text NULL`,
`actor_id uuid NULL`, `evidence_ref text NULL`, `marked_at timestamptz NOT
NULL DEFAULT now()`.

- **Unique:** `(tenant_id, recipient_key, mark)`. Index `(tenant_id,
  recipient_key)`. Keys are unified: `d:<domain>`/`c:<slug>` for a company
  mark, `e:<email_hash>` for an email mark.
- **Lookup tests both forms:** a recipient is marked when a row exists for
  `e:<recipient email_hash>` **or** for any company key in the recipient's
  company alias class (`d:<domain>`/`c:<slug>`). A free-mail recipient has
  only the `e:` form.
- **Write rule:** adding a contact to a list whose policy's module declares a
  sticky mark inserts `e:<email_hash>` for that contact and, for a corporate
  address, also the company key. **Attaching a POPIA policy to an existing
  list, or upgrading a list's policy to POPIA, writes the mark for all
  existing list members in the same transaction**, not only for future adds;
  this backfill is append-only and idempotent on the unique key. The mark is
  permanent: it cannot be downgraded or cleared by list/contact deletion,
  re-import, or policy change.
- **Append-only:** no UPDATE or DELETE. `source_list_id` has a composite FK to
  `lists (tenant_id, id)` with `ON DELETE SET NULL (source_list_id)` so
  deleting a list nulls the pointer and leaves the mark intact.

**3.6 State precedence (for the G4 engine).** For a candidate send, evaluate
in this order; the first decisive fact wins: tenant `suspended`/`terminated` →
blocked; permanent suppression (matching `e:` email key or company alias
class) → permanently blocked; active `ledger_send_hold` for the exact email →
held; sticky-mark/policy mismatch (a POPIA mark found through either lookup
form on a CAN-SPAM list) → held, never treated as CAN-SPAM; a
`ledger_consent` row for the exact email, channel and scope, with no permanent
suppression and no active hold → allowed as a follow-up (the consumed one-shot
is expected and does not block it); otherwise, when the module requires one
and no consent applies, a `claimed`/`consumed` one-shot row → held/denied for
a new request; otherwise the module's `assess` decides. Fail-closed engine
rules (module error, missing policy) layer on top: any error holds the
message.

### 4. Identity, membership and sessions (tenant binding)

- `users` is global identity: `id uuid PK`, `email_enc bytea NOT NULL`,
  `email_hash text NOT NULL UNIQUE`, `display_name text NOT NULL`, `status
  text NOT NULL CHECK (status IN ('active','disabled'))`, `key_id text NOT
  NULL`, `key_version integer NOT NULL DEFAULT 1`, `created_at`, `updated_at`.
  A user may belong to several tenants. Passkeys, TOTP and recovery codes are
  user-level credentials (G2), not tenant-level.
- `memberships`: `id uuid PK`, `tenant_id uuid NOT NULL`, `user_id uuid NOT
  NULL`, `role text NOT NULL CHECK (role IN ('owner','operator','viewer'))`,
  `status text NOT NULL CHECK (status IN ('active','disabled'))`,
  `created_at`, `updated_at`; `UNIQUE (tenant_id, user_id)`,
  `UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, user_id, id)`; FK
  `(tenant_id, id)` to `tenants (id)` and a plain FK to `users (id)`.
  `tenant_id` is mandatory: there is no tenant-less membership.
- **Sessions (created in G2, schema frozen here):** `id uuid PK`, `tenant_id
  uuid NOT NULL`, `user_id uuid NOT NULL`, `membership_id uuid NOT NULL`,
  `token_hash text NOT NULL UNIQUE`, timestamps and `idle_expires_at`,
  `absolute_expires_at`, `elevated_until`, `revoked_at`, plus `ip inet NULL`
  and `user_agent text NULL`. The binding is one composite foreign key:
  `FOREIGN KEY (tenant_id, user_id, membership_id) REFERENCES memberships
  (tenant_id, user_id, id) ON DELETE RESTRICT`. A session cannot exist for a
  tenant in which the user is not (or is no longer) a member, and the
  session's tenant must equal its membership's tenant. A session is valid
  only in that tenant: middleware sets `larcombe.tenant_id` from
  `sessions.tenant_id`, re-reads the session under the same transaction, and
  never accepts a tenant from the request. Switching tenant requires a new
  session minted after re-authentication. Login order is: global primary
  factor (passkey/TOTP/recovery) → membership selection (or the invite's
  tenant) → session row. Sign-out-all revokes every session for the user;
  credential changes revoke all sessions. Every auth event is audited.
- `invites` carry `tenant_id` + `email_hash` + role; `login_attempts` carry
  `tenant_id NULL` (unknown tenant) and never an email in plaintext.
- Worker tokens (G5) carry `tenant_id`, hashed token, scopes (`outbox:read`,
  `delivery:write`, `replies:write`) and revocation; `worker_ip_allowlist` is
  tenant-owned and RLS-enforced once the token has established the tenant.

### 5. Tables and columns beyond the data-model appendix

G1 creates the following. Appendix names are kept; changed or new items are
marked in bold.

| Table | G1 columns and constraints (beyond obvious ids/timestamps) |
|---|---|
| `tenants` | `slug` UNIQUE, `display_name`, `legal_name`, `registration_number NULL`, `address NULL`, `sending_domains text[] NOT NULL DEFAULT '{}'`, **`status` CHECK active/suspended/terminated**, **`status_reason`/`status_changed_at`/`status_changed_by`**. A suspended/terminated tenant is gated at dispatch and worker auth; queued messages are simply not leased. |
| `users` | `email_enc`, `email_hash` UNIQUE, `display_name`, `status`, **`key_id`, `key_version`**. |
| `memberships` | **`tenant_id` (previously missing)**, `user_id`, `role`, `status`, `UNIQUE (tenant_id, user_id)`, `UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, user_id, id)`. |
| `company_aliases` **(new)** | `tenant_id`, `domain`, `canonical_company_key`, `note`, `created_by`, `created_at`, `deactivated_at NULL`, `UNIQUE (tenant_id, domain)`. Free-mail domains rejected. Tenant-scoped, operator-curated, audited, additive, never clears ledgers. |
| `lists` | `tenant_id`, `name`, **`policy_id uuid NULL`** with composite FK to `compliance_policies` ON DELETE RESTRICT; `UNIQUE (tenant_id, id)`. No policy until G3/G4. |
| `contacts` | `tenant_id`, `email_enc`, `email_hash`, `first_name_enc`, `last_name_enc`, `company_enc`, **`company_key` NOT NULL** (unified `d:`/`c:`/`e:` key), `country NULL`, `key_id`, `key_version`; `UNIQUE (tenant_id, email_hash)`, `UNIQUE (tenant_id, id)`, index `(tenant_id, company_key)`. |
| `list_memberships` | **`tenant_id NOT NULL`**, `list_id`, `contact_id`, PK `(tenant_id, list_id, contact_id)`, composite FKs to lists and contacts ON DELETE CASCADE. |
| `compliance_policies` | `tenant_id`, `name`, `module_id`, `module_version`, **`module_contract_version NULL`**, `strictness integer NOT NULL`, `config_json jsonb`, **`sticky_mark text NULL`** (authoritative mark written on list members when this policy is attached; G4 resolves it from module metadata), `created_by`, `created_at`, `updated_at`, `disabled_at NULL`; `UNIQUE (tenant_id, name)`, `UNIQUE (tenant_id, id)`. Rows are never deleted; policies pin `module_id` + `module_version`. |
| `campaigns` | `tenant_id`, `list_id`, `policy_id`, `name`, `template_json`, `message_kind`, **`status` CHECK draft/active/paused/archived**, `paused_at`, `pause_reason`, composite FKs, `UNIQUE (tenant_id, id)`. Paused campaigns are excluded from dispatch. |
| `messages` | `tenant_id`, `campaign_id`, `contact_id`, `policy_id`, `message_kind`, `state` CHECK `('draft','approved','dispatched','sent','replied','failed','possibly_sent','held','pending_review')`, `subject_enc`, `body_enc`, `key_id`, `key_version`, `scheduled_at`, `lease_expires_at`, `next_available_at`, `dispatched_at`, `sent_at`, `provider_message_id`, `idempotency_key`, `error`, **`sending_domain NULL`**; `UNIQUE (tenant_id, id)`, `UNIQUE (tenant_id, idempotency_key)`, index `(tenant_id, state, next_available_at)`. `message_kind` is text validated against the frozen compliance contract (no DB CHECK, so a vocabulary change is not a migration). |
| `delivery_events` | `tenant_id`, `message_id`, `status` CHECK sent/failed, **`definitive boolean NULL`** (true only when the worker confirms the provider refused before acceptance), `provider_message_id`, `idempotency_key`, `raw_json` (sanitised, no body), `reported_at`, `created_at`; `UNIQUE (tenant_id, idempotency_key)`, composite FK to messages. Append-only. |
| `reply_events` | `tenant_id`, **`message_id uuid NULL`** (unknown replies are quarantined, not dropped), `from_email_hash NULL`, `intent NULL` CHECK positive/negative/opt_out/auto_reply/unknown, `body_enc`, `key_id`, `key_version`, `headers_json` (hashed/minimal), `evidence_ref`, `provider_message_id`, `idempotency_key`, `received_at`, `created_at`; partial `UNIQUE (tenant_id, provider_message_id) WHERE provider_message_id IS NOT NULL`, **`UNIQUE (tenant_id, id)`** (referenced by `ledger_consent`, `ledger_never_mail` and `ledger_send_hold`), composite FK to messages. Append-only. |
| `settings` | `tenant_id`, `key`, `value_json`, `updated_by`, `updated_at`; PK `(tenant_id, key)`. |
| `audit_log` | see §6. |
| `compliance_events` **(new)** | `id bigint GENERATED ALWAYS AS IDENTITY PK`, `tenant_id`, `policy_id NULL`, `module_id NULL`, `module_version NULL`, `message_id NULL`, `event_type`, `decision NULL` CHECK allowed/denied/held, `reason_code NULL`, `explanation NULL`, `source_ids text[]`, `effects_json jsonb NULL`, `actor_type`, `actor_id`, `request_id`, `created_at`. Append-only trigger; composite FKs to messages/policies; indexes `(tenant_id, message_id)`, `(tenant_id, created_at)`. Records every assess/guard/event decision, claim/hold/consent/mark/suppression transition and module error with module version and citations. |
| `ledger_one_shot`, `ledger_never_mail`, `ledger_consent`, `ledger_marks` | §3.1, §3.2, §3.4, §3.5. Appendix keys containing `sending_identity`/`channel` are superseded. |
| `ledger_send_hold` **(new)** | §3.3. |

Later migrations (schema frozen but not created at G1): G2 `sessions` (§4),
`passkey_credentials`, `totp_secrets` (with `key_id`, `key_version`),
`recovery_codes`, `invites`, `login_attempts`; G5 `worker_tokens`,
`worker_ip_allowlist`.

### 6. Audit log

Columns: `id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY` (monotonic
order for the chain), `tenant_id uuid NULL REFERENCES tenants(id)`,
`actor_type text NOT NULL CHECK (actor_type IN ('user','worker','system',
'anonymous'))`, `actor_id text NULL`, `action text NOT NULL`, `target_type
text NULL`, `target_id text NULL`, `before_json jsonb NULL`, `after_json
jsonb NULL`, `reason text NULL`, `request_id text NULL`, `ip inet NULL`,
`user_agent text NULL`, `prev_hash bytea NULL`, `hash bytea NULL`,
`created_at timestamptz NOT NULL DEFAULT now()`.

- **Tenant handling.** `tenant_id` is NOT NULL for every tenant-scoped action
  and automated decision. It is NULL only for rows that genuinely precede
  tenant resolution: an unknown-email login failure, an invalid/expired
  invite or token, a malformed request, or platform maintenance. A CHECK
  enforces `tenant_id IS NOT NULL OR actor_type IN ('system','anonymous')`.
  Global rows never contain the attempted email, token or credential — only
  `email_hash`, opaque ids and outcome.
- **RLS.** Tenant policy as in §1; a second permissive `FOR INSERT` policy
  allows only the global shape (`tenant_id IS NULL AND actor_type IN
  ('system','anonymous')`). Tenant sessions can therefore read only their
  own rows and can write both tenant and global audit rows; nothing can
  update or delete. Platform-operator reads use a privileged role, not the
  tenant application role.
- **Append-only.** A trigger raises on UPDATE and DELETE; the application
  role has no UPDATE/DELETE grant. The G1 audit helper inserts in the same
  transaction as the audited change and has no update/delete helper.
- **No PII or secrets in snapshots.** `before_json`/`after_json` are built
  from an allowlist of ids, states and hashes. Encrypted field plaintext
  (email, names, subject, body), provider credentials and raw tokens never
  appear. Tests assert raw audit rows contain no plaintext email or body.
- **Hash chain (G7).** `prev_hash`/`hash` are nullable at G1 and stay NULL
  until G7 introduces the HMAC audit key. From G7, per tenant (and one chain
  for global rows) each row hashes the previous row's hash with the HMAC of
  the canonical row: sorted-key JSON, UTF-8, with `id, tenant_id, actor_type,
  actor_id, action, target_type, target_id, before_json, after_json, reason,
  request_id, ip, user_agent, created_at` (UTC with microsecond precision),
  `genesis = 32 zero bytes`; inserts take a per-tenant transaction advisory
  lock so the chain is linear. Rows written before G7 are immutable but
  unchained; `audit verify` reports the chained segment and its start.

### 7. Triggers and grants

- `forbid_mutation()` trigger function (BEFORE UPDATE OR DELETE, raises)
  on `audit_log`, `ledger_never_mail`, `ledger_consent`, `ledger_marks`,
  `compliance_events`, `delivery_events`, `reply_events`.
- Guard triggers: `ledger_one_shot` (no delete; only the two transitions;
  key columns immutable) and `ledger_send_hold` (no delete; only
  `held → lifted` with evidence and immutable key columns).
- `larcombe_app` grants: SELECT/INSERT/UPDATE on tenant tables; DELETE only on
  `lists`, `list_memberships`, `contacts`, `campaigns`, `settings` and other
  mutable non-ledger tables; **no** DELETE on ledgers, events or audit; no
  DDL. RLS is the row filter, triggers are the immutability backstop, and
  grants are the third check.
- Append-only triggers are created in the G1 migration, not deferred to G7;
  G7 adds the audit hash chain and keys only.

### 8. G1.1 seed and the policy-before-module rule

G1 creates `compliance_policies` but seeds **no** rows and no module can
authorize a send until G4. The G1.1 seed creates a tenant, a user, a
membership and a contact only; any list it creates has `policy_id NULL`.
This follows the contract rule "core with no modules cannot create a policy
or send". The CAN-SPAM policy seed moves to G4, when the module is installed
and loadable. The G1.1 wording in `docs/IMPLEMENTATION-PLAN.md` is read as
superseded by this ADR; the plan is updated when the docs next change.

### 9. Encryption v0 and key versioning

- `FieldCipher`: AES-256-GCM, fresh random 96-bit nonce per field value, AAD
  = `tenant_id | table | column | row id` so a ciphertext moved to another
  row, column or tenant fails authentication. Separate HMAC-SHA256 blind
  index key (`LARCOMBE_BLIND_INDEX_KEY`); never the same key as the cipher.
  Master key from `LARCOMBE_MASTER_KEY` (32 bytes, base64) for G1 dev/tests.
- Every row carrying encrypted fields has `key_id text NOT NULL` and
  `key_version integer NOT NULL`, set to the key used for those fields
  (G1: a single development key id, version 1). Encrypted columns at G1:
  `users.email_enc`; `contacts.email_enc`, `first_name_enc`, `last_name_enc`,
  `company_enc`; `messages.subject_enc`, `body_enc`; `reply_events.body_enc`;
  evidence is held by reference (`reply_events.id`, `message_id`) and any
  evidence text that is retained goes through the same cipher. G7 adds
  per-tenant DEKs wrapped by the master key, key rotation and `key_id`
  references to tenant keys; no schema rewrite is required beyond the key
  table.
- Raw SQL on these tables must show ciphertext. Blind index lookups use
  `email_hash`; wrong key or wrong AAD must fail.

### 10. Indexes

Every tenant-owned table has at least one index with `tenant_id` as the
leading column. On top of the unique constraints above: `messages (tenant_id,
state, next_available_at)`; `campaigns (tenant_id, status)`;
`contacts (tenant_id, company_key)`; `list_memberships (tenant_id,
contact_id)`; `delivery_events (tenant_id, message_id)`; `reply_events
(tenant_id, message_id)` and `(tenant_id, from_email_hash)`; `audit_log
(tenant_id, id)`, `(tenant_id, created_at)` and partial `(created_at) WHERE
tenant_id IS NULL`; `compliance_events (tenant_id, message_id)` and
`(tenant_id, created_at)`; `ledger_one_shot (tenant_id, email_hash)`;
`ledger_send_hold (tenant_id, email_hash, held_at)` and `(tenant_id,
message_id)`; `ledger_never_mail (tenant_id, recipient_key)`; `ledger_consent
(tenant_id, email_hash, channel)`; `ledger_marks (tenant_id, recipient_key)`;
`settings` PK.

### 11. G1 migration contents and required tests

G1 creates `tenants`, `users`, `memberships`, `company_aliases`, `lists`,
`contacts`, `list_memberships`, `compliance_policies`, `campaigns`,
`messages`, `delivery_events`, `reply_events`, `settings`, `audit_log`,
`compliance_events`, `ledger_one_shot`, `ledger_never_mail`,
`ledger_send_hold`, `ledger_consent`, `ledger_marks`, plus RLS policies,
triggers, grants and the role setup script for `larcombe_app`. Auth tables
arrive at G2 and worker tables at G5. Alembic downgrade drops policies,
triggers and tables in reverse and must upgrade again cleanly.

The gate must prove, at minimum:

- Empty database → `alembic upgrade head` creates every table, column,
  composite FK, unique/partial unique index, check, trigger and RLS policy;
  downgrade to base and upgrade again.
- As `larcombe_app`: tenant B cannot select, insert, update or delete tenant A
  rows on every RLS-enforced table; an unset tenant setting returns nothing
  and rejects writes; global audit rows are invisible to tenants.
- Composite FKs reject cross-tenant parents (`list_memberships`, `messages`,
  ledger message references, `ledger_consent.reply_event_id`,
  `ledger_never_mail.reply_event_id` and `ledger_send_hold.lift_reply_event_id`
  — a tenant A ledger row cannot cite a tenant B reply event); `sessions`
  (G2 fixture) cannot bind a user to a tenant/membership mismatch.
- Same email allowed in two tenants; duplicate email blocked within one.
- One-shot: two concurrent claims for the same recipient key → exactly one
  row; **two concurrent claims for different keys in one alias class (two
  mapped domains, or a mapped domain and its canonical `c:` key) resolve to
  the same canonical key under the advisory lock and yield exactly one live
  claim**; different channel/sending domain still conflicts; a different
  recipient key is allowed; `released` allows a new row while the old row
  remains; `claimed` with no provider call stays `claimed`; `consumed`
  records `consumed_outcome` in `{provider_accepted, possibly_sent}`, is
  terminal, and a hard bounce after acceptance leaves it consumed with the
  hold in place; delete is refused; an alias edit is serialised against
  claims.
- **Claimed → terminal / send-hold migration test:** a row inserted as
  `claimed` has `message_id NOT NULL`; it can transition to `consumed` (with
  `consumed_outcome`) or to `released` (with `release_reason`) while
  `message_id` and the immutable key columns are unchanged, and a `claimed →
  consumed` row can create a `ledger_send_hold` referencing the same
  `message_id` and `one_shot_id` in one transaction; a claimed row with NULL
  `message_id`, or any attempt to null/change `message_id`, is rejected by the
  constraint and trigger; `claimed` rows on which no provider call was made
  remain `claimed`.
- `ledger_never_mail`, `ledger_consent`, `ledger_marks` reject UPDATE/DELETE;
  `ledger_send_hold` allows only `held → lifted` with evidence and rejects
  delete; a positive reply appends consent and lifts only the email that
  received the request.
- **Exact-email hold proof:** `a@acme` sent → `b@acme` is blocked for (i) a
  `consent_request` because the company's one-shot is consumed, (ii) a
  `follow_up` because b has no exact-email consent, and (iii) a CAN-SPAM send
  because the company-scope POPIA sticky mark applies. Also: attaching or
  upgrading a POPIA policy on an existing list writes the mark for all
  existing members, not only future adds (test before/after attach/upgrade
  and for members already on the list).
- **Positive reply variants:** same-address reply lifts the hold on that
  email and consent attaches to it; curated-alias reply lifts the hold on the
  original recipient email while consent attaches to the replying exact
  email; a different, non-alias address at the same company lifts nothing and
  is quarantined; OOO/negative/unknown lift nothing. A later opt-out appends
  permanent suppression and blocks consent.
- **Consent gate:** follow-up requires exact-email consent for the channel
  and scope, with no permanent never-mail and no active hold; permanent
  suppression always wins; consent for one address does not cover a sibling
  address.
- **Marks lookup and aliases:** a mark written under `d:a.example` blocks
  when `d:b.example` is later aliased to the same class (lookup expansion, no
  new scope); a mark written under `e:<hash>` blocks that email; free-mail
  domains are rejected as aliases; adding a POPIA policy writes marks for all
  existing list members.
- Opt-out (reply/link) and negative replies create `e:` + company-scope
  permanent rows; hard bounce creates email scope only; a free-mail key
  creates no redundant company row; re-import or list deletion never clears
  any ledger row or audit row.
- `company_key`: corporate domain → `d:` key; free-mail → `e:` hash; curated
  alias resolves to the canonical key; free-mail is never treated as a
  company domain.
- Policy seed: `dev_seed` leaves `compliance_policies` empty and creates no
  authoritative policy; no code path creates a policy without an installed
  module.
- Crypto: round-trip, per-row ciphertext differs, wrong key/AAD fails, raw SQL
  on contacts/messages/users/reply_events shows no plaintext; audit snapshots
  contain no plaintext.
- Audit: tenant_id NULL only for `system`/`anonymous` rows; tenant insert
  cannot forge another tenant; UPDATE/DELETE refused by trigger and grant.

### 12. Follow-ups and alignment

- Before G4, the compliance-module contract is aligned with this ADR:
  entry-point group `larcombe.compliance` (ADR 0001), message-kind and event
  vocabulary, the closed effect set, the 10 acceptance clauses, the unified
  `recipient_key`/`email_hash` vocabulary, and the split between
  `ledger.never_mail` (permanent) and the send-hold capability (set/lift).
  Policies and ledgers described here are core-owned.
- G5 defines the lease TTL/heartbeat and the worker delivery report field
  that marks a definite non-send (`definitive`), plus the operator review
  path for `possibly_sent`; this ADR fixes what those transitions mean for
  the one-shot and the hold.
- G6 defines reply-to-message matching (including the curated-alias path)
  and the quarantine queue; this ADR fixes which hold is lifted and where
  consent attaches.
- G7 defines the audit HMAC key, per-tenant DEKs, key rotation and the key
  table behind `key_id`.
- Company grouping, "once across channels", the free-mail list and the
  exact-email hold are product/compliance rules, not statutory text; the
  module's `explain()` labels them as product rules. Legal review precedes
  commercial use.
- This ADR does not change the gate sequence, the Sender App boundaries, or
  the rule that the control plane never sends mail and holds no provider
  credentials.

## Consequences

- A recipient's one-shot, hold, consent, suppression and marks survive any
  list/contact change, any sending-domain change and any policy change, and
  the same company cannot be approached again through a new domain, channel
  or list.
- Permanent opt-outs can never be lifted by a positive reply; only a
  `ledger_send_hold` created by a sent (or possibly sent) request can be
  lifted — by a genuine positive reply with evidence — and full history is
  preserved in both tables and `compliance_events`.
- Exact-email holds are safe only together with the company-scoped facts
  proved in §11: the consumed one-shot, the require-exact-email consent rule,
  and the company-scope sticky mark written for all existing members on
  policy attach/upgrade.
- Two ledger tables and a hold table replace the single "unique active per
  key" `ledger_never_mail`; G4 and the contract must speak in those terms.
- RLS plus composite FKs make cross-tenant access and cross-tenant
  references fail in the database, at the cost of a dedicated runtime role,
  per-transaction tenant setting, and RLS-aware tests that connect as that
  role.
- The G1.1 seed no longer demonstrates a policy; policy creation is first
  exercised at G4, where the first module exists.
- The plan's appendix, the contract spec and the POPIA notes remain the
  narrative source; where they conflict with this ADR on schema or keying,
  this ADR wins until those documents are updated.
