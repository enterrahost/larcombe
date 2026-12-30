# ADR 0005 — Lists, contacts, policies, CSV import and the G3 UI

- Status: accepted
- Date: 2026-12-29
- Deciders: product owner, architecture, compliance, backend and frontend engineering
- Scope: binds G3 and the list/contact/policy contracts later gates reuse (G4 policy engine, G5 campaigns, G8 acceptance)
- Related: ADR 0002 (theme stylesheets), ADR 0003 (schema, ledgers, sticky marks, delete semantics), ADR 0004 (auth, sessions, step-up, CSRF, root_path)

## Post-release amendment — larger CSV imports

The owner required imports well beyond 500 rows. The import bounds in §6 are
amended (post-internal-release) to **10,000 data rows**, **10 MiB** CSV read
and a **12 MiB** request pre-check. The import uses a batch write path that
keeps the same row validation, encryption, company-key resolution, sticky
marks, compliance events, audit counts and all-or-nothing file failure
semantics. JSON responses keep the full `rows` list; the HTML report shows at
most 2,000 rows (rejected and duplicate rows prioritised, then accepted rows), states
when truncated, and always shows whole-file summary counts. The supplied nginx
portal location sets `client_max_body_size 12m` and 120s read/send timeouts for
uploads. The earlier reference to ">500-row background imports are out of
scope" is superseded for synchronous imports up to this cap; background or
larger-than-10,000-row imports remain out of scope.

## Context

G1 already provides `lists`, `contacts`, `list_memberships`, `compliance_policies`,
`ledger_marks`, `company_aliases` and the tenant-scoped repository with alias
resolution, encryption/blind indexes, sticky-mark backfill (`attach_policy`),
member marking (`add_list_member`) and the immutable ledger APIs. G2 provides
the session, step-up, CSRF, Origin/Fetch-Metadata, CSP and IP-allowlist
middleware, the app factory with `root_path`, and the server-rendered
theming contract.

G3 must add the first user-facing data management without breaking those
guarantees: contacts store personal data encrypted with a blind index and are
unique per tenant by email hash; a list's policy may be upgraded but never
downgraded; a POPIA mark survives every list/contact operation; and deleting a
list or contact must never delete ledger or audit history. The compliance
modules are still placeholders (G4 implements them), so G3 needs a small,
authoritative source for each module's `strictness`, `sticky_mark` and policy
config schema that G4 can replace without duplicating values.

No database migration is required at G3; every table and constraint already
exists from `0001_g1_baseline`. `python-multipart` is added to the core
dependencies for the multipart import route.

## Decision

### 1. Module metadata source (temporary, no drift)

`strictness` and `sticky_mark` must never be accepted from a request. For G3
each first-party module package declares its metadata in its module namespace:

- `packages/compliance-can-spam/.../__init__.py`:
  `MODULE_METADATA = {"id": "can-spam", "version": __version__, "jurisdictions":
  ("US",), "strictness": 10, "sticky_mark": None, "contract_version": "1",
  "policy_schema": {...}}`
- `packages/compliance-popia/.../__init__.py`:
  `MODULE_METADATA = {"id": "popia", "version": __version__, "jurisdictions":
  ("ZA",), "strictness": 50, "sticky_mark": "popia", "contract_version": "1",
  "policy_schema": {...}}`

`get_module()` remains the G4 placeholder (returns `None`). A small
`larcombe_core.compliance.modules` registry reads the `larcombe.compliance`
entry points (ADR 0001), imports the module named by each entry point and reads
`MODULE_METADATA`. A module with missing, malformed or unsupported metadata is
**not available**: it is excluded from policy creation and cannot be assigned.
The registry exposes id, version, jurisdictions, strictness, sticky_mark,
contract_version and policy_schema and is the only source for
`GET /policies/new` and policy creation. `strictness` and `sticky_mark` are
copied server-side into the policy row.

At G4, the registry is replaced by the real entry-point module loader
(`get_module()` returning the contract object); the module package constants
remain the single source of those values, and the G4 loader asserts that the
loaded module's `id/version/strictness/sticky_mark/policy_schema` equal
`MODULE_METADATA`. No second copy of 10/50/`popia` is added to core. The G3
metadata file is replaced only by that G4 loader, never duplicated alongside
it.

**Policy config schemas.** `policy_schema` is a small JSON-Schema subset the
core validator understands: `type: "object"`, `additionalProperties: false`,
`required: [...]`, `properties` with `type: "string"`, `maxLength` and
optional `pattern`-free constraints. Unknown schema keywords or types make the
module unavailable. The G3 schemas are:

| Module | Required config keys | Optional keys |
|---|---|---|
| `can-spam` | `postal_address`, `opt_out_line` | `sender_name` |
| `popia` | `legal_name`, `postal_address`, `opt_out_line` | `registration_number`, `sender_name` |

Strings are trimmed; required values must be non-empty after trimming.
`postal_address`/`opt_out_line` max 500 characters; `sender_name`/
`registration_number`/`legal_name` max 200. Unknown extra config keys and
non-string values are rejected. Empty optional values are omitted from the
stored config. Config is stored as normalised JSON in
`compliance_policies.config_json`; no secrets belong in it.

**Policy row derivation.** `module_id` and `module_version` are copied from
the registry at creation; `module_contract_version`, `strictness` and
`sticky_mark` are copied from metadata. These five values are immutable for
the policy's lifetime; a module-version upgrade is a G4 explicit audited
action. Updates may change `name` and `config_json` only. Requests cannot set
`strictness`, `sticky_mark`, `module_version` or `disabled_at`.

### 2. Common route, security and response rules

All G3 routes live under the portal (authenticated by the G2 session, portal
IP allowlist applies). There is no public G3 surface. Every request resolves
the tenant from `AuthContext.tenant_id` only; every query goes through
`tenant_repository(session, auth.tenant_id, cipher=...)` and the tenant-scoped
session (`bind_tenant`); RLS remains the backstop. A row belonging to another
tenant is reported as **404 `not_found`** (never 403), so ids cannot be probed.

- **Content negotiation.** The same paths accept HTML form posts and JSON.
  With `Content-Type: application/json` (or `Accept: application/json` without
  HTML) mutations return JSON: `201` for create, `200` for update/action,
  `{"ok": true, ...}`, errors `{"error": "<code>", "fields": [...]?}`. HTML
  form posts return `303` to the relevant page with an allow-listed notice code
  (`?notice=created|updated|deleted|renamed|policy_changed|member_added|member_removed|policy_disabled|already_member`); templates map codes to text and
  never reflect query text. Errors render the generic error page with the
  proper status (or JSON when negotiated). Import returns the report directly
  (§5).
- **CSRF/Origin.** Every mutating route (all POSTs) calls
  `require_csrf(request, auth=auth)` from ADR 0004: form field `csrf_token` or
  `X-CSRF-Token` header, cookie equality, session-derived token for
  authenticated sessions, Origin/Sec-Fetch-Site checks. Multipart import reads
  the `csrf_token` field from the same parsed form as the file; the route must
  parse the form once. No G3 state change happens on GET.
- **Step-up.** ADR 0004's `require_step_up` applies to: **policy create,
  policy update, policy disable, list policy assignment/change, list delete,
  contact delete**. When the session is not elevated the route returns JSON
  `403 {"error":"step_up_required"}` or, for HTML form posts, the G2 step-up
  page with status 403 and a validated same-origin `next_url` back to the
  relevant page (the G2 `_safe_next_url` rules). After step-up the user returns
  and re-submits; the action is never replayed automatically. List create/
  rename, contact create/update, member add/remove and import require the
  normal authenticated session and CSRF but not step-up.
- **Audit.** Every mutation writes a tenant audit row in the same transaction
  (actor `user`, actor id, request id where available, ip/user agent from
  G2). Actions: `list.create`, `list.rename`, `list.delete`, `list.delete_refused`, `list.policy_attach`, `list.policy_change_refused`, `list.member_added`, `list.member_removed`, `list.import`, `list.import_failed`, `contact.create`, `contact.update`, `contact.delete`, `contact.delete_refused`, `policy.create`, `policy.update`, `policy.disable`. Snapshots contain ids, hashes, counts and module metadata only — **no raw email, name, company, address, opt-out wording, CSV row, config value or upload token**. Policy config is represented by `config_hash` (SHA-256 of canonical sorted-key JSON). The G2 audit allowlist is extended with `accepted_count`, `duplicate_count`, `rejected_count`, `total_rows`, `file_size`, `config_hash`, `member_count`, `requested_policy_id`, `policy_id`, `strictness`, `mark`, `reason_code` (all non-PII; strings containing `@` remain rejected). `compliance_events` receives `policy.attached` from the existing repository path; no G3 route writes ledgers directly.
- **Templates.** Jinja autoescape remains on; no `|safe` on tenant/user or file-derived content. No inline script/style or event-handler attributes (CSP `script-src 'self'`). `auth.js` is reused for the step-up page; **G3 adds no JavaScript file** — list/contact/policy/import forms are plain server-rendered forms. All generated URLs use `request.url_for`/the G2 prefix helper so `LARCOMBE_ROOT_PATH` works.

### 3. Lists

Routes:

| Route | Purpose | Step-up |
|---|---|---|
| `GET /lists` | paginated lists index (name, policy, member count, id) | no |
| `POST /lists` | create `{name}` (optional `policy_id`) | no |
| `GET /lists/{id}` | detail: name, policy summary, paginated members, actions | no |
| `POST /lists/{id}/rename` | rename `{name}` | no |
| `POST /lists/{id}/policy` | assign/change/clear policy (§4) | **yes** |
| `GET /lists/{id}/delete` | confirmation page stating consequences | no |
| `POST /lists/{id}/delete` | delete list | **yes** |
| `POST /lists/{id}/import` | multipart CSV import (§5) | no |
| `POST /lists/{id}/members` | add an existing contact (`contact_id` or exact email) to the list | no |
| `POST /lists/{id}/members/{contact_id}/remove` | remove membership only | no |

- List `name`: trimmed, non-empty, max 200 characters; duplicates are allowed
  (no unique constraint exists) and the id disambiguates. `GET /lists` and the
  member table show decrypted contact email/name only to the authenticated
  tenant user; those values never go to audit.
- Creating a list with `policy_id` validates the policy (same tenant, not
  disabled, available module) and applies it through the same repository path
  as §4; a list with no policy is allowed and can be assigned one later.
- **Adding an existing contact**: resolve by `contact_id` in the tenant or by
  exact normalised email hash; unknown → 404 `contact_not_found`. Create the
  `list_memberships` row and write the list policy's sticky mark in the same
  transaction via the shared repository path (`add_list_member`). An already
  present membership is idempotent (200/notice `already_member`, no mark or
  audit duplication). Audit `list.member_added`.
- **Removing a member** deletes only the `list_memberships` row; contacts,
  ledgers, marks and audit remain. Not a member → 404. Audit
  `list.member_removed`.
- **Delete list**: allowed only when no `campaigns` row references it (the G1
  FK is restrictive); otherwise `409 list_has_campaigns` and audit
  `list.delete_refused`. On success the database cascades memberships only;
  contacts remain in the tenant; `ledger_marks.source_list_id` is set to NULL
  by the existing FK/guard trigger and every mark, ledger row, compliance
  event and audit row remains; the list's policy row remains. Audit
  `list.delete` with `member_count` and `policy_id`; no ledger deletion.
- **Pagination**: `GET /lists` and the member table on list detail take
  `?page=N` (1-based; invalid/out-of-range clamps to a valid page or empty
  result); page sizes are fixed server-side: lists 25, members 50. Error/notice
  messages are codes only.

### 4. Policies and list-policy changes

Routes:

| Route | Purpose | Step-up |
|---|---|---|
| `GET /policies` | paginated policy index (name, module, version, strictness, sticky mark, disabled, list-use count) | no |
| `GET /policies/new` | create form; module options from the metadata registry | no |
| `POST /policies` | create `{name, module_id, config}` | **yes** |
| `GET /policies/{id}/edit` | edit form (module/version/strictness/mark read-only) | no |
| `POST /policies/{id}` | update `{name, config}` | **yes** |
| `GET /policies/{id}/disable` | confirmation page | no |
| `POST /policies/{id}/disable` | disable an unused policy | **yes** |

- **Create**: `name` trimmed non-empty ≤200, unique per tenant
  (`409 policy_name_exists`); `module_id` must be in the available registry
  (`422 module_unavailable`); `config` validated against that module's
  `policy_schema` (`422 invalid_policy_config` with `fields`). The server
  copies `module_version`, `module_contract_version`, `strictness` and
  `sticky_mark` from metadata; it rejects/ignores client attempts to set them.
  Audit `policy.create` with `module_id`, `module_version`, `strictness`,
  `sticky_mark`, `config_hash`. `compliance_policies` rows are never deleted.
- **Update**: only `name` and `config_json` are writable; module, version,
  strictness and sticky mark are immutable; a disabled policy cannot be edited
  (`409 policy_disabled`). Config revalidation uses the module schema stored
  with the policy (`module_id` + `module_version` must still resolve in the
  registry; if the module is unavailable, the update fails closed `422
  module_unavailable`). Audit `policy.update` with before/after `config_hash`
  and metadata. Ledgers/marks are never rewritten by a config edit.
- **Disable**: one-way soft disable (`disabled_at`), no hard delete and no
  `DELETE` route. Refused with `409 policy_in_use` while any list references
  the policy (lists must first move to an equal-or-stricter policy). Disabled
  policies cannot be assigned, cannot be edited, and do not appear as choices
  for new lists; they remain readable for history and for lists that still
  referenced them before G3 (none can be newly created). Audit `policy.disable`.
- **Assign/change on a list** (`POST /lists/{id}/policy`, body `policy_id` or
  null): target list and policy must belong to the tenant (404 otherwise); a
  null/empty `policy_id` is **refused** once a policy is present (`409
  policy_clear_refused`; a policy-less list is allowed) and audited as
  `list.policy_change_refused`. If the list already has a policy and the new
  policy's stored `strictness` is lower → **`409 policy_downgrade_refused`**,
  no change; audit `list.policy_change_refused` with before/after strictness
  and requested policy id in the same transaction, then return the error.
  Equal or higher strictness is allowed (upgrade; same-strictness replacement
  is not a downgrade). A disabled or unavailable-module target is refused
  (`policy_disabled`/`module_unavailable`). On success the existing repository
  `attach_policy` path updates `lists.policy_id`, writes the new policy's
  sticky mark for **every existing member** (email mark plus company key for
  corporate addresses; idempotent for an existing mark), and records
  `policy.attached` plus audit `list.policy_attach` with the acting user (the
  repository gains optional actor parameters; its default remains `system`).
  Marks from a previous policy are never removed; CAN-SPAM→POPIA therefore
  marks all current members and later moves to CAN-SPAM retain every mark.
- No UI confirmation is required for a policy upgrade beyond the step-up
  requirement; a refused downgrade shows the generic error page/JSON code
  `policy_downgrade_refused` and the list stays unchanged.
- **Sticky-mark guarantees** are those of ADR 0003 §3.5: marks are written at
  list membership time (create/add/import) and by `attach_policy` backfill for
  existing members; they are never cleared by policy change, list/contact
  deletion, or re-import. `ledger_marks.source_list_id` is informative only.
  Import and member-add must use the repository member path or a shared helper
  that calls `_mark_contact`; no route re-implements mark writing.

### 5. Contacts

Routes:

| Route | Purpose | Step-up |
|---|---|---|
| `GET /contacts` | paginated contacts index; filters `email` (exact) and `list_id`; create form on the page | no |
| `POST /contacts` | create `{email, first_name?, last_name?, company?, country?}` | no |
| `GET /contacts/{id}/edit` | edit form | no |
| `POST /contacts/{id}` | update first/last name, company, country (email immutable) | no |
| `GET /contacts/{id}/delete` | confirmation page | no |
| `POST /contacts/{id}/delete` | delete contact | **yes** |

- Normalisation and storage reuse G1: `email` trimmed/lowercased, validated
  (single `@`, non-empty local and domain, max 254 characters), stored as
  `email_enc` + HMAC `email_hash`; first/last/company trimmed, empty → NULL,
  max 200 each, stored encrypted; `country` optional, two ASCII letters,
  stored uppercase; `company_key` derived from the email domain/active aliases
  at creation and immutable (the display `company` field never changes the
  key). Creating a contact derives the key under the tenant alias lock, like
  `add_contact` already does.
- A duplicate `email_hash` in the same tenant → `409 contact_exists` (no
  second row); the same email in another tenant is allowed. `email` is not
  editable: changing it creates a new contact and must not rewrite ledger
  history; `company_key` is never editable.
- Invalid email/country/field length → `422 validation_failed` with `fields`
  (JSON) or the error page (HTML). Creation/update/deletion write audit
  `contact.create`/`contact.update`/`contact.delete` with only ids, hashes and
  country/state — no plaintext fields.
- **Delete contact**: hard-delete the contact; the database cascades its
  `list_memberships` rows only. Ledgers, marks, never-mail, consent, holds,
  ledger one-shot claims, compliance events and audit rows are never touched
  (ADR 0003). If a `messages` row references the contact (G5+) the restrictive
  FK refuses deletion → `409 contact_has_messages`, audit
  `contact.delete_refused`; the contact and all memberships remain.
- **List display**: contacts index and list members show decrypted email/names
  only to the tenant user (decrypt with the row's tenant/table/column/row-id
  AAD); no plaintext email in audit/events. Search is limited to **exact
  normalised email** (blind index) and list membership filter; substring
  search of encrypted names/companies is not offered in G3 (a future search
  feature needs its own blind indexes).
- **Pagination**: contacts index 50 per page; invalid `page` handled as for
  lists; `list_id`/`email` filters are server-side and cannot cross tenants.
  An invalid `email` filter simply yields no matches (no error).

### 6. CSV import

`POST /lists/{id}/import` is multipart form data with a single file field
`file`, optional? no — exactly one CSV file; CSRF token from the same form.

- **Bounds and reading.** Request `Content-Length` over 12 MiB is rejected with
  413 before parsing. The route reads at most `10 MiB + 1` bytes from the
  upload; a larger file → `413 file_too_large`. There are at most **10,000 data
  records** (header excluded; blank lines ignored); more → `422 too_many_rows`
  (nothing imported). Files are UTF-8 (optional UTF-8 BOM accepted with
  `utf-8-sig`); decoding/CSV parse errors are file-level
  `422 invalid_encoding`/`invalid_csv`. The upload is read into memory (or a
  Starlette spooled temporary file that is closed/deleted), is never written to
  project/backup paths, is not retained after the request, and no copy of the
  report is persisted or downloadable later. The response is `Cache-Control:
  no-store`.
- **Header.** One header record, comma-separated, parsed with the standard
  `csv` module (RFC 4180 quoting including commas/newlines in quoted fields).
  Header names are trimmed and case-insensitive; allowed names are exactly
  `email` (required), `first_name`, `last_name`, `company`, `country`. Unknown
  headers, duplicate headers or missing `email` → `422 invalid_header` (no
  rows imported). Column order is free. A header-only file is a valid import
  with zero rows. Blank records are skipped.
- **Row validation.** Each data record is validated independently; one bad row
  never fails the file. First failure/status in this order: wrong column count
  → rejected `malformed_row`; missing/empty email → `invalid_email`; invalid
  email format/length → `invalid_email`; any name/company over 200 or country
  not two ASCII letters → `invalid_country` / `field_too_long`;
  normalised email already present in this tenant → `duplicate_existing`; same
  email earlier in this file → `duplicate_in_file`. Duplicates are reported and
  **skipped** (not inserted into contacts or the list); importing an existing
  contact into a list uses `POST /lists/{id}/members`. Remaining rows are
  accepted.
- **Transaction and write path.** The import takes a tenant-scoped transaction
  advisory lock, loads active aliases once and resolves company keys from that
  snapshot, and validates rows against batched existing-email-hash lookups.
  Accepted rows use a tenant-scoped bulk helper that inserts contacts with the
  same LC2 encryption/AAD/blind index/key ids and company keys, adds their list
  memberships, and writes sticky marks and their `mark.added` compliance events
  with the same ON CONFLICT and `created` semantics (a POPIA list marks every
  accepted contact in the same transaction). It writes one audit `list.import`
  with counts and file size, and commits once. A file-level error leaves
  nothing changed. An unexpected database error rolls the whole transaction
  back (no partial import, no success report). Row-level
  rejections/duplicates are results, not rollbacks.
- **Report.** HTML renders the report page; JSON returns:
  `{"list_id": "...", "total_rows": N, "accepted": N, "duplicates": N,
  "rejected": N, "rows": [{"row": 1, "email": "normalised@example",
  "status": "accepted|duplicate|rejected", "reason": null|"..."}]}`. `row` is
  the 1-based data-record number after the header; the JSON `rows` includes
  every data record (max 10,000). The HTML page shows the counts and up to
  2,000 rows, prioritising rejected and duplicate rows then accepted rows, with
  a truncation notice when rows are omitted; summary counts always cover the
  whole file. The page links back to the list; emails are escaped and shown
  only to the authenticated tenant user. File-level failures are `413 file_too_large`
  or `422 too_many_rows|invalid_header|invalid_encoding|invalid_csv` with a
  safe message and audit `list.import_failed`; an unknown/other-tenant list is
  404 before the upload is processed.
- **Audit.** Every processed import writes `list.import` (actor user, list id,
  `total_rows`, `accepted_count`, `duplicate_count`, `rejected_count`,
  `file_size`) or `list.import_failed` (reason code, file size if known). No
  CSV row, email, name, or file content is written to audit/events. No file is
  retained.

### 7. UI, templates and navigation

- `web/templates/base.html` gains an authenticated top navigation with links to
  **Lists**, **Contacts** and **Policies** (`data-lc-component="nav"`,
  `data-lc-region="topbar"`), preserving the G2 auth/account actions and the
  `style.css` then `custom.css` load order. The home redirect stays
  `/account/sessions` from G2; the nav makes G3 reachable from it. No G2 route
  or page is removed.
- New templates (all extend `base.html`, use `data-lc-*` hooks and tokens per
  ADR 0002, no inline script/style): `lists/index.html`, `lists/detail.html`,
  `lists/delete_confirm.html`, `lists/import_report.html`,
  `contacts/index.html`, `contacts/edit.html`, `contacts/delete_confirm.html`,
  `policies/index.html`, `policies/form.html`,
  `policies/disable_confirm.html`, and an optional shared
  `partials/pagination.html`. Existing `error.html` covers error statuses.
- Forms are server-rendered: list create/rename/delete-confirm and member
  add/remove; contact create/edit/delete-confirm; policy create/edit/disable-
  confirm; import `enctype="multipart/form-data"` with
  `accept=".csv,text/csv"` and hidden `csrf_token`; policy config inputs are
  rendered from the module metadata schema with `maxlength`; edit shows
  module/version/strictness/sticky mark read-only. Delete/disable confirmation
  pages state the consequences explicitly (e.g., list delete removes
  memberships only; contacts, ledgers and audit remain).
- No new JavaScript: `auth.js` handles the G2 step-up page that HTML sensitive
  posts may receive; G3 pages work as plain HTML forms. `style.css` may gain
  component rules for tables/forms/nav/pagination; `custom.css` remains the
  deployment override loaded last and is not committed.
- Security headers/CSP, CSRF cookies, session/step-up, IP allowlist, cookie
  path and `root_path` behaviour are inherited unchanged from ADR 0004.
  Tenant/user content is escaped; report rows and policy config values are not
  marked safe.

### 8. Limits summary

| Limit | Value |
|---|---|
| Page size | lists 25; contacts 50; list members 50; policies 25 (server-fixed, no `per_page`) |
| Contact | email ≤254; first/last/company ≤200; country 2 ASCII letters |
| List / policy name | 1–200 characters after trim |
| Policy config | schema-driven strings, max 200/500; required non-empty |
| CSV | one file, ≤10 MiB, ≤10,000 data records, UTF-8, exact allowed headers |
| Import request | `Content-Length` >12 MiB rejected before parsing; upload read cap 10 MiB+1 |
| Report rows | JSON one per data record (≤10,000); HTML displays ≤2,000 rows with truncation notice |
| `page` | 1-based integer; invalid/overflow handled without error pages |

Pagination responses expose `page`, `pages`, `total`, `items` (HTML shows the
same figures and previous/next links that preserve filters). No bulk delete,
no contact export, no list copy in G3.

### 9. Test plan mapped to `gate_g3`

All G3 tests use `@pytest.mark.gate_g3`. Follow the G2 lesson: integration
tests may use the minimal template fixture, but G3 must also include a
real-template smoke test (real `web/` templates render lists/contacts/policies/
import report with real backend context) and the Playwright test uses the real
app and templates.

- **Unit** (`tests/unit/test_g3_unit.py` or equivalent): module registry
  validation (missing/invalid metadata excluded; can-spam 10/None; popia
  50/`popia`); policy config schema validator (required/optional/maxLength/
  extra key/non-string/trim); email/contact field validation and normalisation;
  CSV parser/header/row reasons (quoted fields, BOM, blank rows, in-file
  duplicates, limits); pagination clamps; notice allowlist; `config_hash`
  canonicalisation.
- **Integration — lists/contacts** (`tests/integration/test_lists_import.py`):
  list create/detail/rename/delete; contact create normalises/lowercases and
  stores ciphertext + blind index (raw SQL check); duplicate within tenant 409
  and same email allowed in another tenant; contact email immutable; contact
  update; member add by id/email, idempotent, remove membership; list delete
  removes memberships only while contacts, policy, marks, never-mail/consent,
  one-shot claims and audit remain; contact delete removes contact and
  memberships while all ledger/mark/audit rows remain; delete refusals
  (`policy_in_use`, `contact_has_messages`/`list_has_campaigns` with seeded
  rows); cross-tenant list/contact/policy/member access 404 for
  read/update/delete; pagination/filter behaviour; contact decrypt only for
  own tenant.
- **Integration — import** (same file or `test_import.py`): valid CSV counts
  and accepted contacts encrypted + marked (POPIA list); bad rows rejected with
  row/reason; in-file duplicate and existing duplicate reported/skipped;
  header-only file; wrong header/unknown header/duplicate header rejected
  without inserts; over 10,000 rows/over 10 MiB/over 12 MiB request/non-UTF-8/malformed CSV rejected
  without inserts; quoted commas/newlines/BOM; 500-row and multi-thousand-row imports succeed (up to 10,000);
  importing into a POPIA list marks every accepted contact and contact delete
  leaves marks; re-import reports duplicates; every import/import_failed has an
  audit row with counts and no email/row content; file not retained (no files
  created; UploadFile closed).
- **Integration — policies/marks** (`tests/integration/test_policy_and_marks.py`):
  policy create copies metadata strictness/sticky_mark and rejects client
  overrides; invalid config 422; unavailable module 422; duplicate policy name
  409; update config/name audited with config hash only; module/version/
  strictness/mark immutable; disabled policy edit/assign refused; disable
  unused allowed and in-use refused; no DELETE route; list attach CAN-SPAM→
  POPIA upgrades and marks all existing members; POPIA→CAN-SPAM refused 409
  and audited (audit committed), list unchanged; clear refused; same-strictness
  replacement allowed; POPIA→POPIA idempotent; add contact/import into POPIA
  list marks; moving a marked contact to a CAN-SPAM list retains marks;
  marks/mark source survive list/contact deletion; duplicate/other-tenant
  policy/list refused; step-up required for each sensitive route (JSON 403
  then step-up then success; HTML 403 step-up page with safe next), CSRF/
  Origin rejection on new routes, and audit rows for every mutation.
- **Browser** (`tests/e2e/test_g3_lists_browser.py`, real app on loopback with
  the G2 virtual authenticator/TOTP bootstrap): create a list and a POPIA
  policy through the UI; upload a 500-row CSV through the file input and assert
  the report shows accepted/duplicate/rejected counts and the audit entries
  exist; attempt to downgrade the POPIA list to a CAN-SPAM policy through the
  UI and assert the refusal message plus an audit row while the list keeps its
  policy; delete the POPIA list through the confirmation page (completing
  step-up if the session is no longer elevated) and assert the list is gone
  while its contacts, marks/ledger rows and audit remain. Use unique tenant
  slugs and uuid-based emails; clean per-test state consistently with G2.
- **Manual checkpoint** (record in the log): import a 500-row CSV through the
  UI and inspect the report; try POPIA→CAN-SPAM downgrade and observe refusal
  + audit; delete the POPIA list and query ledger/audit to confirm marks,
  ledger rows and contacts remain; no CSV file or report is retained.
- Full suite and `ruff` stay green; 500-row UI import, downgrade refusal and
  POPIA-list deletion are the G3 checkpoint evidence.

### 10. Follow-ups and boundaries

- G4 replaces the G3 metadata registry with the real entry-point module loader
  and keeps `MODULE_METADATA` values authoritative; policy module-version
  upgrades become explicit audited actions then. G4 may extend config schemas
  (with additivity/versioning rules) but not change `strictness`/`sticky_mark`
  semantics.
- G5 adds campaign/message references: list delete is refused while campaigns
  exist; contact delete is refused while messages exist (or a later ADR defines
  archival/retention). `messages` FK and G1 schema remain unchanged at G3.
- Contact export/download, formula-injection-safe CSV export, bulk actions,
  name/company search (needs new blind indexes), self-service data-subject
  export (later gate) and >10,000-row or asynchronous background imports are
  out of scope.
- Policy version upgrade UI, policy duplicate/clone, and compliance-module
  enable/disable UI arrive with G4.
- Request-body limits at the proxy and pagination tuning are G7 hardening;
  app-level caps in §8 apply regardless.

## Consequences

- G3 adds no schema migration and no new ledger; it routes all data operations
  through the existing tenant-scoped/encrypted repository and the G2 security
  middleware, so encryption, RLS, tenancy, step-up, CSRF and audit guarantees
  are inherited rather than reimplemented.
- `strictness` and `sticky_mark` have one source (the module package metadata)
  at G3 and G4; policy rows pin the values, list changes compare stored
  strictness, and POPIA marks survive every G3 operation because no G3 route
  can clear or downgrade them.
- Import is bounded, in-memory/temporary, single-transaction and row-atomic:
  bad rows are reported with reasons, duplicates are skipped, file-level errors
  import nothing, and neither the file nor the report is retained.
- The UI stays server-rendered with no new JavaScript, consistent with ADR 0002
  and the G2 CSP; sensitive actions go through the G2 step-up page and return
  to a safe same-origin page.
- Operators get explicit limits (10 MiB / 10,000 rows / fixed page sizes) and
  explicit refusal codes for downgrades, policy clears, policy disable in use,
  and contact/list deletion blocked by message/campaign history.
