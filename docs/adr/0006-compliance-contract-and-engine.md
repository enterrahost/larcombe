# ADR 0006 — Compliance contract freeze, loader, engine and modules

- Status: accepted
- Date: 2026-12-29
- Deciders: product owner, architecture, compliance, backend engineering
- Scope: binds G4 and every later gate that evaluates a send or records a compliance decision (G5 dispatcher, G6 replies/opt-out, G8 acceptance)
- Related: ADR 0001 (entry-point namespace), ADR 0003 (schema, ledgers, precedence), ADR 0005 (G3 policy metadata and registry), `docs/superpowers/specs/2026-12-29-compliance-module-contract.md`, `docs/superpowers/specs/2026-12-29-south-africa-popia-consent-mode-design.md`, `docs/popia-reply-lifecycle.md`, `docs/compliance-sources.md`

## Context

The G4 plan and the design pack left several contract questions open or
contradictory: the spec says `outreach.compliance` while the plan says
`larcombe.compliance`; it lists message kinds `first|follow_up|reply` while
the plan and ADR 0003 use `consent_request|sequence|follow_up|reply`; it names
both `sources` and `SOURCES`; it describes a `ComplianceHost` passed into
module methods while also making modules pure functions of contexts and
effects; and the ten acceptance clauses in the spec are described as "eight"
in the plan. G1 fixed the ledger tables (permanent `ledger_never_mail` vs the
liftable `ledger_send_hold`, legal-entity keys, one-shot claims), G3 fixed
policy metadata and the registry, and G4 must now freeze one contract that
G4, G5, G6 and third-party module authors can implement against.

This ADR is the freeze. Where the contract spec, POPIA design, plan or G3
metadata disagree with it, **this ADR wins** until those documents are
aligned. ADR 0001 already resolved the entry-point group; ADR 0003 resolved
the ledgers; ADR 0005 resolved policy metadata and strictness/sticky-mark
sourcing. The ten acceptance clauses in the contract spec §10 are
authoritative (not eight).

## Decision

### 1. Canonical vocabulary

#### 1.1 Namespace and module identity

- Entry-point group: **`larcombe.compliance`** (ADR 0001). Entry point name
  must equal the module's `id`. First-party distributions and ids are
  reserved: `larcombe-compliance-can-spam` → `can-spam`,
  `larcombe-compliance-popia` → `popia`. Duplicate ids/names or a
  third-party distribution claiming a reserved id make that id unavailable
  (fail closed, no shadowing).
- A module is one installed Python package exposing one callable entry point.
  It is loaded in the control-plane process. Modules are trusted code like
  any dependency: they may not open the database, use the network, or read
  the filesystem except their own package data, but the core cannot sandbox
  them.
- `contract_version` is `"1"`. Additive changes may appear in later minor
  versions without breaking v1; a module declaring a contract version the
  core does not support is unavailable. Any non-additive change requires a
  new major contract version.

#### 1.2 Message kinds

The canonical stored and context `message_kind` values are exactly:

| Kind | Meaning | Allowed by |
|---|---|---|
| `consent_request` | The one non-pitch POPIA approach asking for permission to send more. Triggers the one-shot claim requirement and (after a sent/possible send) the liftable send hold. | POPIA only |
| `sequence` | An ordinary outreach/sequence message under an opt-out regime, including repeat steps of a campaign. | CAN-SPAM only |
| `follow_up` | A message sent after recorded positive consent, within the recorded consent scope (also usable as a normal follow-up under CAN-SPAM). | both |
| `reply` | An explicit operator-initiated response to a genuine inbound message (one-off reply to inbound). Not a campaign step; requires inbound reply evidence in the send context. | both |

The spec's `first` is **not** a stored kind. The first message of a campaign
is its campaign `message_kind`: `consent_request` for POPIA first contact,
`sequence` for CAN-SPAM. `message_kind` on `messages`, `campaigns`, contexts
and modules never takes `first`; an unknown kind is held/denied before the
module. A missing payload kind defaults to the campaign's kind at G5, never
to `consent_request` implicitly.

#### 1.3 Event types and intents

`EventContext.event_type` is one of exactly:

- `contact_added_to_list` — a contact was added to a list (marks may also be
  written by core from `sticky_mark`; the module may confirm with
  `set_sticky_mark`).
- `message_sent` — the provider accepted the message **or** the outcome is
  ambiguous. `delivery_outcome` is `provider_accepted` or `possibly_sent`.
  Core consumes the one-shot claim on this event; the module may set a send
  hold.
- `delivered` — a delivery confirmation after `message_sent`.
- `replied` — an inbound reply. `intent` is one of `positive`, `negative`,
  `opt_out`, `auto_reply`, `unknown` (core classifier, G6; tests may inject).
  `reply_event_id`, `evidence_ref` and reply text are supplied.
- `opt_out` — an explicit opt-out (unsubscribe link/reply or operator record).
- `delivery_failed` — a **definitive pre-acceptance** failure (provider
  refused before acceptance). Core releases the one-shot claim; a bounce
  after acceptance is not this event and does not release a consumed claim.

Intents are exactly `positive`, `negative`, `opt_out`, `auto_reply`,
`unknown`. Out-of-office/auto-reply is `auto_reply`, never consent.

#### 1.4 Effects (closed set)

`Effect(type, params)` is the only way a module requests a core state change.
The closed set is:

| Effect | Params | Allowed phase | Core action |
|---|---|---|---|
| `claim_one_shot` | `{}` or `{"channel": "email"}` | `assess` | Atomic one-approach claim for `(tenant, recipient company key)` across channels (ADR 0003). Executed by `assess_message` at approval/assessment; `guard_content` and draft/preview paths never claim. G5 re-assessment per message is idempotent (an existing claim for the same `message_id` satisfies it); conflict with another live claim holds the message `one_shot_used`. Mandatory for an allowed `consent_request` when the module requires `ledger.one_shot`. Consume only on `message_sent`, release only on definitive `delivery_failed` (§3). |
| `set_send_hold` | `{}` (optional `evidence_ref`) | `on_event` (`message_sent`) | Create/ensure the exact-email liftable `ledger_send_hold` linked to the message and one-shot claim. Requires a claim for the message. |
| `lift_send_hold` | `{}` | `on_event` (`replied`, intent `positive` only) | Lift the active hold for the email that received the request, with the ADR 0003 same-address/curated-alias rule. No-op when no active hold. Never allowed when permanent suppression exists. |
| `grant_consent` | `{"scope": str, "channel": "email"}` (optional `wording_version`) | `on_event` (`replied`, intent `positive` only) | Append `ledger_consent` for the **replying exact email** with a persisted positive reply event and non-empty evidence (ADR 0003). Never company-wide; never overrides permanent suppression. |
| `set_never_mail` | `{"reason": <suppression reason>[, "scope": "email"|"company"]}` | `on_event` (`replied`, `opt_out`) | Append permanent `ledger_never_mail` row(s) (ADR 0003 reasons: `opt_out`, `negative_reply`, `hard_bounce`, `complaint`, `manual_suppression`, `legal_hold`, `imported_suppression`). Default scope mapping is ADR 0003's `record_suppression`. |
| `set_sticky_mark` | `{}` or `{"mark": str}` | `on_event` (`contact_added_to_list`) | Idempotently write the module's sticky mark for the recipient. `mark` must equal the module's declared `sticky_mark`; a module with `sticky_mark=None` may not request it. |
| `hold_for_review` | optional `{"reason_code": str}` | `assess` only | Hold the message (`held`); no send until an operator resolves it and a fresh assessment passes. (A failing `content_guard` holds the message through `GuardResult.ok=false`; the guard returns no effects.) |
| `require_approval` | optional `{"reason_code": str}` | `assess` | Move the message to `pending_review`; an operator may approve and re-assess. |

An effect type outside this set, a bad param, a phase-invalid effect, or an
effect the module's declared capabilities do not cover is a module failure
(§6). Effects are not a scripting language: no arbitrary SQL, no email
addresses in params (the recipient comes from the context), no message
content. All effects are validated before any write and executed in one
transaction (or the post-send fail-safe path, §6.3).

`consume_one_shot` and `release_one_shot` are **core-owned lifecycle
operations**, not module effects: the engine consumes on `message_sent`
(`provider_accepted` or `possibly_sent`) and releases only on a definitive
`delivery_failed`. The module never releases or consumes a claim itself.

#### 1.5 Capabilities (core v1)

Core v1 offers exactly:

- `ledger.one_shot`
- `ledger.never_mail` — includes both permanent suppression and the liftable
  send-hold effects (`set_send_hold`/`lift_send_hold`); it is one capability
  because the hold is a core-owned extension of the never-mail state in
  ADR 0003.
- `ledger.consent`
- `ledger.sticky_marking`
- `content.guard`
- `reply.intent`
- `audit.append`

`pacing` from the contract sketch is **not offered at G4**: a module
declaring `pacing` in `requires` refuses to load. It may be added as an
additive core capability when G5 implements pacing; existing modules are
unaffected. A module's `requires` must be a subset of the offered
capabilities; a missing capability refuses the module (not a partial load).
Core always records decisions/audit itself; `audit.append` is the declared
capability that guarantees this, not a module call.

#### 1.6 Modules are pure policy; `ComplianceHost` is core-side

The contract spec's sentence that a `ComplianceHost` is passed into module
methods is superseded by the pure-policy rule (spec §1.3 and its own method
signatures). Modules receive **frozen contexts** and return **decisions,
guard results or effects**; they never receive a live host, session, DB
handle or repository. The `ComplianceHost` is the core-side executor that
builds snapshots, validates responses, applies effects transactionally,
enforces precedence and records audit/compliance events. Its internal API is
frozen in §3; it is not part of `larcombe_contracts`.

#### 1.7 Module protocol and contract types

`larcombe-contracts` is a dependency-free package (stdlib `dataclasses` and
`typing` only; no SQLAlchemy, Pydantic, FastAPI or core imports). All context
and result types are frozen (`@dataclass(frozen=True, slots=True)`);
mappings passed to modules are read-only copies (`MappingProxyType` or an
equivalent immutable copy) and modules must not mutate them.

A module object exposes:

```python
id: str                              # matches entry-point name, e.g. "popia"
version: str                         # semver; recorded on every decision
jurisdictions: tuple[str, ...]       # ISO codes, non-empty, e.g. ("ZA",)
requires: frozenset[str]             # subset of core v1 capabilities
sources: tuple[Source, ...]          # citations (see below)
SOURCES: tuple[Source, ...]          # canonical constant; must equal sources
policy_schema: Mapping[str, Any]     # JSON-Schema subset (ADR 0005 §1)
strictness: int                      # ordering for downgrade protection
sticky_mark: str | None              # e.g. "popia"
contract_version: str                # "1" for this freeze
```

and methods:

```python
def assess(self, ctx: SendContext) -> Decision: ...
def content_guard(self, ctx: DraftContext) -> GuardResult: ...
def on_event(self, event: EventContext) -> Sequence[Effect]: ...
def explain(self, reason_code: str) -> Explanation: ...
```

`Decision(allowed: bool, reason_code: str, effects: tuple[Effect, ...] = ())`;
`GuardResult(ok: bool, reasons: tuple[str, ...] = ())`;
`Effect(type: str, params: Mapping[str, Any])`;
`Explanation(text: str, source_ids: tuple[str, ...])`.

`Source` fields are frozen and exactly the contract spec's:
`id, title, url, publisher, provision="", version_date="", official=True,
accessed_at="", notes=""`. Source `id` is unique within the module; `url`
must be `https`; `official=True` marks primary legislation, regulation or
regulator guidance; a module must declare at least one official source and
every jurisdiction it claims must be covered by official sources (enforced by
the conformance suite and source tests; the loader enforces the overall
presence of an official source and valid URL syntax).

`explain(code)` must return an `Explanation` with non-empty `text` and
`source_ids` that all exist in `sources` for **every** reason code the module
can emit (decision codes, each guard reason, and any hold/approval reason).
An unknown code or missing/unknown source id is a module failure. The core
records module id, version, reason code and cited source ids on every
decision; explanations are static module text (no PII, no interpolated
recipient data).

**Reason-code vocabulary (canonical, unprefixed).** Module reason codes are
unprefixed snake_case strings owned by the module (for example
`consent_request_allowed`, `one_shot_used`, `missing_opt_out_line`); the codes
named in this ADR are canonical. The longer list of illustrative codes in the
compliance memo is **not** a second required vocabulary: module authors may
use the ADR codes or additional unprefixed codes, provided every code the
module can emit from `assess`, every `content_guard` reason, and every
`on_event`/hold/approval reason is covered by `explain()` with source ids that
exist in `SOURCES`. Core-owned reason codes (`never_mail`,
`send_hold_active`, `sticky_mark_mismatch`, `tenant_inactive`,
`reply_evidence_required`, `module_unavailable`, `module_error`,
`one_shot_used` when applied by core, etc.) are not module codes and carry no
module sources.

#### 1.8 Contexts (frozen, exact fields)

All ids are canonical UUID strings; `now` is a timezone-aware UTC datetime
from the core's injectable clock. `policy_config` is validated JSON for the
pinned policy; `sender_identity` is a read-only mapping derived from the
tenant/policy (`legal_name`, `postal_address`, `sender_name`,
`registration_number` where present). `capabilities` is the frozen set of
core v1 capabilities.

**`LedgerSnapshot`** (the only ledger view a module gets):

- `never_mail: bool` — permanent suppression for the exact email **or** its
  company alias class.
- `active_send_hold: bool` — active liftable hold for the exact email.
- `one_shot_state: str | None` — `"claimed"`, `"consumed"`, `"released"`, or
  `None` for no live/recent row for the recipient company class. A live
  claim (`claimed`/`consumed`) takes precedence over `released`.
- `has_prior_request: bool` — a live (`claimed`/`consumed`) one-shot claim
  exists for the recipient company class.
- `has_consent: bool`, `consent_scope: str | None`, `consent_channel: str |
  None`, `consent_granted_at: datetime | None` — exact-email consent.
- `sticky_marks: frozenset[str]` — marks present for the email or any key in
  the company alias class.

**`SendContext`**: `tenant_id`, `policy_id`, `policy_module_id`,
`policy_module_version`, `policy_config`, `message_id`, `message_kind`,
`channel` (`"email"` for G4–G6), `sending_domain`, `list_id`, `campaign_id`,
`step` (1-based integer), `recipient_email`, `recipient_company_key`,
`recipient_label`, `draft_subject`, `draft_body`, `sender_identity`,
`inbound_reply_event_id` (required for kind `reply`, otherwise None),
`inbound_reply_text`, `ledger: LedgerSnapshot`, `capabilities`, `now`.

**`DraftContext`**: `tenant_id`, `policy_id`, `policy_module_id`,
`policy_module_version`, `policy_config`, `message_id`, `message_kind`,
`channel`, `subject`, `body`, `sender_identity`, `recipient_email`,
`recipient_company_key`, `recipient_label`, `capabilities`, `now`.

**`EventContext`**: `tenant_id`, `policy_id`, `policy_module_id`,
`policy_module_version`, `policy_config`, `event_type`, `message_id`
(nullable for `contact_added_to_list`), `message_kind` (null for
`contact_added_to_list`), `recipient_email` (for message events the message's
recipient; for `replied` the original request recipient),
`original_recipient_email` (for `replied` the email that received the
request; otherwise null or equal to `recipient_email`), `replying_email` and
`replying_email_hash` (for `replied` the sender address of the reply and its
HMAC blind-index hash; otherwise null), `reply_matches_recipient: bool`
(core-computed; true only when the reply is from the original recipient or a
curated alias in that recipient's company alias class; false for
non-matching and non-reply events), `recipient_company_key`,
`sending_domain`, `channel`, `list_id`, `contact_id`, `intent`, `reply_text`,
`reply_event_id`, `evidence_ref`, `delivery_outcome`, `ledger:
LedgerSnapshot`, `capabilities`, `now`.

Contexts necessarily carry the recipient email and, for replies, reply text so
the module can apply the policy. Modules must not log, persist, audit or
transmit them; only the core writes audit/compliance events (§7). Modules
must not call the network/DB/filesystem — a module that does is a review and
conformance failure (the core cannot enforce it in-process).

### 2. Loader and module lifecycle

G4 replaces the G3 metadata registry with a real loader in
`larcombe_core.compliance.loader` (the G3 module facade keeps the
`available_modules()` / `get_module_metadata()` shape so G3 routes do not
change). It is the only discovery path.

- **Discovery.** Read entry points in group `larcombe.compliance`. For each:
  load the callable; a class is instantiated with no arguments, otherwise the
  returned object is the module; `None` or anything lacking the protocol is
  invalid. Import/discovery failures are recorded as diagnostics and the
  module is unavailable (no request may fail because a bad entry point is
  installed).
- **Entry name and reservation.** Entry-point name must equal module `id`.
  First-party ids `can-spam` and `popia` are reserved to their known
  distributions; a third-party distribution claiming one is rejected.
  Duplicate entry names/ids make that id unavailable entirely (no first-wins
  shadowing).
- **Metadata validation.** `id` non-empty str; `version` non-empty str;
  `jurisdictions` non-empty tuple/list of non-empty strings; `requires` a
  set/frozenset/tuple of strings all offered by core v1; `strictness` an
  integer ≥ 0; `sticky_mark` None or a non-empty string; `contract_version` a
  supported version (`"1"`); `sources` and `SOURCES` both present, equal,
  tuple/list of valid `Source` objects, non-empty, at least one
  `official=True`, all URLs `https`, unique source ids; `policy_schema`
  validated by the G3/ADR 0005 JSON-Schema subset; `assess`, `content_guard`, `on_event` and
  `explain` callable. Any failure makes the module **unavailable** and is
  reported in `larcombe modules list --all` diagnostics; it never partially
  loads or falls back to another module.
- **G3 metadata compatibility and no drift.** First-party packages keep
  `MODULE_METADATA` as the declaration and expose the loaded module object
  with the same values (id, version, jurisdictions, requires, strictness,
  sticky_mark, contract_version, policy_schema, sources/SOURCES). The loader
  requires `MODULE_METADATA` equality with the loaded module for first-party
  modules (and any module that supplies it); mismatch → unavailable. The
  loaded module object is authoritative; `MODULE_METADATA` is retained as the
  declaration/G3-compat check. `policy_schema` remains the JSON-Schema subset,
  not a Pydantic class; G3 configs stay valid.
- **No module → no policy.** Policy create/assign/update resolve the module
  through the loader; an unavailable module (not installed, invalid, disabled
  by removal) refuses policy creation (`422 module_unavailable`), and existing
  policies pinned to it cannot assess/send. The contract acceptance clause
  "core with no modules cannot create a policy or send" is implemented by the
  loader returning an empty registry; G3 routes already refuse creation when
  no metadata resolves.
- **Version pinning.** A policy pins `module_id` + `module_version` (and
  contract version); the engine always resolves that exact version. If the
  installed module has a different version or is unavailable, the policy is
  **held/unavailable** (`module_unavailable`), never silently upgraded or
  re-bound. Module id/version comparisons use the module's declared attributes.
- **Install/upgrade audit.** Installing or upgrading a module package is an
  operator action outside the HTTP app. On application startup (and before
  `larcombe modules list`), the loader inventory is compared with the last
  global audit row `module.observed` per module id; a new module id or a
  changed `version`/`contract_version` writes one global audit row
  (`actor_type="system"`, `action="module.observed"`, `target_type="module"`,
  `target_id=<id>`, after `{module_id, module_version,
  module_contract_version, source_count}`; no source text/PII). Unchanged
  inventory writes nothing. This is the auditable record of what was installed
  and when it was first observed.
- **Policy module upgrade (explicit, audited).**
  `larcombe policies upgrade <policy-id> --to-version <version>` (privileged
  `LARCOMBE_ADMIN_DATABASE_URL`, tenant identified by the policy) loads the
  target version and requires: same `module_id`; target version is available
  and contract-compatible; new `strictness >=` the policy's current
  `strictness`; new `sticky_mark` equal to the policy's current `sticky_mark`
  (a sticky mark is never dropped by an upgrade); the existing config
  validates against the target `policy_schema` (no silent config rewrite);
  policy is not disabled. It updates `module_version`,
  `module_contract_version`, `strictness` to the target (equal/higher) and
  never changes `sticky_mark`, `module_id`, config, lists or ledgers; it
  writes tenant audit `policy.module_upgrade` with before/after module
  version/strictness/contract version and `config_hash`. A list's
  downgrade protection continues to compare policy `strictness`; a policy
  upgrade can never lower it. `larcombe policies show` includes the last
  recorded upgrade events.
- **First-party versions at G4.** Both first-party modules keep version
  `0.1.0` when their real implementations land (their package `__version__`
  and metadata version), so G3-pinned policies remain valid and G3 tests stay
  true. The upgrade path above is exercised with a second test version of the
  example module; a future version bump uses it.

### 3. ComplianceHost, precedence and core-owned state

`ComplianceHost` is implemented by the engine (core-side). Its methods used
by the engine/tests are: snapshot builders (`send_context`, `draft_context`,
`event_context`), effect executor (`apply_effects`), ledger lifecycle
(`claim_one_shot`, `consume_one_shot`, `release_one_shot`,
`create_send_hold`, `lift_send_hold`, `grant_consent`, `set_never_mail`,
`set_sticky_mark`), decision recorder (`record_event`), and `explain`.
Modules never see it.

**Precedence.** Before the module's `assess`/`content_guard` is called, the
engine enforces core-owned facts, in order, as non-overridable holds/denials
(recorded with core reason codes and no module source):

1. tenant not `active` → held (`tenant_inactive`);
2. policy disabled or module unavailable (not installed / invalid / version
   mismatch / capability mismatch) → held (`module_unavailable` /
   `policy_disabled`);
3. permanent suppression for the email or company alias class → held
   (`never_mail`, never overridable by any module or positive reply);
4. active send hold for the exact email → held (`send_hold_active`);
5. for every sticky mark present in the recipient's email/company class, the
   policy module's `sticky_mark` must equal that mark; otherwise held
   (`sticky_mark_mismatch`) before the module — a POPIA-marked address can
   never be treated as CAN-SPAM;
6. kind `reply` requires `inbound_reply_event_id` (and matching persisted
   reply evidence where replies are stored); otherwise held
   (`reply_evidence_required`);
7. unknown/absent `message_kind` → held (`invalid_message_kind`).

For permanent suppression and active holds the engine does **not** call the
module for a send; the message is held with the core reason and recorded.
For events, permanent suppression never blocks inbound processing (listening
continues), but it blocks `grant_consent`/`lift_send_hold` effects.

**Core baseline independent of modules.** On any inbound reply, the core (G6)
stops remaining approved sequence messages for that contact; an intent
`opt_out` always writes permanent `ledger_never_mail` (email + company where
corporate) in the same transaction as the reply, even if the module fails;
`delivery_failed` (definitive) releases the message's `claimed` one-shot even
if the module fails. A module can add effects but cannot remove these core
baselines. A positive reply from a permanently suppressed email never lifts a
hold or grants consent; such module effects are rejected and audited.

**One-shot lifecycle (core; explicit claim timing).** The claim is an atomic
insert on `(tenant_id, recipient_key)` for live states (ADR 0003) and is taken
**only** by `assess_message` when it executes a module's `claim_one_shot`
effect at approval/assessment (an allowed `consent_request` on a one-shot
module must carry it). `guard_content`, draft rendering, previews, list or
policy review never claim. The G5 re-assessment immediately before dispatch
is **idempotent per message**: an existing live claim for that same
`message_id` satisfies the mandatory-claim check, is not duplicated and does
not conflict with itself; a live claim for another message still holds
`one_shot_used`. A `claimed` row with no provider call stays `claimed` (never
auto-released; operator review), including a lease/dispatch that never
reports. `consume_one_shot` is `claimed → consumed` with
`provider_accepted`/`possibly_sent` only on `message_sent`;
`release_one_shot` is `claimed → released` only on a definitive
`delivery_failed` before acceptance; consumed is terminal. The engine owns
these transitions; G5 calls them through `handle_event` in the same
transaction as the message state update.

**Reply matching (core-side, before the module).** For a `replied` event the
engine computes `reply_matches_recipient` from the persisted reply sender
against the original request recipient and the tenant's active/deactivated
alias class (the ADR 0003 `_reply_alias_matches_hold` semantics). A
**positive** reply whose sender matches neither the exact original recipient
nor a curated alias is **quarantined before `module.on_event`**: the reply is
stored as received, the module is not called for it, no `lift_send_hold`,
`grant_consent`, `set_never_mail` or hold change occurs, the core stops the
sequence and audits `compliance.reply_quarantined` for operator review. Only
a matched positive reply may lift a hold or grant consent. An exact-address
match lifts the hold on that email and consents that email; a curated-alias
match lifts the **original recipient's** hold while `grant_consent` attaches
only to the **replying exact email** (and its hash). A non-matching
negative/opt-out still applies the core opt-out baseline (permanent never-mail
for the replying address and company mapping) because an opt-out is never
ignored; non-matching `auto_reply`/`unknown` intents have no consent/hold
effect and only stop the sequence.

**Send hold.** Created only by a module's `set_send_hold` on `message_sent`
(or the post-send fail-safe §6.3), linked to message and one-shot; keyed to
the exact email that received the request; lifted only by `lift_send_hold`
on a positive reply event with evidence (same-address or curated-alias rule;
alias reply lifts the original recipient's hold while consent attaches to
the replying exact email). Permanent suppression always wins.

**Consent.** `grant_consent` appends only with a persisted positive reply
event, matching replying email, non-empty evidence and scope; one consent per
reply event; exact email only. The consent gate (module `assess`; core
enforces suppression/hold) requires exact-email consent for channel/scope and
no permanent suppression/hold.

### 4. Engine API and transaction model

The engine lives in `larcombe_core.compliance.engine` and is constructed with
a tenant-bound `TenantScopedRepository`, the G2 `FieldCipher`, the clock and
the loader. It never trusts a tenant id from a request. Public methods:

- `assess_message(message_id)` → `AssessmentOutcome` (allowed/held,
  reason_code/explanation/source ids, resulting state). Resolves the message,
  policy (pinned module version), builds `SendContext`, applies §3
  precedence, calls `module.assess`, validates and executes effects in one
  transaction with the message state change, records `compliance_events` and
  audit. Called at approval and again by G5 before dispatch (state may have
  changed since approval). Outcomes:
  - allowed, no hold → message state unchanged (`draft`/`approved`); effects
    applied; event `assess` recorded `allowed`.
  - allowed + `require_approval` → `pending_review`; no send until an
    operator approves and re-assesses.
  - allowed + `hold_for_review`, or `Decision.allowed == false` → `held`;
    no send; event/audit recorded with reason and citations.
  - `claim_one_shot` conflict → `held` with `one_shot_used` (module reason not
    needed; core code) and audit; no send.
  - any module/engine failure (§6) → `held`; no fallback.
  `claim_one_shot` is executed here (approval/assessment), never in
  `guard_content` or draft/preview paths; a G5 re-assessment for the same
  message is idempotent and reuses the existing claim.
- `guard_content(message_id)` → `GuardOutcome`. Builds `DraftContext`, calls
  `module.content_guard`, validates `GuardResult` and every reason's
  explanation. `ok=false` → message `held`, reason list recorded, audit
  `compliance.content_guard_failed`, no approval/send. `ok=true` → state
  unchanged; event `content_guard` recorded `allowed`. Module/validation
  failure → `held`, audit. A message must pass both `assess` and
  `content_guard` before approval/dispatch (G5 enforces the order; G4 engine
  exposes both).
- `handle_event(event_type, *, message_id=None, intent=None, reply_text=None,
  reply_event_id=None, evidence_ref=None, delivery_outcome=None, list_id=None,
  contact_id=None, actor_type="system", actor_id=None)` →
  `EventOutcome`. Builds `EventContext` from the current ledger snapshot,
  calls `module.on_event`, validates effects and executes them with the core
  baseline for that event in one transaction. For `replied` it first computes
  `reply_matches_recipient`; a **positive** reply with
  `reply_matches_recipient=false` is quarantined before `module.on_event` (no
  module effects, stop + `compliance.reply_quarantined` audit), while a
  non-matching negative/opt-out still gets the core opt-out baseline.
  `message_sent` consumes the one-shot first (core) then applies
  `set_send_hold`; `delivery_failed`
  releases the claim and applies any allowed event effects (none for
  first-party); `replied`/`opt_out` apply core opt-out baseline then module
  effects; `contact_added_to_list` may apply `set_sticky_mark`; `delivered`
  applies only allowed `on_event` effects. Message state changes for
  `sent`/`possibly_sent`/`failed` are owned by G5 and for `replied` by G6;
  the caller updates them in the same transaction and the engine never
  rewrites an already-sent state. Event effects are idempotent at the ledger
  level (unique claims/holds/consents/marks, hold transition, append-only
  suppression).
- `explain(policy_id, reason_code)` → `Explanation` for the pinned module
  version; validates text and source ids; raises `LookupError`/`ValueError`
  for unknown module/code (CLI/UI handle).
- `modules`/loader access for policy resolution; the engine does not mutate
  policy or list rows except through `apply_effects` (none of the effects
  change policy config/strictness).

**Effect validation and atomicity.** Before any write, the engine validates:
effect types in the closed set; params types/ranges; phase applicability;
module capability (e.g., `set_send_hold` requires `ledger.never_mail`,
`claim_one_shot` requires `ledger.one_shot`, `grant_consent` requires
`ledger.consent`, `set_sticky_mark` requires `ledger.sticky_marking` and a
non-None mark); `lift_send_hold`/`grant_consent` only on positive `replied`
with a persisted reply event; `set_never_mail` reasons in the ADR 0003 set;
`claim_one_shot` mandatory for allowed `consent_request` when the module
requires `ledger.one_shot` (an existing claim for the same message also
satisfies it). All effects and the message-state change/audit/compliance
event are applied in one database transaction. On any error the transaction
rolls back; the engine then, in a short separate transaction, sets the
message `held` (pre-send) or applies the post-send fail-safe (§6.3) and
writes the audit/error event. No partial effect set is ever committed.

**`compliance_events`.** Every assess/guard/event attempt and every
module/engine failure writes a row in the same transaction (or fail-safe
transaction): `tenant_id`, `policy_id`, `module_id`, `module_version`,
`message_id`, `event_type` — `assess`, `content_guard`,
`event.<event_type>`, `module_error`; `decision` (`allowed`/`denied`/`held`
or NULL for pure events), `reason_code`, `explanation` (static module text or
a core description), `source_ids` (union of the decision/guard explanations),
`effects_json` (effect types + safe ids/scope/counts), `actor_type/actor_id`,
`request_id`, `created_at`. The module id + version + reason + source ids are
recorded on every decision; module version comes from the loaded module
object and must equal the policy pin. `audit_log` receives matching
tenant-scoped rows for state-changing actions and module failures; no raw
email, recipient name, subject/body, reply text or policy config values are
written to either table (ids, hashes, counts, reason codes, source ids and
static explanations only). The audit snapshot allowlist is extended with
`source_ids`, `decision`, `event_type`, `effect_types`, `effect_count`,
`guard_ok`, `guard_reason_codes`, `policy_id`, `message_id` and
`module_contract_version` as needed; strings containing `@` remain rejected.

### 5. First-party modules

Both modules use `contract_version="1"`, `version="0.1.0"` at G4, the
`policy_schema` subset, `sources == SOURCES`, and explain every emitted
reason code. Their `SOURCES` entries must match the ids/URLs in
`docs/compliance-sources.md` (§1/§2), with `accessed_at` set to the check date.

#### 5.1 `can-spam` (default, US)

- Metadata: `id="can-spam"`, `jurisdictions=("US",)`, `strictness=10`,
  `sticky_mark=None`, `contract_version="1"`; `requires=
  frozenset({"ledger.never_mail", "content.guard", "audit.append"})`.
  `SOURCES`: `US-CANSPAM-STATUTE`, `US-CANSPAM-RULE`, `US-FTC-GUIDE` from
  `compliance-sources.md` §2 (all `official=True`, `https` URLs; FTC guide is
  browser-check-required). `US-CANSPAM-STATUTE` is the CAN-SPAM Act at 15
  U.S.C. chapter 103, **§§ 7701–7713** (especially § 7704); the
  `compliance-sources.md` §2 heading currently says "§§ 7701–7705" — that is
  a documentation error recorded here and the heading must be corrected to
  §§ 7701–7713 when the docs are next updated; the module's Source
  title/provision uses §§ 7701–7713 and the existing govinfo chapter URL is
  authoritative. `policy_schema`: required `postal_address`, `opt_out_line`;
  optional `sender_name` (unchanged from G3). At G4 the CAN-SPAM policy config
  has **no advertisement-label field** (R6); the module therefore does not
  enforce an advertisement label, and that gap is documented for legal review
  before commercial use.
- `assess`: allows non-suppressed recipients; allowed `message_kind`s are
  `sequence`, `follow_up` and `reply`; `consent_request` is denied
  (`kind_not_allowed`). It returns `allowed` with a reason code that explains
  to the CAN-SPAM sources and no effects (suppression is core; sequences may
  continue until reply/opt-out, state handled by core). Reason codes include
  `sequence_allowed`, `follow_up_allowed`, `reply_allowed`,
  `kind_not_allowed`.
- `content_guard`: for `sequence`/`follow_up` (and `reply` commercial content)
  requires the configured opt-out line and postal address present in the
  rendered message; rejects missing values with explainable reason codes
  (`missing_opt_out_line`, `missing_postal_address`). It also rejects
  deceptive subject lines (forged reply/forward prefixes or subject wording
  that misrepresents the message's subject or origin); truthful promotional
  words such as "free" or "offer" are not by themselves deceptive. It does
  not apply the POPIA URL/price/feature bans to commercial copy. Generic
  merge-tag/link-budget hygiene stays core (not law) and is not a module
  reason.
- `on_event`: an `opt_out` event, or a `replied` event with intent `opt_out`,
  → `set_never_mail(reason="opt_out")`; a `replied` event with an explicit
  `negative` intent → `set_never_mail(reason="negative_reply")` (explicit
  negative/opt-out replies are permanent never-mail, R3). `replied` with
  `auto_reply` or `unknown` (OOO and ambiguous) → no module effect: the core
  stops the sequence only, with no permanent never-mail and no auto-reply.
  Every reply stops the sequence. `delivered`, `delivery_failed`,
  `contact_added_to_list`, `message_sent` → no effects. It never sets a send
  hold (no one-shot in this regime).

#### 5.2 `popia` (ZA, strict)

- Metadata: `id="popia"`, `jurisdictions=("ZA",)`, `strictness=50`,
  `sticky_mark="popia"`, `contract_version="1"`; `requires` = the seven core
  v1 capabilities (`ledger.one_shot`, `ledger.never_mail`, `ledger.consent`,
  `ledger.sticky_marking`, `content.guard`, `reply.intent`, `audit.append`).
  `SOURCES`: the **six** official sources from `compliance-sources.md` §1 —
  `ZA-POPIA-ACT`, `ZA-POPIA-S69`, `ZA-POPIA-REG6`, `ZA-POPIA-REG6-FORM4`,
  `ZA-POPIA-DM-GUIDANCE`, **`ZA-POPIA-ACT-S11`** (consent/lawful basis). All
  `official=True`, `https`. Consent and scope reasons (`consent_required`,
  `consent_scope_mismatch`, `consent_request_allowed` where consent/lawful
  basis is the rule, `follow_up_allowed`, `reply_allowed`) map through
  `explain()` to the relevant existing source ids including
  `ZA-POPIA-ACT-S11`; one-shot/opt-out/identity/content reasons cite
  `ZA-POPIA-S69`/`ZA-POPIA-REG6`/`ZA-POPIA-REG6-FORM4`/
  `ZA-POPIA-DM-GUIDANCE`/`ZA-POPIA-ACT` as applicable. Every emitted code's
  source ids must exist in `SOURCES`. `policy_schema`: required
  `legal_name`, `postal_address`, `opt_out_line`; optional `registration_number`
  and `sender_name` (the G3 schema is unchanged; the valid G3 configs remain
  valid).
- **Consent scope.** The expected consent scope is the module constant
  `DEFAULT_CONSENT_SCOPE = "goods/services described in the approved consent
  request"`. Consent rows are stored with this scope and channel `email`. A
  follow-up is in scope only when a consent for the exact email, channel
  `email`, and that scope exists. The scope is deliberately not a policy
  config field at G4; a future consent-scope feature needs an additive schema
  version and the explicit policy-upgrade path.
- `assess`:
  - if `kind == "sequence"` or anything not `consent_request`/`follow_up`/
    `reply` → deny `kind_not_allowed`;
  - `consent_request`: allowed only when `has_prior_request` is false, no
    live permanent `never_mail`, no active hold (also core-blocked), and no
    consent; returns allowed with reason `consent_request_allowed` and
    `effects=(claim_one_shot, channel="email")`. Never allowed when a live
    one-shot claim exists (`one_shot_used`); a released claim does not block a
    fresh request (definite failure) and does not count as a prior request.
    **R4:** prior CAN-SPAM sends made before a list/contact moves to a POPIA
    policy do **not** populate the POPIA one-shot ledger; a first POPIA
    `consent_request` is still allowed subject to the other checks. This is a
    known conservative limitation of the ledger design and must be covered in
    legal review before commercial use;
  - `follow_up`: allowed only if exact-email consent exists with channel
    `email` and the expected default scope (`follow_up_allowed`); otherwise
    deny (`consent_required` / `consent_scope_mismatch`);
  - `reply`: allowed only when `inbound_reply_event_id` is present
    (`reply_allowed`) — operator one-off reply to inbound; core has already
    blocked permanent suppression and active holds. It does not consume or
    check the one-shot request block and never overrides a hard opt-out/legal
    hold;
  - a prior request with no positive reply → deny `one_shot_used` (or core
    `never_mail`/hold reasons; module snapshot includes them).
- `content_guard` for `consent_request`: deterministic, non-LLM checks on the
  rendered subject/body. Required: sender identity (legal name), postal
  address, opt-out line, an invitation to reply for more information, and a
  brief non-pitch reason for writing; a single plain sentence about what the
  sender does is allowed. Rejected (with explainable reason codes): URLs/links
  of any kind, prices/offers/discounts/trials/demos, booking/meeting CTAs,
  urgency, feature lists, multiple CTAs, social proof, case studies, tracking
  content, and copy outside the fixed limits (R9 below). **R5:** the opt-out
  mechanism in a POPIA `consent_request` is **reply-only**: no unsubscribe
  URL is permitted, and a configured `opt_out_line` that contains a URL fails
  the guard (`link_not_allowed` / `opt_out_line_has_url`, mapped to sources),
  so the request cannot carry a link; the reply-based stop wording must still
  be present. **R9 fixed content limits:** the rendered subject is 1–200
  characters, the rendered body is at most 1500 characters, there are at most
  3 paragraphs plus the footer, and the forbidden-category lexicon is
  deterministic module data (not model judgment); the exact limits and
  lexicon are pinned by module tests. For `follow_up`: normal content is
  allowed but must include the sender identity/opt-out line and not defeat
  the recorded scope; no false claims (deterministic checks, not model
  judgment). For `reply`: operator-initiated reply content is allowed with
  sender identity/opt-out (the strict consent-request copy rules do not
  apply). Missing required parts or a rejected category yields an explainable
  guard reason code; `ok=true` with no reasons otherwise.
- `on_event`:
  - `message_sent` (either outcome) → `set_send_hold` **only when the
    message_kind is `consent_request`**; the claim is consumed by core. This
    is the "sent ⇒ never-mail until positive reply" rule; the hold is the
    core liftable state, separate from permanent never-mail. A `follow_up` or
    `reply` message_sent produces no effects: those kinds have no one-shot
    claim and must not create a hold.
  - `replied` with intent `positive` **and** `reply_matches_recipient=true`
    → `lift_send_hold` and `grant_consent` with `scope` =
    `DEFAULT_CONSENT_SCOPE` and channel `email`. The engine calls the module
    only for a matched positive reply (exact original recipient or curated
    alias); the core lifts the original recipient's hold on an alias reply
    while consent attaches only to the replying exact email. A positive reply
    with `reply_matches_recipient=false` is quarantined before the module and
    never lifts or consents (R10, §3);
  - `replied` with intent `negative` → `set_never_mail(reason="negative_reply")`;
    `opt_out` event or intent `opt_out` → `set_never_mail(reason="opt_out")`;
    `auto_reply`/`unknown` → no effects (hold stays, listening continues);
  - `opt_out` event → `set_never_mail(reason="opt_out")`;
  - `delivered`, `delivery_failed` → no effects (core handles claim release
    and state);
  - `contact_added_to_list` → `set_sticky_mark` (idempotent; core also writes
    marks from metadata at membership time).
  - Late positive replies are `replied` positive events; they lift the hold
    and grant consent even after a long never-mail period; no silence timer
    moves state.
- `explain` covers every decision/guard/hold reason code it can emit; the
  module's source ids come from its declared `SOURCES`.

### 6. Failure semantics (fail closed, no fallback)

**6.1 Pre-send (assess/content_guard).** Any of: module raises; returns a
non-`Decision`/non-`GuardResult` or wrong shape/types; returns a reason code
whose `explain` raises or yields malformed/no/unknown source ids; returns an
unknown effect type, bad params or phase-invalid/capability-invalid effect;
missing mandatory `claim_one_shot` for an allowed `consent_request`; policy/
module unavailable; effect execution error → the message is **held**, no send
occurs, the transaction rolls back, and a `compliance_events` row with
`event_type="module_error"`/`"assess"` and an audit row
(`compliance.module_error` or `compliance.content_guard_failed`) is written
with safe fields. No fallback to another module/policy, no "allow" default.
The tenant/UI sees the held message and reason.

**6.2 Timeout/trust.** Modules run in-process at G4; the core cannot safely
pre-empt a hung Python call. A module that never returns leaves the send
undispatched (no decision → no send); the service supervisor may restart the
worker; the operator removes/fixes the module. The loader excludes invalid/
unavailable modules before any call. A hard per-call timeout/isolation is a
later plugin-hardening follow-up, not a G4 dependency; no module is allowed to
bypass this by catching engine errors (it has no handle).

**6.3 Post-send events.** The event has already happened (a send was accepted
or possibly sent, a reply arrived, an opt-out was expressed), so the core
baseline must not be lost. The engine calls `on_event` (pure) using the
pre-event snapshot and validates its result **before** writing. If the module
raises/returns malformed/unknown/invalid effects:

- `message_sent`: core still consumes the one-shot (as on success), creates a
  fail-safe exact-email `ledger_send_hold` linked to the message/claim, writes
  `module_error` + audit, and leaves the sent/possibly-sent message state as
  set by G5 (it is not rewritten); the recipient is effectively held for future
  automatic sends. Operator review is required; no auto-retry.
- `replied` positive: the reply is stored as received, no consent is granted
  and no hold is lifted; an existing hold stays; audit `module_error`.
- `replied` negative/`opt_out`: the core baseline permanent never-mail (and
  stop sequence) is committed even though the module failed; audit.
- `delivery_failed` (definitive): core releases the one-shot claim regardless;
  audit.
- `delivered`, `contact_added_to_list`: core marks/state already written (marks
  at membership) remain; audit `module_error`.
If a valid effect set fails during DB execution, roll back the effect
transaction and apply the same fail-safe baseline in a fresh transaction
(core consume/release/opt-out baseline + `module_error` audit; fail-safe hold
for `message_sent`). Never commit a partial effect set.

**6.4 Module version/policy mismatch at event time.** A policy whose pinned
module version is no longer available is `module_unavailable`: pre-send
messages are held; post-send events follow the core baseline + audit above
(no module effects); no fallback to a different version.

**6.5 Idempotency.** Effects are idempotent at the ledger level (claim unique
per key/message, hold unique active per email, consent unique per reply event,
marks unique per key/mark, never-mail unique per scope/key/reason, hold
transition one-way). Replaying the same event must not duplicate facts; G5/
G6 own event idempotency keys; the engine records an event row per call.

### 7. Audit, events and PII

- `compliance_events` (ADR 0003) is the decision record: module id + version +
  reason_code + explanation + source_ids + effect types and safe ids/scope.
  `audit_log` gets tenant rows for decisions that hold/deny/allow state changes
  and module failures, and global system rows for `module.observed`.
- Never write recipient email, names, subject/body, reply text, raw policy
  config values, source-URL click data, or reply evidence text into
  `audit_log`/`compliance_events` snapshots. Explanations are static module
  text; module authors must keep them PII-free and not interpolate context
  values. Hash/ids/counts/reason/source ids only; audit allowlist additions in
  §4; strings with `@` remain rejected.
- Module code is trusted in-process; do not log contexts (email/reply text).
  The core does not send contexts anywhere.

### 8. CLI and admin UI surfaces

- `larcombe modules list` (no tenant; privileged or runtime read): lists every
  available module with id, version, contract version, jurisdictions,
  strictness, sticky mark, requires and sources (id, title, URL, official,
  accessed_at). `--all` additionally lists rejected/unavailable entry points
  with diagnostics (reason; no secrets). It triggers the `module.observed`
  comparison (§2) before printing.
- `larcombe policies show <policy-id>` and
  `larcombe policies show --tenant <slug>` (privileged
  `LARCOMBE_ADMIN_DATABASE_URL`): policy id, name, module id/version/
  contract, strictness, sticky mark, config (validated schema values; no
  secrets are in config), list-use count, module sources with citation URLs,
  and recent `policy.module_upgrade` audit rows.
- `larcombe policies explain <policy-id> <reason-code>`: resolves the pinned
  module version, calls `explain`, and prints the explanation plus each cited
  source's title and URL; unknown code/module unavailable → non-zero exit with
  a clear error (no fabricated explanation).
- `larcombe policies upgrade <policy-id> --to-version <version>`: §2 path;
  privileged, audited, refuses downgrade/sticky-mark change/invalid config.
- **Admin portal:** the policy pages (G3) gain a read-only "Compliance
  sources and decisions" section showing the pinned module id/version and its
  `sources` (URLs, official flags, accessed dates), plus recent
  `compliance_events` for that policy (event type, message id, decision,
  reason code, explanation, source citation links, module version, time),
  tenant-scoped and paginated/capped (recent 50). No raw recipient/content
  text. Message review surfaces (G5) show the same decision explanation and
  citations next to held/pending messages. The policy form continues to show
  module version/strictness/sticky mark read-only; sources are escaped links
  with `rel="noopener noreferrer"`.
- CLI/UI read paths use the tenant/privileged role appropriately and never
  bypass tenant scoping; no new public surface.

### 9. Conformance suite and example module

- `tests/contract/` is a reusable harness (importable assertions + fixtures)
  for third-party module authors as well as the first-party modules. It
  proves: entry-point loading and metadata/source/capability validation
  (including no sources/no official/unknown source id/unsupported contract/
  missing capability/malformed metadata); valid `policy_schema`; protocol
  callables; contexts are frozen and contain no DB handles; `assess` returns a
  valid `Decision` with effects in the closed set and explainable codes;
  `content_guard` returns a valid `GuardResult` and explainable reasons;
  `on_event` returns valid effects for every allowed event; malformed/raising
  modules lead the engine to hold with audit and no fallback; unknown effect
  type refused/logged; version recorded on every decision; every emitted
  reason code resolves through `explain` to existing source ids; sources have
  at least one official entry and https URLs.
- A **tiny example module** lives only under `tests/` (not shipped, not in the
  workspace/entry-point group) and is used to prove the loader, capability
  negotiation, malformed-response handling and a second `version` for the
  upgrade path. It is never enabled by the app or listed by the CLI.
- First-party unit/integration tests (`tests/unit/test_popia_module.py`,
  `test_can_spam_module.py`, `test_sources.py`,
  `tests/integration/test_compliance_engine.py`) cover the concrete rules and
  the ten acceptance clauses below.

### 10. Gate G4 test plan (mapped to the spec's 10 acceptance clauses)

Every test is `@pytest.mark.gate_g4`; `pytest -m gate_g4 -q`,
`pytest tests/contract -q` and the full suite must be green, with `ruff`
clean. The **ten** acceptance clauses are authoritative:

1. Core with no modules can create a tenant/list but cannot create a policy or
   send (`module_unavailable`/held; no policy rows).
2. Installing `compliance-can-spam` enables CAN-SPAM policies; a valid
   `SendContext` `assess` allows `sequence`; malformed module response holds.
3. POPIA requires the seven capabilities; removing a capability from core
   refuses to load; capability/contract mismatch is unavailable.
4. Deleting a list/contact does not remove one-shot claims, never-mail rows,
   sticky marks, consent or audit (engine level).
5. A POPIA-marked address in a CAN-SPAM list is held before the module
   (`sticky_mark_mismatch`), never sent.
6. A module raising an exception leaves the message held (`held`) and an
   audit/compliance_event row; no fallback.
7. An unknown effect type is refused and logged; message held.
8. Module version is recorded on every decision; upgrading a pinned policy is
   explicit and audited; a version mismatch holds.
9. Both first-party modules have non-empty `SOURCES` with at least one
   `official=True`, all URLs `https` and matching `docs/compliance-sources.md`;
   every reason code they can emit maps through `explain()` to existing source
   ids; UI/CLI shows the citation beside the reason. Official links are opened
   once during the gate and the result recorded in the checkpoints log.
10. A module with no sources, unknown source id or no official source fails
    the conformance gate and cannot be enabled.

Additional required tests: CAN-SPAM content guard (missing opt-out/postal
rejected; valid accepted; opt-out → permanent never-mail; reply stops
sequence; no send hold); POPIA content guard (neutral example passes; sales
words/URL/price/discount/feature list/booking CTA/urgency/social proof/case
study rejected; missing identity/address/opt-out/invite rejected; follow_up
normal content allowed with opt-out/identity; reply allowed with inbound
evidence); POPIA one-shot (first claim granted; second denied same
company/alias; different company allowed; concurrent claims one winner;
`claimed` + no provider call stays claimed; `possibly_sent` consumes; a
definite failure releases and leaves no hold; sent/possibly-sent creates the
liftable hold; positive reply lifts the exact-email hold and grants exact-email
consent; alias reply lifts original recipient's hold and consents replying
email; different non-alias address lifts nothing; negative/OOO/unknown stay
held; late positive reply lifts; permanent opt-out is never lifted by a
positive reply; consent gate blocks when hold/suppression present); sticky
marks/cross-policy; policy pin/upgrade CLI; loader invalid metadata and
capability refusal; module exception/malformed/unknown effect/phase-invalid
effect/missing claim; event failure fail-safes (`message_sent` fail-safe hold,
opt-out baseline survives, delivery_failed releases, positive reply failure
leaves hold/no consent); compliance_events/audit fields (module/version/
reason/source ids/effects; no raw email/reply text/config); CLI modules list
and policies show/explain output (including source URL); admin policy page
shows module version, sources and recent decisions with citations; no module
at all cannot create policy; G3 regression suite stays green.

Reconciliation checks: both modules' `SOURCES` match `compliance-sources.md`
(POPIA includes `ZA-POPIA-ACT-S11`; CAN-SPAM source title/provision uses
§§ 7701–7713); positive-reply matching tests (exact, curated alias, and a
non-matching positive reply quarantined before the module with no lift/consent;
a non-matching negative/opt-out still writes permanent never-mail); claim
timing tests (`assess_message` executes `claim_one_shot`; `guard_content` and
draft/preview never claim; G5 re-assessment is idempotent per message;
consume only on `message_sent` provider_accepted/possibly_sent; release only
on definitive `delivery_failed`); R5 (a URL in `opt_out_line` fails the POPIA
consent-request guard; no URL in consent-request copy); R9 (subject/body/
paragraph limits and deterministic lexicon pinned by tests); R3 (CAN-SPAM
auto/OOO/unknown stops the sequence without permanent never-mail, explicit
negative/opt-out is permanent); unprefixed reason-code coverage (every emitted
code explains to existing source ids); R4/R6 are documented legal-review
limitations (no silent behaviour change). R8 operator approval is enforced in
G5.

Manual G4 checkpoint (recorded): `larcombe modules list` shows both modules
with versions/sources; policies can be created for each; explanations and
citations visible in CLI and UI; official source links opened and matched to
`docs/compliance-sources.md`; POPIA policy creation fails closed if its module
is unavailable; sample decisions show `module_id` + version + source ids.

### 11. Reconciliation rulings (compliance memo and product review)

These rulings are part of the freeze and supersede any contrary illustrative
wording in earlier notes. They are concise by design; the sections above are
normative.

- **R1 — consent scope.** The default consent scope is the module constant
  `DEFAULT_CONSENT_SCOPE`; there is no policy config field for scope at G4.
  A future consent-scope feature is an additive schema change using the
  explicit policy-upgrade path.
- **R3 — CAN-SPAM replies.** An explicit negative or opt-out reply sets
  permanent never-mail (`negative_reply` / `opt_out`). Auto-reply/OOO and
  `unknown` replies stop the sequence only: no permanent never-mail, no
  consent, no automatic reply.
- **R4 — pre-POPIA CAN-SPAM history.** CAN-SPAM sends made before a
  list/contact moves to POPIA do not populate the POPIA one-shot ledger; a
  first POPIA consent request remains possible subject to the other checks.
  This known conservative limitation is documented for legal review before
  commercial use.
- **R5 — POPIA consent-request opt-out.** The opt-out in a POPIA
  `consent_request` is reply-only and the copy contains no URL; a configured
  `opt_out_line` containing a URL fails the content guard.
- **R6 — CAN-SPAM advertisement label.** The CAN-SPAM policy config has no
  advertisement-label field at G4 and the module does not enforce such a
  label; the gap is documented for legal review before commercial use.
- **R8 — operator approval.** Every send requires G5 operator approval; no
  autopilot. The module's `require_approval` effect is used only where this
  ADR states (assess) and does not replace the universal operator-approval
  requirement.
- **R9 — fixed content limits.** POPIA consent-request copy: subject 1–200
  characters, rendered body ≤1500 characters, ≤3 paragraphs plus footer,
  deterministic forbidden-category lexicon in module data; module tests pin
  the exact limits and lexicon.
- **R10 — reply matching is core-side.** The engine computes
  `reply_matches_recipient` (exact original recipient or curated alias),
  quarantines non-matching positive replies before `module.on_event`, and
  only a matched positive reply may lift a hold or grant consent; the
  alias/consent attachment rule is as stated in §3 and §4.
- **Reason codes.** The unprefixed module codes named in this ADR are
  canonical; the compliance memo's longer code list is illustrative, not a
  separate required vocabulary. Every emitted `assess`/`content_guard`/
  `on_event`/hold/approval code must resolve through `explain()` to existing
  `SOURCES` ids (§1.7).
- **Sources.** POPIA declares six official sources including
  `ZA-POPIA-ACT-S11`; CAN-SPAM declares three. CAN-SPAM Act citations use
  15 U.S.C. §§ 7701–7713 (chapter 103); the `compliance-sources.md` §2
  heading correction is recorded in §5.1.

### 12. Follow-ups and boundaries

- G5: dispatcher calls `assess_message` again before dispatch and
  `handle_event(message_sent)`/`delivery_failed` in the message-state
  transaction; pacing becomes a capability (`pacing`) when implemented;
  campaigns/messages UI shows decisions/citations and review items.
- G6: reply intake/intent classification feeds `handle_event(replied/opt_out)`;
  the unsubscribe route reuses the same core opt-out baseline; alias reply
  matching is core.
- G7/G8: per-call module isolation/timeouts, operator module allowlist
  management (installed = available at G4; removal/unavailability holds
  policies), policy upgrade UI, legal review of module rules/wording
  (including R4 prior-CAN-SPAM history, R5 reply-only opt-out/no URL, R6
  missing CAN-SPAM advertisement label, and the POPIA consent wording), source
  re-check on each release, correction of the `compliance-sources.md` §2
  CAN-SPAM chapter heading to §§ 7701–7713, SBOM/licence scan for module
  packages.
- G4 does not add a database migration: ledgers, compliance_events and
  policies already exist; module inventory observation uses `audit_log` only.
- Per-tenant module enable/disable switches, policy cloning and module
  marketplaces are later; third-party modules are trusted code installed by
  the operator from vetted sources.
- The G4 first-party module implementations keep `version="0.1.0"` so G3
  policies/tests remain valid; the upgrade CLI is the only way to move a
  pinned policy to a newer version. Legal review before commercial use; the
  rules are product/compliance interpretations, not legal advice.

## Consequences

- There is one vocabulary for message kinds, events, intents, effects,
  capabilities and module attributes; G4, G5, G6, CLI, UI and third-party
  authors implement against this ADR, and the contradictory spec/plan wording
  is superseded.
- Modules stay pure: no DB/network/filesystem handles, frozen contexts in,
  decisions/effects out. Core owns persistence, transactionality, precedence,
  claims, holds, consent, sticky marks, audit and policy pinning. Failures
  never allow a send and never silently fall back; post-send failures preserve
  core safety baselines.
- The permanent-never-mail / liftable-send-hold split from ADR 0003 is
  reflected in the contract through distinct effect types and core lifecycle
  rules; the POPIA module can never turn a post-send hold into a permanent
  block or lift a permanent opt-out.
- The G3 registry is replaced without changing G3 routes or duplicating
  strictness/sticky-mark values; first-party metadata equality is machine
  checked, and module installs/upgrades are observed in global audit while
  policy version upgrades are explicit, strictness-preserving, audited
  actions.
- The ten acceptance clauses, the two first-party module rule sets, the
  conformance harness and the CLI/UI citation surfaces make the gate's
  evidence concrete and testable; later gates extend the same contract rather
  than adding a second path.
