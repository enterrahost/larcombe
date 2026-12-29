# Compliance Module Contract — Specification

**Status:** Design spec for the outreach control plane (`docs/PROJECT-PLAN.md` §3). Not implemented yet.
**Date:** 2026-12-29
**Purpose:** Make it possible to add, remove, or replace a country/jurisdiction compliance rule set without changing core code.

## 1. Goals

1. Core contains **no country law**. All policy decisions (may we send? what may the content say? what state changes on reply?) come from a compliance module.
2. A module is an ordinary Python package, installed locally, discovered via entry point, and versioned. No network calls at decision time.
3. Core owns persistence, tenant isolation, atomic claiming, and audit. Modules are **pure policy**: they read a context, return a decision and requested effects; they never open the DB or the network.
4. Core must be able to add modules and module versions without a core release. A module requiring a capability the core lacks refuses to load.
5. A third-party (e.g. an Australian contributor) can build `compliance-au` and share it; the operator chooses to install and enable it.

## 2. Discovery & trust

- Entry point group `outreach.compliance` → callable returning the module object (or the module class).
- A module manifest (module attributes, below) states `id`, `version`, `jurisdictions`, `sources`, `requires` (core capabilities), `provides` (policy fields it accepts).
- Operator installs a module into the control plane environment (pip/git). The UI lists installed modules; tenants can only select a module the operator enabled. An upgrade is an explicit, audited action; a module's version is recorded with every decision.
- Disabled / uninstalled module: policies referencing it cannot be used (fail closed), and existing send decisions are **held**, not silently downgraded to another module.
- Modules are code and run in the control-plane process: trust them like a dependency (pin versions, prefer vetted sources). Do not load modules from a tenant-uploaded path.

## 3. Capability list (core v1)

A module declares the core services it needs in `requires`. The core refuses to load a module whose `requires` it does not offer. The first version should offer:

- `ledger.one_shot` — atomic "one approach per key" claim, returns granted/refused.
- `ledger.never_mail` — durable block per tenant/sending identity/recipient key; supports permanent set, check.
- `ledger.consent` — append-only consent records with evidence (scope, channel, evidence ref, date).
- `ledger.sticky_marking` — a classification that, once set on a tenant/sending-domain/recipient key, cannot be cleared or downgraded.
- `content.guard` — deterministic review of a drafted message before approval/send (not a model judgment).
- `reply.intent` — the reply's classified intent (positive / negative / opt-out / auto-reply / unknown) as an event; the module maps it to allowed state.
- `audit.append` — record a module decision (with module id + version + reason).
- `pacing` — optional: core pacing/limits check (`next_available_at`).

The core defines these as methods on a `ComplianceHost` object passed into the module's methods (so the module never imports DB internals). A module can also require none (e.g. a pure content rule).

## 4. Module interface

```python
class ComplianceModule(Protocol):
    id: str                       # "can-spam" | "popia" | "au-..." (unique)
    version: str                  # semver; recorded in every decision
    jurisdictions: tuple[str, ...]   # ISO codes it claims to cover, e.g. ("ZA",)
    requires: frozenset[str]      # capabilities it needs from core
    sources: tuple[Source, ...]   # citations shown in UI/audit: {title, url, accessed_at}
    policy_schema: type           # Pydantic model / JSON schema for per-policy config
    strictness: int = 0           # ordering for policy-downgrade protection (CAN-SPAM 10, POPIA 50)
    sticky_mark: str | None = None  # mark set when a contact is added to a list using this policy

    def assess(self, ctx: SendContext) -> Decision: ...
    def content_guard(self, msg: DraftContext) -> GuardResult: ...
    def on_event(self, event: EventContext) -> list[Effect]: ...
    def explain(self, reason_code: str) -> str: ...
```

### Contexts (core → module; frozen dataclasses)

`SendContext` — tenant id, sending identity/domain, recipient (email, company key, label), list id/type, message kind (`first` | `follow_up` | `reply`), step, draft text, policy config, the module-relevant ledger snapshot (never-mail? consent? marks?), host capabilities. **No database handle.**

`DraftContext` — subject, body, sender identity, recipient, policy config.

`EventContext` — tenant, recipient key, event type (`contact_added_to_list` | `delivered` | `replied` | `opt_out` | `delivery_failed`), intent classification if any, reply text, evidence ref, current state snapshot.

### Sources and citations

Every module declares its legal basis, so the UI and audit can show *why* a rule exists and where it comes from.

```python
@dataclass(frozen=True)
class Source:
    id: str                       # "ZA-POPIA-S69" — unique within the module
    title: str                    # "POPIA s.69 — direct marketing ..."
    url: str                      # official link (https)
    publisher: str                # "Republic of South Africa / Information Regulator"
    provision: str = ""           # "s.69(1)-(4)" or "Reg. 6", "16 CFR 316.5"
    version_date: str = ""        # "Act 4 of 2013", "as amended 2025-04-17"
    official: bool = True         # primary legislation / regulator source
    accessed_at: str = ""         # "2026-12-29" when last verified
    notes: str = ""

@dataclass(frozen=True)
class Explanation:
    text: str                     # human-readable reason
    source_ids: tuple[str, ...]   # ids present in the module's SOURCES
```

Rules:

- `SOURCES` must contain **at least one official primary source** (legislation, regulation or regulator guidance) for every jurisdiction the module claims. The reference list with verified links is `docs/compliance-sources.md`.
- Every `reason_code` the module can return must resolve via `explain(code)` to an `Explanation` whose `source_ids` all exist in `SOURCES`.
- The core stores the module id + version + `reason_code` + cited source ids on every decision in the audit/compliance event; the UI shows the explanation and the source links.
- A module may cite a third-party summary only as an extra note, never as the sole basis. Sources carry `accessed_at`; a module release re-checks the links.
- `official=False` is allowed for secondary material; it does not satisfy the "at least one official source" requirement.

### Return values

- `Decision(allowed: bool, reason_code: str, effects: list[Effect])` — `effects` can request: set never-mail, set consent, set sticky mark, hold for review, require approval. Core executes effects transactionally after the decision and records them.
- `GuardResult(ok: bool, reasons: list[str])`.
- `Effect(type, params)` — a closed set of effect types core knows how to apply. An unknown effect type is a module bug; the send is held (fail closed) and logged.
- `explain(code)` → `Explanation(text, source_ids)`: human text the UI can show, with citations from `sources`.
- `SOURCES` — the module's declared `Source` list (see above).

### Fail-closed rules

- Module raises / returns malformed / times out → the send is **held** (not sent) with an audit entry; the tenant sees it. No fallback to another module.
- Missing module for the selected policy → held.
- Capability missing → module refuses to load at install/enable time; policy cannot be created.

## 5. Two first-party modules (reference implementations)

### `compliance-can-spam` (default, US)

- `assess`: no country gate; allows sequence steps until reply/opt-out; requires the configured opt-out line and postal address in the message (enforced by `content_guard` or core generic rule).
- `content_guard`: reject missing opt-out and missing postal address; core's standard banned-phrase / merge-tag / link-budget checks stay in core as generic hygiene, not law.
- `on_event`: opt-out → never-mail; reply → stop sequence; bounce handling is core.
- `requires`: `audit.append`; may use `ledger.never_mail` for standard suppression.
- `sources`: `US-CANSPAM-STATUTE`, `US-CANSPAM-RULE`, `US-FTC-GUIDE` — see `docs/compliance-sources.md` §2.

### `compliance-popia` (ZA, strict)

- `assess` for first approach: allowed only if no prior request for `(tenant, sending domain, recipient company, channel)` in the ledger, no never-mail, no opt-out, not previously declined; and the message is a **consent request** (kind `consent_request`). After a send, mark `never_mail` (until a positive reply). A positive reply → `consented`, scope-limited follow-up allowed. A declined / auto-reply / no reply → stays never-mail.
- `content_guard`: neutral copy only — no sales pitch, no feature list, no prices/offers, URLs, urgency, booking CTA, tracking; short hello, brief reason for reaching out, an invitation to reply for more; sender identity and opt-out line. A single plain sentence about what the sender does is allowed.
- Sticky marking: adding an address to a POPIA list sets a permanent `popia` mark for the tenant/sending-domain; other lists can never downgrade it or treat it as CAN-SPAM.
- `on_event`: `replied` with positive intent → consent + scope; `opt_out` / negative → never-mail; both recorded with evidence.
- `requires`: `ledger.one_shot`, `ledger.never_mail`, `ledger.consent`, `ledger.sticky_marking`, `content.guard`, `reply.intent`, `audit.append`.
- `sources`: `ZA-POPIA-ACT`, `ZA-POPIA-S69`, `ZA-POPIA-REG6`, `ZA-POPIA-REG6-FORM4`, `ZA-POPIA-DM-GUIDANCE` — see `docs/compliance-sources.md` §1.

## 6. Core-owned state (not module-owned)

Tables owned by core and keyed by tenant (schema-per-tenant or tenant_id):

- `compliance_policies` — policy id, module id + version, config JSON, label.
- `list_policy` — list → policy. A list's policy may be upgraded to a stricter one, never downgraded; change logged.
- `ledger_marks` — sticky classification marks `(tenant, sending_identity, recipient_key, mark_type)` with source/evidence.
- `ledger_never_mail` — permanent block keyed by tenant/sending identity/recipient email or domain.
- `ledger_consent` — append-only consent records with scope/evidence.
- `ledger_one_shot` — atomic claim rows, unique key; before-send claim, possible-sent ambiguity never retried.
- `compliance_events` — decisions + explanation + module version + actor/time (also in audit).

**Modules never write these tables directly.** All writes go through `ComplianceHost` / effects so the core can enforce transactionality, tenancy, and audit.

## 7. What a module may *not* do

- No database access, no network, no filesystem except reading its own package data.
- No assumption of a jurisdiction from an email domain (the tenant selects the policy; UI may guide).
- No direct sending or provider calls.
- No overriding core security/auth/pacing.

## 8. Contribution model

- Module author guide + template repo + test harness (contract conformance tests: loading, capabilities, malformed response, empty-state, a few canonical scenarios).
- Publishing: PyPI or GitHub release; operator installs explicitly. Optionally a curated list/repo of accepted modules.
- The core's module contract is versioned (`contract_version`); additive changes only for a major version. Third-party modules pin the contract they target.
- Module authors keep their licence; mark clearly "not legal advice; jurisdictions declared by author."

## 9. Why this is feasible — and references

- Pattern is standard plugin architecture (entry points + protocol + host capabilities), not novel.
- The verified source list for the first two modules (official links + mapping) is `docs/compliance-sources.md`.
- The web-compliance ecosystem shows the demand: `mailregime` (67 countries, MIT, TypeScript, informational-only, Node/ORM adapters); MailRegime's own docs say it is not a consent database. Existing engines (e.g. `@memberjunction/communication-engine`) demonstrate regime-based eligibility checks. These are references, not dependencies: our contract must own state (one-shot/per-entity sticky marks) which the stateless libraries do not.
- Keeping the core jurisdiction-neutral is what makes a CAN-SPAM/POPIA module swap realistic.

## 10. Acceptance tests for the contract (before any country module is written)

1. Core with no modules can create a tenant/list but cannot create a policy or send.
2. Installing `compliance-can-spam` enables CAN-SPAM policies; `assess` called with a valid SendContext returns allowed; malformed module response holds.
3. Installing `compliance-popia` requires the 7 capabilities; if a capability is removed from core, loading refuses.
4. Deleting a list does not remove a one-shot claim, never-mail row, sticky mark, consent, or audit row (ledger tests).
5. A POPIA-marked address in a CAN-SPAM list is held/never sent (cross-policy test).
6. A module raising an exception leaves the message held and an audit row; no fallback.
7. Effect with unknown type is refused and logged.
8. Module version is recorded on every decision; updating a module is an explicit audited action.
9. Both first-party modules declare a non-empty `SOURCES` with at least one `official=True` entry and valid `https` URLs; every reason code they can emit maps through `explain()` to existing source ids; the UI/CLI displays the citations next to the reason.
10. A module with no sources, an unknown source id, or no official source fails the conformance gate (it cannot be enabled).
