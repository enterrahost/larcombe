# Larcombe module author guide

Release: `v0.1.0-internal` (package version `0.1.0`). This guide is for teams
adding a compliance module to a Larcombe control plane. It describes the
frozen contract, the loader, the policy schema, citations/explanations, the
conformance harness, packaging and versioning. Source of truth:
`packages/contracts/src/larcombe_contracts/__init__.py`,
`packages/core/src/larcombe_core/compliance/`, the two reference modules
(`packages/compliance-can-spam`, `packages/compliance-popia`) and
`tests/contract/`. Legal review remains the operator's responsibility; a
passing conformance harness is technical evidence, not a legal opinion.

## 1. What a module is — and is not

A compliance module is a **pure-policy Python object** that answers three
questions for core:

- `assess(send_context) -> Decision` — may this message be sent now, and what
  ledger effects are requested?
- `content_guard(draft_context) -> GuardResult` — does the copy meet content
  requirements? `ok=False` holds the message with reason code(s).
- `on_event(event_context) -> tuple[Effect, ...]` — which ledger state changes
  does an event request (for example permanent never-mail on opt-out)?

It also provides `explain(reason_code) -> Explanation` for every reason code
it can emit.

The **core owns** database access, tenancy/RLS, transactions, precedence and
the final send gate, ledger persistence, audit rows, policy pinning, the
outbox/delivery state machine and all HTTP/UI surfaces. Modules do not read or
write the database, open sockets, read files, send mail, call LLMs or import
`larcombe_core`. They receive frozen data and return frozen results. This
makes decisions deterministic and reproducible for a given policy config,
context and module version. Modules run **in process** with the app's
privileges; there is no sandbox/isolation or per-module timeout in this
release. Install only code you trust and have reviewed (see §10).

## 2. Contract package and vocabulary (contract version 1)

Add `larcombe-contracts` as a dependency (currently `0.1.0`). It is
stdlib-only, dependency-free and is the only shared surface between core and
modules. `CONTRACT_VERSION == "1"`; a module must declare
`contract_version = "1"` (other versions are rejected at load).

Frozen constants exported by `larcombe_contracts`:

| Name | Values |
|---|---|
| `MESSAGE_KINDS` | `consent_request`, `sequence`, `follow_up`, `reply` |
| `EVENT_TYPES` | `contact_added_to_list`, `message_sent`, `delivered`, `replied`, `opt_out`, `delivery_failed` |
| `INTENTS` | `positive`, `negative`, `opt_out`, `auto_reply`, `unknown` |
| `DELIVERY_OUTCOMES` | `provider_accepted`, `possibly_sent` |
| `EFFECT_TYPES` | `claim_one_shot`, `set_send_hold`, `lift_send_hold`, `grant_consent`, `set_never_mail`, `set_sticky_mark`, `hold_for_review`, `require_approval` |
| `CORE_CAPABILITIES` | `ledger.one_shot`, `ledger.never_mail`, `ledger.consent`, `ledger.sticky_marking`, `content.guard`, `reply.intent`, `audit.append` |
| `SUPPRESSION_REASONS` | `opt_out`, `negative_reply`, `hard_bounce`, `complaint`, `manual_suppression`, `legal_hold`, `imported_suppression` |

`EFFECT_PHASES` fixes which phase may request an effect:

| Effect | Phase | Required capability (if any) | Allowed params |
|---|---|---|---|
| `claim_one_shot` | assess | `ledger.one_shot` | `channel` (`email`) |
| `set_send_hold` | on_event | `ledger.never_mail` | `evidence_ref` (optional non-empty string) |
| `lift_send_hold` | on_event | `ledger.never_mail` | none |
| `grant_consent` | on_event | `ledger.consent` | `scope` (non-empty), `channel` (`email`), optional `wording_version` string |
| `set_never_mail` | on_event | `ledger.never_mail` | `reason` in `SUPPRESSION_REASONS`, optional `scope` |
| `set_sticky_mark` | on_event | `ledger.sticky_marking` | `mark` (string, e.g. `popia`) |
| `hold_for_review` | assess | — | `reason_code` |
| `require_approval` | assess | — | `reason_code` |

Core validates effects, phases, capability membership and params; an invalid
effect or missing capability is a module failure (fail-closed), never
silently executed. `set_never_mail` is allowed only on reply events
(`replied`/`opt_out`) and the engine enforces event/condition rules.

### Contexts and results

All are frozen dataclasses; mapping fields are deep-frozen (`MappingProxyType`)
and capability/mark sets are `frozenset`. Treat them as read-only.

- **`SendContext`** (assess): `tenant_id`, `policy_id`, `policy_module_id`,
  `policy_module_version`, `policy_config`, `message_id`, `message_kind`,
  `channel`, `sending_domain`, `list_id`, `campaign_id`, `step`,
  `recipient_email`, `recipient_company_key`, `recipient_label`,
  `draft_subject`, `draft_body`, `sender_identity` (mapping),
  `inbound_reply_event_id`, `inbound_reply_text`, `ledger` (`LedgerSnapshot`),
  `capabilities`, `now` (UTC `datetime`).
- **`DraftContext`** (content_guard): the same policy/identity/recipient fields
  plus `subject`, `body`, `capabilities`, `now` (no ledger/message-id/lease
  fields).
- **`EventContext`** (on_event): policy/version/config, `event_type`,
  `message_id`/`message_kind` (nullable), `recipient_email`,
  `original_recipient_email`, `replying_email`, `replying_email_hash`,
  `reply_matches_recipient`, `recipient_company_key`, `sending_domain`,
  `channel`, `list_id`, `contact_id`, `intent`, `reply_text`,
  `reply_event_id`, `evidence_ref`, `delivery_outcome`, `ledger`,
  `capabilities`, `now`.
- **`LedgerSnapshot`** (the only ledger view a module gets): `never_mail`,
  `active_send_hold`, `one_shot_state` (`claimed`/`consumed`/`None`),
  `has_prior_request`, `has_consent`, `consent_scope`, `consent_channel`,
  `consent_granted_at`, `sticky_marks`.
- **`Decision(allowed: bool, reason_code: str, effects: tuple[Effect, ...] = ())`**.
- **`GuardResult(ok: bool, reasons: tuple[str, ...] = ())`** — `ok=False` must
  carry at least one reason.
- **`Effect(type: str, params: Mapping[str, Any] = {})`**.
- **`Explanation(text: str, source_ids: tuple[str, ...])`** — static,
  PII-free text and one or more declared source ids.
- **`Source(id, title, url, publisher, provision="", version_date="",
  official=True, accessed_at="", notes="")`** — a legal/regulator citation.
- **`ModuleMetadata`** — the loader-validated view of the module's attributes.

## 3. Module object and discovery (entry points)

Install a Python distribution that declares an entry point in the
**`larcombe.compliance`** group (ADR 0001 fixed this namespace):

```toml
# pyproject.toml
[project]
name = "larcombe-compliance-example"
version = "1.0.0"
requires-python = ">=3.12"
dependencies = ["larcombe-contracts>=0.1,<0.2"]

[project.entry-points."larcombe.compliance"]
example = "larcombe_compliance_example:get_module"

[build-system]
requires = ["hatchling>=1.27,<2"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["src/larcombe_compliance_example"]
```

- The **entry point name must equal the module's `id`** (`example` here).
  Otherwise the loader rejects it (`entry_name_mismatch`).
- The entry point may resolve to a module instance, a class (instantiated by
  the loader), or a callable returning either; the reference modules expose
  `get_module()`. Do not perform I/O or require environment secrets at load
  time.
- The loader discovers all installed `larcombe.compliance` entry points on
  each registry load (cached where appropriate by core). There is no separate
  allowlist file: installed + valid entry point = available. The operator
  controls availability by installing/removing reviewed distributions in the
  app/venv; `larcombe modules list --all` shows rejected entries with safe
  diagnostics.
- **Fail-closed loading:** an invalid module is reported as unavailable with a
  diagnostic and is never partially usable. Validation covers: non-empty
  `id` matching entry-point name; non-empty `version`; `contract_version ==
  "1"`; non-empty string `jurisdictions` tuple/list; `requires` subset of
  `CORE_CAPABILITIES`; non-negative integer `strictness` (not bool);
  `sticky_mark` is `None` or a non-empty string; all four methods callable;
  `policy_schema` in the supported subset; valid sources; valid unsubscribe
  attributes; and consistency with any `MODULE_METADATA` declaration.
- **Sources:** `sources` and `SOURCES` must both be a non-empty tuple/list of
  `Source` objects and equal each other. Each `Source` needs non-empty unique
  `id`, `title`, `publisher`; `url` must be **https://** with a netloc;
  `official` must be a bool; at least one source must have `official=True`.
  Duplicate ids, non-HTTPS URLs, empty source lists or no official source
  reject the module. Cite official regulator/statute sources, record
  `accessed_at`/`version_date` where applicable, and keep
  `docs/compliance-sources.md` current in the Larcombe repo for first-party
  modules.
- **First-party/id reservation:** `can-spam` and `popia` are reserved to the
  distributions `larcombe-compliance-can-spam` and
  `larcombe-compliance-popia`. Another distribution cannot claim those ids
  (`reserved_first_party_id`). Use a distinct id for third-party modules.
  Duplicate ids among entry points remove the id from the available set and
  add a `duplicate_id` diagnostic (no arbitrary winner).
- **Metadata declaration:** a module may expose `MODULE_METADATA` (and its
  defining module namespace may declare it; the loader reads the entry point's
  module namespace). If present, it is validated and cross-checked against the
  live attributes for id/version/jurisdictions/strictness/sticky_mark/
  contract_version/policy_schema and any supplied requires/sources/
  unsubscribe fields; a mismatch rejects the module. First-party modules
  **must** declare it (including `requires`, sources and unsubscribe
  attributes when used). Third-party modules may omit it; providing a
  consistent declaration is recommended for clarity and matches what
  `build_module_metadata` validates.

### Module attributes and methods

```python
class ExampleModule:
    id = "example"
    version = "1.0.0"
    jurisdictions = ("ZA",)              # non-empty tuple of strings
    requires = frozenset({"ledger.never_mail", "content.guard", "audit.append"})
    sources = SOURCES                    # tuple[Source, ...]
    SOURCES = SOURCES                    # must equal sources
    policy_schema = {...}                # see §4
    strictness = 10                      # non-negative int
    sticky_mark = None                   # or a non-empty string, e.g. "popia"
    contract_version = "1"
    # Optional G6 attributes:
    # unsubscribe_link = {"sequence": "allowed", "follow_up": "allowed"}
    # unsubscribe_wording = None         # or a string containing exactly one {url}

    def assess(self, ctx: SendContext) -> Decision: ...
    def content_guard(self, ctx: DraftContext) -> GuardResult: ...
    def on_event(self, event: EventContext) -> tuple[Effect, ...]: ...
    def explain(self, reason_code: str) -> Explanation: ...
```

`requires` is capability negotiation: declaring a capability is a promise that
the module uses its effects; requesting a capability core does not offer (or
that is absent from `requires`) makes the module unavailable or the effect
invalid. `strictness` is stored on the policy and controls upgrade direction
(a lower target strictness is refused). `sticky_mark` is the permanent
recipient-level mark a one-shot/sticky module applies; changing it on upgrade
is refused. A one-shot (`ledger.one_shot`) module's policy creates campaigns
with kind `consent_request`; other modules create `sequence` campaigns.

## 4. Policy schema

`policy_schema` must be in the small JSON-Schema subset shared with G3
(`larcombe_core.compliance.schema.validate_policy_schema`):

- top-level object with only `type`, `additionalProperties`, `required`,
  `properties`; `type` must be `"object"`, `additionalProperties` must be
  `false`;
- `properties` is a non-empty object; every property spec has only `type`
  (`"string"`) and optional positive integer `maxLength`;
- `required` is a list of unique strings, each naming a declared property.

Anything else (types other than string, enum, pattern, minimum, nested
objects, unknown keywords, etc.) rejects the module (`invalid_policy_schema`)
or the policy creation. Design policy config as small, bounded, static strings
(for example `legal_name`, `postal_address`, `opt_out_line`); do not put
dynamic/PII data in config. Core validates every create/edit/upgrade against
this schema and stores the config on the pinned policy; `policies upgrade`
refuses config that does not validate against the target version's schema.

## 5. Writing the four methods

### `assess(ctx) -> Decision`

Return `Decision(False, reason)` to refuse or `Decision(True, reason, effects)`
to allow may-send-now. Use `ctx.ledger` for suppression/hold/consent/one-shot
state, `ctx.message_kind` to distinguish kinds, and `ctx.policy_config` for
config. A POPIA-style one-shot assess returns
`Decision(True, "...", (Effect("claim_one_shot", {"channel": "email"}),))` for
a permitted consent request; if `never_mail` → permanent suppression; if
`active_send_hold` → send hold; if `has_prior_request`/one_shot claimed or
consumed → refuse; if consent exists → refuse another request. Effects are
validated by the engine; do not claim a one-shot when refusing. `assess` must
not apply state changes itself — return effects and let core transact/audit.

### `content_guard(ctx) -> GuardResult`

Pure copy checks on `ctx.subject`/`ctx.body`/`ctx.policy_config` and identity.
Return `GuardResult(True)` or `GuardResult(False, ("reason", ...))` with every
reason explainable. Typical checks: required identity/postal/opt-out line
present in the body, allowed message kind, unresolved placeholders, deceptive
subject prefixes, prohibited promotional claims/links for consent requests,
unsubscribe link requirements. Normalise text carefully (NFKC/casefold/
whitespace as appropriate), but avoid overbroad rules that reject legitimate
copy; include tests for false positives/negatives. A `GuardResult` false/raise
holds the message; the engine also holds on a module error (`module_error`) and
records audit/decision evidence.

### `on_event(event) -> tuple[Effect, ...]`

Map canonical events to ledger effects. Check `event.event_type`, `intent`
and `reply_matches_recipient` as needed. Common patterns: `opt_out` or
`replied`+`opt_out` → `Effect("set_never_mail", {"reason": "opt_out"})`;
`replied`+`negative` → `Effect("set_never_mail", {"reason": "negative_reply"})`;
a one-shot `message_sent` for a consent request → `Effect("set_send_hold", {})`;
a genuine positive reply that matches the recipient → `lift_send_hold` +
`grant_consent` (with the module's consent scope/channel);
`contact_added_to_list` for a sticky module → `Effect("set_sticky_mark", {"mark":
...})`. Do not add a send hold for follow-up/reply sends that have no one-shot
claim (the G4 POPIA module deliberately holds only consent requests). Auto-reply
and unknown intents must not create consent or permanent suppression. Effects
must be phase-valid and capability-backed; return `()` when nothing applies.
Engine/precedence rules (e.g. a suppressed replying alias cannot consent,
permanent suppression wins over consent, reply matching/quarantine) are core
invariants; do not try to bypass them.

### `explain(reason_code) -> Explanation`

Return static, PII-free `text` and non-empty `source_ids` that all exist in the
module's declared sources. `text` must be non-empty and must not contain `@`
(email-like PII); source ids also must not contain `@`. Unknown reason code →
raise `KeyError` (the engine treats an explain failure/invalid explanation as
a module failure). The harness checks every reason returned by assess/guard/
on_event and every code in optional `REASON_CODES`; implement coverage for all
possible outputs so the engine can always explain a decision. Keep wording
factual and concise; do not put legal advice or dynamic data in explanations.
The full text is static per reason code; the UI/CLI shows it with cited
sources. `Source` objects carry titles, URLs, provisions and version/accessed
dates for citation; official sources are expected for a real module.

## 6. Unsubscribe attributes (G6)

Modules may declare `unsubscribe_link` and `unsubscribe_wording`:

- `unsubscribe_link` is a mapping from message kind (`consent_request`,
  `sequence`, `follow_up`, `reply`) to `required`, `allowed` or `forbidden`
  (default when absent: `forbidden`). Unknown kinds/modes or a non-mapping
  reject the module.
- `unsubscribe_wording` is optional; if present it is a string of 1–500 chars
  containing **exactly one** `{url}`, no other `{`/`}`, and none of `<`, `>`,
  `@` or control characters. When the link mode is `required` and wording is
  present (as in CAN-SPAM: `Unsubscribe: {url}`), templates must **not** place
  `{{unsubscribe_url}}` themselves — core appends the wording automatically to
  the footer using a per-recipient token URL; including the variable is
  rejected (`unsubscribe_url_auto_appended`). When wording is absent and link
  mode is `required` (none in first-party modules), the template must include
  `{{unsubscribe_url}}`. `allowed` lets the template include it; `forbidden`
  rejects it. The variable is never allowed in the subject.
- Missing/invalid optional attributes fail closed at load
  (`unsubscribe_link_invalid`/`unsubscribe_wording_invalid`); first-party
  modules that use these must declare them in `MODULE_METADATA` and the
  declaration must match live attrs.

## 7. Fail-closed behaviour and safety

- Loader/adapter failures (invalid metadata/schema/sources/methods,
  capability missing, duplicate/reserved id, entry point import/call failure)
  mark the module unavailable and write a safe diagnostic; it cannot be used to
  create a policy and policies pinned to an unavailable id/version cannot run.
- Runtime module errors (exception, non-`Decision`/`GuardResult`/effect
  sequence, invalid reason/explanation/effect/params, capability mismatch,
  unknown source id, PII `@` in explanation/source ids/effect string params)
  are caught by the engine. Content-guard failures hold the message with
  `module_error`/held evidence and audit rows; assessment/event failures fail
  safe rather than allowing a send. No partial effect set is applied on error.
- Modules must not log or persist recipient data, tokens, keys or DB content;
  they only receive the context they need. Do not read environment variables,
  files, network, clock or randomness for policy results — use the provided
  frozen context and `ctx.now` so decisions are deterministic and testable.
- `explain` text and source ids are static and must not contain `@` or dynamic
  recipient data; effect string params are rejected if they contain `@`.
  Treat all input text as data, never code; do not generate HTML/JS or execute
  external content.

## 8. Conformance harness and example module

The reusable harness is `tests/contract/harness.py`; a tiny test-only module is
`tests/contract/example_module.py` (deliberately not shipped and not an entry
point). The reference tests are `tests/contract/test_contract_conformance.py`
(run them with `uv run pytest tests/contract -q` or the project's test command).

Use the harness from your own tests (inside this repo, pytest makes
`tests/contract` importable as top-level modules; external packages can copy
the harness or add the directory to `PYTHONPATH`):

```python
from example_module import ExampleModule
from harness import assert_module_conforms, FakeEntryPoint, make_send_context

def test_example_conforms():
    module = ExampleModule(version="1.0.0", strictness=10)
    assert_module_conforms(module, reason_codes=("example_allowed", "kind_not_allowed", "empty_body"))
```

`assert_module_conforms(module, *, entry_name=None, reason_codes=None)` checks
the structural `ComplianceModule` protocol, metadata limits, every
`MESSAGE_KINDS` through `assess`/`content_guard`, effect types/phases/
capabilities/params, every `EVENT_TYPES` and `INTENTS` combination for
`on_event`, explanation coverage/PII/unknown sources, and (when supplied)
`REASON_CODES`/`reason_codes`. It touches no database. Context builders
`make_send_context`, `make_draft_context`, `make_event_context`, `make_ledger`
and `FakeEntryPoint` let you construct deterministic fixtures and test loader
acceptance/rejection (`discover_modules([FakeEntryPoint(...)])`).

Also test your module as the loader will see it: a synthetic valid entry point
is accepted; wrong name/id, unsupported contract, missing methods, unsupported
schema, non-HTTPS/unsigned/no-official sources, extra unknown metadata keys,
mismatched `MODULE_METADATA`, duplicate/reserved ids and missing capabilities
are rejected; `get_loaded_module(id, version=...)` returns `None` for a
different version. Test policy-config validation through core's schema
validator and your own edge cases. Test real engine precedence and UI/CLI
integration in a separate integration test (database test fixture); the
harness deliberately does not cover engine persistence.

Run the reference suite:

```sh
uv run pytest tests/contract -q
uv run pytest -m gate_g4 -q       # core G4 contract/module tests
uv run larcombe modules list --all  # after installing your package
```

## 9. Packaging, publishing, enabling and versioning

- Build a wheel/sdist with a standard PEP 517 backend (the reference packages
  use hatchling). Pin `larcombe-contracts` to a compatible major range.
  Keep the contract package dependency-free; do not ship `larcombe_core`
  internals.
- Publish to your private index (or install from a reviewed local wheel) for
  the control-plane environment. Installing a package with a valid
  `larcombe.compliance` entry point makes it discoverable; the operator then
  restarts the web service and runs `larcombe modules list`/`modules list
  --all` and `larcombe doctor`. The control plane's runtime app role cannot
  install packages; this is an operator action on the app venv/host.
- There is no dynamic plugin upload, remote install, per-tenant module
  enablement, or separate allowlist configuration in this release. Tenant
  policy creation offers whatever validated modules are installed for the
  whole instance. Restrict who can change the venv/host; review module code
  and its sources before installing.
- **Version pinning and upgrades:** a policy pins module `id` **and exact
  `version`** (plus contract version). The engine resolves the pinned module
  version; installing a new module version that replaces the old one leaves
  existing policies pinned to the old version unavailable (fail-closed) until
  an operator runs `larcombe policies upgrade --to-version <new> <policy-id>`
  (or `--tenant`). Upgrades refuse a disabled policy, unavailable target,
  strictness decrease, sticky-mark change, or config that no longer validates
  against the target schema; they never rewrite config/lists/ledgers and write
  a `policy.module_upgrade` audit row with before/after hashes and metadata.
  Plan upgrades with the operator: announce the new version, keep old config
  compatible (or prepare edits), upgrade policies promptly, and verify
  `modules list`/`policies show` afterwards. Downgrades are not provided.
- Bump `version` for any change to policy semantics, reason codes, schema or
  source claims; keep `strictness`/`sticky_mark` stable unless an explicit
  stricter upgrade is intended. Record source `accessed_at`/`version_date` and
  update `docs/compliance-sources.md` in the Larcombe repo for first-party
  modules. Removing a reason code or changing semantics while keeping a
  version is a compatibility break.

## 10. Security, limitations and review

- **No process isolation or resource sandbox:** modules run in the control
  plane process. A buggy or malicious module can consume CPU/memory or raise
  exceptions; runtime errors are caught/fail-closed, but per-module timeouts
  and process isolation are future hardening (backlog). Install reviewed code
  only; treat module upgrades like code deployments.
- Sources must be official HTTPS citations with dates; do not invent citations
  or claim legal certification. Explanations are static legal-information text
  with source ids, not legal advice; the operator/tenant still needs counsel
  review for their jurisdiction and use case. Source availability and date
  accuracy are the module author's responsibility.
- Do not put PII (emails, names, tokens, keys) in explanation text, source ids
  or effect params; `@` is rejected there. Do not return recipient data from
  `explain`. Avoid free-text logging entirely.
- The contract is versioned (`"1"`). A future contract version will be
  introduced explicitly; modules declaring another version are rejected by
  this loader. Do not depend on undocumented core internals or DB schema.
- Known legal/product caveats for first-party modules are tracked in
  `CHANGELOG.md`, the gate logs and `docs/backlog.md`; a third-party module
  should document its own scope, limitations and sources, and should not rely
  on the first-party modules' legal analysis.

## 11. Checklist for adding a country/jurisdiction module

1. **Scope and legal basis:** identify the jurisdiction, message kinds in
   scope, sender obligations, opt-out/consent model, sticky/one-shot needs and
   official sources with a legal reviewer. Decide `id`, `version`,
   `jurisdictions`, `strictness`, `sticky_mark` and `requires` capabilities.
2. **Policy schema:** define a minimal schema in the supported subset;
   validate required fields and lengths. No dynamic PII in config.
3. **Sources:** collect official HTTPS citations (statute/regulator/guidance)
   with title, publisher, provision, version/accessed dates and notes; ensure
   at least one official source and unique ids; keep docs in sync.
4. **Implement:** pure `assess`, `content_guard`, `on_event`, `explain` with
   capability-backed, phase-valid effects and complete explanation coverage.
   Do not touch DB/network/files/env/clock.
5. **Unsubscribe:** decide link modes per message kind and optional wording
   (`{url}` exactly once, no `@`/`<>`); remember required+wording auto-appends
   and forbids the template variable.
6. **Tests:** run `assert_module_conforms`; cover policy schema edges, all
   message kinds/events/intents, true positives/negatives and boundary text,
   PII/`@` rejection, invalid effects/capabilities, unknown reasons, loader
   accept/reject and version resolution. Run the reference contract suite and
   add core integration tests for engine precedence/database/UI/CLI.
7. **Package:** declare `larcombe.compliance` entry point (name == id),
   dependency range on `larcombe-contracts`, wheel build, install in a test
   environment, run `larcombe modules list --all`, create a policy in a test
   tenant and exercise preview/approve/dispatch/reply/unsubscribe/audit flows.
8. **Release:** document sources, scope, limitations, version/upgrade notes
   and legal-review status; have a second reviewer inspect code and citations;
   then let the operator install the reviewed artifact. Do not auto-install,
   auto-upgrade policies, or bypass approval/audit.
