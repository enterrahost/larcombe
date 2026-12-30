# Contributing to Larcombe

Thanks for helping. Larcombe is built gate by gate (G0–G8), with every change
owned by one task and reviewed before the next gate starts. The
[implementation plan](docs/IMPLEMENTATION-PLAN.md) defines the gates and the
[checkpoints log](docs/checkpoints-log.md) records sign-off and the evidence
behind it.

Larcombe is licensed under Apache-2.0. It is **not legal advice**; see
[the legal boundary](#legal-boundary) below.

## Read first

- [docs/architecture-overview.md](docs/architecture-overview.md) — components,
  flows, trust boundaries and the ADR map.
- [docs/CODING-CONVENTIONS.md](docs/CODING-CONVENTIONS.md) — the authority for
  comments, docstrings and commit messages. Read it before your first change;
  gate reviews check both.
- [docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md) and
  [docs/PROJECT-PLAN.md](docs/PROJECT-PLAN.md) — scope, tasks, tests and
  decisions.
- [SECURITY.md](SECURITY.md) — disclosure and secret-handling rules.

## Ground rules

- **Stay inside your task's write scope.** Shared files (`pyproject.toml`,
  `uv.lock`, `Makefile`, `docs/checkpoints-log.md`, CI configuration) change
  only by their owner or the Lead after agreement.
- **Public-safe by default.** This repository is public. Never commit or
  paste internal hostnames or addresses, owner/admin IP addresses or CIDRs,
  credentials, keys, `.env` files, real customer data, real email addresses,
  internal operational notes, agent or team names, or private ticket content.
  Use placeholders and reserved domains (.test, .example, .invalid) in
  fixtures, docs and screenshots.
- **Tests before claims.** A change is done only with fresh command output,
  the relevant gate and the full suite green, and the manual checks recorded.
  The author of a change is never its only verifier; do not weaken or delete
  tests to make a run pass.
- **One gate at a time.** Do not start the next gate until the current one is
  signed off in the checkpoints log by the Lead. Changes that deviate from the
  plan or a design require an ADR in `docs/adr/` and maintainer approval.
- **No fix diary.** Comments, docs and tests describe the code as it is now —
  no "fixed…", "changed from…", issue numbers, PR references, commented-out
  code or TODO/FIXME in shipped code. See
  [docs/CODING-CONVENTIONS.md](docs/CODING-CONVENTIONS.md).
- **Public pages are self-contained.** The public unsubscribe page under
  `/u/` must not reference `/static/`, remote assets, scripts or inline
  styles. Its only stylesheet is the same-origin token theme route.

## Development setup

Prerequisites: Python 3.12+, [uv](https://docs.astral.sh/uv/), PostgreSQL 16
running locally, and Chromium for browser tests. Node is not required: the
portal has no SPA build, only the small shared `web/static/js/auth.js`.

```sh
uv sync --all-packages --dev --locked
uv run playwright install --with-deps chromium
```

For the full local control-plane and Sender App walkthrough see the
[README quick start](README.md#quick-start-local-development). In short, you
need a disposable `*_test` PostgreSQL database and two URLs exported for the
test suite:

- `TEST_DATABASE_URL` — owner/migrator role on the dedicated `*_test`
  database (migrations and privileged setup);
- `TEST_APP_DATABASE_URL` — the non-owner, `NOBYPASSRLS` `larcombe_app` runtime
  role on the same database (RLS tests and the browser app).

The e2e fixture migrates the `*_test` database and starts the real app with
the runtime role. In-process tests construct their own audit key ring.
**Never** point the test suite at a development, staging or production
database; never rely on the shared database being empty.

Additional local helpers (both refuse any database not ending in `_test`):

- `scripts/dev_reset.sh` — drop and re-migrate the test database, then run
  `scripts/setup_app_role.sql` again to refresh roles/grants;
- `scripts/dev_seed.py` — seed a demo tenant, owner, list and contact (no
  policy; no send can be authorised without one).

## Make targets and commands

The [Makefile](Makefile) wraps the common commands. Run `make help` for the
list.

| Target | What it runs |
|---|---|
| `make lint` | `uv run ruff check .` |
| `make test` | `uv run pytest -q` (full suite) |
| `make gate GATE=4` | `uv run pytest -m gate_g4 -q` (use 0–8) |
| `make acceptance` | `uv run pytest tests/e2e/test_acceptance.py -q` |
| `make coverage` | `uv run pytest --cov=larcombe_core --cov-report=term-missing -q` |
| `make license` | `uv run python deploy/license-scan.py` (offline dependency licence scan) |
| `make help` | Show targets and usage |

Useful direct commands:

```sh
uv run ruff check .
uv run pytest tests/unit -q
uv run pytest tests/integration -q
uv run pytest tests/contract -q
uv run pytest -m gate_g7 -q
uv run pytest tests/unit/test_docs_links.py -q
uv run python -m larcombe_core --version
uv run larcombe modules list
```

CI runs on Python 3.12 with a PostgreSQL 16 service (client tools pinned to
match the server), installs from the lockfile, and executes lint, the secret
and licence scans, the dependency vulnerability audit, Playwright
installation and the full test suite. The workflow is
[.github/workflows/ci.yml](.github/workflows/ci.yml); keep local commands and
the workflow in step. The accepted pytest advisory and its hard expiry are
documented in the workflow and the [runbook](docs/runbook.md).

## Tests, gates and the contract

- **Gate markers.** `gate_g0` … `gate_g8` correspond to the implementation
  gates. `pytest -m gate_gN -q` selects the evidence for one gate;
  `pytest -m "gate_g3 or gate_g4"` combines gates. A gate is not green just
  because its marker exists — it needs the tasks, tests and manual evidence in
  the plan.
- **Test layers.** `tests/unit/` (pure logic, no database),
  `tests/integration/` (real PostgreSQL, migrations, RLS, services, CLI),
  `tests/e2e/` (browser flows with Playwright and a real app, plus the G8
  acceptance scenarios), and `tests/contract/` (the reusable module contract
  conformance harness and a test-only example module). Browser e2e needs
  Chromium; SMTP tests use a loopback capture only with reserved/test
  addresses.
- **Acceptance.** `make acceptance` runs the two-tenant acceptance scenarios;
  the long-form evidence is recorded in the checkpoints log at release.
- **Documentation links.** `tests/unit/test_docs_links.py` checks that local
  paths and relative Markdown links/images in `README.md`, `CONTRIBUTING.md`,
  `SECURITY.md` and `docs/**/*.md` resolve to files that exist (external URLs
  and anchors are skipped). Keep documentation paths real; fenced code blocks
  are ignored.
- **Coverage.** `make coverage` reports core coverage, targeting at least 80%
  for `larcombe_core` as the G8 CI goal. Do not game coverage: add meaningful
  assertions, and report real gaps rather than excluding code.
- **Failure hygiene.** A failing test should be fixed at the cause. Do not
  skip, xfail or relax an assertion without an agreed, documented caveat and a
  follow-up in the backlog.

## Adding or changing a compliance module

Modules are ordinary Python packages discovered through the
`larcombe.compliance` entry-point group (canonical namespace decided in
[ADR 0001](docs/adr/0001-compliance-entry-point-namespace.md)). Read the
[module author guide](docs/module-author-guide.md) and the
[contract specification](docs/superpowers/specs/2026-12-29-compliance-module-contract.md).

- Implement the frozen contract in `packages/contracts`: metadata, policy
  schema, sources, content guard, assessment, event handling and
  explanation, returning declared capabilities/effects only. Modules must not
  touch the database, network, filesystem or process state; the core owns
  persistence, transactions, tenancy, ledgers and audit.
- Use the conformance harness in `tests/contract/` and the test-only example
  module as your starting point. Add unit tests for every reason code and
  every declared source; explanations must be source-cited and free of
  personal data (no `@` addresses or bodies in explanations).
- Fail closed: missing/unknown metadata, unsupported capabilities, malformed
  returns and unknown effects must refuse to load or hold for review, never
  allow a send.
- Declare only official HTTPS sources and keep
  [docs/compliance-sources.md](docs/compliance-sources.md) current (link,
  accessed date, caveat). Do not invent URLs or claim legal certification.
- Modules are executable code and are **not sandboxed** in this release.
  Operators should install only from sources they trust and review a module
  like any dependency. New runtime dependencies must be recorded in
  [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES) and pass the licence scan.
- A third-party module keeps its author's copyright and licence; expect a DCO
  sign-off or CLA before it is accepted. Do not copy code or text from
  SellBird or another incompatibly licensed project.
- A module change that alters policy behaviour, reason codes or source
  requirements needs a version bump, an ADR/contract review where the contract
  changes, and gate evidence. Do not edit an existing released version's
  meaning in place.

## Database migrations

- Migrations are Alembic revisions in `migrations/versions/`. The current
  chain runs through `0006_g7_encryption`; a new change adds a revision whose
  `down_revision` is the then-current head, with a real `downgrade()` path
  where safe and a test covering upgrade/downgrade and the new constraints.
- Run migrations with `LARCOMBE_MIGRATION_URL` set to the owner/migrator URL —
  never the runtime `larcombe_app` role and never a superuser through the
  application. `alembic upgrade head` is explicit and operator-run; the app
  does not migrate on startup.
- Migrations never create login roles. They may grant least-privilege
  privileges only when `larcombe_app`/`larcombe_audit` already exist; run
  `scripts/setup_app_role.sql` after migrating to create/refresh all three
  roles and exact grants. The script is idempotent and safe to rerun.
- Preserve the security properties in every migration: forced row-level
  security and tenant policies on new tenant-owned tables; explicit tenant
  filters in the repository; composite tenant foreign keys where a row
  references another tenant row; append-only/guard triggers for audit, reply
  evidence, ledgers and token records; least-privilege grants; and indexes for
  the query paths you add.
- Existing databases with pre-G7 audit rows require a controlled upgrade:
  stop writers, run the migrations and the one-way
  `larcombe audit init --all` backfill with the audit key ring before allowing
  writes again. See [ADR 0009](docs/adr/0009-audit-encryption-deploy-backups.md)
  and the [runbook](docs/runbook.md). Never rewrite an applied migration;
  add a new one.
- Run the migration tests and the relevant gates, including the superuser
  CI-mirror run where the change touches tenancy or RLS. Do not test against a
  shared or production database.

## Commit and pull-request conventions

[docs/CODING-CONVENTIONS.md](docs/CODING-CONVENTIONS.md) is authoritative for
commit messages. In brief:

- One imperative subject line, roughly 50–72 characters, sentence case, no
  trailing period, brief, human and non-revealing. Avoid `feat:` / `fix:`
  prefixes and tool or co-author attribution trailers. Add a short body only
  when needed to explain what changed; never include secrets or sensitive
  detail.
- Commit messages must not reveal exploit details, internal hostnames, IPs,
  customer data, agent names or private operational notes.
- Keep a pull request small and tied to one task; include or update tests; run
  `ruff` and `pytest` (plus the relevant gate/Make target); and state the
  exact commands and results in the description. "Should pass" is not
  accepted.
- Update the documentation in the same change (README, architecture overview,
  guides, ADR, backlog/CHANGELOG where owned) and make sure the docs-link check
  passes. Do not edit `docs/checkpoints-log.md` unless you own it or the Lead
  asks.
- Do not force-push or rewrite shared history without maintainer agreement.
  Do not commit generated secrets, local environment files, database dumps,
  screenshots containing customer data or internal material.

## Security and secret handling

- Do not open a public issue for a vulnerability; follow
  [SECURITY.md](SECURITY.md).
- Never include real keys, `.env` files, provider credentials, mailbox
  passwords, worker tokens, session/audit/master/blind keys or customer data
  in a commit, issue, test fixture, screenshot, log or documentation. Use
  reserved domains and generated throwaway values only in test environments.
- Do not weaken authentication, step-up, CSRF/origin checks, tenant scoping,
  RLS, audit chain/append-only rules, encryption, rate limits, IP allowlists
  or the public `/u/` isolation to make a test or feature easier.
- Logs and audit snapshots must stay redacted: no full email addresses,
  message bodies/subjects, reply text, raw tokens or provider secrets.
- Report suspected secrets in history to the maintainers through the security
  contact; do not paste the secret into an issue.

## Documentation contributions

- Every local path or link you add must exist; run
  `uv run pytest tests/unit/test_docs_links.py -q`.
- Keep the [README](README.md), [architecture overview](docs/architecture-overview.md),
  [tenant guide](docs/tenant-guide.md), [module author guide](docs/module-author-guide.md),
  [API reference](docs/api-reference.md), [runbook](docs/runbook.md) and
  [deployment notes](docs/deployment-notes.md) accurate to the code and
  commands.
- Documentation is public and host-generic: use placeholders, never real admin
  IPs, hostnames, addresses, credentials or internal notes.
- Drafts in [docs/legal](docs/legal/) are not legal advice; do not present
  them as reviewed terms or AUP.

## Legal boundary

Larcombe's compliance modules encode product requirements and cite official
sources; they are **not legal advice** and do not certify compliance with
CAN-SPAM, POPIA or any other law. Legal review is required before commercial
use. Tenants remain responsible for their sends, lists, consent, sender
identity and legal position. The known caveats (including R4, R5 and R6) are
summarised in the [README](README.md#not-legal-advice-and-known-caveats) and
the [checkpoints log](docs/checkpoints-log.md). Legal drafts under
`docs/legal/` are drafts for South African counsel review and must not be
relied on commercially until reviewed.

## Licence and code origin

Larcombe is Apache-2.0. By contributing you agree that your contribution is
licensed under Apache-2.0 (Apache-2.0 §5). Third-party compliance modules keep
their author's copyright and licence.

Do **not** copy code, prompts, names or text from SellBird (AGPL-3.0-only) or
any other incompatibly licensed project. SellBird is a design reference only;
reimplement ideas in your own words and structure. See
[NOTICE](NOTICE), [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES) and the
[README attribution section](README.md#prior-art-licence-and-attribution).
Record new third-party dependencies and their licences in
`THIRD-PARTY-NOTICES`; the release licence scan
(`deploy/license-scan.py`) is the authoritative inventory and must pass in CI.
