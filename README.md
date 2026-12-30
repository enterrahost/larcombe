# Larcombe

Larcombe is a multi-tenant outreach control plane: it holds lists, contacts,
compliance policies, campaigns, message state, audit records and POPIA/CAN-SPAM
ledgers, and enforces the send gate before any message leaves. A tenant is a
sending legal entity with its own keys, providers and sending domains.

The control plane never sends mail itself. A separate Sender App, run by the
tenant, pulls approved work over outbound HTTPS with a per-tenant bearer token
and an IP allowlist, then hands it to the tenant's own SMTP/IMAP provider. By
default Larcombe does not hold provider credentials.

Compliance is modular. Modules implement a versioned capability contract and
are discovered through the `larcombe.compliance` entry-point group. The
first-party modules are `can-spam` (default) and `popia` (strict opt-in).
See `docs/popia-tenant-control-plane.md` for
the binding product rules.

**Status:** Gates G0 (repository, tooling, CI), G1 (schema, tenancy,
encryption v0), G2 (passkey/TOTP authentication, sessions, step-up, IP
allowlists and the initial auth UI), G3 (lists, contacts, CSV import,
policies and sticky marks), G4 (compliance engine, CAN-SPAM and POPIA
modules, source-cited explanations), G5 (campaigns, operator approval,
dispatcher and pacing, worker API and tenant Sender App over SMTP),
G6 (reply intake and deterministic intent, POPIA follow-up drafts for
operator approval, public unsubscribe, and DNS diagnostics) and G7
(audit hash chain and verification, per-tenant data-encryption keys with
rotation, deployment hardening, encrypted backups and restore drills)
are complete; no release exists yet. Documentation, the acceptance run
and the internal release are G8.
For the gate sequence and current sign-off state see
[IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md)
and [docs/checkpoints-log.md](docs/checkpoints-log.md).

## Prior art and acknowledgements

The design of this project was informed by
[SellBird](https://github.com/ethanplusai/sellbird), an open-source outreach
platform (AGPL-3.0). We reimplemented our own control plane using it as a
reference for the problems it solves — the send gate, consent/ledger model and
compliance thinking — and have not copied its code. No SellBird code is
vendored in this repository, and SellBird is not a dependency. Its name and
marks are not used by Larcombe. See [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).

## Quick start

With Python 3.12+, [uv](https://docs.astral.sh/uv/), and PostgreSQL 16 for
database tests:

```sh
uv sync --all-packages --dev
uv run ruff check .
uv run pytest -q
uv run python -m larcombe_core --version
uv run larcombe doctor
```

In G0, `larcombe doctor` is a placeholder that exits zero; later gates replace
it with real checks. `uv sync` uses the workspace root and installs the
development tooling group.

Tests use a dedicated `TEST_DATABASE_URL` database — never a development or
production database. The CI workflow starts PostgreSQL 16, sets both
`DATABASE_URL` and `TEST_DATABASE_URL` to that ephemeral service, and installs
the workspace with `uv sync --all-packages --dev --locked` so CI cannot drift
from `uv.lock`. Keep this section and `.github/workflows/ci.yml` in step with
the workspace commands.

Do not commit `.env` files, keys, real customer data or provider credentials.
Local secrets belong outside the repository; staging secrets live only on the
host.

## Repository layout

```
larcombe/
  pyproject.toml                 # uv workspace root, dev deps, pytest markers gate_g0…gate_g8
  packages/
    contracts/                   # larcombe-contracts: shared context/decision/effect types
    core/                        # larcombe-core: app, models, services, api, auth, migrations
    compliance-can-spam/         # entry point group larcombe.compliance; module id "can-spam"
    compliance-popia/            # entry point group larcombe.compliance; module id "popia"
    sender-app/                  # larcombe-sender: local SMTP/IMAP worker + doctor
  web/                           # planned (later gate): Jinja templates + static
  migrations/                    # planned (later gate): Alembic env + versions (owned by core)
  tests/                         # unit, integration, e2e, contract
  scripts/                       # planned (later gate): dev_seed, backup, restore, smoke
  deploy/                        # planned (later gate): nginx vhost, systemd units, env template
  docs/                          # plans, compliance specs, conventions, ADRs, checkpoints log
```

Directories marked planned are added by the gate that needs them and do not
exist yet at G0.

## Documentation

- [Project plan](docs/PROJECT-PLAN.md) — scope,
  architecture, security posture, licensing and confirmed decisions.
- [Implementation plan](docs/IMPLEMENTATION-PLAN.md) —
  gates G0–G8, tasks, tests, environment variables.
- [POPIA control plane requirements](docs/popia-tenant-control-plane.md) —
  binding tenancy, audit, encryption and never-mail rules.
- [POPIA reply lifecycle](docs/popia-reply-lifecycle.md)
  and [compliance sources](docs/compliance-sources.md).
- [Compliance module contract](docs/superpowers/specs/2026-12-29-compliance-module-contract.md)
  and [POPIA consent-mode design](docs/superpowers/specs/2026-12-29-south-africa-popia-consent-mode-design.md).
- [Coding and commit conventions](docs/CODING-CONVENTIONS.md).
- [Checkpoints log](docs/checkpoints-log.md).
- [Architecture decisions](docs/adr/).
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md).

## Licence

Larcombe is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE),
[NOTICE](NOTICE) and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES). Copyright 2026
Enterrahost.

## Not legal advice

Larcombe's compliance modules encode product requirements and cite their
sources. They are not legal advice, and using the software does not guarantee
compliance with CAN-SPAM, POPIA or any other law. Tenants remain responsible
for their sends, their lists and their own legal position; obtain advice from
qualified counsel before commercial use. Where a cited source is marked
unverified, treat it as unverified.
