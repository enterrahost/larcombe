# Larcombe checkpoints log

> A gate is passed only when its **Gate checkpoint** in `docs/IMPLEMENTATION-PLAN.md` is complete, its `pytest -m gate_gN` run is green, the full suite is green, and the evidence is recorded here. Do not start the next gate while any box in the current gate is unchecked.
>
> Every gate also needs: **comments reviewed** (`docs/CODING-CONVENTIONS.md` §1) and **commit messages reviewed** (§2 — brief, human, non-revealing). Add a line in the gate notes: `comments ok; commits ok`.

## G0 — 2026-12-29 — commit 3019be41323e5df1f0e89691152917211dfe9aa90d78d587f9a1b0c4083aadec
- [x] clean-clone install — fresh clone in a clean virtual environment with `uv sync --all-packages --dev --locked` on managed Python 3.12.16; `uv lock --check` OK; working tree clean. GitHub Actions installs from a clean runner too.
- [x] `pytest -m gate_g0 -q` → 12 passed (independent clean-clone verification; full suite also 12 passed; no skips/xfails)
- [x] `ruff check` pass; CI green — `ruff check .` all checks passed; GitHub Actions CI completed successfully on the signed-off tree
- [x] `python -m larcombe_core --version` → `larcombe 0.1.0` (console script `larcombe --version` matches; `larcombe doctor` prints `not implemented yet`)
Date: 2026-12-29 Commit: 3019be41323e5df1f0e89691152917211dfe9aa90d78d587f9a1b0c4083aadec Manual: independent clean-clone verification (tests, ruff, CLI, metadata, secret hygiene); architecture and attribution review; GitHub Actions CI green. comments ok; commits ok.
Notes: G0.1–G0.6 complete. ADR 0001 records the `larcombe.compliance` entry-point namespace. Branch protection on `main` requires the `lint and test` status check. CI uses `actions/checkout` v7 because the repository uses SHA-256 object IDs, which require checkout v6.1 or later.

## G1 — schema, tenancy, encryption v0
- [ ] fresh `alembic upgrade head`
- [ ] `pytest -m gate_g1 -q` → ___ passed
- [ ] `pytest -q` → ___ passed
- [ ] raw DB plaintext check (no email/body plaintext)
- [ ] seed + cross-tenant tests
Date: ___ Commit: ___ Notes: ___

## G2 — auth: passkey + TOTP, sessions, step-up, IP allowlists
- [ ] `pytest -m gate_g2 -q` → ___ passed
- [ ] `pytest -q` → ___ passed
- [ ] manual: enrol passkey + TOTP, login both, recovery code, step-up
- [ ] disallowed IP rejected (portal), audit rows
Date: ___ Commit: ___ Notes: ___

## G3 — lists, contacts, import, policies, sticky marks
- [ ] `pytest -m gate_g3 -q` → ___ passed
- [ ] `pytest -q` → ___ passed
- [ ] 500-row import report
- [ ] POPIA→CAN-SPAM downgrade refused + audited
- [ ] delete list: ledgers/audit intact
Date: ___ Commit: ___ Notes: ___

## G4 — compliance engine + CAN-SPAM + POPIA
- [ ] `pytest -m gate_g4 -q` → ___ passed
- [ ] contract conformance suite → ___ passed
- [ ] `larcombe modules list` shows both modules
- [ ] POPIA one-shot / never-mail / sticky / content guard tests
- [ ] sources: `pytest tests/unit/test_sources.py`; official law links opened and matched to `compliance-sources.md`
- [ ] `pytest -q` → ___ passed
Date: ___ Commit: ___ Notes: ___

## G5 — campaigns, dispatcher, Sender App SMTP, pacing
- [ ] `pytest -m gate_g5 -q` → ___ passed
- [ ] local SMTP e2e CAN-SPAM send captured + delivery reported
- [ ] concurrent fetch → one lease; timeout → possibly_sent, no resend
- [ ] pacing 20/50/100 per hour test
- [ ] `pytest -q` → ___ passed
Date: ___ Commit: ___ Notes: ___

## G6 — replies, intent, opt-out, unsubscribe, DNS
- [ ] `pytest -m gate_g6 -q` → ___ passed
- [ ] POPIA e2e: OOO → no auto; positive → follow-up; late positive → consent
- [ ] unsubscribe GET no change, POST opt-out, idempotent
- [ ] manual DNS check recorded
- [ ] `pytest -q` → ___ passed
Date: ___ Commit: ___ Notes: ___

## G7 — audit, encryption upgrade, deploy hardening, backups
- [ ] `pytest -m gate_g7 -q` → ___ passed
- [ ] audit trigger + hash verify; tamper detected
- [ ] host: HTTPS + IP allowlist; `/u/` only public path; `larcombe doctor` green
- [ ] restore drill: backup → fresh DB → ledgers + audit verify
- [ ] raw DB ciphertext check on live DB
- [ ] `pytest -q` → ___ passed
Date: ___ Commit: ___ Notes: ___

## G8 — CI, docs, acceptance run, internal release
- [ ] `pytest -m gate_g8 -q` → ___ passed
- [ ] all gates above checked
- [ ] acceptance scenarios A–E recorded
- [ ] README/runbook re-run by a second person
- [ ] tag `v0.1.0-internal`
Date: ___ Commit: ___ Notes: ___
