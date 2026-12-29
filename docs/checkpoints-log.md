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

## G1 — 2026-12-29 — commit a783b9d577f0b63152e5bde13ab3bac6ec88496210a1bfccce2cda3b933daa6f
- [x] fresh `alembic upgrade head` — fresh test database migrated to `0001_g1` (20 G1 tables plus `alembic_version`; 17 tables with forced RLS; 18 triggers; 18 policies). `alembic downgrade base` then `upgrade head` succeeds. ADR 0003 governs the schema.
- [x] `pytest -m gate_g1 -q` → 118 passed, 12 deselected (full `pytest -q` → 130 passed; no skips or xfails). The suite passes under both a non-superuser owner and the superuser CI owner.
- [x] `pytest -q` → 130 passed
- [x] raw DB plaintext check (no email/body plaintext) — raw SQL on `contacts`/`messages` returns ciphertext only; blind-index lookups match; wrong key/AAD fails.
- [x] seed + cross-tenant tests — `dev_seed.py` creates tenant, user, membership, list with `policy_id NULL` and encrypted contact; no policy rows. Cross-tenant SELECT/UPDATE/DELETE/INSERT denial is proven for all 17 RLS tables via the non-owner `larcombe_app` role; composite tenant FKs (including ledger → reply-event references), alias-class one-shot uniqueness, sticky-mark backfill and persisted-evidence validation are covered.
Date: 2026-12-29 Commit: a783b9d577f0b63152e5bde13ab3bac6ec88496210a1bfccce2cda3b933daa6f Manual: independent QA verification on tycho fresh copy (locked install, ruff, gate + full suites, migrate/downgrade/upgrade, dev_seed, ciphertext, RLS, alias probes, role grants); compliance review and architecture/security review passed after corrections; GitHub Actions CI green on this commit. comments ok; commits ok.
Notes: G1.1–G1.5 complete. ADR 0003 records shared-schema tenancy (repository + composite FKs + forced RLS through `larcombe_app`), legal-entity ledger keys, permanent never-mail separate from the liftable POPIA send hold, tenant-bound identity/session design, key versioning and audit handling. ADR 0002 records `style.css` as the system default and `custom.css` as customisations only. Review found and we fixed an alias-class one-shot bypass (adding/deactivating aliases must not create a second live scope) and sticky marks on contacts added after policy attach. Accepted follow-ups for later gates: full public-suffix coverage; G4 derives `sticky_mark` from module metadata and owns semantic consent-scope fit; person-level alias reply rules at G6; audit free-text validation; model constraint naming. CI-only owner-superuser test assumptions were corrected in the sign-off commit.

## G2 — 2026-12-29 — commit ed2d48465a7b52c5ec6b339e5e5b7418ae862de72f06df20a22a37caa6661c61
- [x] `pytest -m gate_g2 -q` → 52 passed (50 backend unit/integration + the Playwright Chromium/CDP virtual-authenticator enrolment and sign-in flow + invalid-context cookie/audit regression). ruff clean. Full `pytest -q` → 182 passed; no skips. GitHub Actions CI green on the commit.
- [x] `pytest -q` → 182 passed
- [x] manual: enrol passkey + TOTP, login both, recovery code, step-up — executed against staging `https://enterrahost.com/larcombe` with a real Chromium virtual authenticator. Invite → passkey registration → read-only TOTP setup GET → POST start → TOTP confirm → 10 recovery codes shown once; logout → passkey login → logout → TOTP login → recovery-code login once → reuse rejected. A sensitive action (`sessions/revoke-all`) after simulated expiry of the 10-minute elevation window showed the step-up page; passkey step-up completed and the action then succeeded.
- [x] disallowed IP rejected (portal), audit rows — staging `ADMIN_ALLOWED_IPS` temporarily restricted to a non-client CIDR: `GET /larcombe/login` returned 403 generic page; one `auth.ip_denied` audit row recorded (anonymous, tenant NULL, real client IP, path `/login`). Allowlist restored exactly; login returned 200; service active.
Date: 2026-12-29 Commit: ed2d48465a7b52c5ec6b339e5e5b7418ae862de72f06df20a22a37caa6661c61 Manual: staging browser flow recorded above; independent QA probes (lockout known/unknown/per-IP with injected clock, unlock, step-up lockout, TOTP GET read-only, invite token redaction, UA sanitisation, cookie flags, invite expiry, passkey collision); compliance and security/architecture reviews passed after corrections; GitHub Actions CI green. comments ok; commits ok.
Notes: ADR 0004 records the app factory/root_path, role-separated config, auth schema, passkey/TOTP/recovery contracts, sessions, CSRF/Origin/CSP and IP allowlist design. Review found and we fixed: lockout checks before verification on every login and step-up route (including unknown emails and per-IP caps, with the injectable clock driving attempt timestamps), step-up failure auditing, recovery step-up revoking other sessions, TOTP setup GET made read-only (creation/rotation only via CSRF POST), invite-token redaction in audited paths, user-agent sanitisation, passkey collision consuming its challenge, and audited invalid-context session revocation with cookie clearing. Accepted follow-ups: FastAPI root_path deprecation warning (configure at the server before a future upgrade); shared test database sequencing for randomised/xdist runs; person-level alias replies and other items carried in earlier gate notes. Staging `ADMIN_ALLOWED_IPS` is deliberately open for G2 testing and must be restricted to admin CIDRs at G7.

## G3 — 2026-12-29 — commit 307e4c2
- [x] `pytest -m gate_g3 -q` → 54 passed (unit/integration + Playwright 500-row browser import). ruff clean. Full `pytest -q` → 236 passed; no skips. GitHub Actions CI green on 307e4c2.
- [x] `pytest -q` → 236 passed
- [x] 500-row import report — executed through the real staging UI at `https://enterrahost.com/larcombe`: uploaded 500 rows (480 unique valid, 10 in-file duplicates, 10 invalid). Report showed total 500 / accepted 480 / duplicates 10 / rejected 10 with 500 report rows and mapped reasons (`Invalid or missing email`, `Repeated in this file`). DB afterwards: 480 contacts, 480 list memberships, 481 POPIA marks; audit `list.import` counts total_rows=500, accepted_count=480, duplicate_count=10, rejected_count=10 with no email/CSV content. Import file/report was not retained.
- [x] POPIA→CAN-SPAM downgrade refused + audited — staging UI attempt returned 409 with heading “Policy change refused” and message “This list already has a stricter policy. Choose a policy with the same or higher strictness; a lower one is never allowed.” `lists.policy_id` stayed on POPIA; `list.policy_change_refused` audit committed (strictness 50, requested policy id). Unit/integration tests also cover CAN-SPAM→POPIA upgrade with mark backfill and equal-strictness replacement.
- [x] delete list: ledgers/audit intact — staging deletion via confirmation page; afterwards list rows 0, memberships 0, contacts still 480 in tenant, POPIA marks still 481 (all `source_list_id` now NULL), and the list's `list.create`/`list.import`/`list.policy_attach`/`list.policy_change_refused`/`list.delete` audit rows remain (63 total audit rows). Exact-email contact search still finds the contact. Automated tests also pin contact-delete leaving ledger/audit rows and delete refusals while campaigns/messages exist.
Date: 2026-12-29 Commit: 307e4c2 Manual: staging Chromium manual checkpoint above; independent QA probes (policy metadata/config, cross-tenant 404s, CSV edge cases/limits, step-up/CSRF, pagination/search, delete refusals, audit PII sweep); compliance review PASS; architecture/security review PASS after registry-shadowing hardening. comments ok; commits ok.
Notes: ADR 0005 records module metadata (`MODULE_METADATA` strictness 10/50 and sticky marks None/`popia`), policy config validation, list/contact/import/policy routes, downgrade/upgrade/disable rules, CSV caps (500 rows, 2 MiB read cap, 3 MiB pre-parse rejection), delete semantics and UI. The module registry was hardened after review: metadata id must match the entry-point name, duplicate ids are excluded fail-closed, first-party ids are reserved to their distributions, and strictness must be non-negative. CI-only superuser-owner test assumptions were corrected in the sign-off follow-up commit (explicit tenant filters); tests pass under both owners. Follow-ups carried forward: TOTP confirm has no native non-JS fallback (a native form POST returns the JSON containing recovery codes as raw text instead of the styled page — fix before release); Cloudflare injects its beacon into `/larcombe` HTML and CSP blocks it (console noise only); step-up on G3 sensitive actions is proven by automated tests/probes but was not re-challenged in the staging manual check because that session was freshly authenticated; shared test-database sequencing and earlier follow-ups remain.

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
