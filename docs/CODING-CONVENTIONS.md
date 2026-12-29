# Larcombe coding and commit conventions

**Date:** 2026-12-29
**Status:** Project convention; enforced at every gate review.
**Scope:** all Larcombe packages — core, contracts, compliance modules, Sender App, tests, scripts.

---

## 1. Code comments

The goal: a developer or coding agent reading a file for the first time can understand **what the code does now, in what order, and why the non-obvious parts are necessary** — without needing the git history, a ticket, or a conversation.

### Comment this

- **Module docstring** — one short paragraph: what this module is responsible for, what it is *not* responsible for, and any invariant a caller must respect.
- **Class docstring** — the object's role and lifecycle; state ownership; thread/transaction assumptions.
- **Public function/method docstring** — purpose, inputs and their valid ranges, return value, raised errors, side effects (DB writes, ledger effects, audit rows, external calls). Document the *contract*, not the implementation line by line.
- **Every non-obvious step inside a function** — explain each step that a reader cannot infer from the code:
  - transaction boundaries and why several writes must succeed together;
  - atomic claims/locks and the uniqueness rule that enforces them;
  - idempotency keys and replay behaviour;
  - state transitions and what triggers each one;
  - tenant/authorization scoping;
  - encryption/decryption and blind-index lookups;
  - rate-limit/pacing calculations;
  - failure semantics (fail closed, hold for review, no retry on ambiguous send);
  - hard-coded limits and where they come from.
- **Security and privacy decisions** — why a check exists at the point it runs (e.g. "checked before the provider call so a concurrent approve cannot send twice").
- **Unusual algorithms/regexes** — what the pattern accepts/rejects, with a short example.
- **Legal/compliance rules** — cite the rule and source in the docstring or a short comment; the full citation lives in `docs/compliance-sources.md` and `SOURCES`.

### Do not comment this

- **No running commentary of fixes or history.** Do not write "fixed bug where…", "changed from X to Y", "issue #42", "as discussed", "this used to…", "regression fix", "added for the client", "re: last commit". Code comments describe the current behaviour, as if the code had always been that way.
- **No issue numbers or PR references in code** unless a genuine external specification requires it (e.g. an RFC number in a protocol constant). Put bug/issue context in the PR or commit only if it is safe and useful.
- **No commented-out code.** Delete it; git holds it.
- **No TODO/FIXME/XXX in shipped code.** If something is genuinely deferred, create a tracked task and keep the code honest — do not leave stale promises.
- **No line-by-line narration** that restates the language (`# increment i`). Comment what the syntax does not reveal.
- **No diary comments** in `tests/` either ("this failed before the fix"); tests describe the requirement they check.
- **No secrets, customer data, real email addresses, or internal URLs in comments.**

### Style

- Full sentences, plain English, present tense. Sentence case; end with a period.
- Prefer concise paragraphs over many short inline comments. Inline comments only where a reader would otherwise pause.
- Keep comments next to the code they describe; update them in the same change as the code. A comment that no longer matches the code is a defect.
- Type hints are part of the contract; docstrings fill the gap for *why*, errors and side effects.
- Public API docstrings in the contract package are part of the module interface — third-party module authors will read them.
- Example — good:

```python
async def claim_message(self, tenant_id: str, message_id: str) -> Message | None:
    """Lease one approved message for dispatch.

    Returns the claimed row, or None if it is no longer approved or has
    already been leased. The lease expires after ``lease_expires_at``; an
    unreported lease becomes ``possibly_sent`` and is never retried
    automatically, so a crash cannot cause a second send.
    """
    # The UPDATE's WHERE clause is the lock: only one dispatcher can move
    # the row out of 'approved', because the row is re-checked under the
    # write lock before state changes.
    ...
```

- Example — bad (do not write this):

```python
# FIX: issue #42 - fixed double send where two workers both claimed it.
# changed from select-then-update, this is better now.
```

### Review checklist (used at each gate)

- [ ] Every module, class and public function has a docstring that matches its current behaviour.
- [ ] Every non-obvious step in each function has a short comment explaining why it is there.
- [ ] No bug-fix/history/issue-number commentary, no commented-out code, no TODO/FIXME.
- [ ] Comments mention the real invariants: tenancy, transaction, idempotency, encryption, audit, no-retry on ambiguous send, content/consent rules.
- [ ] No secrets, personal or customer data in comments or docstrings.
- [ ] Docstrings for compliance reason codes cite the source id used in `SOURCES`.

---

## 2. Git commit messages

Commit messages are read by humans scanning history. They should be **brief, plain, and non-revealing**.

### Rules

- **One line by default.** Subject only; no bullet list, no essay, no fix diary.
- **Imperative mood, sentence case, no trailing period.** Describe the change as an action:
  - `Add CSV list import`
  - `Block policy downgrade`
  - `Encrypt reply bodies`
  - `Enforce worker IP allowlist`
  - `Check tenant on list update`
- **Brief and human.** Roughly 50–72 characters. No tool-generated boilerplate ("This commit introduces..."), no "as requested", no jargon dumps.
- **Not revealing details.** Keep security, customer, legal and incident specifics out of commit messages: no exploit descriptions, no vulnerability details, no customer names, no email addresses, no hostnames/IPs, no key names or values, no paste of stack traces or logs. The code and PR (if private) hold what's needed; the commit only says what changed.
- **No issue/PR numbers unless required by the repo's workflow.** Do not write "fixes #123" in a message that may become public. Do not mention "issue", "bug", "leak", "bypass", "security" unless the change is public and the word is genuinely accurate.
- **Avoid prefixes** like `feat:`, `fix:`, `chore:` unless a team tool requires them. Plain sentences are more human.
- **No attribution trailers** (`Generated-by`, tool names, co-author bots) unless a tool policy requires one.
- **No merge commits with long generated messages.** Keep merges plain (`Merge branch 'main'`).
- **Don't commit secrets, `.env`, keys, real customer data, or screenshots of live data.** Commit messages must not describe or contain them either.

### Optional body

Only when one line is not enough to understand **what** changed — and never for sensitive detail. Two short sentences, plain language, no lists. For example:

```
Add CSV list import
Reports accepted, duplicate and rejected rows, and keeps the original file out of the audit log.
```

If the change is sensitive (security, data deletion, legal rule), keep the commit message at the same general level and put details in the private PR/review or restricted design doc — not in git history that may be published.

### Examples

| Good | Not good |
|---|---|
| `Add passkey registration` | `feat(auth): implement WebAuthn registration endpoint + fix #42 + update docs` |
| `Reject POPIA policy downgrade` | `Fix the downgrade bypass by comparing strictness and adding a test for bug 17` |
| `Hold message when compliance module fails` | `Security fix: module exception previously sent mail; exploit details...` |
| `Add worker IP allowlist` | `This commit introduces...` |

### Gate checks

- Gate log records the commit hash for the passing gate.
- Review checks the last stage's commits: imperative, brief, human, no secrets/customer data/exploit detail; history squashed or reworded if needed **before** any public release.
- `git log` on the internal repo is still readable by anyone with access — treat it accordingly.

---

## 3. Where this is enforced

- `CONTRIBUTING.md` in the Larcombe repo links to this file.
- Definition of done for every gate includes the comment review checklist.
- G8 final review checks the commit history before tagging the internal release or publishing.
- `ruff` / `pydocstyle`-style checks are optional automation; human review is the authority for meaning and accuracy.
