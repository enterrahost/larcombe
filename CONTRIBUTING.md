# Contributing to Larcombe

Thanks for helping. Larcombe is built gate by gate (G0–G8); the
[implementation plan](docs/IMPLEMENTATION-PLAN.md)
defines the gates and the
[checkpoints log](docs/checkpoints-log.md) records sign-off.

## Read first

[docs/CODING-CONVENTIONS.md](docs/CODING-CONVENTIONS.md) is the authority for
code comments, docstrings and commit messages. Read it before your first
change; gate reviews check both.

In brief:

- **Comments describe the code as it is now.** Every module, class and public
  function has a docstring; every non-obvious step (transactions, locks,
  idempotency, tenant scoping, encryption, audit, failure semantics, legal
  rules) has a short comment explaining why it is there.
- **No fix diary.** No "fixed…", "changed from…", issue numbers, PR references,
  commented-out code, or TODO/FIXME in shipped code.
- **No secrets or personal data** in code, comments, tests, commit messages or
  screenshots. No real email addresses or customer data.
- **Commits:** one imperative line by default (about 50–72 characters, sentence
  case, no trailing period), brief, human and non-revealing. Avoid `feat:` /
  `fix:` prefixes and tool or co-author attribution trailers. Add a two-line
  body only when needed to explain what changed, never sensitive detail.

## Development setup

```sh
uv sync --all-packages --dev
uv run ruff check .
uv run pytest -q
```

Python 3.12+ and PostgreSQL 16 are required. Database tests use a dedicated
`TEST_DATABASE_URL` database and never a development or production database.
CI runs the same commands with a PostgreSQL 16 service container (see
`.github/workflows/ci.yml`).

## Gates and review

- One gate at a time; do not start the next gate until the current one is
  signed off in `docs/checkpoints-log.md` by the Lead.
- Tests before claims: a gate passes only with fresh command output, the full
  suite green, and the manual checks recorded. The author of a change is never
  its only verifier.
- Keep changes inside your task's write scope. Shared files such as
  `pyproject.toml` and `docs/checkpoints-log.md` change only by their owner or
  the Lead after agreement.
- Changes that deviate from the plan or design require an ADR in
  `docs/adr/` and maintainer approval.
- The definition of done for every gate is in the implementation plan; it
  includes the comment checklist in the coding conventions.

## Licence and code origin

Larcombe is Apache-2.0. By contributing you agree that your contribution is
licensed under Apache-2.0 (Apache-2.0 §5). Contributions to third-party
compliance modules keep their author's copyright and licence; module authors
should expect a DCO sign-off or CLA before their module is accepted.

Do **not** copy code from SellBird (AGPL-3.0-only) or any other incompatibly
licensed project. SellBird is a design reference only; reimplement ideas in
your own words and structure. Do not reuse its name, logo, README or prompt
text. Record new third-party dependencies and their licences in
`THIRD-PARTY-NOTICES`.

## Security

Do not open a public issue for a vulnerability. Follow
[SECURITY.md](SECURITY.md). Never include real keys, `.env` files, provider
credentials or customer data in a commit, issue or test fixture.

## Pull requests

Keep a pull request small and tied to one task, include or update tests, run
`ruff` and `pytest`, and state the commands and results in the description.
Unverified claims ("should pass") are not accepted.
