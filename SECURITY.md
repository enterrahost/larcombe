# Security policy

Larcombe is pre-release software under active development (currently at G0).
There is no supported production release yet; security fixes are made on
`main`.

## Reporting a vulnerability

Report privately through GitHub's security advisory flow at
https://github.com/enterrahost/larcombe/security/advisories/new
(**Security → Report a vulnerability**). Do not open a public issue, pull
request or discussion for a suspected vulnerability.

Please include:

- a description of the issue and the affected component or commit;
- the impact you believe it has (tenant isolation, auth, encryption, audit,
  worker tokens, unsubscribe exposure, and so on);
- minimal reproduction steps or a proof of concept;
- any suggested fix, if you have one.

Do not include real secrets, credentials, personal data or customer data in a
report. If a secret was exposed, describe its location and type, not its
value.

## What to expect

This project is internal while it is built through gates G0–G8, so handling is
best effort: we will acknowledge a report as soon as we can and coordinate a
fix and disclosure with the reporter. We do not currently run a bug bounty or
offer payment. Firm response targets will be published by the product owner
before any public release.

## Testing rules

- Only test against data and accounts you own or have explicit permission to
  use. Do not access other tenants' data, and do not test against production
  or staging hosts without the operator's written permission.
- Do not send unsolicited email, run denial-of-service tests, or attempt to
  bypass the send gate against real recipients. Use local test SMTP/IMAP
  captures and test fixtures.
- Stop testing and report immediately if you encounter real personal data or
  another tenant's data.

## Scope

In scope: the control plane, compliance modules, Sender App, API routes,
authentication and session handling, encryption and key handling, audit and
ledgers, tenant isolation, IP allowlists, unsubscribe endpoints, deploy
artefacts and CI configuration in this repository.

Out of scope: third-party providers and libraries (report those upstream),
social engineering, physical attacks, and resource-exhaustion attacks against
the shared hosting environment.
