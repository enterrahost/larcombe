# Security policy

Larcombe is pre-release software at the internal-release stage. There is no
public production service or supported release yet; security fixes are made on
`main`. The internal release line is `v0.1.x-internal` until the product owner
publishes a supported version.

## Reporting a vulnerability

Report privately through the repository's GitHub security advisory flow:
https://github.com/enterrahost/larcombe/security/advisories/new
(**Security → Report a vulnerability**). This is the approved private
disclosure channel. Do not open a public issue, pull request or discussion for
a suspected vulnerability, and do not send security reports to personal
addresses or through unrelated channels.

Please include:

- a description of the issue and the affected component, commit or release;
- the impact you believe it has (tenant isolation, authentication, sessions,
  encryption/key handling, audit, worker tokens, unsubscribe exposure, backup
  handling, and so on);
- minimal reproduction steps or a proof of concept, using test data only;
- any suggested fix, if you have one.

Do not include real secrets, credentials, keys, tokens, personal data or
customer data in a report, attachment or screenshot. If a secret was exposed,
describe its location and type, not its value.

## What to expect

Handling is best effort while the project is pre-release: we aim to acknowledge
a report, assess it and coordinate a fix and disclosure timing with the
reporter. We do not currently run a bug bounty or offer payment. Firm response
targets and a supported-version policy will be published by the product owner
before any public release. We will not ask you to test against a live host or
with real recipient data.

## Testing rules

- Only test against data, accounts and environments you own or have explicit
  written permission to use. Do not access other tenants' data or another
  operator's deployment.
- Do not test against production or staging hosts without the operator's
  written permission. Use a local checkout, local test SMTP/IMAP captures and
  generated test fixtures where possible.
- Do not send unsolicited email, run denial-of-service or load tests, or
  attempt to bypass the send gate against real recipients.
- Stop testing and report immediately if you encounter real personal data or
  another tenant's data. Do not copy, retain or forward it.

## Scope

In scope: the control plane, compliance modules, Sender App, portal and worker
API routes, authentication and session handling, CSRF and origin checks, field
encryption and key handling, audit hash chain and ledgers, tenant isolation,
IP allowlists, DNS diagnostics, unsubscribe capability, deployment units,
backup/restore scripts and CI configuration in this repository.

Out of scope: third-party providers and libraries (report those upstream), the
shared hosting provider's unrelated services and co-hosted sites, social
engineering, physical attacks, and resource-exhaustion attacks against the
shared hosting environment. A finding in a co-hosted service is not in scope
for Larcombe.

## Security documentation

Operator key custody, backup/restore drills, audit/DEK rotation, incident
handling and the no-sudo, role-based backup/restore workflow are documented
in `docs/runbook.md`. No real secret, host address, admin IP or personal
contact belongs in this repository or in a report.
