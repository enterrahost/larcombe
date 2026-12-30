# Larcombe backlog

This is work intentionally **not** in `v0.1.0-internal`. It is a record of
deferred scope, not a commitment or a schedule. Items may change after legal,
security, product or platform review. See [CHANGELOG.md](../CHANGELOG.md) for
what is included and [docs/checkpoints-log.md](checkpoints-log.md) for the
gate decisions and accepted follow-ups behind these entries. Nothing here is
legal advice.

## G8.6 — deferred product/operations work

- **MCP server for setup and drafts.** A reviewed MCP integration for approved
  setup/configuration and draft-authoring assistance, with explicit operator
  consent, least-privilege scopes, audit, redaction/PII rules and no ability
  to send or approve without the normal guarded flow. Not in this release.
- **Mailgun and Cloudflare adapters.** Tenant/provider adapters for sending
  and DNS operations beyond the current SMTP/IMAP Sender App and read-only DNS
  diagnostics. Must preserve tenant-owned credentials, outbound-only control
  plane, per-token IP checks, audited changes, idempotency and no secret
  logging. Not in this release.
- **Self-hosted tenant-domain unsubscribe page.** Serving the public
  unsubscribe capability on a tenant-owned domain (with TLS/domain
  verification, token scoping, rate limits and audit) instead of only the
  application's `/u/` route. Current release serves `/u/<token>` under the
  configured root path only. Not in this release.
- **Tenant LLM generation.** Optional tenant-owned/configured LLM drafting or
  review with strict PII minimisation, no automatic approval/send, prompt/
  model governance and auditable outputs. The control plane ships no LLM
  credentials and makes no LLM calls in this release.
- **KMS / hosted hardening.** External KMS/HSM-backed key wrapping and
  rewrap, per-tenant key isolation, short-lived credentials and a hardened
  multi-tenant hosted deployment model beyond the single-host reference and
  master/blind key handling in this release.
- **Billing/subscription management.** Plans, quotas, metering, invoicing and
  payment integration. No billing exists in this release.
- **External multi-tenant commercial legal review.** Counsel review of terms,
  acceptable-use, data-processing/operator roles, POPIA/CAN-SPAM and
  jurisdictional scope, retention and cross-border issues before commercial
  use. The drafts in `docs/legal/` and compliance notes are not legal advice
  and are not a substitute.

## Accepted follow-ups carried from G0–G7

These are known limitations or deferred hardening already recorded during
review; they remain open unless explicitly closed above.

- **Blind-index and master-key rotation.** G7 rotates tenant DEKs and audit
  HMAC keys. It does not rotate the blind-index key in place or rewrap every
  DEK/global legacy row under a new master key. A future design needs a
  versioned re-index/rewrap procedure, downtime/backup requirements and clear
  rollback; do not change `LARCOMBE_MASTER_KEY` without a rewrap (encrypted
  data would become unreadable). Retain old blind-index labels for lookup
  continuity until a migration path exists.
- **`reply_events` DEK retention and archival re-encryption.** `reply_events`
  evidence is immutable and is deliberately not re-encrypted by rotation; its
  rows stay readable under their creation DEK version (or legacy master path)
  and every referenced DEK version is retained as `retired`. A future archival
  re-encryption would need an approved evidence-preserving design, not an
  in-place overwrite of reply evidence.
- **Operator `reply`-kind one-off.** The product/control-plane notes describe
  an operator-authorised one-off reply to an inbound message (with the reply as
  evidence, bypassing only the one-shot request block, never permanent
  never-mail/legal hold/“stop emailing me”). G6 documents this path but does
  not implement it; use follow-up/standard approval flows in this release.
- **Streaming audit export.** `larcombe audit export` currently assembles the
  JSONL result in memory (with typed trailer, 0600 output). Large chains need a
  streaming export with bounded memory and resumable/verifiable output.
- **SFTP remote verification efficiency.** The current SFTP remote check
  fetches the uploaded artifact back and hashes the fetched bytes locally
  (plus compares the remote checksum file), so it verifies the actual remote
  content but doubles transfer. rsync/scp use remote `sha256sum -c`. A future
  remote-side hash without a full download (or a configurable verification
  mode) is desirable for large dumps; document the download cost until then.
- **pytest advisory `PYSEC-2026-1845` / `CVE-2025-71176`.** Moderate
  local-tmpdir issue in pytest 8.4.2 (GHSA-6w46-j5rx-g56g; fixed in 9.0.3).
  The project pins `pytest>=8.3,<9`; CI uses a time-bounded accepted-risk
  ignore that fails after **2027-01-31**. Upgrade pytest to >=9.0.3, run the
  suite, remove the ignore and the runbook/changelog entry before expiry.
- **TLS certificate expiry advisory / renewal window.** `larcombe doctor`
  warns when the canonical host certificate has fewer than 45 days remaining;
  `--strict` then fails. Let's Encrypt/certbot typically renews under 30 days,
  so a strict-green check can transiently warn. Keep certbot/TLS renewal and
  monitoring owned and tested; do not force-renew shared-host certificates
  without owner approval. Renew or accept the warning outside strict.
- **Remote off-host backup destination configuration.** The reference staging
  rollout uses encrypted local backups and a verified restore drill; no remote
  destination was supplied. Production must configure and verify an off-host
  `rsync`/`scp`/`sftp` destination (host/user/port/absolute path, auth key or
  password file, `known_hosts`, retention, egress/monitoring) and record the
  local-only exception in the meantime. Off-host retention is the destination
  owner's responsibility.
- **Module isolation and timeouts.** Modules run in-process with no per-module
  timeout or sandbox; runtime exceptions/invalid returns fail closed but a
  buggy module can still consume resources. Future hardening: bounded
  execution/timeout, isolation (possibly worker process/out-of-process pure
  contract) and resource controls. Install reviewed code only for now.
- **Legal caveats R4/R5/R6 (not legal advice).** R4: pre-POPIA CAN-SPAM history
  does not populate the POPIA one-shot ledger; R5: POPIA consent requests are
  reply-only/no URL; R6: CAN-SPAM advertisement-label field is not enforced.
  Counsel/product review is required before commercial use; track as legal/
  product decisions rather than silent code changes.
- **TOTP confirmation non-JS fallback.** A native form POST to TOTP confirm
  returns the JSON containing one-time recovery codes as raw text instead of
  the styled page; fix before treating non-JS onboarding as supported.
- **IMAP partial fetch hardening.** Sender App IMAP fetch relies on the
  configured server honouring the partial-fetch byte count; bounded in
  practice, but a future hardening pass should not depend solely on server
  cooperation for the 128 KiB cap.
- **Public rate-limit and audit-write bounds.** Public unsubscribe/invalid
  token rate-limit buckets grow over time; anonymous invalid-token audit
  sampling was deferred. Add bucket pruning/retention and bounded sampling
  without losing abuse evidence.
- **Full public-suffix / domain coverage** for compliance classification,
  **person-level alias reply rules**, advanced deploy sandboxing and other
  carried review notes (see `docs/checkpoints-log.md`). Each needs a scoped
  design/tests before implementation.
- **Cloudflare-injected beacon vs CSP console noise.** The public/portal CSP
  can block a host-injected analytics beacon on shared hosting; this is
  console noise only and not a security bypass. A future host/CDN decision can
  address it without widening Larcombe's CSP.
- **Audit external-anchor operations.** Verification optionally accepts an
  anchor prefix; detecting a DBA who rewrites rows and heads together requires
  storing anchors outside the database. Production operators should schedule
  anchors/off-host retention and review them; automation of anchor distribution
  is not included.

## Prioritisation notes

- Security/legal blockers (R4–R6, key rotation/rewrap, module isolation,
  pytest upgrade before expiry, off-host backups) should be assessed before
  any commercial use or public service.
- Operational follow-ups (audit export streaming, SFTP verification cost,
  public rate-limit pruning, TLS/doctor policy) are candidates for the next
  internal hardening cycle.
- Product extensions (MCP, provider adapters, tenant-domain unsubscribe, LLM
  generation, billing, hosted/KMS) are intentionally deferred and require
  explicit design, threat modelling, legal review and tests; they are not
  promised by this backlog. See [SECURITY.md](../SECURITY.md) for reporting
  issues in the current release.
