# POPIA control plane — binding product requirements

**Date:** 2026-12-29
**Status:** Decisions for the internal build, with a commercial path; not legal advice
**Basis:** sellbird-deepdive review + the operator's instructions

## 1. Account / tenant = sending legal entity

- One tenant has its own users, data, policies, and **sender identity** (legal name, registration number, address, sending domains). The one-shot ledger, never-mail records, and audit log are scoped to that tenant.
- A tenant is the responsible party for its prospect data and is the sender of record. The platform is a framework + guardrails and does **not** certify that a list is lawful. ToS, acceptable-use policy, and suspension rights are required; a disclaimer alone is not sufficient to exclude POPIA or gross-negligence liability. Get legal review before commercial use.
- The control plane does **not** send mail and holds no SMTP/IMAP/LLM credentials in the default (worker-pull) mode. The tenant's sender worker sends from their own provider and reports delivery/replies back by outbound HTTPS only.

## 2. POPIA is sticky — a marking can never be downgraded

**Rule:** once an address is added to a POPIA list for a tenant / sending domain, that status is permanent for that tenant/domain. It cannot become a CAN-SPAM recipient later, be "moved" to another list type, or be re-added to clear its history.

- The sticky marking is stored in a run-scoped **POPIA classification table**, keyed by `(tenant_id, sending_domain, normalized email / domain)`, separate from list membership. It has `marked_at`, `first_list_id`, `actor`, and `evidence`.
- Deleting the list, deleting the contact row, re-importing the same address into a CAN-SPAM list, or changing campaign does **not** clear the marking.
- A CAN-SPAM list that receives a POPIA-marked address: the send is blocked or treated as POPIA, never as CAN-SPAM. The UI must explain why.
- A tenant cannot switch a list's policy after creation to downgrade it. Upgrading to the stricter policy is allowed; downgrade requires a new tenant/domain (which means a new sender identity) and is logged.

## 3. Full audit log — survives every deletion

An append-only audit log records **every user action and every automated decision**, for the tenant:

- actor (`user:<id>`, `system`, `worker:<token-id>`), action, target type/id, timestamp, IP/user agent (where available), before/after summary, reason, request id.
- Covers: list create/edit/delete, import, policy set/change, contact delete, message/campaign create/edit/approve/send/dispatch, consent grant/revoke, never-mail mark, suppression add/remove, account pause/suspend/terminate, admin override.
- **The audit log and the never-mail / POPIA ledgers are durable and independent of lists**: deleting a list deletes its membership, not the log, the ledgers or the evidence. No user-facing delete endpoint may cascade into them.
- The audit log is append-only at the application level (no update/delete routes); a periodic hash chain or signed checkpoint is recommended so tampering is detectable.
- Retention: at least the period required for the tenant's legal obligations (POPIA, tax, dispute) and never shorter than the retention of a contact's suppression; legal review to set the exact figure.

## 4. Security and encryption

- Encrypt **stored data at rest**: the database file, backups, and exported files. Use a per-tenant key from a key store/secret manager, with a `key_id` per record so keys can rotate. If the DB is ever hosted on a shared machine, the disk encryption alone is not enough — the DB file and its key must be separated.
- Do not store the data-encryption key in the same SQLite file, `.env`, or repository. Prefer an OS keychain/KMS/Vault for single-host; in a hosted deployment, per-tenant KMS with short-lived access.
- Store **passwords/tokens hashed** (Argon2id/bcrypt for user passwords; opaque random tokens hashed at rest), never plaintext. Encrypt message bodies and personal data (emails, names) at the column level if the tenant's threat model requires it; at minimum the whole database + backups must be encrypted.
- **Bind loopback only** for a single-host install (`127.0.0.1`), with Host/Origin checks and a per-tenant bearer token or session. If it becomes a hosted web system, use TLS (HTTPS), secure cookies or short-lived bearer tokens, CSRF protection for session cookies, rate limiting, and per-tenant async context (`Home`/`ContextVar` or equivalent) so no request can read another tenant's rows.
- Every tenant-scoped query must include `tenant_id` (or physically separate per-tenant databases). Tests must attempt cross-tenant access reads/writes and assert 403/empty.
- Audit the security events too: failed logins, token creation/revocation, permission changes, encryption/key events.
- Backups must be encrypted and restorable; a restore must not lose POPIA ledgers (they are part of the backup). A fresh database without history must block POPIA sends until history is imported or the operator explicitly accepts the risk.

## 5. Unsubscribe and never-mail behaviour

- An unsubscribe/opt-out from **any** email sets a permanent `ledger_never_mail` flag for the tenant/sending domain and the address/company mapping. It blocks all campaigns and channels it applies to, including future re-imports, and a later positive reply never overrides it.
- The handler recognises opt-out intent (reply text), but the **send gate** is what enforces the flag at dispatch time.
- On POPIA lists, **any sent mail itself sets a liftable exact-email `ledger_send_hold`** (post-send "never-mail" in the product wording) until a genuine positive reply; it is distinct from permanent `ledger_never_mail`. A late positive reply lifts the hold, records exact-email consent, and allows an operator-approved follow-up within scope. A later opt-out or negative reply records permanent `ledger_never_mail`/declined, which is never overridden.
- Late inbound replies (weeks/months later) still update the state if they are positive; the worker keeps polling the inbox. Never-mail blocks outbound, not inbound reading.
- A "no reply" never needs a timer under the rule "sent = liftable hold until positive reply" — the immediate state already blocks automatic sends.

## 6. How abuse is detected and handled

- Detection signals: complaint reports, opt-out rate, bounce rate, policy-downgrade attempts, list imports of known POPIA-marked addresses into CAN-SPAM, unusual send velocity against tenant limits, failed audit of tenant access.
- The platform can **pause** a campaign, **suspend** a sending worker token, or **terminate** an account; these actions are logged and require an operator role, with a reason recorded. A suspended tenant's queued messages are held, not sent.
- Preserve evidence (audit log, message content, ledger state) before disabling anything, subject to the tenant's data-protection obligations.

## 7. Tracking header instead of `X-Sellbird-*`

- Use a neutral, configurable header prefix, e.g. `X-Message-Tag` / `X-Tenant-Ref` with a per-message UUID. It must not reveal the product name, tenant name, or internal IDs in plain text if the message is forwarded; use an opaque random message reference and keep the mapping in the DB.
- The header is for matching replies/delivery to messages, not for proving compliance. Do not rely on it being preserved (providers may strip headers); fall back to `Message-ID`/`In-Reply-To` and the worker's reply matching.

## 8. Licence path if this becomes commercial

- SellBird (0.4.0+) is **AGPL-3.0-only**; earlier 0.3.x code remains MIT. If you fork/copy substantial SellBird code into a commercial hosted control plane, the AGPL network-use obligation applies: offer the modified source to users of the service. If you want a closed-source commercial product, don't copy AGPL code into it — build the new control plane itself and reuse concepts/patterns only, or get a commercial licence from the rights holder (not offered in the repo at review time). Check what you reuse (the CLA covers contributions to the upstream repo).
- Your own new code can be licensed as you choose; document the separation so the licence boundary is clear.
- Prioritise this before copying any SellBird source into the commercial build; concepts and patterns are not code, but a fork is.

## 9. Suggested next artefacts

1. Data model: `tenants`, `users`, `api_tokens`, `lists`, `contacts`, `popia_marks`, `never_mail`, `messages`, `campaigns`, `events`, `audit_log`, `encryption_keys`.
2. Policy matrix: CAN-SPAM list vs POPIA list — every rule as a test.
3. Worker contract: `GET /outbox/next`, `POST /delivery`, `POST /replies`, idempotency, hold/expire, reply matching.
4. Security test list: cross-tenant access, delete-list-survives-equivalent, encryption-at-rest, key rotation, backup/restore, audit tamper detection.
5. ToS / AUP / operator agreement draft for South African counsel.
