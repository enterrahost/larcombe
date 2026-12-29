# Outreach Control Plane — Build Plan / Project Definition

**Status:** Concept and delivery plan; no production code written yet
**Date:** 2026-12-29
**Working name:** "Larcombe" (see §11; rename freely — avoid SellBird's product name and `X-Sellbird-*` headers)
**Origin:** SellBird deep-dive and subsequent design decisions. This is a **new build using SellBird as a reference**, not a fork of its AGPL code. Supporting docs in the planning package: `popia-tenant-control-plane.md`, `popia-reply-lifecycle.md`, `superpowers/specs/2026-12-29-compliance-module-contract.md`, `superpowers/specs/2026-12-29-south-africa-popia-consent-mode-design.md`.

---

## 1. What we are building

A **multi-tenant, web-based outreach control plane**: lists, contacts, messages, campaigns, consent, compliance rules, pacing, and audit. It does **not** send mail and does **not** hold the tenants' SMTP/IMAP/LLM credentials. Each tenant runs a small local **Sender App** on their own server that pulls work from us over outbound HTTPS, sends through their own provider, and reports delivery and replies back.

### Hard boundaries (decided)

| Concern | Decision |
|---|---|
| Sending | Tenant's Sender App sends from the tenant's SMTP / Mailgun / Cloudflare / Postmark / etc. Control plane never connects to a mail provider. |
| Receiving mail | Tenant's Sender App polls the tenant's own inbox (IMAP or provider API) and reports replies to the control plane by outbound HTTPS. No inbound server on the tenant side, no inbound email at our side. |
| LLM | Tenant's own LLM key, used in the Sender App (or the Sender App calls the LLM API; the control plane can also call an LLM on the tenant's key if the tenant chooses). Start without generation. |
| LLM credentials | Never stored in the control plane in default mode. |
| Pacing | Per-tenant hourly rate (20 / 50 / 100 mail/hour defaults) and a daily cap; one message at a time ("trickle"). Exact spacing is delivered by `next_available_at`; the Sender App honours it too. |
| Reputation, warm-up | Not our problem — the tenant's provider/domain. |
| DKIM / DMARC / SPF | Read-only diagnostic helper in the control plane (public DNS lookups); optional tenant policy to hold if not configured; never a blocker for our own sending because we don't send. |
| Tenants | Each tenant = a sending legal entity with its own users, lists, data, policy, sender identity and ledgers. A contact's compliance state is per tenant / sending domain. |
| Data isolation | Tenant ID on every row; **one Postgres schema/db per tenant** recommended; cross-tenant tests required. |
| First phase | Internal use: portal reachable from 1–2 dedicated IPs only (firewall + nginx allowlist). Auth still required (passkey + TOTP), not just IP allow. Public surface: unsubscribe path only. |
| Compliance model | **Modular compliance rule sets.** Core has no country law in it; CAN-SPAM and POPIA are modules; any country module can be added without changing core. |

---

## 2. Architecture

```
┌───────────────────────────────────────────────────────────────────────┐
│  CONTROL PLANE (web: FastAPI + PostgreSQL + web UI, our UI)             │
│                                                                        │
│  Core  ── tenants/users/auth · lists/contacts · messages/campaigns     │
│       ├─ dispatcher (pacing, claim, idempotency, delivery/reply inbox) │
│       ├─ consent + never-mail + popia-mark ledgers                     │
│       ├─ audit log (append-only, survives deletes)                    │
│       ├─ compliance engine (calls the selected module)                 │
│       └─ DNS diagnostic helper                                         │
│                                                                        │
│  Compliance modules (separate packages):                               │
│    ├─ compliance-can-spam        (default US)                          │
│    ├─ compliance-popia           (ZA)                                  │
│    ├─ compliance-<country>       (community / third-party)             │
│    └─ module contract + capability list                                │
│                                                                        │
│  Public route: unauthenticated /u/<token> (unsubscribe) only           │
└───────────────────────────────────────────────────────────────────────┘
             ▲  outbound HTTPS from tenant (pull / report)
             │
┌────────────┴──────────────────────────────────────────────────────────┐
│  TENANT SENDER APP (small, installable on their server/VM/webhost)     │
│   config: control-plane URL, tenant token, provider, provider creds,   │
│           IMAP creds, LLM key (all local only)                         │
│   loop: GET /api/v1/outbox/next → send (their provider)                │
│         POST /api/v1/delivery                                          │
│         poll their inbox → POST /api/v1/replies                         │
│   also: reply-matching, local queue, `doctor` command                  │
└───────────────────────────────────────────────────────────────────────┘
                             │
                   their SMTP / Mailgun / Cloudflare / ...
```

**Later:** an MCP server that lets a coding agent help a tenant set up their identity, add lists, draft campaigns, check compliance state — using the same control-plane API with a scoped token. Not in phase 1.

---

## 3. Compliance modules — the central design

### Why modules

Email law differs by country and changes. The core must not hard-code any country. CAN-SPAM and POPIA already differ sharply, and there will be more such rule sets in the wider ecosystem. A module declares **what kind of behaviour it needs from the core**, and the core runs that. A user can write a new compliance module and ship it (GitHub / PyPI / our marketplace), and the system supports it with no core changes.

### Viable? Yes — with a versioned, capability-based contract.

Use **Python entry points** (`importlib.metadata` group, e.g. `outreach.compliance`) so modules are discovered and installed as ordinary packages, plus a **manifest/version/signature** for trust. Two shapes:

- **In-tree / vendored module** (first-party, reviewed): `compliance-can-spam`, `compliance-popia`.
- **Third-party module**: separate package declaring the same entry point; the control plane lists it with its declared capabilities and a "reviewed / community" badge. Install only from an allowlist of sources the operator trusts (this is code, not data — it must be vetted like a dependency).

### The contract (sketch — full spec: `docs/superpowers/specs/2026-12-29-compliance-module-contract.md`)

```python
# compliance contract (core defines; modules implement)
class ComplianceModule(Protocol):
    id: str                      # "can-spam", "popia"
    version: str
    jurisdictions: list[str]     # declared, e.g. ["US"], ["ZA"]
    capabilities: set[str]       # required from core, e.g. {"ledger.one_shot", "content.guard", "reply.intent"}
    sources: list[Source]        # citations the module relies on (shown in UI)
    strictness: int = 0          # downgrade protection: CAN-SPAM 10, POPIA 50
    sticky_mark: str | None = None  # mark applied when a contact joins a list using this policy

    def policy_schema(self) -> dict: ...          # config this policy accepts (e.g. opt_out_line, never_mail rules)
    def assess(self, ctx: SendContext) -> Decision: ...  # can this message go to this recipient now?
    def on_event(self, ctx: EventContext) -> list[Effect]: ... # on sent/delivered/replied/optout -> state changes
    def content_guard(self, msg: Draft, ctx: SendContext) -> GuardResult: ...  # e.g. "no sales pitch"
    def required_headers(self, msg: Draft) -> dict: ...
    def explain(self, reason_code: str) -> str: ...  # human explanation & citation for UI
```

**Core services the module can request through capabilities** (abstract, not raw DB):
`ledger.one_shot` (atomic claim, per tenant/entity), `ledger.never_mail`, `ledger.consent`, `content.guard`, `reply.intent`, `pacing`, `audit.append`. The module never touches the database directly; the core owns persistence, transactions, tenancy and audit. That keeps third-party modules from corrupting ledgers and lets the core validate.

**Key design rules**

1. **Core knows no country.** A `CompliancePolicy` row references a module id + version + config; the engine calls the module for every send decision, every reply event and every content guard.
2. **The core owns the generic data**: recipients, messages, events, consent, never-mail, audit. Modules add behaviour and policy config, not tables they manage themselves (unless they declare a `storage` capability; avoid early).
3. **Sticky and permanent state is core-owned.** A module can declare "this list/recipient classification is permanent and cannot be downgraded" via a required capability (`ledger.sticky_marking`); core enforces the storage rule, module describes the rule. Deleting lists never touches ledgers.
4. **Modules are code, so trust matters.** Install from a versioned allowlist; show the module's declared `sources` and version in the UI and audit; a tenant can only enable modules the operator installed; a module cannot silently update its rules (pin version, upgrade = explicit, audited action).
5. **Capability negotiation.** A module requiring a capability the core version doesn't offer refuses to load — no silent downgrade. A core change adds a new capability rather than breaking modules.
6. **Read-only diagnostics** (SPF/DKIM/DMARC) live in core as a helper modules can call; they are not a compliance decision.
7. **"Guide, don't auto-classify."** The UI recommends POPIA for ZA recipients and CAN-SPAM (default) for US, but the tenant picks the policy; the core never infers a jurisdiction from a domain.

### Reference modules

- **`compliance-can-spam`** (US, default): opt-out line + postal address enforced, unlimited sequence until reply/opt-out, standard suppressions.
- **`compliance-popia`** (ZA): one non-pitch consent request per sending entity/company/channel forever; sent ⇒ `never_mail` until positive reply; reply unlocks scope-limited follow-up; positive reply/unsubscribe update state; permanent & sticky marking; per-entity ledger; specific content guard; late-reply state transitions.
- **Other countries:** the ecosystem (e.g. `mailregime` — 67 countries, MIT, but TypeScript and *informational only*) and comparison tables show the variety (GDPR/ePrivacy opt-in, CASL, etc.). We do not ship those yet; we ship the contract so contributors can build them.
- **Every rule cites its source.** Each module declares a `SOURCES` list with official legislation/regulator links, provision, version/date and `accessed_at`; every reason code resolves to an explanation plus source ids, shown in the UI and audit. The verified reference list (POPIA s.69, Regulation 6, Form 4, Guidance Note; CAN-SPAM 15 U.S.C. § 7704, 16 CFR Part 316, FTC guide; plus starter links for other countries) is `docs/compliance-sources.md`.

### Why a hook/API system rather than a JSON rule DSL?

A JSON/YAML DSL is easier to sandbox and contribute, but POPIA's "sent ⇒ never-mail until positive reply" and per-entity sticky marking are stateful; CAN-SPAM is content/footer-driven. A **code module behind a narrow contract** (with core-owned state) fits both. If a DSL is later desired, a simple module can be built on top; don't start there.

---

## 4. Core components (what to build)

1. **Tenancy & auth** — tenants, users, memberships, roles; passkey (WebAuthn) primary, TOTP fallback, recovery codes; short-lived sessions + rotating refresh; step-up auth for sensitive actions; per-tenant machine tokens for Sender Apps (scope-limited, hashed at rest, revocable) **and** a required per-tenant IP allowlist of Sender App egress addresses; IP allowlist on portal plus firewall; audit every auth event and action. No SellBird token model reuse.
2. **Lists & contacts** — import (CSV), dedupe, normalisation (lowercase email, domain), tags; a contact belongs to a tenant; list membership separate from the permanent ledgers.
3. **Messages & campaigns** — templates with variables, per-prospect rendering, approval flow (manual default); a **Dispatcher** claims due messages atomically; idempotency keys; message states `draft → approved → dispatched → sent/failed` with "possibly sent" ambiguity state that requires review and is never auto-retried.
4. **Send/receive event API** — `GET /api/v1/outbox/next` (leases one message, returns `next_available_at`), `POST /api/v1/delivery`, `POST /api/v1/replies`. Reply matching via opaque per-message header + `Message-ID`/`In-Reply-To` fallback. Idempotent.
5. **Consent / never-mail / sticky POPIA mark ledgers** — durable, independent of lists; keyed by `(tenant, sending_domain/entity, recipient company/email)`.
6. **Compliance engine** — loads modules, resolves the policy for a message/list/contact, calls `assess`, `content_guard`, `on_event`; explains decisions in UI; records decisions in audit.
7. **Audit log** — append-only; no update/delete endpoint; includes before/after, actor, reason, request id; periodic hash chain / signed checkpoint; survives all deletions; export for tenant.
8. **DNS diagnostic helper** — SPF/DKIM/DMARC read-only checks from provider selector config; warnings in UI; optional tenant "hold until configured".
9. **Unsubscribe** — both reply-based and link-based opt-out, chosen by the list's compliance module (§12.5). Link: public `/u/<token>` capability route; confirm-then-POST (not on GET); idempotent; sets never-mail/suppression; rate-limited; themed default page or self-hosted page via the Sender App later. No other app surface exposed publicly.
10. **Web UI** — lists, contacts, campaigns, messages, policies, ledgers, audit, diagnostics, team/roles.
11. **Tenant Sender App** — small installable package (Python first), config file, `doctor` (DNS, connectivity, token), loop as above; local-only SMTP/IMAP credentials; reply polling for IMAP or provider API; no inbound listener. No LLM in phase 1 (templates only); optional tenant-key LLM later.

**Not core:** sending, receiving mail at our side, provider reputation/warm-up, LLM calls (tenant-side), hosted mailboxes.

---

## 5. Security & operations (phased)

**Phase 1 — internal, IP-restricted, built correctly**
- Portal on an existing nginx host with its own vhost; firewall + nginx `allow` for 1–2 IPs.
- Auth: passkey + TOTP + sessions + step-up (not IP alone).
- Tenant-scoped queries / schema-per-tenant; cross-tenant tests.
- Separate OS user for the service; systemd hardening; own logs; Postgres on a second host or loopback; TLS.
- Full-disk/volume encryption if available; encrypted backups (client-side) with tested restore.
- Application-side envelope encryption for contact/message fields + blind index (HMAC) for email lookups; master key outside DB/backups.
- Public unsubscribe route isolated; reverse proxy allows only that path.
- Append-only audit and ledgers backed up with everything else.

**Phase 2 — commercial/public**
- Managed Postgres with at-rest encryption, KMS/Vault for per-tenant keys, key rotation.
- WAF / rate-limit / load balancing; monitoring and alerting; abuse detection & ops runbooks.
- Formal ToS, AUP, operator agreement, breach process, DPIA, legal review (SA counsel).
- Package/commercial licence decision (see §7).

---

## 6. Roadmap & milestones

**Detailed gated build sequence (blocking checkpoints G0–G8): `docs/IMPLEMENTATION-PLAN.md`; progress tracker: `docs/checkpoints-log.md`; coding and commit conventions: `docs/CODING-CONVENTIONS.md`.** Each gate must be tested and logged before the next stage starts.

| Phase | Deliverable | Notes |
|---|---|---|
| **M0 — foundation (1–2 wk)** | Repo, data model, tenant/user/auth (passkey+TOTP), tenant scoping, audit skeleton, portal IP-restricted on existing host | No compliance logic yet |
| **M1 — core workflow (2–3 wk)** | Lists/contacts, messages/campaigns, approval, dispatcher, Sender App `next`/`delivery`, pacing 20/50/100/h, idempotency | CAN-SPAM list can send via tenant app |
| **M2 — compliance modules (2–3 wk)** | Contract + engine + capability checks; `compliance-can-spam`; `compliance-popia` (one-shot, sticky, never-mail, replies); content guard; UI explanations | The stated rules from the POPIA notes |
| **M3 — replies & operations (1–2 wk)** | Sender App reply polling (IMAP+one API), `/replies`, intent states, late-reply transitions; audit chain; DNS diagnostics; unsubscribe `/u/` | |
| **M4 — hardening (1–2 wk)** | Envelope encryption, blind indexes, encrypted backups + restore test, systemd/nginx hardening, rate limits, security tests | Internal-ready |
| **M5 — optional commercial (large)** | Hosted/public mode, KMS, billing/identity (if multi-tenant external), legal docs, MCP server for tenant setup | Only if releasing |
| **Community** | Module author guide + example module + template repo; accepted module list | GitHub/PyPI distribution |

A small team could reach **M0–M2 in roughly 6–8 weeks**, M3–M4 a few more. Estimates are indicative and depend on how much of M1/M2 is built directly. **The detailed plan's gates G0–G8 implement M0–M4; M5 (commercial/public) is post-release work.**

---

## 7. Service boundaries and pricing

- Tenant owns provider credentials; we don't bill for mail. Tenant can bring any provider the Sender App supports.
- Our cost = hosting + DB + storage. Internal: existing hosts, ~$0 incremental.
- Email API vs SMTP: same Sender App contract; the app adapts to provider (SMTP auth, Mailgun, Cloudflare API, etc.). Default strongly prefers **tenant-pull** (we never hold the key). "Hold the key" is a possible future opt-in, not now.
- A neutral per-message header (not `X-Sellbird-*`) with an opaque UUID, mapped in DB; never relied on alone.
- Tracking/analytics: delivery and reply events returned by Sender App; no open/click pixels by default.

---

## 8. Licensing & code origin

- SellBird ≥0.4 is **AGPL-3.0-only** (0.3.x MIT). **Do not copy AGPL code** into this project unless you accept AGPL for the whole control plane (network-use source obligation). Use SellBird as a design reference only: data-model ideas, patterns, the compliance/guardrail lessons, the POPIA rule design. Reimplement.
- Any patterns borrowed that are generic (event-sourced observations, gate-before-send) are ideas, not copied code.
- The new project's licence is **Apache-2.0** for the core and first-party modules (§12.1); keep the module API explicitly open; contributions of modules need a CLA or DCO. Third-party module authors keep copyright of their module.
- `mailregime` is MIT but explicitly informational-only; do not treat its data as legal advice. We can cite it as a reference for module authors but should validate our two modules ourselves.

---

## 9. Decisions log (as agreed in conversation)

1. New own build, SellBird as basis/reference, not a fork.
2. Multi-tenant; tenant = sending legal entity; own keys/providers; control plane never sends.
3. Tenant Sender App pulls over outbound HTTPS; no inbound server at tenant; no provider credentials with us (default).
4. Compliance is modular; CAN-SPAM default, POPIA as strict opt-in mode; modules discovered via entry points and a capability contract.
5. POPIA: first mail is a consent request that may give a short non-pitch reason for reaching out; sent ⇒ `never_mail` until positive reply; reply unlocks scope-limited follow-up; no reply / negative / OOO = never mail; permanent per sending entity, sticky; audit and ledgers survive list deletion; late positive replies update state; row marking keyed by tenant/sending domain; opt-out always never-mail; IP + auth (passkey/TOTP); encrypted storage and backups; full audit log; pause/suspend/terminate on abuse.
6. Auth: real accounts, passkey + TOTP (OTP), step-up for sensitive actions.
7. Hosts: existing nginx hosts; dedicated vhost + firewall + systemd + separate user; encryption now, KMS later.
8. Pacing: 20/50/100 per hour natural limits, trickled.
9. Liability: clear ToS/AUP, suspension rights, do not claim compliance is guaranteed; legal review before commercial release.
10. MCP server is a later enhancement, not phase 1.

---

## 10. Decisions confirmed (was open questions)

1. **Stack: Python** (§11.1).
2. **Name: Larcombe** — pending your trademark/domain check (§11.2).
3. **Licence: Apache-2.0** for the core and first-party modules (§12).
4. **Sender App exposure: IP whitelist required, plus per-tenant bearer token** — not token alone (§12.2).
5. **LLM: templates first**; no generation in the control plane in phase 1; optional LLM in the Sender App later (§12.3).
6. **Providers: SMTP+IMAP first, then Mailgun, then Cloudflare** — Cloudflare is SMTP on 465 implicit TLS only (§12.4).
7. **Unsubscribe: both link and reply-based opt-out**, driven by the list's compliance module; default hosted page + customer-themed page option (§12.5).

---

## 11. Stack and naming (decided)

### 11.1 Language: Python 3.12+

**One language across the control plane and the Sender App.** Python wins for this build:

- **Fastest to ship** a multi-tenant web control plane with auth, background dispatch and an eventful API: FastAPI + PostgreSQL + SQLAlchemy/psycopg is a well-trodden path, and the compliance module contract already assumes Python entry points.
- **Security libraries are mature**: WebAuthn (`webauthn`/`py_webauthn`), TOTP (`pyotp`), argon2 (`argon2-cffi`), cryptography (Fernet/AES-GCM envelope encryption), DNS (`dnspython`), IMAP (`imaplib`/`imap-tools`), SMTP/mail APIs (`httpx`, `aiosmtplib`).
- **The Sender App is trivial to distribute** as a `pip install` or a single zip; it may run on the same kind of hosts as the control plane (Linux VM/web server) which is also what SellBird used.
- **Contributor pool** for compliance modules is largest in Python (the ecosystem of country rule modules is smaller, but module authors can be anyone).
- **We are not copying SellBird**, so the AGPL/python code does not constrain licensing, but the team's knowledge of the problem carries over.

What not to choose: **Rust** (safe and fast but 2–3× the time to build a CRUD/POST web control plane, smaller pool for fast delivery; nothing in this workload needs it); **PHP** (possible, but auth/passkey/typed module ecosystem is weaker and the compliance-contract wording fits Python entry points better); **JS/TS** (a fine alternative if Cloudflare Workers is the target, but then the desktop Sender App is Node and the auth/crypto ecosystem is more fragmented).

**Front end:** server-rendered or a thin HTML/JS layer (like SellBird's plain FastAPI + static files) to start — no SPA/framework needed for internal use. Add a JS front end later if the UI grows.

**Suggested layout:** monorepo with `core/` (FastAPI app), `modules/compliance-can-spam/`, `modules/compliance-popia/`, `sender-app/`, `contracts/` (shared Pydantic/DTO schemas), `docs/`. The Pydantic models in `contracts/` become the module contract's context types.

### 11.2 Name: **Larcombe**

- "Larcombe" is a real-but-obscure place-name, so it's memorable, short-ish, pronounceable and unlikely to collide with existing software.
- It says nothing about email/cold outreach (good for a commercial tool; you avoid a "spammy" name and the SellBird mark).
- `larcombe` as package name, `larcombe.example` as a working domain suggestion (replace when you register).
- **Do not reuse SellBird's name, logo or `X-Sellbird-*` header.** Per-message header becomes `X-Larcombe-Ref` or just `X-Msg-Ref` with an opaque UUID; the header name is configurable.
- **Before you commit to the name, do a quick trademark and domain check** — I haven't verified availability for `.com`/`.ai` or any trademark register.

**Alternatives if you don't like it:** *Bramble* (warm, brandable, likely taken), *Coldharbour* (nice, likely taken), *Larch* (short, likely taken in software), *Tenderline* (taken), *Sendring* (made up, likely free — but reads too much like "sending"). None beats *Larcombe* on availability plus tone in my judgement; a quick search will tell.

If you prefer something grounded, a neutral descriptive codename like **"Relay"** / **"Postline"** works internally but will collide on public release and is harder to trademark. My recommendation: **Larcombe**.

---

## 12a. Attribution to SellBird

**Mention it — as a design reference, not as a code dependency.**

- In the README add a short "Prior art" / "Acknowledgements" section: "The design of this project was informed by [SellBird](https://github.com/ethanplusai/sellbird), an open-source outreach platform (AGPL-3.0). We reimplemented our own control plane using it as a reference for the problems it solves — the send gate, consent/ledger model and compliance thinking — and have not copied its code." A link to the repo, not its current name in your product.
- Do **not** put "Built on SellBird" or "Powered by SellBird". That implies code reuse/endorsement and invites licence questions you don't want. "Inspired by" / "design reference" is accurate and honest.
- Keep the AGPL boundary visible in the repo: a `THIRD-PARTY-NOTICES` (with Apache-2.0 for your own code and noting SellBird is not included) and a sentence that no SellBird code is vendored. If any *dependency* is shared (e.g. a library SellBird also uses), that's the library's licence, not SellBird's.
- If you ever copy a meaningful chunk of SellBird code (even a file), the AGPL obligation attaches to that chunk and to the distributed work as a whole per AGPL §13 for network use. Avoid it; if you must, document it and get advice. Patterns/ideas are not protected by copyright — implementation is — so reimplementing from an understanding is the clean path. Reviewers may look at variable/function names and structure; name and structure your own code independently.
- Don't reuse SellBird's name, logo, README text (its documentation is also copyrighted), or its prompts/skills text verbatim. If a prompt/rule is useful, rewrite it in your own words and cite the concept only.
- Optional: a short note in your own docs that the POPIA/one-shot rules were developed after reviewing SellBird's compliance model (as in these design notes). That is fair, honest and shows the prior art without implying a licence relationship.

## 12. Confirmed decisions (2026-12-29)

### 12.1 Licence: Apache-2.0 (core + first-party modules)

Use **Apache License 2.0** for the core and the two first-party compliance modules (each package gets its own LICENSE file; the module contract package is Apache-2.0 too so third-party modules can link without friction).

Why Apache-2.0 over MIT:
- Both are permissive and commercial-friendly; neither forces you to publish modifications.
- Apache adds an **explicit patent grant** and patent-retaliation clause, and has a clear contribution clause (§5) — useful for a product that may get external modules and contributors.
- Slightly more boilerplate (NOTICE file, mark modified files): fine for a repo with a few packages.

Third-party modules keep their own licence; the contract package states that linking is permitted for any licence. Do **not** copy AGPL/anything else into the core without a licence check (SBOM + CI licence scan — see `pip-licenses`). Add a `NOTICE` file when you publish. AGPL for the core is not recommended: it would stop people from embedding it in their own closed products and would restrict the community. Keep the AGPL option in mind only if you later want to force hosted forks to publish their source.

### 12.2 Sender App access: IP whitelist **and** token

**Every Sender App connection is authenticated with a per-tenant token (bearer, revocable, scoped to the worker routes) AND the operator must configure an IP allowlist for that tenant's Sender App.** Two independent factors:
- Token — proves which tenant/worker; hashed at rest; rotatable; audited; scope: `outbox:read`, `delivery:write`, `replies:write` only.
- Source IP — tenant-managed allowlist of the egress IP(s) of the host running the Sender App. Optional **but recommended** hardening; the tenant admin UI shows current egress IP and a "check" button (`/api/v1/whoami` with CIDR check). If the token leaks, an attacker from another IP still can't use it.
- A tenant may set `worker.require_ip_allowlist` (recommended true; can be forced by the operator for internal/commercial). **Do not make the token the only control.**
- Cloudflare/behind-proxy: only trust `X-Forwarded-For` from your reverse proxy; rate-limit per token and per IP; log rejected attempts.
- Same posture for the web portal: IP allowlist (1–2 dedicated IPs internal) *plus* passkey/TOTP auth.
- If the Sender App is on a host with a dynamic IP, allow CIDR or the hosting provider's range; document how to find the egress IP. If the tenant runs it inside your network, the allowlist is your own address.

### 12.3 LLM: templates first

Phase 1 has **no LLM in the control plane** and none in the Sender App. Messages come from templates with variables (first name, company, sender details, consent-request wording), rendered per recipient by the control plane and approved by the tenant. This keeps cost at zero and avoids prompt-injection surfaces.
Later, optional: a per-tenant **LLM provider configuration** used by the Sender App (tenant-owned key, local) to personalise copy; the control plane never stores the key. A compliance module's `content_guard` still checks the output before send, so generated copy cannot bypass the rules (e.g. POPIA no-sales-pitch).
An MCP server later can help tenants draft templates/campaigns, but it produces text for human approval, not auto-sends.

### 12.4 Providers: SMTP+IMAP first; Cloudflare specifics

- **First adapter: generic SMTP submission + generic IMAP.** This covers any mail host the tenant has (Fastmail, Google, Microsoft, own Postfix, etc.) and is the least vendor-specific.
- **Second: Mailgun** (HTTPS API). **Third: Cloudflare Email Service** (SMTP, or REST API).
- **Cloudflare Email Service SMTP** (checked 2026-12-29): host `smtp.mx.cloudflare.net`, **port 465 with implicit TLS only**; port 587/STARTTLS and port 25 relay are **not** supported; AUTH PLAIN or LOGIN; username is the literal `api_token`, password is a Cloudflare API token with *Email Sending: Edit*; sending domain must be onboarded; account-wide quotas apply. So the Sender App's SMTP adapter needs an explicit "implicit TLS / SMTPS" mode alongside STARTTLS, selected per provider config. Cloudflare's SMTP beta had destination-address limits on the Workers Free plan — check current tier before recommending.
- Sender App config has a provider block: `{type: "smtp", host, port, security: "implicit_tls"|"starttls"|"none", auth: {username, password_env}, ...}`; secrets come from the tenant's local env/file, never sent to the control plane.

### 12.5 Unsubscribe: both paths, driven by compliance policy

- **Reply-based opt-out** (always available): the module's opt-out intent checks parse the reply ("stop", "no thanks", "unsubscribe", etc.) and set the never-mail flag. This is SellBird's default style and has zero public surface.
- **Link-based opt-out** (optional per policy/module): adds a footer link to the tenant's unsubscribe page. For CAN-SPAM this is standard and recommended; for POPIA the consent-request footer still needs the stop mechanism but must remain non-sales. The **compliance module decides whether a link is required/allowed and what the footer says**; the core just supplies the tokenised URL.
- Token format: random capability token, scoped to (tenant, recipient, policy) and one-purpose; **GET shows a confirmation page, POST applies** the opt-out (so mail scanners don't auto-unsubscribe). Idempotent; rate-limited; logged; sets permanent never-mail; optional reason capture.
- **Page options (built into the Sender App later, not used initially):**
  1. Default page served by the control plane at our public host (`/u/<token>`), themed neutrally with the tenant's display name/sender identity.
  2. Tenant-themed page: either a customised version of the default controlled by tenant settings (logo, colours), or a self-hosted page on the tenant's domain (e.g. `https://theirdomain.com/unsub`) served by the **Sender App**, which validates the token with our API and posts the opt-out. Self-hosted means the tenant's domain must have the Sender App's web listener reachable — that reintroduces an inbound endpoint on the tenant side, so it's opt-in and a later milestone (same for hosted forms). Our default public `/u/` is the simple first cut.
- If a tenant self-hosts the page, the Sender App still reports the opt-out to the core, which is the system of record for suppression; the token remains ours (signed) so the tenant can't forge unsubscribes for another tenant.
- The footer link alone never replaces the core's never-mail ledger; the link is just a UI for the recipient.

### 12.6 Remaining to look at before/while building

- Your name/trademark check for "Larcombe".
- Whether to force `worker.require_ip_allowlist` globally (recommend: default on; operator can require).
- Which cloud/host the Sender App's first release targets (Linux Python package is the assumption).
