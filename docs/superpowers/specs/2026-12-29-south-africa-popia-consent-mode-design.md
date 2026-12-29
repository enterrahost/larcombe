# South Africa POPIA consent-contact mode

**Status:** Proposed, not implemented
**Date:** 2026-12-29
**Scope:** SellBird (as cloned in `sellbird-deepdive/repo`, commit `b9787e4`)
**Purpose:** A strict, opt-in sending mode for a South African sender that makes at most one non-pitch consent-request approach per legal entity per channel, forever. Normal cold-email mode is unchanged.

## 1. Plain-English outcome

For a South African operator, SellBird offers **one** initial email to a first-time contact. It may say who is writing, why they are reaching out, and what they do — but it is a **request for permission to send more information**, not a sales email. The recipient, not SellBird, decides whether to see more.

Example (subject to legal review; do not treat as legal advice):

```
Subject: Permission to share more information

Hi Thandi,

My name is Alex, from [sender legal entity]. We have a product called [X] that helps [Y]. We would be interested in your thoughts and would like permission to send more information by email.

If you would like more information, please let me know and I will be happy to send you more.

Alex
[sender legal entity]
[sender business address]
```

This is the operator's proposed shape: a hello, a short non-pitch reason for reaching out (what the sender is, what it does and why it is writing), and a clear invitation to reply for more. A single plain sentence about the product or service is fine. Keep it to roughly three short paragraphs or fewer: no feature lists, discounts, offers, case studies, social proof, booking links, or a visible acceptance checkbox. POPIA's Regulator describes the allowed approach as a request for consent to direct marketing; the amended Regulation 6 says no reply/opt-out is not consent. Do not collect consent by silence, a pre-ticked box, or a bounced mail. A later yes must be stored with its evidence before further information or promotional mail is permitted.

## 2. What the law allows — checked sources

- **POPIA s.69(1)**: electronic direct marketing is prohibited unless the recipient consented or is an existing customer to whom s.69(3) applies.
- **s.69(2)**: if consent is required, a responsible party may approach a data subject **once**, only if they have not previously withheld consent, to request consent.
- **s.69(3)**: the existing-customer exception has limits (contact details obtained in sale context; own similar products; clear opportunity to object). This mode deliberately does not opt into that exception.
- **s.69(4)**: each marketing communication must identify the sender and offer a way to stop.
- **Amended Regulation 6 (effective 17 April 2025)**: consent request can be on a Form 4-like form or reasonably accessible written means (including email); opt-out does not constitute s.69(2) consent.

Sources:
- https://www.acts.co.za/protection-of-personal-information/69__direct_marketing_by_means_ (POPIA s.69)
- https://www.acts.co.za/protection-of-personal-information/r1383_6__request_for_data_subj.php (Reg. 6 as amended 2025)
- https://www.golegal.co.za/amendments-popia-regulations/ (plain-language summary of amendments)

**Not legal advice.** The Information Regulator can interpret details differently (e.g. how "once" applies across subsidiaries, people and brands). This design is conservative: one approach per canonical legal entity per recipient company, across channels, and no second approach without a reply.

## 3. Exact policy proposed

A send is allowed only if **all** these are true:

1. POPIA mode is explicitly enabled for the workspace (default off).
2. An **active positive consent** exists for this exact recipient email, supported by stored evidence with a date/time, channel, wording/version, and the name of the consenter. A consent for another email does not count unless the evidence explicitly covers it (e.g. a domain-level consent granted by that same person and deliberately recorded as such; this is an optional, audited flag, not the default).
3. The approved message kind is `consent_request` and passes the **fixed conservative copy policy**: short hello, sender identity, a brief non-pitch statement of why the sender is reaching out (what the product/service is and does), the invitation to reply for more, sign-off. A single plain description or a feedback-style ask is allowed. No links, no pricing, no offer, no meeting/booking CTA, no incentive, no urgency, no feature list, no discount, no case study, no tracking pixel. Keep an unsubscribe/stop line.
4. **No request has ever been sent** by this sending legal entity to this **company entity or the recipient** on **any** electronic channel (not just email), unless the reply history proves the consent-request was not delivered. A failed send does not consume the one-shot; a provider-accepted `sent` does. For a transparent rule, never silently use another email address or channel to evade the limit.
5. No opt-out, objection, suppression, do-not-contact, legal escalation, or previous refused-consent record exists for the recipient/entity. Existing SellBird suppressions and reply handling always win.
6. The content passes the existing deterministic gates (`pre_send_check` plus `autopilot_review`), after the POPIA content policy.
7. This mode never sends a second "request" after a request without a reply; no second touchpoint from a sibling brand/address of the same legal entity; no automated reply to a "no" or silence. **A reply unlocks follow-up**, as long as it is not an opt-out or "no". The handler records that reply as the consent/reply event with evidence.
8. The one-shot claim is recorded **before** the provider call, so a crash cannot allow a second send. **The moment any mail has been sent, the recipient is marked `never_mail` for that sending legal entity** — the default state after sending is "no more mail", full stop. Only a genuine positive reply moves it to `consented`. The marker is independent of lists, campaigns and addresses.
9. The **never-mail record is permanent and global to the sending legal entity**. Deleting the contact from a list, changing its email address, starting a new campaign, importing it again, or sending a Christmas greeting must not bypass it. It lives in a separate durable ledger keyed by the legal entity and recipient identity/company, not in the editable prospect row or any list membership.

**After a positive reply**: only the consent scope (to which goods/services, channel, entity, date, evidence) is stored. The reply moves `never_mail → consented` and unlocks further information and ordinary sequences only for that positive, recorded yes covering those goods/services and channel. **After a no, an auto-reply, or no reply of any length (3 weeks, 6 months, years)**: the contact stays `never_mail` for that sending entity and no promotional email, new sequence, greeting or other automated message is sent. Silence never turns into consent. The contact can only change state if they later write back voluntarily and say they want more; the handler stores that positive response and evidence and the operator decides how to proceed. **SellBird must keep monitoring the inbox for the address even while it is `never_mail`, so a late reply is not missed.**

**After a no or silence**: no second request, no promotional email, no new sequence attempt. Silence does not turn into consent. The contact remains eligible only if they later write back voluntarily and say they want more; the handler stores that positive response and its evidence, and the operator chooses whether to reply.

## 4. What "sending company" means in the implementation

The hard case is that SellBird's existing `persona.company` is only a display string. Two rows can claim different names while sharing a domain, or the same brand can have several legal entities.

- Require a **legal entity id** in config: `legal_name`, `registration_number` (if known), `address`, `sending_domains` list, and an immutable `entity_id` (UUID generated on first enable).
- The one-shot key is `sha256(entity_id + '\0' + normalized_recipient_company_id + '\0' + normalized_email_or_domain)` stored in a global tracker. The tracker is authoritative: it is not joined to any list, campaign or prospect row, so removing the address from outreach lists never removes the block. A human-curated `company_group` may link multiple domains to one entity.
- A parent/subsidiary relationship does not automatically expand the ban without the operator entering a group ID; by default the ban attaches to both the sending entity and the recipient entity. This is intentionally stricter than tracking only email. It means the code cannot claim legally complete coverage; the UI must show which group mapping is active.
- **Domain/email changes**: an old address at the same company under the same sending entity is blocked when it matches the entity or alias set. A new alias not yet recorded in the tracker can only be caught by checking the recipient company entity; warn that cross-address deduplication depends on the mapping. After a no or silence, every mapped address/domain is marked never-mail, so a Christmas greeting or any other campaign using an alias cannot be sent.

## 5. Implementation plan (small, testable increments)

### Task 1 — Config + legal entity identity
- Add `ComplianceConfig.popia` with: `enabled: bool=False`, `legal_name: str=""`, `entity_id: str=""`, `registration_number: str=""`, `address: str=""`, `sending_domains: list[str]`, `preferred_method: str="email"`, `request_wording_version: str`.
- Add a one-time initializer / CLI `sellbird popia init --legal-name ... --sending-domain ...` that writes a stable `entity_id` and refuses to quietly create a second entity with the same domain unless explicitly confirmed.
- Tests: mode off by default; missing legal name/address blocks enabling the mode; duplicate domain with a new entity id requires confirmation.

### Task 2 — Durable one-shot tracker
- New tables: `popia_request_ledger(id, sender_entity_id, recipient_company_key, channel, recipient_email, sent_at, outbox_id, status, provider_message_id, copy_version)`, unique index on `(sender_entity_id, recipient_company_key, channel)`; `popia_entity_aliases(entity_id, email, domain)`.
- **Atomic claim before send**: `BEGIN IMMEDIATE`; insert a row with state `claimed`; the unique key is the enforcement. On success set state `sent` and timestamp. On deterministic pre-send/provider refusal delete or mark `not_sent`, so a refusal does not consume the allowance; on ambiguous "may have sent" keep it consumed and show an operator review task. Do not retry ambiguous sends automatically.
- Tests: second claim fails under concurrency; two different emails in the same legal entity fail; a new install using the same DB refuses; a new local DB starts with no history and requires an explicit `popia import-history` or a manual ledger entry before sending. The UI/CLI must clearly warn that a fresh database cannot remember historic sends.

### Task 3 — Content policy classifier (not an LLM judgment)
- New `sellbird/popia.py`: `classify_consent_request(subject, body, config) -> {ok, reasons}`.
- Conservative checks: maximum length, no URLs, no price/offer/CTAs such as "book a call", "book a meeting", "free trial", "discount", "buy", "demo", no product feature list, no urgency/benefit claims, exactly one invitation to request more info, sender legal name and address present, opt-out line present and no false "I will send you more" promise. A brief non-pitch sentence saying what the sender does and why they are writing is allowed.
- These are guardrails, not a compliant-copy generator. A human must supply/approve the text and get legal review.
- Tests: positive example, price/offer/link/urgency rejection, missing identity/footer/opt-out rejection, no second sentence that is a sales claim.

### Task 4 — Send gate + state
- In `sender.py` before claiming/sending, for POPIA mode: only `consent_request` can go until a positive recorded email consent exists; all other sequences require a matching positive consent record. Follow-ups are disabled in POPIA mode. Replies: allowed only if they answer a genuine inbound message and keep the generated content within consent scope; no automated replies to silence or a no.
- Add an atomic claim in `state.py` before the provider call, after all existing checks. On success write `sent`; on failure roll the claim back if the provider clearly refused before acceptance, otherwise mark possibly sent and require operator review.
- Suppressions: propagate every opt-out and every refusal to all addresses/domains mapped to the same legal entity.
- Tests: end-to-end with fake provider asserts exactly one provider call and durable row; crash/timeout leaves a "verify delivery" state and no automatic resend; opt-out and existing suppress list blocks.

### Task 5 — Generator + prompts + UI
- Add an optional `writer.sequence_length` / mode switch under `popia.enabled`. For consent requests, skip Scout fit scoring and skip promotional generator; use a neutral template or an operator-provided approved copy with variables `{{first_name}}`, `{{company}}`, `{{legal_name}}`, `{{what_consent_is_for}}`. The writer must never make a sales claim here.
- UI: Outbound card shows "POPIA consent request — one allowed"; a disclosure shows the last request date, content version, entity, evidence, reply status, and **never-mail** status. A "Send request" button remains human-only; autopilot must never send a consent request without explicit configuration (default: manual approve). The never-mail marker opens from the permanent POPIA ledger, not the prospect row.
- Tests: exact copy invariant; autopilot cannot auto-send first consent requests; template variables are rendered and no sales words slip in.

### Task 6 — Evidence and monitoring
- Save screenshot/HTML/plain text of the exact message, recipient, sending identity, timestamp, provider message ID, delivery status, and any reply phrase as evidence. Never delete the evidence before the applicable retention period.
- CLI: `sellbird popia status` shows legal entity, attempts consumed, consent records, outstanding requests, warnings; `sellbird popia import-history --file` for pre-existing sends (e.g. fewer than 30 days old) with warnings; `sellbird popia never-mail list` shows entries for the sending legal entity.
- Tests: evidence recorded atomically; export includes only allowed fields; no secret tokens in logs.

## 6. Explicit non-goals and warnings

- This plan does **not** legalise cold email. It gives the software a conservative POPIA mode. The operator remains responsible for truthfulness, data minimisation, privacy notice, data subject rights, retention, cross-border transfer, and accuracy.
- The first email can describe what the sender does and why they are reaching out, but it cannot be a sales pitch. If a reply arrives and is a genuine "yes, tell me more", the follow-up is an ordinary, scope-limited reply; no automatic second follow-up after a "no" or a buried request.
- **Never-mail** after a request means literally no further message from that sending legal entity, including holiday greetings.
- "Once" in s.69(2) is per responsible party/data subject. The code approximates a legal person with an entity id + domain mapping. Do not advertise it as a legal guarantee.
- A fresh data directory or a lost DB cannot remember previous sends; the one-shot rule depends on preserving or importing that state. Back up `sellbird.db` before upgrades.
- A provider send that times out is treated as **possibly delivered and consumed**; this can forgo a legitimate retry, which is the safe direction.
- The user's exact 3-line format (hello + short info + invite to ask for more) is a starting point, not a safe harbour. Check the wording with a South African privacy lawyer; do not include product sales claims inside the request.

## 7. Open decisions for the operator

1. What is the sending legal entity's registered name/registration and which domains belong to it?
2. What recipient-company grouping should be treated as one company (e.g. domain aliases, trading names)?
3. Is a reply "yes" stored automatically from the handler? What exact evidence is required (full message text, date, saved copy)?
4. Should a "yes" allow one ordinary sequence and a follow-up, or a single further information email? This is a product choice; the law requires scope and consent.
5. Existing addresses already emailed before installing this feature: import history or exclude them from POPIA sends?
