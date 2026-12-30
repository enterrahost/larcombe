# Compliance sources — laws, regulations and regulator guidance

**Checked:** 2026-12-29
**Purpose:** the authoritative references each compliance module must cite. Every module rule must trace to one of these (or to a more recent official source it declares, with a date). This is a reference list, **not legal advice**.
**Used by:** `compliance-can-spam`, `compliance-popia`; also `docs/superpowers/specs/2026-12-29-compliance-module-contract.md` (§4.1 Sources & citations).

> Note on link checks: some government sites block automated clients (FTC, Canada Justice, ICO). Those are marked "browser check required". The module's `sources` list carries `accessed_at` and is shown in the UI; a maintainer re-checks the links on each module release.

---

## 1. South Africa — POPIA (module `compliance-popia`)

| Source id | What | Official link | Used for |
|---|---|---|---|
| `ZA-POPIA-ACT` | Protection of Personal Information Act 4 of 2013 (full Act) | https://www.gov.za/documents/protection-personal-information-act · PDF: https://justice.gov.za/legislation/acts/2013-004.pdf | Primary statute |
| `ZA-POPIA-S69` | POPIA s.69 — direct marketing by unsolicited electronic communications (s.69(1)–(4)): prohibition unless consent / customer; **one approach** to request consent; customer conditions; sender identity + stop mechanism | Act PDF above, Chapter 8, s.69 (also https://www.acts.co.za/protection-of-personal-information/69__direct_marketing_by_means_) | The one-shot consent-request rule; opt-out; identity |
| `ZA-POPIA-REG6` | Regulations relating to POPIA (as amended): **Regulation 6** — request for consent to process personal information for direct marketing via unsolicited electronic communication (email allowed; opt-out is not consent) | https://inforegulator.org.za/wp-content/uploads/2025/04/POPIA-2021-Regulations-FINAL-21-Jan-2025.pdf | Consent-request wording/mechanism; opt-out ≠ consent |
| `ZA-POPIA-REG6-FORM4` | Form 4 — request for consent of a data subject for direct marketing | https://inforegulator.org.za/popia-forms/ | Form/content elements |
| `ZA-POPIA-DM-GUIDANCE` | Information Regulator Guidance Note on Direct Marketing (Dec 2024) | https://inforegulator.org.za/wp-content/uploads/2020/07/GUIDANCE-NOTE-ON-DIRECT-MARKETING-IN-TERMS-OF-THE-PROTECTION-OF-PERSONAL-INFORMATION-ACT-4-OF-2013-POPIA.pdf | Regulator's interpretation of one approach, consent, customer exception |
| `ZA-POPIA-ACT-S11` | POPIA s.11 — consent (voluntary, specific, informed) and lawful bases | Act PDF above | Consent records/evidence |

**How the module maps to the law**

- **One approach only.** s.69(2): may approach a data subject once to request consent, only if they have not previously withheld it. Module: `ledger_one_shot` keyed per sending entity/company/channel, atomic claim; second attempt refused; consent request only (`kind=consent_request`).
- **Opt-out is not consent.** Reg 6 (amended 2025): opt-out does not constitute s.69(2) consent. Module: silence/opt-out/OOO never become consent; only a positive reply creates a consent record with evidence.
- **Sent = never-mail until positive reply.** Our conservative product rule (stricter than the statutory minimum) implementing the one-approach limit: the first sent request makes the recipient `never_mail` for that sending entity; only a positive reply moves to `consented`.
- **Content must be a request, not a pitch.** s.69(2) consent request + Form 4 elements + Reg 6 manner: module `content_guard` requires identity, what is being requested, a clear way to respond, opt-out line; rejects sales copy, prices, offers, links, feature lists, urgency (our conservative interpretation — see POPIA design spec).
- **No downgrade.** A POPIA-marked address is permanently POPIA for that tenant/sending entity (product rule, not a statutory phrase); module `sticky_mark="popia"` + core cross-policy block.
- **Identity / stop mechanism.** s.69(4): each marketing communication identifies the sender and provides an address/contact to request cessation. Module footer requirements.
- **Broader POPIA duties** (lawful processing s.11, minimality, retention, security, data-subject rights s.23–24, notification s.18) are platform/operator duties outside the module's per-message decision — see project plan and tenant requirements. The module is not a POPIA compliance certificate.

---

## 2. United States — CAN-SPAM (module `compliance-can-spam`)

| Source id | What | Official link | Used for |
|---|---|---|---|
| `US-CANSPAM-STATUTE` | CAN-SPAM Act of 2003, 15 U.S.C. §§ 7701–7713 (esp. § 7704 requirements) | https://www.govinfo.gov/content/pkg/USCODE-2024-title15/html/USCODE-2024-title15-chap103.htm | Primary statute |
| `US-CANSPAM-RULE` | FTC CAN-SPAM Rule, 16 CFR Part 316 | https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-316 | Implementing rules |
| `US-FTC-GUIDE` | FTC, "CAN-SPAM Act: A Compliance Guide for Business" | https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business (verified in a desktop browser 2026-12-30; FTC blocks automated clients with 403) | Plain-language compliance checklist |

**How the module maps to the law** (15 U.S.C. § 7704)

- Accurate header information and non-deceptive subject lines → content guard rejects deceptive "re:"/"fwd:" and similar; sender identity must be true.
- Identify the message as an advertisement (with the limited exception where the recipient gave prior affirmative consent) → **not enforced by the G4 module**: there is no advertisement-label policy field yet; this is a known gap recorded in ADR 0006 (R6) for legal review and a future contract policy-schema change.
- Include a valid physical postal address → required from policy config (`postal_address` in every cold message).
- Clear and conspicuous notice of the opportunity to opt out and a working mechanism → opt-out line (reply-based) and optional unsubscribe link.
- Honor an opt-out within 10 business days → core sets permanent `never_mail` immediately on opt-out (stricter than 10 days).
- Monitor/ensure compliance when others send on your behalf → operator duty documented, not a message check.
- Module default is permissive for the first contact (CAN-SPAM is opt-out based); sequences may continue until reply/opt-out. `strictness=10`, `sticky_mark=None`.

> CAN-SPAM also requires a functioning unsubscribe mechanism that remains in effect; the reply-based `compliance.opt_out_line` (default "Not interested? Just let me know and I won't email you again.") satisfies the notice; the optional link adds the mechanism. Keep both configurable and tested.

---

## 3. Starter list for future modules (module authors must verify current law themselves)

A module must carry its own official sources; the following are only starting points (links checked 2026-12-29; some sites block bots):

| Jurisdiction / framework | Primary source | Link |
|---|---|---|
| EU — GDPR | Regulation (EU) 2016/679 | https://eur-lex.europa.eu/eli/reg/2016/679/oj |
| EU — ePrivacy | Directive 2002/58/EC (as amended) | https://eur-lex.europa.eu/eli/dir/2002/58/oj |
| UK — PECR | Privacy and Electronic Communications Regulations 2003 | https://www.legislation.gov.uk/uksi/2003/2426/contents |
| UK — ICO guidance | ICO direct marketing guidance | https://ico.org.uk/for-organisations/direct-marketing-and-privacy-and-electronic-communications/ (browser check required) |
| Canada — CASL | Electronic Commerce Act / CASL, S.C. 2010, c. 23 | https://laws-lois.justice.gc.ca/eng/acts/e-1.6/ (browser check required) |
| Australia — Spam Act 2003 | Spam Act 2003 (Cth) | https://www.legislation.gov.au/C2004A01220/latest/text |
| New Zealand — UEMA 2007 | Unsolicited Electronic Messages Act 2007 | https://www.legislation.govt.nz/act/public/2007/0007/latest/DLM405190.html |

**Rule for module authors:** every rule must name its source (`Source.id`) and show the URL in the UI/audit explanation. Prefer official/primary sources (legislation, regulator), then regulator guidance. Third-party summaries may be cited as notes but never as the sole basis. State the date you checked the source.

---

## 4. Adding a source to a module

1. Add the `Source` entry to the module's `SOURCES` tuple (id, title, publisher, url, provision, version_date, official, accessed_at).
2. Attach the `source_id` to every reason code returned by `assess` / `content_guard` / `on_event` in its `explain(code)`.
3. Add a test asserting every reason code the module can emit maps to a source in `SOURCES`, and `SOURCES` contains at least one `official=True` entry.
4. Show the citation and link in the UI next to the decision reason.
5. Record the check date when updating a link or law.

## 5. Legal review checklist (before commercial use)

- Confirm the current consolidated text of each Act/regulation and that a newer amendment has not changed the rule.
- Confirm the module's interpretation against regulator guidance (or local counsel).
- Keep the "not legal advice" language in the module metadata and UI.
- Re-check sources at each module release; log `accessed_at` in the `sources` data.
