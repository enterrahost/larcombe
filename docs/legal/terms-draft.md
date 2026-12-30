# DRAFT — Terms of Service

> **DRAFT FOR SOUTH AFRICAN COUNSEL REVIEW — NOT LEGAL ADVICE. NOT FOR COMMERCIAL USE UNTIL REVIEWED AND APPROVED BY SOUTH AFRICAN COUNSEL.**
>
> This is a drafting aid, not legal advice and not a binding offer. All text in `[SQUARE BRACKETS]` is a placeholder for counsel or the parties to complete. The draft must be read with the Acceptable Use Policy draft (`docs/legal/aup-draft.md`) and the compliance source/reconciliation notes (`docs/compliance-sources.md`, ADR 0006 R4–R6 and ADR 0008). No statement here certifies compliance with POPIA, CAN-SPAM or any other law. Do not use this draft commercially until qualified South African counsel has reviewed, completed and approved it.

**Document control**

| Field | Draft value |
|---|---|
| Status | Draft v0.1 — for counsel review only |
| Date | 2026-12-30 |
| Operator | `[OPERATOR LEGAL NAME]`, registration number `[REGISTRATION NUMBER]`, registered address `[REGISTERED ADDRESS]` |
| Operator contact | `[LEGAL/CONTRACT CONTACT EMAIL]` |
| Governing law | `[SOUTH AFRICAN LAW / OTHER — COUNSEL TO CONFIRM]` |
| Courts | `[COURTS OF ... / ARBITRATION SEAT — COUNSEL TO CONFIRM]` |
| Effective date | `[EFFECTIVE DATE]` |
| Counsel reviewer | `[SOUTH AFRICAN COUNSEL / FIRM]` |

## 1. Parties and roles

1.1 **Operator.** `[OPERATOR LEGAL NAME]` (“Operator”, “we”, “us”) makes available the Larcombe control-plane software, guardrails, hosted services and related documentation (the “Service”). The Operator is the commercial provider of the Service. “Operator” in this document is not automatically the “operator” (processor) defined in the Protection of Personal Information Act 4 of 2013 (“POPIA”); the data-protection roles are addressed separately in section 8 and Schedule 1.

1.2 **Tenant.** `[TENANT LEGAL NAME]`, registration number `[TENANT REGISTRATION NUMBER]`, with its authorised users, is the tenant (“Tenant”, “you”) that subscribes to or uses a workspace.

1.3 **Tenant is the sender and responsible party.** The Tenant is the sending legal entity and the sender of record for every message it creates, approves, dispatches or sends through the Service. The Tenant selects the list, policy and message content, selects or configures its own sending domain, provider, Sender App and worker credentials, and determines the purposes and means of its outreach. The Tenant is the responsible party for the personal information it uploads and processes in its workspace, to the extent POPIA applies. The Operator does not authorise, select, approve, send or deliver the Tenant’s messages, does not act as the Tenant’s marketing agent, and does not become the sender by providing the Service.

1.4 **The Service is a framework and guardrail tool.** The Service provides workflow, ledger, content-check, approval, dispatch, reply, unsubscribe, audit and diagnostic features. It is not a law firm, legal adviser, direct-marketing agency, data broker, list supplier or compliance certifier.

1.5 **Order of precedence.** If there is a conflict, the signed order/contract, a signed data-processing agreement, then this draft, then the Acceptable Use Policy (`docs/legal/aup-draft.md`), then the compliance documentation apply, in that order, subject to mandatory law. `[COUNSEL TO CONFIRM PRECEDENCE]`

## 2. Eligibility, accounts and security

2.1 The Tenant must be a legal person or duly authorised entity with capacity to contract, and each user must be authorised by the Tenant. The Tenant must provide accurate account, legal-entity, registration, address and contact information and keep it current.

2.2 The Tenant is responsible for all activity under its workspace, users, owner/operator/viewer roles, worker tokens, IP allowlists and Sender App configuration. Credentials, tokens, passkeys, TOTP secrets and provider credentials must be protected and not shared except with authorised personnel or a contracted provider.

2.3 The Tenant must notify the Operator promptly of suspected unauthorised access, credential compromise, token misuse or a security incident affecting the Service or the Tenant’s data.

2.4 Access may be refused or limited for inactivity, non-payment, security risk, legal requirements, breach of this draft/AUP or enforcement action (`[COUNSEL TO CONFIRM ACCOUNT RECOVERY]`).

## 3. Tenant responsibilities

To the extent permitted and required by applicable law, the Tenant is responsible for:

3.1 **Lists and lawful basis.** Ensuring it has a lawful basis and any required consent/notice for collecting, importing, storing, using and sending to each recipient; that lists were obtained lawfully; that it may contact each recipient under the selected policy and jurisdiction; and that it does not use purchased, rented, scraped or otherwise unconsented lists where applicable law prohibits that use.

3.2 **Policy/module selection.** Selecting the correct jurisdiction, list, policy and compliance module; obtaining legal advice where required; and not using a less strict policy, a new tenant, a new list, a policy downgrade, an import or any other workaround to evade POPIA marks, sticky marks, suppression or consent requirements.

3.3 **POPIA/CAN-SPAM and other laws.** Complying with POPIA, the Electronic Communications and Transactions Act 25 of 2002 (where applicable), CAN-SPAM (where applicable), privacy/electronic-marketing law and all other applicable laws, including consent, direct-marketing, one-approach, opt-out, identity, advertising-label (where law requires it), data-subject and retention requirements.

3.4 **Content and identity.** Ensuring every message has accurate sender identity, legal name, postal address, opt-out wording and any required unsubscribe link; that headers and subject lines are not deceptive; and that content, templates, claims, attachments (if supported) and merge data are lawful, accurate and within the scope of any consent.

3.5 **Opt-outs, never-mail and suppression.** Honouring opt-outs, negative replies, unsubscribe requests, never-mail records, send holds, POPIA marks and sticky marks; not removing, re-importing, falsifying, overriding or evading suppression/consent records; and keeping records/evidence of consent and opt-out.

3.6 **Approval and sending.** Using only its own Sender App/provider and worker credentials; approving each send through the required operator approval step; not auto-approving, auto-sending or auto-replying; and not bypassing rate/pacing, daily caps, one-outstanding-lease, IP allowlist or other guardrails.

3.7 **Records and cooperation.** Keeping its own records of lists, consent, approvals, policies, messages, deliveries, complaints and opt-outs; responding promptly to data-subject requests and complaints; and cooperating with the Operator in investigations and legal obligations.

3.8 **Users and providers.** Ensuring its users, workers, sub-contractors and providers comply with this draft/AUP and confidentiality/security obligations, and that any provider it uses is authorised to send on the Tenant’s behalf (without making the Operator the sender).

## 4. Policies, modules, guardrails and no certification

4.1 The Service contains compliance policies and modules based on the Operator’s product interpretations of cited official sources. Each decision may show a reason code, explanation, module version and source citation. Those citations are an audit trail, not a legal opinion.

4.2 **No legal advice or certification.** The Service does not provide legal advice and does not certify that any list, message, campaign, policy, module, DNS configuration or send is lawful or compliant with POPIA, CAN-SPAM or any other law. The Tenant must obtain advice from qualified counsel before commercial use. The Operator does not guarantee that automated checks catch every prohibited practice or satisfy every legal requirement.

4.3 **Known limitations and reconciliation caveats.** The Tenant acknowledges the limitations recorded in `docs/compliance-sources.md` and ADR 0006, including at least: **R4** prior CAN-SPAM history does not populate the POPIA one-shot ledger; **R5** a POPIA consent request is reply-only and must not contain a URL (a URL in a configured opt-out line fails the content check); **R6** the CAN-SPAM policy configuration has no advertisement-label field and the module does not enforce an advertisement label. These are legal-review items before commercial use. `[COUNSEL TO CONFIRM ADDITIONAL JURISDICTION-SPECIFIC CAVEATS]`

4.4 **Policy changes and modules.** The Operator may update modules, sources, reason codes, checks and guardrail defaults as the product and law evolve. Policy versions/upgrades are explicit and audited where the product supports them. The Tenant remains responsible for checking whether a change affects its campaigns and for re-approving/re-configuring as needed. Modules are product rules; they are not warranties that a message is legally compliant.

4.5 **No guarantees of delivery.** The Service does not guarantee inbox placement, delivery, open/click rates, provider acceptance or that a third-party provider will not filter, reject or delay a message. DNS diagnostics are warnings/guidance only; they do not certify authentication or compliance, and optional hold mode is an explicit setting described in the documentation.

## 5. Acceptable use and prohibited conduct

The Tenant and its users must comply with the Acceptable Use Policy draft (`docs/legal/aup-draft.md`), which is part of these terms. Prohibited conduct includes, without limitation:

5.1 purchased, rented, scraped or otherwise unconsented lists where applicable law prohibits their use; list washing; harvesting addresses; or importing known suppressed/POPIA-marked recipients to evade controls;

5.2 circumventing or attempting to circumvent opt-outs, never-mail records, permanent suppression, POPIA/sticky marks, consent gates, one-shot claims, approval requirements, hold/pending-review states, rate limits, pacing, daily caps, worker authentication, IP allowlists, DNS holds or audit requirements;

5.3 spoofing, false or misleading headers/subjects, forged message references, impersonating another sender, or deleting/altering records to evade accountability;

5.4 unlawful, harassing, hateful, deceptive, malicious, malware/phishing or privacy-invasive content; or sending in a way that violates a provider’s terms or applicable law;

5.5 unauthorised access to the Service, other tenants, workspaces, tokens, data or systems; probing/scraping/overloading the Service; or using another tenant’s credentials/data;

5.6 auto-replying to inbound messages, auto-sending without operator approval, automatically retrying a possibly-sent message, or using multiple accounts/tokens/tenants to evade limits; or

5.7 any use that exposes the Operator or third parties to legal/regulatory risk or abuse complaints. `[COUNSEL TO COMPLETE PROHIBITED-CONTENT LIST AND SANCTIONS/EXPORT CONTROLS]`

## 6. Operator approval, sending and no autopilot

6.1 Every real send requires an explicit approval by the Tenant’s authorised owner/operator through the Service’s approval flow, after the configured compliance checks. Activating a campaign creates draft messages only; it does not approve them.

6.2 The dispatcher, Sender App, worker API, imports, templates, schedules and background jobs do not auto-approve and do not auto-send. A dispatcher/Sender App may only assess, hold, be assigned a lease or send what an authorised operator approved. The Tenant must not attempt to create, alter or bypass the approved state by API, database, script, provider or other means.

6.3 The Service may hold, refuse, pause or flag a message/campaign for review, missing membership/render/link requirements, policy/tenant status, DNS hold (where explicitly enabled), compliance failures, possible-sent ambiguity or abuse/legal risk. Holds are not approval and must be resolved through the documented flow.

6.4 The Tenant is responsible for its own Sender App, provider credentials, sending domain, TLS/SMTP configuration, worker tokens and any delivery/reply reports. The Operator does not control the Tenant’s provider or guarantee that the Tenant’s worker will send correctly.

6.5 The Service does not generate automatic replies to replies, including out-of-office/auto-replies; any reply-based or follow-up communication requires an operator-approved message within the applicable policy/consent scope.

## 7. Pause, suspension and termination

7.1 The Operator may, with or without prior notice as the circumstances require, take any of the following actions: warn the Tenant; pause or archive a campaign; hold a message or queue; suspend or revoke worker tokens; suspend the Tenant; restrict or disable access to content or features where the Service permits or law requires; preserve evidence; or terminate the account. Grounds include breach or suspected breach of this draft/AUP, a credible complaint or abuse report, legal/regulatory requirement, security/fraud risk, provider or deliverability harm, non-payment `[FEES/PAYMENT TERMS]`, or risk to the Operator or third parties.

7.2 **Effect of suspension/termination.** Suspended or terminated tenants/workers are blocked from leasing, dispatching or using worker routes; queued messages are held and not sent; approvals may be refused. The Operator may still accept and record recipient opt-outs/unsubscribe requests and settle delivery/reply events necessary to protect recipients and maintain the ledgers. Suspension/termination does not erase permanent suppression, POPIA/sticky marks, consent/one-shot evidence or audit records, and does not authorise sending.

7.3 **Emergency action.** The Operator may act immediately where there is a serious risk of unlawful sending, security compromise, recipient harm, provider harm or legal exposure. It will give notice/explanation afterwards where practicable, subject to law and third-party privacy.

7.4 **Appeals.** The Tenant may submit an appeal to `[APPEALS/ABUSE CONTACT EMAIL]` under the process in the AUP draft. An appeal does not suspend enforcement unless the Operator states otherwise; the Operator may keep a suspension in place while reviewing. `[COUNSEL TO CONFIRM APPEAL TIMING, REVIEWER AND FINAL-DECISION WORDING]`

7.5 **No liability for good-faith enforcement.** To the extent permitted by law, the Operator is not liable for pausing, suspending, holding, terminating or refusing service in good faith under this section. `[COUNSEL TO CONFIRM CONSUMER-LAW LIMITS]`

## 8. Data protection and POPIA operator/processor wording

8.1 **Roles.** The Tenant is the responsible party for recipient/contact personal information it uploads and for its outreach purposes, to the extent POPIA applies. To the extent the Operator processes personal information on the Tenant’s behalf (for example, hosting the workspace, storing/encrypting contacts/messages/events, running the control plane, backups, support, security or abuse investigations), the parties intend the Operator to act as a POPIA “operator” (processor) under POPIA section 21 and analogous laws, processing only on the Tenant’s documented instructions and for the Service’s agreed purposes. `[COUNSEL TO INSERT POPIA s.21 OPERATOR AGREEMENT WORDING AND CONFIRM WHETHER THE OPERATOR IS A PROCESSOR, JOINT RESPONSIBLE PARTY OR INDEPENDENT RESPONSIBLE PARTY FOR EACH PROCESSING ACTIVITY]`

8.2 **Written operator agreement placeholder.** Before commercial use, the parties must execute a written operator/data-processing agreement satisfying POPIA section 21 and applicable law, covering at least the Schedule 1 items: subject matter, duration, nature and purpose, data subjects, personal-information categories, security safeguards, sub-processors, confidentiality, breach notification, data-subject assistance, deletion/return, audit and cross-border transfers. `[INSERT SIGNED DPA / SCHEDULE 1]`

8.3 **Processing instructions and confidentiality.** The Operator will process Tenant personal information only for the Service, documented instructions, security/abuse/legal obligations and as permitted by the agreement; will keep it confidential; will ensure personnel are bound by confidentiality; and will not sell personal information. `[COUNSEL TO CONFIRM STATUTORY EXCEPTIONS AND AGGREGATED/ANONYMISED DATA USE]`

8.4 **Security.** The Service uses tenant-scoped access, hashed credentials/tokens, encrypted fields/ciphertext at rest and in backups, role controls, step-up/CSRF protections and audit logging as described in the product documentation. No system is perfectly secure; the parties will maintain appropriate technical and organisational measures and notify each other of material incidents/breaches as required by law and the DPA. `[INSERT SECURITY MEASURES/INCIDENT TIMELINES]`

8.5 **Data-subject requests and complaints.** The Tenant is responsible for responding to data-subject requests and complaints about its campaigns and lists. The Operator will provide reasonable assistance and may refer requests/complaints to the Tenant or the relevant contact. `[INSERT DSR PROCESS/CONTACT]`

8.6 **Sub-processors and cross-border transfers.** `[LIST HOSTING/BACKUP/EMAIL/INFRASTRUCTURE SUB-PROCESSORS AND LOCATIONS]`; the Operator will notify the Tenant of material changes and use lawful transfer mechanisms where POPIA/other law requires. `[COUNSEL TO COMPLETE]`

8.7 **Retention, deletion and return.** Personal information and content are retained according to the agreement, the retention schedule and legal requirements. On termination the Operator will return/export or delete personal information as agreed, subject to mandatory retention and the durable suppression/audit rules in section 9. `[COUNSEL TO COMPLETE TIMELINES/FORMATS/FEES]`

8.8 **Tenant obligations.** The Tenant must have a lawful basis/notice/consent for the personal information it uploads, provide any required privacy notices and obtain any required consent, secure its own credentials and Sender App data, and not upload special-category information or unlawful content unless it has complied with applicable law and notified the Operator where required. `[COUNSEL TO CONFIRM SPECIAL-PERSONAL-INFORMATION HANDLING]`

## 9. Audit, evidence, retention and deletion

9.1 The Service maintains tenant-scoped audit records (actor, action, time, target, safe before/after summaries, reason codes, citations and other metadata) and compliance records such as policies, approvals, message state, one-shot claims, consent, send holds, never-mail/suppression, POPIA/sticky marks, delivery/reply events and unsubscribe evidence. Audit logs are append-only at application level; `[COUNSEL TO CONFIRM IMMUTABILITY/HASH-CHAIN EVIDENCE]`.

9.2 **Durable suppression and evidence.** Deleting a list, contact, campaign or workspace item does not erase permanent suppression (`ledger_never_mail`), POPIA/sticky marks, consent/one-shot evidence, necessary audit/compliance records or unsubscribe records. The parties must retain them for the period required by law, the DPA and the retention schedule, and to honour opt-outs and prevent re-contact. `[RETENTION PERIODS / LEGAL-HOLD PROCESS]`

9.3 **No deletion to evade controls.** The Tenant must not delete or alter records, tokens, messages or evidence to evade an opt-out, suppression, audit, investigation, complaint, legal hold or enforcement action. The Operator may preserve relevant records during an investigation or dispute and may retain backups for the agreed backup cycle.

9.4 **Retention limits and data minimisation.** The Service is designed not to write raw recipient email/name/subject/body/reply text into audit snapshots (subject to product documentation); operational tables hold encrypted content/evidence as needed for the Service. The Operator will not retain personal information longer than necessary for the agreed purposes, legal obligations, dispute resolution and security, subject to the DPA. `[COUNSEL TO COMPLETE RETENTION SCHEDULE AND DELETION METHOD]`

9.5 **Export.** Subject to security/tenant verification and the agreement, the Tenant may request an export of its data through the available product/export process; the Operator may charge `[FEES]`. Exports do not include other tenants’ data or secret material. `[COUNSEL TO COMPLETE EXPORT TERMS]`

## 10. Fees and payment

`[FEES, BILLING PERIOD, CURRENCY, TAXES, INVOICING, LATE PAYMENT, PRICE CHANGES, REFUNDS AND SUSPENSION FOR NON-PAYMENT — COUNSEL/COMMERCIAL TO COMPLETE]`. Unless a signed order says otherwise, no fee is agreed by this draft.

## 11. Intellectual property and licence

11.1 **Larcombe software licence.** Larcombe is licensed under the **Apache License, Version 2.0** as set out in the repository `LICENSE` and `NOTICE` files. This draft does not grant rights beyond that licence or any signed order. `[COUNSEL TO CONFIRM WHETHER HOSTED USE REQUIRES ADDITIONAL TERMS]`

11.2 **SellBird reference only.** SellBird is an AGPL-3.0-only project that informed Larcombe as a design reference for the problems it solves (send gate, consent/ledger model, compliance thinking). No SellBird code is copied, vendored or distributed in Larcombe, SellBird is not a fork, runtime or build dependency of Larcombe, and Larcombe is not licensed under AGPL-3.0-only by virtue of that reference. See `NOTICE` and `THIRD-PARTY-NOTICES`. `[COUNSEL TO CONFIRM ATTRIBUTION/NOTICE WORDING]`

11.3 **Third-party components.** Third-party libraries remain under their own licences (see `THIRD-PARTY-NOTICES`; the installed-environment licence scan is authoritative at release).

11.4 **Tenant data and content.** The Tenant retains ownership of its lists, contacts, templates, content and data, subject to the licence needed for the Operator to host/process it for the Service. The Tenant grants the Operator a non-exclusive, limited licence to host, copy, process, transmit and display Tenant data solely to provide/support/secure the Service and comply with law. `[COUNSEL TO CONFIRM DATA-LICENCE WORDING]`

11.5 **Operator marks and feedback.** The Operator retains its names, trademarks, software and documentation. Any feedback/suggestions may be used by the Operator without restriction or attribution `[COUNSEL TO CONFIRM]`. The Tenant may not use the Operator’s or SellBird’s names/marks without permission.

## 12. Disclaimers; no legal advice

12.1 To the maximum extent permitted by law, the Service is provided “as is” and “as available”, without warranties of merchantability, fitness for a particular purpose, non-infringement, uninterrupted/error-free operation, delivery, or legal/regulatory compliance. No advice or information from the Operator creates a warranty.

12.2 The Operator is not the Tenant’s legal adviser and does not provide legal advice. Compliance modules, reason codes, citations, DNS diagnostics and suggested wording are product tools, not a legal opinion or guarantee. The Tenant must consult qualified counsel and make its own compliance decisions. `[COUNSEL TO CONFIRM STATUTORY WARRANTIES THAT CANNOT BE EXCLUDED, INCLUDING CPA/ECTA]`

12.3 The Tenant is solely responsible for its lists, consents, content, claims, sender identity, provider relationships, sends and the consequences of its decisions.

## 13. Limitation of liability

13.1 `[TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW — COUNSEL TO DRAFT]` The Operator is not liable for indirect, incidental, special, consequential or punitive damages, loss of profits, revenue, business, goodwill, data or anticipated savings, or for the Tenant’s sends, lists, content, provider failures, third-party claims or legal/regulatory penalties.

13.2 `[AGGREGATE LIABILITY CAP — COUNSEL TO COMPLETE: e.g. fees paid in the 12 months before the claim, or a stated amount]`. Nothing in this draft limits liability that cannot lawfully be limited (including fraud, wilful misconduct, gross negligence, or death/personal injury where applicable). `[COUNSEL TO CONFIRM]`

## 14. Indemnity

To the maximum extent permitted by law, the Tenant indemnifies and holds harmless the Operator and its directors, officers, employees and providers against third-party claims, losses, liabilities, fines, penalties, costs and reasonable legal fees arising from: the Tenant’s campaigns, lists, content, sends, consent/opt-out failures, breach of this draft/AUP or law; the Tenant’s provider/Sender App; or infringement/misuse of third-party rights, except to the extent caused by the Operator’s wilful misconduct or gross negligence or as otherwise required by law. `[COUNSEL TO COMPLETE SCOPE, PROCEDURE, CARVE-OUTS AND CONSUMER LIMITS]`

## 15. Term, termination, export and survival

15.1 This draft governs use from the effective date until terminated as agreed or under section 7. Either party may terminate for material breach not cured within `[NOTICE/CURE PERIOD]`, insolvency/liquidation, illegality or as required by law; the Operator may terminate for breach/enforcement risk under section 7. `[COUNSEL TO CONFIRM TERMINATION FOR CONVENIENCE/NOTICE]`

15.2 On termination, access and worker tokens stop; campaigns/messages are not sent; the Tenant must cease use; the Operator will provide export/return/deletion according to the DPA and section 9, subject to legal retention and durable suppression/audit. The Tenant remains liable for fees/obligations accrued and any surviving provisions. `[COUNSEL TO COMPLETE EXPORT/DELETION/REFUNDS]`

15.3 Sections concerning roles, acceptable use, IP/licence, data protection, audit/retention, disclaimers, liability, indemnity, governing law and payment survive termination.

## 16. Changes to these terms

The Operator may update this draft and the AUP for legal, security, product or regulatory reasons. `[COUNSEL TO CONFIRM NOTICE PERIOD, MATERIAL-CHANGE CONSENT AND VERSIONING]` The Tenant is responsible for reviewing changes; continued use after the effective date may constitute acceptance to the extent permitted by law. Material changes will be notified via the Service/email/contact on record where required. `[COUNSEL TO CONFIRM]`

## 17. Governing law and disputes

This draft is governed by `[SOUTH AFRICAN LAW / OTHER — COUNSEL TO CONFIRM]`. The parties submit to `[COURTS/JURISDICTION]`, subject to `[ARBITRATION/ALTERNATIVE DISPUTE RESOLUTION — COUNSEL TO CONFIRM]`. Nothing excludes mandatory consumer/data-protection rights or the jurisdiction of a regulator. `[COUNSEL TO CONFIRM]`

## 18. Notices and contact

Legal notices to the Operator: `[OPERATOR LEGAL NAME]`, `[REGISTERED ADDRESS]`, `[LEGAL/CONTRACT EMAIL]`, attention `[CONTACT PERSON]`. Notices to the Tenant: the account email/contact on record. Abuse/complaints: `[ABUSE CONTACT EMAIL]`. Privacy/data-protection contact: `[PRIVACY CONTACT / INFORMATION OFFICER]`. `[COUNSEL TO CONFIRM DOMICILIUM AND NOTICE MECHANICS]`

## 19. General

19.1 This draft, the AUP, the DPA/Schedule 1 and any signed order constitute the agreement between the parties and supersede prior discussions about the same subject, subject to section 1.5. `[COUNSEL TO CONFIRM ENTIRE-AGREEMENT WORDING]`

19.2 If a provision is invalid/unenforceable, the remainder continues and the invalid provision is replaced by the closest lawful intention. No waiver, assignment or variation is effective unless agreed in writing as required by law. The parties are independent contractors; nothing creates a partnership, agency, joint venture or employment relationship. `[COUNSEL TO CONFIRM ASSIGNMENT/CHANGE-OF-CONTROL/FORCE MAJEURE/SEVERABILITY]`

19.3 The Operator may use affiliates/subcontractors to provide the Service subject to section 8 and confidentiality/security obligations. `[COUNSEL TO CONFIRM]`

19.4 Nothing in this draft excludes or limits rights that cannot be excluded or limited under the Consumer Protection Act 68 of 2008, ECTA or other mandatory law, and the draft must be read subject to those rights. `[COUNSEL TO CONFIRM]`

## Schedule 1 — POPIA operator/processor particulars (for counsel)

| Item | Placeholder |
|---|---|
| Responsible party | `[TENANT LEGAL NAME]` |
| Operator | `[OPERATOR LEGAL NAME]` |
| Subject matter | Provision of the Larcombe control-plane/guardrail service and related support |
| Duration | Term of the agreement plus retention/legal periods |
| Nature/purpose of processing | Hosting, storing (encrypted), processing contacts/lists/messages/deliveries/replies/unsubscribe and audit/compliance records; security, support, abuse/legal compliance |
| Data subjects | Tenant’s contacts/recipients, users, workers, complainants and other persons whose data the Tenant uploads |
| Personal-information categories | Email address, name, company, country, message content, reply/opt-out content, delivery events, audit/usage/security metadata, IP/device data for security |
| Special-personal-information | `[NOT INTENDED / COUNSEL TO CONFIRM]` |
| Security measures | Tenant-scoped access/RLS, encryption at rest/backups, hashed credentials/tokens, role/step-up/CSRF, IP allowlist/rate limits, audit, incident response; `[COUNSEL TO COMPLETE]` |
| Sub-processors | `[HOSTING/BACKUP/INFRASTRUCTURE/EMAIL SUPPORT — COMPLETE]` |
| Cross-border transfers | `[LOCATIONS/TRANSFER MECHANISM — COUNSEL]` |
| Breach notification | `[TIMELINE/CONTENT/CONTACT]` |
| Data-subject requests | `[ASSISTANCE/REFERRAL PROCESS]` |
| Deletion/return | `[METHOD/TIMELINE/EXCEPTIONS FOR LEDGERS/AUDIT/LEGAL HOLD]` |
| Audit | `[AUDIT RIGHTS/REPORTS]` |
| Governing law/DPA reference | `[SIGNED DPA / ORDER REFERENCE]` |

## Counsel review checklist (not legal advice)

- Confirm and complete all bracketed placeholders; delete any inapplicable options.
- Confirm POPIA section 21 operator wording, roles (operator/processor vs responsible party), security, breach, DSR, sub-processor and cross-border terms; confirm whether a separate DPA/Schedule is required.
- Confirm consumer/ECTA/CPA limits, liability cap, indemnity, dispute resolution and governing law.
- Confirm direct-marketing/POPIA and CAN-SPAM obligations, including the R4/R5/R6 limitations and source citations in `docs/compliance-sources.md`; obtain local counsel for any non-South-African send.
- Confirm licence/attribution wording against `LICENSE`, `NOTICE` and `THIRD-PARTY-NOTICES` (Larcombe = Apache-2.0; SellBird = design reference only; no AGPL relicensing claim).
- Confirm fees, retention periods, export/deletion, suspension/termination/appeals and contact details.
- Do not permit commercial use until counsel has approved the final terms.
