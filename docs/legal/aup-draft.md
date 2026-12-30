# DRAFT — Acceptable Use Policy

> **DRAFT FOR SOUTH AFRICAN COUNSEL REVIEW — NOT LEGAL ADVICE. NOT FOR COMMERCIAL USE UNTIL REVIEWED AND APPROVED BY SOUTH AFRICAN COUNSEL.**
>
> This is a drafting aid, not legal advice and not a binding policy yet. All text in `[SQUARE BRACKETS]` is a placeholder for counsel or the Operator to complete. It must be read with the Terms of Service draft (`docs/legal/terms-draft.md`), `docs/compliance-sources.md`, ADR 0006 (including R4–R6) and ADR 0008. No statement here certifies compliance or replaces legal advice. Do not use commercially until qualified South African counsel has reviewed and approved it.

**Document control:** Draft v0.1 — 2026-12-30; Applies to the Larcombe Service; Operator `[OPERATOR LEGAL NAME]`; contact `[ABUSE/APPEALS CONTACT EMAIL]`; counsel reviewer `[SOUTH AFRICAN COUNSEL / FIRM]`.

## 1. Purpose and roles

1.1 This Acceptable Use Policy (“AUP”) sets out minimum standards for tenants, their users, workers, Sender Apps and providers using Larcombe. It is part of the Terms of Service draft.

1.2 **Tenant is the sender and responsible party.** The Tenant selects its lists, policy/module, template, content, domain/provider and messages; the Tenant is the sending legal entity and sender of record. To the extent POPIA applies, the Tenant is the responsible party for the personal information it uploads and the purposes of its outreach. The Operator provides a control-plane framework and guardrails and is not the sender, marketing agent, list broker or legal adviser.

1.3 **No certification/legal advice.** The Service’s policies, modules, checks, approvals, ledgers, holds, DNS diagnostics and citations are product tools. They are not a legal opinion and do not guarantee that any message, list or campaign is lawful. The Tenant must obtain qualified legal advice before sending, especially for cross-border or high-risk campaigns.

1.4 The Tenant must ensure its users/workers are authorised and trained, and remains responsible for their acts and omissions in the workspace.

## 2. Lists, consent and opt-outs

2.1 The Tenant must have a lawful basis and any required consent/notice for the collection, import, storage and use of each recipient’s personal information, and must be entitled to send to each recipient under the chosen policy and applicable law.

2.2 **No purchased, rented, scraped or otherwise unconsented lists where prohibited by applicable law.** The Tenant must not use lists obtained without the required permission, harvested from websites, bought from a third party who cannot demonstrate consent/notice, or washed/repackaged to hide their origin. CAN-SPAM is an opt-out regime and POPIA has its own consent/customer rules; the Tenant must determine which applies and comply.

2.3 The Tenant must not use the Service to:
- send a POPIA consent request more than once where the one-approach/one-shot rule applies; or represent a marketing pitch as a consent request;
- send to an address/company subject to permanent suppression (`ledger_never_mail`), an active send hold, a POPIA/sticky mark mismatch, or any opt-out/negative reply;
- re-import, re-add, clone, re-number or move a suppressed address to another list, campaign, tenant, domain or policy to evade suppression or sticky marks;
- remove, alter, falsify or evade POPIA marks, sticky marks, consent, one-shot, send-hold, suppression or unsubscribe records; or
- use a purchased/unconsented list where the applicable law requires prior consent/notice for that sender or jurisdiction.

2.4 The Tenant must honour opt-outs/unsubscribe requests promptly and permanently, maintain records of consent and opt-out, and not make opt-out harder or require additional information as a condition of honouring it. Reply-based opt-out and the unsubscribe link must work as described in the product documentation; the Tenant must monitor replies and complaints it receives outside the Service.

2.5 The Tenant must not use the Service for list washing, address harvesting, lead-generation scraping, contact enrichment without a lawful basis, or providing data to another party contrary to law.

## 3. Controls that must not be circumvented

3.1 **Operator approval.** Every real send requires explicit approval by the Tenant’s authorised owner/operator after the configured guard/assessment steps. Activating a campaign creates drafts only. No user, worker, script, provider, API caller or tenant may:
- auto-approve, auto-send, schedule approval, forge an approval record or edit a message after approval to change its content/recipient;
- mark a message approved outside the approval flow; or
- use a batch/API/database path to bypass guard, assessment, claim, hold or review checks.

3.2 **Compliance holds and ledgers.** The Tenant must not bypass or attempt to bypass content guards, `claim_one_shot`, never-mail/suppression, POPIA/sticky marks, consent gates, send holds, `possibly_sent` review states, `reply_stopped` holds, DNS hold (where the Tenant explicitly enabled hold mode), or any other compliance hold. A held or pending message is not approved; it must not be sent by another route.

3.3 **Rate/pacing and worker controls.** The Tenant must respect tenant pacing presets (20/50/100 per hour), daily caps, one-outstanding-lease, retry/attempt rules, IP allowlists, bearer-token scoping and worker authentication. The Tenant must not create multiple tokens/accounts/tenants, spoof IPs, reuse another tenant’s token or manipulate worker requests to evade limits or obtain another tenant’s data.

3.4 **Approval/no autopilot/no auto-reply.** The Service does not auto-send, auto-approve or auto-reply. The Tenant must not configure its Sender App or provider to auto-reply to replies, including out-of-office/auto-replies, or to retry a possibly-sent message. Replies, follow-ups and opt-outs must use the documented operator-approved flow.

3.5 **Audit and evidence.** The Tenant must not delete, alter, disable or conceal audit logs, ledgers, message/delivery/reply evidence, suppression or unsubscribe records to evade an investigation, complaint, legal obligation or enforcement action. The Tenant must not probe, overload, scrape or attack the Service or another tenant.

## 4. Sender identity, content and authentication

4.1 The Tenant must use accurate sender identity (legal name, registration details where applicable, postal address, opt-out wording and, where required, an unsubscribe link) and truthful, non-deceptive headers and subject lines. The Tenant must not spoof, forge or misrepresent the sender, domain, message reference, reply chain or opt-out mechanism.

4.2 The Tenant must comply with content law, including honesty, privacy, consumer, hate-speech, harassment, malware/phishing, intellectual-property and unsolicited-communications requirements. Prohibited content includes:
- unlawful, defamatory, fraudulent, deceptive or misleading content;
- phishing, malware, ransomware, spyware, malicious links or attempts to compromise systems;
- harassment, threats, hate, discrimination, exploitation or privacy-invasive content;
- content that infringes another’s intellectual property or confidentiality rights;
- forged or misleading unsubscribe/opt-out links; or
- content that violates a provider’s terms or applicable law. `[COUNSEL TO COMPLETE PROHIBITED-CATEGORY LIST AND ANY SECTOR-SPECIFIC RESTRICTIONS]`

4.3 The Tenant is responsible for its sending domain, SPF/DKIM/DMARC configuration and provider reputation. DNS diagnostics in the Service are guidance only, not a compliance certificate or guarantee of delivery; optional hold mode is an explicit tenant setting, not a replacement for the Tenant’s own authentication obligations. `[COUNSEL TO CONFIRM DNS/COUNSEL WORDING]`

4.4 The Tenant must not include third-party tracking/links or content in a POPIA consent request where the selected POPIA policy forbids URLs; R5 requires a reply-only opt-out and no URL in a POPIA consent request. CAN-SPAM campaigns must include a working unsubscribe link as required by the selected policy/footer and applicable law; the Tenant must keep the linked mechanism and reply-based opt-out functional.

4.5 The Tenant must not upload special-personal-information or high-risk data unless it has complied with applicable law and notified the Operator where required. `[COUNSEL TO CONFIRM SPECIAL-PERSONAL-INFORMATION AND HIGH-RISK PROCESSING TERMS]`

## 5. Automation, pacing and limits

5.1 The Tenant must send through the Service’s documented worker/Sender App flow and respect rate limits, pacing, daily caps, one-outstanding-lease, retry/backoff, attempt caps, per-token rate limits and IP allowlists. It must not attempt to send a message that is held, pending review, failed terminally, dispatched to another worker or possibly sent.

5.2 The Tenant must not use bots, scripts, parallel workers or multiple accounts to circumvent limits, nor perform denial-of-service, credential-stuffing, directory enumeration, scraping or automated probing. API use remains subject to the applicable terms and authentication requirements.

5.3 Auto-replies and automated follow-ups are not permitted. A follow-up draft after a matched positive reply (where the product creates one) starts as a draft; the Tenant’s authorised operator must review/approve it, and it must remain within the recorded consent scope. A human remains responsible for content and approval. The default placeholder template is not legal copy until the Tenant reviews/edits it.

## 6. Data protection and security

6.1 The Tenant is responsible for notices, consents, lawful basis, data-subject requests and complaints relating to its lists/campaigns, and for ensuring its Sender App/provider handles recipient data securely. The parties’ POPIA operator/processor wording is in the Terms draft section 8 and Schedule 1; before commercial use the parties must execute any required written operator agreement.

6.2 The Tenant must protect its user credentials, passkeys/TOTP factors, Sender App credentials, worker tokens, IP allowlists and provider secrets; use TLS/secure channels; not share them; and not embed them in message content, logs or templates. It must promptly report a suspected incident or credential compromise to `[SECURITY CONTACT EMAIL]`.

6.3 The Tenant must not attempt to access another tenant’s data, bypass tenant isolation, exfiltrate data, circumvent field/backup encryption, retain data beyond its lawful period or process personal information for a new incompatible purpose without a lawful basis.

6.4 The Operator processes account/security/usage/audit data and Tenant content as described in the Terms and DPA. The Tenant must not upload data it is not entitled to process or instruct the Operator to process unlawfully.

## 7. Complaints and abuse reporting

7.1 Recipients, their representatives, providers and third parties may report suspected abuse, spam, unlawful content, deceptive headers, opt-out failures or other AUP breaches to `[ABUSE CONTACT EMAIL]`. Reports should include, where available, the tenant/workspace or message reference (`X-Msg-Ref`/message id), sending domain, date and a copy of the message/headers. The Operator may request further information reasonably needed to investigate.

7.2 The Operator may (but is not obliged to) acknowledge/refer a complaint to the Tenant for response; the Tenant must investigate and respond promptly and cooperate, and must not retaliate against a complainant or suppress evidence. The Tenant must provide records of consent/opt-out and approval on reasonable request.

7.3 The Operator will keep complaint/abuse evidence confidential and use it only for investigation, enforcement, legal/security/reporting obligations, subject to law and the DPA. `[COUNSEL TO CONFIRM COMPLAINT HANDLING, PRIVACY AND MANDATORY REPORTING]`

7.4 A recipient can use the unsubscribe link/reply-based opt-out in an email regardless of tenant status; the Operator may record the opt-out even when the tenant is suspended or terminated. The Tenant remains responsible for honouring it.

## 8. Monitoring, investigation and evidence

8.1 The Operator does not routinely read or monitor the content of Tenant messages. The Service runs automated compliance/guard checks, rate/pacing/IP controls, delivery/reply processing, unsubscribe handling and (where enabled) DNS checks, and records audit/compliance metadata as described in the Terms.

8.2 Where reasonably necessary for a complaint/abuse investigation, security/fraud prevention, legal/regulatory compliance, dispute resolution or enforcing the AUP, the Operator may access and preserve relevant account, queue, delivery, reply, audit and (to the extent actually available and permitted) content/evidence. The Operator will limit access to what is necessary and use confidentiality safeguards, subject to the DPA and law. `[COUNSEL TO CONFIRM ACCESS/EMPLOYEE-AUTHORISATION WORDING]`

8.3 The Tenant must cooperate with investigations, preserve relevant records/evidence, provide requested information within `[TIME]`, and not destroy, alter or conceal evidence. The Operator may retain evidence for `[RETENTION PERIOD]` and legal obligations, including after termination.

8.4 The Operator is not obliged to monitor all content or to detect every violation; failure to act on one report is not a waiver.

## 9. Enforcement

9.1 Where the Operator reasonably believes this AUP, the Terms or applicable law is being or may be breached, or a complaint/security/legal risk exists, it may take any combination of:
- warning/requesting remediation;
- pausing/archiving a campaign;
- holding messages/queue;
- suspending or revoking worker tokens/IP allowlist access;
- suspending the tenant/workspace or terminating the account;
- restricting or disabling access to content or features where the Service permits or law requires; and
- preserving evidence and reporting to providers, regulators or law enforcement where required or permitted by law.

9.2 Suspended/terminated tenants and workers cannot lease, dispatch or send queued messages; worker routes are refused. The Operator may still accept recipient opt-outs/unsubscribe requests and settle delivery/reply/audit records as needed to protect recipients and maintain durable suppression.

9.3 The Operator may act immediately without prior notice for serious risk (unlawful sending, security compromise, recipient/provider harm, legal exposure). It will give notice/reasons afterwards where practicable, subject to law and privacy. The Operator may keep a suspension/termination in place pending an appeal.

9.4 The Operator’s enforcement is a contractual/operational action and does not determine legal liability or replace a regulator/court’s decision. The Tenant remains responsible for its acts and those of its users/workers. `[COUNSEL TO CONFIRM GOOD-FAITH ENFORCEMENT/NO-LIABILITY WORDING]`

## 10. Notice and appeals

10.1 Before or with suspension/termination (where practicable), the Operator will notify the Tenant at its account/contact email with a brief reason code/reference and the action taken. Urgent action may be notified afterwards where permitted.

10.2 The Tenant may appeal a suspension/termination by writing to `[APPEALS CONTACT EMAIL]` within `[N] DAYS` of notice, providing the tenant/workspace identifier, the action, the reasons/evidence and the remediation proposed. `[COUNSEL TO CONFIRM TIMING, FORM AND REQUIRED CONTENT]`

10.3 The Operator will review the appeal by a suitably authorised reviewer who was not the sole original decision-maker where practicable, may request more information, and will respond within `[N] BUSINESS DAYS` or explain if more time is needed. An appeal may result in confirmation, variation, conditions, or lifting of the action. The Operator’s written outcome is final under the Terms, without prejudice to any legal/regulatory rights. `[COUNSEL TO CONFIRM FINALITY, URGENT EXCEPTIONS AND LEGAL RIGHTS]`

10.4 No self-service appeal interface is promised by this draft; appeals are handled through the contact above. A recipient’s complaint may be handled separately from a Tenant appeal; the Operator may share limited information with the complainant as permitted by law. `[COUNSEL TO CONFIRM]`

10.5 The Operator may decline an appeal that is abusive, repeat, outside the time limit or lacks necessary information, or may escalate immediately where law enforcement/regulator action is required. Enforcing the AUP in good faith is not a breach of the Terms. `[COUNSEL TO CONFIRM]`

## 11. Changes, contact and governing law

11.1 The Operator may update this AUP for legal, security, product or enforcement reasons; it will provide notice of material changes via the Service/account email where required. Continued use after the effective date may constitute acceptance to the extent permitted by law. `[COUNSEL TO CONFIRM NOTICE/ACCEPTANCE]`

11.2 This AUP is governed by `[SOUTH AFRICAN LAW / OTHER — COUNSEL TO CONFIRM]` and subject to the governing-law/dispute provisions of the Terms draft. It does not limit mandatory rights under the Consumer Protection Act, ECTA, POPIA or other law.

11.3 Contacts: abuse/complaints `[ABUSE CONTACT EMAIL]`; appeals `[APPEALS CONTACT EMAIL]`; privacy/data protection `[PRIVACY CONTACT / INFORMATION OFFICER]`; security `[SECURITY CONTACT EMAIL]`; legal notices `[OPERATOR LEGAL NAME]`, `[REGISTERED ADDRESS]`, `[LEGAL EMAIL]`. `[COUNSEL TO CONFIRM]`

## 12. Acknowledgements and counsel checklist

12.1 The Tenant acknowledges it is the sender/responsible party, has read the Terms/AUP, must obtain its own legal advice, and remains responsible for lists, consent, content, opt-outs, provider use and sends. The Operator’s guardrails are not a compliance certificate.

12.2 **Counsel review checklist (not legal advice):** complete placeholders; confirm prohibited-use categories and sanctions/export restrictions; confirm POPIA direct-marketing/consent/operator wording and R4/R5/R6 limitations; confirm complaint handling, evidence access, privacy and mandatory reporting; confirm suspension/termination/appeal notice, timing, reviewer, finality and preserved legal rights; confirm CAN-SPAM/POPIA unsubscribe wording and DNS caveats; confirm governing law/contact details; do not use commercially until approved.
