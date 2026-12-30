/*
 * Larcombe page walkthroughs and first-run tour.
 *
 * One external script loaded with `defer` on every page. Every authenticated
 * page id has its own short tour defined below; the hidden overlay in
 * partials/tour.html is the only markup. This script copies each step's
 * static text into the dialog with textContent, highlights the matching page
 * region and manages keyboard focus. It never builds HTML from data.
 */
(function () {
  "use strict";

  var STORAGE_PREFIX = "larcombe.tour.";
  var STORAGE_SUFFIX = ".v1";
  var HIGHLIGHT_CLASS = "lc-tour-highlight";
  /* Auth, public unsubscribe and error pages never open a tour or show Help. */
  var EXCLUDED_PAGES = [
    "login",
    "invite",
    "totp-setup",
    "step-up",
    "recovery-codes",
    "error",
    "unsubscribe",
    "unsubscribe-invalid"
  ];

  function isExcluded(pageId) {
    return EXCLUDED_PAGES.indexOf(pageId) !== -1;
  }

  function step(target, title, body) {
    return { target: target, title: title, body: body };
  }

  /* Appended to every tour automatically: the Help button in the account bar. */
  var HELP_STEP = step(
    "[data-lc-tour='help']",
    "Replay this walkthrough any time",
    "Choose Help in the account bar to replay this page's walkthrough step by step, and open Guide for the full reference on every page and term. Skip or Finish marks this page's walkthrough as seen, so it will not open here again automatically."
  );

  /* Fallback for an unknown page id that is not excluded. */
  var GENERIC_TOUR = [
    step(
      "",
      "Welcome to Larcombe",
      "This short walkthrough introduces the page you are on. Use Next and Back to move through it, or Skip to close it."
    ),
    step(
      "[data-lc-tour='nav']",
      "Find your way around",
      "The navigation links to every area: Dashboard, Lists, Contacts, Policies, Campaigns, Review, Replies, Follow-ups, Quarantine, Settings and Sessions. Help replays this page's walkthrough; Guide explains every page and term."
    )
  ];

  var PAGE_TOURS = {
    dashboard: [
      step(
        "[data-lc-tour='intro']",
        "Welcome to Larcombe",
        "This is your home base. In about a minute we will show you how work moves from a policy to an approved, recorded send, and where to look when something needs you."
      ),
      step(
        "[data-lc-tour='workflow']",
        "Follow the workflow",
        "Policies set the rules, lists and contacts choose who may be contacted, and campaigns hold the message. Nothing sends until an operator reviews and approves it, and replies or unsubscribes feed back into the ledgers."
      ),
      step(
        "[data-lc-tour='attention']",
        "Check what needs attention",
        "Ambiguous deliveries, failed messages, held or unreviewed work, quarantined replies and drafts waiting for approval appear here first. When this card says nothing needs attention, there is no operator action waiting."
      ),
      step(
        "[data-lc-tour='metrics']",
        "Read the numbers at a glance",
        "These cards summarise audiences, sending pace, delivery reports, replies, unsubscribes and DNS setup health. DNS health is setup diagnostics, not inbox placement."
      ),
      step(
        "[data-lc-tour='nav']",
        "Find every area in the navigation",
        "Dashboard is home. Lists, Contacts and Policies hold your audience and rules; Campaigns and Review cover sending; Replies, Follow-ups and Quarantine cover inbound responses; Settings holds pacing, worker access, DNS and page text."
      )
    ],

    lists: [
      step(
        "[data-lc-tour='intro']",
        "Lists hold your audience",
        "A list groups contacts you may email under one compliance policy. Each list carries one policy; you can move to an equal or stricter policy later, never a looser one."
      ),
      step(
        "[data-lc-tour='list-new']",
        "Create a list",
        "Give the list a name and optionally choose a policy you created under Policies. Leaving the policy for later is fine; assign it before a campaign needs the list."
      ),
      step(
        "[data-lc-tour='list-table']",
        "Open a list to add contacts",
        "Your lists show each policy and member count. Choose Open to add existing contacts, import a CSV or change the policy; the empty state here becomes the list table once you create one."
      )
    ],

    "list-detail": [
      step(
        "[data-lc-tour='intro']",
        "This is one list",
        "The header shows how many contacts are members. Removing a contact from this list removes the membership only; the contact stays in your workspace."
      ),
      step(
        "[data-lc-tour='list-policy']",
        "Policy and strictness",
        "The policy sets the compliance type, strictness and sticky mark for this list. You may move to an equal or stricter policy, never a looser one, and sticky marks already written are never removed."
      ),
      step(
        "[data-lc-tour='list-members']",
        "Members",
        "Members are the contacts currently in this list. Each row links to the contact; Remove takes them out of this list only."
      ),
      step(
        "[data-lc-tour='list-add']",
        "Add an existing contact",
        "Enter the email of a contact that already exists in this workspace. Adding a contact never clears an existing compliance mark."
      ),
      step(
        "[data-lc-tour='list-import']",
        "Import a CSV",
        "Upload a UTF-8 CSV with an email column and optional first_name, last_name, company and country. Up to 10,000 rows and 10 MiB; bad rows are reported and duplicates are skipped."
      )
    ],

    "list-delete": [
      step(
        "[data-lc-tour='intro']",
        "Delete a list",
        "Deleting removes the list and its memberships only. Contacts stay in your workspace."
      ),
      step(
        "[data-lc-tour='delete-summary']",
        "Check what happens",
        "The list's policy, POPIA marks, never-mail records and the audit log are kept. Re-adding contacts or importing them again will not clear them."
      ),
      step(
        "[data-lc-tour='delete-actions']",
        "Confirm or cancel",
        "Deletion is refused while a campaign still uses the list. Choose Cancel to go back without changing anything."
      )
    ],

    "import-report": [
      step(
        "[data-lc-tour='intro']",
        "Import report",
        "Every row in the file was checked. Accepted rows were added to the list; duplicates and rejected rows were skipped."
      ),
      step(
        "[data-lc-tour='import-stats']",
        "Read the counts",
        "Rows in file, accepted, duplicates skipped and rejected. The file was processed in memory and this report is not saved, so copy anything you need before leaving."
      ),
      step(
        "[data-lc-tour='import-rows']",
        "Inspect each row",
        "The table lists the status and reason for every row. Accepted, duplicate and rejected rows are all included."
      ),
      step(
        "[data-lc-tour='import-actions']",
        "Return to the list",
        "Use Back to list to continue adding contacts or import another file. Nothing else is saved on this page."
      )
    ],

    contacts: [
      step(
        "[data-lc-tour='intro']",
        "Contacts are the people you may email",
        "A contact's compliance state lives in the ledgers, not in the contact record. Deleting a contact never clears a mark, an opt-out or the audit log."
      ),
      step(
        "[data-lc-tour='contact-new']",
        "Create a contact",
        "Enter an email address and optional name, company and two-letter country. Creating a contact does not mail them or add them to a list."
      ),
      step(
        "[data-lc-tour='contact-filters']",
        "Find contacts",
        "Filter by exact email or by list. Clear the filters to see everyone again."
      ),
      step(
        "[data-lc-tour='contact-list']",
        "Open a contact",
        "Edit changes the contact's details; Delete removes the contact and its memberships only. To add a contact to outreach, add them from a list's page."
      )
    ],

    "contact-edit": [
      step(
        "[data-lc-tour='intro']",
        "Edit a contact",
        "The email address is fixed. If the person has a new address, create a new contact; the old address keeps its compliance history."
      ),
      step(
        "[data-lc-tour='contact-form']",
        "Change the details",
        "Update names, company or two-letter country. Save changes records the edit; nothing is mailed and no compliance state changes."
      ),
      step(
        "[data-lc-tour='contact-actions']",
        "Save, delete or go back",
        "Save changes applies your edits. Delete contact opens a confirmation first; Back to contacts leaves without saving."
      )
    ],

    "contact-delete": [
      step(
        "[data-lc-tour='intro']",
        "Delete a contact",
        "Deleting removes the contact and its list memberships only."
      ),
      step(
        "[data-lc-tour='delete-summary']",
        "Stops stay stopped",
        "POPIA marks, never-mail records, consent history and the audit log are kept, and adding the same email again will not clear them."
      ),
      step(
        "[data-lc-tour='delete-actions']",
        "Confirm or cancel",
        "Deletion is refused while messages reference this contact. Cancel goes back without changing anything."
      )
    ],

    policies: [
      step(
        "[data-lc-tour='intro']",
        "Policies set the rules",
        "A policy names the compliance type and the sender wording a list sends under. Policies are never deleted; an unused policy can be disabled."
      ),
      step(
        "[data-lc-tour='policy-new']",
        "Create a policy",
        "New policy opens the compliance type chooser. Strictness and sticky mark are fixed by the type and cannot be lowered later."
      ),
      step(
        "[data-lc-tour='policy-table']",
        "Your policies",
        "Each row shows the compliance type, strictness, sticky mark, status and how many lists use it. Open a policy to edit its wording or view sources and decisions; Disable is one-way and only allowed when no list uses it."
      )
    ],

    "policy-new": [
      step(
        "[data-lc-tour='intro']",
        "New policy",
        "Choose a compliance type. Its strictness and sticky mark are set by the module and cannot be lowered or changed later. Creating a policy needs a fresh identity check and is recorded in the audit log."
      ),
      step(
        "[data-lc-tour='policy-type']",
        "Choose a compliance type",
        "Each module shows its jurisdictions, strictness and sticky mark. Pick the one that matches the rules your list sends under, then choose Set up."
      ),
      step(
        "[data-lc-tour='policy-form']",
        "Name and wording",
        "Give the policy a name and fill the required sender wording, such as legal name, postal address and opt-out line. Create policy records the policy in the audit log."
      )
    ],

    "policy-edit": [
      step(
        "[data-lc-tour='intro']",
        "Edit a policy",
        "The module, version, strictness and sticky mark are fixed for the life of the policy. Editing changes only the name and sender wording."
      ),
      step(
        "[data-lc-tour='policy-details']",
        "What is pinned",
        "Compliance type, strictness, sticky mark and status cannot be changed. Changing this policy never removes a mark or rewrites history."
      ),
      step(
        "[data-lc-tour='policy-wording']",
        "Name and wording",
        "Update the policy name and sender wording fields. Save changes records the edit; Back to policies leaves without saving."
      ),
      step(
        "[data-lc-tour='policy-compliance']",
        "Sources and decisions",
        "This read-only section lists the public references behind the rules and the most recent recorded decisions for this policy. Recipients and message content are never shown here."
      ),
      step(
        "[data-lc-tour='policy-disable']",
        "Disable when unused",
        "Disabling is one-way and allowed only when no list uses the policy. A disabled policy stays in history and cannot be assigned or edited."
      )
    ],

    "policy-disable": [
      step(
        "[data-lc-tour='intro']",
        "Disable a policy",
        "Disabling is one-way in this version. The policy stays in the history for audit and compliance."
      ),
      step(
        "[data-lc-tour='disable-summary']",
        "Check usage first",
        "If any list still uses this policy, it can only be disabled after those lists move to an equal or stricter policy. Nothing is changed while it is in use."
      ),
      step(
        "[data-lc-tour='disable-actions']",
        "Confirm or go back",
        "When unused, Disable policy stops it being assigned to lists or edited. Cancel returns to the policy without changing anything."
      )
    ],

    campaigns: [
      step(
        "[data-lc-tour='intro']",
        "Campaigns hold the message",
        "A campaign binds a list, its current compliance policy and a plain-text template. Activating creates draft messages; every message still needs an operator to approve it."
      ),
      step(
        "[data-lc-tour='campaign-new']",
        "New campaign",
        "New campaign walks through choosing a list and writing the subject and body. Only lists with a compliance policy are eligible."
      ),
      step(
        "[data-lc-tour='campaign-table']",
        "Your campaigns",
        "Each row shows status, list, policy, message kind and message counts. Drafts can be edited; active and paused campaigns can be paused, resumed or archived from their detail page."
      )
    ],

    "campaign-new": [
      step(
        "[data-lc-tour='intro']",
        "New campaign",
        "A campaign starts as a draft. It binds one list, its current policy and a plain-text template."
      ),
      step(
        "[data-lc-tour='campaign-empty']",
        "No eligible lists yet",
        "A campaign needs a list with a current compliance policy whose module is available. Create a policy and a list first, then return to New campaign; the full form will appear here."
      ),
      step(
        "[data-lc-tour='campaign-list']",
        "Choose the list",
        "The list determines the policy and message kind. One-shot policies such as POPIA create consent requests; other policies create an outreach sequence."
      ),
      step(
        "#campaign-subject",
        "Write the subject and body",
        "Subject up to 200 characters; body up to 10,000 characters of plain text. HTML is not interpreted, and merge variables are replaced when a message is materialised."
      ),
      step(
        "[data-lc-tour='campaign-merge']",
        "Use only the allowed merge variables",
        "first_name, company, sender_name and legal_name are supported here, with safe fallbacks. Any other variable, a malformed brace or HTML is rejected."
      ),
      step(
        "[data-lc-tour='campaign-actions']",
        "Create as draft, then preview",
        "Create campaign saves the draft; it creates no messages and approves nothing. Open the campaign to preview it for a contact, then activate it to create draft messages. The opt-out line, postal address and legal name are appended automatically."
      )
    ],

    "campaign-edit": [
      step(
        "[data-lc-tour='intro']",
        "Edit a campaign",
        "Only draft campaigns can be edited. Once active, paused or archived, the list, policy, message kind and template are fixed."
      ),
      step(
        "[data-lc-tour='campaign-fixed']",
        "What is fixed",
        "The list, policy and message kind cannot be changed. To send under a different list or policy, archive this campaign and create a new one."
      ),
      step(
        "[data-lc-tour='campaign-template']",
        "Change the template",
        "Update the name, subject and body; only the four allowed merge variables are accepted. Plain text only; the opt-out line, postal address and legal name are appended automatically."
      ),
      step(
        "[data-lc-tour='campaign-actions']",
        "Save or preview",
        "Save changes updates the draft. Preview renders the template for a contact without creating messages, claims or compliance decisions. It is not available when the campaign is no longer a draft."
      )
    ],

    "campaign-detail": [
      step(
        "[data-lc-tour='intro']",
        "One campaign",
        "The header shows the campaign status and the actions available now. Activation creates draft messages; nothing is sent until an operator approves each message, and ambiguous sends are never retried."
      ),
      step(
        "[data-lc-tour='campaign-actions']",
        "Activate, pause or archive",
        "For a draft, Activate campaign creates one draft message per current list member; it does not approve any message. Active campaigns can be paused or archived; paused campaigns can be resumed and archived."
      ),
      step(
        "[data-lc-tour='campaign-summary']",
        "Campaign summary",
        "The list, policy, compliance type and message kind are fixed once the campaign exists. A mismatch with the list's current policy is held, never silently sent under the new policy."
      ),
      step(
        "[data-lc-tour='campaign-messages']",
        "Approve messages",
        "An active campaign lists its messages with state and decision. Use Approve on a row or select up to 100 and choose Approve selected; refusals and holds are reported individually. Draft campaigns show their messages only after activation."
      )
    ],

    "campaign-preview": [
      step(
        "[data-lc-tour='intro']",
        "Preview a campaign",
        "Preview renders the template and footer for a contact on the fly. It creates no messages, takes no claim and records no compliance decision."
      ),
      step(
        "[data-lc-tour='preview-pick']",
        "Choose a contact",
        "Pick a contact from the list, or leave the default to preview the first members. Show preview updates the rendered letter; nothing is saved."
      ),
      step(
        "[data-lc-tour='preview-letter']",
        "Read the full letter",
        "The subject and complete body include merge values, fallbacks and the opt-out line, postal address and legal name appended from the policy and sender identity."
      )
    ],

    "message-detail": [
      step(
        "[data-lc-tour='intro']",
        "One message",
        "Read-only. This page never sends, retries or approves a message. The header shows the current delivery state."
      ),
      step(
        "[data-lc-tour='message-state']",
        "Delivery state",
        "Recipient, campaign, policy, attempts and timestamps. Provider errors are shown sanitised, and a possibly sent message is never retried automatically."
      ),
      step(
        "[data-lc-tour='message-content']",
        "Subject and body",
        "The complete letter as recorded for this message. Content is shown only to authorised workspace users and is never written to audit or compliance events."
      ),
      step(
        "[data-lc-tour='message-decisions']",
        "Compliance decisions",
        "Each recorded decision shows the outcome, reason code, explanation and cited sources. Delivery events list provider reports; they are not post-send bounce tracking."
      )
    ],

    review: [
      step(
        "[data-lc-tour='intro']",
        "Review queue",
        "Messages whose delivery outcome is ambiguous or that need a closer look. This page is read-only: it offers no retry and no approval control. To approve messages, open the campaign."
      ),
      step(
        "[data-lc-tour='review-tabs']",
        "Filter by state",
        "Switch between possibly sent, held, needs review and failed. A possibly sent message may or may not have reached the recipient and is never retried automatically."
      ),
      step(
        "[data-lc-tour='review-list']",
        "Read a row",
        "Each row shows the campaign, recipient, message, attempts, dispatch and lease times, last delivery report and any error. Open Details for the full message; nothing here changes state."
      )
    ],

    replies: [
      step(
        "[data-lc-tour='intro']",
        "Replies received through the Sender App",
        "A reply that cannot be matched to a sent message is quarantined: no consent, suppression or message state changes are made for it automatically."
      ),
      step(
        "[data-lc-tour='reply-tabs']",
        "Matched, quarantined or all",
        "Use the tabs to separate matched replies from quarantined ones. The Quarantine count in the navigation also links here."
      ),
      step(
        "[data-lc-tour='reply-intents']",
        "Filter by intent",
        "Positive, opt-out, negative, auto-reply or unknown. Intent filters combine with the matched or quarantined filter."
      ),
      step(
        "[data-lc-tour='reply-list']",
        "Open a reply",
        "Each row shows the intent, sender, subject, matched message or campaign, message state and whether it was processed. Open Details to see the body, evidence and classification."
      )
    ],

    "reply-detail": [
      step(
        "[data-lc-tour='intro']",
        "One reply",
        "The header shows the classified intent and whether the reply is quarantined. A quarantined reply changes nothing automatically."
      ),
      step(
        "[data-lc-tour='reply-summary']",
        "Summary and evidence",
        "From, subject, received time, matched message or campaign, classification rules and the evidence reference. Not matched means no sent message was found for it."
      ),
      step(
        "[data-lc-tour='reply-body']",
        "Reply body",
        "Visible only to authorised users in this workspace. Reply text is never written to the audit log."
      ),
      step(
        "[data-lc-tour='reply-follow-up']",
        "Follow-up",
        "For a positive reply on a POPIA consent request, a follow-up draft can be created or opened here. Drafts start as drafts and are never sent without explicit operator approval."
      )
    ],

    "follow-ups": [
      step(
        "[data-lc-tour='intro']",
        "Follow-ups",
        "Follow-up drafts are created from positive replies on POPIA consent requests. They are never sent automatically; each needs an operator to review and approve it."
      ),
      step(
        "[data-lc-tour='follow-up-tabs']",
        "Filter by state",
        "Draft, held, needs review, approved, sent and replied. Only draft, held and needs-review follow-ups can be edited or approved."
      ),
      step(
        "[data-lc-tour='follow-up-list']",
        "Read the queue",
        "Each row shows the campaign, recipient, state, template source and links to the source reply, source message and consent evidence. Edit draft opens the template; Approve submits that one draft for approval."
      )
    ],

    "follow-up-edit": [
      step(
        "[data-lc-tour='intro']",
        "Edit a follow-up draft",
        "Review and adjust the subject and body before approval. A placeholder template is flagged for review until an operator edits it."
      ),
      step(
        "[data-lc-tour='follow-up-template']",
        "Subject and body",
        "Plain text only; HTML is not interpreted. Do not paste an unsubscribe URL yourself; use the variable below. The opt-out line, postal address and legal name are appended automatically."
      ),
      step(
        "[data-lc-tour='follow-up-merge']",
        "Allowed variables",
        "first_name, company, sender_name, legal_name and unsubscribe_url (body only). Any other variable or malformed brace is rejected. Saving re-renders the draft and re-runs the guard; it never approves or sends."
      ),
      step(
        "[data-lc-tour='follow-up-preview']",
        "Rendered preview",
        "After saving, the preview shows the complete letter for this recipient with their personal unsubscribe link. Approval is a separate action from Follow-ups or the message page."
      )
    ],

    "settings-workers": [
      step(
        "[data-lc-tour='intro']",
        "Worker tokens and IP allowlist",
        "Worker tokens let a Sender App fetch approved messages and report delivery. Tokens are shown once when created or rotated and stored only as hashes."
      ),
      step(
        "[data-lc-tour='workers-tokens']",
        "Create, rotate and revoke tokens",
        "Create a token with a name and scopes; copy it immediately because it is shown once. Rotating revokes the old token immediately; revoking is one-way and requests using that token are rejected."
      ),
      step(
        "[data-lc-tour='workers-allowlist']",
        "Restrict worker egress",
        "Every worker request must come from an IP or CIDR in this allowlist, up to 50 entries. The allowlist is empty by default and blocks all worker requests until you add an address."
      ),
      step(
        "[data-lc-tour='settings-tabs']",
        "Other settings",
        "Use the Settings tabs for Guardrails (pacing), DNS diagnostics, the Unsubscribe page and the Follow-up template."
      )
    ],

    "settings-guardrails": [
      step(
        "[data-lc-tour='intro']",
        "Pacing guardrails",
        "These limits apply to every worker token in this workspace. The dispatcher leases at most one message at a time and never bursts after an idle period."
      ),
      step(
        "[data-lc-tour='guardrails-form']",
        "Pace, daily cap and timezone",
        "Choose 20, 50 or 100 messages per hour (minimum 180, 72 or 36 seconds between sends), a daily cap from 1 to 10,000, and an IANA timezone where the daily cap resets at local midnight."
      ),
      step(
        "[data-lc-tour='guardrails-connections']",
        "Connection limits",
        "The worker allowlist is separate from the portal IP restriction. Manage it under Worker tokens and IP allowlist. Changes require a fresh identity check and are recorded in the audit log."
      )
    ],

    "settings-dns": [
      step(
        "[data-lc-tour='intro']",
        "DNS diagnostics",
        "Look up the SPF, DKIM and DMARC records for a sending domain. Diagnostics only: it never changes DNS, sends mail or certifies a message."
      ),
      step(
        "[data-lc-tour='dns-form']",
        "Domain, selector and mode",
        "Choose a workspace sending domain and its DKIM selector. Warn only shows a note; Hold messages is an explicit opt-in that blocks approval, pre-flight and leasing while a blocking DNS problem exists."
      ),
      step(
        "[data-lc-tour='dns-check']",
        "Run Check now",
        "Check now only reads public DNS records; results are cached briefly in memory. DNS health is setup health, not inbox placement. Warnings should be fixed with your DNS provider."
      ),
      step(
        "[data-lc-tour='dns-result']",
        "Read the result",
        "Each record shows found, not found or check error with details and warnings. A resolver error is not a DNS record verdict; try again later."
      )
    ],

    "settings-unsubscribe": [
      step(
        "[data-lc-tour='intro']",
        "Unsubscribe page",
        "Choose what recipients see on the public unsubscribe page. The page shows only your display name and a masked recipient address, never other workspace data."
      ),
      step(
        "[data-lc-tour='unsub-form']",
        "Branding and expiry",
        "Optional display name, six-digit accent colour, same-origin logo path and intro text. POPIA link expiry is 1 to 3650 days; CAN-SPAM links do not expire. The public page records an opt-out only when the recipient presses Unsubscribe."
      ),
      step(
        "[data-lc-tour='unsub-preview']",
        "Wording preview",
        "An approximate preview of the public page. Real recipients see their own masked address and a working unsubscribe button. The page keeps a suppression record as required by law; it does not promise deletion of records."
      )
    ],

    "settings-follow-ups": [
      step(
        "[data-lc-tour='intro']",
        "Follow-up template",
        "This template is used for new POPIA follow-up drafts created from positive replies. Drafts always start as drafts and need explicit operator approval."
      ),
      step(
        "[data-lc-tour='follow-up-settings-template']",
        "Edit the default template",
        "Set the subject and body used for new follow-up drafts. Without a custom template, drafts use the neutral placeholder and are marked Needs review until an operator edits them."
      ),
      step(
        "[data-lc-tour='follow-up-settings-merge']",
        "Allowed variables",
        "first_name, company, sender_name, legal_name and unsubscribe_url (body only). Only these are allowed; other variables or malformed braces are rejected. The saved template is validated against POPIA follow-up rules; only a hash is written to the audit log."
      ),
      step(
        "[data-lc-tour='follow-up-settings-placeholder']",
        "Placeholder and reset",
        "The neutral placeholder shows what drafts fall back to. Reset to placeholder removes the custom template; new drafts then need review. Resetting does not change existing drafts."
      )
    ],

    sessions: [
      step(
        "[data-lc-tour='intro']",
        "Your signed-in sessions",
        "These are the browsers and devices signed in to your account in this workspace."
      ),
      step(
        "[data-lc-tour='sessions-list']",
        "Review and revoke",
        "Each session shows when it was created, last seen, its IP address and device. Sign out ends the current session; Revoke ends another one. Revoking another session asks you to confirm your identity first."
      ),
      step(
        "[data-lc-tour='sessions-all']",
        "Sign out everywhere",
        "Ends every active session for your user, including other devices. You will need to sign in again."
      )
    ],

    guide: [
      step(
        "[data-lc-tour='guide-intro']",
        "The plain-language guide",
        "This guide explains how Larcombe works: the 60-second overview, the workflow, every page, the key terms, the limits to know and a first-send checklist."
      ),
      step(
        "[data-lc-tour='guide-workflow']",
        "Follow the workflow",
        "Policies set the rules, lists and contacts choose who may be contacted, campaigns hold the message, and an operator approves every message. Replies and unsubscribe actions stop or continue sequences."
      ),
      step(
        "[data-lc-tour='guide-pages']",
        "Look up any page",
        "Every portal page has a one-line purpose and a link. Use this directory when you are unsure where a task lives."
      ),
      step(
        "[data-lc-tour='guide-glossary']",
        "Decode the terms",
        "Compliance policy and strictness, do not mail, one-shot consent requests vs outreach sequences, message states, sticky marks, unsubscribe links and quarantine."
      ),
      step(
        "[data-lc-tour='guide-limits']",
        "Know the limits",
        "Failed deliveries are recorded delivery reports, not post-send bounce tracking. This release has no automatic DSN or bounce/complaint webhook. DNS health is setup health, not inbox placement."
      )
    ]
  };

  function all(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function findTarget(selector) {
    if (!selector) {
      return null;
    }
    try {
      return document.querySelector(selector);
    } catch (error) {
      return null;
    }
  }

  function storageKey(pageId) {
    return STORAGE_PREFIX + pageId + STORAGE_SUFFIX;
  }

  function storageDone(pageId) {
    try {
      return window.localStorage.getItem(storageKey(pageId)) === "done";
    } catch (error) {
      return false;
    }
  }

  function markDone(pageId) {
    try {
      window.localStorage.setItem(storageKey(pageId), "done");
    } catch (error) {
      /* Private browsing or disabled storage: the tour still opens manually. */
    }
  }

  function tourRequested() {
    try {
      var params = new URLSearchParams(window.location.search);
      return params.get("tour") === "1";
    } catch (error) {
      return /[?&]tour=1(?:&|$)/.test(window.location.search);
    }
  }

  function stripTourParam() {
    if (!window.history || typeof window.history.replaceState !== "function") {
      return;
    }
    try {
      var url = new URL(window.location.href);
      if (url.searchParams.get("tour") !== "1") {
        return;
      }
      url.searchParams.delete("tour");
      window.history.replaceState(
        null,
        "",
        url.pathname + (url.search ? url.search : "") + url.hash
      );
    } catch (error) {
      /* Leaving the query string in place is harmless. */
    }
  }

  function definitionsFor(pageId) {
    if (isExcluded(pageId)) {
      return null;
    }
    var pageSteps = PAGE_TOURS[pageId] || GENERIC_TOUR;
    return pageSteps.concat([HELP_STEP]);
  }

  function init() {
    var overlay = document.querySelector("[data-lc-tour-overlay]");
    var dialog = overlay ? overlay.querySelector("[data-lc-tour-dialog]") : null;
    if (!overlay || !dialog) {
      return;
    }
    var progress = dialog.querySelector("[data-lc-tour-progress]");
    var titleNode = dialog.querySelector("#lc-tour-title");
    var bodyNode = dialog.querySelector("#lc-tour-body");
    var skipButton = dialog.querySelector("[data-lc-tour-skip]");
    var backButton = dialog.querySelector("[data-lc-tour-back]");
    var nextButton = dialog.querySelector("[data-lc-tour-next]");
    var backdrop = overlay.querySelector("[data-lc-tour-backdrop]");
    if (!titleNode || !bodyNode || !nextButton || !skipButton || !backButton) {
      return;
    }

    var pageId = document.body ? document.body.getAttribute("data-lc-page") || "" : "";
    var definitions = definitionsFor(pageId);
    var steps = [];
    var index = 0;
    var isOpen = false;
    var previousFocus = null;

    function activeSteps() {
      return definitions.filter(function (item) {
        return !item.target || findTarget(item.target) !== null;
      });
    }

    function clearHighlight() {
      all("." + HIGHLIGHT_CLASS).forEach(function (node) {
        node.classList.remove(HIGHLIGHT_CLASS);
      });
    }

    function highlight(item) {
      clearHighlight();
      var target = findTarget(item.target);
      if (!target) {
        return;
      }
      target.classList.add(HIGHLIGHT_CLASS);
      var reduceMotion =
        window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      target.scrollIntoView({
        block: "center",
        inline: "nearest",
        behavior: reduceMotion ? "auto" : "smooth"
      });
    }

    function render() {
      var item = steps[index];
      if (!item) {
        return;
      }
      if (progress) {
        progress.textContent = "Step " + (index + 1) + " of " + steps.length;
      }
      titleNode.textContent = item.title;
      bodyNode.textContent = item.body;
      backButton.hidden = index === 0;
      skipButton.hidden = false;
      nextButton.textContent = index === steps.length - 1 ? "Finish" : "Next";
      highlight(item);
    }

    function focusableInDialog() {
      return all(
        "button:not([disabled]):not([hidden]), a[href], [tabindex]:not([tabindex='-1'])",
        dialog
      ).filter(function (node) {
        return node.offsetParent !== null;
      });
    }

    function onKeydown(event) {
      if (!isOpen) {
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        close(true);
        return;
      }
      if (event.key !== "Tab") {
        return;
      }
      var focusable = focusableInDialog();
      if (!focusable.length) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      var first = focusable[0];
      var last = focusable[focusable.length - 1];
      var active = document.activeElement;
      var inside =
        active && dialog.contains(active) && active.offsetParent !== null;
      if (event.shiftKey) {
        if (active === first || active === dialog || !inside) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last || active === dialog || !inside) {
        /* Forward Tab from the last control, the dialog itself, or outside
           the dialog (for example after focus dropped to the page) wraps back
           to the first control so focus never reaches content behind the modal. */
        event.preventDefault();
        first.focus();
      }
    }

    function ensureFocusInside() {
      var active = document.activeElement;
      var inside =
        active && dialog.contains(active) && active.offsetParent !== null;
      if (inside) {
        return;
      }
      if (!nextButton.hidden && nextButton.offsetParent !== null) {
        nextButton.focus();
      } else {
        dialog.focus();
      }
    }

    function close(mark) {
      if (!isOpen) {
        return;
      }
      isOpen = false;
      clearHighlight();
      overlay.hidden = true;
      document.removeEventListener("keydown", onKeydown);
      if (mark) {
        markDone(pageId);
      }
      if (previousFocus && typeof previousFocus.focus === "function") {
        try {
          previousFocus.focus();
        } catch (error) {
          /* The element that opened the tour may no longer exist. */
        }
      }
    }

    function open() {
      if (!definitions) {
        return;
      }
      steps = activeSteps();
      if (!steps.length) {
        return;
      }
      index = 0;
      previousFocus = document.activeElement;
      overlay.hidden = false;
      isOpen = true;
      render();
      document.addEventListener("keydown", onKeydown);
      dialog.focus();
    }

    function goNext() {
      if (index >= steps.length - 1) {
        close(true);
        return;
      }
      index += 1;
      render();
      ensureFocusInside();
    }

    function goBack() {
      if (index <= 0) {
        return;
      }
      index -= 1;
      render();
      /* When Back is hidden on the first step, or focus dropped to the page,
         put focus back on a control inside the dialog rather than the body. */
      ensureFocusInside();
    }

    skipButton.addEventListener("click", function () {
      close(true);
    });
    backButton.addEventListener("click", goBack);
    nextButton.addEventListener("click", goNext);
    if (backdrop) {
      backdrop.addEventListener("click", function () {
        close(true);
      });
    }

    all('[data-lc-action="start-tour"]').forEach(function (control) {
      control.addEventListener("click", function (event) {
        event.preventDefault();
        open();
      });
    });

    if (!definitions) {
      return;
    }
    var requested = tourRequested();
    if (requested) {
      open();
      stripTourParam();
      return;
    }
    if (!storageDone(pageId)) {
      open();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
